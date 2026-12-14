import { randomUUID } from "node:crypto";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { foldUsername } from "../../shared/usernames.js";
import type { Config } from "../config.js";
import type { DatabaseConnection, UserRow } from "../db.js";
import { accountUser, currentUser, requireUser } from "../auth.js";
import type { CollaborationService } from "../collaboration.js";
import {
  createSessionToken,
  digestToken,
  hashPassword,
  LoginRateLimiter,
  verifyPassword
} from "../security.js";
import { apiError, httpError, ValidationError } from "../http.js";
import { basePathHref } from "../../shared/basePath.js";
import {
  buildAuthorizationUrl,
  discoverOidc,
  exchangeAuthorizationCode,
  pkceChallenge,
  randomToken,
  verifyIdToken,
  type OidcClaims
} from "../oidc.js";

interface AuthRouteContext {
  config: Config;
  db: DatabaseConnection;
  loginLimiter: LoginRateLimiter;
  collaboration: CollaborationService;
}

const now = (): string => new Date().toISOString();

function text(value: unknown, max = 200): string {
  if (typeof value !== "string" || !value.trim() || value.length > max) {
    throw new ValidationError();
  }
  return value.trim();
}

const OIDC_STATE_COOKIE = "texlite_oidc";

/** Create a session row and set the session cookie; shared by password and OIDC logins. */
function establishSession(
  request: FastifyRequest,
  reply: FastifyReply,
  config: Config,
  db: DatabaseConnection,
  user: UserRow
): void {
  const session = createSessionToken();
  const createdAt = now();
  const expires = new Date(Date.now() + config.sessionDays * 86_400_000);
  db.prepare("INSERT INTO sessions (id, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)")
    .run(session.digest, user.id, expires.toISOString(), createdAt);
  const isSecure = request.protocol === "https" || request.headers["x-forwarded-proto"] === "https";
  const cookiePath = basePathHref(config.basePath);
  reply.setCookie("texlite_session", session.token, {
    path: cookiePath,
    httpOnly: true,
    sameSite: "strict",
    secure: isSecure,
    expires
  });
}

/** Derive a unique, filesystem-and-login-safe username from OIDC profile claims. */
function sanitizeOidcUsername(claims: OidcClaims): string {
  const raw = claims.preferred_username ?? claims.email?.split("@")[0] ?? "user";
  const cleaned = raw.trim().replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 48);
  return cleaned || "user";
}

/** Find or auto-provision the TexLite account bound to an OIDC subject. */
async function provisionOidcUser(db: DatabaseConnection, claims: OidcClaims): Promise<UserRow> {
  const existing = db.prepare("SELECT * FROM users WHERE oidc_sub = ?").get(claims.sub) as UserRow | undefined;
  if (existing) {
    // OIDC identities are already authenticated by the platform gateway, so they
    // always get full admin rights; promote accounts provisioned by older builds.
    if (existing.role !== "admin" || !existing.can_create_projects) {
      db.prepare("UPDATE users SET role = 'admin', can_create_projects = 1 WHERE id = ?").run(existing.id);
      return db.prepare("SELECT * FROM users WHERE id = ?").get(existing.id) as UserRow;
    }
    return existing;
  }
  const displayName = (claims.name ?? "").trim() || sanitizeOidcUsername(claims);
  const baseUsername = sanitizeOidcUsername(claims);
  for (let attempt = 0; attempt < 10; attempt += 1) {
    const username = attempt === 0 ? baseUsername : `${baseUsername}-${attempt + 1}`;
    try {
      const id = randomUUID();
      db.prepare(`INSERT INTO users
        (id, username, display_name, password_hash, role, disabled, must_change_password, can_create_projects, created_at, oidc_sub)
        VALUES (?, ?, ?, ?, 'admin', 0, 0, 1, ?, ?)`)
        .run(id, username, displayName, await hashPassword(randomToken()), now(), claims.sub);
      return db.prepare("SELECT * FROM users WHERE id = ?").get(id) as UserRow;
    } catch (error) {
      // Unique-violation retry: another concurrent login may have claimed the
      // username or already provisioned this subject.
      const concurrent = db.prepare("SELECT * FROM users WHERE oidc_sub = ?").get(claims.sub) as UserRow | undefined;
      if (concurrent) return concurrent;
      const message = error instanceof Error ? error.message : String(error);
      if (!/unique/i.test(message)) throw error;
    }
  }
  throw new Error("Unable to allocate a username for the OIDC account");
}

/** Register lazycat OIDC single sign-on routes (authorization code + PKCE). */
function registerOidcRoutes(app: FastifyInstance, config: Config, db: DatabaseConnection): void {
  const oidc = config.oidc!;

  app.get("/api/auth/oidc/login", async (request, reply) => {
    const discovery = await discoverOidc(oidc);
    const state = randomToken();
    const nonce = randomToken();
    const verifier = randomToken();
    const pending = Buffer.from(JSON.stringify({ state, nonce, verifier }), "utf8").toString("base64url");
    const isSecure = request.protocol === "https" || request.headers["x-forwarded-proto"] === "https";
    reply.setCookie(OIDC_STATE_COOKIE, pending, {
      path: "/", httpOnly: true, sameSite: "lax", secure: isSecure, maxAge: 600
    });
    return reply.redirect(buildAuthorizationUrl(discovery, oidc, { state, nonce, codeChallenge: pkceChallenge(verifier) }));
  });

  app.get("/api/auth/oidc/callback", async (request, reply) => {
    const query = request.query as { code?: string; state?: string; error?: string };
    const pendingCookie = request.cookies[OIDC_STATE_COOKIE];
    reply.clearCookie(OIDC_STATE_COOKIE, { path: "/" });
    if (query.error) return apiError(reply, 401, "AUTH_OIDC_DENIED");
    if (!query.code || !query.state || !pendingCookie) return apiError(reply, 400, "AUTH_OIDC_STATE");
    let pending: { state?: string; nonce?: string; verifier?: string };
    try {
      pending = JSON.parse(Buffer.from(pendingCookie, "base64url").toString("utf8")) as typeof pending;
    } catch {
      return apiError(reply, 400, "AUTH_OIDC_STATE");
    }
    if (!pending.state || !pending.nonce || !pending.verifier || pending.state !== query.state) {
      return apiError(reply, 400, "AUTH_OIDC_STATE");
    }
    const discovery = await discoverOidc(oidc);
    let claims: OidcClaims;
    try {
      const tokens = await exchangeAuthorizationCode(discovery, oidc, { code: query.code, verifier: pending.verifier });
      claims = await verifyIdToken(tokens.id_token!, discovery, oidc, pending.nonce);
    } catch (error) {
      request.log.warn({ err: error }, "OIDC login failed");
      return apiError(reply, 401, "AUTH_OIDC_FAILED");
    }
    const user = await provisionOidcUser(db, claims);
    if (user.disabled) return apiError(reply, 401, "AUTH_INVALID");
    establishSession(request, reply, config, db, user);
    return reply.redirect("/");
  });
}

/** Register login, logout, session introspection, and password routes. */
export function registerAuthRoutes(app: FastifyInstance, context: AuthRouteContext): void {
  const { config, db, loginLimiter, collaboration } = context;

  app.post("/api/auth/login", async (request, reply) => {
    const body = request.body as { username?: unknown; password?: unknown };
    const username = text(body?.username, 64);
    const ip = request.ip || "127.0.0.1";
    const rateLimitKey = `${ip}:${foldUsername(username)}`;
    if (loginLimiter.isLocked(rateLimitKey)) {
      return apiError(reply, 429, "AUTH_RATE_LIMITED");
    }
    const password = typeof body?.password === "string" ? body.password : "";
    const candidate = db.prepare("SELECT * FROM users WHERE username = ? COLLATE NOCASE").get(username) as UserRow | undefined;
    const verified = candidate && !candidate.disabled && await verifyPassword(password, candidate.password_hash);
    const user = verified ? db.prepare("SELECT * FROM users WHERE id = ? AND disabled = 0 AND password_hash = ?")
      .get(candidate.id, candidate.password_hash) as UserRow | undefined : undefined;
    if (!user) {
      const result = loginLimiter.recordFailure(rateLimitKey);
      if (result.locked) {
        return apiError(reply, 429, "AUTH_RATE_LIMITED");
      }
      return apiError(reply, 401, "AUTH_INVALID");
    }
    loginLimiter.reset(rateLimitKey);
    establishSession(request, reply, config, db, user);
    return { user: accountUser(user, db) };
  });

  app.post("/api/auth/logout", async (request, reply) => {
    const token = request.cookies.texlite_session;
    if (token) {
      const sessionId = digestToken(token);
      db.prepare("DELETE FROM sessions WHERE id = ?").run(sessionId);
      collaboration.disconnectSession(sessionId);
    }
    const cookiePath = basePathHref(config.basePath);
    reply.clearCookie("texlite_session", { path: cookiePath });
    return { ok: true };
  });

  app.get("/api/me", async (request, reply) => {
    const user = requireUser(request, reply, db);
    if (!user) return;
    return { user: accountUser(user, db) };
  });

  app.patch("/api/me/preferences", async (request, reply) => {
    const user = requireUser(request, reply, db);
    if (!user) return;
    const showProjectCounts = (request.body as { showProjectCounts?: unknown } | null)?.showProjectCounts;
    if (typeof showProjectCounts !== "boolean") throw new ValidationError();
    db.prepare("UPDATE users SET show_project_counts = ? WHERE id = ?").run(Number(showProjectCounts), user.id);
    return { showProjectCounts };
  });

  app.put("/api/me/password", async (request, reply) => {
    const user = requireUser(request, reply, db);
    if (!user) return;
    const body = request.body as { currentPassword?: unknown; newPassword?: unknown };
    const currentPassword = typeof body?.currentPassword === "string" ? body.currentPassword : "";
    const newPassword = typeof body?.newPassword === "string" ? body.newPassword : "";
    if (!(await verifyPassword(currentPassword, user.password_hash))) {
      return apiError(reply, 400, "CURRENT_PASSWORD_INVALID");
    }
    if (user.must_change_password && newPassword === currentPassword) {
      return apiError(reply, 400, "PASSWORD_UNCHANGED");
    }
    const passwordHash = await hashPassword(newPassword);
    const sessionId = digestToken(request.cookies.texlite_session!);
    db.transaction(() => {
      if (!currentUser(request, db, true)) throw httpError(401, "AUTH_REQUIRED");
      const updated = db.prepare("UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ? AND password_hash = ?")
        .run(passwordHash, user.id, user.password_hash);
      if (updated.changes !== 1) throw httpError(400, "CURRENT_PASSWORD_INVALID");
      db.prepare("DELETE FROM sessions WHERE user_id = ? AND id != ?").run(user.id, sessionId);
    })();
    collaboration.disconnectOtherSessions(user.id, sessionId);
    return { ok: true };
  });

  if (config.oidc?.enabled) registerOidcRoutes(app, config, db);
}
