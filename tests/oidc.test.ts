import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createSign, generateKeyPairSync, type KeyObject } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { FastifyInstance } from "fastify";
import { buildApp } from "../src/server/app.js";
import { loadOidcConfig, type Config } from "../src/server/config.js";
import { openDatabase, type DatabaseConnection } from "../src/server/db.js";
import { pkceChallenge } from "../src/server/oidc.js";

const ISSUER = "https://idp.texlite.test";
const CLIENT_ID = "texlite-client";
const CLIENT_SECRET = "texlite-secret";

const discovery = {
  issuer: ISSUER,
  authorization_endpoint: `${ISSUER}/authorize`,
  token_endpoint: `${ISSUER}/token`,
  jwks_uri: `${ISSUER}/jwks`
};

describe("loadOidcConfig", () => {
  it("is disabled until every lazycat OIDC variable is present", () => {
    expect(loadOidcConfig({}).enabled).toBe(false);
    expect(loadOidcConfig({
      LAZYCAT_AUTH_OIDC_CLIENT_ID: CLIENT_ID,
      LAZYCAT_AUTH_OIDC_CLIENT_SECRET: CLIENT_SECRET,
      LAZYCAT_AUTH_OIDC_ISSUER_URI: ISSUER
    }).enabled).toBe(false);
  });

  it("builds the redirect URI from the application domain", () => {
    const oidc = loadOidcConfig({
      LAZYCAT_AUTH_OIDC_CLIENT_ID: CLIENT_ID,
      LAZYCAT_AUTH_OIDC_CLIENT_SECRET: CLIENT_SECRET,
      LAZYCAT_AUTH_OIDC_ISSUER_URI: `${ISSUER}/`,
      LAZYCAT_APP_DOMAIN: "texlite.box.test"
    });
    expect(oidc.enabled).toBe(true);
    expect(oidc.issuer).toBe(ISSUER);
    expect(oidc.redirectUri).toBe("https://texlite.box.test/api/auth/oidc/callback");
  });
});

describe("OIDC single sign-on", () => {
  let root: string;
  let config: Config;
  let db: DatabaseConnection;
  let app: FastifyInstance;
  let privateKey: KeyObject;
  let pendingIdToken: string | null = null;

  const mockFetch: typeof fetch = async (input, init) => {
    const url = String(input);
    if (url === `${ISSUER}/.well-known/openid-configuration`) return Response.json(discovery);
    if (url === `${ISSUER}/jwks`) return Response.json({ keys: [jwksKey] });
    if (url === `${ISSUER}/token` && init?.method === "POST") {
      const headers = init.headers as Record<string, string>;
      expect(headers.authorization).toBe(`Basic ${Buffer.from(`${CLIENT_ID}:${CLIENT_SECRET}`).toString("base64")}`);
      const body = new URLSearchParams(String(init.body));
      expect(body.get("grant_type")).toBe("authorization_code");
      expect(body.get("redirect_uri")).toBe(config.oidc!.redirectUri);
      expect(body.get("code_verifier")).toBeTruthy();
      if (!pendingIdToken) return Response.json({ error: "invalid_grant" }, { status: 400 });
      return Response.json({ id_token: pendingIdToken, access_token: "ignored" });
    }
    return Response.json({ message: "Not found" }, { status: 404 });
  };

  let jwksKey: Record<string, unknown>;

  function signIdToken(claims: Record<string, unknown>): string {
    const header = Buffer.from(JSON.stringify({ alg: "RS256", kid: "test-key", typ: "JWT" })).toString("base64url");
    const payload = Buffer.from(JSON.stringify({
      iss: ISSUER, aud: CLIENT_ID, exp: Math.floor(Date.now() / 1000) + 300, ...claims
    })).toString("base64url");
    const signature = createSign("RSA-SHA256").update(`${header}.${payload}`).sign(privateKey).toString("base64url");
    return `${header}.${payload}.${signature}`;
  }

  async function startLogin(): Promise<{ location: URL; cookie: string; pending: { state: string; nonce: string; verifier: string } }> {
    const response = await app.inject({ method: "GET", url: "/api/auth/oidc/login" });
    expect(response.statusCode).toBe(302);
    const setCookie = response.headers["set-cookie"] as string;
    const cookie = setCookie.split(";")[0];
    const value = cookie.slice(cookie.indexOf("=") + 1);
    const pending = JSON.parse(Buffer.from(decodeURIComponent(value), "base64url").toString("utf8")) as {
      state: string; nonce: string; verifier: string;
    };
    return { location: new URL(response.headers.location as string), cookie, pending };
  }

  function finishLogin(cookie: string, state: string) {
    return app.inject({
      method: "GET",
      url: `/api/auth/oidc/callback?code=auth-code&state=${encodeURIComponent(state)}`,
      headers: { cookie }
    });
  }

  function userBySubject(sub: string) {
    return db.prepare("SELECT * FROM users WHERE oidc_sub = ?").get(sub) as
      { id: string; username: string; role: string; can_create_projects: number } | undefined;
  }

  beforeAll(async () => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), "texlite-oidc-test-"));
    config = {
      configPath: path.join(root, "config.json"), siteName: "Test texLite", adminEmail: "admin@example.test",
      updatesEnabled: false, tikzGalleryEnabled: false, tikzGalleryDir: path.join(root, "tikz-gallery"),
      drawioEditorUrl: "https://embed.diagrams.net/?embed=1&proto=json",
      host: "127.0.0.1", port: 3000, dataDir: root, databasePath: path.join(root, "texlite.db"),
      basePath: "/",
      projectsDir: path.join(root, "projects"), clientDir: path.join(root, "client"), sessionDays: 1,
      oidc: {
        enabled: true, issuer: ISSUER, clientId: CLIENT_ID, clientSecret: CLIENT_SECRET,
        redirectUri: "https://texlite.box.test/api/auth/oidc/callback"
      },
      compileTimeoutMs: 30_000, maxCompileJobs: 1, latexmk: "latexmk", defaultEngine: "pdflatex",
      allowedEngines: ["pdflatex", "xelatex", "lualatex"], extraArgs: [], allowProjectLatexmkrc: true,
      maxUploadBytes: 50 * 1024 * 1024, pdfLoadingStrategy: "auto", pdfRangeThresholdBytes: 5 * 1024 * 1024,
      historyMaxVersions: 200, historyMaxStorageBytes: 512 * 1024 * 1024,
      editHistoryMaxStorageBytes: 64 * 1024 * 1024, editHistoryMaxSegments: 100,
      git: "git", gitOperationTimeoutMs: 30_000, githubApiBaseUrl: "https://api.github.com"
    };
    fs.mkdirSync(path.join(config.clientDir, "assets"), { recursive: true });
    fs.writeFileSync(path.join(config.clientDir, "index.html"), "<!doctype html><div id=\"root\"></div>");
    fs.writeFileSync(path.join(config.clientDir, "assets", "app-deadbeef.js"), "export {};\n");
    const pair = generateKeyPairSync("rsa", { modulusLength: 2048 });
    privateKey = pair.privateKey;
    jwksKey = { ...(pair.publicKey.export({ format: "jwk" }) as Record<string, unknown>), kid: "test-key" };
    vi.stubGlobal("fetch", mockFetch);
    db = openDatabase(config);
    app = await buildApp(config, db, { logger: false });
  });

  afterAll(async () => {
    vi.unstubAllGlobals();
    await app?.close();
    db?.close();
    fs.rmSync(root, { recursive: true, force: true });
  });

  it("redirects to the provider authorization endpoint with PKCE parameters", async () => {
    const { location, pending } = await startLogin();
    expect(`${location.origin}${location.pathname}`).toBe(discovery.authorization_endpoint);
    expect(location.searchParams.get("response_type")).toBe("code");
    expect(location.searchParams.get("client_id")).toBe(CLIENT_ID);
    expect(location.searchParams.get("redirect_uri")).toBe(config.oidc!.redirectUri);
    expect(location.searchParams.get("scope")).toContain("openid");
    expect(location.searchParams.get("state")).toBe(pending.state);
    expect(location.searchParams.get("nonce")).toBe(pending.nonce);
    expect(location.searchParams.get("code_challenge")).toBe(pkceChallenge(pending.verifier));
    expect(location.searchParams.get("code_challenge_method")).toBe("S256");
  });

  it("provisions the first OIDC user as an administrator and establishes a session", async () => {
    const { cookie, pending } = await startLogin();
    pendingIdToken = signIdToken({ sub: "sub-admin", nonce: pending.nonce, preferred_username: "Alice Admin", name: "Alice Admin" });
    const response = await finishLogin(cookie, pending.state);
    expect(response.statusCode).toBe(302);
    expect(response.headers.location).toBe("/");
    const cookies = response.headers["set-cookie"];
    expect((Array.isArray(cookies) ? cookies : [cookies]).join("\n")).toContain("texlite_session=");
    const user = userBySubject("sub-admin");
    expect(user?.role).toBe("admin");
    expect(user?.username).toBe("Alice-Admin");
    const sessions = db.prepare("SELECT COUNT(*) AS count FROM sessions WHERE user_id = ?").get(user!.id) as { count: number };
    expect(sessions.count).toBe(1);
  });

  it("reuses the existing account when the same subject logs in again", async () => {
    const before = userBySubject("sub-admin");
    const { cookie, pending } = await startLogin();
    pendingIdToken = signIdToken({ sub: "sub-admin", nonce: pending.nonce, preferred_username: "Renamed" });
    const response = await finishLogin(cookie, pending.state);
    expect(response.statusCode).toBe(302);
    const after = userBySubject("sub-admin");
    expect(after?.id).toBe(before?.id);
    expect(db.prepare("SELECT COUNT(*) AS count FROM users").get() as { count: number }).toEqual({ count: 1 });
  });

  it("rejects a callback whose state does not match the login cookie", async () => {
    const { cookie } = await startLogin();
    const response = await finishLogin(cookie, "forged-state");
    expect(response.statusCode).toBe(400);
  });

  it("rejects an ID token whose nonce does not match the pending login", async () => {
    const { cookie, pending } = await startLogin();
    pendingIdToken = signIdToken({ sub: "sub-nonce", nonce: "wrong-nonce" });
    const response = await finishLogin(cookie, pending.state);
    expect(response.statusCode).toBe(401);
    expect(userBySubject("sub-nonce")).toBeUndefined();
  });

  it("provisions every OIDC user as an admin with project-creation rights", async () => {
    const { cookie, pending } = await startLogin();
    pendingIdToken = signIdToken({ sub: "sub-user", nonce: pending.nonce, preferred_username: "bob", email: "bob@example.test" });
    const response = await finishLogin(cookie, pending.state);
    expect(response.statusCode).toBe(302);
    const user = userBySubject("sub-user");
    expect(user?.role).toBe("admin");
    expect(user?.can_create_projects).toBe(1);
  });

  it("promotes an existing non-admin OIDC account on the next login", async () => {
    const { randomUUID } = await import("node:crypto");
    db.prepare(`INSERT INTO users
      (id, username, display_name, password_hash, role, disabled, must_change_password, can_create_projects, created_at, oidc_sub)
      VALUES (?, 'legacy', 'Legacy User', 'x', 'user', 0, 0, 0, ?, 'sub-legacy')`)
      .run(randomUUID(), new Date().toISOString());
    const { cookie, pending } = await startLogin();
    pendingIdToken = signIdToken({ sub: "sub-legacy", nonce: pending.nonce, preferred_username: "legacy" });
    const response = await finishLogin(cookie, pending.state);
    expect(response.statusCode).toBe(302);
    const user = userBySubject("sub-legacy");
    expect(user?.username).toBe("legacy");
    expect(user?.role).toBe("admin");
    expect(user?.can_create_projects).toBe(1);
  });
});
