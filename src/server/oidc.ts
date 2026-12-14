import { createHash, createPublicKey, createVerify, randomBytes } from "node:crypto";
import type { OidcConfig } from "./config.js";

export interface OidcDiscovery {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
}

export interface OidcClaims {
  sub: string;
  preferred_username?: string;
  name?: string;
  email?: string;
  groups?: string[];
}

interface OidcTokenResponse {
  id_token?: string;
  access_token?: string;
}

const discoveryCache = new Map<string, Promise<OidcDiscovery>>();
const jwksCache = new Map<string, Promise<unknown[]>>();
const CLOCK_SKEW_SECONDS = 120;

export function randomToken(): string {
  return randomBytes(32).toString("base64url");
}

export function pkceChallenge(verifier: string): string {
  return createHash("sha256").update(verifier).digest("base64url");
}

/** Fetch and cache the provider metadata from `${issuer}/.well-known/openid-configuration`. */
export function discoverOidc(oidc: OidcConfig, fetchImpl: typeof fetch = fetch): Promise<OidcDiscovery> {
  const cached = discoveryCache.get(oidc.issuer);
  if (cached) return cached;
  const pending = (async (): Promise<OidcDiscovery> => {
    const response = await fetchImpl(`${oidc.issuer}/.well-known/openid-configuration`);
    if (!response.ok) throw new Error(`OIDC discovery failed with status ${response.status}`);
    const metadata = await response.json() as Partial<OidcDiscovery>;
    if (!metadata.issuer || !metadata.authorization_endpoint || !metadata.token_endpoint || !metadata.jwks_uri) {
      throw new Error("OIDC discovery document is missing required endpoints");
    }
    return metadata as OidcDiscovery;
  })();
  discoveryCache.set(oidc.issuer, pending);
  pending.catch(() => discoveryCache.delete(oidc.issuer));
  return pending;
}

export function buildAuthorizationUrl(
  discovery: OidcDiscovery,
  oidc: OidcConfig,
  parameters: { state: string; nonce: string; codeChallenge: string }
): string {
  const url = new URL(discovery.authorization_endpoint);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", oidc.clientId);
  url.searchParams.set("redirect_uri", oidc.redirectUri);
  url.searchParams.set("scope", "openid email profile groups");
  url.searchParams.set("state", parameters.state);
  url.searchParams.set("nonce", parameters.nonce);
  url.searchParams.set("code_challenge", parameters.codeChallenge);
  url.searchParams.set("code_challenge_method", "S256");
  return url.toString();
}

/** Exchange an authorization code at the token endpoint using client_secret_basic + PKCE. */
export async function exchangeAuthorizationCode(
  discovery: OidcDiscovery,
  oidc: OidcConfig,
  parameters: { code: string; verifier: string },
  fetchImpl: typeof fetch = fetch
): Promise<OidcTokenResponse> {
  const body = new URLSearchParams({
    grant_type: "authorization_code",
    code: parameters.code,
    redirect_uri: oidc.redirectUri,
    code_verifier: parameters.verifier
  });
  const response = await fetchImpl(discovery.token_endpoint, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      authorization: `Basic ${Buffer.from(`${oidc.clientId}:${oidc.clientSecret}`).toString("base64")}`
    },
    body
  });
  if (!response.ok) {
    const detail = (await response.text()).slice(0, 200);
    throw new Error(`OIDC token exchange failed with status ${response.status}: ${detail}`);
  }
  const tokens = await response.json() as OidcTokenResponse;
  if (!tokens.id_token) throw new Error("OIDC token response did not include an id_token");
  return tokens;
}

function fetchJwks(discovery: OidcDiscovery, fetchImpl: typeof fetch): Promise<unknown[]> {
  const cached = jwksCache.get(discovery.jwks_uri);
  if (cached) return cached;
  const pending = (async (): Promise<unknown[]> => {
    const response = await fetchImpl(discovery.jwks_uri);
    if (!response.ok) throw new Error(`OIDC JWKS fetch failed with status ${response.status}`);
    const jwks = await response.json() as { keys?: unknown[] };
    if (!Array.isArray(jwks.keys) || jwks.keys.length === 0) throw new Error("OIDC JWKS document has no keys");
    return jwks.keys;
  })();
  jwksCache.set(discovery.jwks_uri, pending);
  pending.catch(() => jwksCache.delete(discovery.jwks_uri));
  return pending;
}

function decodeSegment(segment: string): Record<string, unknown> {
  return JSON.parse(Buffer.from(segment, "base64url").toString("utf8")) as Record<string, unknown>;
}

/**
 * Verify an ID token's RS256 signature against the provider JWKS and validate
 * the iss/aud/exp/nonce claims. Returns the token claims on success.
 */
export async function verifyIdToken(
  idToken: string,
  discovery: OidcDiscovery,
  oidc: OidcConfig,
  nonce: string,
  fetchImpl: typeof fetch = fetch
): Promise<OidcClaims> {
  const segments = idToken.split(".");
  if (segments.length !== 3) throw new Error("ID token is not a JWS compact serialization");
  const [encodedHeader, encodedPayload, encodedSignature] = segments;
  const header = decodeSegment(encodedHeader);
  if (header.alg !== "RS256") throw new Error(`Unsupported ID token algorithm ${String(header.alg)}`);
  const keys = await fetchJwks(discovery, fetchImpl);
  const jwk = keys.find((key) => {
    const candidate = key as { kty?: string; kid?: string };
    return candidate.kty === "RSA" && (header.kid === undefined || candidate.kid === header.kid);
  });
  if (!jwk) throw new Error("No matching RSA key found in the OIDC JWKS");
  const publicKey = createPublicKey({ key: jwk as import("node:crypto").JsonWebKey, format: "jwk" });
  const valid = createVerify("RSA-SHA256")
    .update(`${encodedHeader}.${encodedPayload}`)
    .verify(publicKey, Buffer.from(encodedSignature, "base64url"));
  if (!valid) throw new Error("ID token signature verification failed");

  const payload = decodeSegment(encodedPayload);
  if (payload.iss !== discovery.issuer) throw new Error(`ID token issuer mismatch: ${String(payload.iss)}`);
  const audiences = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!audiences.includes(oidc.clientId)) throw new Error("ID token audience does not include this client");
  const expiresAt = typeof payload.exp === "number" ? payload.exp : 0;
  if (expiresAt + CLOCK_SKEW_SECONDS < Date.now() / 1000) throw new Error("ID token has expired");
  if (payload.nonce !== nonce) throw new Error("ID token nonce mismatch");
  if (typeof payload.sub !== "string" || !payload.sub) throw new Error("ID token is missing a subject");
  return payload as unknown as OidcClaims;
}
