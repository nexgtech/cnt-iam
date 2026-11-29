// A LOCAL-ONLY stand-in for Central IAM's OIDC endpoints, so the sample UI can
// be exercised end to end before /iam/authorize and /iam/token exist. It follows
// the Central IAM rules the BFF depends on (ADR-016/024/025/032): exact
// redirect-URI match, PKCE S256, state + nonce + resource required, single-use
// 60-second codes, private_key_jwt with aud = issuer and jti replay check,
// RS256 `at+jwt` access tokens with one audience, RFC 9207 `iss`, refresh-token
// rotation with replay revoking the family, RP-initiated and back-channel logout.
//
// It is not Central IAM and must never be deployed.

import { createHash, randomBytes, randomUUID } from "node:crypto";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import express from "express";
import {
  calculateJwkThumbprint,
  exportJWK,
  generateKeyPair,
  importJWK,
  jwtVerify,
  SignJWT,
  type CryptoKey,
  type JWK,
  type JWTPayload,
} from "jose";

export interface MockClient {
  clientId: string;
  redirectUris: string[];
  postLogoutRedirectUris: string[];
  backchannelLogoutUri: string | null;
  jwks: { keys: JWK[] };
}

export interface MockUser {
  sub: string;
  name: string;
  email: string;
  acr: "mfa" | "pwd";
}

export interface MockOptions {
  port?: number;
  host?: string;
  client: MockClient;
  resource: string;
  resourceScopes: string[];
  accessTokenSeconds?: number;
}

/** Test hooks to produce bad responses the BFF must reject. */
export interface Tamper {
  idTokenNonce?: string;
  idTokenAudience?: string;
  responseIss?: string;
  idTokenExpired?: boolean;
}

export const TENANT_ID = "7d2c5a1e-4b8f-4f5e-9a3c-1f0e6d7b8a90";
export const USERS: MockUser[] = [
  { sub: "0b6f3c2a-8d4e-4a71-9e15-6c2d8f4b1a07", name: "Alice Admin", email: "alice@example.test", acr: "mfa" },
  { sub: "5e9a7d1c-2f3b-4c86-b0d4-8a1e6f2c9b35", name: "Bob User", email: "bob@example.test", acr: "pwd" },
];

interface PendingAuthorization {
  redirectUri: string;
  state: string;
  nonce: string;
  codeChallenge: string;
  scope: string;
  resource: string;
  expiresAt: number;
}
interface IssuedCode extends PendingAuthorization {
  user: MockUser;
  sid: string;
  authTime: number;
}
interface RefreshRecord {
  family: string;
  user: MockUser;
  sid: string;
  authTime: number;
  scope: string;
  resource: string;
  active: boolean;
}

export interface MockIam {
  issuer: string;
  apiBaseUrl: string;
  tamper: Tamper;
  /** Active SSO sessions by sid. */
  sessions: Map<string, { user: MockUser; clientId: string }>;
  signLogoutToken(claims: JWTPayload, typ?: string): Promise<string>;
  sendBackchannelLogout(sid: string): Promise<number>;
  close(): Promise<void>;
}

const b64url = (n = 32): string => randomBytes(n).toString("base64url");
const esc = (s: string): string =>
  s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c] ?? c);
const ACR = (level: string): string => `urn:central-iam:assurance:${level}`;

function page(title: string, body: string): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${esc(title)}</title>
<style>body{font:15px system-ui,sans-serif;max-width:520px;margin:60px auto;color:#1f2933}
.card{border:1px solid #d9e2ec;border-radius:10px;padding:24px}h1{font-size:20px}
.banner{background:#fff4e5;border:1px solid #f0b429;padding:8px 12px;border-radius:6px;font-size:13px}
button{background:#1d4ed8;color:#fff;border:0;border-radius:6px;padding:10px 16px;font-size:15px;cursor:pointer}
label{display:block;margin:8px 0}table{border-collapse:collapse;width:100%}td{padding:6px;border-bottom:1px solid #eee}</style>
</head><body><p class="banner">Mock Central IAM: local development only</p><div class="card">${body}</div></body></html>`;
}

export async function startMockIam(options: MockOptions): Promise<MockIam> {
  if (process.env.NODE_ENV === "production") throw new Error("The mock Central IAM refuses to run in production");
  const server: Server = createServer();
  await new Promise<void>((ok) => server.listen(options.port ?? 0, options.host ?? "127.0.0.1", ok));
  const port = (server.address() as AddressInfo).port;
  const origin = `http://127.0.0.1:${port}`;
  const issuer = `${origin}/mock-iam`;
  const apiBaseUrl = `${origin}/mock-api`;
  const accessSeconds = options.accessTokenSeconds ?? 300;

  const { publicKey, privateKey } = await generateKeyPair("RS256", { modulusLength: 2048 });
  const publicJwk = await exportJWK(publicKey);
  const kid = await calculateJwkThumbprint(publicJwk);
  const jwks = { keys: [{ ...publicJwk, kid, alg: "RS256", use: "sig" }] };
  const sign = (claims: JWTPayload, typ: string): Promise<string> =>
    new SignJWT(claims).setProtectedHeader({ alg: "RS256", kid, typ }).sign(privateKey);

  const tamper: Tamper = {};
  const pending = new Map<string, PendingAuthorization>();
  const codes = new Map<string, IssuedCode>();
  const refreshTokens = new Map<string, RefreshRecord>();
  const seenAssertionJtis = new Set<string>();
  const sessions = new Map<string, { user: MockUser; clientId: string }>();
  const client = options.client;
  const clientKeys = new Map<string, CryptoKey>();
  for (const jwk of client.jwks.keys) {
    if (jwk.kid) clientKeys.set(jwk.kid, (await importJWK(jwk, "RS256")) as CryptoKey);
  }

  const app = express();
  app.disable("x-powered-by");
  app.use(express.urlencoded({ extended: false, limit: "16kb" }));
  app.use((_req, res, next) => {
    res.set({ "Cache-Control": "no-store", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer" });
    next();
  });

  app.get("/mock-iam/.well-known/openid-configuration", (_req, res) => {
    res.json({
      issuer,
      authorization_endpoint: `${issuer}/authorize`,
      token_endpoint: `${issuer}/token`,
      jwks_uri: `${issuer}/jwks`,
      end_session_endpoint: `${issuer}/logout`,
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token", "client_credentials"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["private_key_jwt"],
      token_endpoint_auth_signing_alg_values_supported: ["RS256"],
      id_token_signing_alg_values_supported: ["RS256"],
      authorization_response_iss_parameter_supported: true,
      backchannel_logout_supported: true,
      backchannel_logout_session_supported: true,
      scopes_supported: ["openid", "profile", "email", ...options.resourceScopes],
    });
  });
  app.get("/mock-iam/jwks", (_req, res) => res.json(jwks));

  // ---- authorization endpoint ------------------------------------------------
  app.get("/mock-iam/authorize", (req, res) => {
    const q = req.query as Record<string, string | undefined>;
    // Errors before client and redirect validation never redirect (ADR-024).
    if (q.client_id !== client.clientId || !q.redirect_uri || !client.redirectUris.includes(q.redirect_uri)) {
      res.status(400).send(page("Invalid request", "<h1>Invalid client or redirect URI</h1>"));
      return;
    }
    const fail = (error: string): void => {
      const url = new URL(q.redirect_uri as string);
      url.search = new URLSearchParams({ error, ...(q.state ? { state: q.state } : {}), iss: issuer }).toString();
      res.redirect(303, url.toString());
    };
    const scopes = (q.scope ?? "").split(" ");
    if (q.response_type !== "code") return fail("unsupported_response_type");
    if (!q.state || !q.nonce || !scopes.includes("openid")) return fail("invalid_request");
    if (q.code_challenge_method !== "S256" || !q.code_challenge || !/^[A-Za-z0-9_-]{43}$/.test(q.code_challenge)) return fail("invalid_request");
    if (scopes.includes("offline_access")) return fail("invalid_scope");
    if (q.resource !== options.resource) return fail("invalid_target");
    const allowed = new Set(["openid", "profile", "email", ...options.resourceScopes]);
    if (!scopes.every((s) => allowed.has(s))) return fail("invalid_scope");

    const txn = b64url();
    pending.set(txn, {
      redirectUri: q.redirect_uri, state: q.state, nonce: q.nonce, codeChallenge: q.code_challenge,
      scope: scopes.join(" "), resource: q.resource, expiresAt: Date.now() + 10 * 60_000,
    });
    const options_ = USERS.map((u, i) =>
      `<label><input type="radio" name="user" value="${esc(u.sub)}" ${i === 0 ? "checked" : ""}> ${esc(u.name)} &lt;${esc(u.email)}&gt; (assurance: ${u.acr})</label>`).join("");
    res.send(page("Sign in", `<h1>Sign in to ${esc(client.clientId)}</h1>
      <p>Choose a test user. Requested scopes: <code>${esc(scopes.join(" "))}</code></p>
      <form method="post" action="${esc(issuer)}/authorize/approve"><input type="hidden" name="txn" value="${esc(txn)}">
      ${options_}<p><button type="submit">Sign in</button></p></form>`));
  });

  app.post("/mock-iam/authorize/approve", (req, res) => {
    const body = req.body as Record<string, string | undefined>;
    const auth = body.txn ? pending.get(body.txn) : undefined;
    if (body.txn) pending.delete(body.txn);
    const user = USERS.find((u) => u.sub === body.user);
    if (!auth || auth.expiresAt < Date.now() || !user) {
      res.status(400).send(page("Expired", "<h1>This sign-in request has expired</h1>"));
      return;
    }
    const sid = randomUUID();
    sessions.set(sid, { user, clientId: client.clientId });
    const code = b64url();
    codes.set(code, { ...auth, user, sid, authTime: Math.floor(Date.now() / 1000), expiresAt: Date.now() + 60_000 });
    const url = new URL(auth.redirectUri);
    url.search = new URLSearchParams({ code, state: auth.state, iss: tamper.responseIss ?? issuer }).toString();
    res.redirect(303, url.toString());
  });

  // ---- token endpoint ----------------------------------------------------------
  const tokenError = (res: express.Response, status: number, error: string): void => {
    res.status(status).json({ error });
  };

  const authenticateClient = async (body: Record<string, string | undefined>): Promise<boolean> => {
    if (body.client_assertion_type !== "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" || !body.client_assertion) return false;
    try {
      const { payload } = await jwtVerify(
        body.client_assertion,
        async (header) => {
          const key = header.kid ? clientKeys.get(header.kid) : undefined;
          if (!key) throw new Error("unknown kid");
          return key;
        },
        { issuer: client.clientId, subject: client.clientId, audience: issuer, algorithms: ["RS256", "PS256"], requiredClaims: ["jti", "exp", "iat"] },
      );
      // aud must be exactly the issuer string, not an array containing it (ADR-025).
      if (payload.aud !== issuer) return false;
      if ((payload.exp ?? 0) - (payload.iat ?? 0) > 300) return false;
      if (seenAssertionJtis.has(String(payload.jti))) return false;
      seenAssertionJtis.add(String(payload.jti));
      return body.client_id === undefined || body.client_id === client.clientId;
    } catch {
      return false;
    }
  };

  const issueTokens = async (rec: { user: MockUser; sid: string; authTime: number; scope: string; resource: string; nonce?: string }, family: string) => {
    const now = Math.floor(Date.now() / 1000);
    const apiScopes = rec.scope.split(" ").filter((s) => options.resourceScopes.includes(s)).join(" ");
    const accessToken = await sign({
      iss: issuer, sub: rec.user.sub, aud: rec.resource, client_id: client.clientId, tenant_id: TENANT_ID,
      scope: apiScopes, iat: now, exp: now + accessSeconds, jti: randomUUID(),
      auth_time: rec.authTime, acr: ACR(rec.user.acr), sid: rec.sid,
    }, "at+jwt");
    const refreshToken = b64url();
    refreshTokens.set(refreshToken, { family, user: rec.user, sid: rec.sid, authTime: rec.authTime, scope: rec.scope, resource: rec.resource, active: true });
    const result: Record<string, unknown> = {
      access_token: accessToken, token_type: "Bearer", expires_in: accessSeconds, refresh_token: refreshToken, scope: rec.scope,
    };
    if (rec.nonce !== undefined) {
      const scopes = rec.scope.split(" ");
      const exp = tamper.idTokenExpired ? now - 600 : now + 300;
      result.id_token = await sign({
        iss: issuer, sub: rec.user.sub, aud: tamper.idTokenAudience ?? client.clientId, iat: tamper.idTokenExpired ? now - 900 : now, exp,
        auth_time: rec.authTime, nonce: tamper.idTokenNonce ?? rec.nonce, acr: ACR(rec.user.acr), sid: rec.sid, tenant_id: TENANT_ID,
        ...(scopes.includes("profile") ? { name: rec.user.name, preferred_username: rec.user.email } : {}),
        ...(scopes.includes("email") ? { email: rec.user.email } : {}),
      }, "JWT");
    }
    return result;
  };

  app.post("/mock-iam/token", async (req, res) => {
    const body = req.body as Record<string, string | undefined>;
    if (!(await authenticateClient(body))) return tokenError(res, 401, "invalid_client");

    if (body.grant_type === "authorization_code") {
      const rec = body.code ? codes.get(body.code) : undefined;
      if (body.code) codes.delete(body.code); // single use, even on failure
      if (!rec || rec.expiresAt < Date.now()) return tokenError(res, 400, "invalid_grant");
      if (body.redirect_uri !== rec.redirectUri) return tokenError(res, 400, "invalid_grant");
      const challenge = createHash("sha256").update(body.code_verifier ?? "").digest("base64url");
      if (challenge !== rec.codeChallenge) return tokenError(res, 400, "invalid_grant");
      if (body.resource !== undefined && body.resource !== rec.resource) return tokenError(res, 400, "invalid_target");
      res.json(await issueTokens({ ...rec }, randomUUID()));
      return;
    }

    if (body.grant_type === "refresh_token") {
      const rec = body.refresh_token ? refreshTokens.get(body.refresh_token) : undefined;
      if (!rec) return tokenError(res, 400, "invalid_grant");
      if (!rec.active) {
        // Replay of a rotated token: revoke the whole family (RFC 9700 §4.14).
        for (const r of refreshTokens.values()) if (r.family === rec.family) r.active = false;
        return tokenError(res, 400, "invalid_grant");
      }
      if (!sessions.has(rec.sid)) return tokenError(res, 400, "invalid_grant");
      if (body.resource !== undefined && body.resource !== rec.resource) return tokenError(res, 400, "invalid_target");
      rec.active = false;
      res.json(await issueTokens({ user: rec.user, sid: rec.sid, authTime: rec.authTime, scope: rec.scope, resource: rec.resource }, rec.family));
      return;
    }
    tokenError(res, 400, "unsupported_grant_type");
  });

  // ---- logout --------------------------------------------------------------------
  app.get("/mock-iam/logout", async (req, res) => {
    const q = req.query as Record<string, string | undefined>;
    if (q.id_token_hint) {
      try {
        const { payload } = await jwtVerify(q.id_token_hint, publicKey, { issuer, audience: client.clientId, clockTolerance: 3600 * 24 });
        if (typeof payload.sid === "string") sessions.delete(payload.sid);
      } catch {
        // An invalid hint just means no session is ended here.
      }
    }
    if (q.post_logout_redirect_uri && client.postLogoutRedirectUris.includes(q.post_logout_redirect_uri)) {
      const url = new URL(q.post_logout_redirect_uri);
      if (q.state) url.searchParams.set("state", q.state);
      res.redirect(303, url.toString());
      return;
    }
    res.send(page("Signed out", "<h1>You have signed out of Central IAM</h1>"));
  });

  const sendBackchannelLogout = async (sid: string): Promise<number> => {
    const s = sessions.get(sid);
    if (!s || !client.backchannelLogoutUri) return 0;
    sessions.delete(sid);
    const now = Math.floor(Date.now() / 1000);
    const token = await sign({
      iss: issuer, aud: client.clientId, iat: now, exp: now + 120, jti: randomUUID(), sid, sub: s.user.sub,
      events: { "http://schemas.openid.net/event/backchannel-logout": {} },
    }, "logout+jwt");
    const res = await fetch(client.backchannelLogoutUri, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ logout_token: token }),
      signal: AbortSignal.timeout(5000),
    });
    return res.status;
  };

  app.get("/mock-iam/admin", (_req, res) => {
    const rows = [...sessions].map(([sid, s]) =>
      `<tr><td>${esc(s.user.name)}</td><td><code>${esc(sid.slice(0, 8))}…</code></td><td>
       <form method="post" action="${esc(issuer)}/admin/revoke"><input type="hidden" name="sid" value="${esc(sid)}">
       <button type="submit">Revoke (back-channel logout)</button></form></td></tr>`).join("");
    res.send(page("Sessions", `<h1>Active SSO sessions</h1><p>Revoking sends a back-channel logout token to the app.</p>
      <table>${rows || "<tr><td>No active sessions</td></tr>"}</table>`));
  });
  app.post("/mock-iam/admin/revoke", async (req, res) => {
    const sid = (req.body as Record<string, string | undefined>).sid ?? "";
    let status: string;
    try {
      status = String(await sendBackchannelLogout(sid));
    } catch {
      status = "delivery failed (is the app running, and NODE_EXTRA_CA_CERTS set?)";
    }
    res.send(page("Revoked", `<h1>Session revoked</h1><p>App response: ${esc(status)}</p><p><a href="${esc(issuer)}/admin">Back</a></p>`));
  });

  // ---- a sample resource server (validates like a real API must) -----------------
  const requireToken = (scope?: string): express.RequestHandler => async (req, res, next) => {
    const auth = req.headers.authorization ?? "";
    if (!auth.startsWith("Bearer ")) {
      res.status(401).set("WWW-Authenticate", 'Bearer realm="mock-api"').json({ code: "AUTHENTICATION_REQUIRED" });
      return;
    }
    try {
      const { payload } = await jwtVerify(auth.slice(7), publicKey, {
        issuer, audience: options.resource, algorithms: ["RS256"], typ: "at+jwt", requiredClaims: ["client_id", "tenant_id", "scope", "jti"],
      });
      if (scope && !String(payload.scope).split(" ").includes(scope)) {
        res.status(403).set("WWW-Authenticate", `Bearer error="insufficient_scope", scope="${scope}"`).json({ code: "INSUFFICIENT_SCOPE" });
        return;
      }
      res.locals.claims = payload;
      next();
    } catch {
      res.status(401).set("WWW-Authenticate", 'Bearer error="invalid_token"').json({ code: "INVALID_TOKEN" });
    }
  };
  app.get("/mock-api/v1/whoami", requireToken(), (_req, res) => {
    const c = res.locals.claims as JWTPayload;
    res.json({ sub: c.sub, tenant_id: c.tenant_id, client_id: c.client_id, scope: c.scope, acr: c.acr, aud: c.aud });
  });
  app.get("/mock-api/v1/orders", requireToken("orders.read"), (_req, res) => {
    res.json({ items: [{ id: "ord-1001", status: "OPEN", total: 120.5 }, { id: "ord-1002", status: "SHIPPED", total: 49.99 }] });
  });
  app.post("/mock-api/v1/orders", requireToken("orders.write"), express.json({ limit: "8kb" }), (req, res) => {
    res.status(201).json({ id: `ord-${Math.floor(Math.random() * 9000) + 1000}`, status: "OPEN", received: req.body as unknown });
  });

  server.on("request", app);
  return {
    issuer,
    apiBaseUrl,
    tamper,
    sessions,
    signLogoutToken: (claims, typ = "logout+jwt") => sign(claims, typ),
    sendBackchannelLogout,
    close: () => new Promise<void>((ok) => { server.closeAllConnections(); server.close(() => ok()); }),
  };
}
