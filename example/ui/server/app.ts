// Express app for the sample BFF.
//
//   GET  /auth/login?returnTo=/path   start sign-in (authorization code + PKCE)
//   GET  /auth/callback               authorization response
//   POST /auth/logout                 CSRF-protected; RP-initiated logout
//   POST /auth/backchannel-logout     OIDC back-channel logout (logout+jwt)
//   GET  /bff/session                 who is signed in (claims only, never tokens)
//   GET  /bff/status                  Central IAM discovery status
//   *    /api/*                       forwarded to API_BASE_URL with the access token

import express, { type NextFunction, type Request, type Response } from "express";
import { decodeJwt } from "jose";
import type { Config } from "./config.ts";
import { log } from "./log.ts";
import { OidcClient, OidcError, pkcePair, safeEqual } from "./oidc.ts";
import { randomToken, SessionStore, type Session } from "./sessions.ts";

export const SESSION_COOKIE = "__Host-sample_ui_session";
export const TXN_COOKIE = "__Host-sample_ui_txn";
const REFRESH_SKEW_MS = 30_000;
const MAX_API_BODY = 256 * 1024;

/** Claims shown to the UI. Everything else in the ID token stays server-side. */
const ID_CLAIMS = ["sub", "name", "preferred_username", "email", "tenant_id", "acr", "amr", "auth_time", "sid", "iss", "aud", "iat", "exp"];
const ACCESS_CLAIMS = ["iss", "sub", "aud", "client_id", "tenant_id", "scope", "acr", "auth_time", "sid", "iat", "exp", "jti"];

export interface AppDeps {
  config: Config;
  store?: SessionStore;
  oidc?: OidcClient;
  fetchImpl?: typeof fetch;
}

function pick(source: Record<string, unknown>, keys: string[]): Record<string, unknown> {
  return Object.fromEntries(keys.filter((k) => source[k] !== undefined).map((k) => [k, source[k]]));
}

function parseCookies(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of (header ?? "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

function cookie(name: string, value: string, maxAgeSeconds?: number): string {
  // __Host-: Secure, Path=/, no Domain, so no other host or path can set or read it.
  const parts = [`${name}=${value}`, "Path=/", "Secure", "HttpOnly", "SameSite=Lax"];
  if (maxAgeSeconds !== undefined) parts.push(`Max-Age=${maxAgeSeconds}`);
  return parts.join("; ");
}

/** Only same-origin relative paths: blocks open redirects such as //evil.example or /\evil. */
export function safeReturnTo(value: unknown): string {
  if (typeof value !== "string" || value.length > 512) return "/";
  if (!value.startsWith("/") || value.startsWith("//") || value.includes("\\")) return "/";
  if ([...value].some((c) => c.charCodeAt(0) < 0x20)) return "/";
  return value;
}

function problem(res: Response, status: number, code: string, title: string): void {
  res.status(status).type("application/problem+json").json({ status, code, title });
}

export function createApp({ config, store, oidc, fetchImpl = fetch }: AppDeps): {
  app: express.Express;
  store: SessionStore;
  oidc: OidcClient;
} {
  const sessions = store ?? new SessionStore(config.sessionIdleSeconds, config.sessionAbsoluteSeconds);
  const client = oidc ?? new OidcClient(config, fetchImpl);
  const app = express();
  app.disable("x-powered-by");
  app.set("trust proxy", false);

  app.use((req, res, next) => {
    res.set({
      "Strict-Transport-Security": "max-age=31536000",
      "X-Content-Type-Options": "nosniff",
      // The callback URL carries the authorization code: never leak it via Referer.
      "Referrer-Policy": "no-referrer",
      "X-Frame-Options": "DENY",
      "Cross-Origin-Opener-Policy": "same-origin",
      "Content-Security-Policy": config.production
        ? "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self' " + new URL(config.issuer).origin
        : // Vite dev server: React refresh preamble is inline and HMR uses a websocket.
          "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' wss:; frame-ancestors 'none'; base-uri 'none'; form-action 'self' " + new URL(config.issuer).origin,
    });
    if (req.path.startsWith("/auth/") || req.path.startsWith("/bff/") || req.path.startsWith("/api/")) {
      res.set("Cache-Control", "no-store");
    }
    next();
  });

  const currentSession = (req: Request): Session | null =>
    sessions.get(parseCookies(req.headers.cookie)[SESSION_COOKIE]);

  /** State-changing requests: same Origin, plus the per-session CSRF token. */
  const csrfOk = (req: Request, session: Session, token: unknown): boolean =>
    req.headers.origin === config.appOrigin && typeof token === "string" && safeEqual(token, session.csrfToken);

  // ---- sign-in -------------------------------------------------------------

  app.get("/auth/login", async (req, res) => {
    const returnTo = safeReturnTo(req.query.returnTo);
    const state = randomToken();
    const nonce = randomToken();
    const { verifier, challenge } = pkcePair();
    let url: string;
    try {
      url = await client.authorizationUrl({ state, nonce, codeChallenge: challenge });
    } catch (err) {
      const code = err instanceof OidcError ? err.code : "discovery_unavailable";
      log("warn", "login_unavailable", { code });
      res.redirect(303, `/?login_error=${encodeURIComponent(code)}`);
      return;
    }
    const txnId = sessions.createTransaction({ state, nonce, codeVerifier: verifier, returnTo });
    res.setHeader("Set-Cookie", cookie(TXN_COOKIE, txnId, 600));
    res.redirect(303, url);
  });

  app.get("/auth/callback", async (req, res) => {
    const txn = sessions.takeTransaction(parseCookies(req.headers.cookie)[TXN_COOKIE]);
    const clearTxn = cookie(TXN_COOKIE, "", 0);
    if (!txn) {
      res.setHeader("Set-Cookie", clearTxn);
      res.redirect(303, "/?login_error=login_expired");
      return;
    }
    const query = new URLSearchParams(req.url.split("?")[1] ?? "");
    try {
      const { tokens, claims } = await client.handleCallback(query, txn);
      const old = parseCookies(req.headers.cookie)[SESSION_COOKIE];
      if (old) sessions.destroy(old);
      const session = sessions.create({
        sub: String(claims.sub),
        sid: String(claims.sid),
        idToken: tokens.idToken ?? "",
        idTokenClaims: pick(claims as Record<string, unknown>, ID_CLAIMS),
        accessToken: tokens.accessToken,
        accessTokenExpiresAt: tokens.accessTokenExpiresAt,
        refreshToken: tokens.refreshToken,
        scope: tokens.scope,
      });
      log("info", "login_succeeded", { sub: session.sub });
      res.setHeader("Set-Cookie", [clearTxn, cookie(SESSION_COOKIE, session.id)]);
      res.redirect(303, txn.returnTo);
    } catch (err) {
      const code = err instanceof OidcError ? err.code : "login_failed";
      log("warn", "login_failed", { code });
      res.setHeader("Set-Cookie", clearTxn);
      res.redirect(303, `/?login_error=${encodeURIComponent(code)}`);
    }
  });

  // ---- sign-out ------------------------------------------------------------

  app.post("/auth/logout", express.urlencoded({ extended: false, limit: "4kb" }), async (req, res) => {
    const session = currentSession(req);
    if (!session) {
      res.redirect(303, "/signed-out");
      return;
    }
    if (!csrfOk(req, session, (req.body as Record<string, unknown> | undefined)?.csrf)) {
      problem(res, 403, "CSRF_REJECTED", "The request could not be verified");
      return;
    }
    sessions.destroy(session.id);
    res.setHeader("Set-Cookie", cookie(SESSION_COOKIE, "", 0));
    log("info", "logout", { sub: session.sub });
    const url = await client.endSessionUrl(session.idToken, randomToken()).catch(() => null);
    res.redirect(303, url ?? "/signed-out");
  });

  app.post("/auth/backchannel-logout", express.urlencoded({ extended: false, limit: "16kb" }), async (req, res) => {
    const token = (req.body as Record<string, unknown> | undefined)?.logout_token;
    if (typeof token !== "string") {
      res.status(400).json({ error: "invalid_request" });
      return;
    }
    try {
      const claims = await client.validateLogoutToken(token);
      const ended = sessions.destroyMatching(claims);
      log("info", "backchannel_logout", { ended });
      res.status(200).end();
    } catch (err) {
      log("warn", "backchannel_logout_rejected", { code: err instanceof OidcError ? err.code : "error" });
      res.status(400).json({ error: "invalid_request" });
    }
  });

  // ---- session info for the UI --------------------------------------------

  app.get("/bff/session", (req, res) => {
    const session = currentSession(req);
    if (!session) {
      res.json({ authenticated: false });
      return;
    }
    let accessTokenClaims: Record<string, unknown>;
    try {
      // Decoded for display only. The API, not the client, validates access tokens.
      accessTokenClaims = pick(decodeJwt(session.accessToken) as Record<string, unknown>, ACCESS_CLAIMS);
    } catch {
      accessTokenClaims = {};
    }
    res.json({
      authenticated: true,
      csrfToken: session.csrfToken,
      user: session.idTokenClaims,
      accessToken: {
        claims: accessTokenClaims,
        expiresAt: new Date(session.accessTokenExpiresAt).toISOString(),
        scope: session.scope,
        refreshable: session.refreshToken !== null,
      },
      session: {
        createdAt: new Date(session.createdAt).toISOString(),
        expiresAt: new Date(sessions.expiresAt(session)).toISOString(),
      },
      api: { resource: config.apiResource },
    });
  });

  app.get("/bff/status", async (_req, res) => {
    try {
      const doc = await client.getDiscovery();
      res.json({
        issuer: config.issuer,
        reachable: true,
        clientId: config.clientId,
        redirectUri: client.redirectUri,
        postLogoutRedirectUri: client.postLogoutRedirectUri,
        backchannelLogoutUri: `${config.appOrigin}/auth/backchannel-logout`,
        endpoints: {
          authorization: doc.authorization_endpoint,
          token: doc.token_endpoint,
          jwks: doc.jwks_uri,
          endSession: doc.end_session_endpoint ?? null,
        },
      });
    } catch (err) {
      res.json({ issuer: config.issuer, reachable: false, code: err instanceof OidcError ? err.code : "error" });
    }
  });

  // ---- API proxy -------------------------------------------------------------

  const ensureFreshToken = async (session: Session): Promise<void> => {
    if (session.accessTokenExpiresAt - Date.now() > REFRESH_SKEW_MS) return;
    if (!session.refreshToken) throw new OidcError("session_expired");
    // One refresh at a time per session: Central IAM rotates refresh tokens and
    // treats reuse as replay, revoking the whole family.
    session.refreshing ??= (async () => {
      try {
        const tokens = await client.refresh(session.refreshToken ?? "");
        session.accessToken = tokens.accessToken;
        session.accessTokenExpiresAt = tokens.accessTokenExpiresAt;
        session.refreshToken = tokens.refreshToken;
        if (tokens.scope) session.scope = tokens.scope;
      } finally {
        session.refreshing = null;
      }
    })();
    await session.refreshing;
  };

  const apiBase = new URL(`${config.apiBaseUrl}/`);
  app.use("/api", express.raw({ type: () => true, limit: MAX_API_BODY }), async (req, res) => {
    const session = currentSession(req);
    if (!session) {
      problem(res, 401, "SESSION_REQUIRED", "Sign in to call the API");
      return;
    }
    const safeMethod = req.method === "GET" || req.method === "HEAD";
    if (!safeMethod && !csrfOk(req, session, req.headers["x-csrf-token"])) {
      problem(res, 403, "CSRF_REJECTED", "The request could not be verified");
      return;
    }
    // Resolve against the base and refuse anything that escapes it (../, absolute URLs).
    const target = new URL(req.url.replace(/^\/+/, ""), apiBase);
    if (target.origin !== apiBase.origin || !target.pathname.startsWith(apiBase.pathname)) {
      problem(res, 400, "INVALID_PATH", "Invalid API path");
      return;
    }
    try {
      await ensureFreshToken(session);
    } catch (err) {
      sessions.destroy(session.id);
      log("warn", "refresh_failed", { code: err instanceof OidcError ? err.code : "error" });
      res.setHeader("Set-Cookie", cookie(SESSION_COOKIE, "", 0));
      problem(res, 401, "SESSION_EXPIRED", "Your session has ended; sign in again");
      return;
    }
    const headers: Record<string, string> = {
      authorization: `Bearer ${session.accessToken}`,
      accept: "application/json",
    };
    const contentType = req.headers["content-type"];
    if (!safeMethod && typeof contentType === "string") headers["content-type"] = contentType;
    for (const name of ["if-match", "if-none-match"]) {
      const value = req.headers[name];
      if (typeof value === "string") headers[name] = value;
    }
    let upstream: globalThis.Response;
    try {
      upstream = await fetchImpl(target, {
        method: req.method,
        headers,
        ...(safeMethod || !Buffer.isBuffer(req.body) || req.body.length === 0 ? {} : { body: new Uint8Array(req.body) }),
        signal: AbortSignal.timeout(15_000),
        redirect: "manual",
      });
    } catch {
      problem(res, 502, "API_UNAVAILABLE", "The API could not be reached");
      return;
    }
    const text = await upstream.text();
    res.status(upstream.status);
    for (const name of ["content-type", "etag", "www-authenticate"]) {
      const value = upstream.headers.get(name);
      if (value) res.setHeader(name, value);
    }
    res.send(text.slice(0, 1024 * 1024));
  });

  // Express recognises error handlers by their four parameters.
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    const status = typeof err === "object" && err !== null && "status" in err && err.status === 413 ? 413 : 500;
    log("error", "unhandled_error", { status, kind: err instanceof Error ? err.name : "unknown" });
    if (!res.headersSent) problem(res, status, status === 413 ? "PAYLOAD_TOO_LARGE" : "INTERNAL_ERROR", "Request failed");
  });

  return { app, store: sessions, oidc: client };
}
