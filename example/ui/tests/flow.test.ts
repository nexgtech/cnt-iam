// End-to-end tests: the BFF against the mock Central IAM, both on loopback ports.
// The "browser" is simulated with fetch and manual cookie and redirect handling.

import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { exportJWK, generateKeyPair, calculateJwkThumbprint } from "jose";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { createApp, safeReturnTo, SESSION_COOKIE, TXN_COOKIE } from "../server/app.ts";
import type { Config } from "../server/config.ts";
import { BACKCHANNEL_LOGOUT_EVENT } from "../server/oidc.ts";
import type { SessionStore } from "../server/sessions.ts";
import { startMockIam, USERS, type MockIam } from "../mock/mockIam.ts";

process.env.SAMPLE_UI_SILENT = "1";

const APP_ORIGIN = "https://localhost:3443";
const CLIENT_ID = "sample-ui-test";
const RESOURCE = "https://api.sample.local";

let mock: MockIam;
let bff: Server;
let bffUrl: string;
let store: SessionStore;

beforeAll(async () => {
  const { publicKey, privateKey } = await generateKeyPair("RS256", { extractable: true });
  const pub = await exportJWK(publicKey);
  const kid = await calculateJwkThumbprint(pub);
  mock = await startMockIam({
    client: {
      clientId: CLIENT_ID,
      redirectUris: [`${APP_ORIGIN}/auth/callback`],
      postLogoutRedirectUris: [`${APP_ORIGIN}/signed-out`],
      backchannelLogoutUri: null,
      jwks: { keys: [{ ...pub, kid, alg: "RS256" }] },
    },
    resource: RESOURCE,
    resourceScopes: ["orders.read", "orders.write"],
  });
  const config: Config = {
    appOrigin: APP_ORIGIN,
    port: 0,
    issuer: mock.issuer,
    clientId: CLIENT_ID,
    clientPrivateJwk: { ...(await exportJWK(privateKey)), kid },
    apiResource: RESOURCE,
    apiBaseUrl: mock.apiBaseUrl,
    scopes: "openid profile email orders.read",
    sessionIdleSeconds: 1800,
    sessionAbsoluteSeconds: 8 * 3600,
    tls: null,
    production: false,
  };
  const created = createApp({ config });
  store = created.store;
  bff = createServer(created.app);
  await new Promise<void>((ok) => bff.listen(0, "127.0.0.1", ok));
  bffUrl = `http://127.0.0.1:${(bff.address() as AddressInfo).port}`;
});

afterAll(async () => {
  bff.closeAllConnections();
  await new Promise<void>((ok) => bff.close(() => ok()));
  await mock.close();
});

beforeEach(() => {
  delete mock.tamper.idTokenNonce;
  delete mock.tamper.idTokenAudience;
  delete mock.tamper.responseIss;
  delete mock.tamper.idTokenExpired;
});
afterEach(() => mock.sessions.clear());

/** A minimal browser: a cookie jar for the BFF origin, no automatic redirects. */
class Browser {
  jar = new Map<string, string>();

  async get(url: string, init: RequestInit = {}): Promise<Response> {
    const target = url.startsWith(APP_ORIGIN) ? bffUrl + url.slice(APP_ORIGIN.length) : url;
    const headers = new Headers(init.headers);
    if (target.startsWith(bffUrl) && this.jar.size > 0) {
      headers.set("cookie", [...this.jar].map(([k, v]) => `${k}=${v}`).join("; "));
    }
    const res = await fetch(target, { ...init, headers, redirect: "manual" });
    if (target.startsWith(bffUrl)) {
      for (const c of res.headers.getSetCookie()) {
        const [pair, ...attrs] = c.split("; ");
        const [name, value] = (pair ?? "").split("=") as [string, string];
        expect(attrs).toEqual(expect.arrayContaining(["Path=/", "Secure", "HttpOnly", "SameSite=Lax"]));
        if (attrs.includes("Max-Age=0")) this.jar.delete(name);
        else this.jar.set(name, value);
      }
    }
    return res;
  }

  post(url: string, form: Record<string, string>, headers: Record<string, string> = {}): Promise<Response> {
    return this.get(url, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", ...headers },
      body: new URLSearchParams(form),
    });
  }

  /** Start login and return the URL the mock IAM redirects back to (the callback). */
  async authorize(user = USERS[0]!, returnTo = "/"): Promise<URL> {
    const login = await this.get(`${bffUrl}/auth/login?returnTo=${encodeURIComponent(returnTo)}`);
    expect(login.status).toBe(303);
    const authorizeUrl = new URL(login.headers.get("location") ?? "");
    const form = await (await fetch(authorizeUrl)).text();
    const txn = /name="txn" value="([^"]+)"/.exec(form)?.[1] ?? "";
    const approve = await fetch(`${mock.issuer}/authorize/approve`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ txn, user: user.sub }),
      redirect: "manual",
    });
    return new URL(approve.headers.get("location") ?? "");
  }

  async signIn(user = USERS[0]!, returnTo = "/"): Promise<Response> {
    const callback = await this.authorize(user, returnTo);
    return this.get(callback.toString());
  }

  async session(): Promise<Record<string, unknown>> {
    return (await (await this.get(`${bffUrl}/bff/session`)).json()) as Record<string, unknown>;
  }
}

describe("sign-in", () => {
  it("builds a PKCE S256 authorization request with state, nonce and resource", async () => {
    const res = await new Browser().get(`${bffUrl}/auth/login`);
    const url = new URL(res.headers.get("location") ?? "");
    expect(url.origin + url.pathname).toBe(`${mock.issuer}/authorize`);
    const p = url.searchParams;
    expect(p.get("response_type")).toBe("code");
    expect(p.get("client_id")).toBe(CLIENT_ID);
    expect(p.get("redirect_uri")).toBe(`${APP_ORIGIN}/auth/callback`);
    expect(p.get("code_challenge_method")).toBe("S256");
    expect(p.get("code_challenge")).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(p.get("state")).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(p.get("nonce")).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(p.get("resource")).toBe(RESOURCE);
    expect(p.get("scope")).not.toContain("offline_access");
    expect(res.headers.get("cache-control")).toBe("no-store");
  });

  it("completes the flow, keeps tokens server-side and returns to returnTo", async () => {
    const browser = new Browser();
    const res = await browser.signIn(USERS[0], "/reports?x=1");
    expect(res.status).toBe(303);
    expect(res.headers.get("location")).toBe("/reports?x=1");
    expect(browser.jar.has(SESSION_COOKIE)).toBe(true);
    expect(browser.jar.has(TXN_COOKIE)).toBe(false);

    const raw = JSON.stringify(await browser.session());
    const s = JSON.parse(raw) as { authenticated: boolean; user: Record<string, unknown>; accessToken: { claims: Record<string, unknown>; scope: string } };
    expect(s.authenticated).toBe(true);
    expect(s.user.sub).toBe(USERS[0]!.sub);
    expect(s.user.name).toBe(USERS[0]!.name);
    expect(s.accessToken.claims.aud).toBe(RESOURCE);
    expect(s.accessToken.claims.scope).toBe("orders.read");
    // No raw token of any kind reaches the browser.
    expect(raw).not.toMatch(/eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\./);
    expect(raw).not.toContain("refresh_token");
    expect(raw).not.toContain("nonce");
  });

  it("issues a new session ID on every login (no fixation)", async () => {
    const browser = new Browser();
    await browser.signIn();
    const first = browser.jar.get(SESSION_COOKIE);
    await browser.signIn(USERS[1]);
    expect(browser.jar.get(SESSION_COOKIE)).not.toBe(first);
    expect(store.get(first)).toBeNull();
  });

  it.each([
    ["//evil.example/x", "/"],
    ["https://evil.example", "/"],
    ["/\\evil.example", "/"],
    ["/ok\npath", "/"],
    ["/dashboard", "/dashboard"],
  ])("returnTo %j becomes %j", (input, expected) => {
    expect(safeReturnTo(input)).toBe(expected);
  });

  it("rejects a callback without the transaction cookie (login CSRF)", async () => {
    const attacker = new Browser();
    const callback = await attacker.authorize();
    const victim = new Browser();
    const res = await victim.get(callback.toString());
    expect(res.headers.get("location")).toBe("/?login_error=login_expired");
    expect(victim.jar.has(SESSION_COOKIE)).toBe(false);
  });

  it("rejects a mismatched state", async () => {
    const browser = new Browser();
    const callback = await browser.authorize();
    callback.searchParams.set("state", "x".repeat(43));
    const res = await browser.get(callback.toString());
    expect(res.headers.get("location")).toBe("/?login_error=state_mismatch");
  });

  it("rejects a wrong or missing iss (RFC 9207 mix-up defence)", async () => {
    mock.tamper.responseIss = "https://other-issuer.example";
    const browser = new Browser();
    expect((await browser.signIn()).headers.get("location")).toBe("/?login_error=issuer_mismatch");

    delete mock.tamper.responseIss;
    const second = new Browser();
    const callback = await second.authorize();
    callback.searchParams.delete("iss");
    expect((await second.get(callback.toString())).headers.get("location")).toBe("/?login_error=issuer_mismatch");
  });

  it("transactions are single use: a replayed callback fails", async () => {
    const browser = new Browser();
    const callback = await browser.authorize();
    const txnCookie = browser.jar.get(TXN_COOKIE) ?? "";
    await browser.get(callback.toString());
    browser.jar.set(TXN_COOKIE, txnCookie);
    const replay = await browser.get(callback.toString());
    expect(replay.headers.get("location")).toBe("/?login_error=login_expired");
  });

  it("rejects an ID token with the wrong nonce", async () => {
    mock.tamper.idTokenNonce = "not-the-nonce";
    const res = await new Browser().signIn();
    expect(res.headers.get("location")).toBe("/?login_error=nonce_mismatch");
  });

  it("rejects an ID token for another audience", async () => {
    mock.tamper.idTokenAudience = "some-other-client";
    const res = await new Browser().signIn();
    expect(res.headers.get("location")).toBe("/?login_error=invalid_id_token");
  });

  it("rejects an expired ID token", async () => {
    mock.tamper.idTokenExpired = true;
    const res = await new Browser().signIn();
    expect(res.headers.get("location")).toBe("/?login_error=invalid_id_token");
  });

  it("passes through an authorization error without trusting its text", async () => {
    const browser = new Browser();
    const callback = await browser.authorize();
    callback.searchParams.delete("code");
    callback.searchParams.set("error", "<script>");
    expect((await browser.get(callback.toString())).headers.get("location")).toBe("/?login_error=authorization_failed");
  });
});

describe("API proxy", () => {
  it("calls the API with the access token", async () => {
    const browser = new Browser();
    await browser.signIn();
    const res = await browser.get(`${bffUrl}/api/v1/whoami`);
    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.sub).toBe(USERS[0]!.sub);
    expect(body.aud).toBe(RESOURCE);
  });

  it("surfaces insufficient_scope from the API", async () => {
    const browser = new Browser();
    await browser.signIn();
    const res = await browser.post(`${bffUrl}/api/v1/orders`, {}, { origin: APP_ORIGIN, "x-csrf-token": String((await browser.session()).csrfToken) });
    expect(res.status).toBe(403);
    expect(res.headers.get("www-authenticate")).toContain("insufficient_scope");
  });

  it("requires a session", async () => {
    const res = await new Browser().get(`${bffUrl}/api/v1/whoami`);
    expect(res.status).toBe(401);
    expect(((await res.json()) as { code: string }).code).toBe("SESSION_REQUIRED");
  });

  it("requires Origin and the CSRF token for unsafe methods", async () => {
    const browser = new Browser();
    await browser.signIn();
    const csrf = String((await browser.session()).csrfToken);
    expect((await browser.post(`${bffUrl}/api/v1/orders`, {}, { origin: APP_ORIGIN })).status).toBe(403);
    expect((await browser.post(`${bffUrl}/api/v1/orders`, {}, { origin: "https://evil.example", "x-csrf-token": csrf })).status).toBe(403);
  });

  it("refuses paths that escape the API base", async () => {
    const browser = new Browser();
    await browser.signIn();
    for (const path of ["/api/..%2F..%2Fmock-iam%2Fjwks", "/api//evil.example/x"]) {
      const res = await browser.get(`${bffUrl}${path}`);
      expect([400, 404]).toContain(res.status);
      expect(await res.text()).not.toContain('"keys"');
    }
  });

  it("refreshes an expiring access token once, even under concurrent calls", async () => {
    const browser = new Browser();
    await browser.signIn();
    const session = store.get(browser.jar.get(SESSION_COOKIE))!;
    const before = session.accessToken;
    session.accessTokenExpiresAt = Date.now();
    const results = await Promise.all([1, 2, 3].map(() => browser.get(`${bffUrl}/api/v1/whoami`)));
    expect(results.map((r) => r.status)).toEqual([200, 200, 200]);
    expect(session.accessToken).not.toBe(before);
    // A replayed rotation would have revoked the family; another refresh still works.
    session.accessTokenExpiresAt = Date.now();
    expect((await browser.get(`${bffUrl}/api/v1/whoami`)).status).toBe(200);
  });

  it("ends the session when refresh is rejected (revoked family)", async () => {
    const browser = new Browser();
    await browser.signIn();
    const session = store.get(browser.jar.get(SESSION_COOKIE))!;
    mock.sessions.clear(); // Central IAM revoked the SSO session
    session.accessTokenExpiresAt = Date.now();
    const res = await browser.get(`${bffUrl}/api/v1/whoami`);
    expect(res.status).toBe(401);
    expect(((await res.json()) as { code: string }).code).toBe("SESSION_EXPIRED");
    expect((await browser.session()).authenticated).toBe(false);
  });
});

describe("logout", () => {
  it("RP-initiated logout needs the CSRF token and same Origin", async () => {
    const browser = new Browser();
    await browser.signIn();
    const csrf = String((await browser.session()).csrfToken);
    expect((await browser.post(`${bffUrl}/auth/logout`, { csrf: "wrong" }, { origin: APP_ORIGIN })).status).toBe(403);
    expect((await browser.post(`${bffUrl}/auth/logout`, { csrf }, { origin: "https://evil.example" })).status).toBe(403);
    expect((await browser.session()).authenticated).toBe(true);

    const res = await browser.post(`${bffUrl}/auth/logout`, { csrf }, { origin: APP_ORIGIN });
    expect(res.status).toBe(303);
    const end = new URL(res.headers.get("location") ?? "");
    expect(end.origin + end.pathname).toBe(`${mock.issuer}/logout`);
    expect(end.searchParams.get("post_logout_redirect_uri")).toBe(`${APP_ORIGIN}/signed-out`);
    expect(end.searchParams.get("id_token_hint")).toBeTruthy();
    expect(browser.jar.has(SESSION_COOKIE)).toBe(false);
    expect((await browser.session()).authenticated).toBe(false);
  });

  describe("back-channel logout", () => {
    const now = (): number => Math.floor(Date.now() / 1000);
    const valid = (sid: string) => ({
      iss: mock.issuer, aud: CLIENT_ID, iat: now(), exp: now() + 120, jti: crypto.randomUUID(), sid,
      events: { [BACKCHANNEL_LOGOUT_EVENT]: {} },
    });
    const deliver = (token: string): Promise<Response> =>
      fetch(`${bffUrl}/auth/backchannel-logout`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ logout_token: token }),
      });
    const signedIn = async (): Promise<{ browser: Browser; sid: string }> => {
      const browser = new Browser();
      await browser.signIn();
      return { browser, sid: String(((await browser.session()).user as Record<string, unknown>).sid) };
    };

    it("ends the matching session", async () => {
      const { browser, sid } = await signedIn();
      const other = await signedIn();
      const res = await deliver(await mock.signLogoutToken(valid(sid)));
      expect(res.status).toBe(200);
      expect(res.headers.get("cache-control")).toBe("no-store");
      expect((await browser.session()).authenticated).toBe(false);
      expect((await other.browser.session()).authenticated).toBe(true);
    });

    it.each([
      ["wrong typ", (c: Record<string, unknown>) => c, "JWT"],
      ["contains nonce", (c: Record<string, unknown>) => ({ ...c, nonce: "n" }), undefined],
      ["missing events", (c: Record<string, unknown>) => ({ ...c, events: undefined }), undefined],
      ["wrong event", (c: Record<string, unknown>) => ({ ...c, events: { "urn:other": {} } }), undefined],
      ["wrong audience", (c: Record<string, unknown>) => ({ ...c, aud: "other-client" }), undefined],
      ["wrong issuer", (c: Record<string, unknown>) => ({ ...c, iss: "https://other.example" }), undefined],
      ["expired", (c: Record<string, unknown>) => ({ ...c, iat: now() - 900, exp: now() - 600 }), undefined],
      ["no sid or sub", (c: Record<string, unknown>) => ({ ...c, sid: undefined }), undefined],
    ])("rejects a logout token: %s", async (_name, change, typ) => {
      const { browser, sid } = await signedIn();
      const claims = JSON.parse(JSON.stringify(change(valid(sid)))) as Record<string, unknown>;
      const res = await deliver(await mock.signLogoutToken(claims, typ));
      expect(res.status).toBe(400);
      expect((await browser.session()).authenticated).toBe(true);
    });

    it("rejects a replayed logout token", async () => {
      const { sid } = await signedIn();
      const token = await mock.signLogoutToken(valid(sid));
      expect((await deliver(token)).status).toBe(200);
      expect((await deliver(token)).status).toBe(400);
    });

    it("rejects a token signed by another key", async () => {
      const { browser, sid } = await signedIn();
      const other = await startMockIam({
        client: { clientId: CLIENT_ID, redirectUris: [], postLogoutRedirectUris: [], backchannelLogoutUri: null, jwks: { keys: [] } },
        resource: RESOURCE,
        resourceScopes: [],
      });
      try {
        const forged = await other.signLogoutToken({ ...valid(sid), iss: mock.issuer });
        expect((await deliver(forged)).status).toBe(400);
        expect((await browser.session()).authenticated).toBe(true);
      } finally {
        await other.close();
      }
    });
  });
});

describe("headers", () => {
  it("sets security headers and never caches BFF responses", async () => {
    const res = await new Browser().get(`${bffUrl}/bff/session`);
    expect(res.headers.get("referrer-policy")).toBe("no-referrer");
    expect(res.headers.get("x-frame-options")).toBe("DENY");
    expect(res.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(res.headers.get("x-powered-by")).toBeNull();
  });
});
