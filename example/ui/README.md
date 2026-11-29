# Sample enterprise UI (React + BFF)

A reference web app for testing sign-in through Central IAM. Use it to check the enterprise login flow, the tokens and claims an app receives, API calls, refresh and logout.

```
Browser (React)  ──cookie──▶  BFF (Node, server/)  ──OIDC──▶  Central IAM
     no tokens                 holds the tokens     ──Bearer──▶  API
```

Central IAM doesn't support browser apps as public clients (ADR-025: "SPAs must use a BFF"). So the React UI never holds a token. The BFF is a confidential **`WEB`** client:
- it runs the authorization-code flow with PKCE `S256`, `state`, `nonce` and an RFC 8707 `resource`;
- it authenticates to Central IAM with `private_key_jwt`;
- it keeps tokens server-side;
- it gives the browser only a `__Host-` session cookie (Secure, HttpOnly, SameSite=Lax).

## Quick start (with the mock Central IAM)

Central IAM's `/iam/authorize` and `/iam/token` endpoints arrive in Sprint 2–3. Until then, a **local-only mock** in `mock/` stands in for them. It applies the same rules, so the whole flow can be tested today.

```sh
cd example/ui
npm install
npm run keygen      # client signing key → .keys/ (git-ignored)
npm run dev-cert    # TLS cert for https://localhost:3443 → .certs/ (git-ignored)
cp .env.example .env

npm run mock-iam    # terminal 1: mock IAM + sample API on http://127.0.0.1:9400
npm run dev         # terminal 2: app on https://localhost:3443
```

Open https://localhost:3443. The certificate is self-signed unless `mkcert` is installed, so accept the browser warning once. Sign in as **Alice** (MFA) or **Bob** (password only).

| Tab | Shows |
|---|---|
| Identity | ID-token claims: `sub`, `tenant_id`, `acr`, `sid`, `auth_time`; when the app session ends |
| Access token | Audience, granted scope, expiry countdown, decoded claims (display only) |
| API tester | Calls `/api/...` through the BFF. Presets show `200`, an `insufficient_scope` `403`, and a POST with CSRF protection |
| Connection | Issuer, discovery status, and the redirect, post-logout and back-channel URIs to register |

To test back-channel logout, open http://127.0.0.1:9400/mock-iam/admin and click **Revoke**. The app session ends; refocus the tab and you're signed out.

## Pointing it at the real Central IAM

When the OIDC endpoints exist:

1. Register a **`WEB`** application for the tenant in Central IAM (Sprint 1 step 5) with:
   - redirect URI `https://localhost:3443/auth/callback`;
   - post-logout redirect URI `https://localhost:3443/signed-out`;
   - back-channel logout URI `https://localhost:3443/auth/backchannel-logout`;
   - auth method `private_key_jwt`, with the **public** JWKS from `.keys/client-jwks.json`.
2. Grant the app the API's scopes, and give the tenant access to the app.
3. In `.env`, set:
   - `IAM_ISSUER=http://localhost:8000/iam`;
   - `CLIENT_ID=<the registered client_id>`;
   - `API_RESOURCE` and `API_BASE_URL` for your API.

Only the public key is ever registered or shared. `.keys/client-private.jwk` stays on this machine. Rotate it with `npm run keygen -- --force`, then re-register the public key.

## Endpoints (BFF)

| Route | Purpose |
|---|---|
| `GET /auth/login?returnTo=/path` | Starts sign-in. `returnTo` must be a same-origin path. |
| `GET /auth/callback` | Checks the single-use transaction cookie, `state` and RFC 9207 `iss`. Redeems the code. Validates the ID token: RS256, `iss`, `aud`, `exp` (±60 s), `nonce`, `sid`. |
| `POST /auth/logout` | Same `Origin` + CSRF token required. Ends the local session, then RP-initiated logout at Central IAM. |
| `POST /auth/backchannel-logout` | Validates the `logout+jwt` token: signature, `iss`, `aud`, `events`, no `nonce`, `sid`/`sub`, `jti` replay. Ends matching sessions. |
| `GET /bff/session` | Claims for the UI. Never tokens. |
| `GET /bff/status` | Central IAM discovery status. |
| `/api/*` | Forwarded to `API_BASE_URL` with the access token. The token is refreshed shortly before expiry, one refresh at a time per session, because Central IAM treats a reused refresh token as replay and revokes the family. Non-GET requests need `X-CSRF-Token` and the same `Origin`. Paths can't escape the API base. |

The BFF adds these security headers:
- a strict CSP in production (dev relaxes it for Vite's hot reload);
- `Referrer-Policy: no-referrer`, because the callback URL carries the code;
- `X-Frame-Options: DENY` and HSTS;
- `Cache-Control: no-store` on `/auth`, `/bff` and `/api`.

Logs carry event names and reason codes only. They never contain tokens, codes, cookies, assertions or the PKCE verifier.

## Development

```sh
npm run lint     # ESLint + tsc --noEmit (strict)
npm test         # end-to-end tests: BFF against the mock, incl. negative cases
npm run check    # lint + tests + production build + npm audit
npm run build && npm start   # production mode, serves dist/
```

The tests cover:
- state, `iss`, nonce, audience and expiry failures;
- login CSRF and replayed callbacks;
- open redirects and session fixation;
- CSRF on logout and API calls;
- path escape;
- concurrent refresh and a revoked family;
- back-channel logout token validation and replay.

## Limits (it's a sample)

- Sessions are held in memory, so a restart signs everyone out. A real multi-instance app would store sessions in Redis, with tokens encrypted at rest.
- The mock in `mock/` is not Central IAM and refuses to start with `NODE_ENV=production`.
- Back-channel logout from a Central IAM running in Docker can't reach `localhost:3443` on the host without extra network setup. The mock's admin page covers this case locally.
