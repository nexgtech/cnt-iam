// OIDC relying-party logic for a confidential WEB client (ADR-025):
// authorization code + PKCE S256, state, nonce, RFC 8707 resource, RFC 9207
// `iss` check, private_key_jwt (RFC 7523), ID-token validation, refresh with
// rotation, RP-initiated logout and back-channel logout token validation.
//
// Raw tokens, codes and the PKCE verifier are never logged or returned to the
// browser.

import { createHash, timingSafeEqual } from "node:crypto";
import {
  createRemoteJWKSet,
  importJWK,
  jwtVerify,
  SignJWT,
  type CryptoKey,
  type JWTPayload,
  type JWTVerifyGetKey,
} from "jose";
import { assertSecureUrl, type Config } from "./config.ts";
import { randomToken } from "./sessions.ts";

export const BACKCHANNEL_LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout";
const CLOCK_TOLERANCE_SECONDS = 60;
const HTTP_TIMEOUT_MS = 10_000;
const DISCOVERY_TTL_MS = 60 * 60 * 1000;

/** A stable reason code. Safe to show; never contains input or token data. */
export class OidcError extends Error {
  readonly code: string;
  constructor(code: string, message?: string) {
    super(message ?? code);
    this.code = code;
  }
}

export interface Discovery {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
  end_session_endpoint?: string;
  authorization_response_iss_parameter_supported?: boolean;
  code_challenge_methods_supported?: string[];
}

export interface TokenSet {
  accessToken: string;
  accessTokenExpiresAt: number;
  refreshToken: string | null;
  idToken: string | null;
  scope: string;
}

export interface LogoutTokenClaims {
  sid?: string;
  sub?: string;
}

export function safeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  return ab.length === bb.length && timingSafeEqual(ab, bb);
}

export function pkcePair(): { verifier: string; challenge: string } {
  const verifier = randomToken();
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  return { verifier, challenge };
}

export class OidcClient {
  private discovery: Discovery | null = null;
  private discoveryFetchedAt = 0;
  private jwks: JWTVerifyGetKey | null = null;
  private signingKey: CryptoKey | null = null;
  private readonly seenLogoutJtis = new Map<string, number>();
  private readonly config: Config;
  private readonly fetchImpl: typeof fetch;

  constructor(config: Config, fetchImpl: typeof fetch = fetch) {
    this.config = config;
    this.fetchImpl = fetchImpl;
  }

  get redirectUri(): string {
    return `${this.config.appOrigin}/auth/callback`;
  }

  get postLogoutRedirectUri(): string {
    return `${this.config.appOrigin}/signed-out`;
  }

  async getDiscovery(): Promise<Discovery> {
    if (this.discovery && Date.now() - this.discoveryFetchedAt < DISCOVERY_TTL_MS) return this.discovery;
    const url = `${this.config.issuer.replace(/\/+$/, "")}/.well-known/openid-configuration`;
    let doc: Discovery;
    try {
      const res = await this.fetchImpl(url, { signal: AbortSignal.timeout(HTTP_TIMEOUT_MS), redirect: "error" });
      if (!res.ok) throw new OidcError("discovery_unavailable");
      doc = (await res.json()) as Discovery;
    } catch (err) {
      if (err instanceof OidcError) throw err;
      throw new OidcError("discovery_unavailable");
    }
    // OIDC Discovery §4.3: the issuer must be exactly the one we configured.
    if (doc.issuer !== this.config.issuer) throw new OidcError("discovery_issuer_mismatch");
    for (const field of ["authorization_endpoint", "token_endpoint", "jwks_uri"] as const) {
      if (typeof doc[field] !== "string") throw new OidcError("discovery_invalid");
      assertSecureUrl(field, doc[field]);
    }
    if (doc.end_session_endpoint !== undefined) assertSecureUrl("end_session_endpoint", doc.end_session_endpoint);
    if (doc.code_challenge_methods_supported && !doc.code_challenge_methods_supported.includes("S256")) {
      throw new OidcError("discovery_invalid");
    }
    this.discovery = doc;
    this.discoveryFetchedAt = Date.now();
    this.jwks = createRemoteJWKSet(new URL(doc.jwks_uri), { timeoutDuration: HTTP_TIMEOUT_MS });
    return doc;
  }

  /** Builds the authorization request. The caller stores state, nonce and verifier server-side. */
  async authorizationUrl(params: { state: string; nonce: string; codeChallenge: string }): Promise<string> {
    const doc = await this.getDiscovery();
    const url = new URL(doc.authorization_endpoint);
    url.search = new URLSearchParams({
      response_type: "code",
      client_id: this.config.clientId,
      redirect_uri: this.redirectUri,
      scope: this.config.scopes,
      state: params.state,
      nonce: params.nonce,
      code_challenge: params.codeChallenge,
      code_challenge_method: "S256",
      resource: this.config.apiResource,
    }).toString();
    return url.toString();
  }

  /**
   * Validates the authorization response (RFC 9207 `iss`, state) and redeems the code.
   * Returns the tokens and the validated ID-token claims.
   */
  async handleCallback(
    query: URLSearchParams,
    txn: { state: string; nonce: string; codeVerifier: string },
  ): Promise<{ tokens: TokenSet; claims: JWTPayload }> {
    const doc = await this.getDiscovery();
    const state = query.get("state");
    if (!state || !safeEqual(state, txn.state)) throw new OidcError("state_mismatch");
    // RFC 9207: Central IAM always sends `iss` (ADR-032). A missing or different
    // value can mean a mix-up attack, so reject it.
    if (query.get("iss") !== doc.issuer) throw new OidcError("issuer_mismatch");
    const error = query.get("error");
    if (error) throw new OidcError(/^[a-z_]{1,64}$/.test(error) ? error : "authorization_failed");
    const code = query.get("code");
    if (!code) throw new OidcError("missing_code");

    const tokens = await this.tokenRequest({
      grant_type: "authorization_code",
      code,
      redirect_uri: this.redirectUri,
      code_verifier: txn.codeVerifier,
      resource: this.config.apiResource,
    });
    if (!tokens.idToken) throw new OidcError("missing_id_token");
    const claims = await this.validateIdToken(tokens.idToken, txn.nonce);
    return { tokens, claims };
  }

  async refresh(refreshToken: string): Promise<TokenSet> {
    return this.tokenRequest({
      grant_type: "refresh_token",
      refresh_token: refreshToken,
      resource: this.config.apiResource,
    });
  }

  async validateIdToken(idToken: string, expectedNonce: string): Promise<JWTPayload> {
    let payload: JWTPayload;
    try {
      ({ payload } = await jwtVerify(idToken, await this.keys(), {
        issuer: this.config.issuer,
        audience: this.config.clientId,
        algorithms: ["RS256"],
        clockTolerance: CLOCK_TOLERANCE_SECONDS,
        requiredClaims: ["sub", "iat", "exp", "nonce", "auth_time", "sid"],
      }));
    } catch {
      throw new OidcError("invalid_id_token");
    }
    if (typeof payload.nonce !== "string" || !safeEqual(payload.nonce, expectedNonce)) {
      throw new OidcError("nonce_mismatch");
    }
    if (payload.azp !== undefined && payload.azp !== this.config.clientId) throw new OidcError("invalid_id_token");
    if (Array.isArray(payload.aud) && payload.aud.length !== 1) throw new OidcError("invalid_id_token");
    return payload;
  }

  /** OIDC Back-Channel Logout 1.0 §2.6, with Central IAM's `typ: logout+jwt` (ADR-016). */
  async validateLogoutToken(token: string): Promise<LogoutTokenClaims> {
    let payload: JWTPayload;
    try {
      ({ payload } = await jwtVerify(token, await this.keys(), {
        issuer: this.config.issuer,
        audience: this.config.clientId,
        algorithms: ["RS256"],
        typ: "logout+jwt",
        clockTolerance: CLOCK_TOLERANCE_SECONDS,
        requiredClaims: ["iat", "exp", "jti", "events"],
      }));
    } catch {
      throw new OidcError("invalid_logout_token");
    }
    const events = payload.events;
    if (
      typeof events !== "object" || events === null ||
      typeof (events as Record<string, unknown>)[BACKCHANNEL_LOGOUT_EVENT] !== "object"
    ) {
      throw new OidcError("invalid_logout_token");
    }
    if ("nonce" in payload) throw new OidcError("invalid_logout_token");
    const sid = typeof payload.sid === "string" ? payload.sid : undefined;
    const sub = typeof payload.sub === "string" ? payload.sub : undefined;
    if (!sid && !sub) throw new OidcError("invalid_logout_token");

    const now = Date.now();
    for (const [jti, exp] of this.seenLogoutJtis) if (exp < now) this.seenLogoutJtis.delete(jti);
    const jti = String(payload.jti);
    if (this.seenLogoutJtis.has(jti)) throw new OidcError("logout_token_replayed");
    this.seenLogoutJtis.set(jti, ((payload.exp ?? 0) + CLOCK_TOLERANCE_SECONDS) * 1000);

    return { ...(sid ? { sid } : {}), ...(sub ? { sub } : {}) };
  }

  /** RP-initiated logout URL; Central IAM redirects back only to an exactly registered URI. */
  async endSessionUrl(idToken: string, state: string): Promise<string | null> {
    const doc = await this.getDiscovery();
    if (!doc.end_session_endpoint) return null;
    const url = new URL(doc.end_session_endpoint);
    url.search = new URLSearchParams({
      id_token_hint: idToken,
      client_id: this.config.clientId,
      post_logout_redirect_uri: this.postLogoutRedirectUri,
      state,
    }).toString();
    return url.toString();
  }

  private async keys(): Promise<JWTVerifyGetKey> {
    await this.getDiscovery();
    if (!this.jwks) throw new OidcError("discovery_unavailable");
    return this.jwks;
  }

  /** RFC 7523 client assertion: aud is exactly the issuer (ADR-025), 60-second lifetime. */
  private async clientAssertion(): Promise<string> {
    const jwk = this.config.clientPrivateJwk;
    this.signingKey ??= (await importJWK(jwk, "RS256")) as CryptoKey;
    return new SignJWT({})
      .setProtectedHeader({ alg: "RS256", kid: String(jwk.kid), typ: "JWT" })
      .setIssuer(this.config.clientId)
      .setSubject(this.config.clientId)
      .setAudience(this.config.issuer)
      .setJti(randomToken())
      .setIssuedAt()
      .setExpirationTime("60s")
      .sign(this.signingKey);
  }

  private async tokenRequest(params: Record<string, string>): Promise<TokenSet> {
    const doc = await this.getDiscovery();
    const body = new URLSearchParams({
      ...params,
      client_id: this.config.clientId,
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      client_assertion: await this.clientAssertion(),
    });
    let res: Response;
    try {
      res = await this.fetchImpl(doc.token_endpoint, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
        body,
        signal: AbortSignal.timeout(HTTP_TIMEOUT_MS),
        redirect: "error",
      });
    } catch {
      throw new OidcError("token_endpoint_unavailable");
    }
    const json = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (!res.ok) {
      const error = typeof json.error === "string" && /^[a-z_]{1,64}$/.test(json.error) ? json.error : "token_error";
      throw new OidcError(error);
    }
    if (typeof json.access_token !== "string" || typeof json.token_type !== "string" ||
        json.token_type.toLowerCase() !== "bearer") {
      throw new OidcError("invalid_token_response");
    }
    const expiresIn = typeof json.expires_in === "number" && json.expires_in > 0 ? json.expires_in : 300;
    return {
      accessToken: json.access_token,
      accessTokenExpiresAt: Date.now() + expiresIn * 1000,
      refreshToken: typeof json.refresh_token === "string" ? json.refresh_token : null,
      idToken: typeof json.id_token === "string" ? json.id_token : null,
      scope: typeof json.scope === "string" ? json.scope : params.scope ?? "",
    };
  }
}
