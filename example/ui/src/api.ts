// Calls to the BFF on the same origin. The browser never sees a token: the
// session cookie (HttpOnly) is sent automatically and the BFF adds the bearer token.

export type Claims = Record<string, unknown>;

export interface SessionInfo {
  authenticated: true;
  csrfToken: string;
  user: Claims;
  accessToken: { claims: Claims; expiresAt: string; scope: string; refreshable: boolean };
  session: { createdAt: string; expiresAt: string };
  api: { resource: string };
}

export type SessionResponse = SessionInfo | { authenticated: false };

export interface Status {
  issuer: string;
  reachable: boolean;
  code?: string;
  clientId?: string;
  redirectUri?: string;
  postLogoutRedirectUri?: string;
  backchannelLogoutUri?: string;
  endpoints?: Record<string, string | null>;
}

export interface ApiResult {
  status: number;
  durationMs: number;
  headers: Record<string, string>;
  body: unknown;
}

async function getJson<T>(path: string): Promise<T> {
  const res = await fetch(path, { credentials: "same-origin", headers: { accept: "application/json" } });
  if (!res.ok) throw new Error(`${path} returned ${res.status}`);
  return (await res.json()) as T;
}

export const fetchSession = (): Promise<SessionResponse> => getJson<SessionResponse>("/bff/session");
export const fetchStatus = (): Promise<Status> => getJson<Status>("/bff/status");

export async function callApi(method: string, path: string, csrfToken: string, body?: string): Promise<ApiResult> {
  const started = performance.now();
  const headers: Record<string, string> = { accept: "application/json" };
  if (method !== "GET") {
    headers["x-csrf-token"] = csrfToken;
    if (body) headers["content-type"] = "application/json";
  }
  const res = await fetch(`/api/${path.replace(/^\/+/, "")}`, {
    method,
    credentials: "same-origin",
    headers,
    ...(method !== "GET" && body ? { body } : {}),
  });
  const text = await res.text();
  let parsed: unknown;
  try {
    parsed = text ? JSON.parse(text) : null;
  } catch {
    parsed = text;
  }
  const shown: Record<string, string> = {};
  for (const name of ["content-type", "etag", "www-authenticate"]) {
    const value = res.headers.get(name);
    if (value) shown[name] = value;
  }
  return { status: res.status, durationMs: Math.round(performance.now() - started), headers: shown, body: parsed };
}

export function loginUrl(returnTo = window.location.pathname + window.location.search): string {
  return `/auth/login?returnTo=${encodeURIComponent(returnTo.startsWith("/signed-out") ? "/" : returnTo)}`;
}

/** Messages for the BFF's fixed login error codes. Unknown codes get a generic message. */
export const LOGIN_ERRORS: Record<string, string> = {
  discovery_unavailable: "Central IAM is not reachable, or its OIDC endpoints are not available yet.",
  discovery_issuer_mismatch: "Central IAM's discovery document has an unexpected issuer. Check IAM_ISSUER.",
  login_expired: "The sign-in took too long or was started in another tab. Please try again.",
  state_mismatch: "The sign-in response did not match this browser's request.",
  issuer_mismatch: "The sign-in response came from an unexpected issuer.",
  nonce_mismatch: "The ID token was not issued for this sign-in.",
  invalid_id_token: "The ID token could not be validated.",
  access_denied: "Access was denied. You may not be assigned to this application.",
  invalid_client: "Central IAM did not accept this application's credentials (check the registered key).",
  invalid_grant: "The authorization code was rejected (expired or already used).",
  login_required: "You need to sign in again.",
  interaction_required: "Additional sign-in steps are required.",
};
