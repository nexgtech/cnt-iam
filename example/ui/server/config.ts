// Configuration for the sample BFF. Values come from the environment (or a
// git-ignored .env). Errors name the variable and the reason, never its value.

import { readFileSync } from "node:fs";

export interface Config {
  /** Public origin the browser uses, e.g. https://localhost:3443. */
  appOrigin: string;
  port: number;
  /** Central IAM issuer identifier, compared by exact string match. */
  issuer: string;
  clientId: string;
  /** Private JWK (JSON) used for private_key_jwt client authentication. */
  clientPrivateJwk: Record<string, unknown>;
  /** RFC 8707 resource indicator: the API the access token is for. */
  apiResource: string;
  /** Base URL that /api/* is forwarded to, with the access token. */
  apiBaseUrl: string;
  scopes: string;
  sessionIdleSeconds: number;
  sessionAbsoluteSeconds: number;
  tls: { certFile: string; keyFile: string } | null;
  production: boolean;
}

export class ConfigError extends Error {}

const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);

/** Plain http is accepted only for loopback hosts (local development). */
export function assertSecureUrl(name: string, value: string): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new ConfigError(`${name} is not a valid URL`);
  }
  if (url.protocol !== "https:" && !(url.protocol === "http:" && LOOPBACK.has(url.hostname))) {
    throw new ConfigError(`${name} must use https (http is allowed only for localhost)`);
  }
  if (url.username || url.password || url.hash || url.search) {
    throw new ConfigError(`${name} must not contain credentials, a query or a fragment`);
  }
  return url;
}

function required(env: NodeJS.ProcessEnv, name: string): string {
  const value = env[name]?.trim();
  if (!value) throw new ConfigError(`${name} is required`);
  return value;
}

function integer(env: NodeJS.ProcessEnv, name: string, fallback: number, min: number, max: number): number {
  const raw = env[name]?.trim();
  if (!raw) return fallback;
  const value = Number(raw);
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new ConfigError(`${name} must be an integer between ${min} and ${max}`);
  }
  return value;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const production = env.NODE_ENV === "production";
  const appOrigin = required(env, "APP_ORIGIN");
  const origin = assertSecureUrl("APP_ORIGIN", appOrigin);
  if (origin.protocol !== "https:") {
    // __Host- cookies require a secure origin, even locally.
    throw new ConfigError("APP_ORIGIN must use https");
  }
  if (origin.pathname !== "/") throw new ConfigError("APP_ORIGIN must be an origin without a path");

  const issuer = required(env, "IAM_ISSUER");
  assertSecureUrl("IAM_ISSUER", issuer);
  const apiResource = required(env, "API_RESOURCE");
  try {
    new URL(apiResource);
  } catch {
    throw new ConfigError("API_RESOURCE must be an absolute URI");
  }
  const apiBaseUrl = required(env, "API_BASE_URL").replace(/\/+$/, "");
  assertSecureUrl("API_BASE_URL", apiBaseUrl);

  const keyFile = required(env, "CLIENT_KEY_FILE");
  let clientPrivateJwk: Record<string, unknown>;
  try {
    clientPrivateJwk = JSON.parse(readFileSync(keyFile, "utf8")) as Record<string, unknown>;
  } catch {
    throw new ConfigError("CLIENT_KEY_FILE could not be read as a JWK (run `npm run keygen`)");
  }
  if (typeof clientPrivateJwk.d !== "string" || typeof clientPrivateJwk.kid !== "string") {
    throw new ConfigError("CLIENT_KEY_FILE must hold a private JWK with a kid");
  }

  const scopes = (env.SCOPES ?? "openid profile email").trim().split(/\s+/);
  if (!scopes.includes("openid")) throw new ConfigError("SCOPES must include openid");
  if (scopes.includes("offline_access")) {
    throw new ConfigError("SCOPES must not include offline_access (not supported, ADR-033)");
  }

  const certFile = env.TLS_CERT_FILE?.trim();
  const keyFileTls = env.TLS_KEY_FILE?.trim();
  if (Boolean(certFile) !== Boolean(keyFileTls)) {
    throw new ConfigError("TLS_CERT_FILE and TLS_KEY_FILE must be set together");
  }

  return {
    appOrigin: origin.origin,
    port: integer(env, "PORT", 3443, 1, 65535),
    issuer,
    clientId: required(env, "CLIENT_ID"),
    clientPrivateJwk,
    apiResource,
    apiBaseUrl,
    scopes: scopes.join(" "),
    sessionIdleSeconds: integer(env, "SESSION_IDLE_MINUTES", 30, 1, 480) * 60,
    sessionAbsoluteSeconds: integer(env, "SESSION_ABSOLUTE_HOURS", 8, 1, 24) * 3600,
    tls: certFile && keyFileTls ? { certFile, keyFile: keyFileTls } : null,
    production,
  };
}
