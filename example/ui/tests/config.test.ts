import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { ConfigError, loadConfig } from "../server/config.ts";

const keyFile = join(mkdtempSync(join(tmpdir(), "sample-ui-")), "key.jwk");
writeFileSync(keyFile, JSON.stringify({ kty: "RSA", d: "x", kid: "k1" }));

const base = {
  APP_ORIGIN: "https://localhost:3443",
  IAM_ISSUER: "http://localhost:8000/iam",
  CLIENT_ID: "sample-ui",
  CLIENT_KEY_FILE: keyFile,
  API_RESOURCE: "https://api.sample.local",
  API_BASE_URL: "http://127.0.0.1:9400/mock-api/",
};

describe("loadConfig", () => {
  it("accepts a valid local configuration", () => {
    const c = loadConfig(base);
    expect(c.appOrigin).toBe("https://localhost:3443");
    expect(c.apiBaseUrl).toBe("http://127.0.0.1:9400/mock-api");
    expect(c.scopes).toBe("openid profile email");
    expect(c.sessionIdleSeconds).toBe(1800);
  });

  it.each([
    [{ APP_ORIGIN: "http://localhost:3443" }, "APP_ORIGIN must use https"],
    [{ APP_ORIGIN: "https://localhost:3443/app" }, "APP_ORIGIN must be an origin"],
    [{ IAM_ISSUER: "http://iam.example.com/iam" }, "IAM_ISSUER must use https"],
    [{ API_BASE_URL: "https://user:pw@api.example.com" }, "must not contain credentials"],
    [{ SCOPES: "profile" }, "SCOPES must include openid"],
    [{ SCOPES: "openid offline_access" }, "offline_access"],
    [{ CLIENT_ID: "" }, "CLIENT_ID is required"],
    [{ CLIENT_KEY_FILE: "/nonexistent" }, "CLIENT_KEY_FILE could not be read"],
    [{ SESSION_IDLE_MINUTES: "0" }, "SESSION_IDLE_MINUTES must be an integer"],
    [{ TLS_CERT_FILE: "cert.pem" }, "must be set together"],
  ])("rejects %j", (change, message) => {
    expect(() => loadConfig({ ...base, ...change })).toThrow(ConfigError);
    expect(() => loadConfig({ ...base, ...change })).toThrow(message);
  });

  it("never echoes values in errors", () => {
    try {
      loadConfig({ ...base, IAM_ISSUER: "http://secret-host.example/iam" });
    } catch (err) {
      expect(String(err)).not.toContain("secret-host");
    }
  });
});
