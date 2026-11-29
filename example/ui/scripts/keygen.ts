// Generates the BFF's private_key_jwt key pair (RS256, RSA-3072).
//   .keys/client-private.jwk  stays here (git-ignored, mode 0600)
//   .keys/client-jwks.json    public JWKS to register with the WEB client in Central IAM
// Refuses to overwrite an existing key unless --force is given.

import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { calculateJwkThumbprint, exportJWK, generateKeyPair } from "jose";

const dir = ".keys";
const privatePath = `${dir}/client-private.jwk`;
if (existsSync(privatePath) && !process.argv.includes("--force")) {
  console.error(`${privatePath} already exists; pass --force to replace it (then re-register the public key).`);
  process.exit(1);
}
const { publicKey, privateKey } = await generateKeyPair("RS256", { modulusLength: 3072, extractable: true });
const pub = await exportJWK(publicKey);
const kid = await calculateJwkThumbprint(pub);
const priv = { ...(await exportJWK(privateKey)), kid, alg: "RS256", use: "sig" };
const jwks = { keys: [{ ...pub, kid, alg: "RS256", use: "sig" }] };

mkdirSync(dir, { recursive: true, mode: 0o700 });
writeFileSync(privatePath, JSON.stringify(priv), { mode: 0o600 });
writeFileSync(`${dir}/client-jwks.json`, `${JSON.stringify(jwks, null, 2)}\n`);
console.log(`Private key: ${privatePath} (keep it local)\nPublic JWKS to register (${dir}/client-jwks.json):`);
console.log(JSON.stringify(jwks, null, 2));
