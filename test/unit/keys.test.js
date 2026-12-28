"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const vm = require("node:vm");
const jose = require("jose");
const { loadMaterial, keyFor, SIGNING_ALGS, ENCRYPTION_ALGS, HMAC_MIN_BYTES } = require("../../lib/keys");
const { pem } = require("../helpers/keys");

const KEY_PAIR = { ES256: "p256", ES384: "p384", ES512: "p521", Ed25519: "ed25519", "ECDH-ES+A256KW": "x25519" };
const material = (alg) => {
  const bytes = HMAC_MIN_BYTES[alg] ?? (alg === "dir" ? 32 : 0);
  if (bytes) return [{ source: "secret" }, { secret: crypto.randomBytes(bytes).toString("base64") }];
  return [{ source: "pem" }, { pem: pem.pkcs8(KEY_PAIR[alg] ?? "rsa") }];
};

// Unit only: a flow needs about 3 s per 6 algorithms; there are 16.
test("every algorithm the editor offers round-trips with a fitting key", async () => {
  const html = fs.readFileSync(path.join(__dirname, "../../nodes/jose-key.html"), "utf8");
  const offered = JSON.parse(JSON.stringify(vm.runInNewContext(`(${html.match(/const ALGS = (\{[^}]*\})/)[1]})`)));
  assert.deepEqual(offered, { signing: [...SIGNING_ALGS], encryption: [...ENCRYPTION_ALGS] });
  for (const [family, algs] of Object.entries(offered))
    for (const alg of algs) {
      const [config, credentials] = material(alg);
      const state = loadMaterial({ ...config, family, alg }, credentials);
      assert.equal(state.ok, true, `${alg}: ${state.error?.message}`);
      // With raw bytes, jose imports the key again for each message.
      if (config.source === "secret") assert.ok(state.keys.key instanceof CryptoKey, `${alg} is imported once`);
      if (family === "signing") {
        const token = await new jose.SignJWT({ a: 1 }).setProtectedHeader({ alg }).sign(keyFor(state, "sign"));
        assert.equal((await jose.jwtVerify(token, keyFor(state, "verify"), { algorithms: [alg] })).payload.a, 1, alg);
      } else {
        const token = await new jose.EncryptJWT({ a: 1 })
          .setProtectedHeader({ alg, enc: state.enc })
          .encrypt(keyFor(state, "encrypt"));
        assert.equal((await jose.jwtDecrypt(token, keyFor(state, "decrypt"))).payload.a, 1, alg);
      }
    }
});
