"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const { once } = require("node:events");
const jose = require("jose");
const { loadMaterial, keyFor } = require("../../lib/keys");
const { pairs, jwk } = require("../helpers/keys");

const load = (config) => loadMaterial({ source: "remote-jwks", ...config });

// Unit only: needs a controlled clock (30 s cooldown, cache expiry).
test("remote-jwks: concurrent consumers share fetch/cache/cooldown and refresh after expiry", async (t) => {
  let requests = 0;
  let body = { keys: [await jwk.public("p256", { alg: "ES256", kid: "e1" })] };
  const server = http.createServer((req, res) => {
    requests++;
    res.end(JSON.stringify(body));
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => {
    server.closeAllConnections();
    server.close();
  });
  const s = load({
    url: `http://127.0.0.1:${server.address().port}/jwks`,
    allowInsecureLoopback: true,
    cacheSeconds: 60,
    algorithms: "ES256, RS256",
  });
  const mint = (kid, pair) => new jose.SignJWT({}).setProtectedHeader({ alg: "ES256", kid }).sign(pair.privateKey);
  const token = await mint("e1", pairs.p256);
  const verify = (tok = token) => jose.jwtVerify(tok, keyFor(s, "verify"), { algorithms: s.algorithms });
  await Promise.all(Array.from({ length: 10 }, () => verify()));
  assert.equal(requests, 1, "one shared fetch");
  await assert.rejects(verify(await mint("unknown", pairs.p256)), { code: "ERR_JWKS_NO_MATCHING_KEY" });
  assert.equal(requests, 1, "unknown kid respects cooldown");
  const next = require("node:crypto").generateKeyPairSync("ec", { namedCurve: "P-256" });
  body = { keys: [{ ...next.publicKey.export({ format: "jwk" }), alg: "ES256", kid: "e1" }] };
  const later = Date.now() + 61000;
  t.mock.method(Date, "now", () => later);
  await assert.rejects(verify(), { code: "ERR_JWS_SIGNATURE_VERIFICATION_FAILED" });
  await verify(await mint("e1", next));
  assert.equal(requests, 2, "one refresh replaces same-kid cached material");
});
