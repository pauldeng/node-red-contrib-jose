"use strict";
// jose v6.3.1's asymmetric key, JWK and key set tests through the real editor.
const { once } = require("node:events");
const http = require("node:http");
const { test, expect } = require("@playwright/test");
const { EMO, golden, token, ok, caught, timed } = require("./golden");
const { tokens, pemKeys, jwkKeys, keySets } = require("../fixtures/jose-samples");

const [RSA_A, , EC] = keySets.privateKeys;
const RSA_A_NO_KID = { ...RSA_A, kid: undefined }; // JSON.stringify drops it

// The published key set on a local port; `hits` counts the fetches of this worker.
let server;
let url;
let hits = 0;
async function before() {
  server = http.createServer((req, res) => {
    hits++;
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify(keySets.published));
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening", { signal: AbortSignal.timeout(5000) });
  url = `http://127.0.0.1:${server.address().port}/jwks`;
}
function after() {
  server?.close();
  server?.closeAllConnections();
}

const pem = (value) => ({ source: "pem", pem: value });
const jwk = (value, fields) => ({ source: "jwk", jwk: JSON.stringify(value), ...fields });
const keys = () => {
  const remote = (algorithms) => ({ source: "remote-jwks", url, allowInsecureLoopback: true, algorithms });
  return {
    KR: pem(pemKeys.rsaPrivate),
    "KR-pub": pem(pemKeys.rsaPublic),
    KP: pem(pemKeys.p256Private),
    "KP-cert": pem(pemKeys.p256Certificate),
    KED: jwk(jwkKeys.ed25519),
    KOCT: jwk(jwkKeys.octZero),
    KJ0: jwk(RSA_A, { alg: "PS256" }),
    "KJ0-rs": jwk(RSA_A_NO_KID, { alg: "RS256" }),
    KEC: jwk(EC),
    "R-ps": remote("PS256"),
    "R-rs": remote("RS256"),
    "R-es": remote("ES256"),
    "L-one": { source: "local-jwks", jwk: JSON.stringify(keySets.one), algorithms: "ES256" },
  };
};

const sign = (key, fields) => ["jose-sign", key, fields];
const verify = (key, fields) => ["jose-verify", key, fields];
const nodes = {
  "S-oct": sign("KOCT", { typ: "", issuedAt: false, expiryMode: "preserve" }),
  "S-kid": sign("KEC", { kid: { type: "msg", value: "kid" } }),
  "S-rsa": sign("KR"),
  "V-rsa": verify("KR-pub"),
  "S-rsapub": sign("KR-pub"),
  "S-p": sign("KP"),
  "V-cert": verify("KP-cert"),
  "S-ed": sign("KED"),
  "V-ed": verify("KED"),
  "S-j0": sign("KJ0"),
  "V-rps": verify("R-ps"),
  "S-j0rs": sign("KJ0-rs"),
  "V-rrs": verify("R-rs", { failureMode: "output" }),
  "S-ec": sign("KEC"),
  "V-res": verify("R-es"),
  "V-lone": verify("L-one"),
};

// Sign, verify, and compare the claims and the header.
const signed = (header) => ok(timed(EMO), { hdr: { ...header, typ: "JWT" } });
const noKey = caught("ERR_JWKS_NO_MATCHING_KEY");

const cases = [
  // https://github.com/panva/jose/blob/v6.3.1/tap/pem.ts#L38-L39
  { id: "C01", title: "RSA PEM keys", payload: EMO, sign: "S-rsa", to: "V-rsa", want: signed({ alg: "RS256" }) },
  // https://github.com/panva/jose/blob/v6.3.1/tap/pem.ts#L20
  // The certificate expired in 2023: it gives the key only, without a chain check.
  {
    id: "C02",
    title: "P-256 key and certificate",
    payload: EMO,
    sign: "S-p",
    to: "V-cert",
    want: signed({ alg: "ES256" }),
  },
  // https://github.com/panva/jose/blob/v6.3.1/tap/jws.ts#L15
  { id: "C03", title: "Ed25519 JWK", payload: EMO, sign: "S-ed", to: "V-ed", want: signed({ alg: "Ed25519" }) },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwk/key_input.test.ts#L310-L317
  { id: "C04", title: "a public key cannot sign", payload: EMO, sign: "S-rsapub", want: caught("KEY_UNUSABLE") },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwk/key_input.test.ts#L272-L281
  {
    id: "C05",
    title: "an oct JWK gives the published token",
    payload: { "urn:example:claim": true },
    sign: "S-oct",
    want: token(tokens.claim),
  },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/verify.test.ts#L110
  {
    id: "C06",
    title: "HS256 token against an RSA key",
    payload: tokens.claim,
    to: "V-rsa",
    want: caught("ERR_JOSE_ALG_NOT_ALLOWED"),
  },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwks/remote.test.ts#L150
  {
    id: "C07",
    title: "key set URL, PS256",
    payload: EMO,
    sign: "S-j0",
    to: "V-rps",
    want: signed({ alg: "PS256", kid: RSA_A.kid }),
  },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwks/remote.test.ts#L201
  // jose sends no kid here; our node takes it from the JWK.
  {
    id: "C08",
    title: "key set URL, ES256",
    payload: EMO,
    sign: "S-ec",
    to: "V-res",
    want: signed({ alg: "ES256", kid: EC.kid }),
  },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwks/remote.test.ts#L241
  {
    id: "C09",
    title: "key set URL, unknown kid",
    payload: EMO,
    sign: "S-kid",
    to: "V-res",
    props: { kid: "two" },
    want: noKey,
  },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwks/remote.test.ts#L161
  // Differs: always to Catch, never to the second output.
  {
    id: "C10",
    title: "key set URL, two keys match",
    payload: EMO,
    sign: "S-j0rs",
    to: "V-rrs",
    want: caught("ERR_JWKS_MULTIPLE_MATCHING_KEYS"),
  },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/verify.test.ts#L110
  {
    id: "C11",
    title: "HS256 token against a key set",
    payload: tokens.claim,
    to: "V-res",
    want: caught("ERR_JOSE_ALG_NOT_ALLOWED"),
  },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwks/remote.test.ts#L236
  {
    id: "C12",
    title: "pasted key set, known kid",
    payload: EMO,
    sign: "S-kid",
    to: "V-lone",
    props: { kid: "one" },
    want: signed({ alg: "ES256", kid: "one" }),
  },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwks/remote.test.ts#L241
  {
    id: "C13",
    title: "pasted key set, unknown kid",
    payload: EMO,
    sign: "S-kid",
    to: "V-lone",
    props: { kid: "two" },
    want: noKey,
  },
  // Ours: the kid comes from the message, and the message has none.
  { id: "C14", title: "no kid in the message", payload: EMO, sign: "S-kid", want: caught("INVALID_INPUT") },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwks/remote.test.ts#L239
  // Sends C07-C10 again, so that it also holds alone or after a failed case restarted the worker.
  {
    id: "C15",
    title: "one fetch for each key set configuration",
    run: async (run) => {
      for (const c of cases.filter((c) => ["C07", "C08", "C09", "C10"].includes(c.id))) await run(c);
      expect(hits).toBe(3);
    },
  },
];

// A trace records every action and doubles this file's time.
test.use({ trace: "off" });
test.describe("golden: keys and key sets", { tag: "@local" }, () => golden({ keys, nodes, cases, before, after }));
