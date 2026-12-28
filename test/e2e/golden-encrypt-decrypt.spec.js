"use strict";
// jose v6.3.1's JWE tests through the real editor.
const { test, expect } = require("@playwright/test");
const { EMO, golden, ok, rej, caught, timed } = require("./golden");
const { secrets, tokens, pemKeys, jwkKeys } = require("../fixtures/jose-samples");

const PAST = 1604416038; // jose's frozen "now": always expired
const FAR = 4102444800; // 2100-01-01
const ISS = "urn:example:issuer";
const SUB = "urn:example:subject";
const AUD = "urn:example:audience";
const U = { "urn:example:claim": true };
const FULL = { ...U, iat: 1604416018, exp: FAR, nbf: 1604416028, iss: ISS, sub: SUB, aud: AUD, jti: "urn:example:jti" };

const encryption = (fields) => ({ family: "encryption", ...fields });
const keys = () => ({
  E0: encryption({ source: "secret", secretEncoding: "hex", secret: secrets.zero32 }),
  EO: encryption({ source: "secret", secretEncoding: "base64url", secret: secrets.other32 }),
  E64: encryption({ source: "secret", secretEncoding: "base64url", secret: secrets.secret64 }),
  "ER-pub": encryption({ source: "pem", pem: pemKeys.rsaPublic }),
  "ER-priv": encryption({ source: "pem", pem: pemKeys.rsaPrivate }),
  EX: encryption({ source: "jwk", jwk: JSON.stringify(jwkKeys.x25519) }),
  E2040: encryption({ source: "jwk", jwk: JSON.stringify(jwkKeys.rsa2040) }),
});

const nodes = {
  "Enc-bare": ["jose-encrypt", "E0", { typ: "", issuedAt: false, expiryMode: "preserve" }],
  "Enc-full": [
    "jose-encrypt",
    "E0",
    {
      typ: "urn:example:typ",
      issuedAt: false,
      expiryMode: "absolute",
      expiresAt: FAR,
      notBeforeMode: "absolute",
      notBeforeAt: 1604416028,
      issuer: ISS,
      subject: SUB,
      audience: AUD,
      jti: "urn:example:jti",
    },
  ],
  "Dec-plain": ["jose-decrypt", "E0", { typ: "", requiredClaims: "", failureMode: "output" }],
  "Dec-full": [
    "jose-decrypt",
    "E0",
    {
      typ: "application/urn:example:typ",
      issuer: ISS,
      subject: SUB,
      audience: AUD,
      headerTo: "header",
      failureMode: "output",
    },
  ],
  "Enc-rsa": ["jose-encrypt", "ER-pub"],
  "Dec-rsa": ["jose-decrypt", "ER-priv"],
  "Dec-rsapub": ["jose-decrypt", "ER-pub"],
  "Enc-x": ["jose-encrypt", "EX"],
  "Dec-x": ["jose-decrypt", "EX"],
  "Dec-64": ["jose-decrypt", "E64"],
  "Dec-other": ["jose-decrypt", "EO"],
  "Enc-2040": ["jose-encrypt", "E2040"],
};

const notAllowed = rej("ERR_JOSE_ALG_NOT_ALLOWED");

const cases = [
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/decrypt.test.ts#L19
  {
    id: "B01",
    title: "every setter and every policy",
    payload: { ...U, iat: 1604416018 },
    sign: "Enc-full",
    to: "Dec-full",
    want: ok(FULL, { header: { alg: "dir", enc: "A256GCM", typ: "urn:example:typ" } }),
  },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/decrypt.test.ts#L362
  {
    id: "B02",
    title: "expired, the token stays",
    payload: { exp: PAST },
    sign: "Enc-bare",
    to: "Dec-plain",
    want: {
      debug: "rejected",
      hdr: { alg: "dir", enc: "A256GCM" },
      check: (msg, jwt) => {
        rej("ERR_JWT_EXPIRED", "exp", "check_failed").check(msg);
        expect(msg.payload).toBe(jwt);
      },
    },
  },
  // https://github.com/panva/jose/blob/v6.3.1/tap/encrypt.ts#L135
  {
    id: "B03",
    title: "dir round trip",
    payload: EMO,
    sign: "Enc-bare",
    to: "Dec-plain",
    want: ok(EMO, { hdr: { alg: "dir", enc: "A256GCM" } }),
  },
  // https://github.com/panva/jose/blob/v6.3.1/test/root_facades.test.ts#L417
  // Differs: jose damages the token; here the key is wrong.
  {
    id: "B04",
    title: "wrong key",
    payload: U,
    sign: "Enc-bare",
    to: "Dec-other",
    want: caught("ERR_JWE_DECRYPTION_FAILED"),
  },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/decrypt.test.ts#L127
  {
    id: "B05",
    title: "key management algorithm not allowed",
    payload: U,
    sign: "Enc-bare",
    to: "Dec-rsa",
    want: caught("ERR_JOSE_ALG_NOT_ALLOWED"),
  },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/decrypt.test.ts#L146
  // Differs: only A256GCM (32 bytes) and A256CBC-HS512 (64 bytes).
  { id: "B06", title: "A128GCM not allowed", payload: tokens.a128gcm, to: "Dec-plain", want: notAllowed },
  // https://github.com/panva/jose/blob/v6.3.1/src/jwt/decrypt.ts#L94
  { id: "B07", title: "CBC token, 32-byte key", payload: tokens.cbc, to: "Dec-plain", want: notAllowed },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/decrypt.test.ts#L146
  {
    id: "B08",
    title: "GCM token, 64-byte key",
    payload: U,
    sign: "Enc-bare",
    to: "Dec-64",
    want: caught("ERR_JOSE_ALG_NOT_ALLOWED"),
  },
  // https://github.com/panva/jose/blob/v6.3.1/tap/pem.ts#L47-L48
  {
    id: "B09",
    title: "RSA-OAEP-256 with PEM keys",
    payload: EMO,
    sign: "Enc-rsa",
    to: "Dec-rsa",
    want: ok(timed(EMO), { hdr: { alg: "RSA-OAEP-256", enc: "A256GCM", typ: "JWT" } }),
  },
  // https://github.com/panva/jose/blob/v6.3.1/tap/jwk.ts#L20
  {
    id: "B10",
    title: "ECDH-ES with an X25519 JWK",
    payload: EMO,
    sign: "Enc-x",
    to: "Dec-x",
    want: ok(timed(EMO), { hdr: expect.objectContaining({ alg: "ECDH-ES+A256KW", enc: "A256GCM", typ: "JWT" }) }),
  },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwk/key_input.test.ts#L190
  {
    id: "B11",
    title: "a public key cannot decrypt",
    payload: EMO,
    sign: "Enc-rsa",
    to: "Dec-rsapub",
    want: caught("KEY_UNUSABLE"),
  },
  // https://github.com/panva/jose/blob/v6.3.1/test/jws/restrictions.test.ts#L131
  // Differs: refused with our code; jose throws a TypeError.
  { id: "B12", title: "2040-bit RSA key", payload: U, sign: "Enc-2040", want: caught("KEY_UNUSABLE") },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/sign.test.ts#L26
  { id: "B13", title: "a JWS to decrypt", payload: tokens.claim, to: "Dec-plain", want: rej("ERR_JWE_INVALID") },
];

// A trace records every action and doubles this file's time.
test.use({ trace: "off" });
test.describe("golden: encrypt and decrypt", { tag: "@local" }, () => golden({ keys, nodes, cases }));
