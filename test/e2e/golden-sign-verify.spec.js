"use strict";
// jose v6.3.1's HS256 and claim policy tests through the real editor.
const { test, expect } = require("@playwright/test");
const { golden, token, ok, rej, caught } = require("./golden");
const { secrets, tokens } = require("../fixtures/jose-samples");

const PAST = 1604416038; // jose's frozen "now": always expired
const FAR = 4102444800; // 2100-01-01
const ISS = "urn:example:issuer";
const SUB = "urn:example:subject";
const AUD = "urn:example:audience";
const U = { "urn:example:claim": true };
const ALL = { ...U, iss: ISS, sub: SUB, aud: AUD };
const FULL = { ...ALL, iat: 1604416018, exp: FAR, nbf: 1604416028, jti: "urn:example:jti" };

const hex = (secret) => ({ source: "secret", secretEncoding: "hex", secret });
const keys = () => ({
  K0: hex(secrets.zero32),
  KO: { source: "secret", secretEncoding: "base64url", secret: secrets.other32 },
  KS: hex(secrets.short),
});

const sign = (fields) => ["jose-sign", "K0", fields];
const verify = (fields) => ["jose-verify", "K0", fields && { ...fields, failureMode: "output" }];
const nodes = {
  "S-bare": sign({ typ: "", issuedAt: false, expiryMode: "preserve" }),
  "S-full": sign({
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
  }),
  "S-nbf": sign({ issuedAt: false, expiryMode: "omit", notBeforeMode: "offset", notBeforeSeconds: 120 }),
  "S-rel": sign({ ttlSeconds: 10, notBeforeMode: "offset", notBeforeSeconds: -10 }),
  "S-noexp": sign({ expiryMode: "omit" }),
  "V-plain": verify({ typ: "", requiredClaims: "" }),
  "V-def": verify({}),
  "V-full": verify({
    typ: "application/urn:example:typ",
    issuer: ISS,
    subject: SUB,
    audience: AUD,
    headerTo: "header",
  }),
  "V-claims": verify({
    typ: "",
    requiredClaims: "",
    issuer: `urn:example:other, ${ISS}`,
    audience: `urn:example:other, ${AUD}`,
    subject: SUB,
  }),
  "V-age": verify({ typ: "", requiredClaims: "nbf", maxTokenAge: 30 }),
  "V-tol": verify({ requiredClaims: "", clockTolerance: 300 }),
  "V-other": ["jose-verify", "KO"],
  "V-short": ["jose-verify", "KS"],
  "V-cat": verify(), // never opened and imported without options: the library's own defaults
};

// S-rel: times are relative to the real clock, so only their differences are fixed.
const relative = (payload) => {
  expect(payload).toMatchObject(U);
  expect(payload.exp - payload.iat).toBe(10);
  expect(payload.nbf - payload.iat).toBe(-10);
  expect(Math.abs(payload.iat - Date.now() / 1000)).toBeLessThan(60);
};
const badSignature = rej("ERR_JWS_SIGNATURE_VERIFICATION_FAILED");
const expired = rej("ERR_JWT_EXPIRED", "exp", "check_failed");
const claim = (name, reason) => rej("ERR_JWT_CLAIM_VALIDATION_FAILED", name, reason);

const cases = [
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/sign.test.ts#L20
  { id: "A01", title: "sign gives the published token", payload: U, sign: "S-bare", want: token(tokens.claim) },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/sign.test.ts#L30
  { id: "A02", title: "sign of empty claims", payload: {}, sign: "S-bare", want: token(tokens.empty) },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/sign.test.ts#L26
  { id: "A03", title: "verify the published token", payload: tokens.claim, to: "V-plain", want: ok(U) },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/sign.test.ts#L32
  { id: "A04", title: "verify the empty token", payload: tokens.empty, to: "V-plain", want: ok({}) },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/verify.test.ts#L19
  {
    id: "A05",
    title: "every setter and every policy",
    payload: { ...U, iat: 1604416018 },
    sign: "S-full",
    to: "V-full",
    want: ok(FULL, { header: { alg: "HS256", typ: "urn:example:typ" } }),
  },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/verify.test.ts#L83
  { id: "A06", title: "cut signature", payload: tokens.claim.slice(0, -3), to: "V-plain", want: badSignature },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/verify.test.ts#L368
  { id: "A07", title: "expired", payload: { exp: PAST }, sign: "S-bare", to: "V-plain", want: expired },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/verify.test.ts#L377
  {
    id: "A08",
    title: "not yet valid",
    payload: { nbf: FAR },
    sign: "S-bare",
    to: "V-plain",
    want: claim("nbf", "check_failed"),
  },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/verify.test.ts#L434
  {
    id: "A09",
    title: "exp is not a number",
    payload: { exp: null },
    sign: "S-bare",
    to: "V-plain",
    want: claim("exp", "invalid"),
  },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/verify.test.ts#L466
  {
    id: "A10",
    title: "signature before claims, to Catch by default",
    payload: { exp: 0 },
    sign: "S-bare",
    to: "V-other",
    want: caught("ERR_JWS_SIGNATURE_VERIFICATION_FAILED"),
  },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/verify.test.ts#L472
  { id: "A11", title: "exp 0", payload: { exp: 0 }, sign: "S-bare", to: "V-plain", want: expired },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/verify.test.ts#L475
  // Differs: jose accepts short HMAC keys, we need 32 bytes.
  { id: "A12", title: "short secret", payload: tokens.claim, to: "V-short", want: caught("KEY_UNUSABLE") },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/sign.test.ts#L61
  { id: "A13", title: "unknown crit", payload: tokens.crit, to: "V-plain", want: rej("ERR_JOSE_NOT_SUPPORTED") },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/unsecured.test.ts#L19
  { id: "A14", title: "alg none", payload: tokens.none, to: "V-plain", want: rej("ERR_JOSE_ALG_NOT_ALLOWED") },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/sign.test.ts#L26
  // Differs: the dialog's default Type is JWT; jose accepts.
  { id: "A15", title: "token without typ", payload: tokens.claim, to: "V-def", want: claim("typ", "check_failed") },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/verify.test.ts#L158
  {
    id: "A16",
    title: "other typ",
    payload: { ...U, iat: 1604416018 },
    sign: "S-full",
    to: "V-def",
    want: claim("typ", "check_failed"),
  },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/verify.test.ts#L510
  // Differs: exp is required by the dialog's default. "No expiry" also removes the incoming exp.
  {
    id: "A17",
    title: "exp is required",
    payload: { ...U, exp: PAST },
    sign: "S-nbf",
    to: "V-def",
    want: claim("exp", "missing"),
  },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/verify.test.ts#L510
  // A flow that omits Required claims gets the same default from the library.
  {
    id: "A17b",
    title: "exp is required of a node never opened",
    payload: U,
    sign: "S-noexp",
    to: "V-cat",
    want: caught("ERR_JWT_CLAIM_VALIDATION_FAILED"),
  },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/verify.test.ts#L349
  {
    id: "A18",
    title: "clock tolerance",
    payload: { ...U, exp: PAST },
    sign: "S-nbf",
    to: "V-tol",
    want: ok((payload) => expect(payload).toEqual({ ...U, nbf: expect.any(Number) })),
  },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/verify.test.ts#L377
  {
    id: "A19",
    title: "same token without tolerance",
    payload: { ...U, exp: PAST },
    sign: "S-nbf",
    to: "V-plain",
    want: claim("nbf", "check_failed"),
  },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/time_setters.ts#L18-L24
  {
    id: "A20",
    title: "relative times and the default header",
    payload: U,
    sign: "S-rel",
    to: "V-def",
    want: ok(relative, { hdr: { alg: "HS256", typ: "JWT" } }),
  },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/verify.test.ts#L45
  { id: "A21", title: "young enough", payload: U, sign: "S-rel", to: "V-age", want: ok(relative) },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/verify.test.ts#L228
  { id: "A22", title: "claim lists match", payload: ALL, sign: "S-bare", to: "V-claims", want: ok(ALL) },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/verify.test.ts#L299
  {
    id: "A23",
    title: "audience list in the token",
    payload: { ...ALL, aud: [AUD] },
    sign: "S-bare",
    to: "V-claims",
    want: ok({ ...ALL, aud: [AUD] }),
  },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/verify.test.ts#L495
  { id: "A24", title: "no issuer", payload: U, sign: "S-bare", to: "V-claims", want: claim("iss", "missing") },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/verify.test.ts#L495
  {
    id: "A25",
    title: "no subject",
    payload: { ...U, iss: ISS },
    sign: "S-bare",
    to: "V-claims",
    want: claim("sub", "missing"),
  },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/verify.test.ts#L495
  {
    id: "A26",
    title: "no audience",
    payload: { ...U, iss: ISS, sub: SUB },
    sign: "S-bare",
    to: "V-claims",
    want: claim("aud", "missing"),
  },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/verify.test.ts#L322
  {
    id: "A27",
    title: "wrong subject",
    payload: { ...ALL, sub: `${SUB}:2` },
    sign: "S-bare",
    to: "V-claims",
    want: claim("sub", "check_failed"),
  },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/verify.test.ts#L495
  { id: "A28", title: "max age without iat", payload: U, sign: "S-bare", to: "V-age", want: claim("iat", "missing") },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/verify.test.ts#L510
  {
    id: "A29",
    title: "required nbf is missing",
    payload: { ...U, iat: 1604416007 },
    sign: "S-bare",
    to: "V-age",
    want: claim("nbf", "missing"),
  },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/verify.test.ts#L422
  {
    id: "A30",
    title: "too old",
    payload: { ...U, nbf: 1604416028, iat: 1604416007 },
    sign: "S-bare",
    to: "V-age",
    want: rej("ERR_JWT_EXPIRED", "iat", "check_failed"),
  },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/verify.test.ts#L386
  {
    id: "A31",
    title: "issued in the future",
    payload: { ...U, nbf: 1604416028, iat: FAR },
    sign: "S-bare",
    to: "V-age",
    want: claim("iat", "check_failed"),
  },
  // https://github.com/panva/jose/blob/v6.3.1/src/lib/jwt_claims_set.ts#L304
  // Differs: our own code; jose throws a TypeError.
  { id: "A32", title: "claims are a list", payload: [], sign: "S-bare", want: caught("INVALID_CLAIMS") },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwt/encrypt.test.ts#L32
  { id: "A33", title: "a JWE to verify", payload: tokens.a128gcm, to: "V-plain", want: rej("ERR_JWS_INVALID") },
  // Ours: a previous msg.error moves to msg._error, as a Catch node does.
  {
    id: "A34",
    title: "keeps a previous error",
    payload: tokens.claim.slice(0, -3),
    to: "V-plain",
    props: { error: "previous" },
    want: {
      debug: "rejected",
      check: (msg) => {
        badSignature.check(msg);
        expect(msg._error).toBe("previous");
      },
    },
  },
];

// A trace records every action and doubles this file's time.
test.use({ trace: "off" });
test.describe("golden: sign and verify", { tag: "@local" }, () => golden({ keys, nodes, cases }));
