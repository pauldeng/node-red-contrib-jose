"use strict";
// Wrong input that a user can paste or type: one row each, one deploy per table, every row refused by name.
const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const crypto = require("node:crypto");
const { startNodeRed } = require("../helpers/node-red");
const { pem, jwk } = require("../helpers/keys");

const PKG = path.resolve(__dirname, "../..");
let nr;
test.before(async () => {
  nr = await startNodeRed({ packageDir: PKG });
});
test.after(() => nr.stop());
test.afterEach(() => nr.deploy([])); // Node-RED: a full deploy that reuses a tab and Catch id can leave that Catch node silent

const tab = { id: "tab", type: "tab", label: "invalid input" };
const inject = (targets, props = []) => ({
  id: "go", // no id may equal a type or other property value: Node-RED reads that as a config dependency
  type: "inject",
  z: "tab",
  props: [{ p: "payload" }, ...props],
  payload: "{}",
  payloadType: "json",
  wires: [targets],
});
const debug = (id) => ({
  id,
  type: "debug",
  z: "tab",
  active: true,
  tosidebar: true,
  complete: "true",
  targetType: "msg",
  wires: [],
});
const catcher = { id: "errors", type: "catch", z: "tab", scope: null, uncaught: false, wires: [["caught"]] };
const caughtFrom = (id) => nr.waitForDebug((m) => m.id === "caught" && m.msg.error.source.id === id);

const bytes = (n) => crypto.randomBytes(n).toString("base64");
const json = (value) => JSON.stringify(value);
const exported = (type, options) =>
  crypto.generateKeyPairSync(type, options).privateKey.export({ type: "pkcs8", format: "pem" });
// A line of the material that no package message can contain by chance.
const fragment = (material) => {
  const line = material.split("\n").reduce((a, b) => (b.length > a.length ? b : a));
  return line.slice(Math.floor(line.length / 4), Math.floor(line.length / 4) + 24);
};

test("every unusable key is KEY_UNUSABLE with its reason and without its material", async () => {
  const ec = await jwk.public("p256");
  const ecPrivate = await jwk.private("p256");
  const rsa = await jwk.public("rsa");
  const secret = (credential, config = {}) => [{ source: "secret", ...config }, { secret: credential }];
  const pasted = (text, extra = {}, config = {}) => [
    { source: "pem", ...config },
    { pem: text, ...extra },
  ];
  const key = (value, config = {}) => [{ source: "jwk", ...config }, { jwk: json(value) }];
  const set = (keys, algorithms = "ES256", config = {}) => [
    { source: "local-jwks", algorithms, ...config },
    { jwk: json({ keys }) },
  ];
  const remote = (url, config = {}) => [{ source: "remote-jwks", algorithms: "ES256", url, ...config }, {}];
  const encryption = { family: "encryption" };
  const https = "https://issuer.example/jwks";
  const rows = [
    [secret(""), /secret credential is empty/],
    [secret("not*base64*material*7f3a"), /not valid base64/],
    [secret("not-hex-material-7f3a", { secretEncoding: "hex" }), /not valid hex/],
    [secret("A".repeat(256 * 1024 + 1)), /secret credential is too large/],
    [secret(bytes(32), { alg: "HS384" }), /HS384 needs a secret of at least 48 bytes/],
    [secret(bytes(48), { alg: "HS512" }), /HS512 needs a secret of at least 64 bytes/],
    [pasted(""), /pem credential is empty/],
    [pasted("A".repeat(256 * 1024 + 1)), /pem credential is too large/],
    [pasted("this is not a PEM file 7f3a"), /public key or certificate could not be parsed/],
    [
      pasted("-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5IGF0IGFsbCA3ZjNh\n-----END PRIVATE KEY-----"),
      /private key could not be parsed/,
    ],
    [pasted(pem.encrypted("p256", "passphrase-7f3a")), /passphrase is required/],
    [pasted(exported("ec", { namedCurve: "secp256k1" })), /unsupported elliptic curve/],
    [pasted(exported("ed448")), /unsupported key type/],
    [pasted(pem.pkcs8("rsa1024")), /at least 2048 bits/],
    [[{ source: "jwk" }, { jwk: "not json 7f3a material" }], /JWK is not a JSON object/],
    [key({ crv: "P-256", x: ec.x, y: ec.y }), /JWK has no kty/],
    [key({ keys: [ec] }), /use the local-jwks source/],
    [key({ ...ec, use: "enc" }), /JWK use does not fit/],
    [key({ ...ec, key_ops: "verify" }), /key_ops must be an array/],
    [key({ ...ec, kty: "AKP" }), /unsupported JWK key type/],
    [key({ ...ec, crv: "secp256k1" }), /unsupported elliptic curve/],
    [key({ kty: "OKP", crv: "X448", x: ec.x }), /unsupported OKP curve/],
    [key({ ...ec, y: ec.x }), /asymmetric JWK material could not be parsed/],
    [key({ ...ec, alg: "RS256" }), /JWK alg does not fit/],
    [key({ ...rsa, alg: "RS256" }, { alg: "PS256" }), /differs from the JWK alg/],
    [key({ kty: "oct" }), /JWK k credential is empty/],
    [key({ kty: "oct", k: crypto.randomBytes(32).toString("base64url"), alg: "dir" }, encryption), /must be A256GCM/],
    [key({ ...(await jwk.private("rsa")), key_ops: ["decrypt", "unwrapKey"] }, encryption), /do not permit encrypt/],
    [key({ ...ecPrivate, key_ops: ["sign"] }), /key_ops do not permit verify/, "verify"],
    [[{ source: "local-jwks", algorithms: "ES256" }, { jwk: json([ec]) }], /JWK Set is not a JSON object/], // the bare array
    [set([]), /JWK Set has no keys/],
    [set(Array(101).fill(ec)), /more than 100 keys/],
    [set([ecPrivate]), /must not contain private material/],
    [set([{ kty: "oct", k: bytes(32) }]), /must be public asymmetric keys/],
    [set([ec], ""), /explicit algorithm list/],
    [set([ec], "HS256"), /only contain asymmetric JWS algorithms/],
    [set([{ ...ec, alg: "ES256" }], "RS256"), /outside the configured list/],
    [set([ec], "ES256, RS256"), /must declare its alg/],
    [set([ec], "RS256"), /does not fit the configured algorithm/],
    [set([await jwk.public("x25519")]), /cannot verify signatures/],
    [set([ec], "ES256", encryption), /can only verify signatures/],
    [set([ec]), /can only verify signatures/, "sign"],
    [remote(""), /JWKS URL is empty/],
    [remote("issuer.example 7f3a"), /not a valid URL/],
    [remote("https://someone:password-7f3a@issuer.example/jwks"), /must not contain credentials/],
    [remote(`${https}#fragment-7f3a`), /must not contain a fragment/],
    [remote("http://issuer.example/jwks", { allowInsecureLoopback: true }), /must use https/],
    [remote(https, { cacheSeconds: 3601 }), /cacheSeconds must be an integer from 1 to 3600/],
    [remote(https, { timeoutSeconds: 31 }), /timeoutSeconds must be an integer from 1 to 30/],
    [remote(https, encryption), /can only verify signatures/],
  ].map(([[config, credentials], reason, purpose], i) => ({
    node: `node${i}`,
    key: `key${i}`,
    purpose: purpose ?? (config.family === "encryption" ? "encrypt" : "sign"),
    config,
    credentials,
    reason,
  }));
  await nr.deploy([
    tab,
    inject(rows.map((r) => r.node)),
    catcher,
    debug("caught"),
    ...rows.flatMap((r) => [
      {
        id: r.key,
        type: "jose-key",
        family: "signing",
        alg: "auto",
        ...r.config,
        credentials: r.credentials,
      },
      { id: r.node, type: `jose-${r.purpose}`, z: "tab", key: r.key, wires: r.purpose === "verify" ? [[], []] : [[]] },
    ]),
  ]);
  const [messages] = await Promise.all([Promise.all(rows.map((r) => caughtFrom(r.node))), nr.inject("go")]);
  const logs = nr.lines.join("\n");
  for (const [i, row] of rows.entries()) {
    const { error } = messages[i].msg;
    assert.equal(error.code, "KEY_UNUSABLE", String(row.reason));
    assert.match(error.message, row.reason);
    for (const material of [...Object.values(row.credentials), row.config.url].filter(Boolean)) {
      assert.ok(!error.message.includes(fragment(material)), `message echoes material: ${row.reason}`);
      assert.ok(!logs.includes(fragment(material)), `log echoes material: ${row.reason}`);
    }
  }
});

test("wrong node settings are refused at deploy; allowed oddities still work", async () => {
  const keyNode = (id, family) => ({
    id,
    type: "jose-key",
    family,
    source: "secret",
    credentials: { secret: bytes(32) },
  });
  const octKey = (size, alg) => ({
    id: `octKey${size}`,
    type: "jose-key",
    family: "encryption",
    source: "jwk",
    credentials: { jwk: json({ kty: "oct", k: crypto.randomBytes(size).toString("base64url"), alg, use: "enc" }) },
  });
  const node = (id, type, config, wires) => ({
    id,
    type: `jose-${type}`,
    z: "tab",
    key: ["sign", "verify"].includes(type) ? "signKey" : "encKey",
    ...config,
    wires: wires ?? (["verify", "decrypt"].includes(type) ? [[], []] : [[]]),
  });
  // [node type, settings, code, status text shown at deploy]
  const refused = [
    ["sign", { ttlSeconds: 0 }],
    ["sign", { expiryMode: "absolute" }],
    ["sign", { notBeforeMode: "offset", notBeforeSeconds: 31536001 }],
    ["sign", { notBeforeMode: "absolute" }],
    ["sign", { tokenTo: "a b" }],
    ["encrypt", { ttlSeconds: "" }],
    ["verify", { clockTolerance: 301 }],
    ["verify", { maxTokenAge: 0 }],
    ["verify", { audience: ", ," }],
    ["verify", { claimsTo: "payload.__proto__.x" }],
    ["decrypt", { tokenFrom: "" }],
    ["sign", { audience: "number", audienceType: "msg" }, "INVALID_INPUT", null], // only known per message
    ["sign", { audience: "[]", audienceType: "json" }, "INVALID_INPUT", null],
    ["verify", { tokenFrom: "number" }, "NO_TOKEN", null],
    ["sign", { key: "" }, "NO_KEY_CONFIG", "no key"],
    ["sign", { key: "notAKey" }, "KEY_UNUSABLE", "key error"],
  ].map(([type, config, code = "INVALID_INPUT", status = "invalid config"], i) => ({
    id: `bad${i}`,
    type,
    config,
    code,
    status,
  }));
  const allowed = [
    node("prefixed", "sign", { tokenTo: "msg.token" }, [["prefixedOut"]]),
    node("inactive", "sign", { expiryMode: "preserve", ttlSeconds: "junk", tokenTo: "token" }, [["inactiveOut"]]),
    node("omitted", "sign", { claims: "stale", notBeforeMode: "omit", tokenTo: "token" }, [["omittedOut"]]),
    node("bare", "sign", { tokenTo: "token" }, [["bareOut"]]),
    node("octJwk32", "encrypt", { key: "octKey32", tokenTo: "token" }, [["octJwk32Out"]]),
    node("octJwk64", "encrypt", { key: "octKey64", tokenTo: "token" }, [["octJwk64Out"]]),
  ];
  const statuses = refused
    .filter((r) => r.status)
    .map((r) => nr.waitForStatus(r.id, (status) => status.text === r.status));
  await nr.deploy([
    tab,
    keyNode("signKey", "signing"),
    keyNode("encKey", "encryption"),
    octKey(32, "A256GCM"),
    octKey(64, "A256CBC-HS512"),
    { id: "notAKey", type: "tls-config" },
    inject(
      [...refused.map((r) => r.id), "prefixed", "inactive", "omitted", "octJwk32", "octJwk64", "makeBare"],
      [
        { p: "number", v: "5", vt: "num" },
        { p: "stale", v: '{"nbf":4102444800}', vt: "json" },
      ],
    ),
    catcher,
    debug("caught"),
    ...refused.map((r) => node(r.id, r.type, r.config)),
    ...allowed,
    {
      id: "makeBare",
      type: "function",
      z: "tab",
      func: 'msg.payload = Object.assign(Object.create(null), { sub: "bare" }); return msg;',
      outputs: 1,
      wires: [["bare"]],
    },
    ...allowed.map((n) => debug(`${n.id}Out`)),
  ]);
  await Promise.all(statuses);
  const [errors, outputs] = await Promise.all([
    Promise.all(refused.map((r) => caughtFrom(r.id))),
    Promise.all(allowed.map((n) => nr.waitForDebug((m) => m.id === `${n.id}Out`))),
    nr.inject("go"),
  ]);
  for (const [i, row] of refused.entries()) assert.equal(errors[i].msg.error.code, row.code, json(row.config));
  const [prefixed, , omitted, bare, octJwk32, octJwk64] = outputs.map((o) => o.msg);
  const claims = (msg) => JSON.parse(Buffer.from(msg.token.split(".")[1], "base64url"));
  assert.ok(claims(prefixed).exp, "msg.token is the message property token");
  assert.equal(claims(omitted).nbf, undefined);
  assert.equal(claims(bare).sub, "bare");
  // An oct JWK names the content encryption in its alg.
  const enc = (msg) => JSON.parse(Buffer.from(msg.token.split(".")[0], "base64url")).enc;
  assert.deepEqual([enc(octJwk32), enc(octJwk64)], ["A256GCM", "A256CBC-HS512"]);
});
