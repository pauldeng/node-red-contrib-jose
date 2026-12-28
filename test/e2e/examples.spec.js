"use strict";
// Each shipped example, as a user runs it: Import dialog, Deploy, the canvas Inject button, the Debug sidebar.
const fs = require("node:fs");
const path = require("node:path");
const { test, expect } = require("@playwright/test");
const D = require("./drive");
const { hs256, secrets, tokens, pemKeys, keySets } = require("../fixtures/jose-samples");

const EXAMPLES = path.resolve(__dirname, "../../examples");
const PACKAGE_TYPES = Object.keys(require("../../package.json")["node-red"].nodes);
const ecPrivate = keySets.privateKeys.find((key) => key.kty === "EC");
const ecPublicSet = { keys: keySets.published.keys.filter((key) => key.kid === ecPrivate.kid) };
const SAMPLE_KEYS = [hs256.secret, secrets.secret64, pemKeys.rsaPrivate, JSON.stringify(ecPrivate)];
const files = fs.readdirSync(EXAMPLES).filter((f) => f.endsWith(".json"));
const load = (file) => JSON.parse(fs.readFileSync(path.join(EXAMPLES, file), "utf8"));
const CLAIMS = { "urn:example:claim": true, iss: hs256.issuer, aud: hs256.audience };
const NEW_CLAIMS = { ...CLAIMS, iat: expect.any(Number), exp: expect.any(Number) };

let nr;
test.beforeAll(async () => {
  nr = await D.startEditorRuntime();
});
test.afterAll(() => nr?.stop());
test.use({ viewport: { width: 1440, height: 900 } });

test("the examples use every node type and hold no key material but jose's samples", () => {
  const nodes = files.flatMap(load);
  expect([...new Set(nodes.map((n) => n.type))]).toEqual(expect.arrayContaining(PACKAGE_TYPES));
  for (const n of nodes.filter((n) => n.credentials)) {
    expect(n.type, n.id).toBe("jose-key");
    for (const value of Object.values(n.credentials)) expect(SAMPLE_KEYS, n.id).toContain(value);
  }
  const served = nodes.filter((n) => n.type === "template").map((n) => JSON.parse(n.template));
  expect(served).toEqual([ecPublicSet]);
});

// Import one example and Deploy it. The only edit is the port in examples that call this Node-RED itself.
async function run(page, file) {
  const nodes = JSON.parse(JSON.stringify(load(file)).replaceAll("127.0.0.1:1880", `127.0.0.1:${nr.port}`));
  await D.openEditor(page, nr);
  await D.importFlow(page, nodes);
  const ids = nodes.filter((n) => n.z).map((n) => n.id);
  // The editor computes node widths when it draws them.
  await page.waitForFunction((ids) => ids.every((id) => window.RED.nodes.node(id)?.w), ids);
  const offGrid = await page.evaluate(
    (ids) =>
      ids
        .map((id) => window.RED.nodes.node(id))
        .filter((n) => (n.x - n.w / 2) % 20 || n.y % 20)
        .map((n) => n.id),
    ids,
  );
  expect(offGrid, "nodes off the 20 px grid").toEqual([]);
  await D.deploy(page);
}

// For the visual review: the canvas with the flow's comment in the Information sidebar and the Debug messages.
async function screenshot(page, file) {
  // The editor's tips cover the comment text.
  await page.evaluate(() => window.RED.actions.invoke("core:toggle-show-tips", false));
  await page.locator(`[id="${load(file).find((n) => n.type === "comment").id}"]`).click();
  await expect(page.locator(".red-ui-notification")).toHaveCount(0, { timeout: 15_000 });
  await page.screenshot({ path: path.join(__dirname, "screenshots", `example-${file.slice(0, 2)}.png`) });
}

// Click one inject and return what two debug nodes show for it.
async function injectBoth(page, inject, first, second) {
  let b;
  const a = await D.nextDebug(page, first, async () => {
    b = await D.nextDebug(page, second, () => D.inject(page, inject));
  });
  return [a, b];
}

const expectNewClaims = (claims) => {
  expect(claims).toEqual(NEW_CLAIMS);
  expect(claims.exp - claims.iat).toBe(7200);
};

test("01: signs jose's published token, and a new one", async ({ page }) => {
  const file = "01-sign-and-verify-hs256.json";
  await run(page, file);
  const [token, claims] = await injectBoth(page, "jose_ex1_pub_inject", "jose_ex1_pub_token", "jose_ex1_pub_claims");
  expect(token).toBe(hs256.token);
  expect(claims).toEqual(hs256.claims);
  expectNewClaims(await D.nextDebug(page, "jose_ex1_claims", () => D.inject(page, "jose_ex1_inject")));
  await screenshot(page, file);
});

test("02: decrypts jose's published token, and a new one", async ({ page }) => {
  const file = "02-encrypt-and-decrypt.json";
  expect(load(file).find((n) => n.id === "jose_ex2_pub_inject").payload).toBe(tokens.cbc);
  await run(page, file);
  const published = await D.nextDebug(page, "jose_ex2_pub_claims", () => D.inject(page, "jose_ex2_pub_inject"));
  expect(published).toEqual({ ...hs256.claims, iat: 1669055989 });
  expectNewClaims(await D.nextDebug(page, "jose_ex2_claims", () => D.inject(page, "jose_ex2_inject")));
  await screenshot(page, file);
});

test("03: signs and verifies with jose's RSA key", async ({ page }) => {
  const file = "03-rs256-pem-key.json";
  await run(page, file);
  const [token, claims] = await injectBoth(page, "jose_ex3_inject", "jose_ex3_token", "jose_ex3_claims");
  expect(JSON.parse(Buffer.from(token.split(".")[0], "base64url"))).toEqual({ alg: "RS256", typ: "JWT" });
  expectNewClaims(claims);
  await screenshot(page, file);
});

test("04: verifies against the key set that the flow serves", async ({ page }) => {
  const file = "04-verify-with-remote-jwks.json";
  await run(page, file);
  const [token, claims] = await injectBoth(page, "jose_ex4_inject", "jose_ex4_token", "jose_ex4_claims");
  expect(JSON.parse(Buffer.from(token.split(".")[0], "base64url"))).toMatchObject({
    alg: "ES256",
    kid: ecPrivate.kid,
  });
  expectNewClaims(claims);
  const served = await fetch(`${nr.base}/jose-example-jwks`);
  expect(await served.json()).toEqual(ecPublicSet);
  await screenshot(page, file);
});

test("05: protects an endpoint with 200, 401 and 503", async ({ page }) => {
  const file = "05-http-bearer-auth.json";
  await run(page, file);
  const [token, answer] = await injectBoth(page, "jose_ex5_inject", "jose_ex5_token", "jose_ex5_answer");
  expectNewClaims(answer);
  await screenshot(page, file);

  const url = `${nr.base}/jose-example-protected`;
  const get = (authorization) =>
    fetch(url, { headers: authorization ? { authorization } : {}, signal: AbortSignal.timeout(5_000) });
  expect((await get(`Bearer ${token}`)).status).toBe(200);
  for (const authorization of [undefined, `Bearer ${token.slice(0, -3)}`, "Basic abc"]) {
    const denied = await get(authorization);
    expect(denied.status, authorization).toBe(401);
    expect(await denied.json()).toEqual({ error: "invalid_token" });
  }

  await D.setKey(page, "jose_ex5_key", { secret: "" });
  await D.deploy(page);
  const unavailable = await get(`Bearer ${token}`);
  expect(unavailable.status, "a configuration fault must also answer the request").toBe(503);
  expect(await unavailable.json()).toEqual({ error: "service_unavailable" });
});
