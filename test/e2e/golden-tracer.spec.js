"use strict";
// jose's published HS256 sample through the real editor: import, dialogs, Deploy, Inject, Debug sidebar.
const { test, expect } = require("@playwright/test");
const D = require("./drive");
const { hs256 } = require("../fixtures/jose-samples");

let nr;
test.beforeAll(async () => {
  nr = await D.startEditorRuntime();
});
test.afterAll(() => nr?.stop());

// One flow and one Deploy for both cases:
// claims -> sign -> token debug and verify -> claims debug, and the published token -> verify.
test("sign gives exactly jose's published token and verify accepts it", async ({ page }) => {
  const { id, nodes, add } = D.testFlow(test.info().repeatEachIndex);
  nodes.push({ id: id("key"), type: "jose-key", name: "jose sample" });
  add("claims in", "inject", 120, 200, [["sign"]], { payload: JSON.stringify(hs256.claims), payloadType: "json" });
  add("sign", "jose-sign", 300, 200, [["token", "verify"]], { key: id("key") });
  add("token", "debug", 500, 140);
  add("token in", "inject", 300, 320, [["verify"]], { payload: hs256.token, payloadType: "str" });
  add("verify", "jose-verify", 500, 260, [["claims"], []], { key: id("key") });
  add("claims", "debug", 700, 260);

  await D.openEditor(page, nr);
  await D.importFlow(page, nodes);
  await D.setKey(page, id("key"), { source: "secret", secret: hs256.secret, secretEncoding: "utf8" });
  await D.setNode(page, id("sign"), { expiryMode: "omit", issuedAt: false, typ: "" });
  await D.setNode(page, id("verify"), { typ: "", requiredClaims: "", issuer: hs256.issuer, audience: hs256.audience });
  await D.deploy(page);

  let claims;
  const token = await D.nextDebug(page, id("token"), async () => {
    claims = await D.nextDebug(page, id("claims"), () => D.inject(page, id("claims in")));
  });
  expect(token).toBe(hs256.token);
  expect(claims).toEqual(hs256.claims);
  expect(await D.nextDebug(page, id("claims"), () => D.inject(page, id("token in")))).toEqual(hs256.claims);
});
