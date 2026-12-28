"use strict";
// Smoke test of the whole user path: build, configure, Deploy, Inject, read; then break it and see the rejection.
const { randomBytes } = require("node:crypto");
const { test, expect } = require("@playwright/test");
const D = require("./drive");

let nr;
test.beforeAll(async () => {
  nr = await D.startEditorRuntime();
});
test.afterAll(() => nr?.stop());

test("sign and verify from the dialogs to the Debug sidebar, then a rejection", async ({ page }) => {
  const { id, nodes, add } = D.testFlow(test.info().repeatEachIndex);
  add("start", "inject", 120, 200, [["sign"]], { payload: '{"sub":"alice"}', payloadType: "json" });
  add("sign", "jose-sign", 300, 200, [["verify"]]);
  add("verify", "jose-verify", 500, 200, [["claims"], ["rejected"]]);
  add("claims", "debug", 700, 160);
  add("rejected", "debug", 700, 240, [], { complete: "error" });
  await D.openEditor(page, nr);
  await D.importFlow(page, nodes);
  await D.setKey(page, "_ADD_", {
    name: id("key"),
    source: "secret",
    secretEncoding: "base64url",
    secret: randomBytes(32).toString("base64url"),
  });
  await D.setNode(page, id("sign"), {
    key: id("key"),
    issuer: "urn:test:issuer",
    audience: { type: "json", value: '["urn:test:audience"]' },
  });
  await D.setNode(page, id("verify"), { key: id("key"), audience: "urn:test:audience", failureMode: "output" });
  await D.deploy(page);
  const run = () => D.inject(page, id("start"));
  expect(await D.nextDebug(page, id("claims"), run)).toMatchObject({
    sub: "alice",
    iss: "urn:test:issuer",
    aud: ["urn:test:audience"],
  });

  await D.setNode(page, id("verify"), { audience: "urn:test:other" });
  await D.deploy(page);
  expect(await D.nextDebug(page, id("rejected"), run)).toMatchObject({
    code: "ERR_JWT_CLAIM_VALIDATION_FAILED",
    claim: "aud",
  });
});
