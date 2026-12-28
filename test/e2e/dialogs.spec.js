"use strict";
/* global $ */
// The five dialogs in the real editor: layout, tabs, saved values, validation and help. One Node-RED for the file.
const { test, expect } = require("@playwright/test");
const crypto = require("node:crypto");
const path = require("node:path");
const E = require("./editor");
const { startNodeRed } = require("../helpers/node-red");

let nr;
test.beforeAll(async () => {
  nr = await startNodeRed({ packageDir: path.resolve(__dirname, "../..") });
});
test.afterAll(async () => {
  await nr?.stop();
});

const OPERATIONS = ["sign1", "verify1", "encrypt1", "decrypt1"];
const key = (id, family) => ({
  id,
  type: "jose-key",
  name: family,
  family,
  source: "secret",
  alg: "auto",
  secretEncoding: "base64",
  credentials: { secret: crypto.randomBytes(32).toString("base64") },
});
// The operation nodes omit every optional property: the runtime accepts that, so the dialogs must too.
const node = (id, keyId) => ({
  id,
  type: `jose-${id.slice(0, -1)}`,
  z: "tab1",
  key: keyId,
  wires: id.startsWith("sign") || id.startsWith("encrypt") ? [[]] : [[], []],
});
const flow = [
  { id: "tab1", type: "tab", label: "dialogs" },
  key("key1", "signing"),
  key("key2", "encryption"),
  node("sign1", "key1"),
  node("verify1", "key1"),
  node("encrypt1", "key2"),
  node("decrypt1", "key2"),
];

async function open(page, theme = "light", size = { width: 800, height: 600 }) {
  await nr.deploy(flow);
  await page.setViewportSize(size);
  await E.gotoEditor(page, nr, theme);
}
const invalid = (page) => page.locator(".red-ui-tray-content .input-error");
const typed = (page, name, method = "value", value) =>
  page.evaluate(
    ([n, m, v]) => $(`#node-input-${n}`).typedInput(...(v === null ? [m] : [m, v])),
    [name, method, value ?? null],
  );

// Every field of a tab has one left edge and one width, and no label wraps.
async function assertAligned(page) {
  const { fields, wrapped } = await page.evaluate(() => {
    const visible = (el) => el.offsetParent !== null;
    const rows = [...document.querySelectorAll(".jose-dialog .form-row")].filter(visible);
    return {
      fields: rows
        .map((row) =>
          row.querySelector(
            ':scope > input:not([type="checkbox"]):not([type="hidden"]), :scope > select, :scope > div',
          ),
        )
        .filter((el) => el && visible(el) && !el.matches(".form-tips"))
        .map((el) => {
          const box = el.getBoundingClientRect();
          return `${Math.round(box.x)}+${Math.round(box.width)}`;
        }),
      wrapped: rows
        .map((row) => row.querySelector("label"))
        .filter((label) => label && (label.scrollWidth > label.clientWidth || label.offsetHeight > 30))
        .map((label) => label.textContent.trim()),
    };
  });
  expect(fields.length).toBeGreaterThan(1);
  expect([...new Set(fields)], "one left edge and width").toHaveLength(1);
  expect(wrapped, "wrapped or cut labels").toEqual([]);
}

for (const [theme, size] of [
  ["light", { width: 800, height: 600 }],
  ["dark", { width: 1440, height: 900 }],
])
  test(`every dialog opens clean and aligned (${theme} ${size.width}px)`, async ({ page }) => {
    await open(page, theme, size);
    for (const id of OPERATIONS) {
      // Valid on the canvas before the dialog was ever open.
      expect(await page.evaluate((id) => RED.nodes.node(id).valid, id), `${id} valid`).toBe(true);
      await E.openNode(page, id);
      await expect(E.tabLink(page, "general")).toHaveAttribute("aria-selected", "true");
      for (const tab of ["general", "advanced"]) {
        await E.tabLink(page, tab).click();
        await expect(invalid(page)).toHaveCount(0);
        await assertAligned(page);
        await E.assertNoOverflow(page);
        if (tab === "general") {
          const [name, footer] = await Promise.all(
            ["#node-input-name", ".red-ui-tray-footer"].map((selector) => page.locator(selector).boundingBox()),
          );
          expect(name.y + name.height, `${id}: Name is above the footer`).toBeLessThanOrEqual(footer.y);
        }
        await page.screenshot({ path: `test/e2e/screenshots/${id.slice(0, -1)}-${tab}-${theme}.png` });
      }
      await E.closeDialog(page, { save: false });
    }
    await E.openConfig(page, "jose-key", "key1");
    await expect(invalid(page)).toHaveCount(0);
    await assertAligned(page);
    await E.assertNoOverflow(page);
    await page.screenshot({ path: `test/e2e/screenshots/jose-key-${theme}.png` });
    await E.closeDialog(page, { save: false, config: true });
  });

test("omitted properties show the runtime defaults and a rename saves them", async ({ page }) => {
  await open(page);
  for (const id of OPERATIONS) {
    const producer = id.startsWith("sign") || id.startsWith("encrypt");
    await E.openNode(page, id);
    await expect(page.locator("#node-input-typ")).toHaveValue("JWT");
    if (producer) {
      await expect(page.locator("#node-input-expiryMode")).toHaveValue("ttl");
      await expect(page.locator("#node-input-ttlSeconds")).toHaveValue("3600");
      await expect(page.locator("#node-input-notBeforeMode")).toHaveValue("preserve");
      await expect(page.locator("#node-input-issuedAt")).toBeChecked();
    } else {
      await expect(page.locator("#node-input-failureMode")).toHaveValue("catch");
      await expect(page.locator("#node-input-requiredClaims")).toHaveValue("exp");
      await expect(page.locator("#node-input-stripBearer")).toBeChecked({ checked: id === "verify1" });
    }
    await page.fill("#node-input-name", "renamed");
    await E.closeDialog(page);
    const saved = await page.evaluate((id) => {
      const n = RED.nodes.node(id);
      return n.type.endsWith("sign") || n.type.endsWith("encrypt") ? [n.claims, n.tokenTo] : [n.tokenFrom, n.claimsTo];
    }, id);
    expect(saved, id).toEqual(["payload", "payload"]);
  }
});

test("values on both tabs survive save and reopen, and cancel keeps them", async ({ page }) => {
  await open(page);

  await E.openNode(page, "sign1");
  await expect(page.locator("#node-input-expiresAt")).toBeHidden();
  await page.selectOption("#node-input-expiryMode", "absolute");
  await expect(page.locator("#node-input-ttlSeconds")).toBeHidden();
  await page.fill("#node-input-expiresAt", "1700000000");
  await E.tabLink(page, "advanced").click();
  await typed(page, "issuer", "value", "https://issuer.example");
  await typed(page, "jti", "type", "uuid");
  await E.closeDialog(page);
  await E.openNode(page, "sign1");
  await expect(page.locator("#node-input-expiresAt")).toHaveValue("1700000000");
  await expect(page.locator("#node-input-ttlSeconds")).toHaveValue("3600"); // hidden value is kept
  expect(await typed(page, "issuer")).toBe("https://issuer.example");
  expect(await typed(page, "jti", "type")).toBe("uuid");
  await E.closeDialog(page, { save: false });

  await E.openNode(page, "verify1");
  await page.fill("#node-input-audience", "api, worker");
  await page.selectOption("#node-input-failureMode", "output");
  await E.tabLink(page, "advanced").click();
  await page.uncheck("#node-input-stripBearer");
  await page.fill("#node-input-requiredClaims", "exp, sub");
  await page.fill("#node-input-clockTolerance", "30");
  await typed(page, "headerTo", "value", "header");
  await E.closeDialog(page);
  await E.openNode(page, "verify1");
  await expect(page.locator("#node-input-audience")).toHaveValue("api, worker");
  await expect(page.locator("#node-input-failureMode")).toHaveValue("output");
  await expect(page.locator("#node-input-stripBearer")).not.toBeChecked();
  await expect(page.locator("#node-input-requiredClaims")).toHaveValue("exp, sub");
  await expect(page.locator("#node-input-clockTolerance")).toHaveValue("30");
  expect(await typed(page, "headerTo")).toBe("header");
  await page.fill("#node-input-audience", "cancelled");
  await E.closeDialog(page, { save: false });
  await E.openNode(page, "verify1");
  await expect(page.locator("#node-input-audience")).toHaveValue("api, worker");
  await page.fill("#node-input-audience", "");
  await E.closeDialog(page);
  await E.openNode(page, "verify1");
  await expect(page.locator("#node-input-audience")).toHaveValue("");
  await E.closeDialog(page, { save: false });
});

test("a tab with an invalid visible field has a dot until the field is valid", async ({ page }) => {
  await open(page);
  const dot = /jose-tab-error/;

  await E.openNode(page, "verify1");
  await E.tabLink(page, "advanced").click();
  await page.fill("#node-input-clockTolerance", "999");
  await page.locator("#node-input-clockTolerance").dispatchEvent("change");
  await E.tabLink(page, "general").click();
  await expect(E.tabLink(page, "advanced")).toHaveClass(dot);
  await expect(E.tabLink(page, "advanced")).toHaveAttribute("title", /invalid/);
  await expect(E.tabLink(page, "general")).not.toHaveClass(dot);
  await E.tabLink(page, "advanced").click();
  await page.locator("#node-input-clockTolerance").hover();
  await expect(page.locator(".red-ui-popover")).toContainText("0 to 300 seconds");
  await page.fill("#node-input-clockTolerance", "30");
  await page.locator("#node-input-clockTolerance").dispatchEvent("change");
  await expect(E.tabLink(page, "advanced")).not.toHaveClass(dot);
  await typed(page, "headerTo", "value", "payload.header");
  await expect(E.tabLink(page, "advanced")).toHaveClass(dot);
  await expect(page.locator("#node-input-headerTo + .red-ui-typedInput-container")).toHaveAttribute(
    "title",
    "Overlaps Claims to",
  );
  await E.closeDialog(page, { save: false });

  // A missing key gives its reason too.
  await E.openNode(page, "sign1");
  await page.selectOption("#node-input-key", "_ADD_");
  await expect(E.tabLink(page, "general")).toHaveClass(dot);
  await page.locator("#node-input-key").hover();
  await expect(page.locator(".red-ui-popover").filter({ hasText: "Key" })).toBeVisible();
  await E.closeDialog(page, { save: false });

  // A field of an inactive mode does not count.
  await E.openNode(page, "sign1");
  await page.selectOption("#node-input-expiryMode", "absolute");
  await expect(E.tabLink(page, "general")).toHaveClass(dot);
  await page.selectOption("#node-input-expiryMode", "preserve");
  await expect(E.tabLink(page, "general")).not.toHaveClass(dot);
  await E.closeDialog(page, { save: false });
});

test("tabs work from the keyboard", async ({ page }) => {
  await open(page);
  await E.openNode(page, "sign1");
  await E.tabLink(page, "general").focus();
  await page.keyboard.press("Tab");
  await expect(E.tabLink(page, "advanced")).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.locator("#node-input-typ")).toBeVisible();
  await expect(E.tabLink(page, "advanced")).toHaveAttribute("aria-selected", "true");
  await expect(E.tabLink(page, "general")).toHaveAttribute("aria-selected", "false");
  await E.tabLink(page, "general").press(" ");
  await expect(page.locator("#node-input-typ")).toBeHidden();
  await expect(E.tabLink(page, "general")).toHaveAttribute("aria-selected", "true");
  await E.closeDialog(page, { save: false });
});

test("jose-key shows the rows of the source, gives reasons and keeps typed values", async ({ page }) => {
  await open(page);
  await E.openConfig(page, "jose-key", "key1");
  const field = (name) => page.locator(`#node-config-input-${name}`);
  const options = () => field("alg").locator("option").allTextContents();
  // Node-RED validates on change, which fill alone does not send.
  const set = async (name, value) => {
    await field(name).fill(value);
    await field(name).dispatchEvent("change");
  };
  const reason = async (name, text) => {
    await expect(field(name)).toHaveClass(/input-error/);
    await field(name).hover();
    await expect(page.locator(".red-ui-popover").filter({ hasText: text })).toBeVisible();
    await page.mouse.move(0, 0); // the popover would cover the next control
  };

  expect(await options()).toContain("HS256");
  await page.selectOption("#node-config-input-family", "encryption");
  expect(await options()).toContain("dir");
  expect(await options()).not.toContain("HS256");

  await page.selectOption("#node-config-input-source", "pem");
  await expect(field("secretEncoding")).toBeHidden();
  await expect(field("pem")).toBeVisible();

  await page.selectOption("#node-config-input-source", "jwk");
  await expect(page.locator("#jose-jwk-label")).toHaveText("JWK");
  await set("jwk", "{nope");
  await reason("jwk", "Invalid JSON");
  for (const accepted of ["${JOSE_JWK}", "__PWRD__", '{"kty":"oct"}']) {
    await set("jwk", accepted);
    await expect(field("jwk")).not.toHaveClass(/input-error/);
  }
  await set("jwk", "{nope");
  await page.selectOption("#node-config-input-source", "secret"); // the inactive text is not checked
  await expect(invalid(page)).toHaveCount(0);

  await page.selectOption("#node-config-input-source", "local-jwks");
  await expect(page.locator("#jose-jwk-label")).toHaveText("JWK Set");
  await expect(field("alg")).toBeHidden();
  await expect(field("jwk")).toHaveValue("{nope");
  await reason("family", "A key set can only verify signatures");
  await set("jwk", "");
  await page.selectOption("#node-config-input-source", "remote-jwks");
  await expect(field("jwk")).toBeHidden();
  await reason("family", "A key set can only verify signatures");
  await expect(field("family")).toHaveValue("encryption");
  await page.selectOption("#node-config-input-family", "signing");
  await expect(field("family")).not.toHaveClass(/input-error/);

  await set("url", "http://127.0.0.1:1880/jwks");
  await reason("url", "Use https");
  await page.check("#node-config-input-allowInsecureLoopback");
  await expect(field("url")).not.toHaveClass(/input-error/);
  await set("url", "https://user:pw@issuer.example/jwks");
  await reason("url", "Remove the user name");
  await set("url", "https://issuer.example/jwks");
  await set("algorithms", "HS256");
  await reason("algorithms", "Only RS");
  await set("algorithms", "ES256, RS256");
  await set("cacheSeconds", "9999");
  await reason("cacheSeconds", "1 to 3600 seconds");
  await set("cacheSeconds", "120");
  await set("timeoutSeconds", "3");
  await expect(invalid(page)).toHaveCount(0);
  await assertAligned(page);
  await E.assertNoOverflow(page);
  await E.closeDialog(page, { config: true });
  await E.openConfig(page, "jose-key", "key1");
  await expect(field("source")).toHaveValue("remote-jwks");
  await expect(field("url")).toHaveValue("https://issuer.example/jwks");
  await expect(field("algorithms")).toHaveValue("ES256, RS256");
  await expect(field("cacheSeconds")).toHaveValue("120");
  await expect(field("timeoutSeconds")).toHaveValue("3");
  await expect(field("allowInsecureLoopback")).toBeChecked();
  await E.closeDialog(page, { save: false, config: true });
});

test("an invalid imported key family opens without breaking the editor", async ({ page }) => {
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await nr.deploy(flow.map((n) => (n.id === "key1" ? { ...n, family: "invalid" } : n)));
  await E.gotoEditor(page, nr);
  await E.openConfig(page, "jose-key", "key1");
  await expect(page.locator("#node-config-input-source")).toBeVisible();
  expect(errors).toEqual([]);
  await page.selectOption("#node-config-input-family", "signing");
  await expect(page.locator("#node-config-input-alg")).toHaveValue("auto");
  await E.closeDialog(page, { config: true });
});

test("validators follow the runtime rules without a dialog", async ({ page }) => {
  await open(page);
  const rows = await page.evaluate(() => {
    const rows = [];
    const check = (id, field, value, expected, extra = {}) => {
      const node = RED.nodes.node(id);
      let actual;
      try {
        actual = node._def.defaults[field].validate?.call({ ...node, ...extra }, value) ?? true;
      } catch {
        actual = "threw";
      }
      rows.push({ name: `${id}.${field} ${JSON.stringify([value, extra])}`, actual, expected });
    };
    for (const [id, field] of [
      ["sign1", "tokenTo"],
      ["encrypt1", "tokenTo"],
      ["verify1", "claimsTo"],
      ["decrypt1", "claimsTo"],
    ]) {
      check(id, field, undefined, true);
      check(id, field, "", false);
      check(id, field, "__proto__.x", false);
      check(id, field, "payload.__proto__", false);
      check(id, field, "payload.__proto__safe", true);
    }
    for (const id of ["sign1", "encrypt1"]) {
      check(id, "ttlSeconds", undefined, true, { expiryMode: "ttl" });
      check(id, "notBeforeSeconds", undefined, true, { notBeforeMode: "offset" });
      check(id, "expiresAt", undefined, false, { expiryMode: "absolute" });
      check(id, "notBeforeAt", undefined, false, { notBeforeMode: "absolute" });
      check(id, "expiresAt", undefined, true, { expiryMode: "ttl" });
      check(id, "notBeforeAt", undefined, true, { notBeforeMode: "preserve" });
    }
    for (const id of ["verify1", "decrypt1"]) {
      check(id, "headerTo", "header", false, { claimsTo: 42 });
      check(id, "issuer", ", ,", false);
      check(id, "clockTolerance", null, false);
      check(id, "clockTolerance", true, false);
      check(id, "maxTokenAge", 31536001, true);
      check(id, "headerTo", "result.sub.header", false, { claimsTo: "msg.result" });
      check(id, "headerTo", "msg.result", false, { claimsTo: "result" });
      check(id, "headerTo", "msg.result.header", false, { claimsTo: "msg.result" });
      check(id, "headerTo", "msg.msg.result.header", false, { claimsTo: "msg.msg.result" });
      check(id, "headerTo", "result", true, { claimsTo: "msg.msg.result" });
    }
    const remote = { source: "remote-jwks", url: "https://issuer.example/jwks" };
    for (const value of [null, "true", 1, true, [1], {}]) {
      check("key1", "cacheSeconds", value, value === 1, remote);
      check("key1", "timeoutSeconds", value, value === 1, remote);
      check("key1", "allowInsecureLoopback", value, typeof value === "boolean", remote);
    }
    check("key1", "alg", "invalid-inactive", true, { source: "local-jwks" });
    check("key1", "family", undefined, true);
    check("key1", "alg", undefined, true);
    return rows;
  });
  for (const row of rows) expect(row.actual, row.name).toBe(row.expected);
});

test("the help of every node renders its property lists", async ({ page }) => {
  await open(page);
  for (const type of ["jose-key", "jose-sign", "jose-verify", "jose-encrypt", "jose-decrypt"]) {
    await page.evaluate((type) => RED.sidebar.help.show(type), type);
    const help = page.locator(".red-ui-help").filter({ visible: true }).first();
    await expect(help).toContainText("References");
    expect(await help.innerText(), `${type}: raw list marker`).not.toMatch(/^\s*: |: \w+ \([^)]*\) :/m);
    // Inputs and Outputs, and verify/decrypt have one list for each of their two outputs.
    const lists = { "jose-key": 0, "jose-sign": 2, "jose-encrypt": 2, "jose-verify": 3, "jose-decrypt": 3 };
    await expect(help.locator("dl.message-properties")).toHaveCount(lists[type]);
  }
});
