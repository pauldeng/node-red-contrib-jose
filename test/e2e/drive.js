"use strict";
// Drive the real editor only through what a user can do: import, dialogs, Deploy, the canvas Inject button and
// the Debug sidebar. Node ids must be unique per test: one Node-RED serves a whole spec file.
const path = require("node:path");
const { expect } = require("@playwright/test");
const E = require("./editor");
const { startNodeRed } = require("../helpers/node-red");

// A larger debugMaxLength lets the Debug sidebar give long tokens in full.
const startEditorRuntime = () =>
  startNodeRed({ packageDir: path.resolve(__dirname, "../.."), settings: { debugMaxLength: 20_000 } });

// Fields an exported node always has; without them the editor marks an imported node invalid and asks to confirm.
const PRODUCER = { claims: "payload", claimsType: "msg", tokenTo: "payload", tokenToType: "msg" };
const CONSUMER = { tokenFrom: "payload", tokenFromType: "msg", claimsTo: "payload", claimsToType: "msg" };
const BASE = {
  inject: { props: [{ p: "payload" }], repeat: "", once: false, onceDelay: 0.1, topic: "" },
  debug: { active: true, tosidebar: true, complete: "payload" },
  "jose-sign": PRODUCER,
  "jose-encrypt": PRODUCER,
  "jose-verify": CONSUMER,
  "jose-decrypt": CONSUMER,
};

// Build the JSON for importFlow. `suffix` must be unique per test run. Wires and `id()` take short node names.
// Never give a node a property value equal to an id: Node-RED then reports a circular config dependency.
function testFlow(suffix) {
  const id = (name) => `${name}_${suffix}`;
  const nodes = [{ id: id("tab"), type: "tab", label: "test flow" }];
  const add = (name, type, x, y, wires = [], props = {}) =>
    nodes.push({
      id: id(name),
      type,
      z: id("tab"),
      name,
      x,
      y,
      wires: wires.map((output) => output.map(id)),
      ...BASE[type],
      ...props,
    });
  return { id, nodes, add };
}

// Load the editor without animations, which only cost test time. `deploy` needs a page loaded this way.
async function openEditor(page, nr) {
  await E.gotoEditor(page, nr);
  await page.addStyleTag({ content: "*, *::before, *::after { transition: none !important; }" });
  await page.evaluate(() => {
    window.jQuery.fx.off = true;
    window.driveDeployed = [];
    // The editor's response arrives before the runtime has started the flows; this notification marks the start.
    // Subscribe once: every subscribe replays the last notification.
    RED.comms.subscribe("notification/runtime-deploy", (topic, msg) => window.driveDeployed.push(msg.revision));
  });
}

// Import a flow (it must hold one `tab` node) through the Import dialog and show that tab.
async function importFlow(page, nodes) {
  const tabId = nodes.find((n) => n.type === "tab").id;
  const text = page.locator("#red-ui-clipboard-dialog-import-text");
  await page.keyboard.press("Control+i");
  await text.fill(JSON.stringify(nodes));
  await text.press("End"); // the Import button is enabled by a key event only
  await page.locator("#red-ui-clipboard-dialog-ok").click();
  await expect(text).toBeHidden();
  const tab = page.locator(`#red-ui-tab-${tabId} a`);
  const copy = page.getByRole("button", { name: "Import copy" });
  await expect(tab.or(copy).first()).toBeVisible();
  // Ids clash with a flow that is already there: the copy gets new ids, so find its nodes by name or label.
  if (await copy.isVisible()) {
    await copy.click();
    await page.locator("#red-ui-workspace-tabs a.red-ui-tab-label").last().click();
  } else await tab.click();
}

// If a control is in a hidden tab pane, click the tab that shows it.
async function reveal(page, control) {
  if (await control.isVisible()) return;
  const panes = await control.evaluate((el) => {
    const ids = [];
    for (let e = el.parentElement; e; e = e.parentElement) if (e.id) ids.unshift(e.id);
    return ids;
  });
  for (const id of panes) {
    const link = page.locator(`.red-ui-tray a[href="#${id}"]`);
    if ((await link.count()) && !(await control.isVisible())) await link.click();
  }
}

// Set one dialog control. `value` is a string (JSON as text too) or boolean, or { type, value } for a typedInput.
async function setField(page, selector, value) {
  const field = page.locator(selector);
  const typed = page.locator(`${selector} + .red-ui-typedInput-container`);
  const isTyped = (await typed.count()) > 0;
  const control = isTyped ? typed.locator(".red-ui-typedInput-input") : field;
  await reveal(page, isTyped ? typed : field);
  const spec = typeof value === "object" ? value : { value };
  if (spec.type) {
    await typed.locator(".red-ui-typedInput-type-select").click();
    await page.locator(`.red-ui-typedInput-options:visible a[value="${spec.type}"]`).click();
    if (spec.value === undefined) return;
  }
  const kind = await control.evaluate((el) => (el.tagName === "SELECT" ? "select" : el.type));
  if (kind === "checkbox") return control.setChecked(spec.value);
  if (kind === "select-one" || kind === "select") return control.selectOption(String(spec.value)); // value or label
  // The tray moves the focus shortly after it opens, which can lose a fill: repeat until the value holds.
  await expect(async () => {
    await control.fill(String(spec.value));
    await control.blur();
    await expect(field).toHaveValue(String(spec.value), { timeout: 500 });
  }).toPass({ timeout: 10_000 });
}

// Fields are set in the order given: put a mode select before the fields that it shows.
async function setNode(page, id, fields) {
  await E.openNode(page, id);
  for (const [name, value] of Object.entries(fields)) await setField(page, `#node-input-${name}`, value);
  await E.closeDialog(page);
}

// `configId` is an existing key configuration, or "_ADD_" to create one (give it a `name`, then pick it by that name).
async function setKey(page, configId, options) {
  await E.openConfig(page, "jose-key", configId);
  // `family` rebuilds the algorithm list and `source` shows the rows, so set them first.
  const first = ["name", "family", "source"].filter((k) => k in options);
  for (const name of new Set([...first, ...Object.keys(options)]))
    await setField(page, `#node-config-input-${name}`, options[name]);
  await E.closeDialog(page, { config: true });
}

async function deploy(page) {
  // The revision does not cover credentials, so an earlier notification can carry the same one.
  await page.evaluate(() => (window.driveDeployed = []));
  const [response] = await Promise.all([
    // No response means the editor asks to confirm, for example because of an invalid node.
    page.waitForResponse((r) => r.request().method() === "POST" && r.url().endsWith("/flows"), { timeout: 15_000 }),
    page.locator("#red-ui-header-button-deploy").click(),
  ]);
  expect(response.ok(), "deploy failed").toBe(true);
  const { rev } = await response.json();
  await page.waitForFunction((rev) => window.driveDeployed.includes(rev), rev);
  await expect(page.locator(".red-ui-deploy-button-spinner")).toBeHidden();
  // Close the success toast, which covers the top of the canvas.
  const toast = page.locator(".red-ui-notification").filter({ hasText: "Successfully deployed" });
  await toast.first().click();
  await expect(toast).toHaveCount(0);
}

async function inject(page, id) {
  const button = page.locator(`[id="${id}"] .red-ui-flow-node-button`);
  await expect(button).not.toHaveClass(/red-ui-flow-node-button-(disabled|stopped)/);
  await button.locator(".red-ui-flow-node-button-button").click();
}

const debugMessages = (page, id) => page.locator(`.red-ui-debug-msg-node-${id}`);

// Run `action`, then return the next value that debug node `id` shows, read with the sidebar's "copy value" button.
// Strings come back as strings, everything else parsed from JSON. To read two nodes of one action, nest the calls.
async function nextDebug(page, id, action) {
  await page.context().grantPermissions(["clipboard-read", "clipboard-write"]);
  if (!(await page.locator(".red-ui-debug-content-list").isVisible())) {
    await page.keyboard.press("Control+g");
    await page.keyboard.press("d");
  }
  const seen = await debugMessages(page, id).count();
  await action();
  const message = debugMessages(page, id).nth(seen);
  const row = message.locator(".red-ui-debug-msg-payload .red-ui-debug-msg-row").first();
  await expect(message, `no message from debug node ${id}`).toBeVisible({ timeout: 10_000 });
  await row.hover();
  await row.locator(".red-ui-debug-msg-tools-copy button:has(.fa-clipboard)").first().click();
  const text = await page.evaluate(() => navigator.clipboard.readText());
  const format = await message.locator(".red-ui-debug-msg-topic").innerText();
  const length = format.match(/string\[(\d+)\]/)?.[1];
  if (length === undefined) return JSON.parse(text);
  expect(text.length, "the Debug sidebar cut the string").toBe(Number(length));
  return text;
}

module.exports = {
  BASE,
  startEditorRuntime,
  testFlow,
  openEditor,
  importFlow,
  setKey,
  setNode,
  deploy,
  inject,
  nextDebug,
};
