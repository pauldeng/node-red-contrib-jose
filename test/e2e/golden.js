"use strict";
// One golden spec file: one Node-RED, one imported flow, the dialogs, one Deploy, then one test per case.
// Each case is one Inject click and one read of the Debug sidebar.
const { test, expect } = require("@playwright/test");
const D = require("./drive");
const { emoji: EMO } = require("../fixtures/jose-samples");

const PRODUCERS = ["jose-sign", "jose-encrypt"];
// Everything the imported JSON may say about a jose node: no option and no credential.
const IMPORTED = ["id", "type", "z", "name", "x", "y", "wires", "key"];

// What a case expects. `payload` is a value for toEqual, or a function that makes its own assertions.
const token = (value) => ({ debug: "token", check: (got) => expect(got).toBe(value) });
const ok = (payload, { hdr, header } = {}) => ({
  debug: "ok",
  hdr,
  check: (msg) => {
    if (typeof payload === "function") payload(msg.payload);
    else expect(msg.payload).toEqual(payload);
    if (header) expect(msg.header).toEqual(header);
  },
});
const rej = (code, claim, reason) => ({
  debug: "rejected",
  check: (msg) => {
    expect(msg.error).toEqual({ code, message: expect.any(String), ...(claim && { claim, reason }) });
    expect(typeof msg.payload, "the token stays, no claims").toBe("string");
  },
});
const caught = (code) => ({ debug: "catch", check: (msg) => expect(msg.error.code).toBe(code) });
// `payload` when the node sets the times itself, 3600 s apart by default.
const timed = (claims) => (payload) => {
  expect(payload).toMatchObject(claims);
  expect(payload.exp - payload.iat).toBe(3600);
};

// `keys()`: key name -> dialog fields. `nodes`: name -> [type, key, dialog fields]; no fields = never opened.
// `cases`: { id, title, payload, sign?: producer, to?: consumer, props?, want }.
function golden({ keys, nodes, cases, before, after }) {
  let nr;
  let page;
  let id;

  const click = (c) => D.inject(page, id(c.id));

  async function run(c) {
    let value;
    let jwt;
    const read = async () => (value = await D.nextDebug(page, id(c.want.debug), () => click(c)));
    if (c.want.hdr) jwt = await D.nextDebug(page, id("token"), read);
    else await read();
    c.want.check(value, jwt); // `jwt`: the producer's token, read only when the case gives `hdr`
    if (c.want.hdr) expect(JSON.parse(Buffer.from(jwt.split(".")[0], "base64url"))).toEqual(c.want.hdr);
  }

  test.beforeAll(async ({ browser }) => {
    await before?.();
    nr = await D.startEditorRuntime();
    const flow = D.testFlow(test.info().workerIndex);
    id = flow.id;
    const material = keys();
    for (const name of Object.keys(material)) flow.nodes.push({ id: id(name), type: "jose-key", name });
    const consumers = [];
    Object.entries(nodes).forEach(([name, [type, key]], i) => {
      const producer = PRODUCERS.includes(type);
      if (!producer) consumers.push(name);
      const wires = producer ? [["token", "router"]] : [["ok"], ["rejected"]];
      flow.add(name, type, producer ? 450 : 800, 60 + i * 40, wires, { key: id(key) });
    });
    cases
      .filter((c) => !c.run)
      .forEach((c, i) => {
        const extra = { ...(c.to && { route: c.to }), ...c.props };
        const text = typeof c.payload === "string";
        flow.add(c.id, "inject", 100 + 150 * Math.floor(i / 18), 60 + 40 * (i % 18), [[c.sign ?? "router"]], {
          props: [{ p: "payload" }, ...Object.entries(extra).map(([p, v]) => ({ p, v, vt: "str" }))],
          payload: text ? c.payload : JSON.stringify(c.payload),
          payloadType: text ? "str" : "json",
        });
      });
    // An inject without a route stops here: its case reads only the token.
    flow.add(
      "router",
      "switch",
      620,
      500,
      consumers.map((name) => [name]),
      {
        property: "route",
        propertyType: "msg",
        rules: consumers.map((name) => ({ t: "eq", v: name, vt: "str" })),
        checkall: "false",
        outputs: consumers.length,
      },
    );
    flow.add("token", "debug", 1000, 60);
    for (const [i, name] of ["ok", "rejected", "catch"].entries())
      flow.add(name, "debug", 1000, 120 + 60 * i, [], { complete: "true", targetType: "full" });
    flow.add("errors", "catch", 800, 700, [["catch"]], { scope: null, uncaught: false });
    for (const node of flow.nodes.filter((n) => n.type.startsWith("jose-"))) {
      const allowed = [...IMPORTED, ...Object.keys(D.BASE[node.type] ?? {})];
      expect(allowed, `imported ${node.name}`).toEqual(expect.arrayContaining(Object.keys(node)));
    }

    page = await browser.newPage({ viewport: { width: 1600, height: 1000 } });
    await D.openEditor(page, nr);
    await D.importFlow(page, flow.nodes);
    for (const [name, fields] of Object.entries(material)) await D.setKey(page, id(name), fields);
    for (const [name, [, , fields]] of Object.entries(nodes)) if (fields) await D.setNode(page, id(name), fields);
    await D.deploy(page);
  });

  test.afterAll(async () => {
    await nr?.stop(); // first: a failed page.close must not leave Node-RED running
    await after?.();
    await page?.close();
  });

  for (const c of cases) test(`${c.id} ${c.title}`, () => (c.run ? c.run(run) : run(c)));
}

module.exports = { EMO, golden, token, ok, rej, caught, timed };
