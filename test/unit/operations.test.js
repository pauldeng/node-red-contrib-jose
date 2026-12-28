"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const { EventEmitter, once } = require("node:events");
const { util } = require("@node-red/util");
const { loadMaterial, keyFor } = require("../../lib/keys");
const states = {
  signing: loadMaterial({ source: "secret" }, { secret: crypto.randomBytes(32).toString("base64") }),
  encryption: loadMaterial(
    { family: "encryption", source: "secret" },
    { secret: crypto.randomBytes(32).toString("base64") },
  ),
};
const FAMILY = { sign: "signing", verify: "signing", encrypt: "encryption", decrypt: "encryption" };
const RACED = ["sign", "decrypt"]; // one producer and one consumer: all four share the handler

function operation(type, config = {}, evaluate) {
  const state = states[FAMILY[type]];
  const key = { type: "jose-key", state, keyFor: (p) => keyFor(state, p) };
  const handlers = {};
  const logs = [];
  let Constructor;
  require(`../../nodes/jose-${type}`)({
    nodes: {
      createNode(node) {
        node.on = (name, fn) => (handlers[name] = fn);
        node.status = () => {};
        node.debug = (text) => logs.push(text);
      },
      getNode: () => key,
      registerType: (_, ctor) => (Constructor = ctor),
    },
    util: { ...util, ...(evaluate ? { evaluateNodeProperty: evaluate } : {}) },
  });
  new Constructor(config);
  return { handlers, logs };
}

// Unit only: a close race cannot be forced in a flow.
for (const type of RACED) {
  for (const late of ["resolve", "reject"]) {
    test(`${type}: close during evaluation settles once and ignores late ${late}`, async () => {
      let callback;
      const { handlers, logs } = operation(type, {}, (_value, _type, _node, _msg, cb) => {
        callback = cb;
      });
      const done = [];
      const pending = handlers.input(
        { payload: {} },
        () => assert.fail("sent after close"),
        (e) => done.push(e),
      );
      let closed = 0;
      handlers.close(false, () => closed++);
      assert.equal(closed, 1);
      assert.equal(done.length, 1);
      assert.equal(done[0].code, "NODE_CLOSING");
      callback(late === "reject" ? { code: "ERR_UNRECOGNIZED", message: "PRIVATE" } : null, {});
      await pending;
      assert.equal(done.length, 1);
      assert.deepEqual(logs, [], "no late diagnostics");
    });
  }
}

// Unit only: send cannot be made to throw in a flow.
test("a send failure still completes the input exactly once", async () => {
  const { handlers } = operation("sign");
  const done = [];
  await handlers.input(
    { payload: {} },
    () => {
      throw new Error("PRIVATE");
    },
    (e) => done.push(e),
  );
  assert.equal(done.length, 1);
  assert.equal(done[0]?.code, "OUTPUT_INVALID");
  assert.doesNotMatch(done[0].message, /PRIVATE/);
});

// Unit only: a close race; after close, decrypt must not leave plaintext on the message.
for (const type of RACED) {
  for (const late of ["resolve", "reject"]) {
    test(
      `${type}: close during crypto suppresses late ${late} without changing the message`,
      { timeout: 5000 },
      async (t) => {
        const jose = require("jose");
        const state = states[FAMILY[type]];
        const key = keyFor(state, type);
        let payload = { sub: "PRIVATE_CRYPTO_RESULT" };
        if (type === "decrypt")
          payload = await new jose.EncryptJWT(payload)
            .setProtectedHeader({ alg: "dir", enc: "A256GCM", typ: "JWT" })
            .setExpirationTime("1h")
            .encrypt(key);
        const gate = new EventEmitter();
        const entered = once(gate, "entered", { signal: AbortSignal.timeout(4000) });
        const subtle = crypto.webcrypto.subtle;
        const native = subtle[type];
        t.mock.method(subtle, type, async function (...args) {
          const result = await native.apply(this, args);
          const released = once(gate, "release");
          gate.emit("entered");
          await released;
          if (late === "reject") throw new DOMException("PRIVATE_CRYPTO_ERROR", "OperationError");
          return result;
        });
        const { handlers, logs } = operation(type, { failureMode: "output" });
        const msg = { payload, retained: "unchanged" };
        const done = [];
        const sent = [];
        const pending = handlers.input(
          msg,
          (value) => sent.push(value),
          (error) => done.push(error),
        );
        try {
          await entered;
          let closed = 0;
          handlers.close(false, () => closed++);
          assert.equal(closed, 1);
          assert.equal(done.length, 1);
          assert.equal(done[0].code, "NODE_CLOSING");
        } finally {
          gate.emit("release");
          await pending;
        }
        assert.equal(done.length, 1);
        assert.deepEqual(sent, []);
        assert.deepEqual(logs, []);
        assert.deepEqual(msg, { payload, retained: "unchanged" });
      },
    );
  }
}
