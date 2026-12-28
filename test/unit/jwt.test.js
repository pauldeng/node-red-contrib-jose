"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { parsePath, preflight, writeOutputs, rejectMsg } = require("../../lib/jwt");
const { coded } = require("../../lib/errors");
const { util } = require("@node-red/util");

// Unit only: only a Function node builds these shapes; they keep claims off the message after a failed write.
test("preflight rejects scalar, array, accessor, frozen, sealed and read-only destinations without mutating", () => {
  const frozen = { payload: Object.freeze({}) };
  const sealed = { payload: Object.seal({ other: 1 }) };
  const readOnly = { payload: {} };
  Object.defineProperty(readOnly.payload, "claims", {
    value: 1,
    writable: false,
    enumerable: true,
    configurable: true,
  });
  const accessor = { payload: {} };
  Object.defineProperty(accessor.payload, "claims", { get: () => 1, enumerable: true });
  for (const [msg, path, re] of [
    [{ payload: "scalar" }, "payload.claims", /not a plain object/],
    [{ payload: [] }, "payload.claims", /not a plain object/],
    [{ payload: null }, "payload.claims", /not a plain object/],
    [frozen, "payload.claims", /cannot create/],
    [sealed, "payload.claims", /cannot create/],
    [readOnly, "payload.claims", /read-only/],
    [accessor, "payload.claims", /accessor/],
    [Object.freeze({}), "payload", /cannot create/],
  ]) {
    const before = JSON.stringify(msg);
    assert.throws(() => preflight(msg, path.split(".")), { code: "OUTPUT_INVALID", message: re }, path);
    assert.equal(JSON.stringify(msg), before);
  }
  preflight({ payload: "scalar" }, ["payload"]);
  preflight({}, ["payload", "deep", "er"]);
  preflight({ payload: { claims: 1 } }, ["payload", "claims"]);
  const msg = Object.defineProperty({ payload: "" }, "error", { value: "previous", writable: false });
  assert.throws(() => rejectMsg(msg, coded("NO_TOKEN")), { code: "OUTPUT_INVALID" });
  assert.equal(msg._error, undefined, "rejection writes are preflighted together");
});

test("writeOutputs preflights every destination before the first write", () => {
  const RED = { util };
  const msg = { payload: "token", req: {}, msg: "scalar" };
  assert.throws(
    () =>
      writeOutputs(RED, msg, [
        [["header"], { alg: "HS256" }],
        [["payload", "claims"], {}],
      ]),
    { code: "OUTPUT_INVALID" },
  );
  assert.deepEqual(
    msg,
    { payload: "token", req: {}, msg: "scalar" },
    "nothing written when a later destination is invalid",
  );
  for (const path of ["msg.payload.claims", "msg.msg.payload"]) {
    assert.throws(() => writeOutputs(RED, msg, [[parsePath(path, "claimsTo"), {}]]), { code: "OUTPUT_INVALID" });
  }
  assert.deepEqual(msg, { payload: "token", req: {}, msg: "scalar" }, "a msg. prefix does not bypass the preflight");
  writeOutputs(RED, msg, [
    [["header"], { alg: "HS256" }],
    [["payload"], { sub: "a" }],
  ]);
  assert.deepEqual(msg, { payload: { sub: "a" }, req: {}, msg: "scalar", header: { alg: "HS256" } });
});
