"use strict";
const jose = require("jose");
const { attach, producerSetup, produce } = require("../lib/operation");

module.exports = function (RED) {
  function JoseSignNode(config) {
    RED.nodes.createNode(this, config);
    attach(RED, this, RED.nodes.getNode(config.key), {
      kind: "produce",
      purpose: "sign",
      family: "signing",
      setup: () => producerSetup(config),
      run: (ctx) =>
        produce(ctx, { create: (claims) => new jose.SignJWT(claims), finalize: (jwt, key) => jwt.sign(key) }),
    });
  }
  RED.nodes.registerType("jose-sign", JoseSignNode);
};
