"use strict";
const jose = require("jose");
const { attach, producerSetup, produce } = require("../lib/operation");

module.exports = function (RED) {
  function JoseEncryptNode(config) {
    RED.nodes.createNode(this, config);
    attach(RED, this, RED.nodes.getNode(config.key), {
      kind: "produce",
      purpose: "encrypt",
      family: "encryption",
      setup: () => producerSetup(config),
      run: (ctx) =>
        produce(ctx, { create: (claims) => new jose.EncryptJWT(claims), finalize: (jwt, key) => jwt.encrypt(key) }),
    });
  }
  RED.nodes.registerType("jose-encrypt", JoseEncryptNode);
};
