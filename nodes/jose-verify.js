"use strict";
const jose = require("jose");
const { attach, consumerSetup, consume } = require("../lib/operation");

module.exports = function (RED) {
  function JoseVerifyNode(config) {
    RED.nodes.createNode(this, config);
    attach(RED, this, RED.nodes.getNode(config.key), {
      kind: "consume",
      purpose: "verify",
      family: "signing",
      setup: () => consumerSetup(config, { stripBearer: true }),
      run: (ctx) =>
        consume(ctx, (token, key, state, options) =>
          jose.jwtVerify(token, key, { ...options, algorithms: state.algorithms }),
        ),
    });
  }
  RED.nodes.registerType("jose-verify", JoseVerifyNode);
};
