// Local measurement, not a gate: `npm run profile` (about a minute). Real Node-RED, inspected over CDP.
// Numbers depend on the machine and on what else it is running.
import crypto from "node:crypto";
import { once } from "node:events";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";

const require = createRequire(import.meta.url);
const { startNodeRed } = require("../test/helpers/node-red");
const { pairs } = require("../test/helpers/keys");
const ROOT = path.resolve(import.meta.dirname, "..");
const ROOT_URL = pathToFileURL(ROOT).href; // the inspector reports scripts as file URLs
const WINDOW = 10; // messages in flight; a closed loop, so latency is not just the queue of one large burst

const DRIVER = `const now = ph.performance.now();
if (msg.start !== undefined) {
  context.set("run", { start: now, end: now + msg.start, inflight: ${WINDOW}, latency: [] });
  for (let i = 0; i < ${WINDOW}; i++) node.send([{ payload: { sub: "profile" }, t0: ph.performance.now() }, null]);
  return null;
}
const run = context.get("run");
if (msg.payload?.sub !== "profile") throw new Error("claims did not survive the round trip");
run.latency.push(now - msg.t0);
if (now < run.end) return [{ payload: { sub: "profile" }, t0: now }, null];
if (--run.inflight) return null;
run.latency.sort((a, b) => a - b);
const at = (q) => run.latency[Math.floor(q * (run.latency.length - 1))];
return [null, { payload: { n: run.latency.length, ms: now - run.start, p50: at(0.5), p95: at(0.95) } }];`;

const secret = () => ({ source: "secret", credentials: { secret: crypto.randomBytes(32).toString("base64") } });
const scenarios = [
  { name: "sign -> verify HS256", types: ["jose-sign", "jose-verify"], key: { family: "signing", ...secret() } },
  {
    name: "sign -> verify RS256",
    types: ["jose-sign", "jose-verify"],
    key: {
      family: "signing",
      source: "pem",
      credentials: { pem: pairs.rsa.privateKey.export({ type: "pkcs8", format: "pem" }) },
    },
  },
  {
    name: "encrypt -> decrypt dir",
    types: ["jose-encrypt", "jose-decrypt"],
    key: { family: "encryption", ...secret() },
  },
];

function flow({ name, types: [produce, consume], key }, i) {
  const z = `tab${i}`;
  const node = (id, type, props, ...wires) => ({ id: `${id}${i}`, type, z, wires, ...props });
  const debug = (id, complete) =>
    node(id, "debug", { active: true, tosidebar: true, complete, targetType: "msg", name: id });
  return [
    { id: z, type: "tab", label: name },
    { id: `key${i}`, type: "jose-key", ...key },
    node("go", "inject", { props: [] }, [`drive${i}`]),
    node(
      "drive",
      "function",
      { func: DRIVER, outputs: 2, libs: [{ var: "ph", module: "perf_hooks" }] },
      [`make${i}`],
      [`done${i}`],
    ),
    node("make", produce, { key: `key${i}` }, [`read${i}`]),
    node("read", consume, { key: `key${i}` }, [`drive${i}`], []),
    node("catch", "catch", { scope: null }, [`failed${i}`]),
    debug("done", "payload"),
    debug("failed", "error"),
  ];
}

// Sends one DevTools command to the Node-RED child and returns its result. One command at a time; no domain that
// emits events is enabled, so the next message is the reply.
async function cdp(socket, method, params) {
  const reply = once(socket, "message", { signal: AbortSignal.timeout(30_000) });
  socket.send(JSON.stringify({ id: 1, method, params }));
  const [event] = await reply;
  const { error, result } = JSON.parse(event.data);
  if (error) throw new Error(`${method}: ${error.message}`);
  return result;
}

async function load(nr, i, ms) {
  const report = nr.waitForDebug((m) => m.id === `done${i}` || m.id === `failed${i}`, ms + 30_000);
  const inject = nr.api("POST", `/inject/go${i}`, { __user_inject_props__: [{ p: "start", v: `${ms}`, vt: "num" }] });
  const [result] = await Promise.all([report, inject]);
  if (result.id === `failed${i}`) throw new Error(`${scenarios[i].name}: ${JSON.stringify(result.msg)}`);
  return result.msg;
}

function ownShare({ nodes, samples, timeDeltas }) {
  const self = new Map();
  samples.forEach((id, i) => self.set(id, (self.get(id) ?? 0) + timeDeltas[i]));
  let busy = 0;
  let own = 0;
  const functions = new Map();
  for (const { id, callFrame } of nodes) {
    const time = self.get(id) ?? 0;
    if (callFrame.functionName === "(idle)") continue;
    busy += time;
    if (!["lib", "nodes"].some((dir) => callFrame.url.startsWith(`${ROOT_URL}/${dir}/`))) continue;
    own += time;
    const where = `${callFrame.functionName || "(anonymous)"} ${path.basename(callFrame.url)}:${callFrame.lineNumber + 1}`;
    functions.set(where, (functions.get(where) ?? 0) + time);
  }
  const percent = (time) => `${((100 * time) / busy).toFixed(1)}%`;
  const top = [...functions].sort((a, b) => b[1] - a[1]).slice(0, 3);
  return `${percent(own)}; top: ${top.map(([name, time]) => `${name} ${percent(time)}`).join(", ")}`;
}

process.env.NODE_OPTIONS = `${process.env.NODE_OPTIONS ?? ""} --inspect=127.0.0.1:0`;
const nr = await startNodeRed({ packageDir: ROOT });
let socket;
try {
  const url = nr.lines.join("\n").match(/Debugger listening on (ws:\S+)/)?.[1];
  if (!url) throw new Error("Node-RED did not open an inspector");
  socket = new WebSocket(url);
  await once(socket, "open", { signal: AbortSignal.timeout(10_000) });
  await nr.deploy(scenarios.flatMap(flow));
  console.log(
    `${os.cpus()[0]?.model}, ${os.availableParallelism()} CPUs, Node ${process.version}, ${WINDOW} messages in flight\n`,
  );

  await cdp(socket, "Profiler.enable");
  await cdp(socket, "Profiler.setSamplingInterval", { interval: 200 });
  for (const [i, { name }] of scenarios.entries()) {
    await load(nr, i, 1500); // warm up
    const r = await load(nr, i, 6000);
    await cdp(socket, "Profiler.start");
    await load(nr, i, 4000);
    const { profile } = await cdp(socket, "Profiler.stop");
    console.log(
      `${name}: ${Math.round((1000 * r.n) / r.ms)} msg/s, p50 ${r.p50.toFixed(2)} ms, p95 ${r.p95.toFixed(2)} ms`,
    );
    console.log(`  own code CPU ${ownShare(profile)}\n`);
  }

  const heap = [];
  for (let window = 0; window < 6; window++) {
    await Promise.all(scenarios.map((_, i) => load(nr, i, 3000)));
    await cdp(socket, "HeapProfiler.collectGarbage");
    await cdp(socket, "HeapProfiler.collectGarbage");
    const { result } = await cdp(socket, "Runtime.evaluate", { expression: "process.memoryUsage().heapUsed" });
    heap.push((result.value / 2 ** 20).toFixed(1));
  }
  console.log(`Heap after GC, MB, after each 3 s window of all three loads: ${heap.join(" ")}`);
} finally {
  socket?.close(); // an attached inspector keeps the child from exiting
  await nr.stop();
}
