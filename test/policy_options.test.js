// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)
//
// The options of the calls that change something: which of them go out, and which are refused.
// These run against a small HTTP server on this machine, so they see every request that leaves the SDK.
import { test, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { egress, identity, policy, register, revoke, WhisperError, withEgress } from "../index.js";

const apiKey = "whisper_live_TESTKEY";
const DONE = { ok: true, result: { columns: ["key", "value"], rows: [["default", "deny"]] } };

let sent;
const server = createServer((req, res) => {
  let body = "";
  req.on("data", (d) => (body += d));
  req.on("end", () => {
    sent.push(JSON.parse(body).query);
    res.writeHead(200, { "content-type": "application/json", connection: "close" });
    res.end(JSON.stringify(DONE));
  });
});

before(async () => {
  await new Promise((up) => server.listen(0, "127.0.0.1", up));
  server.unref();
  process.env.WHISPER_CONTROL_URL = `http://127.0.0.1:${server.address().port}/api/query`;
  process.env.WHISPER_BIN = "/bin/false"; // register() starts the CLI: here it must not get that far
});
after(() => server.close());
beforeEach(() => {
  sent = [];
});

const GOES_OUT = [
  [{ agent: "scout", block: ["x.com"] }, "agent:'scout',block:['x.com']"],
  [{ agent: " 2a04:2a01:1::9 ", default: "deny" }, "agent:'2a04:2a01:1::9',default:'deny'"],
  [{ address: "2a04:2a01:1::9", allow: ["z.com"] }, "address:'2a04:2a01:1::9',allow:['z.com']"],
  [{ agent: "scout" }, "agent:'scout'"], // reads that agent's policy
  [{ block: "x.com", default: "allow" }, "block:'x.com',default:'allow'"],
  [{ block: [], allow: ["z.com"] }, "allow:['z.com']"],
  [{ default: null, allow: null, block: undefined }, ""],
  [{ timeout: 5000 }, ""],
];
for (const [given, args] of GOES_OUT) {
  test(`policy sends {${args}}`, async () => {
    await policy({ apiKey, ...given });
    assert.deepEqual(sent, [`CALL whisper.agents({op:'policy', args:{${args}}})`]);
  });
}

const refusal = (named) => (e) => e instanceof WhisperError && e.message.includes(`"${named}"`) && e.message.includes("nothing was sent");

const REFUSED = [
  ["agent", { agent: undefined }],
  ["agent", { agent: null }],
  ["agent", { agent: "" }],
  ["agent", { agent: "  " }],
  ["agent", { agent: 7 }],
  ["agent", { agent: ["scout"] }],
  ["address", { address: "" }],
  ["address", { agent: "scout", address: "2a04:2a01:1::9" }],
  ["agnet", { agnet: "scout" }],
  ["id", { id: "scout" }],
  ["key", { key: "whisper_live_OTHER" }],
  ["bundles", { bundles: ["ads"] }],
  ["block", { block: { 0: "x.com" } }],
  ["allow", { allow: 7 }],
  ["block", { block: () => 1 }],
  ["block", { block: { length: 0, 0: "x.com" } }],
  ["default", { default: false }],
];
for (const [named, extra] of REFUSED) {
  test(`policy refuses ${JSON.stringify(extra, (_, v) => (v === undefined ? "undefined" : v))}`, async () => {
    await assert.rejects(() => policy({ apiKey, block: ["x.com"], ...extra }), refusal(named));
    assert.deepEqual(sent, []);
  });
}

test("an option that an object inherits is read like its own", async () => {
  const base = { agent: "scout" };
  await policy(Object.assign(Object.create(base), { apiKey, block: ["x.com"] }));
  assert.deepEqual(sent, ["CALL whisper.agents({op:'policy', args:{agent:'scout',block:['x.com']}})"]);
});

const GETTER = { "a getter": class { get agnet() { return "scout"; } }, "a getter it inherits": class extends (class { get agnet() { return "scout"; } }) {} };
for (const [what, Options] of Object.entries(GETTER)) {
  test(`policy refuses ${what} that it does not know, and reads one that it knows`, async () => {
    await assert.rejects(() => policy(Object.assign(new Options(), { apiKey, block: ["x.com"] })), refusal("agnet"));
    assert.deepEqual(sent, []);
    class Known { get agent() { return "scout"; } }
    await policy(Object.assign(new Known(), { apiKey, block: ["x.com"] }));
    assert.deepEqual(sent, ["CALL whisper.agents({op:'policy', args:{agent:'scout',block:['x.com']}})"]);
  });
}

test("policy refuses an unknown option that is inherited, hidden or a symbol", async () => {
  const given = { apiKey, block: ["x.com"] };
  await assert.rejects(() => policy(Object.assign(Object.create({ agnet: "scout" }), given)), refusal("agnet"));
  await assert.rejects(() => policy(Object.defineProperty({ ...given }, "agnet", { value: "scout", enumerable: false })), refusal("agnet"));
  await assert.rejects(() => policy({ ...given, [Symbol("agent")]: "scout" }), refusal("Symbol(agent)"));
  const bare = Object.assign(Object.create(null), { agnet: "scout" });
  await assert.rejects(() => policy(Object.assign(Object.create(bare), given)), refusal("agnet"));
  await assert.rejects(() => policy(Object.assign(Object.create({ [Symbol("agent")]: "scout" }), given)), refusal("Symbol(agent)"));
  assert.deepEqual(sent, []);
  await policy(Object.assign(Object.create(null), given, { agent: "scout" }));
  assert.deepEqual(sent, ["CALL whisper.agents({op:'policy', args:{agent:'scout',block:['x.com']}})"]);
});

const nothingSent = (e) => e instanceof WhisperError && e.message.includes("nothing was sent");
const MORE_ARGUMENTS = {
  "policy, with an agent": () => policy({ apiKey, block: ["x.com"] }, { agent: "scout" }),
  "policy, with a name": () => policy({ apiKey, block: ["x.com"] }, "scout"),
  "policy, with a key": () => policy({ apiKey, block: ["x.com"] }, { apiKey: "whisper_live_OTHER" }),
  identity: () => identity({ apiKey, label: "scout" }, { apiKey: "whisper_live_OTHER" }),
  "revoke by options": () => revoke({ apiKey, agent: "scout" }, { apiKey: "whisper_live_OTHER" }),
  "revoke by name": () => revoke("scout", { apiKey }, { apiKey: "whisper_live_OTHER" }),
  register: () => register("scout", {}, { newKey: true }),
  egress: () => egress({}, { agent: "scout" }),
  "withEgress, the options behind the function": () => withEgress(() => {}, { agent: "scout" }),
  "withEgress, a third one": () => withEgress({}, () => {}, { agent: "scout" }),
  "policy, a number and then an agent": () => policy({ apiKey, block: ["x.com"] }, 0, { agent: "scout" }),
  "policy, a number and then a list": () => policy({ apiKey, block: ["x.com"] }, 0, ["scout"]),
};
for (const [call, run] of Object.entries(MORE_ARGUMENTS)) {
  test(`${call}: an argument past the last one is refused`, async () => {
    await assert.rejects(run, nothingSent);
    assert.deepEqual(sent, []);
  });
}

test("a name in place of the options is refused", async () => {
  await assert.rejects(() => policy("scout"), nothingSent);
  await assert.rejects(() => identity("scout"), nothingSent);
  assert.deepEqual(sent, []);
});

test("the calls can be handed to whatever maps a list", async () => {
  process.env.WHISPER_API_KEY = apiKey;
  try {
    await Promise.all(["scout", "other"].map(revoke));
    await Promise.all([{ label: "scout" }, { label: "other" }].map(identity));
    await Promise.all([{ agent: "scout" }, { agent: "other" }].map(policy));
    await Promise.all(Array.from(["scout", "other"], revoke)); // hands over the value and the index
    const all = [];
    new Set(["scout", "other"]).forEach((...given) => all.push(revoke(...given)));
    await Promise.all(all);
  } finally {
    delete process.env.WHISPER_API_KEY;
  }
  assert.equal(sent.length, 10);
});

const IDENTITY_REFUSED = [
  ["address", { label: "scout", address: "2a04:2a01:1::9" }],
  ["address", { label: "scout", release: false, address: "2a04:2a01:1::9" }],
  ["label", { release: true, address: "2a04:2a01:1::9", label: "scout" }],
  ["contact_email", { release: true, address: "2a04:2a01:1::9", contact_email: "ops@acme.co" }],
  ["release", { release: "false", address: "2a04:2a01:1::9" }],
];
for (const [named, given] of IDENTITY_REFUSED) {
  test(`identity refuses ${JSON.stringify(given)}`, async () => {
    await assert.rejects(() => identity({ apiKey, ...given }), refusal(named));
    assert.deepEqual(sent, []);
  });
}

test("egress refuses an option it does not know, and an agent without a name", async () => {
  await assert.rejects(() => egress({ agnet: "scout" }), refusal("agnet"));
  await assert.rejects(() => egress({ agent: " " }), (e) => e instanceof WhisperError && e.message.includes("nothing was started"));
  for (const known of [undefined, {}, { agent: undefined }, { agent: "scout", tier: "socks5", setEnv: false, timeout: 5000 }]) {
    await assert.rejects(() => egress(known), (e) => !e.message.includes("nothing was")); // gets as far as the CLI, which fails here
  }
});

const OTHERS = {
  "revoke by options": ["reverse", () => revoke({ agent: "scout", reverse: true, apiKey })],
  "revoke by name": ["reverse", () => revoke("scout", { reverse: true, apiKey })],
  "revoke by name, with a second agent": ["agent", () => revoke("scout", { agent: "other", apiKey })],
  identity: ["email", () => identity({ label: "scout", email: "ops@acme.co", apiKey })],
  register: ["email", () => register("scout", { email: "ops@acme.co" })],
};
for (const [call, [named, run]] of Object.entries(OTHERS)) {
  test(`${call} refuses an option it does not know`, async () => {
    await assert.rejects(run, refusal(named));
    assert.deepEqual(sent, []);
  });
}

test("register takes newKey as true or false only", async () => {
  await assert.rejects(() => register("scout", { newKey: "false" }), refusal("newKey"));
});

test("every option the calls do know still passes", async () => {
  await policy({ default: "deny", allow: ["z.com"], block: ["x.com"], apiKey, timeout: 5000 });
  await identity({ label: "scout", contact_email: "ops@acme.co", apiKey, timeout: 5000 });
  await identity({ release: true, address: "2a04:2a01:1::9", label: "", contact_email: null, apiKey, timeout: 5000 });
  await revoke({ agent: "scout", apiKey, timeout: 5000 });
  await revoke("scout", { apiKey, timeout: 5000 });
  assert.equal(sent.length, 5);
  // register() knows its options too: it gets as far as the CLI, which fails here
  await assert.rejects(() => register("scout", { newKey: true, timeout: 5000 }), (e) => !e.message.includes("nothing was sent"));
});
