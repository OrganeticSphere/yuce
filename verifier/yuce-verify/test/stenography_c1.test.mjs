// independent verifier acceptance tests: levels L1 (yuce-tape/1 + blobs),
// L2 (signed tape_head + RFC 6962 consistency), and L3 (excerpt Merkle proofs + two-axis scrub status).
import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DIST = path.resolve(HERE, "../dist/yuce-verify.mjs");

function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function jcsSimple(obj) {
  if (obj === null || typeof obj !== "object") return JSON.stringify(obj);
  if (Array.isArray(obj)) return "[" + obj.map(jcsSimple).join(",") + "]";
  const keys = Object.keys(obj).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + jcsSimple(obj[k])).join(",") + "}";
}

function makeTapeDir(prefix, payloads) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `yv_c1_${prefix}_`));
  const lines = [];
  let prev = "0".repeat(64);
  for (let i = 0; i < payloads.length; i++) {
    const raw = Buffer.from(payloads[i], "utf8");
    const shard = path.join(dir, "blobs", String(Math.floor(i / 1000)).padStart(4, "0"));
    fs.mkdirSync(shard, { recursive: true });
    fs.writeFileSync(path.join(shard, `${i}.blob`), raw);
    const body = {
      actor_id: "agent-w1",
      direction: i % 2 === 0 ? "client_to_server" : "server_to_client",
      event_kind: i % 2 === 0 ? "request" : "response",
      format: "yuce-tape/1",
      jsonrpc_id: Math.floor(i / 2) + 1,
      method: "tools/call",
      payload_sha256: sha256Hex(raw),
      payload_size: raw.length,
      prev_event_hash: prev,
      run_id: "c1-verifier-test",
      tape_seq: i,
      ts_mono_ns: (i + 1) * 1000,
    };
    const eventHash = crypto
      .createHash("sha256")
      .update(Buffer.from("YUCE-TAPE-EVENT/1\0", "utf8"))
      .update(Buffer.from(jcsSimple(body), "utf8"))
      .digest("hex");
    prev = eventHash;
    lines.push(jcsSimple({ ...body, event_hash: eventHash }));
  }
  fs.writeFileSync(path.join(dir, "tape.jsonl"), lines.join("\n") + "\n", "utf8");
  return dir;
}

function runTapeVerify(args) {
  const r = spawnSync(process.execPath, [DIST, "tape", ...args], { encoding: "utf8" });
  let json = null;
  try {
    json = JSON.parse((r.stdout || "").trim());
  } catch {
    json = { raw_stdout: r.stdout, raw_stderr: r.stderr };
  }
  return { code: r.status, report: json, stderr: r.stderr };
}

test("C1 L1: yuce-verify tape validates intact yuce-tape/1 chain and blobs, records scrubbed blobs, and fails on tampered blob", () => {
  const dir = makeTapeDir("l1", [
    '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup"}}',
    '{"jsonrpc":"2.0","id":1,"result":{"text":"Refund limit 150 USD"}}',
    '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"secret"}}',
    '{"jsonrpc":"2.0","id":2,"result":{"text":"SENSITIVE_PII_7788"}}',
  ]);
  try {
    const ok = runTapeVerify([dir, "--json"]);
    assert.equal(ok.code, 0, JSON.stringify(ok));
    assert.equal(ok.report.verdict, "PASS");
    assert.equal(ok.report.levels.L1.result, "PASS");
    assert.equal(ok.report.levels.L1.events, 4);
    assert.deepEqual(ok.report.levels.L1.scrubbed_blobs, []);

    // Scrubbing blob 3 keeps L1 PASS and flags host_storage_erasure in not_verified.
    fs.unlinkSync(path.join(dir, "blobs", "0000", "3.blob"));
    const scrubbed = runTapeVerify([dir, "--json"]);
    assert.equal(scrubbed.code, 0, JSON.stringify(scrubbed));
    assert.equal(scrubbed.report.verdict, "PASS");
    assert.deepEqual(scrubbed.report.levels.L1.scrubbed_blobs, [3]);
    assert.ok(scrubbed.report.not_verified.includes("host_storage_erasure"));

    // Corrupting 1 byte in surviving blob 1 MUST fail L1.
    const b1 = path.join(dir, "blobs", "0000", "1.blob");
    const data = fs.readFileSync(b1);
    data[0] ^= 0xff;
    fs.writeFileSync(b1, data);
    const bad = runTapeVerify([dir, "--json"]);
    assert.notEqual(bad.code, 0);
    assert.equal(bad.report.verdict, "FAIL");
    assert.equal(bad.report.levels.L1.result, "FAIL");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// Canonical event bodies are generated here independently of the bridge.
// Recompute every hash after a mutation so channel and pairing checks run.
test("C1 L1 validates genesis, channel counters and correlated terminals even on a rehashed chain", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "yv_c1_channels_"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, "tape.jsonl");
  const run = "local-test";
  const common = { format: "yuce-tape/1", tape_id: run, payload_len: 0, payload_sha256: sha256Hex(""), host_ts_ms: 1 };
  const rpc = { actor_id: "agent", jsonrpc_id: 8, method: "tools/call" };
  const events = [
    { chan: "_tape", chan_seq: 0, corr_id: null, kind: "genesis", meta: {
      channels: ["mcp.tools","msg.in","msg.out","gate"], run_id: run, genesis_hash: "0".repeat(64), scribe_pubkey: null, scribe_key_id: null,
    }},
    { chan: "mcp.tools", chan_seq: 0, corr_id: "mcp.tools:0", kind: "request", meta: { ...rpc, direction: "client_to_server" } },
    { chan: "msg.in", chan_seq: 0, corr_id: null, kind: "message", meta: { ...rpc, jsonrpc_id: null, direction: "client_to_server" } },
    { chan: "mcp.tools", chan_seq: 1, corr_id: "mcp.tools:0", kind: "no_response", meta: { ...rpc, direction: "scribe_internal", reason: "bridge_shutdown" } },
  ];
  const runCase = (fn, error) => {
    const input = structuredClone(events);
    fn(input);
    let prev = "0".repeat(64);
    const lines = input.map((ev, i) => {
      const body = { ...common, ...ev, tape_seq: i, prev_hash: prev };
      prev = sha256Hex("YUCE-TAPE-EVENT/1\0" + jcsSimple(body));
      return jcsSimple({ body, event_hash: prev });
    });
    fs.writeFileSync(file, lines.join("\n") + "\n");
    const out = runTapeVerify([file, "--json"]);
    assert.equal(out.code, error ? 1 : 0, JSON.stringify(out));
    assert.equal(out.report.first_failure?.code, error, JSON.stringify(out));
  };
  runCase(() => {});
  runCase(e => { e[0].meta.run_id = "wrong"; }, "TAPE_BAD_GENESIS");
  runCase(e => { e[1].chan = "extra"; }, "TAPE_CHAN_UNDECLARED");
  runCase(e => { e[2].chan_seq = 1; }, "TAPE_CHAN_SEQ_GAP");
  runCase(e => { e[3].corr_id = "mcp.tools:99"; }, "TAPE_ORPHAN_RESPONSE");
  runCase(e => e.pop(), "TAPE_DANGLING_REQUEST");
  runCase(e => { e[3].meta.actor_id = "other"; }, "TAPE_ORPHAN_RESPONSE");
  fs.appendFileSync(file, " ");
  assert.equal(runTapeVerify([dir,"--json"]).report.first_failure.code, "TAPE_NON_CANONICAL_JSON");
});

test("C1 journal formats early L1 and L2 failures as text or canonical JSON", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "yv_c1_output_"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const wal = path.join(dir, "run.wal");
  const file = path.join(dir, "tape.jsonl");
  const base = path.join(HERE, "../../inputs/valid/rules5-pinned-any.wal");
  const frame = JSON.parse(fs.readFileSync(base, "utf8").split("\n")[0]);
  frame.body.rules_version = "r2r-audit-rules/6";
  frame.header.body_hash = sha256Hex("R2R-FRAME-BODY/2\0" + jcsSimple(frame.body));
  frame.hash = sha256Hex("R2R-FRAME-HDR/2\0" + jcsSimple(frame.header));
  fs.writeFileSync(wal, jcsSimple(frame) + "\n");
  const body = {
    format: "yuce-tape/1", tape_id: frame.body.run_id, tape_seq: 0, prev_hash: "0".repeat(64), kind: "genesis",
    chan: "_tape", chan_seq: 0, corr_id: null, host_ts_ms: 0, payload_len: 0, payload_sha256: sha256Hex(""),
    meta: { channels: ["mcp.tools","msg.in","msg.out","gate"], run_id: frame.body.run_id, genesis_hash: frame.hash,
      scribe_pubkey: null, scribe_key_id: null },
  };
  const row = jcsSimple({ body, event_hash: sha256Hex("YUCE-TAPE-EVENT/1\0" + jcsSimple(body)) });
  const run = (...flags) => {
    const r = spawnSync(process.execPath, [DIST, "journal", wal, "--tape-dir", dir, ...flags], { encoding: "utf8" });
    assert.equal(r.status, 1, r.stdout + r.stderr);
    return r.stdout.trim();
  };
  for (const [level, code] of [["L1", "TAPE_NON_CANONICAL_JSON"], ["L2", "TAPE_UNANCHORED_TAIL"]]) {
    fs.writeFileSync(file, level === "L1" ? row : row + "\n");
    const raw = run("--json");
    const report = JSON.parse(raw);
    assert.deepEqual(report.first_failure, { level, code });
    assert.equal(raw, jcsSimple(report));
    assert.equal(run(), `FAIL at ${level}: ${code}.`);
    assert.equal(run("--quiet"), "");
  }
});
