// Seal consistency proofs and checkpoints (SPEC_SEAL_CONSISTENCY_AND_WITNESS_v1,
// sections 1-3, 5, 6.1, 7.2): the vectors V-CHK-1 ... 7 and V-CON-1 ... 25,
// proofs built by the test prover between every pair of seals of the real
// journals, the order of the checks, the report and the command line.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { BUNDLE, ROOM, adapter, readRoom, room, yv } from "./helpers.mjs";
import { buildProof, checkpointBody, framesOf, logPath, mth, proofBytes, sealsOf, subproof } from "./consistency-prover.mjs";

const V = JSON.parse(readFileSync(room("inputs/consistency/vectors.json"), "utf8"));
const enc = new TextEncoder();
const dec = new TextDecoder();
const byId = (list, id) => list.find((e) => e.id === id);
const CON = (id) => byId(V.consistency_vectors, id);

/** The input of a consistency vector; `offline` leaves out the checkpoints and the journal. */
function inputOf(e, offline = false) {
  const input = { proof: enc.encode(e.proof_json) };
  if (offline) return input;
  if (e.first_checkpoint !== undefined) input.firstCheckpoint = enc.encode(e.first_checkpoint);
  if (e.second_checkpoint !== undefined) input.secondCheckpoint = enc.encode(e.second_checkpoint);
  if (e.wal !== undefined) input.wal = readRoom(`inputs/${e.wal}`);
  return input;
}

const check = (input) => yv.verifyConsistency(input, adapter);
const codeOf = (r) => ({ verdict: r.verdict, code: r.failure?.code ?? null });
const plainOf = (e) => JSON.parse(e.proof_json);
const withProof = (plain, edit) => {
  const p = structuredClone(plain);
  edit(p);
  return { proof: enc.encode(JSON.stringify(p)) };
};
const flipHex = (h, at = 63) => h.slice(0, at) + (h[at] === "0" ? "1" : "0") + h.slice(at + 1);

test("vectors: the file is draft 4 of the specification, 7 checkpoint, 25 consistency and 27 witness vectors", () => {
  assert.equal(V.spec, "SPEC_SEAL_CONSISTENCY_AND_WITNESS_v1");
  assert.equal(V.draft, 4);
  assert.deepEqual([V.checkpoint_vectors.length, V.consistency_vectors.length, V.witness_vectors.length], [7, 25, 27]);
});

// ---------------------------------------------------------------------------
// Checkpoints (section 2)
// ---------------------------------------------------------------------------

for (const e of V.checkpoint_vectors) {
  test(`${e.id}: ${e.description} -> ${e.expected_verdict}${e.expected_code ? ` ${e.expected_code}` : ""}`, () => {
    const cp = yv.parseCheckpointBody(enc.encode(e.checkpoint_body));
    if (e.expected_verdict === "FAIL") {
      assert.equal(e.expected_code, "CHECKPOINT_FORM");
      assert.equal(cp, null);
      return;
    }
    assert.notEqual(cp, null);
    assert.deepEqual([cp.origin, cp.size, yv.toHex(cp.root)], [e.expected_origin, e.expected_size, e.expected_root]);
  });
}

for (const id of ["V-CHK-1", "V-CHK-2"]) {
  test(`${id}, section 2.2: the checkpoint of the seal is the journal's origin, seal_frame + 1 and MTH(heads[0 .. s + 1]); the seal path folds to P.log_root`, async () => {
    const e = byId(V.checkpoint_vectors, id);
    const frames = await framesOf(readRoom(`inputs/${e.wal}`));
    assert.equal(await checkpointBody(frames, e.seal_frame), e.checkpoint_body);
    const seal = frames[e.seal_frame].body.command.seal;
    assert.equal(seal.log_size, e.seal_frame);
    assert.equal(seal.log_root, e.expected_p_log_root);
    const D = frames.slice(0, e.seal_frame + 1).map((f) => f.hash);
    const path = await logPath(D, e.seal_frame);
    assert.equal(yv.toHex(await yv.logPrefixRoot(adapter, path)), e.expected_p_log_root);
    assert.equal(await yv.verifyLogPath(adapter, frames[e.seal_frame].hash, e.seal_frame, e.seal_frame + 1, path, await mth(D)), true);
  });
}

test("V-CHK-1: the signed note opens (section 4.2) to the checkpoint body and one operator line", () => {
  const e = byId(V.checkpoint_vectors, "V-CHK-1");
  const note = yv.openSignedNote(enc.encode(e.signed_note));
  assert.equal(note.ok, true);
  assert.equal(dec.decode(note.body), e.checkpoint_body);
  assert.deepEqual(note.lines.map((l) => [l.name, yv.toHex(l.id), l.payload.length]), [["operator.example/yuce", "0ac0043a", 64]]);
});

test("section 2.3: more checkpoint bodies that fail CHECKPOINT_FORM, and some that pass", () => {
  const good = byId(V.checkpoint_vectors, "V-CHK-1").checkpoint_body;
  const [origin, size, root] = good.slice(0, -1).split("\n");
  const body = (...lines) => enc.encode(lines.join("\n") + "\n");
  const bad = {
    "no final LF": enc.encode(good.slice(0, -1)),
    "two final LF": enc.encode(good + "\n"),
    "two lines": body(origin, size),
    "origin yuce/ only": body("yuce/", size, root),
    "origin with DEL": body("yuce/a\x7fb", size, root),
    "origin with TAB": body("yuce/a\tb", size, root),
    "a BOM": new Uint8Array([0xef, 0xbb, 0xbf, ...body(origin, size, root)]),
    "invalid UTF-8": new Uint8Array([...enc.encode("yuce/"), 0xff, 0x0a, ...enc.encode(`${size}\n${root}\n`)]),
    "size 0": body(origin, "0", root),
    "size +3": body(origin, "+3", root),
    "size 2^53": body(origin, "9007199254740992", root),
    "size with a space": body(origin, "3 ", root),
    "root without padding": body(origin, size, root.slice(0, -1)),
    "root url-safe": body(origin, size, root.replace("/", "_")),
    "root of 33 bytes": body(origin, size, yv.encodeBase64(new Uint8Array(33))),
    "root of 31 bytes": body(origin, size, yv.encodeBase64(new Uint8Array(31))),
    CRLF: enc.encode(`${origin}\r\n${size}\r\n${root}\r\n`),
  };
  for (const [what, bytes] of Object.entries(bad)) assert.equal(yv.parseCheckpointBody(bytes), null, what);
  assert.equal(yv.parseCheckpointBody(body(origin, "9007199254740991", root)).size, 2 ** 53 - 1);
  assert.equal(yv.parseCheckpointBody(body("yuce/x", "2", root)).origin, "yuce/x");
  // C1 controls and other Unicode in the origin are not ASCII control characters.
  assert.equal(yv.parseCheckpointBody(body("yuce/r\u0080é", size, root)).origin, "yuce/r\u0080é");
});

test("section 1: canonical Base64 decodes only what encodes back to the same string", () => {
  const cases = { "": [], Zg: null, "Zg==": [0x66], "Zh==": null, "Zm8=": [0x66, 0x6f], "Zm9=": null, "Zm9v": [0x66, 0x6f, 0x6f], "Zm9v\n": null, "Z===": null, "=Zg=": null, "Zg=a": null, "-_-_": null };
  for (const [s, want] of Object.entries(cases)) {
    const got = yv.decodeCanonicalBase64(s);
    assert.deepEqual(got === null ? null : [...got], want, JSON.stringify(s));
  }
  for (let n = 0; n < 40; n++) {
    const bytes = new Uint8Array(n).map((_, i) => (i * 37 + n) & 255);
    assert.deepEqual(yv.decodeCanonicalBase64(yv.encodeBase64(bytes)), bytes);
    assert.equal(yv.encodeBase64(bytes), Buffer.from(bytes).toString("base64"));
  }
});

// ---------------------------------------------------------------------------
// The consistency vectors (section 3.3)
// ---------------------------------------------------------------------------

for (const e of V.consistency_vectors) {
  test(`${e.id}: ${e.description} -> ${e.expected_verdict}${e.expected_code ? ` ${e.expected_code}` : ""}`, async () => {
    const r = await check(inputOf(e));
    assert.deepEqual(codeOf(r), { verdict: e.expected_verdict, code: e.expected_code }, r.failure?.detail);
  });
}

test("the reasons of the failing vectors are the ones their descriptions name", async () => {
  const detail = async (id, offline = false) => (await check(inputOf(CON(id), offline))).failure.detail;
  assert.match(await detail("V-CON-13"), /second\.tree_size 8 exceeds the 7 frames/);
  assert.match(await detail("V-CON-14"), /second checkpoint's origin/);
  assert.match(await detail("V-CON-15"), /frame 1 of the journal \(first\)/);
  assert.match(await detail("V-CON-16"), /frame 7 of the journal \(second\)/);
  assert.match(await detail("V-CON-17"), /second checkpoint/);
  assert.match(await detail("V-CON-18"), /first\.tree_size is not seal_frame \+ 1/);
  assert.match(await detail("V-CON-20"), /^first: seal\.header\.body_hash/);
  assert.match(await detail("V-CON-21"), /^first: seal\.body\.actor/);
  assert.match(await detail("V-CON-22"), /^second: seal\.path does not lead/);
  assert.match(await detail("V-CON-23"), /^first: the declared seal_hash/);
  assert.match(await detail("V-CON-25"), /the first seal \(frame 2\) differs/);
});

test("the vectors described as valid offline pass without their checkpoints and journal", async () => {
  for (const id of ["V-CON-13", "V-CON-14", "V-CON-15", "V-CON-16", "V-CON-17", "V-CON-24", "V-CON-25"]) {
    assert.deepEqual(codeOf(await check(inputOf(CON(id), true))), { verdict: "PASS", code: null }, id);
  }
});

test("V-CON-1: the proof is the one the test prover builds from the journal (section 3.2), field for field", async () => {
  const e = CON("V-CON-1");
  const frames = await framesOf(readRoom(`inputs/${e.wal}`));
  assert.deepEqual(await buildProof(frames, 2, 6), plainOf(e));
  assert.deepEqual(await buildProof(frames, 2, 2), plainOf(CON("V-CON-3")));
});

test("V-CON-2, V-CON-4, V-CON-5, V-CON-6: the test prover builds the same proofs from their journals", async () => {
  for (const id of ["V-CON-2", "V-CON-4", "V-CON-5", "V-CON-6"]) {
    const e = CON(id);
    const p = plainOf(e);
    const frames = await framesOf(readRoom(`inputs/${e.wal}`));
    assert.deepEqual(await buildProof(frames, p.first.seal_frame, p.second.seal_frame), p, id);
  }
});

test("V-CON-1: the report of section 6.1, field for field", async () => {
  const e = CON("V-CON-1");
  const p = plainOf(e);
  const r = await check(inputOf(e));
  const summary = (x) => ({ seal_frame: x.seal_frame, tree_size: x.tree_size, tree_root: x.tree_root, seal_hash: x.seal_hash });
  assert.deepEqual(r, {
    format: "yuce-consistency-report/1",
    verdict: "PASS",
    failure: null,
    origin: "yuce/reference-small",
    first: summary(p.first),
    second: summary(p.second),
    proof_len: 4,
    checked_against: { first_checkpoint: true, second_checkpoint: true, wal: true },
    not_verified: ["withdrawal_cascade", "signatures"],
  });
});

test("section 6.1: on CONSISTENCY_FORM origin, first, second and proof_len are null; on later failures they are the proof's", async () => {
  const form = await check(inputOf(CON("V-CON-18")));
  assert.deepEqual([form.origin, form.first, form.second, form.proof_len], [null, null, null, null]);
  assert.deepEqual(form.checked_against, { first_checkpoint: false, second_checkpoint: false, wal: false });
  const order = await check(inputOf(CON("V-CON-12")));
  assert.deepEqual([order.origin, order.first.seal_frame, order.second.seal_frame, order.proof_len], ["yuce/reference-small", 6, 2, 0]);
  assert.deepEqual(order.not_verified, ["withdrawal_cascade", "signatures"]);
});

// ---------------------------------------------------------------------------
// Every pair of seals of the real journals
// ---------------------------------------------------------------------------

const JOURNALS = [
  "valid/withdrawal-version-close.wal",
  "j4a/boundary/open-two-seals.wal",
  "j4a/set-d/d3-version-back-and-reclose.wal",
  "valid/k017-oracle-v3.wal",
];

test("every pair of seals of four real journals: the test prover's proof passes offline; with one hash flipped, dropped or added it fails", async () => {
  let pairs = 0;
  for (const path of JOURNALS) {
    const frames = await framesOf(readRoom(`inputs/${path}`));
    const seals = sealsOf(frames);
    assert.ok(seals.length >= 2, path);
    // k017 has many seals: all pairs with the first seal, with the last seal, and neighbours.
    const chosen = new Set();
    for (let a = 0; a < seals.length; a++) {
      for (let b = a; b < seals.length; b++) {
        if (seals.length <= 12 || a === 0 || b === seals.length - 1 || b - a <= 1) chosen.add(`${seals[a]}:${seals[b]}`);
      }
    }
    for (const pair of chosen) {
      const [s1, s2] = pair.split(":").map(Number);
      const p = await buildProof(frames, s1, s2);
      const r = await check({ proof: proofBytes(p) });
      assert.deepEqual(codeOf(r), { verdict: "PASS", code: null }, `${path} ${pair}`);
      pairs++;
      if (p.proof.length > 0) {
        const flipped = await check(withProof(p, (q) => (q.proof[q.proof.length - 1] = flipHex(q.proof[q.proof.length - 1]))));
        assert.equal(flipped.failure?.code, "CONSISTENCY_PROOF_MISMATCH", `${path} ${pair} flipped`);
        const dropped = await check(withProof(p, (q) => q.proof.pop()));
        assert.equal(dropped.failure?.code, "CONSISTENCY_PROOF_MISMATCH", `${path} ${pair} dropped`);
      }
      const added = await check(withProof(p, (q) => q.proof.push("ab".repeat(32))));
      assert.equal(added.failure?.code, "CONSISTENCY_PROOF_MISMATCH", `${path} ${pair} added`);
    }
  }
  assert.ok(pairs > 100, `${pairs} pairs`);
});

test("step 6: proofs of the first and the last seal bound to their journals pass", async () => {
  for (const path of JOURNALS) {
    const wal = readRoom(`inputs/${path}`);
    const frames = await framesOf(wal);
    const seals = sealsOf(frames);
    const p = await buildProof(frames, seals[0], seals[seals.length - 1]);
    const r = await check({ proof: proofBytes(p), wal });
    assert.deepEqual(codeOf(r), { verdict: "PASS", code: null }, path);
    assert.equal(r.checked_against.wal, true);
  }
});

test("step 4, RFC 9162: SUBPROOF verifies for every 1 <= m <= n <= 33 and fails with any element changed or the sizes changed", async () => {
  const D = [];
  for (let i = 0; i < 33; i++) D.push(await adapter.sha256(new Uint8Array([i, 7])));
  for (let n = 1; n <= 33; n++) {
    const second = await mth(D.slice(0, n));
    for (let m = 1; m <= n; m++) {
      const first = await mth(D.slice(0, m));
      const proof = await subproof(m, D.slice(0, n), true);
      assert.equal(await yv.verifyConsistencyPath(adapter, m, n, first, second, proof), true, `${m} ${n}`);
      for (let k = 0; k < proof.length; k++) {
        const bad = proof.map((x, i) => (i === k ? x.map((b, j) => (j === 0 ? b ^ 1 : b)) : x));
        assert.equal(await yv.verifyConsistencyPath(adapter, m, n, first, second, bad), false, `${m} ${n} element ${k}`);
      }
      // The roots are what the proof binds (the sizes are bound by the seals and their paths, step 3).
      assert.equal(await yv.verifyConsistencyPath(adapter, m, n, second, second, proof), m === n, `${m} ${n} first root`);
      if (m < n) assert.equal(await yv.verifyConsistencyPath(adapter, m, n, first, first, proof), false, `${m} ${n} second root`);
    }
  }
});

test("section 1, verify_log_path and log_prefix_root over every leaf of trees of 1 ... 33 leaves", async () => {
  const D = [];
  for (let i = 0; i < 33; i++) D.push(await adapter.sha256(new Uint8Array([i, 9])));
  for (let size = 1; size <= 33; size++) {
    const root = await mth(D.slice(0, size));
    for (let index = 0; index < size; index++) {
      const path = await logPath(D.slice(0, size), index);
      assert.equal(await yv.verifyLogPath(adapter, D[index], index, size, path, root), true, `${index}/${size}`);
      assert.equal(await yv.verifyLogPath(adapter, D[index], index, size, [...path, D[0]], root), false, `${index}/${size} longer`);
      if (path.length > 0) assert.equal(await yv.verifyLogPath(adapter, D[index], index, size, path.slice(1), root), false, `${index}/${size} shorter`);
      assert.equal(await yv.verifyLogPath(adapter, D[index], size, size, path, root), false, `${index}/${size} index = size`);
    }
    if (size >= 2) {
      const last = await logPath(D.slice(0, size), size - 1);
      assert.deepEqual(await yv.logPrefixRoot(adapter, last), await mth(D.slice(0, size - 1)), `prefix ${size}`);
    }
  }
  assert.equal(await yv.logPrefixRoot(adapter, []), null);
});

// ---------------------------------------------------------------------------
// Step 1, the form
// ---------------------------------------------------------------------------

test("step 1: CONSISTENCY_FORM for the bytes, the JSON and every key of section 3.1", async () => {
  const good = CON("V-CON-1").proof_json;
  const p = plainOf(CON("V-CON-1"));
  const form = async (input, what) => assert.equal((await check(input)).failure?.code, "CONSISTENCY_FORM", what);
  await form({ proof: new Uint8Array([0xef, 0xbb, 0xbf, ...enc.encode(good)]) }, "BOM");
  await form({ proof: new Uint8Array([...enc.encode(good.slice(0, -1)), 0xff, 0x7d]) }, "invalid UTF-8");
  await form({ proof: enc.encode(good + "{}") }, "two values");
  await form({ proof: enc.encode("[" + good + "]") }, "not an object");
  await form({ proof: enc.encode(good.replace('"format":', '"format":"x","format":')) }, "repeated key at the top");
  await form({ proof: enc.encode(good.replace('"actor":', '"actor":"x","actor":')) }, "repeated key inside the seal body");
  await form({ proof: enc.encode(good.replace('"seal_frame":2', '"seal_frame":2.0')) }, "2.0");
  await form({ proof: enc.encode(good.replace('"seq":2', '"seq":-2')) }, "negative seq");
  await form({ proof: enc.encode(good.replace('"seal_frame":2', '"seal_frame":2e0')) }, "exponent");
  await form({ proof: enc.encode(good.replace('"origin":"yuce/reference-small"', '"origin":"yuce/\\ud800"')) }, "lone surrogate");
  const edits = {
    "extra top key": (q) => (q.extra = 1),
    "no proof": (q) => delete q.proof,
    "format": (q) => (q.format = "yuce-consistency/2"),
    "origin without prefix": (q) => (q.origin = "reference-small"),
    "origin yuce/": (q) => (q.origin = "yuce/"),
    "origin with LF": (q) => (q.origin = "yuce/a\nb"),
    "origin with DEL": (q) => (q.origin = "yuce/a\x7f"),
    "proof of uppercase hex": (q) => (q.proof[0] = q.proof[0].toUpperCase()),
    "proof not a list": (q) => (q.proof = q.proof[0]),
    "seal_frame 0": (q) => {
      q.first.seal_frame = 0;
      q.first.tree_size = 1;
    },
    "seal_frame 2^53 - 1": (q) => {
      q.second.seal_frame = 2 ** 53 - 1;
      q.second.tree_size = 2 ** 53;
    },
    "seal_frame a string": (q) => (q.first.seal_frame = "2"),
    "extra endpoint key": (q) => (q.second.note = ""),
    "seal_hash uppercase": (q) => (q.first.seal_hash = q.first.seal_hash.toUpperCase()),
    "tree_root short": (q) => (q.second.tree_root = q.second.tree_root.slice(1)),
    "seal without path": (q) => delete q.first.seal.path,
    "path of a number": (q) => (q.first.seal.path = [1]),
    "header with a seventh key": (q) => (q.first.seal.header.extra = "x"),
    "header seq a string": (q) => (q.first.seal.header.seq = "2"),
    "header format a number": (q) => (q.first.seal.header.format = 3),
    "header previous not hex": (q) => (q.second.seal.header.previous = "x"),
    "body with six keys": (q) => delete q.second.seal.body.request_hash,
  };
  for (const [what, edit] of Object.entries(edits)) await form(withProof(p, edit), what);
  // Any layout is accepted (section 1).
  assert.equal((await check({ proof: enc.encode(JSON.stringify(p, null, 2) + "\r\n") })).verdict, "PASS");
});

// ---------------------------------------------------------------------------
// Steps 2-5, offline
// ---------------------------------------------------------------------------

test("step 3, in order for first and then second: header, body hash, kernel seal, seal object, origin, seal hash, path", async () => {
  const p = plainOf(CON("V-CON-1"));
  const at = async (edit) => {
    const r = await check(withProof(p, edit));
    return [r.failure?.code, r.failure?.detail.split(":")[0]];
  };
  assert.deepEqual(await at((q) => (q.first.seal.header.format = "sbgk-session-log/2")), ["CONSISTENCY_SEAL_INVALID", "first"]);
  assert.deepEqual(await at((q) => (q.second.seal.header.wal_op = "submit")), ["CONSISTENCY_SEAL_INVALID", "second"]);
  assert.deepEqual(await at((q) => (q.first.seal.header.seq = 3)), ["CONSISTENCY_SEAL_INVALID", "first"]);
  // The second endpoint is broken worse, but the first is checked first.
  assert.deepEqual(
    await at((q) => {
      q.first.seal.header.body_hash = "ab".repeat(32);
      q.second.seal.body.actor = "agent";
    }),
    ["CONSISTENCY_SEAL_INVALID", "first"],
  );
  // records_root is bound only through the frame hash: the path of 3.7.
  assert.deepEqual(await at((q) => (q.first.seal.header.records_root = "ab".repeat(32))), ["CONSISTENCY_SEAL_PATH_MISMATCH", "first"]);
  // Without a matching body_hash the body is not looked at (3.2 before 3.3).
  assert.deepEqual(await at((q) => (q.second.seal.body.actor = "agent")), ["CONSISTENCY_SEAL_INVALID", "second"]);
  // 3.5: a run_id that is not the origin's: the body hash must still match, so the origin of the proof is changed instead.
  assert.deepEqual(await at((q) => (q.origin = "yuce/other")), ["CONSISTENCY_ORIGIN_MISMATCH", "first"]);
  // 3.6 before 3.7: a foreign declared seal_hash on the second endpoint.
  assert.deepEqual(await at((q) => (q.second.seal_hash = "ab".repeat(32))), ["CONSISTENCY_SEAL_INVALID", "second"]);
  // 3.7: a path that is one element short, and a tree_root that is not the seal's (the proof is not looked at yet).
  assert.deepEqual(await at((q) => q.first.seal.path.pop()), ["CONSISTENCY_SEAL_PATH_MISMATCH", "first"]);
  assert.deepEqual(await at((q) => (q.second.tree_root = flipHex(q.second.tree_root))), ["CONSISTENCY_SEAL_PATH_MISMATCH", "second"]);
});

test("step 2 before step 3, step 3 before step 4, step 4 before step 5", async () => {
  const p = plainOf(CON("V-CON-1"));
  // Reversed order with broken seals: CONSISTENCY_ORDER.
  const swapped = withProof(p, (q) => {
    [q.first, q.second] = [q.second, q.first];
    q.first.seal.header.seq = 99;
  });
  assert.equal((await check(swapped)).failure?.code, "CONSISTENCY_ORDER");
  // A broken seal with a broken proof: the seal.
  const both = withProof(p, (q) => {
    q.proof.pop();
    q.second.seal_hash = "ab".repeat(32);
  });
  assert.equal((await check(both)).failure?.code, "CONSISTENCY_SEAL_INVALID");
  // A broken proof with a checkpoint of another origin: the proof.
  const e14 = CON("V-CON-14");
  const proof = enc.encode(JSON.stringify({ ...plainOf(e14), proof: ["ab".repeat(32)] }));
  const r = await check({ proof, firstCheckpoint: enc.encode(e14.first_checkpoint), secondCheckpoint: enc.encode(e14.second_checkpoint) });
  assert.equal(r.failure?.code, "CONSISTENCY_PROOF_MISMATCH");
});

test("step 5: the first checkpoint before the second; raw bodies and signed notes; CHECKPOINT_FORM, NOTE_FORM and Base64 codes", async () => {
  const e = CON("V-CON-1");
  const proof = enc.encode(e.proof_json);
  const cp1 = e.first_checkpoint;
  const cp2 = e.second_checkpoint;
  const run = async (first, second) => {
    const input = { proof };
    if (first !== undefined) input.firstCheckpoint = enc.encode(first);
    if (second !== undefined) input.secondCheckpoint = enc.encode(second);
    return (await check(input)).failure?.code ?? "PASS";
  };
  assert.equal(await run(cp1, cp2), "PASS");
  assert.equal(await run(undefined, cp2), "PASS");
  assert.ok(cp1.includes("\n\n"), "the first checkpoint of V-CON-1 is a signed note");
  const raw1 = cp1.slice(0, cp1.indexOf("\n\n") + 1);
  assert.equal(await run(raw1, cp2), "PASS");
  // The checkpoint vectors V-CHK-3 ... 7 as the first checkpoint.
  for (const id of ["V-CHK-3", "V-CHK-4", "V-CHK-5", "V-CHK-6", "V-CHK-7"]) {
    assert.equal(await run(byId(V.checkpoint_vectors, id).checkpoint_body, cp2), "CHECKPOINT_FORM", id);
  }
  // Swapped checkpoints: the first one's size differs first.
  assert.equal(await run(cp2, cp1), "CONSISTENCY_CHECKPOINT_MISMATCH");
  // The first checkpoint wrong in its origin, the second in its root: the first decides.
  assert.equal(await run(raw1.replace("yuce/reference-small", "yuce/other"), cp2.replace(/^(.*\n.*\n).(.*)$/s, "$1A$2")), "CONSISTENCY_ORIGIN_MISMATCH");
  // Signed notes: a line without the em dash, and a signature that is not canonical Base64.
  assert.equal(await run(raw1 + "\n- operator AAAAAAAA\n", cp2), "NOTE_FORM");
  assert.equal(await run(raw1 + "\n— operator AAAAAAA\n", cp2), "WITNESS_BASE64_NONCANONICAL");
  // A note whose body is fine but whose signature is from nobody: signatures are not checked here.
  assert.equal(await run(raw1 + "\n— nobody AAAAAAAAAAAA\n", cp2), "PASS");
});

// ---------------------------------------------------------------------------
// Step 6, the journal
// ---------------------------------------------------------------------------

test("step 6: J0-J1 first, then the origin, the size, the seal frames and the equality, each for both endpoints", async () => {
  const small = readRoom("inputs/valid/withdrawal-version-close.wal");
  const frames = await framesOf(small);
  const seals = sealsOf(frames);
  assert.deepEqual(seals.slice(0, 2), [2, 6]);
  const p = await buildProof(frames, 2, 6);
  const code = async (proof, wal) => (await check({ proof: proofBytes(proof), wal })).failure?.code ?? "PASS";
  assert.equal(await code(p, small), "PASS");
  // A torn tail is a J0 failure.
  assert.equal(await code(p, small.subarray(0, small.length - 5)), "CONSISTENCY_JOURNAL_FAILED");
  // Another journal: its run id is not the proof's origin, although the journal passes.
  const other = readRoom("inputs/j4a/boundary/open-two-seals.wal");
  assert.equal(await code(p, other), "CONSISTENCY_ORIGIN_MISMATCH");
  // The journal cut after frame 6 has 7 frames: tree_size 7 fits. Cut after frame 5: it does not.
  const lines = new TextDecoder().decode(small).split("\n");
  const prefix = (n) => enc.encode(lines.slice(0, n).join("\n") + "\n");
  assert.equal(await code(p, prefix(7)), "PASS");
  assert.equal(await code(p, prefix(6)), "CONSISTENCY_SIZE_EXCEEDS_JOURNAL");
  // V-CON-16 (frame 2 differs, frame 7 is not a seal): CONSISTENCY_NOT_A_SEAL before CONSISTENCY_JOURNAL_MISMATCH.
  assert.equal((await check(inputOf(CON("V-CON-16")))).failure.code, "CONSISTENCY_NOT_A_SEAL");
});

// ---------------------------------------------------------------------------
// Identity hash, human line, command line
// ---------------------------------------------------------------------------

test("section 3.1: the identity hash of a proof is H(\"YUCE-CONSISTENCY/1\", JCS(proof))", async () => {
  const p = plainOf(CON("V-CON-1"));
  const want = yv.toHex(await adapter.sha256(new Uint8Array([...enc.encode("YUCE-CONSISTENCY/1"), 0, ...enc.encode(yv.jcs(yv.fromPlain(p)))])));
  assert.equal(await yv.consistencyProofHash(adapter, yv.fromPlain(p)), want);
});

const tmp = () => mkdtempSync(join(tmpdir(), "yv-con-"));
const cli = (args) => spawnSync(process.execPath, [BUNDLE, ...args], { cwd: ROOM, encoding: "utf8" });

test("command line: every consistency vector gives its verdict and code with --json, and exit 0 or 1", () => {
  const dir = tmp();
  try {
    for (const e of V.consistency_vectors) {
      const args = ["consistency", join(dir, `${e.id}.json`), "--json"];
      writeFileSync(args[1], e.proof_json);
      if (e.first_checkpoint !== undefined) {
        writeFileSync(join(dir, `${e.id}.cp1`), e.first_checkpoint);
        args.push("--first-checkpoint", join(dir, `${e.id}.cp1`));
      }
      if (e.second_checkpoint !== undefined) {
        writeFileSync(join(dir, `${e.id}.cp2`), e.second_checkpoint);
        args.push("--second-checkpoint", join(dir, `${e.id}.cp2`));
      }
      if (e.wal !== undefined) args.push("--wal", `inputs/${e.wal}`);
      const r = cli(args);
      const report = JSON.parse(r.stdout);
      assert.deepEqual(codeOf(report), { verdict: e.expected_verdict, code: e.expected_code }, e.id);
      assert.equal(r.status, e.expected_verdict === "PASS" ? 0 : 1, e.id);
      assert.equal(r.stdout, yv.jcs(yv.fromPlain(report)) + "\n", `${e.id}: the report is printed as JCS`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("command line: the human line, --quiet, and exit code 2 for a missing file or a bad option", () => {
  const dir = tmp();
  try {
    const e = CON("V-CON-1");
    writeFileSync(join(dir, "p.json"), e.proof_json);
    writeFileSync(join(dir, "bad.json"), CON("V-CON-8").proof_json);
    const ok = cli(["consistency", join(dir, "p.json"), "--wal", `inputs/${e.wal}`]);
    assert.equal(ok.status, 0);
    assert.equal(
      ok.stdout,
      "Consistency PASS: the seal at frame 2 (tree size 3) is extended by the seal at frame 6 (tree size 7); proof of 4 hashes. Checked against: journal. Not verified: withdrawal cascade, signatures.\n",
    );
    const offline = cli(["consistency", join(dir, "p.json")]);
    assert.match(offline.stdout, /Checked offline only\./);
    const bad = cli(["consistency", join(dir, "bad.json")]);
    assert.deepEqual([bad.status, bad.stdout], [1, "Consistency FAIL: CONSISTENCY_PROOF_MISMATCH. Not verified: withdrawal cascade, signatures.\n"]);
    const quiet = cli(["consistency", join(dir, "bad.json"), "--quiet"]);
    assert.deepEqual([quiet.status, quiet.stdout, quiet.stderr], [1, "", ""]);
    assert.equal(cli(["consistency", join(dir, "missing.json")]).status, 2);
    assert.equal(cli(["consistency", join(dir, "p.json"), "--wal", join(dir, "missing.wal")]).status, 2);
    assert.equal(cli(["consistency", join(dir, "p.json"), "--quorum", "1"]).status, 2);
    assert.equal(cli(["consistency"]).status, 2);
    assert.equal(cli(["consistency", join(dir, "p.json"), "--wal"]).status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
