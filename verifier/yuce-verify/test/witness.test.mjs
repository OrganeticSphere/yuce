// Witness cosignatures (SPEC_SEAL_CONSISTENCY_AND_WITNESS_v1, sections 4, 5,
// 6.2, 7.2): the vectors V-WIT-1 ... 23, the deterministic test keys of
// section 8.3, the key checks of section 4.1 (canonical y, the curve, small
// order), the opening of a note, the order of the checks, the report and the
// command line. Notes beyond the vectors are signed here with node:crypto from
// the published test seeds.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash, createPrivateKey, createPublicKey, sign as edSign, verify as edVerify } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { BUNDLE, ROOM, adapter, room, yv } from "./helpers.mjs";

const V = JSON.parse(readFileSync(room("inputs/consistency/vectors.json"), "utf8"));
const enc = new TextEncoder();
const WIT = (id) => V.witness_vectors.find((e) => e.id === id);
const ed = await yv.nodeEd25519Adapter();
const BODY = V.checkpoint_vectors.find((e) => e.id === "V-CHK-1").checkpoint_body;

const sha256 = (b) => new Uint8Array(createHash("sha256").update(b).digest());
const b64 = (b) => Buffer.from(b).toString("base64");
const hex = (b) => Buffer.from(b).toString("hex");

// ---------------------------------------------------------------------------
// Keys from seeds (section 8.3)
// ---------------------------------------------------------------------------

const seedOf = (label) => sha256(enc.encode(label));
const privateKey = (seed) => createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" });
const publicKeyOf = (seed) => new Uint8Array(Buffer.from(createPublicKey(privateKey(seed)).export({ format: "jwk" }).x, "base64url"));
const keyIdOf = (name, pk, alg = 0x04) => sha256(Buffer.concat([enc.encode(name), Buffer.from([0x0a, alg]), pk])).subarray(0, 4);
const vkeyOf = (name, pk) => `${name}+${hex(keyIdOf(name, pk))}+${b64(Buffer.concat([Buffer.from([4]), pk]))}`;

const W1 = { name: "witness.example/v1", seed: seedOf("yuce-v032-test-witness-1") };
const W2 = { name: "witness-two.example/v1", seed: seedOf("yuce-v032-test-witness-2") };
const C1 = { name: "wit\u0080ness.example/v1", seed: seedOf("yuce-v032-test-witness-c1") };
for (const w of [W1, W2, C1]) {
  w.pk = publicKeyOf(w.seed);
  w.vkey = vkeyOf(w.name, w.pk);
}

const be64 = (n) => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(n));
  return b;
};

/** A cosignature line of section 4.2 by witness w over a checkpoint body at time t. */
function cosign(w, body, t, { name = w.name, id = keyIdOf(w.name, w.pk) } = {}) {
  const message = Buffer.concat([enc.encode(`cosignature/v1\ntime ${BigInt(t)}\n`), enc.encode(body)]);
  const sig = edSign(null, message, privateKey(w.seed));
  return `— ${name} ${b64(Buffer.concat([id, be64(t), sig]))}`;
}

const note = (body, ...lines) => enc.encode(`${body}\n${lines.join("\n")}\n`);
const run = async (input) => {
  const out = await yv.verifyWitness(input, adapter, ed);
  return "usage" in out ? { usage: out.usage } : out.report;
};
const codeOf = (r) => (r.usage !== undefined ? "USAGE" : r.failure?.code ?? "PASS");
const T = 1795737600;

test("section 8.3: the test keys derive from their seeds, and their verifier keys are the published ones", () => {
  assert.equal(W1.vkey, V.test_keys.witness_1.vkey);
  assert.equal(W2.vkey, V.test_keys.witness_2.vkey);
  assert.equal(C1.vkey, V.test_keys.witness_c1.vkey);
  assert.equal(V.test_keys.witness_c1.name, C1.name);
  const op = publicKeyOf(seedOf("yuce-v032-test-operator-1"));
  assert.equal(V.test_keys.operator_1.vkey.split("+")[2], b64(Buffer.concat([Buffer.from([1]), op])));
});

// ---------------------------------------------------------------------------
// The vectors
// ---------------------------------------------------------------------------

const inputOf = (e) => {
  const input = { note: enc.encode(e.note), witnesses: e.witness_vkeys, quorum: e.quorum, expect: e.expect ?? undefined };
  if (e.now !== null && e.now !== undefined) input.now = e.now;
  if (e.max_skew !== null && e.max_skew !== undefined) input.maxSkew = e.max_skew;
  return input;
};

for (const e of V.witness_vectors) {
  test(`${e.id}: ${e.description} -> ${e.expected_verdict}${e.expected_code ? ` ${e.expected_code}` : ""}`, async () => {
    const r = await run(inputOf(e));
    assert.equal(codeOf(r), e.expected_code ?? "PASS", r.failure?.detail);
    assert.equal(r.verdict, e.expected_verdict);
    if (e.expected_timestamps !== undefined) assert.deepEqual(r.verified_witnesses.map((w) => w.timestamp), e.expected_timestamps);
    if (e.expected_timestamp_bound !== undefined) {
      assert.equal(r.timestamp_bound, e.expected_timestamp_bound);
      assert.ok(r.not_verified.includes("witness_timestamp_not_bounded"));
    }
  });
}

test("the reasons of the failing vectors are the ones their descriptions name", async () => {
  const detail = async (id) => (await run(inputOf(WIT(id)))).failure.detail;
  assert.match(await detail("V-WIT-6"), /line 1: the cosignature of key id 7e29543c does not verify/);
  assert.match(await detail("V-WIT-14"), /does not verify/);
  assert.match(await detail("V-WIT-15"), /not 64 bytes/);
  assert.match(await detail("V-WIT-16"), /^line 2: the cosignature of key id e3a3419a/);
  assert.match(await detail("V-WIT-17"), /small order/);
  assert.match(await detail("V-WIT-18"), /control character/);
  assert.match(await detail("V-WIT-20"), /do not decompress/);
  assert.match(await detail("V-WIT-23"), /^witness key 3:/);
  // Draft 4 (SPEC-DEFECT-29): V-WIT-19 is y = p + 3 with the right length and key id; the key it had before,
  // 48 characters of Base64, is V-WIT-24 now and fails on its length.
  assert.match(await detail("V-WIT-19"), /not below 2\^255 - 19/);
  assert.match(await detail("V-WIT-24"), /not 44 characters of canonical Base64 of 33 bytes/);
  // SPEC-DEFECT-31: U+0085 in the name; SPEC-DEFECT-34: line by line; SPEC-DEFECT-35: R with y >= p.
  assert.match(await detail("V-WIT-25"), /^witness key 1: the name/);
  assert.match(await detail("V-WIT-26"), /^the signature of line 1 is not canonical Base64/);
  assert.match(await detail("V-WIT-27"), /^line 1: the cosignature of key id 7e29543c does not verify/);
});

test("draft 4: V-WIT-19 is the key y = p + 3 with its own key id; V-WIT-25's name holds U+0085 and its key id is right for that name", async () => {
  const k19 = WIT("V-WIT-19").witness_vkeys[0];
  assert.equal(k19, vkeyOf("noncanon.example/v1", yBytes(P + 3n)));
  const k25 = WIT("V-WIT-25").witness_vkeys[0];
  const name = k25.slice(0, k25.indexOf("+"));
  assert.ok(name.includes("\u0085"), "the name holds U+0085");
  assert.equal(name.replace("\u0085", ""), "witness.example/v1");
  assert.equal(k25, vkeyOf(name, W1.pk), "only the name makes the key invalid");
  assert.equal(yv.isKeyName(name), false);
  assert.equal(yv.isKeyName(name.replace("\u0085", "\u0084")), true);
});

test("V-WIT-27: R encodes the identity with y = 1 + p and S = k * a satisfies the equation; the verifier refuses R itself", async () => {
  const e = WIT("V-WIT-27");
  const sigB64 = e.note.split("\n").at(-2).split(" ").at(-1);
  const payload = Buffer.from(sigB64, "base64").subarray(4);
  const t = payload.readBigUInt64BE(0);
  const sig = payload.subarray(8);
  const R = sig.subarray(0, 32);
  assert.equal(le(R), P + 1n, "R is y = 1 + p with the sign bit clear");
  const message = Buffer.concat([enc.encode(`cosignature/v1\ntime ${t}\n`), enc.encode(e.note.slice(0, e.note.indexOf("\n\n") + 1))]);
  const k = le(sha512(R, Buffer.from(W1.pk), message)) % L;
  // [S]B = [k]A: the equation holds with R read as y mod p = 1, the identity.
  assert.equal(hex(encodePoint(mul(le(sig.subarray(32)), BASE))), hex(encodePoint(mul(k, fromAffine(yv.decompress(W1.pk))))));
  assert.equal(yv.decompress(R), null);
  assert.equal(await yv.verifyStrict({ verify: async () => true }, W1.pk, message, sig), false);
});

test("V-WIT-1: the report of section 6.2, field for field; V-WIT-4 without now", async () => {
  const r = await run(inputOf(WIT("V-WIT-1")));
  assert.deepEqual(r, {
    format: "yuce-witness-report/1",
    verdict: "PASS",
    failure: null,
    origin: "yuce/reference-small",
    tree_size: 3,
    tree_root: "3a47346218dc16db42b10730bbd926fe50c501e808857824f5ed2478042cd6d9",
    quorum: 1,
    verified_witnesses: [{ name: "witness.example/v1", key_id: "7e29543c", timestamp: T }],
    timestamp_bound: "checked",
    not_verified: ["withdrawal_cascade", "consistency"],
  });
  const r4 = await run(inputOf(WIT("V-WIT-4")));
  assert.deepEqual([r4.timestamp_bound, r4.not_verified], ["not_checked", ["withdrawal_cascade", "consistency", "witness_timestamp_not_bounded"]]);
});

test("a failing report: the checkpoint's fields once it is parsed, null before; the witnesses verified before the failure", async () => {
  const r8 = await run(inputOf(WIT("V-WIT-8")));
  assert.deepEqual([r8.origin, r8.tree_size, r8.tree_root?.slice(0, 8), r8.verified_witnesses], ["yuce/reference-small", 3, "3a473462", []]);
  const r17 = await run(inputOf(WIT("V-WIT-17")));
  assert.deepEqual([r17.origin, r17.tree_size, r17.tree_root, r17.quorum], [null, null, null, 1]);
  const r16 = await run(inputOf(WIT("V-WIT-16")));
  assert.deepEqual(r16.verified_witnesses.map((w) => w.key_id), ["7e29543c"]);
});

// ---------------------------------------------------------------------------
// Keys (section 4.1)
// ---------------------------------------------------------------------------

const P = (1n << 255n) - 19n;
const L = (1n << 252n) + 27742317777372353535851937790883648493n;
const m = (a) => ((a % P) + P) % P;
const powm = (b, e) => {
  let r = 1n;
  b = m(b);
  for (; e > 0n; e >>= 1n, b = (b * b) % P) if (e & 1n) r = (r * b) % P;
  return r;
};
const D = m(-121665n * powm(121666n, P - 2n));

/** Point addition on the curve (RFC 8032, section 5.1.4), extended coordinates; an independent second implementation. */
function add(p, q) {
  const A = m((p.Y - p.X) * (q.Y - q.X));
  const B = m((p.Y + p.X) * (q.Y + q.X));
  const C = m(2n * p.T * q.T * D);
  const Dd = m(2n * p.Z * q.Z);
  const E = m(B - A);
  const F = m(Dd - C);
  const G = m(Dd + C);
  const H = m(B + A);
  return { X: m(E * F), Y: m(G * H), Z: m(F * G), T: m(E * H) };
}
const IDENTITY = { X: 0n, Y: 1n, Z: 1n, T: 0n };
function mul(k, p) {
  let r = IDENTITY;
  for (let q = p; k > 0n; k >>= 1n, q = add(q, q)) if (k & 1n) r = add(r, q);
  return r;
}
function encodePoint(p) {
  const zi = powm(p.Z, P - 2n);
  const x = m(p.X * zi);
  const y = m(p.Y * zi);
  const out = Buffer.alloc(32);
  let t = y;
  for (let i = 0; i < 32; i++, t >>= 8n) out[i] = Number(t & 255n);
  if (x & 1n) out[31] |= 0x80;
  return new Uint8Array(out);
}
const fromAffine = ({ x, y }) => ({ X: x, Y: y, Z: 1n, T: m(x * y) });
const isIdentity = (p) => m(p.X) === 0n && m(p.Y - p.Z) === 0n;
const yBytes = (y, sign = 0) => {
  const out = Buffer.alloc(32);
  let t = y;
  for (let i = 0; i < 32; i++, t >>= 8n) out[i] = Number(t & 255n);
  out[31] |= sign << 7;
  return new Uint8Array(out);
};

/** The 8 points of order dividing 8: multiples of a point of order 8, found as L * Q for points Q of the curve. */
function smallOrderPoints() {
  for (let seed = 1; ; seed++) {
    const q = yv.decompress(sha256(enc.encode(`torsion ${seed}`)));
    if (q === null) continue;
    const t = mul(L, fromAffine(q));
    if (isIdentity(mul(4n, t))) continue; // order below 8
    const points = [];
    for (let k = 0n; k < 8n; k++) points.push(encodePoint(mul(k, t)));
    return points;
  }
}

test("section 4.1: the 8 points of small order are weak keys; their verifier keys fail WITNESS_KEY_INVALID", async () => {
  const points = smallOrderPoints();
  assert.equal(new Set(points.map(hex)).size, 8);
  assert.ok(points.some((p) => hex(p) === "01" + "00".repeat(31)), "the identity is among them");
  for (const p of points) {
    assert.match(yv.publicKeyProblem(p), /small order/, hex(p));
    const key = await yv.parseWitnessKey(adapter, vkeyOf("weak.example/v1", p));
    assert.equal(typeof key, "string");
  }
  // A key of the test seeds is not weak.
  assert.equal(yv.publicKeyProblem(W1.pk), null);
});

test("section 4.1: y >= p is refused even when y mod p is a point (y = p + 3, the key V-WIT-19 describes), y = 2 is off the curve, negative zero is refused", async () => {
  assert.notEqual(yv.decompress(yBytes(3n)), null, "y = 3 is a point of the curve");
  const noncanon = yBytes(P + 3n);
  assert.match(yv.publicKeyProblem(noncanon), /not below 2\^255 - 19/);
  const vkey = vkeyOf("noncanon.example/v1", noncanon);
  assert.equal(vkey, "noncanon.example/v1+38f503b3+BPD///////////////////////////////////////9/");
  const r = await run({ note: enc.encode(WIT("V-WIT-1").note), witnesses: [vkey] });
  assert.equal(codeOf(r), "WITNESS_KEY_INVALID");
  assert.match(r.failure.detail, /not below 2\^255 - 19/);
  assert.match(yv.publicKeyProblem(yBytes(2n)), /do not decompress/);
  // Negative zero: x = 0 (y = 1 or y = p - 1) with the sign bit set.
  assert.match(yv.publicKeyProblem(yBytes(1n, 1)), /do not decompress/);
  assert.match(yv.publicKeyProblem(yBytes(P - 1n, 1)), /do not decompress/);
  // Every y from p to 2^255 - 1 is refused.
  for (let y = P; y < 1n << 255n; y++) assert.match(yv.publicKeyProblem(yBytes(y)), /not below/);
});

test("section 4.1, the Node.js warning: node:crypto accepts the off-curve key y = 2 that the verifier refuses", () => {
  const x = Buffer.from(yBytes(2n)).toString("base64url");
  assert.doesNotThrow(() => createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x }, format: "jwk" }));
  assert.notEqual(yv.publicKeyProblem(yBytes(2n)), null);
});

test("section 4.1: the verifier key string: name, key id in either case, 44 characters of canonical Base64 of 0x04 and the key", async () => {
  const ok = async (vkey) => assert.equal(typeof (await yv.parseWitnessKey(adapter, vkey)), "object", vkey);
  const bad = async (vkey, what) => assert.equal(typeof (await yv.parseWitnessKey(adapter, vkey)), "string", what);
  await ok(W1.vkey);
  await ok(C1.vkey);
  const [name, id, key] = [W1.name, W1.vkey.split("+")[1], W1.vkey.slice(W1.vkey.indexOf("+", W1.name.length + 1) + 1)];
  await ok(`${name}+${id.toUpperCase()}+${key}`);
  assert.ok(key.includes("+"), "the Base64 of witness-1 contains '+': the split is on the first two only");
  await bad(`${name}+${id}`, "two parts");
  await bad(`${name}+${id.slice(1)}+${key}`, "key id of 7 digits");
  await bad(`${name}+${id}x+${key}`, "key id of 9 characters");
  await bad(`${name}+${"0".repeat(8)}+${key}`, "wrong key id");
  await bad(`${name}+${id}+${key.slice(0, -1)}`, "43 characters");
  await bad(`${name}+${id}+${key.replaceAll("/", "_").replaceAll("+", "-")}`, "URL-safe alphabet");
  await bad(`other.example/v1+${id}+${key}`, "another name with this key id");
  const op = V.test_keys.operator_1;
  await bad(op.vkey, "algorithm byte 0x01");
  const opPk = Buffer.from(op.vkey.split("+")[2], "base64").subarray(1);
  await bad(`${op.name}+${hex(keyIdOf(op.name, opPk))}+${b64(Buffer.concat([Buffer.from([1]), opPk]))}`, "0x01 with a 0x04-style key id");
  for (const n of ["", "a b", "a\tb", "a\u0085b", "a b", "a+b", "a\u007fb", "a\u0001b"]) {
    await bad(`${n}+${hex(keyIdOf(n, W1.pk))}+${key}`, JSON.stringify(n));
  }
  await ok(vkeyOf("a\u0080b", W1.pk));
  await ok(vkeyOf("été", W1.pk));
});

test("section 4.3, step 1: usage errors (exit code 2), every key before collisions, identical keys collapse", async () => {
  const n = enc.encode(WIT("V-WIT-1").note);
  assert.equal(codeOf(await run({ note: n, witnesses: [] })), "USAGE");
  assert.equal(codeOf(await run({ note: n, witnesses: [W1.vkey], quorum: 0 })), "USAGE");
  assert.equal(codeOf(await run({ note: n, witnesses: [W1.vkey], quorum: 2 })), "USAGE");
  // Two identical keys collapse to one: quorum 2 is a usage error after the deduplication (1.4) ...
  assert.equal(codeOf(await run({ note: n, witnesses: [W1.vkey, W1.vkey], quorum: 2 })), "USAGE");
  // ... unless a key is invalid (1.2 comes first).
  assert.equal(codeOf(await run({ note: n, witnesses: [W1.vkey, W1.vkey, "bad"], quorum: 2 })), "WITNESS_KEY_INVALID");
  // Quorum 1 with the duplicate passes.
  assert.equal(codeOf(await run({ note: n, witnesses: [W1.vkey, W1.vkey], quorum: 1, now: T })), "PASS");
  // Ambiguity is checked before the note is opened.
  const amb = WIT("V-WIT-22").witness_vkeys;
  assert.equal(codeOf(await run({ note: new Uint8Array([0]), witnesses: amb })), "WITNESS_KEY_AMBIGUOUS");
});

// ---------------------------------------------------------------------------
// The note (section 4.2)
// ---------------------------------------------------------------------------

test("section 4.2: opening the note: bytes, the blank line, 1 to 100 lines, the em dash, the name, Base64, 5 bytes", async () => {
  const line = cosign(W1, BODY, T);
  const code = async (bytes) => codeOf(await run({ note: bytes, witnesses: [W1.vkey], now: T }));
  assert.equal(await code(note(BODY, line)), "PASS");
  const unknown = `— unknown.example/x ${b64(new Uint8Array(68))}`;
  assert.equal(await code(note(BODY, ...Array(99).fill(unknown), line)), "PASS");
  assert.equal(await code(note(BODY, ...Array(100).fill(unknown), line)), "NOTE_FORM");
  assert.equal(await code(new Uint8Array([0xef, 0xbb, 0xbf, ...note(BODY, line)])), "NOTE_FORM");
  assert.equal(await code(enc.encode(`${BODY}\n${line}\r\n`)), "NOTE_FORM");
  assert.equal(await code(enc.encode(`${BODY}\n${line}\x7f\n`)), "NOTE_FORM");
  assert.equal(await code(enc.encode(BODY)), "NOTE_FORM");
  assert.equal(await code(enc.encode(`${BODY}\n${line}`)), "NOTE_FORM");
  assert.equal(await code(enc.encode(`${BODY}\n`)), "NOTE_FORM");
  assert.equal(await code(enc.encode(`${BODY}\n${line}\n\n`)), "NOTE_FORM");
  assert.equal(await code(enc.encode(`\n\n${line}\n`)), "CHECKPOINT_FORM");
  assert.equal(await code(note(BODY, line.replace("— ", "- "))), "NOTE_FORM");
  assert.equal(await code(note(BODY, line.replace("— ", "—"))), "NOTE_FORM");
  assert.equal(await code(note(BODY, line.replace(" ", "  "))), "NOTE_FORM");
  assert.equal(await code(note(BODY, `— ${W1.name}`)), "NOTE_FORM");
  assert.equal(await code(note(BODY, `— a+b ${b64(new Uint8Array(68))}`)), "NOTE_FORM");
  assert.equal(await code(note(BODY, `— a\u0085b ${b64(new Uint8Array(68))}`)), "NOTE_FORM");
  assert.equal(await code(note(BODY, `— a\u0080b ${b64(new Uint8Array(68))}`, line)), "PASS");
  assert.equal(await code(note(BODY, `— short ${b64(new Uint8Array(4))}`, line)), "NOTE_FORM");
  assert.equal(await code(note(BODY, `— short ${b64(new Uint8Array(5))}`, line)), "PASS");
  assert.equal(await code(note(BODY, line + " ")), "WITNESS_BASE64_NONCANONICAL");
  // Line by line: a bad Base64 on line 1 is reported before a missing em dash on line 2.
  assert.equal(await code(note(BODY, `— a ${"A".repeat(7)}`, "- b AAAAAAAA")), "WITNESS_BASE64_NONCANONICAL");
  assert.equal(await code(note(BODY, "- b AAAAAAAA", `— a ${"A".repeat(7)}`)), "NOTE_FORM");
});

test("section 4.3, steps 3 and 4: the checkpoint body, then origin, size and root in that order", async () => {
  const code = async (body, expect) => codeOf(await run({ note: note(body, cosign(W1, body, T)), witnesses: [W1.vkey], expect, now: T }));
  assert.equal(await code(BODY + "extension\n", {}), "CHECKPOINT_FORM");
  assert.equal(await code(BODY.replace("\n3\n", "\n03\n"), {}), "CHECKPOINT_FORM");
  const root = WIT("V-WIT-1").expect.root;
  assert.equal(await code(BODY, { origin: "yuce/x", size: 9, root: "00".repeat(32) }), "CHECKPOINT_ORIGIN_MISMATCH");
  assert.equal(await code(BODY, { size: 9, root: "00".repeat(32) }), "CHECKPOINT_SIZE_MISMATCH");
  assert.equal(await code(BODY, { root: "00".repeat(32) }), "CHECKPOINT_ROOT_MISMATCH");
  assert.equal(await code(BODY, { origin: "yuce/reference-small", size: 3, root }), "PASS");
});

// ---------------------------------------------------------------------------
// Signatures and timestamps (section 4.3, steps 5 and 6)
// ---------------------------------------------------------------------------

test("section 4.3, step 5: unknown lines are skipped; the first line of a known key decides; a bad known line fails the note", async () => {
  const good1 = cosign(W1, BODY, T);
  const good2 = cosign(W2, BODY, T);
  const bad1 = cosign(W1, BODY.replace("3\n", "4\n"), T, {}); // signed over another body
  const code = async (lines, quorum = 1, witnesses = [W1.vkey, W2.vkey]) => {
    const r = await run({ note: note(BODY, ...lines), witnesses, quorum, now: T });
    return [codeOf(r), r.verified_witnesses?.map((w) => w.key_id)];
  };
  assert.deepEqual(await code([good1, bad1]), ["PASS", ["7e29543c"]]);
  assert.deepEqual(await code([bad1, good1]), ["WITNESS_SIGNATURE_INVALID", []]);
  assert.deepEqual(await code([good2, good1], 2), ["PASS", ["e3a3419a", "7e29543c"]]);
  assert.deepEqual(await code([good1, good1], 2), ["WITNESS_SIGNATURE_MISSING", ["7e29543c"]]);
  // A line under a trusted name with another key's id is not that witness's line.
  assert.deepEqual(await code([cosign(W2, BODY, T, { name: W1.name })], 1, [W1.vkey]), ["WITNESS_SIGNATURE_MISSING", []]);
  // C1 name (V-WIT-21's key): its own name in the line.
  assert.deepEqual(await code([cosign(C1, BODY, T)], 1, [C1.vkey]), ["PASS", [hex(keyIdOf(C1.name, C1.pk))]]);
});

test("section 4.3, step 5: timestamps: now + max_skew is the bound; 2^53 and beyond fail after the signature verifies", async () => {
  const at = async (t, now, skew, witnesses = [W1.vkey]) => codeOf(await run({ note: note(BODY, cosign(W1, BODY, t)), witnesses, now, maxSkew: skew }));
  assert.equal(await at(T, T, 0), "PASS");
  assert.equal(await at(T + 300, T, 300), "PASS");
  assert.equal(await at(T + 301, T, 300), "WITNESS_TIMESTAMP_FUTURE");
  assert.equal(await at(0, 0, 0), "PASS");
  assert.equal(await at(2 ** 53 - 1, undefined, undefined), "PASS");
  assert.equal(await at(2n ** 53n, undefined, undefined), "WITNESS_TIMESTAMP_FUTURE");
  assert.equal(await at(2n ** 64n - 1n, undefined, undefined), "WITNESS_TIMESTAMP_FUTURE");
  // now + max_skew above 2^53 is computed exactly.
  assert.equal(await at(2 ** 53 - 1, 2 ** 53 - 2, 2 ** 53 - 1), "PASS");
  // A future timestamp with a bad signature: the signature first.
  const tampered = Buffer.from(cosign(W1, BODY, T + 1000).split(" ")[2], "base64");
  tampered[20] ^= 1;
  const r2 = await run({ note: note(BODY, `— ${W1.name} ${b64(tampered)}`), witnesses: [W1.vkey], now: T });
  assert.equal(codeOf(r2), "WITNESS_SIGNATURE_INVALID");
});

const sha512 = (...parts) => createHash("sha512").update(Buffer.concat(parts)).digest();
const le = (b) => {
  let n = 0n;
  for (let i = b.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(b[i]);
  return n;
};
const leBytes = (n) => {
  const out = Buffer.alloc(32);
  for (let i = 0; i < 32; i++, n >>= 8n) out[i] = Number(n & 255n);
  return out;
};

/** The base point B of RFC 8032 (y = 4/5, x even). */
const BASE = (() => {
  const y = m(4n * powm(5n, P - 2n));
  const x2 = m(m(y * y - 1n) * powm(m(D * y * y + 1n), P - 2n));
  let x = powm(x2, (P + 3n) / 8n);
  if (m(x * x - x2) !== 0n) x = m(x * powm(2n, (P - 1n) / 4n));
  if (x & 1n) x = P - x;
  return { X: x, Y: y, Z: 1n, T: m(x * y) };
})();

test("section 4.3, strict verification: S >= L and a small-order R are refused by the verifier's own checks", async () => {
  const message = Buffer.concat([enc.encode(`cosignature/v1\ntime ${T}\n`), enc.encode(BODY)]);
  const sig = edSign(null, message, privateKey(W1.seed));
  assert.equal(await yv.verifyStrict(ed, W1.pk, message, sig), true);
  // S + L.
  const big = Buffer.concat([sig.subarray(0, 32), leBytes(le(sig.subarray(32)) + L)]);
  assert.equal(await yv.verifyStrict(ed, W1.pk, message, big), false);
  // R = the identity, S = k * a: valid by the cofactorless equation, refused by the strict rule.
  const a = (() => {
    const h = sha512(Buffer.from(W1.seed));
    h[0] &= 248;
    h[31] &= 127;
    h[31] |= 64;
    return le(h.subarray(0, 32));
  })();
  const R = Buffer.from("01" + "00".repeat(31), "hex");
  const k = le(sha512(R, Buffer.from(W1.pk), message)) % L;
  const S = (k * a) % L;
  const weak = Buffer.concat([R, leBytes(S)]);
  // The cofactorless equation [S]B = R + [k]A holds (checked here with the test's own arithmetic) ...
  assert.deepEqual(encodePoint(mul(S, BASE)), encodePoint(add(IDENTITY, mul(k, mul(a, BASE)))));
  assert.deepEqual(encodePoint(mul(a, BASE)), W1.pk);
  // ... the verifier refuses R before the platform is asked. (OpenSSL 3.5 refuses it too; the verifier does not rely on that.)
  assert.equal(await yv.verifyStrict({ verify: async () => true }, W1.pk, message, weak), false);
  assert.equal(await yv.verifyStrict({ verify: async () => true }, W1.pk, message, big), false);
  assert.equal(await yv.verifyStrict(ed, W1.pk, message, weak), false);
  void edVerify;
  // In a note: WITNESS_SIGNATURE_INVALID.
  const line = `— ${W1.name} ${b64(Buffer.concat([keyIdOf(W1.name, W1.pk), be64(T), weak]))}`;
  assert.equal(codeOf(await run({ note: note(BODY, line), witnesses: [W1.vkey], now: T })), "WITNESS_SIGNATURE_INVALID");
});

test("the key and signature checks do not change their inputs, also when they are Node.js Buffers (whose slice() shares bytes)", async () => {
  const message = Buffer.concat([enc.encode(`cosignature/v1\ntime ${T}\n`), enc.encode(BODY)]);
  const sig = edSign(null, message, privateKey(W1.seed));
  const pk = Buffer.from(W1.pk);
  const before = [Buffer.from(sig), Buffer.from(pk)];
  assert.equal(yv.publicKeyProblem(pk), null);
  assert.notEqual(yv.decompress(sig.subarray(0, 32)), null);
  assert.equal(await yv.verifyStrict(ed, pk, message, sig), true);
  assert.equal(await yv.verifyStrict(ed, pk, message, sig), true);
  assert.deepEqual([sig, pk], before);
});

test("the WebCrypto adapter gives the same answers as node:crypto on the vectors' signatures", async () => {
  const subtle = yv.subtleEd25519Adapter(globalThis.crypto.subtle);
  const message = Buffer.concat([enc.encode(`cosignature/v1\ntime ${T}\n`), enc.encode(BODY)]);
  const sig = edSign(null, message, privateKey(W1.seed));
  assert.equal(await subtle.verify(W1.pk, message, sig), true);
  const bad = Buffer.from(sig);
  bad[0] ^= 1;
  assert.equal(await subtle.verify(W1.pk, message, bad), false);
  for (const e of V.witness_vectors) {
    const out = await yv.verifyWitness(inputOf(e), adapter, subtle);
    assert.equal(out.report.failure?.code ?? null, e.expected_code, e.id);
  }
});

// ---------------------------------------------------------------------------
// Command line
// ---------------------------------------------------------------------------

const tmp = () => mkdtempSync(join(tmpdir(), "yv-wit-"));
const cli = (args) => spawnSync(process.execPath, [BUNDLE, ...args], { cwd: ROOM, encoding: "utf8" });

function argsOf(e, file) {
  const args = ["witness", file, "--json"];
  for (const k of e.witness_vkeys) args.push("--witness-key", k);
  args.push("--quorum", String(e.quorum));
  if (e.expect?.origin !== undefined) args.push("--expect-origin", e.expect.origin);
  if (e.expect?.size !== undefined) args.push("--expect-size", String(e.expect.size));
  if (e.expect?.root !== undefined) args.push("--expect-root", e.expect.root);
  if (e.now !== null && e.now !== undefined) args.push("--now", String(e.now));
  if (e.max_skew !== null && e.max_skew !== undefined) args.push("--max-skew", String(e.max_skew));
  return args;
}

test("command line: every witness vector gives its verdict, code and timestamps with --json, and exit 0 or 1", () => {
  const dir = tmp();
  try {
    for (const e of V.witness_vectors) {
      const file = join(dir, `${e.id}.txt`);
      writeFileSync(file, e.note);
      const r = cli(argsOf(e, file));
      const report = JSON.parse(r.stdout);
      assert.equal(report.failure?.code ?? null, e.expected_code, e.id);
      assert.equal(r.status, e.expected_verdict === "PASS" ? 0 : 1, e.id);
      if (e.expected_timestamps !== undefined) assert.deepEqual(report.verified_witnesses.map((w) => w.timestamp), e.expected_timestamps, e.id);
      assert.equal(r.stdout, yv.jcs(yv.fromPlain(report)) + "\n");
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("command line: --witness-keys file with comments, the human line without names, --quiet, exit code 2 for usage", () => {
  const dir = tmp();
  try {
    const n = join(dir, "n.txt");
    writeFileSync(n, enc.encode(new TextDecoder().decode(note(BODY, cosign(C1, BODY, T), cosign(W2, BODY, T)))));
    const keys = join(dir, "keys.txt");
    writeFileSync(keys, `# trusted witnesses\n\n  ${C1.vkey}\r\n# the second\n${W2.vkey}\n`);
    assert.deepEqual(yv.witnessKeysOf(readFileSync(keys, "utf8")), [C1.vkey, W2.vkey]);
    const ok = cli(["witness", n, "--witness-keys", keys, "--quorum", "2", "--now", String(T)]);
    assert.equal(ok.status, 0, ok.stderr);
    assert.equal(
      ok.stdout,
      `Witness PASS: 2 of quorum 2 trusted witnesses cosigned the checkpoint of tree size 3 (key ids ${hex(keyIdOf(C1.name, C1.pk))} at ${T}, e3a3419a at ${T}). Timestamps checked against now. Not verified: withdrawal cascade, consistency.\n`,
    );
    assert.ok(!ok.stdout.includes("\u0080"), "no witness name in the human line");
    const nowless = cli(["witness", n, "--witness-key", W2.vkey]);
    assert.match(nowless.stdout, /Timestamps not bounded\. Not verified: withdrawal cascade, consistency, witness timestamp not bounded\.\n$/);
    const fail = cli(["witness", n, "--witness-key", W1.vkey, "--now", String(T)]);
    assert.deepEqual([fail.status, fail.stdout], [1, "Witness FAIL: WITNESS_SIGNATURE_MISSING. Not verified: withdrawal cascade, consistency.\n"]);
    assert.deepEqual([cli(["witness", n, "--witness-key", W1.vkey, "--quiet"]).stdout, cli(["witness", n, "--witness-key", W1.vkey, "--quiet"]).status], ["", 1]);
    // Usage: no key, quorum above the keys, a bad number, an unknown option, a missing file.
    assert.equal(cli(["witness", n]).status, 2);
    assert.equal(cli(["witness", n, "--witness-key", W2.vkey, "--quorum", "2"]).status, 2);
    assert.equal(cli(["witness", n, "--witness-key", W2.vkey, "--witness-key", W2.vkey, "--quorum", "2"]).status, 2);
    assert.equal(cli(["witness", n, "--witness-key", W2.vkey, "--now", "-1"]).status, 2);
    assert.equal(cli(["witness", n, "--witness-key", W2.vkey, "--now", "9007199254740992"]).status, 2);
    assert.equal(cli(["witness", n, "--witness-key", W2.vkey, "--expect-root", "xyz"]).status, 2);
    assert.equal(cli(["witness", n, "--witness-key", W2.vkey, "--wal", "x"]).status, 2);
    assert.equal(cli(["witness", join(dir, "missing.txt"), "--witness-key", W2.vkey]).status, 2);
    assert.equal(cli(["witness", n, "--witness-keys", join(dir, "missing.keys")]).status, 2);
    // --expect-root in upper case is lowercased (as --expect-seal, SPEC section 3).
    const upper = cli(["witness", n, "--witness-key", W2.vkey, "--expect-root", WIT("V-WIT-1").expect.root.toUpperCase()]);
    assert.equal(upper.status, 0, upper.stdout);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
