// Seal consistency proofs, `yuce-consistency/1`
// (SPEC_SEAL_CONSISTENCY_AND_WITNESS_v1, sections 1, 3, 5 and 6.1): that a
// later seal of a journal extends an earlier one, checked offline from the two
// seal frames, their inclusion paths and an RFC 9162 consistency proof, and
// optionally against two checkpoints and the journal itself.

import type { HashAdapter } from "./hash.ts";
import { fromHex, toHex, utf8 } from "./hash.ts";
import type { JsonObject, JsonValue } from "./json.ts";
import { hasExactKeys, isHashText, isObject, jcs, parseJson } from "./json.ts";
import type { Checkpoint } from "./note.ts";
import { openSignedNote, parseCheckpointBody } from "./note.ts";
import { DOMAIN, domainHash, logLeaf, logNode, logRootRecursive } from "./trees.ts";
import { JOURNAL_FORMAT, SEAL_FORMAT_ID, verifyJournal } from "./verify.ts";

export const CONSISTENCY_FORMAT = "yuce-consistency/1";
export const CONSISTENCY_REPORT_FORMAT = "yuce-consistency-report/1";
export const CONSISTENCY_DOMAIN = "YUCE-CONSISTENCY/1";
/** Section 6.1: what a consistency report never verifies. */
export const CONSISTENCY_NOT_VERIFIED = ["withdrawal_cascade", "signatures"] as const;

const PROOF_KEYS = ["first", "format", "origin", "proof", "second"] as const;
const ENDPOINT_KEYS = ["seal", "seal_frame", "seal_hash", "tree_root", "tree_size"] as const;
const SEAL_EVIDENCE_KEYS = ["body", "header", "path"] as const;
const HEADER_KEYS = ["body_hash", "format", "previous", "records_root", "seq", "wal_op"] as const;
const BODY_KEYS = ["actor", "audit_root", "command", "engine_root", "outcome", "request_hash", "submission_id"] as const;
const SEAL_KEYS = ["audit_root", "engine_root", "format", "log_root", "log_size", "projections", "run_id", "wal_head"] as const;
const SEAL_HEX_KEYS = ["audit_root", "engine_root", "log_root", "wal_head"] as const;

/** 2^53 - 1, the largest JSON integer (section 1). */
const MAX_INT = Number.MAX_SAFE_INTEGER;

export type ConsistencyCode =
  | "CONSISTENCY_FORM"
  | "CONSISTENCY_ORDER"
  | "CONSISTENCY_SEAL_INVALID"
  | "CONSISTENCY_SEAL_PATH_MISMATCH"
  | "CONSISTENCY_PROOF_MISMATCH"
  | "CONSISTENCY_ORIGIN_MISMATCH"
  | "CONSISTENCY_CHECKPOINT_MISMATCH"
  | "CONSISTENCY_SIZE_EXCEEDS_JOURNAL"
  | "CONSISTENCY_NOT_A_SEAL"
  | "CONSISTENCY_JOURNAL_FAILED"
  | "CONSISTENCY_JOURNAL_MISMATCH"
  | "CHECKPOINT_FORM"
  | "NOTE_FORM"
  | "WITNESS_BASE64_NONCANONICAL";

export interface EndpointSummary {
  seal_frame: number;
  tree_size: number;
  tree_root: string;
  seal_hash: string;
}

/** Section 6.1. */
export interface ConsistencyReport {
  format: typeof CONSISTENCY_REPORT_FORMAT;
  verdict: "PASS" | "FAIL";
  failure: { code: ConsistencyCode; detail: string } | null;
  origin: string | null;
  first: EndpointSummary | null;
  second: EndpointSummary | null;
  proof_len: number | null;
  checked_against: { first_checkpoint: boolean; second_checkpoint: boolean; wal: boolean };
  not_verified: string[];
}

export interface ConsistencyInput {
  /** The bytes of the `yuce-consistency/1` file. */
  proof: Uint8Array;
  /** A checkpoint (signed note or raw body) of the earlier seal. */
  firstCheckpoint?: Uint8Array | undefined;
  /** A checkpoint (signed note or raw body) of the later seal. */
  secondCheckpoint?: Uint8Array | undefined;
  /** The journal, to bind the proof to (step 6). */
  wal?: Uint8Array | undefined;
}

interface Endpoint {
  sealFrame: number;
  treeSize: number;
  treeRoot: string;
  sealHash: string;
  header: JsonObject;
  body: JsonObject;
  path: string[];
}

interface Proof {
  origin: string;
  first: Endpoint;
  second: Endpoint;
  proof: string[];
}

class Failed extends Error {
  constructor(
    readonly code: ConsistencyCode,
    readonly detail: string,
  ) {
    super(detail);
  }
}

const fail = (code: ConsistencyCode, detail: string): never => {
  throw new Failed(code, detail);
};

const isInt = (v: JsonValue | undefined, min: number, max: number): v is number =>
  typeof v === "number" && Number.isSafeInteger(v) && v >= min && v <= max;

const isHashList = (v: JsonValue | undefined): v is string[] => Array.isArray(v) && v.every((h) => isHashText(h));

/** Section 3.1: an origin is "yuce/" and at least one more character, without LF or an ASCII control character. */
export function isOrigin(v: JsonValue | undefined): v is string {
  if (typeof v !== "string" || !v.startsWith("yuce/") || v.length <= 5) return false;
  for (let i = 0; i < v.length; i++) {
    const c = v.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) return false;
  }
  return true;
}

/** Step 1: section 1 parsing and the form of section 3.1; a string saying why when it fails. */
export function parseConsistencyProof(bytes: Uint8Array): Proof | string {
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return "the file is not UTF-8";
  }
  const parsed = parseJson(text);
  if (!parsed.ok) return `the file is not one JSON value: ${parsed.error}`;
  if (parsed.badNumber) return "a number that is not an integer from 0 to 2^53-1";
  if (parsed.duplicateKey) return "a key is repeated in an object";
  const v = parsed.value;
  if (!isObject(v) || !hasExactKeys(v, PROOF_KEYS)) return `the proof is not an object with exactly the keys ${PROOF_KEYS.join(", ")}`;
  if (v.get("format") !== CONSISTENCY_FORMAT) return `format is not "${CONSISTENCY_FORMAT}"`;
  const origin = v.get("origin");
  if (!isOrigin(origin)) return 'origin is not "yuce/" and a run id without LF or control characters';
  const proof = v.get("proof");
  if (!isHashList(proof)) return "proof is not a list of 64-digit hashes";
  const first = endpointForm(v.get("first"), "first");
  if (typeof first === "string") return first;
  const second = endpointForm(v.get("second"), "second");
  if (typeof second === "string") return second;
  return { origin, first, second, proof };
}

function endpointForm(e: JsonValue | undefined, name: string): Endpoint | string {
  if (!isObject(e) || !hasExactKeys(e, ENDPOINT_KEYS)) return `${name} is not an object with exactly the keys ${ENDPOINT_KEYS.join(", ")}`;
  const sealFrame = e.get("seal_frame");
  if (!isInt(sealFrame, 1, MAX_INT - 1)) return `${name}.seal_frame is not an integer from 1 to 2^53-2`;
  const treeSize = e.get("tree_size");
  if (treeSize !== sealFrame + 1) return `${name}.tree_size is not seal_frame + 1`;
  const sealHash = e.get("seal_hash");
  if (!isHashText(sealHash)) return `${name}.seal_hash is not a 64-digit hash`;
  const treeRoot = e.get("tree_root");
  if (!isHashText(treeRoot)) return `${name}.tree_root is not a 64-digit hash`;
  const seal = e.get("seal");
  if (!isObject(seal) || !hasExactKeys(seal, SEAL_EVIDENCE_KEYS)) return `${name}.seal is not an object with exactly the keys body, header, path`;
  const header = seal.get("header");
  if (!isObject(header) || !hasExactKeys(header, HEADER_KEYS)) return `${name}.seal.header is not an object with exactly the six keys of a header`;
  for (const k of ["body_hash", "previous", "records_root"] as const) {
    if (!isHashText(header.get(k))) return `${name}.seal.header.${k} is not a 64-digit hash`;
  }
  if (typeof header.get("format") !== "string" || typeof header.get("wal_op") !== "string") return `${name}.seal.header.format or wal_op is not a string`;
  if (!isInt(header.get("seq"), 0, MAX_INT)) return `${name}.seal.header.seq is not an integer from 0 to 2^53-1`;
  const body = seal.get("body");
  if (!isObject(body) || !hasExactKeys(body, BODY_KEYS)) return `${name}.seal.body is not an object with exactly the seven keys of a body`;
  const path = seal.get("path");
  if (!isHashList(path)) return `${name}.seal.path is not a list of 64-digit hashes`;
  return { sealFrame, treeSize: treeSize as number, treeRoot, sealHash, header, body, path };
}

const half = (n: number): number => Math.floor(n / 2);
const odd = (n: number): boolean => n % 2 === 1;

const sameBytes = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.every((x, i) => x === b[i]);

/** Section 1, verify_log_path: RFC 9162, section 2.1.3.2, over the leaf SHA-256(0x00 || frameHash). */
export async function verifyLogPath(
  adapter: HashAdapter,
  frameHash: Uint8Array,
  index: number,
  size: number,
  path: readonly Uint8Array[],
  root: Uint8Array,
): Promise<boolean> {
  if (!(index >= 0 && index < size)) return false;
  let fn = index;
  let sn = size - 1;
  let r = await logLeaf(adapter, frameHash);
  for (const p of path) {
    if (sn === 0) return false;
    if (odd(fn) || fn === sn) {
      r = await logNode(adapter, p, r);
      if (!odd(fn)) {
        while (!odd(fn) && fn !== 0) {
          fn = half(fn);
          sn = half(sn);
        }
      }
    } else {
      r = await logNode(adapter, r, p);
    }
    fn = half(fn);
    sn = half(sn);
  }
  return sn === 0 && sameBytes(r, root);
}

/** Section 1, log_prefix_root: the fold of the path of the last leaf; null for an empty path. */
export async function logPrefixRoot(adapter: HashAdapter, path: readonly Uint8Array[]): Promise<Uint8Array | null> {
  if (path.length === 0) return null;
  let acc = path[0]!;
  for (let i = 1; i < path.length; i++) acc = await logNode(adapter, path[i]!, acc);
  return acc;
}

/** Step 4: RFC 9162, section 2.1.4.2, with the case m == n of the specification. */
export async function verifyConsistencyPath(
  adapter: HashAdapter,
  m: number,
  n: number,
  firstHash: Uint8Array,
  secondHash: Uint8Array,
  proof: readonly Uint8Array[],
): Promise<boolean> {
  if (m === n) return proof.length === 0 && sameBytes(firstHash, secondHash);
  if (proof.length === 0) return false;
  let fn = m - 1;
  let sn = n - 1;
  while (odd(fn)) {
    fn = half(fn);
    sn = half(sn);
  }
  let fr: Uint8Array;
  let sr: Uint8Array;
  let idx: number;
  if (fn === 0) {
    fr = firstHash;
    sr = firstHash;
    idx = 0;
  } else {
    fr = proof[0]!;
    sr = proof[0]!;
    idx = 1;
  }
  for (let i = idx; i < proof.length; i++) {
    const c = proof[i]!;
    if (sn === 0) return false;
    if (odd(fn) || fn === sn) {
      fr = await logNode(adapter, c, fr);
      sr = await logNode(adapter, c, sr);
      while (!odd(fn) && fn !== 0) {
        fn = half(fn);
        sn = half(sn);
      }
    } else {
      sr = await logNode(adapter, sr, c);
    }
    fn = half(fn);
    sn = half(sn);
  }
  return sn === 0 && sameBytes(fr, firstHash) && sameBytes(sr, secondHash);
}

/** Step 3 for one endpoint. */
async function checkEndpoint(adapter: HashAdapter, e: Endpoint, origin: string, name: string): Promise<void> {
  const s = e.sealFrame;
  const H = e.header;
  const B = e.body;
  const invalid = (detail: string): never => fail("CONSISTENCY_SEAL_INVALID", `${name}: ${detail}`);
  // 3.1 Header frame match.
  if (H.get("format") !== JOURNAL_FORMAT) invalid(`seal.header.format is not "${JOURNAL_FORMAT}"`);
  if (H.get("seq") !== s) invalid("seal.header.seq is not seal_frame");
  if (H.get("wal_op") !== "audit") invalid('seal.header.wal_op is not "audit"');
  // 3.2 Body hash integrity.
  const bodyHash = toHex(await domainHash(adapter, DOMAIN.frameBody, utf8(jcs(B))));
  if (bodyHash !== H.get("body_hash")) invalid(`seal.header.body_hash is not H("${DOMAIN.frameBody}", JCS(seal.body))`);
  // 3.3 Kernel seal frame.
  const command = B.get("command");
  if (B.get("actor") !== "kernel") fail("CONSISTENCY_NOT_A_SEAL", `${name}: seal.body.actor is not "kernel"`);
  if (!isObject(command) || !hasExactKeys(command, ["kind", "seal"]) || command.get("kind") !== "seal") {
    fail("CONSISTENCY_NOT_A_SEAL", `${name}: seal.body.command is not a seal command`);
  }
  if (B.get("submission_id") !== `seal-${s}`) fail("CONSISTENCY_NOT_A_SEAL", `${name}: seal.body.submission_id is not "seal-${s}"`);
  // 3.4 The seal object P.
  const P = (command as JsonObject).get("seal");
  if (!isObject(P) || !hasExactKeys(P, SEAL_KEYS)) invalid("the seal object does not have exactly the eight keys of r2r-seal/2");
  const seal = P as JsonObject;
  const projections = seal.get("projections");
  if (!isObject(projections) || !hasExactKeys(projections, ["dependencies", "status"])) invalid("seal.projections does not have exactly the keys dependencies, status");
  for (const k of SEAL_HEX_KEYS) if (!isHashText(seal.get(k))) invalid(`seal.${k} is not a 64-digit hash`);
  const proj = projections as JsonObject;
  if (!isHashText(proj.get("dependencies")) || !isHashText(proj.get("status"))) invalid("seal.projections.dependencies or status is not a 64-digit hash");
  if (seal.get("format") !== SEAL_FORMAT_ID) invalid(`seal.format is not "${SEAL_FORMAT_ID}"`);
  if (seal.get("log_size") !== s) invalid("seal.log_size is not seal_frame");
  if (seal.get("wal_head") !== H.get("previous")) invalid("seal.wal_head is not seal.header.previous");
  const runId = seal.get("run_id");
  if (typeof runId !== "string") invalid("seal.run_id is not a string");
  // 3.5 Origin.
  if (`yuce/${runId as string}` !== origin) fail("CONSISTENCY_ORIGIN_MISMATCH", `${name}: "yuce/" and seal.run_id is not the proof's origin`);
  // 3.6 seal_hash and the outcome.
  const computed = toHex(await domainHash(adapter, DOMAIN.seal, utf8(jcs(seal))));
  const outcome = B.get("outcome");
  if (!isObject(outcome) || !hasExactKeys(outcome, ["kind", "result"]) || outcome.get("kind") !== "value") invalid('seal.body.outcome is not {kind: "value", result}');
  const result = (outcome as JsonObject).get("result");
  if (!isObject(result) || !hasExactKeys(result, ["seal", "seal_hash"])) invalid("seal.body.outcome.result does not have exactly the keys seal, seal_hash");
  const res = result as JsonObject;
  if (jcs(res.get("seal")!) !== jcs(seal)) invalid("outcome.result.seal is not the command's seal");
  if (res.get("seal_hash") !== computed) invalid('outcome.result.seal_hash is not H("R2R-SEAL/2", JCS(seal))');
  if (computed !== e.sealHash) invalid('the declared seal_hash is not H("R2R-SEAL/2", JCS(seal))');
  // 3.7 The inclusion path of the seal frame and the prefix fold.
  const frameHash = await domainHash(adapter, DOMAIN.frameHeader, utf8(jcs(H)));
  const path = e.path.map(fromHex);
  const onPath = await verifyLogPath(adapter, frameHash, s, e.treeSize, path, fromHex(e.treeRoot));
  if (!onPath) fail("CONSISTENCY_SEAL_PATH_MISMATCH", `${name}: seal.path does not lead the seal frame at index ${s} of ${e.treeSize} leaves to tree_root`);
  const prefix = await logPrefixRoot(adapter, path);
  if (prefix === null || toHex(prefix) !== seal.get("log_root")) {
    fail("CONSISTENCY_SEAL_PATH_MISMATCH", `${name}: the fold of seal.path is not seal.log_root`);
  }
}

/** Step 5 for one checkpoint: its body, by section 2.3, inside a signed note or raw. */
function checkpointOf(bytes: Uint8Array): Checkpoint {
  let body = bytes;
  if (indexOfBlankLine(bytes) >= 0) {
    const note = openSignedNote(bytes);
    if (!note.ok) fail(note.code, `checkpoint: ${note.detail}`);
    else body = note.body;
  }
  const cp = parseCheckpointBody(body);
  if (cp === null) fail("CHECKPOINT_FORM", "the checkpoint body is not three lines of section 2.3");
  return cp as Checkpoint;
}

function indexOfBlankLine(bytes: Uint8Array): number {
  for (let i = 0; i + 1 < bytes.length; i++) if (bytes[i] === 0x0a && bytes[i + 1] === 0x0a) return i;
  return -1;
}

interface JournalFrame {
  header: JsonObject;
  body: JsonObject;
}

/** Step 6: the journal's frames, or null when it does not pass J0-J1. */
async function journalFrames(adapter: HashAdapter, wal: Uint8Array): Promise<JournalFrame[] | null> {
  const report = await verifyJournal([wal], {}, adapter);
  if (report.levels.J0.result !== "PASS" || report.levels.J1.result !== "PASS") return null;
  const text = new TextDecoder("utf-8", { fatal: true }).decode(wal);
  const lines = text.split("\n");
  lines.pop(); // J0 passed: the file ends with LF
  return lines.map((line) => {
    const p = parseJson(line);
    const frame = (p as { value: JsonObject }).value;
    return { header: frame.get("header") as JsonObject, body: frame.get("body") as JsonObject };
  });
}

/** A kernel seal frame of the journal (section 3.2, pre-condition 4). */
function isKernelSeal(f: JournalFrame | undefined, s: number): boolean {
  if (f === undefined || s < 1) return false;
  const command = f.body.get("command");
  const outcome = f.body.get("outcome");
  return f.body.get("actor") === "kernel" && isObject(command) && command.get("kind") === "seal" && isObject(outcome) && outcome.get("kind") === "value";
}

function summary(e: Endpoint): EndpointSummary {
  return { seal_frame: e.sealFrame, tree_size: e.treeSize, tree_root: e.treeRoot, seal_hash: e.sealHash };
}

/** Sections 3.3 and 6.1: verifies a consistency proof and returns the report. */
export async function verifyConsistency(input: ConsistencyInput, adapter: HashAdapter): Promise<ConsistencyReport> {
  const report: ConsistencyReport = {
    format: CONSISTENCY_REPORT_FORMAT,
    verdict: "PASS",
    failure: null,
    origin: null,
    first: null,
    second: null,
    proof_len: null,
    checked_against: {
      first_checkpoint: input.firstCheckpoint !== undefined,
      second_checkpoint: input.secondCheckpoint !== undefined,
      wal: input.wal !== undefined,
    },
    not_verified: [...CONSISTENCY_NOT_VERIFIED],
  };
  try {
    // 1. Form.
    const p = parseConsistencyProof(input.proof);
    if (typeof p === "string") fail("CONSISTENCY_FORM", p);
    const proof = p as Proof;
    report.origin = proof.origin;
    report.first = summary(proof.first);
    report.second = summary(proof.second);
    report.proof_len = proof.proof.length;
    // 2. Order.
    if (proof.first.treeSize > proof.second.treeSize) fail("CONSISTENCY_ORDER", "first.tree_size is greater than second.tree_size");
    // 3. The two seals, offline.
    await checkEndpoint(adapter, proof.first, proof.origin, "first");
    await checkEndpoint(adapter, proof.second, proof.origin, "second");
    // 4. Tree consistency.
    const firstHash = fromHex(proof.first.treeRoot);
    const secondHash = fromHex(proof.second.treeRoot);
    const consistent = await verifyConsistencyPath(adapter, proof.first.treeSize, proof.second.treeSize, firstHash, secondHash, proof.proof.map(fromHex));
    if (!consistent) fail("CONSISTENCY_PROOF_MISMATCH", `the proof does not show the tree of ${proof.first.treeSize} leaves inside the tree of ${proof.second.treeSize}`);
    // 5. External checkpoints, the first one first.
    for (const [bytes, e, name] of [
      [input.firstCheckpoint, proof.first, "first"],
      [input.secondCheckpoint, proof.second, "second"],
    ] as const) {
      if (bytes === undefined) continue;
      const cp = checkpointOf(bytes);
      if (cp.origin !== proof.origin) fail("CONSISTENCY_ORIGIN_MISMATCH", `the ${name} checkpoint's origin is not the proof's origin`);
      if (cp.size !== e.treeSize || toHex(cp.root) !== e.treeRoot) {
        fail("CONSISTENCY_CHECKPOINT_MISMATCH", `the ${name} checkpoint does not have ${name}.tree_size and ${name}.tree_root`);
      }
    }
    // 6. The journal, each check for both endpoints before the next.
    if (input.wal !== undefined) await bindJournal(adapter, input.wal, proof);
  } catch (e) {
    if (!(e instanceof Failed)) throw e;
    report.verdict = "FAIL";
    report.failure = { code: e.code, detail: e.detail };
    if (e.code === "CONSISTENCY_FORM") {
      report.origin = null;
      report.first = null;
      report.second = null;
      report.proof_len = null;
    }
  }
  return report;
}

async function bindJournal(adapter: HashAdapter, wal: Uint8Array, proof: Proof): Promise<void> {
  // 6.1
  const frames = await journalFrames(adapter, wal);
  if (frames === null) fail("CONSISTENCY_JOURNAL_FAILED", "the journal does not pass J0-J1");
  const fs = frames as JournalFrame[];
  // 6.2
  const runId = fs[0]?.body.get("run_id");
  if (typeof runId !== "string" || `yuce/${runId}` !== proof.origin) fail("CONSISTENCY_ORIGIN_MISMATCH", "the proof's origin is not \"yuce/\" and the journal's run_id");
  // 6.3
  const N = fs.length;
  for (const [e, name] of [
    [proof.first, "first"],
    [proof.second, "second"],
  ] as const) {
    if (e.treeSize > N) fail("CONSISTENCY_SIZE_EXCEEDS_JOURNAL", `${name}.tree_size ${e.treeSize} exceeds the ${N} frames of the journal`);
  }
  // 6.4
  for (const [e, name] of [
    [proof.first, "first"],
    [proof.second, "second"],
  ] as const) {
    if (!isKernelSeal(fs[e.sealFrame], e.sealFrame)) fail("CONSISTENCY_NOT_A_SEAL", `frame ${e.sealFrame} of the journal (${name}) is not a kernel seal frame with outcome value`);
  }
  // 6.5
  const heads: Uint8Array[] = [];
  for (const f of fs) heads.push(await domainHash(adapter, DOMAIN.frameHeader, utf8(jcs(f.header))));
  for (const [e, name] of [
    [proof.first, "first"],
    [proof.second, "second"],
  ] as const) {
    const f = fs[e.sealFrame]!;
    const sealHash = toHex(await domainHash(adapter, DOMAIN.seal, utf8(jcs((f.body.get("command") as JsonObject).get("seal")!))));
    const root = toHex(await logRootRecursive(adapter, heads.slice(0, e.treeSize)));
    const same = sealHash === e.sealHash && root === e.treeRoot && jcs(f.header) === jcs(e.header) && jcs(f.body) === jcs(e.body);
    if (!same) fail("CONSISTENCY_JOURNAL_MISMATCH", `the ${name} seal (frame ${e.sealFrame}) differs from the journal's frame`);
  }
}

/** The identity hash of a proof object (section 3.1): hex(H("YUCE-CONSISTENCY/1", JCS(proof))). */
export async function consistencyProofHash(adapter: HashAdapter, proof: JsonValue): Promise<string> {
  return toHex(await domainHash(adapter, CONSISTENCY_DOMAIN, utf8(jcs(proof))));
}

/** A line for a human, from fixed parts, numbers and codes only (no text of the input). */
export function consistencyHumanLine(r: ConsistencyReport): string {
  const against = [
    r.checked_against.first_checkpoint ? "first checkpoint" : null,
    r.checked_against.second_checkpoint ? "second checkpoint" : null,
    r.checked_against.wal ? "journal" : null,
  ].filter((x) => x !== null);
  const notVerified = `Not verified: ${r.not_verified.map((s) => s.replaceAll("_", " ")).join(", ")}.`;
  if (r.verdict === "FAIL") return `Consistency FAIL: ${r.failure!.code}. ${notVerified}`;
  const head = `Consistency PASS: the seal at frame ${r.first!.seal_frame} (tree size ${r.first!.tree_size}) is extended by the seal at frame ${r.second!.seal_frame} (tree size ${r.second!.tree_size}); proof of ${r.proof_len} hashes.`;
  const checked = against.length === 0 ? "Checked offline only." : `Checked against: ${against.join(", ")}.`;
  return `${head} ${checked} ${notVerified}`;
}
