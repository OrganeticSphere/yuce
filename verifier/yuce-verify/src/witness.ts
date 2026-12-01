// Witness cosignatures, c2sp.org/tlog-cosignature@v1.1.0 with Ed25519
// (SPEC_SEAL_CONSISTENCY_AND_WITNESS_v1, sections 4, 5 and 6.2): that trusted
// witnesses signed a checkpoint at a given time.

import type { Ed25519Adapter } from "./ed25519.ts";
import { publicKeyProblem, verifyStrict } from "./ed25519.ts";
import type { HashAdapter } from "./hash.ts";
import { concatBytes, toHex, utf8 } from "./hash.ts";
import { decodeCanonicalBase64, isKeyName, openSignedNote, parseCheckpointBody } from "./note.ts";

export const WITNESS_REPORT_FORMAT = "yuce-witness-report/1";
/** Section 6.2: what a witness report never verifies. */
export const WITNESS_NOT_VERIFIED = ["withdrawal_cascade", "consistency"] as const;
/** Section 4.1: the algorithm byte of a timestamped Ed25519 cosignature. */
export const COSIGNATURE_ALG = 0x04;

export type WitnessCode =
  | "CHECKPOINT_FORM"
  | "CHECKPOINT_ORIGIN_MISMATCH"
  | "CHECKPOINT_SIZE_MISMATCH"
  | "CHECKPOINT_ROOT_MISMATCH"
  | "WITNESS_KEY_INVALID"
  | "WITNESS_KEY_AMBIGUOUS"
  | "NOTE_FORM"
  | "WITNESS_BASE64_NONCANONICAL"
  | "WITNESS_SIGNATURE_INVALID"
  | "WITNESS_TIMESTAMP_FUTURE"
  | "WITNESS_SIGNATURE_MISSING";

export interface VerifiedWitness {
  name: string;
  key_id: string;
  timestamp: number;
}

/** Section 6.2. */
export interface WitnessReport {
  format: typeof WITNESS_REPORT_FORMAT;
  verdict: "PASS" | "FAIL";
  failure: { code: WitnessCode; detail: string } | null;
  origin: string | null;
  tree_size: number | null;
  tree_root: string | null;
  quorum: number;
  verified_witnesses: VerifiedWitness[];
  timestamp_bound: "checked" | "not_checked";
  not_verified: string[];
}

export interface WitnessInput {
  /** The bytes of the signed note. */
  note: Uint8Array;
  /** Trusted witnesses as C2SP verifier keys `<name>+<key_id>+<base64(0x04 || key)>`, in the order given. */
  witnesses: readonly string[];
  /** Default 1. */
  quorum?: number | undefined;
  expect?: { origin?: string | undefined; size?: number | undefined; root?: string | undefined } | undefined;
  /** Reference Unix time in seconds. */
  now?: number | undefined;
  /** Allowed clock skew in seconds, default 0; ignored without `now`. */
  maxSkew?: number | undefined;
}

/** A usage error (exit code 2): the witness list or the quorum cannot be checked at all. */
export type WitnessOutcome = { usage: string } | { report: WitnessReport };

export interface WitnessKey {
  name: string;
  keyId: Uint8Array;
  publicKey: Uint8Array;
}

class Failed extends Error {
  constructor(
    readonly code: WitnessCode,
    readonly detail: string,
  ) {
    super(detail);
  }
}

const fail = (code: WitnessCode, detail: string): never => {
  throw new Failed(code, detail);
};

/** Section 4.1: key_id = SHA-256(UTF8(name) || 0x0A || 0x04 || public_key)[0..4]. */
export async function witnessKeyId(adapter: HashAdapter, name: string, publicKey: Uint8Array): Promise<Uint8Array> {
  const digest = await adapter.sha256(concatBytes([utf8(name), new Uint8Array([0x0a, COSIGNATURE_ALG]), publicKey]));
  return digest.subarray(0, 4);
}

/** Section 4.1: parses and validates a verifier key, or returns why it is invalid (WITNESS_KEY_INVALID). */
export async function parseWitnessKey(adapter: HashAdapter, vkey: string): Promise<WitnessKey | string> {
  const a = vkey.indexOf("+");
  const b = a < 0 ? -1 : vkey.indexOf("+", a + 1);
  if (a < 0 || b < 0) return "a verifier key is <name>+<key_id>+<base64(0x04 || key)>";
  const name = vkey.slice(0, a);
  const idText = vkey.slice(a + 1, b);
  const keyText = vkey.slice(b + 1);
  if (!isKeyName(name)) return "the name is empty or has whitespace, a control character or '+'";
  if (!/^[0-9a-fA-F]{8}$/.test(idText)) return "the key id is not 8 hex digits";
  const decoded = keyText.length === 44 ? decodeCanonicalBase64(keyText) : null;
  if (decoded === null || decoded.length !== 33) return "the key is not 44 characters of canonical Base64 of 33 bytes";
  if (decoded[0] !== COSIGNATURE_ALG) return "the algorithm byte is not 0x04";
  const publicKey = decoded.slice(1);
  const problem = publicKeyProblem(publicKey);
  if (problem !== null) return problem;
  const keyId = await witnessKeyId(adapter, name, publicKey);
  if (toHex(keyId) !== idText.toLowerCase()) return "the key id is not SHA-256(name || LF || 0x04 || key)[0..4]";
  return { name, keyId, publicKey };
}

const mapKey = (name: string, id: Uint8Array): string => `${name}\n${toHex(id)}`;
const sameBytes = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.every((x, i) => x === b[i]);

const TWO_53 = 2n ** 53n;

function bigEndian64(bytes: Uint8Array): bigint {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  return n;
}

/** Section 4.3: verifies the witness cosignatures of a note. */
export async function verifyWitness(input: WitnessInput, adapter: HashAdapter, ed: Ed25519Adapter): Promise<WitnessOutcome> {
  const quorum = input.quorum ?? 1;
  const report: WitnessReport = {
    format: WITNESS_REPORT_FORMAT,
    verdict: "PASS",
    failure: null,
    origin: null,
    tree_size: null,
    tree_root: null,
    quorum,
    verified_witnesses: [],
    timestamp_bound: input.now === undefined ? "not_checked" : "checked",
    not_verified: [...WITNESS_NOT_VERIFIED, ...(input.now === undefined ? ["witness_timestamp_not_bounded"] : [])],
  };
  // 1.1 Usage.
  if (input.witnesses.length === 0) return { usage: "no trusted witness key given" };
  if (!Number.isSafeInteger(quorum) || quorum < 1) return { usage: "the quorum must be at least 1" };
  if (quorum > input.witnesses.length) return { usage: `the quorum ${quorum} is greater than the ${input.witnesses.length} witness keys given` };
  const trusted = new Map<string, WitnessKey>();
  try {
    // 1.2 Every key, before any collision.
    const keys: WitnessKey[] = [];
    for (let k = 0; k < input.witnesses.length; k++) {
      const key = await parseWitnessKey(adapter, input.witnesses[k]!);
      if (typeof key === "string") fail("WITNESS_KEY_INVALID", `witness key ${k + 1}: ${key}`);
      keys.push(key as WitnessKey);
    }
    // 1.3 Collisions; identical keys collapse.
    for (const key of keys) {
      const id = mapKey(key.name, key.keyId);
      const known = trusted.get(id);
      if (known === undefined) trusted.set(id, key);
      else if (!sameBytes(known.publicKey, key.publicKey)) fail("WITNESS_KEY_AMBIGUOUS", `two different witness keys share the name and key id ${toHex(key.keyId)}`);
    }
  } catch (e) {
    if (!(e instanceof Failed)) throw e;
    report.verdict = "FAIL";
    report.failure = { code: e.code, detail: e.detail };
    return { report };
  }
  // 1.4 Usage, after deduplication.
  if (quorum > trusted.size) return { usage: `the quorum ${quorum} is greater than the ${trusted.size} distinct witness keys` };

  try {
    // 2. Open the note.
    const note = openSignedNote(input.note);
    if (!note.ok) fail(note.code, note.detail);
    const { body, lines } = note as Extract<typeof note, { ok: true }>;
    // 3. The checkpoint body.
    const cp = parseCheckpointBody(body);
    if (cp === null) fail("CHECKPOINT_FORM", "the note's body is not three lines of section 2.3");
    const { origin, size, root } = cp!;
    report.origin = origin;
    report.tree_size = size;
    report.tree_root = toHex(root);
    // 4. Expected fields.
    const expect = input.expect ?? {};
    if (expect.origin !== undefined && origin !== expect.origin) fail("CHECKPOINT_ORIGIN_MISMATCH", "the checkpoint's origin is not the expected origin");
    if (expect.size !== undefined && size !== expect.size) fail("CHECKPOINT_SIZE_MISMATCH", `the checkpoint's size ${size} is not the expected ${expect.size}`);
    if (expect.root !== undefined && toHex(root) !== expect.root) fail("CHECKPOINT_ROOT_MISMATCH", "the checkpoint's root is not the expected root");
    // 5. The lines of trusted witnesses, the first line of each key deciding.
    const seen = new Set<string>();
    for (let k = 0; k < lines.length; k++) {
      const line = lines[k]!;
      const id = mapKey(line.name, line.id);
      const key = trusted.get(id);
      if (key === undefined || seen.has(id)) continue;
      seen.add(id);
      if (line.payload.length !== 72) fail("WITNESS_SIGNATURE_INVALID", `line ${k + 1}: a cosignature is a timestamp of 8 bytes and a signature of 64, not ${line.payload.length} bytes`);
      const timestamp = bigEndian64(line.payload.subarray(0, 8));
      const message = concatBytes([utf8(`cosignature/v1\ntime ${timestamp.toString()}\n`), body]);
      if (!(await verifyStrict(ed, key.publicKey, message, line.payload.subarray(8, 72)))) {
        fail("WITNESS_SIGNATURE_INVALID", `line ${k + 1}: the cosignature of key id ${toHex(line.id)} does not verify`);
      }
      if (timestamp >= TWO_53) fail("WITNESS_TIMESTAMP_FUTURE", `line ${k + 1}: the timestamp is not below 2^53`);
      if (input.now !== undefined && timestamp > BigInt(input.now) + BigInt(input.maxSkew ?? 0)) {
        fail("WITNESS_TIMESTAMP_FUTURE", `line ${k + 1}: the timestamp ${timestamp} is later than now + max_skew`);
      }
      report.verified_witnesses.push({ name: line.name, key_id: toHex(line.id), timestamp: Number(timestamp) });
    }
    // 6. Quorum.
    if (report.verified_witnesses.length < quorum) {
      fail("WITNESS_SIGNATURE_MISSING", `${report.verified_witnesses.length} trusted witnesses signed, the quorum is ${quorum}`);
    }
  } catch (e) {
    if (!(e instanceof Failed)) throw e;
    report.verdict = "FAIL";
    report.failure = { code: e.code, detail: e.detail };
  }
  return { report };
}

/** A line for a human, from fixed parts, numbers, key ids and codes only (witness names may hold C1 controls). */
export function witnessHumanLine(r: WitnessReport): string {
  const notVerified = `Not verified: ${r.not_verified.map((s) => s.replaceAll("_", " ")).join(", ")}.`;
  if (r.verdict === "FAIL") return `Witness FAIL: ${r.failure!.code}. ${notVerified}`;
  const ids = r.verified_witnesses.map((w) => `${w.key_id} at ${w.timestamp}`).join(", ");
  const bound = r.timestamp_bound === "checked" ? "Timestamps checked against now." : "Timestamps not bounded.";
  return `Witness PASS: ${r.verified_witnesses.length} of quorum ${r.quorum} trusted witnesses cosigned the checkpoint of tree size ${r.tree_size} (key ids ${ids}). ${bound} ${notVerified}`;
}
