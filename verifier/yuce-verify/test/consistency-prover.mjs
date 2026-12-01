// A prover for the tests, written from SPEC_SEAL_CONSISTENCY_AND_WITNESS_v1,
// section 3.2 (and section 2.2 for checkpoints): it builds `yuce-consistency/1`
// files from a journal, so that the verifier can be checked on every pair of
// seals of the real journals and on proofs that are wrong in a known way. The
// verifier itself never uses this file.
import { yv, adapter } from "./helpers.mjs";

const enc = new TextEncoder();
const dec = new TextDecoder();

/** The frames of a journal: header, body and the raw frame hash H("R2R-FRAME-HDR/2", JCS(header)). */
export async function framesOf(wal) {
  const lines = dec.decode(wal).split("\n");
  lines.pop();
  const frames = [];
  for (const line of lines) {
    const frame = JSON.parse(line);
    const header = yv.fromPlain(frame.header);
    frames.push({ header: frame.header, body: frame.body, hash: await yv.domainHash(adapter, "R2R-FRAME-HDR/2", enc.encode(yv.jcs(header))) });
  }
  return frames;
}

const node = (l, r) => adapter.sha256(concat([new Uint8Array([1]), l, r]));
const leaf = (h) => adapter.sha256(concat([new Uint8Array([0]), h]));

function concat(parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

function split(n) {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

/** MTH(D) of section 1, recursively. */
export async function mth(D) {
  if (D.length === 0) return adapter.sha256(new Uint8Array(0));
  if (D.length === 1) return leaf(D[0]);
  const k = split(D.length);
  return node(await mth(D.slice(0, k)), await mth(D.slice(k)));
}

/** RFC 6962 PATH(m, D): the inclusion path of leaf m. */
export async function logPath(D, m) {
  if (D.length <= 1) return [];
  const k = split(D.length);
  if (m < k) return [...(await logPath(D.slice(0, k), m)), await mth(D.slice(k))];
  return [...(await logPath(D.slice(k), m - k)), await mth(D.slice(0, k))];
}

/** Section 3.2, SUBPROOF(m, D[a..b], complete). */
export async function subproof(m, D, complete) {
  const len = D.length;
  if (m === len) return complete ? [] : [await mth(D)];
  const k = split(len);
  if (m <= k) return [...(await subproof(m, D.slice(0, k), complete)), await mth(D.slice(k))];
  return [...(await subproof(m - k, D.slice(k), false)), await mth(D.slice(0, k))];
}

const hex = (b) => yv.toHex(b);

/** Section 3.2: the endpoint evidence of the seal at frame s. */
async function endpoint(frames, s) {
  const D = frames.slice(0, s + 1).map((f) => f.hash);
  const seal = frames[s].body.command.seal;
  return {
    seal: { body: frames[s].body, header: frames[s].header, path: (await logPath(D, s)).map(hex) },
    seal_frame: s,
    seal_hash: hex(await yv.domainHash(adapter, "R2R-SEAL/2", enc.encode(yv.jcs(yv.fromPlain(seal))))),
    tree_root: hex(await mth(D)),
    tree_size: s + 1,
  };
}

/** Section 3.2: the proof between the seals at frames s1 and s2 of a journal, as a plain object. */
export async function buildProof(frames, s1, s2) {
  const D = frames.slice(0, s2 + 1).map((f) => f.hash);
  return {
    first: await endpoint(frames, s1),
    format: "yuce-consistency/1",
    origin: `yuce/${frames[0].body.run_id}`,
    proof: (await subproof(s1 + 1, D, true)).map(hex),
    second: await endpoint(frames, s2),
  };
}

/** The positions of the kernel seal frames with outcome value. */
export function sealsOf(frames) {
  return frames
    .map((f, i) => [f, i])
    .filter(([f, i]) => i >= 1 && f.body.actor === "kernel" && f.body.command?.kind === "seal" && f.body.outcome?.kind === "value")
    .map(([, i]) => i);
}

/** Section 2.2: the checkpoint body of the seal at frame s. */
export async function checkpointBody(frames, s) {
  const root = await mth(frames.slice(0, s + 1).map((f) => f.hash));
  return yv.checkpointBodyText(`yuce/${frames[0].body.run_id}`, s + 1, root);
}

export const proofBytes = (p) => enc.encode(JSON.stringify(p));
