// Rules 6 external inclusion receipts. No document payload or record plaintext.
import type { HashAdapter } from "./hash.ts";
import { concatBytes, fromHex, toHex, utf8 } from "./hash.ts";
import { fromPlain, hasExactKeys, isHashText, isObject, jcs, parseJson } from "./json.ts";
import type { JsonObject, JsonValue } from "./json.ts";
import { signed, TapeJournal } from "./tape.ts";
import { logPrefixRoot, verifyLogPath } from "./consistency.ts";
import { decodeCanonicalBase64, parseCheckpointBody } from "./note.ts";
import { sealFormProblem } from "./seal.ts";
import { DOMAIN, domainHash, logRootRecursive, recordsRoot } from "./trees.ts";

type Item = JsonValue | undefined;
function need(v: unknown): asserts v { if (!v) throw new Error("PROOF_INVALID"); }
function obj(x: Item, fields?: string) {
  need(isObject(x) && (!fields || hasExactKeys(x, fields.split(" "))));
  return x;
}
function list(x: Item) { need(Array.isArray(x)); return x; }
function text(x: Item) { need(typeof x === "string"); return x; }
function hex(x: Item) { need(isHashText(x)); return x; }
function num(x: Item) { need(typeof x === "number" && Number.isSafeInteger(x) && x >= 0); return x; }
function hashes(x: Item) { return list(x).map(h => fromHex(hex(h))); }
const bodyKeys = "actor audit_root command engine_root outcome request_hash submission_id";

// Derive the expected path directly from the committed frame's leaf list.
async function recordPath(a: HashAdapter, leaves: Uint8Array[], j: number): Promise<string[]> {
  need(j < leaves.length);
  if (leaves.length === 1) return [];
  let mid = 1;
  while (mid * 2 < leaves.length) mid *= 2;
  const l = leaves.slice(0, mid), r = leaves.slice(mid);
  const path = j < mid ? await recordPath(a, l, j) : await recordPath(a, r, j - mid);
  path.push(toHex(await recordsRoot(a, j < mid ? r : l)));
  return path;
}

export async function verifyReceipt(a: HashAdapter, bytes: Uint8Array, key: string) {
  const parsed = parseJson(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  need(parsed.ok && !parsed.badNumber && !parsed.duplicateKey);
  const p = obj(parsed.value);
  const full = p.get("mode") === "self-contained";
  const keys = full ? "checkpoint documents evidence format frames mode records seal target" + (p.has("status") ? " status" : "")
    : "bytes_mode checkpoint format frames inclusion mode records seal status support_status target";
  obj(p, keys + (p.has("verifier_key") ? " verifier_key" : ""));
  need(p.get("format") === "yuce-proof/1" && (full || p.get("mode") === "inclusion"));
  need(!p.has("verifier_key") || p.get("verifier_key") === key);
  need(full || p.get("bytes_mode") === "absent_scrubbed" || p.get("bytes_mode") === "absent_from_bundle");
  const cp = parseCheckpointBody(await signed(a, key, utf8(text(p.get("checkpoint")))));
  need(cp);
  const n = cp.size - 1;
  const sealed = obj(p.get("seal"), "body header path"), body = obj(sealed.get("body"), bodyKeys);
  const cmd = obj(body.get("command")), out = obj(body.get("outcome"));
  need(body.get("actor") === "kernel" && body.get("submission_id") === "seal-" + n && cmd.get("kind") === "seal" && !sealFormProblem(cmd, out));
  const seal = obj(cmd.get("seal")), result = obj(out.get("result")), run = text(seal.get("run_id"));
  const H = (d: string, v: JsonValue) => domainHash(a, d, utf8(jcs(v)));
  need(cp.origin === "yuce/" + run && seal.get("format") === "r2r-seal/2" && n === seal.get("log_size"));
  need(jcs(seal) === jcs(obj(result.get("seal"))) && toHex(await H(DOMAIN.seal, seal)) === result.get("seal_hash"));
  const hdr = obj(sealed.get("header"), "body_hash format previous records_root seq wal_op");
  need(hdr.get("previous") === seal.get("wal_head") && hdr.get("format") === "sbgk-session-log/3" && hdr.get("wal_op") === "audit" && hdr.get("seq") === n);
  need(hdr.get("body_hash") === toHex(await H(DOMAIN.frameBody, body)) && hdr.get("records_root") === toHex(await recordsRoot(a, [])));
  need(await verifyLogPath(a, await H(DOMAIN.frameHeader, hdr), n, cp.size, hashes(sealed.get("path")), cp.root));
  const prefix = await logPrefixRoot(a, hashes(sealed.get("path")));
  need(prefix && toHex(prefix) === seal.get("log_root"));
  if (full) return verifyFull(a, p, cp.root, n, seal);
  const inc = obj(p.get("inclusion"), "dependencies index quotes tape_frames");
  const rows = list(p.get("status")), deps = list(inc.get("dependencies")), projections = obj(seal.get("projections"));
  need(toHex(await H("R2R-PROJ-STATUS/2", rows)) === projections.get("status"));
  need(toHex(await H("R2R-PROJ-DEPS/2", deps)) === projections.get("dependencies"));

  // Row order and frame order are both signed. Reconstruct the frame offsets
  // from the opaque leaves rather than trusting a sender-provided ordinal.
  const index = list(inc.get("index")), frames = obj(p.get("frames")), tapes = obj(inc.get("tape_frames"));
  need(n === index.length);
  const heads: Uint8Array[] = [], offsets: number[] = [], groups: Uint8Array[][] = [];
  const evidence: [number, JsonObject][] = [];
  let previous = "0".repeat(64), count = 0;
  for (const [k, entry] of index.entries()) {
    const pair = list(entry);
    need(pair.length === 2);
    const leaves = hashes(pair[1]), body_hash = hex(pair[0]);
    const header = fromPlain({ body_hash, format: "sbgk-session-log/3", previous,
      records_root: toHex(await recordsRoot(a, leaves)), seq: k, wal_op: k ? "audit" : "genesis" });
    const head = await H(DOMAIN.frameHeader, header);
    heads.push(head);
    previous = toHex(head);
    offsets.push(count);
    count += leaves.length;
    groups.push(leaves);
    if (frames.has(String(k))) {
      const f = obj(frames.get(String(k)), "header leaves path");
      need(k > 0 && leaves.length === f.get("leaves") && jcs(obj(f.get("header"))) === jcs(header));
      need(await verifyLogPath(a, head, k, cp.size, hashes(f.get("path")), cp.root));
    }
    if (tapes.has(String(k))) {
      const b = obj(tapes.get(String(k)), bodyKeys);
      need(k > 0 && toHex(await H(DOMAIN.frameBody, b)) === body_hash);
      evidence.push([k, b]);
    }
  }
  need(count === rows.length && previous === seal.get("wal_head") && toHex(await logRootRecursive(a, heads)) === seal.get("log_root"));
  need(tapes.size === evidence.length);
  await TapeJournal.receipt(a, run, toHex(heads[0]!), evidence);

  const target = hex(p.get("target")), edges = new Map<string, string[]>();
  for (const pair of deps) {
    const [u, v] = list(pair);
    const id = hex(u);
    if (!edges.has(id)) edges.set(id, []);
    edges.get(id)!.push(hex(v));
  }
  const closure = new Set([target]);
  for (const id of closure) for (const g of edges.get(id) ?? []) closure.add(g);
  const used = new Set<number>(), observations = new Map<string, number>();
  let support = "";
  for (const item of list(p.get("records"))) {
    const r = obj(item, "id frame index leaf_hash path");
    const k = num(r.get("frame")), j = num(r.get("index")), id = hex(r.get("id"));
    const leaves = groups[k];
    need(closure.delete(id) && k > 0 && leaves && j < leaves.length && frames.has(String(k)));
    need(toHex(leaves[j]!) === r.get("leaf_hash") && jcs(list(r.get("path"))) === jcs(await recordPath(a, leaves, j)));
    const row = list(rows[offsets[k]! + j]);
    need(id === row[0] && row[1] !== "hypothesis" && typeof row[2] === "boolean");
    if (id === target) support = row[2] ? "standing" : "withdrawn";
    if (row[1] === "observe") observations.set(id, k);
    used.add(k);
  }
  need(closure.size === 0 && used.size === frames.size && !!support && support === p.get("support_status"));
  const docs = new Map<string, [number, number]>();
  for (const [k, b] of evidence) {
    const op = obj(b.get("command"));
    if (op.get("kind") === "put_document") docs.set(text(op.get("doc_id")), [k, num(op.get("size_bytes"))]);
  }
  const cited = new Set<string>();
  for (const quote of list(inc.get("quotes"))) {
    const q = obj(quote, "doc_id id quote_sha256 span"), id = hex(q.get("id")), doc = text(q.get("doc_id"));
    const d = docs.get(doc), span = list(q.get("span"));
    hex(q.get("quote_sha256"));
    const frame = observations.get(id);
    need(doc.length > 0 && frame !== undefined && observations.delete(id));
    need(span.length === 2 && num(span[0]) < num(span[1]));
    if (doc.startsWith("tape:")) {
      need(d && frame > d[0] && num(span[1]) <= d[1]);
      cited.add(doc);
    }
  }
  need(observations.size === 0 && list(inc.get("quotes")).length > 0 && cited.size === docs.size);
  need(docs.size > 0 || (tapes.size === 0 && p.get("bytes_mode") === "absent_from_bundle"));
  return { verdict: "PROOF_VALID", target, run_id: run, seal: n, support_status: support,
    bundle_bytes: "absent_from_bundle", quote_span_verified: false,
    not_verified: ["host_storage_erasure", "redacted_quote_span_binding"] };
}

// The saved, plaintext receipt is independently useful even after the source
// directory is gone. Follow each record path and check every referenced chunk.
async function verifyFull(a: HashAdapter, p: JsonObject, root: Uint8Array, n: number, seal: JsonObject) {
  const frames = obj(p.get("frames")), recs = list(p.get("records"));
  const checked = new Map<number, [string, number]>();
  for (const [k, f] of frames) {
    const seq = Number(k), frame = obj(f, "header leaves path"), count = num(frame.get("leaves"));
    need(Number.isSafeInteger(seq) && seq > 0 && seq < n && k === String(seq) && count > 0);
    const h = obj(frame.get("header"), "format wal_op seq previous records_root body_hash");
    need(h.get("format") === "sbgk-session-log/3" && h.get("wal_op") === "audit" && h.get("seq") === seq);
    hex(h.get("previous"));
    hex(h.get("body_hash"));
    const head = await domainHash(a, DOMAIN.frameHeader, utf8(jcs(h)));
    need(await verifyLogPath(a, head, seq, n + 1, hashes(frame.get("path")), root));
    checked.set(seq, [hex(h.get("records_root")), count]);
  }
  const byId = new Map<string, JsonObject>(), used = new Set<number>(), places = new Set<string>();
  for (const item of recs) {
    const r = obj(item, "value frame index path"), v = obj(r.get("value"));
    const k = num(r.get("frame")), i = num(r.get("index")), id = hex(v.get("id")), frame = checked.get(k);
    need(frame && i < frame[1] && !places.has(k + "/" + i) && !byId.has(id) && v.get("kind") !== "hypothesis");
    let hash = await domainHash(a, DOMAIN.recordLeaf, utf8(jcs(v)));
    let pos = i, last = frame[1] - 1;
    for (const sibling of hashes(r.get("path"))) {
      need(last > 0);
      if (pos % 2 || pos === last) {
        hash = await domainHash(a, DOMAIN.recordNode, sibling, hash);
        while (pos !== 0 && pos % 2 === 0) { pos /= 2; last = Math.floor(last / 2); }
      } else hash = await domainHash(a, DOMAIN.recordNode, hash, sibling);
      pos = Math.floor(pos / 2);
      last = Math.floor(last / 2);
    }
    need(last === 0 && toHex(hash) === frame[0]);
    used.add(k);
    places.add(k + "/" + i);
    byId.set(id, v);
  }
  need(used.size === frames.size);
  const target = hex(p.get("target")), reach = new Set([target]);
  for (const id of reach) {
    const v = obj(byId.get(id)), based = list(v.get("based_on"));
    const grounds = v.has("grounds") ? list(v.get("grounds")) : [];
    need(grounds.length === based.length);
    for (const [i, g] of based.entries()) {
      const binding = obj(byId.get(hex(g))).get("evidence");
      const expected: JsonObject = new Map([["id", g]]);
      if (binding !== undefined) expected.set("evidence", binding);
      need(jcs(obj(grounds[i])) === jcs(expected));
      reach.add(hex(g));
    }
    const ends = v.get("ends");
    if (ends !== null) {
      const e = list(ends);
      need(e.length === 3);
      reach.add(hex(e[0]));
      reach.add(hex(e[2]));
    }
  }
  need(reach.size === byId.size);
  let support = "not_checked";
  if (p.has("status")) {
    const rows = list(p.get("status"));
    need(toHex(await domainHash(a, "R2R-PROJ-STATUS/2", utf8(jcs(rows)))) === obj(seal.get("projections")).get("status"));
    const seen = new Set<string>();
    for (const row of rows) {
      const cells = list(row), id = hex(cells[0]);
      if (byId.has(id)) {
        need(typeof cells[2] === "boolean" && !seen.has(id));
        if (id === target) support = cells[2] ? "standing" : "withdrawn";
        seen.add(id);
      }
    }
    need(seen.size === byId.size);
  }
  const docs = obj(p.get("documents")), evidence = obj(p.get("evidence"));
  const versions = new Set<string>(), nodes = new Set<string>();
  let quotes = 0;
  for (const v of byId.values()) {
    if (!v.has("evidence")) continue;
    const binding = obj(v.get("evidence"), "id version span");
    const version = hex(binding.get("version")), node = hex(binding.get("id"));
    const doc = obj(docs.get(version), "chunks pieces"), chunks = hashes(doc.get("chunks"));
    need(toHex(await a.sha256(concatBytes([utf8("SBGK-DOCVER-v1"), ...chunks]))) === version);
    const encoded = text(evidence.get(node));
    need(encoded.length % 2 === 0 && /^[a-f0-9]+$/.test(encoded));
    const bytes = fromHex(encoded);
    need(toHex(await a.sha256(bytes)) === node);
    await verifyQuote(a, bytes, v, list(binding.get("span")), chunks.map(toHex), obj(doc.get("pieces")));
    nodes.add(node);
    versions.add(version);
    quotes++;
  }
  need(versions.size === docs.size && nodes.size === evidence.size);
  return { verdict: "PROOF_VALID", target, run_id: text(seal.get("run_id")), seal: n, support_status: support,
    bundle_bytes: "present_verified", quotes_checked_against_documents: quotes, not_verified: ["host_storage_erasure"] };
}

async function verifyQuote(a: HashAdapter, b: Uint8Array, v: JsonObject, span: JsonValue[], chunks: string[], pieces: JsonObject) {
  const view = new DataView(b.buffer, b.byteOffset, b.length);
  need(b[0] === 1 && span.length === 2);
  const offset = 3 + view.getUint16(1, true);
  need(offset + 37 <= b.length && toHex(b.subarray(3, offset)) === toHex(utf8(text(v.get("doc_id")))));
  const qhash = toHex(b.subarray(offset, offset + 32)), len = view.getUint32(offset + 32, true);
  const count = b[offset + 36]!;
  need(count > 0 && b.length === offset + 37 + count * 40 && num(span[1]) - num(span[0]) === len);
  const segments: string[] = [], parts: Uint8Array[] = [];
  for (let i = 0; i < count; i++) {
    const at = offset + 37 + i * 40, h = toHex(b.subarray(at, at + 32));
    const start = view.getUint32(at + 32, true), end = view.getUint32(at + 36, true);
    const piece = decodeCanonicalBase64(text(pieces.get(h)));
    need(piece && toHex(await a.sha256(piece)) === h && start < end && end <= piece.length);
    need((!i || !start) && (i + 1 === count || end === piece.length));
    segments.push(h);
    parts.push(piece.subarray(start, end));
  }
  need(chunks.some((_, k) => segments.every((h, i) => chunks[k + i] === h)));
  const quote = concatBytes(parts);
  need(quote.length === len && toHex(await a.sha256(quote)) === qhash && toHex(quote) === toHex(utf8(text(v.get("quote")))));
}
