// Amendment 8. Check the tape independently of the writer. A missing blob
// says nothing about erasure elsewhere, or withdrawal of a journal record.
import { occurrences, documentChunks, CDC_MAX_CHUNK } from "./cdc.ts";
import type { DocumentChunks } from "./cdc.ts";
import { verifyLogPath, verifyConsistencyPath } from "./consistency.ts";
import { defaultEd25519Adapter, publicKeyProblem, verifyStrict } from "./ed25519.ts";
import type { HashAdapter } from "./hash.ts";
import { concatBytes, fromHex, toHex, utf8 } from "./hash.ts";
import { isIdentifier, RULES_VERSION_6 } from "./j2.ts";
import { isHashText, isObject, hasExactKeys, parseJson, jcs } from "./json.ts";
import type { JsonObject, JsonValue } from "./json.ts";
import { decodeCanonicalBase64, isKeyName, openSignedNote, parseCheckpointBody } from "./note.ts";
import { LogTree } from "./trees.ts";

const ZERO = "0".repeat(64);
const EVENT = ["actor_id", "direction", "event_hash", "event_kind", "format", "jsonrpc_id", "method", "payload_sha256", "payload_size", "prev_event_hash", "run_id", "tape_seq", "ts_mono_ns"];
const CHANNELS = ["mcp.tools", "msg.in", "msg.out", "gate"];
const ANCHOR = ["channel_counts", "open_requests", "tape_id", "consistency_from_prev", "format", "genesis_hash", "prev_tape_root", "prev_tape_size", "run_id", "scribe_id", "scribe_pubkey", "tape_root", "tape_size"];
const PROOF = ["head_root", "head_size", "events", "format", "tape_id"];
const decode = (b: Uint8Array) => new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(b);

function check(ok: unknown, code: string): asserts ok {
  if (!ok) throw new Error(code);
}
function nat(n: JsonValue | undefined): n is number {
  return typeof n === "number" && Number.isSafeInteger(n) && n >= 0;
}
function path(v: JsonValue | undefined): Uint8Array[] {
  check(Array.isArray(v) && v.length <= 64 && v.every(isHashText), "TAPE_PROOF_FORM");
  return v.map(fromHex);
}

async function flatEvent(a: HashAdapter, row: JsonObject) {
  const body = new Map(row);
  const hash = row.get("event_hash"), prev = row.get("prev_event_hash"), run = row.get("run_id");
  const seq = row.get("tape_seq"), size = row.get("payload_size"), ts = row.get("ts_mono_ns");
  const payload = row.get("payload_sha256"), actor = row.get("actor_id"), method = row.get("method");
  const kind = row.get("event_kind"), dir = row.get("direction"), id = row.get("jsonrpc_id");
  check(hasExactKeys(row, EVENT) && row.get("format") === "yuce-tape/1" && isIdentifier(run) && isIdentifier(actor)
    && (method === null || isIdentifier(method)) && isHashText(hash) && isHashText(prev) && isHashText(payload)
    && nat(seq) && nat(size) && nat(ts) && (id === null || nat(id) || (typeof id === "string" && utf8(id).length <= 1024 && !/[\x00-\x1f\x7f-\x9f]/.test(id))), "TAPE_EVENT_FORM");
  check((kind === "request" && dir === "client_to_server" && id !== null)
    || (kind === "response" && dir === "server_to_client" && id !== null)
    || (kind === "no_response" && dir === "scribe_internal" && id !== null)
    || (kind === "gate_verdict" && dir === "scribe_internal")
    || (kind === "message" && (dir === "client_to_server" || dir === "server_to_client")), "TAPE_EVENT_KIND");
  body.delete("event_hash");
  check(toHex(await a.sha256(utf8("YUCE-TAPE-EVENT/1\0" + jcs(body)))) === hash, "TAPE_EVENT_HASH_MISMATCH");
  return { hash, prev, seq, run, size, payload, kind, dir, method, ts, key: jcs([actor, id]), chan: "", chanSeq: 0, corr: null, meta: new Map<string, JsonValue>() };
}

async function event(a: HashAdapter, row: JsonObject, proof = false) {
  if (!row.has("body") && !proof) return flatEvent(a, row);
  const body = row.get("body");
  check(hasExactKeys(row, ["body", proof ? "audit_path" : "event_hash"]) && isObject(body)
    && hasExactKeys(body, ["format","chan","chan_seq","corr_id","host_ts_ms","kind","meta","payload_len","payload_sha256","prev_hash","tape_id","tape_seq"]), "TAPE_EVENT_FORM");
  const run = body.get("tape_id"), prev = body.get("prev_hash"), meta = body.get("meta");
  const seq = body.get("tape_seq"), size = body.get("payload_len"), ts = body.get("host_ts_ms");
  const payload = body.get("payload_sha256"), chan = body.get("chan"), chanSeq = body.get("chan_seq");
  const kind = body.get("kind"), corr = body.get("corr_id");
  check(body.get("format") === "yuce-tape/1" && isIdentifier(run) && isObject(meta) && nat(seq) && nat(size) && nat(ts)
    && isHashText(prev) && isHashText(payload) && nat(chanSeq) && isIdentifier(chan) && isIdentifier(kind), "TAPE_EVENT_FORM");
  const hash = toHex(await a.sha256(utf8("YUCE-TAPE-EVENT/1\0" + jcs(body))));
  check(proof || row.get("event_hash") === hash, "TAPE_EVENT_HASH_MISMATCH");
  const actor = meta.get("actor_id"), id = meta.get("jsonrpc_id"), dir = meta.get("direction"), method = meta.get("method");
  if (seq === 0) {
    check(kind === "genesis" && chan === "_tape" && chanSeq === 0 && corr === null && meta.get("run_id") === run
      && isHashText(meta.get("genesis_hash")) && jcs(meta.get("channels") ?? null) === jcs(CHANNELS), "TAPE_BAD_GENESIS");
    const key = meta.get("scribe_pubkey");
    check(key === null ? meta.get("scribe_key_id") === null : typeof key === "string"
      && (await parseKey(a, key)).id === meta.get("scribe_key_id"), "TAPE_BAD_GENESIS");
  } else {
    check(CHANNELS.includes(chan), "TAPE_CHAN_UNDECLARED");
    check(isIdentifier(actor) && (method === null || isIdentifier(method)) && (id === null || nat(id)
      || (typeof id === "string" && utf8(id).length <= 1024 && !/[\x00-\x1f\x7f-\x9f]/.test(id))), "TAPE_EVENT_FORM");
    if (chan === "mcp.tools") {
      check(isIdentifier(corr) && id !== null && ((kind === "request" && dir === "client_to_server" && corr === `mcp.tools:${chanSeq}`)
        || (kind === "response" && dir === "server_to_client") || (kind === "no_response" && dir === "scribe_internal")), "TAPE_EVENT_KIND");
    } else check(kind === "message" && corr === null && dir === (chan === "gate" ? "scribe_internal"
      : chan === "msg.in" ? "client_to_server" : "server_to_client"), "TAPE_EVENT_KIND");
  }
  if (kind === "genesis" || kind === "no_response") {
    check(size === 0 && payload === toHex(await a.sha256(utf8(""))), "TAPE_EVENT_FORM");
  }
  return { hash, prev, seq, run, size, payload, kind, dir, method, ts, key: jcs([actor ?? null, id ?? null]), chan, chanSeq, corr, meta };
}
type Event = Awaited<ReturnType<typeof event>>;
type ReadFile = (path: string) => Promise<Uint8Array>;
export interface Tape {
  run: string;
  roots: string[];
  events: Event[];
  missing: number[];
  blob(seq: number): Promise<Uint8Array | null>;
}

export async function readTape(a: HashAdapter, file: string, read: ReadFile, blobs?: string): Promise<Tape> {
  const isFile = /(^|[\\/])tape\.jsonl$/.test(file);
  const folder = isFile ? file.slice(0, -10) || "." : file;
  const text = decode(await read(isFile ? file : folder + "/tape.jsonl"));
  check(text.endsWith("\n"), "TAPE_NON_CANONICAL_JSON");
  const events: Event[] = [], roots: string[] = [ZERO], missing: number[] = [];
  const pending = new Map<string, Event>();
  const counts = new Map<string, number>();
  const tree = new LogTree(a);
  async function blob(seq: number) {
    const ev = events[seq]!;
    const shard = String(Math.floor(seq / 1000)).padStart(4, "0");
    let data;
    try {
      data = await read(`${blobs ?? folder + "/blobs"}/${shard}/${seq}.blob`);
    } catch (e) {
      if ((e as {code?: string}).code === "ENOENT") return null;
      throw e;
    }
    check(data.length === ev.size && toHex(await a.sha256(data)) === ev.payload, "TAPE_BLOB_HASH_MISMATCH");
    return data;
  }
  for (const line of text.slice(0, -1).split("\n")) {
    const p = parseJson(line);
    check(p.ok && !p.duplicateKey && !p.badNumber && isObject(p.value) && jcs(p.value) === line, "TAPE_NON_CANONICAL_JSON");
    const ev = await event(a, p.value);
    const last = events.at(-1);
    check(ev.seq === events.length, "TAPE_SEQ_GAP");
    check(ev.prev === (last?.hash ?? ZERO), "TAPE_PREV_HASH_MISMATCH");
    check(!last || (last.run === ev.run && !!last.chan === !!ev.chan && (ev.chan || last.ts <= ev.ts)), "TAPE_RUN_OR_TIME");
    if (ev.chan && ev.seq) {
      check(ev.chanSeq === (counts.get(ev.chan) ?? 0), "TAPE_CHAN_SEQ_GAP");
      counts.set(ev.chan, ev.chanSeq + 1);
    }
    if (ev.kind === "request") {
      check(pending.size < 64 && !pending.has(ev.key), "TAPE_DUPLICATE_CORR_ID");
      pending.set(ev.key, ev);
    } else if (ev.kind === "response" || ev.kind === "no_response") {
      const req = pending.get(ev.key);
      check(req && req.method === ev.method && req.corr === ev.corr, "TAPE_ORPHAN_RESPONSE");
      pending.delete(ev.key);
    }
    events.push(ev);
    if ((await blob(ev.seq)) === null) missing.push(ev.seq);
    await tree.push(fromHex(ev.hash));
    roots.push(toHex((await tree.root())!));
  }
  check(pending.size === 0, "TAPE_DANGLING_REQUEST");
  return { run: events[0]!.run, roots, missing, events, blob };
}

// C2SP signed-note keys use algorithm 1, distinct from witness keys.
async function parseKey(a: HashAdapter, key: string) {
  const m = /^([^+]+)\+([0-9a-f]{8})\+(.+)$/.exec(key);
  check(m && isKeyName(m[1]!), "TAPE_KEY_FORM");
  const bytes = decodeCanonicalBase64(m[3]!);
  check(bytes && bytes.length === 33 && bytes[0] === 1 && !publicKeyProblem(bytes.slice(1)), "TAPE_KEY_FORM");
  const id = toHex(await a.sha256(concatBytes([utf8(m[1]! + "\n"), bytes]))).slice(0, 8);
  check(id === m[2], "TAPE_KEY_ID");
  return { name: m[1]!, id, pk: bytes.slice(1) };
}

export async function signed(a: HashAdapter, key: string, bytes: Uint8Array) {
  const k = await parseKey(a, key), note = openSignedNote(bytes);
  check(note.ok, "TAPE_SIGNATURE_FORM");
  const ed = await defaultEd25519Adapter();
  let verified = false;
  for (const line of note.lines) {
    if (line.name !== k.name || toHex(line.id) !== k.id) continue;
    check(await verifyStrict(ed, k.pk, note.body, line.payload), "TAPE_SIGNATURE_INVALID");
    verified = true;
  }
  check(verified, "TAPE_SIGNATURE_MISSING");
  return note.body;
}

export interface ExcerptDoc {
  bytes: Uint8Array;
  chunks: DocumentChunks;
  absentSize?: number;
}
type Excerpt = { doc_id: string; support_status: string; bundle_bytes: string };

// Follow only successful operations. The caller checks the WAL frame chain,
// request hashes and seal roots before using the result.
export class TapeJournal {
  private keys: string[] = [];
  private run = "";
  get active() { return this.genesis !== ""; }
  private genesis = "";
  private external = false;
  private size = 0;
  private counts = new Map<string, JsonValue>(CHANNELS.map(k => [k, 0]));
  private pending = new Set<string>();
  private roots = new Map<number, string>([[0, ZERO]]);
  private lastAction = 0;
  private docs = new Map<string, ExcerptDoc>();
  private observations = new Map<string, {doc: string, start: number, end: number, withdrawn: boolean}>();
  private seals = new Map<number, string>();
  readonly documents = new WeakMap<JsonObject, ExcerptDoc>();
  readonly excerpts: Excerpt[] = [];
  level = "L2";
  failure: string | null = null;
  constructor(private a: HashAdapter, private tape?: Tape) {}

  /** Only for already authenticated receipt frames. The checkpoint pins
   * the head containing the scribe key. This never changes a live journal. */
  static async receipt(a: HashAdapter, run: string, genesis: string, frames: [number, JsonObject][]) {
    const journal = new TapeJournal(a);
    journal.genesis = genesis;
    journal.run = run;
    journal.external = true;
    for (const [i, body] of frames) {
      const cmd = body.get("command"), outcome = body.get("outcome");
      check(isObject(cmd) && isObject(outcome) && outcome.get("kind") === "value", "TAPE_FRAME");
      const h = cmd.get("anchor");
      if (cmd.get("kind") === "tape_head" && isObject(h)) {
        const key = h.get("scribe_pubkey");
        check(typeof key === "string", "TAPE_KEY_FORM");
        journal.keys = [key];
      } else check(cmd.get("kind") === "put_document" && cmd.has("tape_proof"), "TAPE_FRAME");
      await journal.apply(i, cmd, outcome.get("result"), false);
    }
  }

  async frame(i: number, body: JsonObject, log: LogTree, frameHash: string) {
    if (i === 0) {
      if (body.get("rules_version") !== RULES_VERSION_6) {
        check(!this.tape, "TAPE_RULES_VERSION");
        return;
      }
      this.genesis = frameHash;
      this.run = body.get("run_id") as string;
      check(!this.tape || this.run === this.tape.run, "TAPE_WRONG_RUN");
      const meta = body.get("operator_meta");
      if (isObject(meta)) {
        const keys = meta.get("scribe_pubkeys") ?? [];
        check(Array.isArray(keys) && keys.every(isIdentifier), "TAPE_KEY_FORM");
        for (const k of keys) await parseKey(this.a, k);
        this.keys = keys;
        check(!meta.has("external_excerpt_bytes") || typeof meta.get("external_excerpt_bytes") === "boolean", "TAPE_META_FORM");
        this.external = meta.get("external_excerpt_bytes") === true;
      }
      if (this.tape) {
        const genesis = this.tape.events[0]!;
        check(genesis.kind === "genesis" && genesis.meta.get("genesis_hash") === frameHash, "TAPE_BAD_GENESIS");
      }
      const sources = body.get("source_documents") as JsonObject;
      for (const id of sources.keys()) check(!id.startsWith("tape:"), "TAPE_GENESIS_SOURCE");
      return;
    }
    const cmd = body.get("command"), out = body.get("outcome") as JsonObject;
    if (!isObject(cmd) || (out.get("kind") !== "value" && out.get("kind") !== "records")) return;
    if (!this.run && cmd.get("kind") !== "tape_head" && !cmd.has("tape_proof")) return;
    const result = out.get("result");
    if (cmd.get("kind") === "seal" && this.active) this.seals.set(i + 1, toHex((await log.root())!));
    if (cmd.get("kind") === "batch") {
      const cp = cmd.get("checkpoint");
      const key = isObject(cp) && cp.get("key");
      check(typeof key !== "string" || !key.startsWith("tape:"), "TAPE_RESERVED_CHECKPOINT");
      const ops = cmd.get("operations") as JsonObject[];
      const results = (result as JsonObject).get("results") as JsonValue[];
      for (const [k, v] of results.entries()) if (isObject(ops[k])) await this.apply(i, ops[k]!, v, true);
    } else await this.apply(i, cmd, result, false);
  }

  private async apply(i: number, cmd: JsonObject, result: JsonValue | undefined, batch: boolean) {
    const kind = cmd.get("kind");
    if (kind === "checkpoint") {
      const key = cmd.get("key");
      check(typeof key !== "string" || !key.startsWith("tape:"), "TAPE_RESERVED_CHECKPOINT");
    } else if (kind === "tape_head") {
      this.level = "L2";
      this.lastAction = i;
      const h = cmd.get("anchor"), sig = cmd.get("scribe_sig");
      check(!batch && hasExactKeys(cmd, ["kind","anchor","scribe_sig"]) && isObject(h) && hasExactKeys(h, ANCHOR)
        && h.get("format") === "yuce-tape-head/1" && h.get("run_id") === this.run && h.get("tape_id") === this.run && h.get("genesis_hash") === this.genesis && isIdentifier(h.get("scribe_id")), "TAPE_HEAD_FORM");
      const key = h.get("scribe_pubkey"), n = h.get("tape_size"), root = h.get("tape_root");
      check(typeof sig === "string" && typeof key === "string" && this.keys.includes(key), "TAPE_UNPINNED_KEY");
      check(decode(await signed(this.a, key, utf8(sig))) === "YUCE-TAPE-HEAD/1\n" + jcs(h) + "\n", "TAPE_HEAD_SIGNATURE");
      const prev = this.roots.get(this.size)!;
      check(nat(n) && n > 0 && n >= this.size && isHashText(root) && h.get("prev_tape_size") === this.size && h.get("prev_tape_root") === prev, "TAPE_HEAD_ORDER");
      const counts = h.get("channel_counts"), open = h.get("open_requests");
      check(isObject(counts) && hasExactKeys(counts, CHANNELS) && [...counts.values()].every(nat)
        && 1 + CHANNELS.reduce((sum, k) => sum + (counts.get(k) as number), 0) === n
        && Array.isArray(open) && open.length <= 64 && open.every(isIdentifier)
        && open.every((s, i) => i === 0 || open[i - 1]! < s), "TAPE_HEAD_SCHEMA_INVALID");
      const proof = path(h.get("consistency_from_prev"));
      check(n === this.size ? root === prev && proof.length === 0 : this.size === 0 ? proof.length === 0 : await verifyConsistencyPath(this.a, this.size, n, fromHex(prev), fromHex(root), proof), "TAPE_CONSISTENCY");
      check(!this.tape || this.tape.roots[n] === root, "TAPE_ROOT_MISMATCH");
      if (this.tape) {
        check(this.tape.events[0]!.meta.get("scribe_pubkey") === key, "TAPE_UNPINNED_KEY");
        for (let j = Math.max(1, this.size); j < n; j++) {
          const ev = this.tape.events[j]!;
          this.counts.set(ev.chan, ev.chanSeq + 1);
          if (ev.kind === "request") this.pending.add(ev.corr as string);
          else if (ev.corr) this.pending.delete(ev.corr as string);
        }
        // Host timestamps are untrusted. L1 checks that each open request eventually closes.
        check(jcs(counts) === jcs(this.counts) && jcs(open) === jcs([...this.pending].sort()), "TAPE_HEAD_REPLAY_MISMATCH");
      }
      check(isObject(result) && result.get("tape_size") === n && result.get("tape_root") === root, "TAPE_HEAD_RESULT");
      this.roots.set(n, root);
      this.size = n;
    } else if (kind === "put_document") {
      const id = cmd.get("doc_id"), text = cmd.get("text"), proof = cmd.get("tape_proof");
      if (!this.run && proof === undefined) return;
      this.level = "L3";
      check(isIdentifier(id), "TAPE_DOCUMENT_ID");
      if (proof === undefined) {
        check(!id.startsWith("tape:") && typeof text === "string" && !text.startsWith("yuce-excerpt/1"), "TAPE_PROOF_REQUIRED");
        return;
      }
      this.lastAction = i;
      check(isObject(proof) && hasExactKeys(proof, PROOF) && proof.get("format") === "yuce-tape-proof/1", "TAPE_PROOF_FORM");
      const n = proof.get("head_size"), root = proof.get("head_root"), entries = proof.get("events");
      check(proof.get("tape_id") === this.run && nat(n) && n > 0 && isHashText(root) && this.roots.get(n) === root, "TAPE_UNANCHORED");
      check(Array.isArray(entries) && entries.length === 2, "TAPE_PAIR_REQUIRED");
      const events: Event[] = [];
      for (const entry of entries) {
        check(isObject(entry), "TAPE_PROOF_FORM");
        const ev = await event(this.a, entry, true);
        check(ev.run === this.run && (!this.tape || this.tape.events[ev.seq]?.hash === ev.hash), "TAPE_EVENT_MISMATCH");
        check(await verifyLogPath(this.a, fromHex(ev.hash), ev.seq, n, path(entry.get("audit_path")), fromHex(root)), "TAPE_INCLUSION");
        events.push(ev);
      }
      const req = events[0]!, res = events[1]!;
      check(req.kind === "request" && (res.kind === "response" || res.kind === "no_response") && req.key === res.key && req.corr === res.corr && req.method === res.method
        && req.seq < res.seq && req.chanSeq < res.chanSeq && id === `tape:${this.run}:${req.seq}-${res.seq}`, "TAPE_PAIR_MISMATCH");
      const doc = await this.excerpt(cmd, n, root, events);
      check(isObject(result) && result.get("document_version") === toHex(doc.chunks.version), "TAPE_DOCUMENT_VERSION");
      check(!this.docs.has(id), "TAPE_DUPLICATE_DOCUMENT");
      this.documents.set(cmd, doc);
      this.docs.set(id, doc);
      this.excerpts.push({ doc_id: id, support_status: "uncited", bundle_bytes: doc.absentSize !== undefined ? "absent_from_bundle" : this.external ? "present_verified" : "retained_inline_in_wal" });
    } else if (kind === "submit" && isObject(result)) {
      const accepted = result.get("accepted"), lines = cmd.get("lines");
      if (!Array.isArray(accepted) || !Array.isArray(lines)) return;
      for (const [k, id] of accepted.entries()) {
        const line = lines[k];
        if (!isObject(line) || line.get("kind") !== "observe") continue;
        const doc = line.get("doc_id"), text = line.get("exact_quote");
        if (typeof doc !== "string" || !this.docs.has(doc)) continue;
        check(isHashText(id) && typeof text === "string" && text.length > 0, "TAPE_BAD_OBSERVATION");
        const d = this.docs.get(doc)!, quote = utf8(text), pin = line.get("quote_at");
        const positions = nat(pin) ? [pin] : occurrences(d.bytes, quote, 2);
        const start = positions[0]!;
        check(positions.length === 1 && (!this.external || nat(pin)) && start + quote.length <= (d.absentSize ?? d.bytes.length)
          && (d.absentSize !== undefined || decode(d.bytes.subarray(start, start + quote.length)) === text), "TAPE_BAD_OBSERVATION");
        this.observations.set(id, {doc, start, end: start + quote.length, withdrawn: false});
      }
    } else if (kind === "revoke_text") {
      const doc = cmd.get("doc_id"), text = cmd.get("exact_quote"), pin = cmd.get("quote_at");
      if (typeof doc !== "string" || !this.docs.has(doc)) return;
      const d = this.docs.get(doc)!, offsets = cmd.get("tape_offsets");
      check(typeof text === "string" && text.length > 0, "TAPE_BAD_WITHDRAWAL");
      const quote = utf8(text);
      if (offsets !== undefined) {
        check(this.external && pin === undefined && Array.isArray(offsets) && offsets.length > 0 && offsets.every(nat)
          && offsets.every((at, j) => j === 0 || offsets[j - 1]! < at)
          && (d.absentSize !== undefined || jcs(offsets) === jcs(occurrences(d.bytes, quote, offsets.length + 1))), "TAPE_BAD_WITHDRAWAL");
      }
      const positions = nat(pin) ? [pin] : offsets ?? occurrences(d.bytes, quote, d.bytes.length);
      check(!this.external || positions.length > 0, "TAPE_BAD_WITHDRAWAL");
      for (const at of positions) {
        check(at + quote.length <= (d.absentSize ?? d.bytes.length)
          && (d.absentSize !== undefined || decode(d.bytes.subarray(at, at + quote.length)) === text), "TAPE_BAD_WITHDRAWAL");
        this.withdraw(doc, at, at + quote.length);
      }
    } else if (kind === "revoke") {
      const id = cmd.get("record");
      const o = typeof id === "string" && this.observations.get(id.toLowerCase());
      if (o) this.withdraw(o.doc, o.start, o.end);
    }
  }

  private withdraw(doc: string, start: number, end: number) {
    for (const o of this.observations.values()) {
      if (o.doc === doc && o.start < end && start < o.end) o.withdrawn = true;
    }
  }

  private async excerpt(cmd: JsonObject, n: number, root: string, events: Event[]): Promise<ExcerptDoc> {
    const text = cmd.get("text");
    const keys = ["kind", "doc_id", "tape_proof"];
    check(hasExactKeys(cmd, keys.concat(this.external ? ["chunks", "chunk_starts", "document_version", "raw_sha256", "size_bytes"] : ["text"])), "TAPE_DOCUMENT_FORM");
    check(this.external ? text === undefined : typeof text === "string", "TAPE_STORAGE_MODE");
    const inline = typeof text === "string" ? utf8(text) : null;
    const parts = [utf8(`yuce-excerpt/1 tape=${this.run} head_size=${n} head_root=${root}\n\n`)];
    let len = parts[0]!.length, missing = false;
    for (const e of events) {
      const hdr = utf8(`Event ${e.seq} [${e.chan}#${e.chanSeq}] kind=${e.kind} corr=${e.corr} ts=${e.ts} sha256=${e.payload} len=${e.size}\nPayload:\n`);
      len += hdr.length;
      const blob = inline ? inline.subarray(len, len + e.size) : await this.tape?.blob(e.seq);
      if (blob) {
        check(blob.length === e.size && toHex(await this.a.sha256(blob)) === e.payload, "TAPE_PAYLOAD_MISMATCH");
        decode(blob);
        parts.push(hdr, blob, utf8("\n"));
      } else missing = true;
      len += e.size + 1;
    }
    if (inline) {
      check(decode(concatBytes(parts)) === text, "TAPE_EXCERPT_MISMATCH");
      return { bytes: inline, chunks: await documentChunks(this.a, inline) };
    }
    const raw = cmd.get("raw_sha256"), starts = cmd.get("chunk_starts"), hex = cmd.get("chunks");
    check(isHashText(raw) && nat(len) && cmd.get("size_bytes") === len && Array.isArray(starts) && Array.isArray(hex)
      && starts.length === hex.length && starts[0] === 0 && hex.every(isHashText) && starts.every(nat), "TAPE_DESCRIPTOR");
    const hashes = hex.map(fromHex);
    const chunks = starts.map((start, k) => {
      const end = starts[k + 1] ?? len;
      check(start < end && end - start <= CDC_MAX_CHUNK, "TAPE_CHUNK_RANGE");
      return { start, end };
    });
    const version = await this.a.sha256(concatBytes([utf8("SBGK-DOCVER-v1"), ...hashes]));
    check(toHex(version) === cmd.get("document_version"), "TAPE_DOCUMENT_VERSION");
    if (missing) return { bytes: new Uint8Array(), absentSize: len, chunks: { chunks, hashes, version } };
    const bytes = concatBytes(parts);
    const actual = await documentChunks(this.a, bytes);
    check(toHex(await this.a.sha256(bytes)) === raw && toHex(actual.version) === toHex(version)
      && actual.chunks.length === starts.length && actual.chunks.every((c, k) => c.start === starts[k]), "TAPE_DESCRIPTOR_MISMATCH");
    return { bytes, chunks: actual };
  }

  async finish(checkpoint?: Uint8Array, key?: string) {
    this.level = "L2";
    check(this.size !== 0 && (!this.tape || this.size === this.tape.events.length), "TAPE_UNANCHORED_TAIL");
    check([...this.seals.keys()].some(n => n - 1 > this.lastAction), "TAPE_HEAD_UNSEALED");
    const cited = new Map<string, boolean>();
    for (const o of this.observations.values()) cited.set(o.doc, !!cited.get(o.doc) || !o.withdrawn);
    for (const ex of this.excerpts) if (cited.has(ex.doc_id)) ex.support_status = cited.get(ex.doc_id) ? "standing" : "withdrawn";
    if (checkpoint && key) {
      const cp = parseCheckpointBody(await signed(this.a, key, checkpoint));
      check(cp && cp.origin === "yuce/" + this.run && cp.size - 1 > this.lastAction
        && this.seals.get(cp.size) === toHex(cp.root), "TAPE_CHECKPOINT_MISMATCH");
    }
  }
}
