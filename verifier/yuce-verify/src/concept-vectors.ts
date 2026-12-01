// The vectors of SPEC_CONCEPTS_AND_SCOPED_SAME_AS_v1, section 9
// (`yuce-concepts-vectors/1`): each is a trace of frames (submit, add_link,
// set_link_status, revoke_text) over documents given as text. The trace is fed
// to level J3 and the state of J4a frame by frame, as the frames of a journal
// after its genesis record, and the outcome is compared with `expected`.

import type { HashAdapter } from "./hash.ts";
import { toHex, utf8 } from "./hash.ts";
import { RULES_VERSIONS } from "./j2.ts";
import { RecordEngine } from "./j3.ts";
import type { JsonObject, JsonValue } from "./json.ts";
import { isObject, jcs } from "./json.ts";

export const CONCEPT_VECTORS_FORMAT = "yuce-concepts-vectors/1";

/** What the trace gave: the first failure, or the roots and the projections of J4a after the last frame. */
export interface ConceptTraceOutcome {
  verdict: "PASS" | "FAIL";
  code: string | null;
  /** The position of the failing frame: 1 for the first frame after the genesis record. */
  frame: number | null;
  line_index: number | null;
  detail: string | null;
  j3_frame_roots: string[];
  j4a_status_rows: JsonValue[];
  j4a_status_hash: string | null;
  j4a_dependencies: JsonValue[];
  j4a_dependencies_hash: string | null;
}

/** Runs one vector's trace. */
export async function runConceptTrace(vector: JsonObject, adapter: HashAdapter): Promise<ConceptTraceOutcome> {
  const out: ConceptTraceOutcome = {
    verdict: "PASS",
    code: null,
    frame: null,
    line_index: null,
    detail: null,
    j3_frame_roots: [],
    j4a_status_rows: [],
    j4a_status_hash: null,
    j4a_dependencies: [],
    j4a_dependencies_hash: null,
  };
  const rules = vector.get("rules_version");
  if (typeof rules !== "string" || !(RULES_VERSIONS as readonly string[]).includes(rules)) throw new Error("rules_version is not one of the rules 3 and 4");
  const documents = vector.get("documents");
  const frames = vector.get("frames");
  if (!isObject(documents) || !Array.isArray(frames)) throw new Error("a vector needs documents and frames");

  // The genesis record: the rules and one opaque description per document; the files by the SHA-256 of their bytes.
  const files = new Map<string, Uint8Array>();
  const sources: JsonObject = new Map();
  for (const [docId, text] of documents) {
    if (typeof text !== "string") throw new Error(`document ${docId} is not text`);
    const bytes = utf8(text);
    const sha = toHex(await adapter.sha256(bytes));
    files.set(sha, bytes);
    sources.set(docId, new Map<string, JsonValue>([["doc_id", docId], ["kind", "opaque"], ["raw_sha256", sha]]));
  }
  const engine = new RecordEngine(adapter, files, null, true);
  const g = await engine.genesis(new Map<string, JsonValue>([["rules_version", rules], ["source_documents", sources]]));
  if (g !== null) throw new Error("the genesis record of the trace is not usable");

  for (let i = 0; i < frames.length; i++) {
    const f = frames[i];
    if (!isObject(f)) throw new Error(`frame ${i + 1} is not an object`);
    const op = f.get("op");
    const root = f.get("records_root");
    let command: JsonObject;
    let outcome: JsonObject;
    if (op === "submit") {
      command = new Map<string, JsonValue>([["kind", "submit"], ["directive", f.get("directive")!], ["scope", f.get("scope")!], ["lines", f.get("lines")!]]);
      outcome = new Map<string, JsonValue>([["kind", "records"], ["result", new Map<string, JsonValue>([["accepted", f.get("accepted")!]])]]);
    } else {
      command = new Map<string, JsonValue>([["kind", op as string]]);
      for (const [k, v] of f) if (k !== "op" && k !== "records_root") command.set(k, v);
      outcome = new Map<string, JsonValue>([["kind", "value"], ["result", new Map()]]);
    }
    const actor = typeof f.get("actor") === "string" ? (f.get("actor") as string) : "operator";
    const header = new Map<string, JsonValue>([["records_root", root ?? null]]);
    const body = new Map<string, JsonValue>([["actor", actor], ["command", command], ["outcome", outcome]]);
    const failure = await engine.frame(header, body, i + 1);
    if (failure !== null) {
      return { ...out, verdict: "FAIL", code: failure.code, frame: i + 1, line_index: failure.line ?? null, detail: failure.detail };
    }
    out.j3_frame_roots.push(root as string);
  }
  const st = await engine.cascade!.status();
  out.j4a_status_rows = st.rows as unknown as JsonValue[];
  out.j4a_status_hash = st.status;
  out.j4a_dependencies = st.pairs as unknown as JsonValue[];
  out.j4a_dependencies_hash = st.dependencies;
  return out;
}

const EXPECTED_KEYS = ["verdict", "code", "frame", "line_index", "j3_frame_roots", "j4a_status_rows", "j4a_status_hash", "j4a_dependencies", "j4a_dependencies_hash"] as const;

/** The fields of `expected` the trace differs in (legacy_v031_accepts is about another verifier and is not compared). */
export function conceptTraceDifferences(got: ConceptTraceOutcome, expected: JsonObject): string[] {
  const diffs: string[] = [];
  for (const k of EXPECTED_KEYS) {
    if (!expected.has(k)) continue;
    const want = jcs(expected.get(k)!);
    const have = jcs((got[k] ?? null) as JsonValue);
    if (want !== have) diffs.push(k);
  }
  return diffs;
}
