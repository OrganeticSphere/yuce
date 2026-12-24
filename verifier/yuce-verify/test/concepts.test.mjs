// Delivery 7 (the task statement v8): typed concepts, byte-bound definitions
// and scoped same_as under r2r-audit-rules/4 (SPEC_CONCEPTS_AND_SCOPED_SAME_AS_v1,
// draft 2). The 46 vectors, the primitive types of section 2, the order of the
// steps of section 5.2 on variants of the vectors, the projections of section
// 4.2, and the new kinds inside real journals (rules 4 and rules 3).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { BUNDLE, ROOM, adapter, docsOf, readRoom, room, textOf, verify, yv } from "./helpers.mjs";
import { getPath, loadFrames, parseLine, rechain, saveFrames } from "./forge.mjs";
import { NEW_LINES, streamWithConcepts } from "./make-concepts-journal.mjs";

const FILE = readFileSync(room("inputs/concepts/vectors.json"), "utf8");
const parsed = yv.parseJson(FILE);
const VECTORS = parsed.value.get("vectors");
const plain = JSON.parse(FILE);
const byId = (id) => VECTORS.find((v) => v.get("id") === id);

test("vectors: yuce-concepts-vectors/1 of draft 2, 46 vectors, the SHA-256 the task statement v8 names", () => {
  assert.equal(createHash("sha256").update(FILE).digest("hex"), "dde74c1de3d314e3784f2e5a8787ac2724f2f73ab83303b7211c4eaf6840a694");
  assert.equal(parsed.value.get("format"), yv.CONCEPT_VECTORS_FORMAT);
  assert.equal(parsed.value.get("vector_count"), 46);
  assert.equal(VECTORS.length, 46);
  assert.deepEqual(
    VECTORS.map((v) => v.get("id")),
    Array.from({ length: 46 }, (_, i) => `V-CON-${String(i + 1).padStart(2, "0")}`),
  );
});

for (const v of VECTORS) {
  const exp = v.get("expected");
  test(`${v.get("id")}: ${v.get("description")} -> ${exp.get("verdict")}${exp.get("code") ? ` ${exp.get("code")}` : ""}`, async () => {
    const got = await yv.runConceptTrace(v, adapter);
    assert.deepEqual(yv.conceptTraceDifferences(got, exp), [], got.detail ?? "");
    assert.deepEqual([got.verdict, got.code, got.frame, got.line_index], [exp.get("verdict"), exp.get("code"), exp.get("frame"), exp.get("line_index")]);
    if (exp.get("verdict") === "PASS") {
      // Every field the vector names, compared value for value.
      for (const k of ["j3_frame_roots", "j4a_status_rows", "j4a_status_hash", "j4a_dependencies", "j4a_dependencies_hash"]) {
        assert.equal(yv.jcs(yv.fromPlain(got[k])), yv.jcs(exp.get(k)), k);
      }
    }
  });
}

test("the command line: vectors reads the concepts vectors, 46 passed", () => {
  const r = spawnSync(process.execPath, [BUNDLE, "vectors", "inputs/concepts/vectors.json"], { cwd: ROOM, encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /^PASS V-CON-01: PASS$/m);
  assert.match(r.stdout, /^PASS V-CON-40: FAIL SAME_AS_GROUND_POLARITY at frame 1, line 6$/m);
  assert.match(r.stdout, /Vectors: 46 passed, 0 failed, 0 skipped\.\n$/);
});

// ---------------------------------------------------------------------------
// Section 2: the primitive types
// ---------------------------------------------------------------------------

test("section 2.1: string and text: bytes, scalar values, control characters, white space", () => {
  const s = yv.isConceptString;
  const t = yv.isConceptText;
  for (const ok of ["a", "a b", " a", "é", "\u{1F600}", "x".repeat(1024), "é".repeat(512)]) assert.ok(s(ok), JSON.stringify(ok).slice(0, 30));
  for (const bad of ["", " ", " 　", "x".repeat(1025), "é".repeat(513), "a\u0000", "a\u001f", "a\u007f", "a\u0085b", "a\u009fb", "a\nb", 1, null, ["a"]]) {
    assert.ok(!s(bad), JSON.stringify(bad).slice(0, 30));
  }
  assert.ok(t("x".repeat(240)));
  assert.ok(!t("x".repeat(241)));
  assert.ok(t("\u{1F600}".repeat(240)), "240 scalar values of 4 bytes: 960 bytes");
  assert.ok(!t("\u{1F600}".repeat(241)));
  assert.ok(!t("一".repeat(342)), "342 characters of 3 bytes: over 240 and over 1024 bytes");
});

test("section 2.2: polarity is one of three exact lowercase strings", () => {
  for (const ok of ["asserted", "negated", "excluded"]) assert.ok(yv.isPolarity(ok));
  for (const bad of ["Asserted", "ASSERTED", " asserted", "uncertain", "", null, 1, ["asserted"]]) assert.ok(!yv.isPolarity(bad), JSON.stringify(bad));
});

test("section 2.3: scope maps: SCOPE_EMPTY for {}, SCOPE_INVALID for every rule, null for a valid map", () => {
  const p = (v) => yv.scopeProblem(yv.fromPlain(v))?.code ?? null;
  assert.equal(p({}), "SCOPE_EMPTY");
  assert.equal(p({ organ: "heart" }), null);
  assert.equal(p({ a: "x", a9_: "y", ["k" + "x".repeat(63)]: "v" }), null);
  assert.equal(p(Object.fromEntries(Array.from({ length: 32 }, (_, i) => [`a${i}`, "v"]))), null);
  assert.equal(p(Object.fromEntries(Array.from({ length: 33 }, (_, i) => [`a${i}`, "v"]))), "SCOPE_INVALID");
  const invalid = [
    null,
    [],
    ["heart"],
    "heart",
    1,
    { Organ: "heart" },
    { "9organ": "heart" },
    { _organ: "heart" },
    { "or-gan": "heart" },
    { ["k" + "x".repeat(64)]: "v" },
    { organ: "" },
    { organ: "x".repeat(257) },
    { organ: " heart" },
    { organ: "heart " },
    { organ: "he  art" },
    { organ: "he\tart" },
    { organ: "he art" },
    { organ: "he\u0085art" },
    { organ: "he art" },
    { organ: "　heart" },
    { organ: 1 },
    { organ: null },
    { organ: ["heart"] },
  ];
  for (const v of invalid) assert.equal(p(v), "SCOPE_INVALID", JSON.stringify(v));
  for (const v of [{ organ: "x".repeat(256) }, { organ: "he art" }, { organ: "H9c2" }, { organ: "é" }, { organ: "é" }]) assert.equal(p(v), null, JSON.stringify(v));
});

// ---------------------------------------------------------------------------
// Section 5.2: the steps in their order, on variants of the vectors
// ---------------------------------------------------------------------------

const enc = new TextEncoder();

/**
 * Writes into a plain vector the record ids and records roots its lines give, frame by frame, by J3 in its
 * rewrite mode (the forger's), up to the first line J3 refuses: an edited line then fails for what was edited,
 * not for an id that no longer matches.
 */
async function withIds(v) {
  const files = new Map();
  const sources = new Map();
  for (const [docId, text] of Object.entries(v.documents)) {
    const bytes = enc.encode(text);
    const sha = yv.toHex(await adapter.sha256(bytes));
    files.set(sha, bytes);
    sources.set(docId, new Map([["doc_id", docId], ["kind", "opaque"], ["raw_sha256", sha]]));
  }
  const engine = new yv.RecordEngine(adapter, files, {}, true);
  await engine.genesis(new Map([["rules_version", v.rules_version], ["source_documents", sources]]));
  for (let i = 0; i < v.frames.length; i++) {
    const f = v.frames[i];
    let command;
    let outcome;
    let accepted = null;
    if (f.op === "submit") {
      accepted = [...f.accepted];
      command = yv.fromPlain({ kind: "submit", directive: f.directive, scope: f.scope, lines: f.lines });
      outcome = new Map([["kind", "records"], ["result", new Map([["accepted", accepted]])]]);
    } else {
      const { op, records_root, ...rest } = f;
      command = yv.fromPlain({ kind: op, ...rest });
      outcome = new Map([["kind", "value"], ["result", new Map()]]);
    }
    const header = new Map([["records_root", f.records_root]]);
    const failure = await engine.frame(header, new Map([["actor", f.actor ?? "operator"], ["command", command], ["outcome", outcome]]), i + 1);
    if (accepted !== null) f.accepted = accepted;
    f.records_root = header.get("records_root");
    if (failure !== null) break;
  }
  return v;
}

/** A vector's trace with `edit(lines, vector)` applied to the lines of frame `frame` (a plain copy), ids recomputed. */
async function variant(id, edit, frame = 0) {
  const v = structuredClone(plain.vectors.find((x) => x.id === id));
  edit(v.frames[frame].lines, v);
  await withIds(v);
  const got = await yv.runConceptTrace(yv.fromPlain(v), adapter);
  return got.verdict === "PASS" ? "PASS" : `${got.code}@${got.line_index}`;
}

/** The code and detail of a variant of V-CON-01. */
async function variantDetail(edit) {
  const v = structuredClone(plain.vectors.find((x) => x.id === ONE));
  edit(v.frames[0].lines);
  await withIds(v);
  const r = await yv.runConceptTrace(yv.fromPlain(v), adapter);
  return `${r.code}: ${r.detail}`;
}
// V-CON-01 lines: 0-2 observe o1 o2 o3, 3 concept, 4 definition, 5 claim c1, 6 claim c2, 7 same_as.
const ONE = "V-CON-01";

test("the helper: V-CON-01 with its ids recomputed is V-CON-01 (the ids and roots of the vector are what J3 computes)", async () => {
  const v = structuredClone(plain.vectors.find((x) => x.id === ONE));
  await withIds(v);
  assert.deepEqual(v, plain.vectors.find((x) => x.id === ONE));
});

test("step 1: the rules 3 allow none of the new kinds and no concept_refs; the rules 4 allow all nine kinds", async () => {
  assert.equal(await variant(ONE, (l, v) => (v.rules_version = "r2r-audit-rules/3")), "RECORD_FORM@3");
  assert.equal(
    await variant(ONE, (l, v) => {
      v.rules_version = "r2r-audit-rules/3";
      for (const list of [l, v.frames[0].accepted]) {
        list.splice(3, 2);
        list.splice(5, 1);
      }
    }),
    "RECORD_FORM@3",
    "a claim with concept_refs",
  );
  assert.equal(await variant(ONE, (l) => (l[3].kind = "Concept")), "RECORD_FORM@3");
  assert.equal(await variant(ONE, (l) => (l[3].kind = "concepts")), "RECORD_FORM@3");
});

test("step 1: relation.rel is one of the five relations under the rules 3 and 4 (V-CON-35)", async () => {
  assert.equal(await variant("V-CON-35", () => {}), "RECORD_FORM@4");
  assert.equal(await variant("V-CON-35", (l, v) => (v.rules_version = "r2r-audit-rules/3")), "RECORD_FORM@4");
  for (const rel of ["supports", "contradicts", "qualifies", "supersedes", "depends_on"]) {
    assert.equal(await variant("V-CON-35", (l) => (l[4].rel = rel)), "PASS", rel);
  }
  for (const rel of ["Supports", "same_as", "", "supports "]) assert.equal(await variant("V-CON-35", (l) => (l[4].rel = rel)), "RECORD_FORM@4", rel);
});

test("step 1: the closed shapes, types and bounds of concept, definition, claim.concept_refs and same_as", async () => {
  const form = async (edit, line, what) => assert.equal(await variant(ONE, edit), `RECORD_FORM@${line}`, what);
  const passes = async (edit, line, what) => assert.equal(await variant(ONE, edit), "PASS", `${what} (line ${line})`);
  // concept
  await form((l) => delete l[3].label, 3, "no label");
  await form((l) => (l[3].label = "x".repeat(241)), 3, "label of 241");
  await passes((l) => (l[3].label = "x".repeat(240)), 3, "label of 240");
  await form((l) => (l[3].label = "  "), 3, "label of white space");
  await form((l) => (l[3].aliases = null), 3, "aliases null (V-CON-42)");
  await form((l) => (l[3].aliases = "x"), 3, "aliases not an array");
  await form((l) => (l[3].aliases = Array.from({ length: 33 }, (_, i) => `a${i}`)), 3, "33 aliases");
  await passes((l) => (l[3].aliases = Array.from({ length: 32 }, (_, i) => `a${i}`)), 3, "32 aliases");
  await passes((l) => (l[3].aliases = []), 3, "no alias");
  await form((l) => (l[3].aliases = ["a\u0007"]), 3, "an alias with a control character");
  await form((l) => (l[3].note = "x"), 3, "an extra key");
  await form((l) => (l[3].local_id = "c\u0001"), 3, "a local_id with a control character");
  await form((l) => (l[3].local_id = " "), 3, "a local_id of white space");
  // definition
  await form((l) => delete l[4].text, 4, "no text");
  await form((l) => (l[4].text = "x".repeat(241)), 4, "text of 241");
  await form((l) => (l[4].concept = ""), 4, "concept empty");
  await form((l) => (l[4].concept = 1), 4, "concept a number");
  await form((l) => (l[4].based_on = "o1"), 4, "based_on not an array");
  await form((l) => (l[4].based_on = [""]), 4, "based_on with an empty string");
  await form((l) => (l[4].based_on = Array.from({ length: 257 }, () => "o1")), 4, "257 grounds");
  await form((l) => (l[4].confidence = "high"), 4, "an extra key");
  // claim.concept_refs
  await form((l) => (l[5].concept_refs = []), 5, "concept_refs []");
  await form((l) => (l[5].concept_refs = null), 5, "concept_refs null (V-CON-44)");
  await form((l) => (l[5].concept_refs = Array.from({ length: 65 }, (_, i) => ({ concept: "cpt_baicalin", polarity: "asserted", scope: { n: `v${i}` } }))), 5, "65 entries");
  await form((l) => delete l[5].concept_refs[0].scope, 5, "an entry without scope");
  await form((l) => (l[5].concept_refs[0].weight = 1), 5, "an entry with an extra key");
  await form((l) => (l[5].concept_refs[0].concept = ""), 5, "an entry with an empty concept");
  await form((l) => (l[5].concept_refs[0] = "cpt_baicalin"), 5, "an entry that is not an object");
  // same_as
  await form((l) => delete l[7].scope, 7, "no scope");
  await form((l) => delete l[7].grounds, 7, "no grounds");
  await form((l) => (l[7].from = ["c1"]), 7, "from not a string");
  await form((l) => (l[7].grounds = Array.from({ length: 257 }, () => ({ record: "o2", polarity: "asserted" }))), 7, "257 grounds");
  await form((l) => (l[7].grounds[0].weight = 1), 7, "a ground with an extra key");
  await form((l) => delete l[7].grounds[0].polarity, 7, "a ground without polarity");
  await form((l) => (l[7].grounds[0].record = ""), 7, "a ground with an empty record");
  await form((l) => (l[7].grounds[0] = "o2"), 7, "a ground that is not an object");
});

test("steps 1a, 2, 3: a repeated local_id first, then empty grounds, then scope and polarity", async () => {
  // Step 2 before step 3.
  assert.equal(await variant(ONE, (l) => ((l[4].based_on = []), (l[4].scope = {}))), "DEFINITION_UNGROUNDED@4");
  assert.equal(await variant(ONE, (l) => ((l[7].grounds = []), (l[7].scope = {}))), "SAME_AS_UNGROUNDED@7");
  // Step 1a before step 2.
  assert.equal(await variant(ONE, (l) => ((l[7].local_id = "c1"), (l[7].grounds = []))), "DUPLICATE_LOCAL_ID@7");
  // Step 3, claim: entry by entry, polarity then scope.
  assert.equal(await variant(ONE, (l) => ((l[5].concept_refs[0].polarity = "Asserted"), (l[5].concept_refs[0].scope = {}))), "INVALID_POLARITY@5");
  assert.equal(
    await variant(ONE, (l) => {
      l[5].concept_refs[0].scope = { Organ: "heart" };
      l[5].concept_refs.push({ concept: "cpt_baicalin", polarity: "maybe", scope: { organ: "brain" } });
    }),
    "SCOPE_INVALID@5",
  );
  // Step 3, same_as: its scope, then the polarities of its grounds.
  assert.equal(await variant(ONE, (l) => ((l[7].scope = { organ: " heart" }), (l[7].grounds[0].polarity = "x"))), "SCOPE_INVALID@7");
  assert.equal(await variant(ONE, (l) => (l[7].grounds[1].polarity = null)), "INVALID_POLARITY@7");
  // definition.scope: absent is fine (V-CON-04), null is SCOPE_INVALID (V-CON-43), any other value is checked.
  assert.equal(await variant(ONE, (l) => (l[4].scope = ["pharmacology"])), "SCOPE_INVALID@4");
  // Step 3 before step 4: a broken scope with an unresolved reference.
  assert.equal(await variant(ONE, (l) => ((l[7].scope = {}), (l[7].from = "nobody"))), "SCOPE_EMPTY@7");
});

test("step 4: references resolve in the order of each kind; a short @-prefix resolves like a local name", async () => {
  const detail = variantDetail;
  assert.match(await detail((l) => ((l[7].from = "x"), (l[7].to = "y"), (l[7].concept = "z"))), /: from "x"/);
  assert.match(await detail((l) => ((l[7].to = "y"), (l[7].concept = "z"), (l[7].grounds[0].record = "w"))), /: to "y"/);
  assert.match(await detail((l) => ((l[7].concept = "z"), (l[7].grounds[0].record = "w"))), /: concept "z"/);
  assert.match(await detail((l) => (l[7].grounds[1].record = "w")), /: grounds\[1\]\.record "w"/);
  assert.match(await detail((l) => ((l[4].concept = "z"), (l[4].based_on = ["w"]))), /: based_on "w"/);
  assert.match(await detail((l) => ((l[5].concept_refs[0].concept = "z"), (l[5].based_on = ["w"]))), /: based_on "w"/);
  // The ids of V-CON-01 by @-prefix: the canonical body names the same ids, so the vector still passes.
  const ids = plain.vectors.find((x) => x.id === ONE).frames[0].accepted;
  assert.equal(
    await variant(ONE, (l) => {
      l[7].from = "@" + ids[5].slice(0, 16);
      l[7].to = "@" + ids[6].slice(0, 20).toUpperCase();
      l[7].concept = "@" + ids[3];
      l[7].grounds[0].record = "@" + ids[1].slice(0, 16);
    }),
    "PASS",
  );
});

test("step 5: the order of the semantic checks of definition, claim and same_as", async () => {
  // definition: the kinds of based_on before the kind of concept.
  assert.equal(await variant(ONE, (l) => ((l[4].based_on = ["o1", "cpt_baicalin"]), (l[4].concept = "o1"))), "DEFINITION_UNGROUNDED@4");
  assert.equal(await variant(ONE, (l) => (l[4].concept = "o1")), "INVALID_CONCEPT_REF@4");
  // claim: every concept kind before any duplicate.
  assert.equal(
    await variant(ONE, (l) => {
      const e = l[5].concept_refs[0];
      l[5].concept_refs = [e, structuredClone(e), { ...structuredClone(e), concept: "o1" }];
    }),
    "INVALID_CONCEPT_REF@5",
  );
  assert.equal(await variant(ONE, (l) => l[5].concept_refs.push(structuredClone(l[5].concept_refs[0]))), "DUPLICATE_CONCEPT_REF@5");
  // Same concept, same scope with its keys in another order: the same JCS, so a duplicate.
  assert.equal(
    await variant(ONE, (l) => l[5].concept_refs.push({ concept: "cpt_baicalin", polarity: "negated", scope: { organ: "heart", model: "hypoxia", cell: "CMECs" } })),
    "DUPLICATE_CONCEPT_REF@5",
  );
  // same_as: endpoint kinds (from, then to), self link, concept kind, ground kinds, ground polarity, then the endpoints.
  assert.equal(await variant(ONE, (l) => ((l[7].from = "o1"), (l[7].to = "o1"))), "SAME_AS_ENDPOINT_KIND@7");
  assert.equal(await variant(ONE, (l) => ((l[7].to = "c1"), (l[7].concept = "o1"))), "SAME_AS_SELF_LINK@7");
  assert.equal(await variant(ONE, (l) => ((l[7].concept = "o1"), (l[7].grounds[0].record = "c2"))), "INVALID_CONCEPT_REF@7");
  assert.equal(await variant(ONE, (l) => ((l[7].grounds[0].record = "c2"), (l[7].grounds[1].polarity = "negated"))), "SAME_AS_GROUND_KIND@7");
  assert.equal(await variant(ONE, (l) => (l[7].grounds[0].record = "cpt_baicalin")), "SAME_AS_GROUND_KIND@7");
  assert.equal(await variant(ONE, (l) => (l[7].grounds[0].record = "sa_nothing")), "UNRESOLVED_REFERENCE@7");
  // from is checked before to: from unreferenced, to with another scope.
  const detail = variantDetail;
  assert.match(await detail((l) => (delete l[5].concept_refs, (l[6].concept_refs[0].scope.organ = "brain"))), /^SAME_AS_CONCEPT_UNREFERENCED: .*claim of from/);
  assert.match(await detail((l) => ((l[5].concept_refs[0].polarity = "excluded"), (l[6].concept_refs[0].scope.organ = "brain"))), /^SAME_AS_ENDPOINT_POLARITY: .*claim of from is excluded/);
  assert.match(await detail((l) => (l[6].concept_refs[0].scope.organ = "brain")), /^SAME_AS_SCOPE_MISMATCH: .*claim of to/);
  // A claim with an excluded entry for another scope and an asserted one for this scope is a valid endpoint (V-CON-03).
  assert.equal(await variant(ONE, (l) => l[6].concept_refs.unshift({ concept: "cpt_baicalin", polarity: "excluded", scope: { organ: "brain" } })), "PASS");
});

test("the scope of a same_as is compared by JCS: the same axes in another order are the same scope", async () => {
  assert.equal(
    await variant(ONE, (l) => {
      l[7].scope = { organ: "heart", cell: "CMECs", model: "hypoxia" };
      l[5].concept_refs[0].scope = { model: "hypoxia", organ: "heart", cell: "CMECs" };
    }),
    "PASS",
  );
});

// ---------------------------------------------------------------------------
// Section 4.2: the projections
// ---------------------------------------------------------------------------

test("section 4.2: the new kinds are never established, so an answer resting on one is not grounded; an answer on a claim is", async () => {
  const v = structuredClone(plain.vectors.find((x) => x.id === ONE));
  // A second frame of the same task: answers on the same_as, the definition, the concept and a claim
  // (J3 does not restrict the kinds of answers, P3-9; the kernel does).
  const ids = v.frames[0].accepted;
  const lines = [
    { kind: "done", local_id: "d_sa", answer_ids: ["@" + ids[7]] },
    { kind: "done", local_id: "d_def", answer_ids: ["@" + ids[4]] },
    { kind: "done", local_id: "d_cpt", answer_ids: ["@" + ids[3]] },
    { kind: "done", local_id: "d_c1", answer_ids: ["@" + ids[5]] },
  ];
  v.frames.push({ ...structuredClone(v.frames[0]), lines, accepted: lines.map(() => "00".repeat(32)) });
  await withIds(v);
  const r = await yv.runConceptTrace(yv.fromPlain(v), adapter);
  assert.equal(r.verdict, "PASS", r.detail ?? "");
  assert.deepEqual(r.j4a_status_rows.slice(8).map((row) => [row[1], row[2], row[3]]), [
    ["done", false, false],
    ["done", false, false],
    ["done", false, false],
    ["done", true, false],
  ]);
});

test("section 4.2: concept, definition and same_as rows of V-CON-01 and V-CON-05, and no link from a same_as", async () => {
  const run = async (id) => yv.runConceptTrace(byId(id), adapter);
  const one = await run("V-CON-01");
  assert.deepEqual(one.j4a_status_rows.map((r) => [r[1], r[2], r[3]]).slice(3), [
    ["concept", false, false],
    ["definition", true, false],
    ["claim", true, true],
    ["claim", true, true],
    ["same_as", true, false],
  ]);
  // The same_as depends on its grounds, then from and to; the concept on nothing.
  const ids = plain.vectors.find((x) => x.id === "V-CON-01").frames[0].accepted;
  const deps = one.j4a_dependencies.filter((p) => p[0] === ids[7]).map((p) => p[1]);
  assert.deepEqual(new Set(deps), new Set([ids[1], ids[4], ids[5], ids[6]]));
  assert.equal(one.j4a_dependencies.filter((p) => p[0] === ids[3]).length, 0);
  // V-CON-05: the withdrawal drops c2 and the same_as, nothing else.
  const five = await run("V-CON-05");
  assert.deepEqual(five.j4a_status_rows.map((r) => [r[1], r[2], r[3]]), [
    ["observe", true, true],
    ["observe", true, true],
    ["observe", false, false],
    ["concept", false, false],
    ["definition", true, false],
    ["claim", true, true],
    ["claim", false, false],
    ["same_as", false, false],
  ]);
});

// ---------------------------------------------------------------------------
// Real journals
// ---------------------------------------------------------------------------

const STREAM = textOf(readRoom("inputs/valid/stream-context-checkpoints.wal"));
const STREAM_DOCS = docsOf("valid/stream-context-checkpoints.docs");

test("a real journal of the rules 4 with concept, definition, concept_refs and same_as passes J0-J4a, with the rows of section 4.2 at its seal", async () => {
  const text = await streamWithConcepts();
  const points = [];
  const r = await verify(text, { documents: STREAM_DOCS, onProjections: (p) => points.push(p) });
  assert.equal(r.verdict, "PASS", JSON.stringify(r.first_failure));
  assert.deepEqual(r.levels.J4a, { result: "PASS" });
  const before = await verify(STREAM, { documents: STREAM_DOCS });
  assert.equal(r.levels.J3.records, before.levels.J3.records + 5);
  assert.equal(r.levels.J3.quotes, before.levels.J3.quotes);
  const rows = points[points.length - 1].status_rows;
  const kinds = rows.filter((row) => ["concept", "definition", "same_as"].includes(row[1]));
  assert.deepEqual(kinds.map((row) => [row[1], row[3]]), [
    ["concept", false],
    ["definition", false],
    ["same_as", false],
  ]);
  assert.equal(kinds[0][2], false, "a concept is never grounded");
  assert.equal(r.verifier.spec, "SPEC_INDEPENDENT_VERIFIER/10");
});

test("the observation report of that journal: the claims of the original journal are unchanged (concepts change no other record)", async () => {
  const text = await streamWithConcepts();
  const withConcepts = await yv.observationReportForJournal(new TextEncoder().encode(text), STREAM_DOCS, 10, adapter);
  const original = await yv.observationReportForJournal(readRoom("inputs/valid/stream-context-checkpoints.wal"), STREAM_DOCS, 10, adapter);
  assert.ok(withConcepts.ok && original.ok);
  const a = JSON.parse(withConcepts.text);
  const b = JSON.parse(original.text);
  // The ids of the original records do not change (the new lines come after them in their task), and every
  // original claim keeps its whole entry: support, dispute, time and the rest.
  assert.equal(a.claims.length, b.claims.length + 2);
  for (const old of b.claims) assert.deepEqual(a.claims.find((c) => c.id === old.id), old, old.id);
  assert.deepEqual(a.key_conflicts, b.key_conflicts);
  // The debt counters: the two new claims are counted like any claim; nothing of the three new kinds is.
  const added = a.claims.filter((c) => !b.claims.some((x) => x.id === c.id));
  assert.equal(added.length, 2);
  for (const k of ["affected", "contested", "stale"]) {
    const extra = added.filter((c) => (k === "affected" ? c.support === "affected" : k === "contested" ? c.dispute === "contested" : c.time === "stale")).length;
    assert.equal(a.debt.total[k], b.debt.total[k] + extra, k);
  }
  assert.equal(a.debt.total.questions_about_claims, b.debt.total.questions_about_claims);
});

test("a journal of the rules 3 with a concept line is refused at J3 with RECORD_FORM (section 6, item 3)", async () => {
  const small = textOf(readRoom("inputs/valid/withdrawal-version-close.wal"));
  const docs = docsOf("valid/withdrawal-version-close.docs");
  const frames = loadFrames(small);
  assert.equal(frames[0].get("body").get("rules_version"), "r2r-audit-rules/3");
  const k = frames.findIndex((f) => f.get("body").get("command")?.get?.("kind") === "submit" && f.get("body").get("outcome").get("kind") === "records");
  getPath(frames[k], "body.command.lines").push(parseLine(JSON.stringify(NEW_LINES[0])));
  getPath(frames[k], "body.outcome.result.accepted").push("00".repeat(32));
  await rechain(frames, { reseal: true });
  const r = await verify(saveFrames(frames), { documents: docs });
  assert.deepEqual([r.first_failure?.level, r.first_failure?.code, r.first_failure?.frame], ["J3", "RECORD_FORM", k]);
  // Without documents J3 is not run: J0-J2 pass (section 6, item 2).
  const noDocs = await verify(saveFrames(frames));
  assert.equal(noDocs.levels.J3.result, "NOT_CHECKED");
});

// ---------------------------------------------------------------------------
// The code review of 1 December 2026: three sentences on the kernel's admission
// ---------------------------------------------------------------------------

test("review of 01.12, section 2.3: a key repeated in a line of the new forms is the kernel's on live input; in a .wal the frame is not JCS, so J0 refuses it (NOT_CANONICAL) before J3", async () => {
  const text = await streamWithConcepts();
  const lines = text.split("\n");
  const k = lines.findIndex((l) => l.includes('"kind":"definition"'));
  assert.ok(k > 0);
  const edits = [
    // In a scope (live input: SCOPE_INVALID), in another object of a new line and in a line of a legacy form
    // (live input: RECORD_FORM, or read as in 0.3.1): in a file each is a frame that is not its own JCS.
    ['"scope":{"domain":"test"}', '"scope":{"domain":"test","domain":"test"}'],
    ['"scope":{"part":"one"}', '"scope":{"part":"one","part":"one"}'],
    ['"label":"the stream"', '"label":"the stream","label":"the stream"'],
    ['"stance":"reported"', '"stance":"reported","stance":"reported"'],
  ];
  for (const [from, to] of edits) {
    assert.ok(lines[k].includes(from), from);
    const r = await verify(lines.map((l, i) => (i === k ? l.replace(from, to) : l)).join("\n"), { documents: STREAM_DOCS });
    assert.deepEqual([r.first_failure?.level, r.first_failure?.code, r.first_failure?.frame], ["J0", "NOT_CANONICAL", k], to);
  }
});

test("review of 01.12, sections 3.2 and 3.4: a ground that no longer stands is the kernel's EVIDENCE_NOT_ACTIVE; J3 reads accepted lines, so it accepts them and J4a shows them not grounded", async () => {
  // V-CON-05 revokes o3 in its second frame. A third frame of the same task: a definition on o3 and a same_as
  // whose from (c2) and ground (o3) no longer stand. sbgk would refuse both at admission; a journal that holds
  // them as accepted passes J3, and J4a computes their status.
  const v = structuredClone(plain.vectors.find((x) => x.id === "V-CON-05"));
  const ids = v.frames[0].accepted;
  const scope = { cell: "CMECs", model: "hypoxia", organ: "heart" };
  const lines = [
    { kind: "definition", local_id: "def_o3", concept: "@" + ids[3], text: "Baicalin as study B names it.", scope: { domain: "pharmacology" }, based_on: ["@" + ids[2]] },
    { kind: "same_as", local_id: "sa_back", from: "@" + ids[6], to: "@" + ids[5], concept: "@" + ids[3], scope, grounds: [{ record: "@" + ids[2], polarity: "asserted" }] },
  ];
  v.frames.push({ ...structuredClone(v.frames[0]), lines, accepted: lines.map(() => "00".repeat(32)) });
  await withIds(v);
  const r = await yv.runConceptTrace(yv.fromPlain(v), adapter);
  assert.equal(r.verdict, "PASS", r.detail ?? "");
  const rows = r.j4a_status_rows;
  assert.deepEqual(
    rows.slice(8).map((row) => [row[1], row[2], row[3]]),
    [
      ["definition", false, false],
      ["same_as", false, false],
    ],
  );
  // What fell under each: o3 under the definition; o3 and c2 under the same_as.
  assert.deepEqual(rows[8][4], [ids[2]]);
  assert.deepEqual([...rows[9][4]].sort(), [ids[2], ids[6]].sort());
  // The definition of V-CON-05 on o1 still stands.
  assert.deepEqual([rows[4][1], rows[4][2]], ["definition", true]);
  // The verifier has no such code: it is the kernel's.
  assert.ok(!readFileSync(BUNDLE, "utf8").includes("EVIDENCE_NOT_ACTIVE"));
});

test("review of 01.12, section 5.2, step 4: every reference of a claim with concept_refs resolves before what they name is judged", async () => {
  // concept_refs[0] names an observe (INVALID_CONCEPT_REF at step 5), concept_refs[1] names nothing (step 4).
  const e = plain.vectors.find((x) => x.id === ONE).frames[0].lines[5].concept_refs[0];
  assert.match(
    await variantDetail((l) => (l[5].concept_refs = [{ ...structuredClone(e), concept: "o1" }, { ...structuredClone(e), concept: "z" }])),
    /^UNRESOLVED_REFERENCE: line 5: concept_refs\[1\]\.concept "z"/,
  );
  // A claim without concept_refs keeps the order of 0.3.1: its based_on, nothing else.
  assert.match(await variantDetail((l) => (delete l[5].concept_refs, (l[5].based_on = ["o2", "w"]))), /^UNRESOLVED_REFERENCE: line 5: based_on "w"/);
});
