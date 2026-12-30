// Amendment 7 to SPEC v3: the rules r2r-audit-rules/5. An observation may name the
// occurrence of a repeated quote by the byte offset of its start (quote_at, P7-2),
// a withdrawal of text may name one occurrence (P7-3), and a claim may rest on
// alternatives (basis_rule "any", P7-4). valid/rules5-pinned-any.wal, written by
// the command line of the kernel, is the input (P7-5).
import { test } from "node:test";
import assert from "node:assert/strict";
import { getPath, loadFrames, rechain, saveFrames, setPath } from "./forge.mjs";
import { docsOf, outcome, readRoom, textOf, verify, yv } from "./helpers.mjs";

const RULES5 = textOf(readRoom("inputs/valid/rules5-pinned-any.wal"));
const DOCS = docsOf("valid/rules5-pinned-any.docs");
const FRAMES = loadFrames(RULES5);
const fail = (level, code, frame) => ({ verdict: "FAIL", level, code, frame });

async function mutate(edit, base = RULES5) {
  const frames = loadFrames(base);
  edit(frames);
  await rechain(frames, { reseal: true });
  return saveFrames(frames);
}

/** The frame of the submit, and the path of the line with the local id `local`. */
function lineOf(local) {
  for (let fr = 1; fr < FRAMES.length; fr++) {
    const lines = getPath(FRAMES[fr], "body.command").get("lines");
    if (!Array.isArray(lines)) continue;
    const j = lines.findIndex((l) => l.get("local_id") === local);
    if (j >= 0) return { fr, path: `${fr}.body.command.lines.${j}` };
  }
  throw new Error(`the input has no line ${local}`);
}

test("P7-1, P8-1: the rules 5 fixture keeps its own version after rules 6", () => {
  assert.deepEqual([...yv.RULES_VERSIONS], ["r2r-audit-rules/3", "r2r-audit-rules/4", "r2r-audit-rules/5", "r2r-audit-rules/6"]);
  assert.equal(FRAMES[0].get("body").get("rules_version"), "r2r-audit-rules/5");
});

test("P7-5: the journal of the rules 5 the kernel wrote passes every level, the cascade at both seals included", async () => {
  const r = await verify(RULES5, { documents: DOCS });
  assert.equal(r.verdict, "PASS", JSON.stringify(r.first_failure));
  assert.deepEqual([r.levels.J3.records, r.levels.J3.quotes], [8, 4]);
  assert.equal(r.levels.J4a.result, "PASS");
  assert.deepEqual(r.levels.J1.seals.map((s) => s.n), [7, 10]);
});

test("P7-2: a repeated quote is taken only at the occurrence its line names", async () => {
  const o1 = lineOf("o1");
  assert.equal(getPath(FRAMES, `${o1.path}.quote_at`), 11);
  // without the occurrence the quote is ambiguous, as under the rules 4
  const without = await mutate((f) => getPath(f, o1.path).delete("quote_at"));
  assert.deepEqual(outcome(await verify(without, { documents: DOCS })), fail("J3", "QUOTE_AMBIGUOUS", o1.fr));
  // the bytes at a wrong offset are not the quote
  for (const at of [12, 36 + 1, 10_000]) {
    const wrong = await mutate((f) => setPath(f, `${o1.path}.quote_at`, at));
    assert.deepEqual(outcome(await verify(wrong, { documents: DOCS })), fail("J3", "QUOTE_NOT_IN_SOURCE", o1.fr), String(at));
  }
  // an offset is a whole number from 0 (a fraction is no number of the format at all, and the forger cannot write it)
  for (const at of ["11", null, [11]]) {
    const bad = await mutate((f) => setPath(f, `${o1.path}.quote_at`, at));
    assert.equal(outcome(await verify(bad, { documents: DOCS })).verdict, "FAIL", JSON.stringify(at));
  }
});

test("P7-4: a rule of grounds is all or any, and any names two grounds or more", async () => {
  const any = lineOf("any");
  assert.equal(getPath(FRAMES, `${any.path}.basis_rule`), "any");
  for (const rule of ["some", "ANY", 1, null]) {
    const bad = await mutate((f) => setPath(f, `${any.path}.basis_rule`, rule));
    assert.deepEqual(outcome(await verify(bad, { documents: DOCS })), fail("J3", "RECORD_FORM", any.fr), JSON.stringify(rule));
  }
  const one = await mutate((f) => getPath(f, `${any.path}.based_on`).pop());
  assert.deepEqual(outcome(await verify(one, { documents: DOCS })), fail("J3", "RECORD_FORM", any.fr));
});

test("P7-4: alternatives must resolve to at least two distinct records", async () => {
  const any = lineOf("any");
  const bad = await mutate((f) => {
    const grounds = getPath(f, any.path).get("based_on");
    grounds[1] = grounds[0];
  });
  const r = await verify(bad, { documents: DOCS });
  assert.deepEqual(outcome(r), fail("J3", "RECORD_FORM", any.fr));
  assert.match(r.first_failure.detail, /at least two distinct grounds/);
});

test("P7-1: under the rules 4 neither field is a field of a line", async () => {
  const rules4 = await mutate((f) => setPath(f, "0.body.rules_version", "r2r-audit-rules/4"));
  const r = await verify(rules4, { documents: DOCS });
  assert.deepEqual(outcome(r), fail("J3", "RECORD_FORM", lineOf("o1").fr));
  assert.match(r.first_failure.detail, /key "quote_at" is not allowed for observe/);
});
