// The inputs against expected.json:
// A2/B2 (valid/ with their documents), A3/B3 (corrupt/), A6a (boundary/),
// B5 (the accept/refuse verdict equals the kernel's) and B6 (without documents).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { EXPECTED, docsOf, outcome, readRoom, room, verify } from "./helpers.mjs";

/** Amendment 6: the expected reach of the cascade check of each journal (set A). */
const J4A = JSON.parse(readFileSync(room("inputs/j4a/expected.json"), "utf8")).set_a;
/** Amendment 6, P6-1: not_verified after a J4a PASS, from the reach of the check. */
const notVerifiedAfterJ4a = (c) =>
  c.checked_through_frame === null ? ["withdrawal_cascade", "signatures"] : c.unchecked_frames > 0 ? ["withdrawal_cascade_after_last_seal", "signatures"] : ["signatures"];

const J1_CODES = new Set([
  "FRAME_AFTER_CLOSE",
  "KERNEL_COMMAND_NOT_FROM_KERNEL",
  "SEAL_FORM",
  "SEAL_FORMAT",
  "SEAL_LOG_SIZE",
  "SEAL_WAL_HEAD",
  "SEAL_LOG_ROOT",
  "SEAL_ROOT_CONTINUITY",
  "SEAL_HASH_MISMATCH",
  "SEAL_RUN_ID",
  "KERNEL_ID_MISUSE",
  "CLOSE_WITHOUT_SEAL",
  "ANCHOR_NOT_FOUND",
]);
/** the task statement section 8: the level is the field `level`; older entries have none, and their level follows from the code. */
const levelOf = (want) => want.level ?? (J1_CODES.has(want.code) ? "J1" : "J0");

const run = async (section, name, entry) =>
  verify(readRoom(`inputs/${section}/${name}`), entry.docs === undefined ? {} : { documents: docsOf(entry.docs) });

for (const [name, want] of Object.entries(EXPECTED.valid)) {
  test(`B2: valid/${name} with its documents passes J0-J3 and J4a with the values of expected.json`, async () => {
    const report = await run("valid", name, want);
    assert.equal(report.verdict, "PASS", JSON.stringify(report.first_failure));
    // J0-J1 as in delivery 1 (A2)
    assert.equal(report.input.journal_sha256, want.sha256);
    assert.equal(report.input.frames, want.frames);
    assert.equal(report.computed.wal_head, want.wal_head);
    assert.deepEqual(report.levels.J1.seals, want.seals);
    assert.deepEqual(report.levels.J1.tail, want.tail);
    assert.equal(report.computed.closed, want.tail.kind === "closed");
    // J2, J3
    assert.deepEqual(report.levels.J2, want.J2);
    assert.deepEqual(report.levels.J3, want.J3);
    assert.deepEqual(report.input.sources, { given: true, files: docsOf(want.docs).length });
    // J4a (amendment 6, set A)
    // amendment 7: an input after set A of amendment 6 names its J4a outcome in its own entry
    const j4a = J4A[`valid/${name}`] ?? { J4a: want.J4a.result, cascade: want.J4a.cascade };
    assert.deepEqual(report.levels.J4a, { result: j4a.J4a });
    assert.deepEqual(report.cascade, j4a.cascade);
    assert.deepEqual(report.not_verified, notVerifiedAfterJ4a(j4a.cascade));
  });

  test(`B6: valid/${name} without documents passes J0-J2, J3 not checked`, async () => {
    const report = await verify(readRoom(`inputs/valid/${name}`));
    assert.equal(report.verdict, "PASS", JSON.stringify(report.first_failure));
    assert.deepEqual(report.levels.J2, want.J2);
    assert.deepEqual(report.levels.J3, { result: "NOT_CHECKED" });
    assert.deepEqual(report.input.sources, { given: false });
    assert.deepEqual(report.not_verified, ["quotes_against_sources", "withdrawal_cascade", "signatures"]);
  });
}

for (const [name, want] of Object.entries(EXPECTED.corrupt)) {
  test(`A3/B3: corrupt/${name} fails at ${levelOf(want)} with ${want.code} at frame ${want.frame}`, async () => {
    const report = await run("corrupt", name, want);
    assert.deepEqual(outcome(report), { verdict: "FAIL", level: levelOf(want), code: want.code, frame: want.frame });
    if (want.sha256 !== undefined) assert.equal(report.input.journal_sha256, want.sha256);
  });
}

for (const [name, want] of Object.entries(EXPECTED.boundary)) {
  test(`A6a: boundary/${name} fails as expected for delivery 2: ${want.delivery2.level} ${want.delivery2.code} at frame ${want.delivery2.frame}`, async () => {
    const report = await run("boundary", name, want);
    assert.equal(report.input.journal_sha256, want.sha256);
    assert.deepEqual(outcome(report), { verdict: "FAIL", ...want.delivery2 });
  });
}

test("B5: on every input, accept or refuse equals the kernel (sbgk audit-verify)", async () => {
  const rows = [];
  for (const section of ["valid", "corrupt", "boundary"]) {
    for (const [name, entry] of Object.entries(EXPECTED[section])) {
      const report = await run(section, name, entry);
      const accepted = report.verdict === "PASS";
      const kernelAccepted = entry.kernel.exit === 0;
      rows.push(`${section}/${name}: verifier ${report.verdict}, kernel ${entry.kernel.status}`);
      assert.equal(accepted, kernelAccepted, rows.at(-1));
    }
  }
  // amendment 7 added valid/rules5-pinned-any.wal
  assert.equal(rows.length, 10 + 12 + 2);
});

test("B4: corrupt/forger-full-rehash.wal: delivery 1 passed it; J0-J2 pass it without documents; J3 refuses it", async () => {
  const entry = EXPECTED.corrupt["forger-full-rehash.wal"];
  assert.deepEqual(entry.delivery1, { exit: 0, verdict: "PASS" });
  const bytes = readRoom("inputs/corrupt/forger-full-rehash.wal");
  const plain = await verify(bytes);
  assert.equal(plain.verdict, "PASS", JSON.stringify(plain.first_failure));
  assert.equal(plain.levels.J2.result, "PASS");
  assert.deepEqual(plain.levels.J3, { result: "NOT_CHECKED" });
  const withDocs = await verify(bytes, { documents: docsOf(entry.docs) });
  assert.deepEqual(outcome(withDocs), { verdict: "FAIL", level: "J3", code: "QUOTE_NOT_IN_SOURCE", frame: 52 });
  assert.deepEqual(withDocs.levels.J3, { result: "FAIL" });
});

test("B6: a documents folder without one of the documents gives INCOMPLETE, naming the doc_id", async () => {
  const all = docsOf("valid/kinds-batch-put.docs");
  // vector-a.txt is the first file (sorted names) and the first doc_id in JCS order.
  const without = all.slice(1);
  const report = await verify(readRoom("inputs/valid/kinds-batch-put.wal"), { documents: without });
  assert.equal(report.verdict, "INCOMPLETE");
  assert.deepEqual(report.levels.J3, { result: "NOT_CHECKABLE", reason: "document vector-a.txt not supplied" });
  assert.equal(report.first_failure, null);
  assert.equal(report.levels.J2.result, "PASS");
  assert.deepEqual(report.not_verified, ["quotes_against_sources", "withdrawal_cascade", "signatures"]);
  // A failure of an earlier level wins over the missing document.
  const corrupt = await verify(readRoom("inputs/corrupt/genesis-rules-version.wal"), { documents: without });
  assert.equal(corrupt.verdict, "FAIL");
  assert.deepEqual(corrupt.levels.J3, { result: "NOT_CHECKABLE", reason: "J2 failed" });
});

test("B6: extra files in the documents folder do not matter, and names do not matter", async () => {
  const all = docsOf("valid/kinds-batch-put.docs");
  const extra = [new TextEncoder().encode("an unrelated file"), ...all.reverse()];
  const report = await verify(readRoom("inputs/valid/kinds-batch-put.wal"), { documents: extra });
  assert.equal(report.verdict, "PASS");
  assert.deepEqual(report.input.sources, { given: true, files: 4 });
});
