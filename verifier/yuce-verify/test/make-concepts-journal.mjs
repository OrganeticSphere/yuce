// Writes inputs/valid/stream-context-checkpoints.wal with concept, definition,
// two claims with concept_refs and a same_as added to the submit of frame 2,
// everything recomputed by the forger (for trying a journal of 0.3.2 with the
// command line). Usage: node test/make-concepts-journal.mjs <out.wal>
import { writeFileSync } from "node:fs";
import { docsOf, readRoom, textOf } from "./helpers.mjs";
import { getPath, loadFrames, parseLine, rechain, rewriteProjections, rewriteRecords, saveFrames } from "./forge.mjs";

export const NEW_LINES = [
  { kind: "concept", local_id: "cpt", label: "the stream", aliases: ["stream", "the stream"] },
  { kind: "definition", local_id: "def", concept: "cpt", text: "What oa says.", scope: { domain: "test" }, based_on: ["oa"] },
  { kind: "claim", local_id: "ca", text: "A by oa.", subject: "s", stance: "reported", based_on: ["oa"], concept_refs: [{ concept: "cpt", polarity: "asserted", scope: { part: "one" } }] },
  { kind: "claim", local_id: "cb", text: "B by ob.", subject: "s", stance: "reported", based_on: ["ob"], concept_refs: [{ concept: "cpt", polarity: "asserted", scope: { part: "one" } }] },
  { kind: "same_as", local_id: "sa", from: "ca", to: "cb", concept: "cpt", scope: { part: "one" }, grounds: [{ record: "oa", polarity: "asserted" }, { record: "def", polarity: "asserted" }] },
];

export async function streamWithConcepts() {
  const docs = docsOf("valid/stream-context-checkpoints.docs");
  const frames = loadFrames(textOf(readRoom("inputs/valid/stream-context-checkpoints.wal")));
  const lines = getPath(frames[2], "body.command.lines");
  const accepted = getPath(frames[2], "body.outcome.result.accepted");
  for (const l of NEW_LINES) {
    lines.push(parseLine(JSON.stringify(l)));
    accepted.push("00".repeat(32));
  }
  const evidence = new Map();
  await rewriteRecords(frames, docs, new Map(), evidence);
  await rewriteProjections(frames, docs, evidence);
  await rechain(frames, { reseal: true });
  return saveFrames(frames);
}

if (process.argv[2] !== undefined) {
  writeFileSync(process.argv[2], await streamWithConcepts());
  console.log(`wrote ${process.argv[2]}`);
}
