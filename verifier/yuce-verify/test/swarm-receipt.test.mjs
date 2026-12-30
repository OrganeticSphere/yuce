// Focused receipt checks. Real complete and interrupted journals are exercised
// through the built command by the CLI integration suite.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

// Test the implementation shipped in the standalone bundle. Expose its
// internal binding in this in-memory module only, keeping the CLI API intact.
const bundle = readFileSync(new URL("../dist/yuce-verify.mjs", import.meta.url), "utf8");
const moduleText = bundle + "\nexport { SwarmReceipts };\n";
const { SwarmReceipts } = await import("data:text/javascript;base64," + Buffer.from(moduleText).toString("base64"));
const sha = bytes => createHash("sha256").update(bytes).digest();
const digest = value => sha(JSON.stringify(value)).toString("hex");
const asMaps = v => Array.isArray(v) ? v.map(asMaps) :
  v && typeof v === "object" ? new Map(Object.entries(v).map(([k,x]) => [k,asMaps(x)])) : v;

function fixture() {
  const common = { actor: "worker", id: "try-1", task: "T1", digest: digest("request") };
  const identity = digest([common.actor, common.id]);
  const mark = (phase, data) => checkpoint("kernel", "swarm-receipt/1:" + phase + ":" + identity, {...common,...data});
  function checkpoint(actor, id, context) {
    return {actor, submission_id:id, command:{kind:"batch", operations:[], checkpoint:{key:id, from:0, to:0, context}},
      outcome:{result:{checkpointed:true}}};
  }
  const accepted = [digest("one"),digest("three")];
  return [
    {rules_version:"r2r-audit-rules/6", operator_meta:{swarm_receipts:1}},
    mark("begin",{slots:["a","b","c"].map(digest)}),
    {actor:"worker",submission_id:"T1#1",command:{kind:"submit",directive:"T1",allowed_records:[],lines:[{local_id:"a"},{local_id:"c"}]},
      outcome:{result:{accepted}}},
    checkpoint("kernel","T1#repair1",{task_id:"T1",agent:"worker",refused:[{index:1}],excluded:[]}),
    mark("end",{begin_seq:1,frame_seqs:[2,3],accepted_ids:[...accepted],accepted_line_indices:[0,2],
      outcome:"REPAIR_REQUIRED",failed_index:1,repair_scope:"rejected_items_only"}),
  ];
}
async function check(rows) {
  const reader = new SwarmReceipts({sha256: async bytes => sha(bytes)});
  for (const [n, body] of rows.entries()) await reader.frame(n, asMaps(body));
}
test("Swarm accepts complete and incomplete attempts, and preserves earlier journal rules", async () => {
  const rows = fixture();
  for (let i = 1; i <= rows.length; i++) await check(rows.slice(0,i));
  rows[4].command.checkpoint.context.failed_index = 0;
  delete rows[0].operator_meta.swarm_receipts;
  await check(rows);
  rows[0] = {rules_version:"r2r-audit-rules/5",operator_meta:{swarm_receipts:1}};
  await check(rows);
});
for (const [field, wrong] of Object.entries({
  begin_seq:0,frame_seqs:[2],accepted_ids:[digest("other")],accepted_line_indices:[0,1],
  failed_index:2,repair_scope:"whole_answer",outcome:"COMMITTED",actor:"another",digest:digest("different"),
})) {
  test("Swarm rejects inconsistent " + field, async () => {
    const rows = fixture();
    rows[4].command.checkpoint.context[field] = wrong;
    await assert.rejects(check(rows), /SWARM_RECEIPT_INVALID/);
  });
}
test("Swarm requires the matching begin and terminal task frame, and closes once", async () => {
  const [g,b,s,r,e] = fixture();
  for (const rows of [[g,e],[g,b,b],[g,b,s,e],[g,b,s,r,e,e]]) {
    await assert.rejects(check(rows), /SWARM_RECEIPT_INVALID/);
  }
});
