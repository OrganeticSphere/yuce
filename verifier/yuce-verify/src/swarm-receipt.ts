// Rules 6 only. Reconstruct membership and positions from the physical frames.
// A prefix may end at any time. Only a checked end completes an attempt.
import type { HashAdapter } from "./hash.ts";
import { toHex, utf8 } from "./hash.ts";
import type { JsonObject, JsonValue } from "./json.ts";
import { hasExactKeys, isHashText, isObject, jcs } from "./json.ts";

const prefix = "swarm-receipt/1:";
function requirePart(ok: unknown): asserts ok {
  if (!ok) throw new Error("SWARM_RECEIPT_INVALID");
}
function field(v: JsonValue | undefined, key: string): JsonValue | undefined {
  return isObject(v) ? v.get(key) : undefined;
}
function name(o: JsonObject, k: string): string {
  const s = o.get(k);
  requirePart(typeof s === "string" && s.trim().length > 0 && utf8(s).length <= 1024 && !/[\u0000-\u001f\u007f-\u009f]/u.test(s));
  return s;
}
function reserved(v: JsonValue | undefined): boolean {
  const key = field(v, "key");
  return typeof key === "string" && key.startsWith(prefix);
}
interface Pending {
  actor: string;
  task: string;
  id: string;
  digest: string;
  slots: JsonValue[];
  first: number;
  parts: number[];
  ids: string[];
  positions: number[] | null;
  completion: string | null;
  failed: number | null;
  scope: string | null;
}

export class SwarmReceipts {
  private enabled = false;
  private readonly seen = new Set<string>();
  private open: Pending | null = null;
  constructor(private readonly adapter: HashAdapter) {}
  private async digest(v: JsonValue): Promise<string> {
    return toHex(await this.adapter.sha256(utf8(jcs(v))));
  }

  async frame(n: number, body: JsonObject): Promise<void> {
    if (n === 0) {
      this.enabled = body.get("rules_version") === "r2r-audit-rules/6" && field(body.get("operator_meta"), "swarm_receipts") === 1;
      return;
    }
    if (!this.enabled) return;
    const actor = name(body, "actor");
    const id = name(body, "submission_id");
    const cmd = body.get("command");
    const ck = field(cmd, "checkpoint");
    const ctx = field(ck, "context");
    const ops = field(cmd, "operations");
    const result = field(body.get("outcome"), "result");
    requirePart(!reserved(cmd) && !(Array.isArray(ops) && ops.some(reserved)));
    const r = this.open;
    if (reserved(ck) || (actor === "kernel" && id.startsWith(prefix))) {
      requirePart(actor === "kernel" && field(ck, "key") === id && field(cmd, "kind") === "batch" &&
        Array.isArray(ops) && ops.length === 0 && field(ck, "from") === 0 && field(ck, "to") === 0 &&
        field(result, "checkpointed") === true && isObject(ctx));
      const a = name(ctx, "actor");
      const key = name(ctx, "id");
      const task = name(ctx, "task");
      const digest = ctx.get("digest");
      requirePart(a !== "kernel" && isHashText(digest));
      const identity = await this.digest([a, key]);
      if (id === prefix + "begin:" + identity) {
        requirePart(hasExactKeys(ctx, ["actor", "id", "task", "digest", "slots"]) && !this.seen.has(identity));
        const slots = ctx.get("slots");
        requirePart(Array.isArray(slots) && slots.every(s => s === null || isHashText(s)));
        this.seen.add(identity);
        this.open = {actor: a, task, id: key, digest, first: n, slots, parts: [], ids: [], positions: [], completion: null, failed: null, scope: null};
        return;
      }
      requirePart(id === prefix + "end:" + identity && r && r.id === key && r.actor === a && r.digest === digest && r.task === task);
      requirePart(hasExactKeys(ctx, ["actor", "id", "task", "digest", "begin_seq", "frame_seqs", "accepted_ids",
        "accepted_line_indices", "outcome", "failed_index", "repair_scope"]));
      requirePart(ctx.get("begin_seq") === r.first && r.completion !== null && ctx.get("outcome") === r.completion);
      for (const [k,v] of [["frame_seqs",r.parts],["accepted_ids",r.ids],["accepted_line_indices",r.positions]] as const) {
        const stored = ctx.get(k);
        requirePart(stored !== undefined && jcs(stored) === jcs(v));
      }
      const failed = ctx.get("failed_index");
      const scope = ctx.get("repair_scope");
      requirePart(failed === r.failed && scope === r.scope && (failed === null || failed <= r.slots.length));
      this.open = null;
      return;
    }
    if (!r || r.completion !== null || !id.startsWith(r.task + "#") || (actor !== r.actor && actor !== "kernel")) return;
    r.parts.push(n);
    if (field(cmd, "kind") === "submit") {
      requirePart(actor === r.actor && field(cmd, "directive") === r.task && Array.isArray(field(cmd, "allowed_records")));
      const ids = field(result, "accepted");
      const lines = field(cmd, "lines");
      if (Array.isArray(ids)) {
        requirePart(Array.isArray(lines) && ids.length <= lines.length);
        for (const [i,record] of ids.entries()) {
          requirePart(isHashText(record));
          r.ids.push(record);
          if (r.positions !== null) {
            const local = field(lines[i], "local_id");
            const slot = typeof local === "string" ? await this.digest(local) : null;
            const pos = r.slots.indexOf(slot);
            if (slot === null || pos < 0 || r.slots.lastIndexOf(slot) !== pos || r.positions.includes(pos)) r.positions = null;
            else r.positions.push(pos);
          }
        }
      }
    }
    if (field(result, "checkpointed") === true) {
      const same = field(ctx, "task_id") === r.task;
      if (id.startsWith(r.task + "#repair") && actor === "kernel" && same && field(ctx, "agent") === r.actor) {
        for (const k of ["refused", "excluded"]) {
          const marks = field(ctx, k);
          requirePart(Array.isArray(marks));
          for (const mark of marks) {
            const index = field(mark, "index");
            requirePart(typeof index === "number" && Number.isSafeInteger(index) && index >= 0);
            r.failed = r.failed === null ? index : Math.min(r.failed, index);
          }
        }
        requirePart(r.failed !== null);
        const whole = field(ctx, "whole_answer");
        requirePart(whole === undefined || typeof whole === "boolean");
        r.scope = whole === undefined ? "rejected_items_only" : whole ? "whole_answer" : "accepted_prefix";
        r.completion = "REPAIR_REQUIRED";
      }
      if (id.startsWith(r.task + "#done") && actor === r.actor && (same || field(field(ctx, "relate"), "task_id") === r.task)) r.completion = "COMMITTED";
    }
  }
}
