//! Receipt projection for opted-in rules-6 Swarm submissions. A begin without
//! a matching end is durable evidence of an attempt, never a licence to retry it.
use super::*;
use std::collections::BTreeMap;

const PREFIX: &str = "swarm-receipt/1:";
type Key = (String, String);

#[derive(Default)]
pub(super) struct Index {
    active: Option<Key>,
    rows: BTreeMap<Key, Row>,
}
#[derive(Clone)]
pub(super) struct Row {
    key: Key,
    task: String,
    digest: String,
    first: usize,
    last: Option<usize>,
    parts: Vec<usize>,
    accepted: Vec<String>,
    slots: Vec<Value>,
    positions: Option<Vec<usize>>,
    completion: Option<&'static str>,
    failed: Option<usize>,
    repair: Option<String>,
}

fn digest(v: &Value) -> String {
    to_hex(&sha256(to_jcs(v).as_bytes()))
}
fn marker(key: &Key, phase: &str) -> String {
    format!("{PREFIX}{phase}:{}", digest(&json!([key.0, key.1])))
}
fn slot(line: &Value) -> Value {
    line["local_id"].as_str().map_or(Value::Null, |s| json!(digest(&json!(s))))
}
fn invalid() -> KernelError {
    bad("swarm_receipt", "inconsistent Swarm submission checkpoint")
}
fn number(v: &Value) -> KResult<usize> {
    v.as_u64().and_then(|v| usize::try_from(v).ok()).ok_or_else(invalid)
}

impl Row {
    fn terminal(&self, fail: Option<usize>, scope: Option<&str>) -> Value {
        json!({"actor":self.key.0,"id":self.key.1,"task":self.task,"digest":self.digest,
            "begin_seq":self.first,"frame_seqs":self.parts,"accepted_ids":self.accepted,
            "accepted_line_indices":self.positions,"outcome":self.completion,"failed_index":fail,"repair_scope":scope})
    }

    fn status(&self, heads: &[Hash]) -> KResult<Value> {
        let current = heads.last().ok_or_else(invalid)?;
        let closed = self.last.is_some();
        let part = self.last.or_else(|| self.parts.last().copied()).unwrap_or(self.first);
        let accepted = self.accepted.len();
        let contiguous = closed
            && self.positions.as_ref().is_some_and(|ps| ps.iter().copied().eq(0..accepted))
            && if self.completion == Some("COMMITTED") { accepted == self.slots.len() } else { self.failed == Some(accepted) };
        let state = if !closed {
            "INCOMPLETE"
        } else if self.completion == Some("COMMITTED") {
            "COMMITTED"
        } else if accepted == 0 {
            "REFUSED"
        } else {
            "PARTIAL"
        };
        let mut status = json!({"found":true,"status":state,"task_id":self.task,"submission_id":self.key.1,
            "request_hash":self.digest,"batch_request_hash":self.digest,"begin_seq":self.first,"end_seq":self.last,
            "frame_seqs":self.parts,"accepted_ids":self.accepted,"accepted_count":accepted,
            "accepted_line_indices":self.positions,"accepted_prefix_len":contiguous.then_some(accepted),
            "prefix_contiguous":contiguous,"failed_index":closed.then_some(self.failed),"repair_scope":closed.then_some(&self.repair),
            "committed_wal_head":to_hex(heads.get(part).ok_or_else(invalid)?),"current_wal_head":to_hex(current)});
        if !closed {
            status["resubmit"] = json!(false);
        }
        Ok(status)
    }

    fn push(&mut self, n: usize, p: &Value) -> KResult<()> {
        let op = &p["command"];
        let result = &p["outcome"]["result"];
        let id = string(p, "submission_id")?;
        self.parts.push(n);
        if op["kind"] == "submit" {
            if p["actor"] != self.key.0 || op["directive"] != self.task || !op["allowed_records"].is_array() {
                return Err(invalid());
            }
            if let Some(ids) = result["accepted"].as_array() {
                if ids.len() > op["lines"].as_array().ok_or_else(invalid)?.len() {
                    return Err(invalid());
                }
                for (i, r) in ids.iter().enumerate() {
                    let r = r.as_str().ok_or_else(invalid)?;
                    self.accepted.push(r.to_owned());
                    if let Some(indices) = self.positions.as_mut() {
                        let token = slot(&op["lines"][i]);
                        let mut hits = self.slots.iter().enumerate().filter(|(_, s)| **s == token);
                        match (hits.next(), hits.next()) {
                            (Some((index, _)), None) if !token.is_null() && !indices.contains(&index) => indices.push(index),
                            _ => self.positions = None,
                        }
                    }
                }
            }
        }
        if result["checkpointed"] == true {
            let ck = &op["checkpoint"];
            let ctx = &ck["context"];
            if id.starts_with(&format!("{}#repair", self.task)) && p["actor"] == "kernel" && ctx["task_id"] == self.task && ctx["agent"] == self.key.0 {
                // Derive the first refusal and recovery policy independently of the reply.
                let mut first = None;
                for field in ["refused", "excluded"] {
                    for mark in ctx[field].as_array().ok_or_else(invalid)? {
                        let index = number(&mark["index"])?;
                        first = Some(first.map_or(index, |old: usize| old.min(index)));
                    }
                }
                self.failed = Some(first.ok_or_else(invalid)?);
                self.repair = Some(
                    match ctx.get("whole_answer") {
                        None => "rejected_items_only",
                        Some(Value::Bool(true)) => "whole_answer",
                        Some(Value::Bool(false)) => "accepted_prefix",
                        _ => return Err(invalid()),
                    }
                    .to_owned(),
                );
                self.completion = Some("REPAIR_REQUIRED");
            }
            if id.starts_with(&format!("{}#done", self.task))
                && p["actor"] == self.key.0
                && (ctx["task_id"] == self.task || ctx["relate"]["task_id"] == self.task)
            {
                self.completion = Some("COMMITTED");
            }
        }
        Ok(())
    }
}

impl Index {
    // Validate before append, install only after the durable write. Reuse the
    // same validation during replay. Intervening automatic seals are not parts.
    pub(super) fn next(&self, n: usize, p: &Value) -> KResult<Option<Row>> {
        let op = &p["command"];
        let id = string(p, "submission_id")?;
        let ck = &op["checkpoint"];
        let tag = ck["key"].as_str().unwrap_or("");
        let reserved = |v: &Value| v["key"].as_str().is_some_and(|k| k.starts_with(PREFIX));
        if reserved(op) || op["operations"].as_array().is_some_and(|ops| ops.iter().any(reserved)) {
            return Err(invalid());
        }
        if tag.starts_with(PREFIX) || (p["actor"] == "kernel" && id.starts_with(PREFIX)) {
            let ctx = &ck["context"];
            let key = (string(ctx, "actor")?.to_owned(), string(ctx, "id")?.to_owned());
            let task = string(ctx, "task")?.to_owned();
            let hash = string(ctx, "digest")?;
            if tag != id
                || p["actor"] != "kernel"
                || op["kind"] != "batch"
                || op["operations"] != json!([])
                || ck["from"] != 0
                || ck["to"] != 0
                || p["outcome"]["result"]["checkpointed"] != true
                || super::super::persistence::lower_hex(&ctx["digest"]).is_none()
                || key.0 == "kernel"
            {
                return Err(invalid());
            }
            if tag == marker(&key, "begin") {
                check_keys(ctx, &["actor", "id", "task", "digest", "slots"])?;
                if self.rows.contains_key(&key) {
                    return Err(invalid());
                }
                let slots = ctx["slots"].as_array().ok_or_else(invalid)?;
                if slots.iter().any(|s| !s.is_null() && super::super::persistence::lower_hex(s).is_none()) {
                    return Err(invalid());
                }
                return Ok(Some(Row {
                    key,
                    task,
                    digest: hash.into(),
                    first: n,
                    last: None,
                    parts: vec![],
                    accepted: vec![],
                    slots: slots.clone(),
                    positions: Some(vec![]),
                    completion: None,
                    failed: None,
                    repair: None,
                }));
            }
            if tag != marker(&key, "end") || self.active.as_ref() != Some(&key) {
                return Err(invalid());
            }
            let mut row = self.rows.get(&key).ok_or_else(invalid)?.clone();
            let fail = if ctx["failed_index"].is_null() { None } else { Some(number(&ctx["failed_index"])?) };
            let scope = ctx["repair_scope"].as_str();
            match row.completion {
                Some("COMMITTED") if fail.is_none() && scope.is_none() => {}
                Some("REPAIR_REQUIRED") if fail == row.failed && scope == row.repair.as_deref() && fail.is_some_and(|i| i <= row.slots.len()) => {}
                _ => return Err(invalid()),
            }
            if row.terminal(fail, scope) != *ctx {
                return Err(invalid());
            }
            row.last = Some(n);
            return Ok(Some(row));
        }
        let Some(row) = self.active.as_ref().and_then(|k| self.rows.get(k)) else { return Ok(None) };
        if row.completion.is_some() || !id.starts_with(&format!("{}#", row.task)) || (p["actor"] != row.key.0 && p["actor"] != "kernel") {
            return Ok(None);
        }
        let mut changed = row.clone();
        changed.push(n, p)?;
        Ok(Some(changed))
    }

    pub(super) fn install(&mut self, row: Row) {
        self.active = if row.last.is_none() { Some(row.key.clone()) } else { None };
        self.rows.insert(row.key.clone(), row);
    }
    pub(super) fn status(&self, actor: &str, id: &str, heads: &[Hash]) -> Option<KResult<Value>> {
        self.rows.get(&(actor.into(), id.into())).map(|row| row.status(heads))
    }
}

impl AuditState {
    pub fn swarm_receipts_enabled(&self) -> bool {
        self.rules_version() == RULES_VERSION_6 && self.genesis_meta().and_then(|g| g.operator_meta.as_ref()).is_some_and(|m| m["swarm_receipts"] == 1)
    }

    /// Called only by the coordinator under the run lock, after checking the live lease.
    pub fn begin_swarm_submission(&mut self, actor: &str, id: &str, task: &str, lines: &[Value], hash: &str) -> KResult<()> {
        if !self.swarm_receipts_enabled() || self.submission_status(actor, id)?["found"] == true {
            return Err(invalid());
        }
        let mark = marker(&(actor.to_owned(), id.to_owned()), "begin");
        let ck = json!({"key":mark,"from":0,"to":0,"context":{"actor":actor,"id":id,"task":task,"digest":hash,
            "slots":lines.iter().map(slot).collect::<Vec<_>>()}});
        self.submit_operations_id(&mark, "kernel", &[], Some(ck))?;
        Ok(())
    }

    pub fn finish_swarm_submission(&mut self, actor: &str, id: &str, reply: &Value) -> KResult<()> {
        let key = (actor.to_owned(), id.to_owned());
        let row = self.swarm_index.rows.get(&key).ok_or_else(invalid)?;
        if row.completion.is_none() || reply["status"] != row.completion.unwrap_or("") {
            return Err(invalid());
        }
        let fail = reply["failed_index"].as_u64().map(|v| v as usize);
        let ctx = row.terminal(fail, reply["repair_scope"].as_str());
        let mark = marker(&key, "end");
        let ck = json!({"key":mark,"from":0,"to":0,"context":ctx});
        self.submit_operations_id(&mark, "kernel", &[], Some(ck))?;
        Ok(())
    }
}
