//! Presentation of the original durable receipt and the current journal head.
//! Only tools already authorized for the actor may submit or query here.
use sbgk_core::audit::state::{validate_identifier, AuditState};
use serde_json::{json, Value};

pub(crate) fn status(state: &AuditState, actor: &str, id: &str) -> Value {
    state.submission_status(actor, id).unwrap_or_else(|e| json!({"status":"error","code":"BAD_ARGUMENT","error":e.to_json()}))
}

pub(crate) fn conflict() -> Value {
    json!({"status":"error","code":"IDEMPOTENCY_KEY_CONFLICT","message":"submission_id was already committed for different content"})
}

pub(crate) fn ack(state: &AuditState, actor: &str, id: &str, replayed: bool, mut reply: Value) -> Value {
    if replayed && reply["error"]["field"] == "submission_id" {
        return conflict();
    }
    let receipt = status(state, actor, id);
    if receipt["found"] != true || (replayed && reply["status"] == "error" && receipt["status"] != "REFUSED") {
        return reply;
    }
    if replayed {
        match reply["status"].as_str() {
            Some("REVOKED") => {
                if let Some((since, fell, quotes)) = state.submission_withdrawal(actor, id) {
                    reply["since"] = json!(since);
                    reply["fell"] = json!(fell);
                    reply["quotes_gone"] = json!(quotes);
                    reply["report"] = json!(format!("audit_fallen with since={since}"));
                }
            }
            Some("PUT") => {
                if let Some(count) = state.submission_document_count(actor, id) {
                    reply["documents"] = json!(count);
                }
            }
            _ => {}
        }
    }
    reply["submission_id"] = json!(id);
    reply["replayed"] = json!(replayed);
    reply["wal_head"] = receipt["current_wal_head"].clone();
    for k in [
        "frame_seq",
        "frame_seqs",
        "committed_wal_head",
        "request_hash",
        "accepted_count",
        "prefix_contiguous",
        "accepted_prefix_len",
        "accepted_ids",
        "failed_index",
    ] {
        reply[k] = receipt[k].clone();
    }
    reply
}

pub(crate) fn named_submit(state: &mut AuditState, actor: &str, id: &str, task: &str, lines: &[Value], relay: bool) -> Value {
    for (value, field) in [(id, "submission_id"), (task, "task")] {
        if let Err(e) = validate_identifier(value, field) {
            return json!({"status":"error","code":"BAD_ARGUMENT","error":e.to_json()});
        }
    }
    let replayed = status(state, actor, id)["found"] == true;
    let scope = state.scope_of_lines(actor, task, lines);
    let report = if relay { state.submit_records_relay(id, actor, task, &scope, lines) } else { state.submit_records_id(id, actor, task, &scope, lines) };
    let accepted = report.accepted.iter().map(|r| sbgk_core::hash::to_hex(&r.0)).collect::<Vec<_>>();
    let reply = match report.error {
        Some(e) if replayed && e.field.as_deref() == Some("submission_id") => return conflict(),
        Some(e) => json!({"status":"REPAIR_REQUIRED","accepted":accepted,"failed_index":report.failed_index,"error":e.to_json()}),
        None => json!({"status":"COMMITTED","accepted":accepted}),
    };
    ack(state, actor, id, replayed, reply)
}
