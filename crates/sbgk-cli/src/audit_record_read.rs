//! Guarded single-slice record reading for `audit-read record` (CLI) and `audit_record` (MCP).
//!
//! Read contract:
//! - Exactly one verified slice per call: either under the live server's unpoisoned `Mutex<Run>`
//!   (`STATE_LOCK_POISONED` refusal without recovering an unverified `Run`) or from one bounded
//!   cryptographic WAL replay (`TORN_WAL_TAIL` refusal when trailing torn bytes exist with no
//!   active writer).
//! - Strict check ordering before target lookup or record serialization:
//!   1. Authorization / role and argument schema/types/unknown keys (`FORBIDDEN` / `BAD_ARGUMENT`).
//!   2. Lock / slice verification (`STATE_LOCK_POISONED` / `WAL_VERIFICATION_FAILED` /
//!      `TORN_WAL_TAIL` / `UNVERIFIED_UNJOURNALED_STATE`).
//!   3. `expect_run_id` (`RUN_ID_MISMATCH`) then `expect_wal_head` (`HEAD_MISMATCH`).
//!   4. Shared `snapshot::resolve_target_tokens` (`BAD_TARGET_IDENTIFIER`, `UNKNOWN_TARGET_RECORD`,
//!      `AMBIGUOUS_RECORD_PREFIX`).
//! - Fail-closed error envelope: `{"status": "error", "error": {"code": ..., "message": ...}}`
//!   using strictly static messages (zero echo of raw request values, journal `run_id`/`wal_head`,
//!   file paths, or replay diagnostics) and zero record fields.
//! - Success adds `run_id`, `wal_head`, and `entry_count` from the exact same slice.
//! - Default redaction (`redact_withdrawn = true`, CLI without `--include-withdrawn-text`):
//!   - Ungrounded `Observe`: omits `quote`, sets `quote_redacted: true`, clears `terms` to `[]`,
//!     and rebuilds `body` from a closed non-textual structural allow-list, preserving structural
//!     fields, `projection`, `dependents_direct`, and `quote_binding` with cause.
//!   - Standing `Observe` under historical `r2r-audit-genesis/1` when overlapping revoked bytes on
//!     the exact same `(doc_id, version)` actually trigger `[withheld]` masking: keeps only masked
//!     `quote`, closed structural `body` with masked `body.exact_quote`, and empty `terms` (omitting
//!     arbitrary `terms` and `local_id` so adjacent/nested/partial revocations cannot leak via
//!     component terms). Ordinary standing records (disjoint occurrences, other docs, other
//!     versions, and modern `/3`..`/5` journals) remain untouched.
//!   - Explicit raw access (`--include-withdrawn-text` in CLI, or `redact_withdrawn: false` by a
//!     personally authenticated `Role::Owner` in `audit-serve`): preserves legacy raw text while
//!     still stamping `run_id`, `wal_head`, `entry_count`, and `quote_redacted: false`.

use sbgk_core::audit::snapshot::{resolve_target_tokens, snapshot_error_json};
use sbgk_core::audit::state::AuditState;
use sbgk_core::audit::{read, AuditStore, RecordId, RecordKind, RecordView};
use sbgk_core::hash::{to_hex, Hash};
use serde_json::{json, Map, Value};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RecordReadRequest {
    pub record_token: String,
    pub expect_run_id: Option<String>,
    pub expect_wal_head: Option<String>,
    pub redact_withdrawn: bool,
}

/// Fail-closed pure error envelope with static diagnostic text only (never echoes request tokens,
/// journal identities, paths, or replay error messages).
pub(crate) fn record_err(code: &'static str, message: &'static str) -> Value {
    snapshot_error_json(code, message)
}

pub(crate) fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validates MCP `audit_record` arguments and role authorization before acquiring state lock or
/// performing any target lookup.
///
/// Allowed keys: `record` (required string), `expect_run_id` (optional string),
/// `expect_wal_head` (optional 64-lowercase-hex string), `redact_withdrawn` (optional boolean,
/// default `true`), and per-call transport `auth_token` (optional string per Contract v0.1 R8).
pub(crate) fn parse_mcp_record_args(args: &Value, is_personal_owner: bool) -> Result<RecordReadRequest, Value> {
    let Some(map) = args.as_object() else {
        return Err(record_err("BAD_ARGUMENT", "arguments must be a JSON object"));
    };

    const ALLOWED_KEYS: [&str; 5] = ["record", "expect_run_id", "expect_wal_head", "redact_withdrawn", "auth_token"];
    for key in map.keys() {
        if !ALLOWED_KEYS.contains(&key.as_str()) {
            return Err(record_err("BAD_ARGUMENT", "unknown argument for audit_record"));
        }
    }
    if let Some(tok) = map.get("auth_token") {
        if !tok.is_string() {
            return Err(record_err("BAD_ARGUMENT", "'auth_token' must be a string"));
        }
    }

    let redact_withdrawn = match map.get("redact_withdrawn") {
        None => true,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(record_err("BAD_ARGUMENT", "'redact_withdrawn' must be a boolean")),
    };

    if !is_personal_owner {
        return Err(record_err("FORBIDDEN", "audit_record requires a personally authenticated owner"));
    }

    let record_token = match map.get("record") {
        Some(Value::String(s)) => s.clone(),
        None => return Err(record_err("BAD_ARGUMENT", "missing required record identifier")),
        Some(_) => return Err(record_err("BAD_ARGUMENT", "'record' must be a string")),
    };

    let expect_run_id = match map.get("expect_run_id") {
        None => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(record_err("BAD_ARGUMENT", "'expect_run_id' must be a string")),
    };

    let expect_wal_head = match map.get("expect_wal_head") {
        None => None,
        Some(Value::String(s)) if is_lower_hex_64(s) => Some(s.clone()),
        Some(_) => return Err(record_err("BAD_ARGUMENT", "'expect_wal_head' must be 64 lowercase hex digits")),
    };

    Ok(RecordReadRequest { record_token, expect_run_id, expect_wal_head, redact_withdrawn })
}

/// Evaluates an already-validated MCP `audit_record` request against an unpoisoned live `AuditState`.
pub(crate) fn mcp_audit_record_on_state(state: &AuditState, req: &RecordReadRequest) -> Value {
    let (Some(wal_head), Some(entry_count)) = (state.wal_head(), state.entries()) else {
        return record_err("UNVERIFIED_UNJOURNALED_STATE", "live audit state is not backed by a verified journal");
    };
    if entry_count == 0 {
        return record_err("UNVERIFIED_UNJOURNALED_STATE", "live audit state is not backed by a verified journal");
    }
    match eval_verified_record(state, wal_head, entry_count, req) {
        Ok(v) | Err(v) => v,
    }
}

fn emit_and_exit(out: &Value, pretty: bool, code: i32) -> ! {
    if pretty {
        println!("{}", serde_json::to_string_pretty(out).expect("JSON"));
    } else {
        println!("{out}");
    }
    std::process::exit(code);
}

/// CLI `audit-read record` entry point over a single verified WAL replay.
#[allow(clippy::too_many_arguments)]
pub(crate) fn cmd_audit_read_record(
    wal: Option<&str>,
    record: Option<&str>,
    expect_run_id: Option<&str>,
    expect_wal_head: Option<&str>,
    include_withdrawn_text: bool,
    pretty: bool,
    duplicates: &[String],
    disallowed_flag: Option<&str>,
) -> ! {
    if !duplicates.is_empty() {
        emit_and_exit(&record_err("BAD_ARGUMENT", "duplicate flag is not allowed for 'audit-read record'"), pretty, 1);
    }
    if disallowed_flag.is_some() {
        emit_and_exit(&record_err("BAD_ARGUMENT", "unsupported flag for 'audit-read record'"), pretty, 1);
    }
    let Some(wal) = wal.filter(|s| !s.is_empty()) else {
        emit_and_exit(&record_err("BAD_ARGUMENT", "missing required journal path"), pretty, 1);
    };
    let Some(record_str) = record else {
        emit_and_exit(&record_err("BAD_ARGUMENT", "missing required record identifier"), pretty, 1);
    };
    if let Some(head) = expect_wal_head {
        if !is_lower_hex_64(head) {
            emit_and_exit(&record_err("BAD_ARGUMENT", "'expect_wal_head' must be 64 lowercase hex digits"), pretty, 1);
        }
    }
    let req = RecordReadRequest {
        record_token: record_str.to_string(),
        expect_run_id: expect_run_id.map(str::to_string),
        expect_wal_head: expect_wal_head.map(str::to_string),
        redact_withdrawn: !include_withdrawn_text,
    };

    let (state, journal, entries, _) = match read::journal_points(Path::new(wal), &[]) {
        Ok(read) => read,
        Err(_) => {
            emit_and_exit(&record_err("WAL_VERIFICATION_FAILED", "journal verification failed"), pretty, 1);
        }
    };
    if !journal.live && journal.bytes != journal.complete_bytes {
        emit_and_exit(&record_err("TORN_WAL_TAIL", "journal has an unverified trailing torn tail with no active writer"), pretty, 1);
    }
    if entries == 0 {
        emit_and_exit(&record_err("WAL_VERIFICATION_FAILED", "journal verification failed"), pretty, 1);
    }

    match eval_verified_record(&state, journal.wal_head, entries, &req) {
        Ok(mut out) => {
            if journal.live {
                out["live"] = super::audit_mcp::live_read(entries, Some(journal.in_flight_bytes));
            }
            emit_and_exit(&out, pretty, 0);
        }
        Err(err) => emit_and_exit(&err, pretty, 1),
    }
}

fn static_target_error(code: &'static str) -> Value {
    let msg = match code {
        "BAD_TARGET_IDENTIFIER" => "record identifier must be 64 lowercase hex digits or '@' followed by 16 lowercase hex digits",
        "UNKNOWN_TARGET_RECORD" => "target record does not exist in this verified slice",
        "AMBIGUOUS_RECORD_PREFIX" => "short record prefix matches multiple records in this verified slice",
        _ => "target record resolution failed",
    };
    record_err(code, msg)
}

/// Core single-slice evaluation shared identically by CLI `audit-read record` and MCP `audit_record`.
pub(crate) fn eval_verified_record(state: &AuditState, wal_head: Hash, entry_count: usize, req: &RecordReadRequest) -> Result<Value, Value> {
    let run_id = state.run_id();
    let wal_head_hex = to_hex(&wal_head);

    // 1. Expectation guards BEFORE resolving target id or inspecting any record (static messages only).
    if let Some(exp_run) = req.expect_run_id.as_deref() {
        if exp_run != run_id {
            return Err(record_err("RUN_ID_MISMATCH", "journal run_id does not match expected run_id"));
        }
    }
    if let Some(exp_head) = req.expect_wal_head.as_deref() {
        if exp_head != wal_head_hex {
            return Err(record_err("HEAD_MISMATCH", "journal wal_head does not match expected wal_head"));
        }
    }

    // 2. Collect single-slice record inventory once and resolve target with shared kernel resolver.
    let shared = state.records_shared(0);
    let all_ids: Vec<RecordId> = shared.iter().map(|r| r.id).collect();
    let resolved = resolve_target_tokens(std::slice::from_ref(&req.record_token), &all_ids).map_err(|(code, _)| static_target_error(code))?;
    let target_id = resolved[0];
    let Some(r) = shared.iter().find(|rec| rec.id == target_id).map(std::sync::Arc::as_ref) else {
        return Err(static_target_error("UNKNOWN_TARGET_RECORD"));
    };

    let meta = SliceMeta { run_id, wal_head_hex: &wal_head_hex, entry_count };
    let grounded = state.is_grounded(&target_id);
    if r.kind == RecordKind::Observe {
        Ok(serialize_observe(state, &shared, r, grounded, &meta, req.redact_withdrawn))
    } else {
        Ok(serialize_non_observe(state, r, grounded, &meta))
    }
}

struct SliceMeta<'a> {
    run_id: &'a str,
    wal_head_hex: &'a str,
    entry_count: usize,
}

/// Builds a closed non-textual structural `Observe` body (no `terms`, no `local_id`, no raw quote).
/// When `masked_quote` is `Some`, inserts `"exact_quote": masked_quote` for a masked standing
/// `r2r-audit-genesis/1` overlap record.
fn build_closed_observe_body(r: &RecordView, fate: Option<&Value>, masked_quote: Option<&str>) -> Value {
    let mut clean_body = Map::new();
    clean_body.insert("kind".into(), json!("observe"));
    if let Some(doc) = r.doc_id.as_deref().or_else(|| fate.and_then(|f| f["doc_id"].as_str())) {
        clean_body.insert("doc_id".into(), json!(doc));
    }
    if let Some(q) = masked_quote {
        clean_body.insert("exact_quote".into(), json!(q));
    }
    if let Some(ver) = r.body.get("document_version").and_then(Value::as_str).filter(|v| is_lower_hex_64(v)) {
        clean_body.insert("document_version".into(), json!(ver));
    }
    if let Some(ev) = r.body.get("evidence_id").and_then(Value::as_str).filter(|v| is_lower_hex_64(v)) {
        clean_body.insert("evidence_id".into(), json!(ev));
    }
    if let Some(at) = r.body.get("quote_at").and_then(Value::as_u64) {
        clean_body.insert("quote_at".into(), json!(at));
    }
    Value::Object(clean_body)
}

fn serialize_observe(
    state: &AuditState,
    shared: &[std::sync::Arc<RecordView>],
    r: &RecordView,
    grounded: bool,
    meta: &SliceMeta<'_>,
    redact_withdrawn: bool,
) -> Value {
    let id_hex = to_hex(&r.id.0);
    let fate = state.quote_fate(&r.id);

    if !grounded && redact_withdrawn {
        // Closed non-textual allow-list for `body`: never clone `r.body`, `r.quote`, or `r.terms`.
        let clean_body = build_closed_observe_body(r, fate.as_ref(), None);
        let mut out = json!({
            "status": "RECORD",
            "run_id": meta.run_id,
            "wal_head": meta.wal_head_hex,
            "entry_count": meta.entry_count,
            "id": id_hex,
            "short": r.id.short(),
            "kind": r.kind.name(),
            "author": r.author,
            "directive": r.directive,
            "doc_id": r.doc_id,
            "quote_redacted": true,
            "text": Value::Null,
            "terms": json!([]),
            "stance": Value::Null,
            "ends": Value::Null,
            "body": clean_body,
            "based_on": [],
            "grounded": false,
        });
        if let Value::Object(more) = read::record_projection(state, &r.id) {
            out.as_object_mut().expect("object").extend(more);
        }
        if !out["quote_binding"].is_object() {
            out["quote_binding"] = fate.unwrap_or_else(|| json!({"cause": "withdrawn"}));
        }
        return out;
    }

    // Standing observe (with optional historical `r2r-audit-genesis/1` overlap masking) or explicit raw access.
    let raw_quote = r.quote.as_deref().unwrap_or_default();
    let mut quote_val = json!(r.quote);
    let mut terms_val = json!(r.terms);
    let mut body_val = r.body.clone();
    let mut withheld_runs: Vec<(usize, usize)> = Vec::new();

    if grounded && redact_withdrawn && !state.is_v3() {
        if let Some(fate_val) = fate.as_ref() {
            let gone = exact_span_revoked_spans(state, shared, fate_val);
            if !gone.is_empty() {
                let (masked_quote, runs) = mask_exact_span_gone_bytes(raw_quote, fate_val, &gone);
                if !runs.is_empty() {
                    // When an overlap mask actually triggers under genesis/1, emit ONLY the masked
                    // quote, closed structural body with masked `exact_quote`, and empty `terms`
                    // (omitting arbitrary `terms` and `local_id` to prevent adjacent/nested/partial
                    // component leakage).
                    quote_val = json!(masked_quote);
                    terms_val = json!([]);
                    body_val = build_closed_observe_body(r, Some(fate_val), Some(&masked_quote));
                    withheld_runs = runs;
                }
            }
        }
    }

    let mut out = json!({
        "status": "RECORD",
        "run_id": meta.run_id,
        "wal_head": meta.wal_head_hex,
        "entry_count": meta.entry_count,
        "id": id_hex,
        "short": r.id.short(),
        "kind": r.kind.name(),
        "author": r.author,
        "directive": r.directive,
        "doc_id": r.doc_id,
        "quote": quote_val,
        "quote_redacted": false,
        "text": r.text,
        "terms": terms_val,
        "stance": r.status,
        "ends": Value::Null,
        "body": body_val,
        "based_on": [],
        "grounded": grounded,
    });
    if !withheld_runs.is_empty() {
        out["withheld"] = json!(withheld_runs.iter().map(|(a, z)| json!([a, z])).collect::<Vec<_>>());
    }
    if let Value::Object(more) = read::record_projection(state, &r.id) {
        out.as_object_mut().expect("object").extend(more);
    }
    out
}

fn serialize_non_observe(state: &AuditState, r: &RecordView, grounded: bool, meta: &SliceMeta<'_>) -> Value {
    let id = &r.id;
    let mut out = json!({
        "status": "RECORD",
        "run_id": meta.run_id,
        "wal_head": meta.wal_head_hex,
        "entry_count": meta.entry_count,
        "id": to_hex(&r.id.0),
        "short": r.id.short(),
        "kind": r.kind.name(),
        "author": r.author,
        "directive": r.directive,
        "doc_id": r.doc_id,
        "quote": r.quote,
        "text": r.text,
        "terms": r.terms,
        "stance": r.status,
        "ends": r.ends.as_ref().map(|(f, rel, t)| json!([to_hex(&f.0), rel, to_hex(&t.0)])),
        "body": r.body,
        "based_on": r.based_on.iter().map(|b| to_hex(&b.0)).collect::<Vec<_>>(),
        "grounded": grounded,
    });
    let annotation = sbgk_core::audit::quality::annotate(state, *id);
    if !annotation.is_null() {
        out["temporal_status"] = annotation;
    }
    let warnings = sbgk_core::audit::quality::stale::answer_warnings(state, *id);
    let status = sbgk_core::audit::quality::stale::answer_status(state, *id, !warnings.is_empty());
    if !status.is_null() {
        out["answer_status"] = status;
    }
    if !warnings.is_empty() {
        out["temporal_warnings"] = json!(warnings);
    }
    let withdrawn = sbgk_core::audit::quality::withdrawn_anchor::annotation(state, *id);
    if !withdrawn.is_null() {
        out["withdrawn_anchor"] = withdrawn;
    }
    if let Value::Object(more) = read::record_projection(state, id) {
        out.as_object_mut().expect("object").extend(more);
    }
    out
}

/// Collects revoked byte spans on the exact same `(doc_id, version)` under historical
/// `r2r-audit-genesis/1` (`!state.is_v3()` and `fate["cause"] == "revoked"`).
fn exact_span_revoked_spans(state: &AuditState, shared: &[std::sync::Arc<RecordView>], target_fate: &Value) -> Vec<(usize, usize)> {
    let (Some(doc), Some(version)) = (target_fate["doc_id"].as_str(), target_fate["version"].as_str()) else {
        return Vec::new();
    };
    let mut spans = Vec::new();
    for rec in shared {
        if rec.kind != RecordKind::Observe || state.is_grounded(&rec.id) {
            continue;
        }
        let Some(f) = state.quote_fate(&rec.id) else {
            continue;
        };
        if f["cause"].as_str() != Some("revoked") {
            continue;
        }
        if f["doc_id"].as_str() == Some(doc) && f["version"].as_str() == Some(version) {
            if let (Some(a), Some(z)) = (f["start"].as_u64(), f["end"].as_u64()) {
                if a < z {
                    spans.push((a as usize, z as usize));
                }
            }
        }
    }
    spans
}

fn floor_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn ceil_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

fn mask_exact_span_gone_bytes(quote: &str, fate: &Value, gone: &[(usize, usize)]) -> (String, Vec<(usize, usize)>) {
    let Some(start) = fate["start"].as_u64().map(|n| n as usize) else {
        return (quote.to_string(), Vec::new());
    };
    let end = start.saturating_add(quote.len());
    let mut rel_cut: Vec<(usize, usize)> = gone
        .iter()
        .filter(|(a, z)| *a < end && start < *z)
        .map(|(a, z)| {
            let ra = floor_char_boundary(quote, (*a).max(start) - start);
            let rz = ceil_char_boundary(quote, (*z).min(end) - start);
            (ra, rz)
        })
        .filter(|(ra, rz)| ra < rz)
        .collect();
    if rel_cut.is_empty() {
        return (quote.to_string(), Vec::new());
    }
    rel_cut.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (ra, rz) in rel_cut {
        match merged.last_mut() {
            Some(last) if ra <= last.1 => last.1 = last.1.max(rz),
            _ => merged.push((ra, rz)),
        }
    }
    let mut masked = String::new();
    let mut at = 0usize;
    let mut doc_runs = Vec::with_capacity(merged.len());
    for (ra, rz) in merged {
        masked.push_str(&quote[at..ra]);
        masked.push_str("[withheld]");
        doc_runs.push((start + ra, start + rz));
        at = rz;
    }
    masked.push_str(&quote[at..]);
    (masked, doc_runs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_arg_parser_enforces_roles_types_and_closed_keys_without_echo() {
        let valid = json!({"record": "@0123456789abcdef"});
        let non_owner = parse_mcp_record_args(&valid, false).unwrap_err();
        assert_eq!(non_owner["error"]["code"], "FORBIDDEN");

        let with_token = parse_mcp_record_args(&json!({"record": "@0123456789abcdef", "auth_token": "synthetic-owner-token-0001"}), true).unwrap();
        assert!(with_token.redact_withdrawn);

        let bad_token = parse_mcp_record_args(&json!({"record": "@0123456789abcdef", "auth_token": 123}), true).unwrap_err();
        assert_eq!(bad_token["error"]["code"], "BAD_ARGUMENT");

        let sentinel_key = "sentinel_unknown_key_xyz";
        let extra = json!({"record": "@0123456789abcdef", sentinel_key: 1});
        let err = parse_mcp_record_args(&extra, true).unwrap_err();
        assert_eq!(err["error"]["code"], "BAD_ARGUMENT");
        assert!(!err.to_string().contains(sentinel_key), "error message must not echo unknown key: {err}");

        for bad in [json!(null), json!("str"), json!([])] {
            let err = parse_mcp_record_args(&bad, true).unwrap_err();
            assert_eq!(err["error"]["code"], "BAD_ARGUMENT", "{bad}");
        }
    }

    #[test]
    fn shared_resolver_reports_ambiguous_prefix_without_echo_and_mask_is_utf8_safe() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        a[..8].copy_from_slice(&[0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89]);
        b[..8].copy_from_slice(&[0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89]);
        a[31] = 1;
        b[31] = 2;
        let ids = [RecordId(a), RecordId(b)];
        let err_code = resolve_target_tokens(&["@abcdef0123456789".into()], &ids).unwrap_err().0;
        assert_eq!(err_code, "AMBIGUOUS_RECORD_PREFIX");
        let sanitized = static_target_error(err_code);
        assert_eq!(sanitized["error"]["code"], "AMBIGUOUS_RECORD_PREFIX");
        assert!(!sanitized.to_string().contains("abcdef0123456789"));

        // Multi-byte UTF-8 cut widens outward rather than panicking.
        let quote = "A\u{00e9}B";
        let fate = json!({"doc_id": "d", "version": "v", "start": 10});
        let (masked, runs) = mask_exact_span_gone_bytes(quote, &fate, &[(12, 13)]);
        assert_eq!(masked, "A[withheld]B");
        assert_eq!(runs, vec![(11, 13)]);
    }
}
