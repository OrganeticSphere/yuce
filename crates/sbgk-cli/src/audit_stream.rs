//! `sbgk audit-stream`: a journal that takes its sources as they come (0.3.0, rules 4), written one step at a time or in a
//! single batch without a server. One agent keeps one journal: `start` writes a genesis without a document, `put` adds a source
//! or a new version of one, `submit` adds records over the sources its lines quote, `checkpoint` writes a context checkpoint
//! before the agent's context is compacted, `withdraw` takes back a quote or a text for a reason that is itself a source,
//! `seal` and `close` end the run as the server's do, and `batch` runs a JSONL stream of those steps under a single WAL
//! open/lock. `audit-read key`, `keys` and `checkpoint` read the journal back; `audit-verify` checks it.

use super::{fail, read, Args};
use sbgk_core::audit::onto::AuditOntology;
use sbgk_core::audit::records::{check_no_reserved_serde_key, inspect_batch_step_json, repeated_key_in_concept_line};
use sbgk_core::audit::state::{
    validate_doc_bytes, validate_doc_name, validate_identifier, validate_rules_version, validate_safe_integers, AuditState, GenesisSpec, RecordState,
    MAX_DOC_BYTES, MAX_SAFE_INT,
};
use sbgk_core::audit::{AuditStore, RecordId};
use sbgk_core::error::{Code, KernelError};
use sbgk_core::hash::{from_hex, sha256, to_hex};
use serde_json::value::RawValue;
use serde_json::{json, Map, Value};
use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

const STEPS: &str = "start, put, submit, checkpoint, withdraw, seal, close or batch";
/// Maximum buffered JSON response lines in `--sync batch` before forcing a durable `sync_wal()` + stdout flush.
const MAX_PENDING_ACKS: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq)]
enum SyncMode {
    Step,
    Batch,
}

fn abort_stdout_error(err: io::Error) -> ! {
    let _ = writeln!(io::stderr(), "sbgk: stdout write failed: {err}");
    std::process::exit(1)
}

fn emit_json_line(out: &mut impl Write, value: &Value, pretty: bool) -> io::Result<()> {
    if pretty {
        writeln!(out, "{}", serde_json::to_string_pretty(value).expect("JSON"))
    } else {
        writeln!(out, "{value}")
    }
}

fn emit_and_flush_stdout(value: &Value, pretty: bool) {
    let stdout = io::stdout();
    let mut handle = stdout.lock();
    if let Err(e) = emit_json_line(&mut handle, value, pretty).and_then(|()| handle.flush()) {
        abort_stdout_error(e);
    }
}

fn emit_pending_stdout(pending: &mut Vec<Value>, pretty: bool) {
    if pending.is_empty() {
        return;
    }
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    for line in pending.drain(..) {
        if let Err(e) = emit_json_line(&mut out, &line, pretty) {
            abort_stdout_error(e);
        }
    }
    if let Err(e) = out.flush() {
        abort_stdout_error(e);
    }
}

fn refused(wal: &str, step: &str, error: &KernelError) -> ! {
    emit_and_flush_stdout(&json!({"status": "REFUSED", "step": step, "wal": wal, "error": error.to_json()}), false);
    std::process::exit(1)
}

type StepResult<T> = Result<T, Box<KernelError>>;

fn bad_step(field: &str, msg: impl Into<String>) -> Box<KernelError> {
    Box::new(KernelError::new(Code::BadField, msg).field(field))
}

/// A file of JSON values: one array, or one value a line.
pub(super) fn json_lines(path: &str, flag: &str) -> Vec<Value> {
    let text = read_json_text(path, flag);
    if let Err(err) = check_no_reserved_serde_key(&text) {
        fail(&format!("--{flag} {path}: {}", err.message));
    }
    parse_json_lines(&text, path, flag)
}

fn read_checked_json_value_step(wal: &str, step: &str, path: &str, flag: &str) -> Value {
    read_checked_json_value_result(path, flag).unwrap_or_else(|e| refused(wal, step, &e))
}

fn read_checked_json_value_result(path: &str, field: &str) -> StepResult<Value> {
    let text = read_utf8_result(path, field)?;
    check_no_reserved_serde_key(&text)?;
    serde_json::from_str(&text).map_err(|e| bad_step(field, format!("{path}: not JSON: {e}")))
}

fn read_json_text(path: &str, flag: &str) -> String {
    String::from_utf8(read(path)).unwrap_or_else(|_| fail(&format!("--{flag} {path}: not UTF-8")))
}

fn parse_json_lines(text: &str, path: &str, flag: &str) -> Vec<Value> {
    if let Ok(Value::Array(values)) = serde_json::from_str::<Value>(text) {
        return values;
    }
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .enumerate()
        .map(|(n, line)| serde_json::from_str(line).unwrap_or_else(|e| fail(&format!("--{flag} {path}: line {} is not JSON: {e}", n + 1))))
        .collect()
}

fn parse_json_lines_result(text: &str, label: &str, field: &str) -> StepResult<Vec<Value>> {
    if let Ok(Value::Array(values)) = serde_json::from_str::<Value>(text) {
        return Ok(values);
    }
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .enumerate()
        .map(|(n, line)| serde_json::from_str(line).map_err(|e| bad_step(field, format!("{label}: line {} is not JSON: {e}", n + 1))))
        .collect()
}

/// Check each record's original JSON, using the same file contents that will be submitted.
fn repeated_key(text: &str) -> Option<KernelError> {
    match serde_json::from_str::<Vec<&RawValue>>(text) {
        Ok(lines) => lines.iter().find_map(|line| repeated_key_in_concept_line(line.get())),
        Err(_) => text.lines().find_map(repeated_key_in_concept_line),
    }
}

/// A record named by its whole id or by its short form `@` and sixteen digits.
pub(super) fn record_named(state: &AuditState, name: &str) -> RecordId {
    record_named_result(state, name).unwrap_or_else(|e| fail(&e.message))
}

fn record_named_result(state: &AuditState, name: &str) -> StepResult<RecordId> {
    let whole = from_hex(name.trim_start_matches('@')).map(RecordId).filter(|id| state.record(id).is_some());
    whole.or_else(|| state.record_by_short(name)).ok_or_else(|| bad_step("record", format!("{name} names no record of this journal")))
}

/// Strict canonical RFC 4648 base64 decoder (standard alphabet, padded to a multiple of 4, zero unused trailing bits).
fn decode_base64(input: &str) -> StepResult<Vec<u8>> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err(bad_step("bytes_b64", "bytes_b64 length must be a multiple of 4"));
    }
    let val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for (idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let last = (idx + 1) * 4 == bytes.len();
        let a = val(chunk[0]).ok_or_else(|| bad_step("bytes_b64", "invalid base64 character"))?;
        let b = val(chunk[1]).ok_or_else(|| bad_step("bytes_b64", "invalid base64 character"))?;
        match (chunk[2], chunk[3]) {
            (b'=', b'=') if last => {
                if (b & 0x0f) != 0 {
                    return Err(bad_step("bytes_b64", "non-canonical base64 padding bits"));
                }
                out.push((a << 2) | (b >> 4));
            }
            (c_b, b'=') if last => {
                let c = val(c_b).ok_or_else(|| bad_step("bytes_b64", "invalid base64 character"))?;
                if (c & 0x03) != 0 {
                    return Err(bad_step("bytes_b64", "non-canonical base64 padding bits"));
                }
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
            }
            (c_b, d_b) => {
                let c = val(c_b).ok_or_else(|| bad_step("bytes_b64", "invalid base64 character"))?;
                let d = val(d_b).ok_or_else(|| bad_step("bytes_b64", "invalid base64 character"))?;
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}

enum PreparedStep {
    Put { doc: String, bytes: Vec<u8>, proof: Option<Value> },
    Submit { task: String, lines: Vec<Value>, raw_text: String },
    Checkpoint { records: Option<Vec<String>>, sources: Option<Vec<String>>, raw_context: Option<String>, manifest: Option<Value> },
    WithdrawRecord { reason: String, record: String },
    WithdrawText { reason: String, doc: String, text: String, quote_at: Option<usize> },
    Seal,
    Close,
}

/// Validate and read all step-by-step arguments and input files strictly BEFORE opening or modifying the WAL.
fn prepare_step(a: &Args, wal: &str, step: &str) -> PreparedStep {
    match step {
        "put" => {
            let doc = a.req("doc-id");
            validate_doc_name(&doc).unwrap_or_else(|e| refused(wal, step, &e));
            let file_path = a.req("file");
            let bytes =
                read_bounded_file_result(&file_path, "file", MAX_DOC_BYTES, "document", "document exceeds 16 MiB").unwrap_or_else(|e| refused(wal, step, &e));
            validate_doc_bytes(&bytes).unwrap_or_else(|e| refused(wal, step, &e));
            let proof: Option<Value> = a.get("tape-proof").map(|file| read_checked_json_value_step(wal, step, file, "tape-proof"));
            if let Some(ref p) = proof {
                validate_safe_integers(p).unwrap_or_else(|e| refused(wal, step, &e));
            }
            PreparedStep::Put { doc, bytes, proof }
        }
        "submit" => {
            let task = a.req("task");
            validate_identifier(&task, "task").unwrap_or_else(|e| refused(wal, step, &e));
            let path = a.req("lines");
            let text = read_utf8_result(&path, "lines").unwrap_or_else(|e| refused(wal, step, &e));
            if let Err(error) = check_no_reserved_serde_key(&text) {
                refused(wal, step, &error);
            }
            if AuditState::peek_concept_records(Path::new(wal)).unwrap_or(false) {
                if let Some(error) = repeated_key(&text) {
                    refused(wal, step, &error);
                }
            }
            let lines = parse_json_lines_result(&text, &path, "lines").unwrap_or_else(|e| refused(wal, step, &e));
            for line in &lines {
                validate_safe_integers(line).unwrap_or_else(|e| refused(wal, step, &e));
            }
            PreparedStep::Submit { task, lines, raw_text: text }
        }
        "checkpoint" => {
            let records: Option<Vec<String>> = match a.get("records") {
                Some(path) => {
                    let text = read_utf8_result(path, "records").unwrap_or_else(|e| refused(wal, step, &e));
                    if let Err(error) = check_no_reserved_serde_key(&text) {
                        refused(wal, step, &error);
                    }
                    let vals = parse_json_lines_result(&text, path, "records").unwrap_or_else(|e| refused(wal, step, &e));
                    let names = vals
                        .iter()
                        .map(|v| v.as_str().map(str::to_string).ok_or_else(|| bad_step("records", "--records: a file of record ids, each a JSON string")))
                        .collect::<StepResult<Vec<_>>>()
                        .unwrap_or_else(|e| refused(wal, step, &e));
                    Some(names)
                }
                None => None,
            };
            let sources: Option<Vec<String>> =
                a.get("sources").map(|list| list.split(',').map(str::trim).filter(|d| !d.is_empty()).map(str::to_string).collect());
            let raw_context = a.get("raw-context").map(str::to_string);
            let manifest = a.get("manifest").map(|path| read_checked_json_value_step(wal, step, path, "manifest"));
            if let Some(ref m) = manifest {
                validate_safe_integers(m).unwrap_or_else(|e| refused(wal, step, &e));
            }
            PreparedStep::Checkpoint { records, sources, raw_context, manifest }
        }
        "withdraw" => {
            let reason = a.req("reason-source-id");
            validate_identifier(&reason, "reason_source_id").unwrap_or_else(|e| refused(wal, step, &e));
            match (a.get("record"), a.get("doc-id")) {
                (Some(record), None) => {
                    if a.get("exact-quote").is_some() || a.get("file").is_some() || a.get("quote-at").is_some() {
                        let err = bad_step("record", "withdraw with --record does not take --exact-quote, --file, or --quote-at");
                        refused(wal, step, &err);
                    }
                    PreparedStep::WithdrawRecord { reason, record: record.to_string() }
                }
                (None, Some(doc)) => {
                    validate_doc_name(doc).unwrap_or_else(|e| refused(wal, step, &e));
                    let text = match (a.get("exact-quote"), a.get("file")) {
                        (Some(text), None) => {
                            if text.len() > MAX_DOC_BYTES {
                                refused(wal, step, &bad_step("exact_quote", "exact_quote exceeds 16 MiB"));
                            }
                            text.to_string()
                        }
                        (None, Some(path)) => read_bounded_utf8_result(path, "file", MAX_DOC_BYTES, "document", "document exceeds 16 MiB")
                            .unwrap_or_else(|e| refused(wal, step, &e)),
                        _ => fail("withdraw --doc-id takes the text as --exact-quote, or as the bytes of --file"),
                    };
                    let quote_at = a.get("quote-at").map(|at| {
                        at.parse::<u64>()
                            .ok()
                            .filter(|&n| n <= MAX_SAFE_INT)
                            .and_then(|n| usize::try_from(n).ok())
                            .unwrap_or_else(|| refused(wal, step, &bad_step("quote_at", format!("--quote-at {at}: a byte offset, a whole number from 0"))))
                    });
                    PreparedStep::WithdrawText { reason, doc: doc.to_string(), text, quote_at }
                }
                _ => fail("withdraw takes --record <id> of an observation, or --doc-id <id> with the text"),
            }
        }
        "seal" => PreparedStep::Seal,
        "close" => PreparedStep::Close,
        other => fail(&format!("unknown step '{other}': {STEPS}")),
    }
}

pub fn cmd_audit_stream(a: &Args) {
    if let Some(dup) = a.duplicates.first() {
        let wal = a.get("wal").unwrap_or("");
        let step = a.pos.first().map(String::as_str).unwrap_or("audit-stream");
        let err = bad_step(dup, format!("flag --{dup} may only be specified once"));
        refused(wal, step, &err);
    }
    let step = a.pos(0, &format!("the step: {STEPS}"));
    if let Some(id) = a.get("submission-id") {
        if step != "submit" {
            fail("--submission-id is only valid for audit-stream submit");
        }
        validate_identifier(id, "submission_id").unwrap_or_else(|e| refused(a.get("wal").unwrap_or(""), &step, &e));
    }
    if step == "batch" {
        return cmd_audit_stream_batch(a);
    }
    let wal = a.req("wal");
    let actor = a.get("actor").unwrap_or("owner").to_string();
    validate_identifier(&actor, "actor").unwrap_or_else(|e| refused(&wal, &step, &e));
    let tape_dir = a.get("tape-dir").map(PathBuf::from);
    if step == "start" {
        if std::fs::metadata(&wal).map(|m| m.len() > 0).unwrap_or(false) {
            fail(&format!("{wal} already holds a run: its sources are added with `audit-stream put`"));
        }
        let base = match a.get("base-ontology") {
            Some(path) => read_checked_json_value_step(&wal, &step, path, "base-ontology"),
            None => AuditOntology::base(),
        };
        let mut state = AuditState::prepare_from_docs(&base, &a.req("run-id"), Vec::new()).unwrap_or_else(|e| refused(&wal, &step, &e));
        if let Some(rules) = a.get("rules") {
            state.set_rules_version(rules).unwrap_or_else(|e| refused(&wal, &step, &e));
        }
        if let Some(dir) = tape_dir {
            state.attach_external_store(dir).unwrap_or_else(|e| refused(&wal, &step, &e));
        }
        state.start_journal(Path::new(&wal), &GenesisSpec::default()).unwrap_or_else(|e| refused(&wal, &step, &e));
        return finish(a, &state, json!({"status": "STARTED", "run_id": state.run_id(), "rules_version": state.rules_version(), "documents": 0}));
    }
    if a.get("rules").is_some() {
        let err = bad_step("rules", "--rules is only permitted for `audit-stream start` or a batch whose first step is `start`");
        refused(&wal, &step, &err);
    }
    // Validate and load all CLI arguments and external input files BEFORE opening or modifying the WAL.
    let prepared = prepare_step(a, &wal, &step);
    super::audit_mcp::refuse_locked_whole(&wal);
    let mut state = AuditState::open(Path::new(&wal)).unwrap_or_else(|e| refused(&wal, &step, &e));
    if !state.is_v3() {
        fail(&format!("{wal} is a journal of the 0.1 format: audit-stream writes the 0.2 format only"));
    }
    if let Some(dir) = tape_dir {
        state.attach_external_store(dir).unwrap_or_else(|e| refused(&wal, &step, &e));
    }
    let out = match prepared {
        PreparedStep::Put { doc, bytes, proof } => {
            let known = state.source_document(&doc).is_some();
            state.put_document_with_proof(&actor, &doc, &bytes, proof.as_ref()).unwrap_or_else(|e| refused(&wal, &step, &e));
            json!({"status": "PUT", "doc_id": doc, "bytes": bytes.len(), "raw_sha256": to_hex(&sha256(&bytes)), "new_version_of_a_known_document": known,
                   "documents": state.source_document_count()})
        }
        PreparedStep::Submit { task, lines, raw_text } => {
            if state.concept_records() {
                if let Some(error) = repeated_key(&raw_text) {
                    refused(&wal, &step, &error);
                }
            }
            // the documents the lines need and no other (`scope_of_lines`): a scope takes a bounded number of documents, and a
            // journal that takes its sources as they come soon has more than that (Codex review of b27625da, finding 1)
            if let Some(id) = a.get("submission-id") {
                let out = super::submission::named_submit(&mut state, &actor, id, &task, &lines, false);
                let success = out["status"] == "COMMITTED";
                finish(a, &state, out);
                if !success {
                    std::process::exit(1);
                }
                return;
            }
            let scope = state.scope_of_lines(&actor, &task, &lines);
            let id = format!("stream-{}", state.entries().unwrap_or(0));
            let report = state.submit_records_id(&id, &actor, &task, &scope, &lines);
            let accepted: Vec<String> = report.accepted.iter().map(|r| to_hex(&r.0)).collect();
            match &report.error {
                None => json!({"status": "COMMITTED", "accepted": accepted}),
                // the lines before the refused one are stored: only the lines from it on are sent again
                Some(error) => {
                    json!({"status": "REPAIR_REQUIRED", "accepted": accepted, "failed_index": report.failed_index, "error": error.to_json()})
                }
            }
        }
        PreparedStep::Checkpoint { records, sources, raw_context, manifest } => {
            let records: Vec<RecordId> = match records {
                Some(names) => names.iter().map(|n| record_named(&state, n)).collect(),
                // without a list: every claim that is active now
                None => state.claims_with_states().into_iter().filter(|(_, s)| *s == RecordState::Active).map(|(r, _)| r.id).collect(),
            };
            let sources = sources.unwrap_or_else(|| state.docs());
            let written = state.context_checkpoint(&actor, &records, &sources, raw_context.as_deref(), manifest).unwrap_or_else(|e| refused(&wal, &step, &e));
            json!({"status": "CHECKPOINTED", "checkpoint": written["checkpoint"], "epoch": written["epoch"], "cursor": written["cursor"],
                   "listed": records.len(), "sources": sources.len()})
        }
        PreparedStep::WithdrawRecord { reason, record } => {
            let also = state.revoke_observation_for(&actor, &record_named(&state, &record), &reason);
            json!({"status": "WITHDRAWN", "also_revoked": also.unwrap_or_else(|e| refused(&wal, &step, &e)), "reason_source_id": reason})
        }
        PreparedStep::WithdrawText { reason, doc, text, quote_at } => {
            let also = match quote_at {
                Some(at) => state.withdraw_text_at_for(&actor, &doc, &text, at, &reason),
                None => state.withdraw_text_for(&actor, &doc, &text, &reason),
            };
            json!({"status": "WITHDRAWN", "also_revoked": also.unwrap_or_else(|e| refused(&wal, &step, &e)), "reason_source_id": reason})
        }
        PreparedStep::Seal => state.seal().map(|seal| json!({"status": "SEALED", "seal": seal})).unwrap_or_else(|e| refused(&wal, &step, &e)),
        PreparedStep::Close => state.close_run().map(|closed| json!({"status": "CLOSED", "close": closed})).unwrap_or_else(|e| refused(&wal, &step, &e)),
    };
    let repair = out["status"] == "REPAIR_REQUIRED";
    finish(a, &state, out);
    if repair {
        std::process::exit(1);
    }
}

fn check_allowed_keys(obj: &Map<String, Value>, allowed: &[&str]) -> StepResult<()> {
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(bad_step(k, format!("unknown field '{k}' in batch step")));
        }
    }
    Ok(())
}

fn req_str<'a>(obj: &'a Map<String, Value>, field: &str) -> StepResult<&'a str> {
    obj.get(field).and_then(Value::as_str).ok_or_else(|| bad_step(field, format!("expected string field '{field}'")))
}

fn opt_str<'a>(obj: &'a Map<String, Value>, field: &str) -> StepResult<Option<&'a str>> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_str().map(Some).ok_or_else(|| bad_step(field, format!("expected string field '{field}'"))),
    }
}

fn read_file_result(path: &str, field: &str) -> StepResult<Vec<u8>> {
    std::fs::read(path).map_err(|e| bad_step(field, format!("cannot read {path}: {e}")))
}

fn read_bounded_file_result(path: &str, field: &str, max_bytes: usize, too_large_field: &str, too_large_msg: &str) -> StepResult<Vec<u8>> {
    let file = File::open(path).map_err(|e| bad_step(field, format!("cannot read {path}: {e}")))?;
    if file.metadata().is_ok_and(|m| m.len() > max_bytes as u64) {
        return Err(bad_step(too_large_field, too_large_msg));
    }
    let mut bytes = Vec::new();
    file.take((max_bytes + 1) as u64).read_to_end(&mut bytes).map_err(|e| bad_step(field, format!("cannot read {path}: {e}")))?;
    if bytes.len() > max_bytes {
        return Err(bad_step(too_large_field, too_large_msg));
    }
    Ok(bytes)
}

fn read_bounded_utf8_result(path: &str, field: &str, max_bytes: usize, too_large_field: &str, too_large_msg: &str) -> StepResult<String> {
    let bytes = read_bounded_file_result(path, field, max_bytes, too_large_field, too_large_msg)?;
    String::from_utf8(bytes).map_err(|_| bad_step(field, format!("{path}: not UTF-8")))
}

fn read_utf8_result(path: &str, field: &str) -> StepResult<String> {
    let bytes = read_file_result(path, field)?;
    String::from_utf8(bytes).map_err(|_| bad_step(field, format!("{path}: not UTF-8")))
}

fn stamp_state(state: &AuditState, step: &str, step_index: usize, mut out: Value) -> Value {
    out["step"] = json!(step);
    out["step_index"] = json!(step_index);
    out["entries"] = json!(state.entries());
    out["records"] = json!(state.head());
    out["audit_root"] = json!(to_hex(&state.audit_root()));
    out["wal_head"] = json!(state.wal_head().map(|h| to_hex(&h)));
    out
}

fn flush_pending_batch(st: &mut AuditState, pending: &mut Vec<Value>, wal: &str, step_index: usize, pretty: bool) {
    if pending.is_empty() {
        return;
    }
    if let Err(sync_err) = st.sync_wal() {
        pending.clear();
        let fatal = json!({
            "status": "REFUSED",
            "step": "sync",
            "step_index": step_index,
            "wal": wal,
            "error": sync_err.to_json(),
        });
        emit_and_flush_stdout(&fatal, pretty);
        std::process::exit(1);
    }
    emit_pending_stdout(pending, pretty);
}

fn flush_and_fail(
    state: &mut Option<AuditState>,
    sync_mode: SyncMode,
    pending: &mut Vec<Value>,
    wal: &str,
    step_index: usize,
    err_payload: Value,
    pretty: bool,
) -> ! {
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    if sync_mode == SyncMode::Batch {
        if let Some(st) = state.as_mut() {
            if let Err(sync_err) = st.sync_wal() {
                // Writer is poisoned: emit NO buffered confirmations, report sync failure only.
                pending.clear();
                let fatal = json!({
                    "status": "REFUSED",
                    "step": "sync",
                    "step_index": step_index,
                    "wal": wal,
                    "error": sync_err.to_json(),
                });
                if let Err(e) = emit_json_line(&mut out, &fatal, pretty).and_then(|()| out.flush()) {
                    abort_stdout_error(e);
                }
                std::process::exit(1);
            }
        }
        for line in pending.drain(..) {
            if let Err(e) = emit_json_line(&mut out, &line, pretty) {
                abort_stdout_error(e);
            }
        }
    }
    if let Err(e) = emit_json_line(&mut out, &err_payload, pretty).and_then(|()| out.flush()) {
        abort_stdout_error(e);
    }
    std::process::exit(1);
}

enum PreparedBatchStep {
    Put { doc: String, bytes: Vec<u8>, proof: Option<Value> },
    Submit { task: String, lines: Vec<Value>, raw_for_concepts: Option<String>, checked_concepts: bool },
    Checkpoint { records: Option<Vec<String>>, sources: Option<Vec<String>>, raw_context: Option<String>, manifest: Option<Value> },
    WithdrawRecord { reason: String, record: String },
    WithdrawText { reason: String, doc: String, text: String, quote_at: Option<usize> },
    Seal,
    Close,
}

/// Validate and load all JSON fields and referenced external files for a batch step BEFORE lazily opening the WAL.
fn prepare_batch_step(step: &str, obj: &Map<String, Value>, raw_lines: Option<&str>, concept_records: bool) -> StepResult<PreparedBatchStep> {
    match step {
        "put" => {
            check_allowed_keys(obj, &["step", "actor", "doc_id", "text", "bytes_b64", "file", "tape_proof", "tape_proof_file"])?;
            let doc = req_str(obj, "doc_id")?.to_string();
            validate_doc_name(&doc)?;
            let has_text = obj.contains_key("text");
            let has_b64 = obj.contains_key("bytes_b64");
            let has_file = obj.contains_key("file");
            if usize::from(has_text) + usize::from(has_b64) + usize::from(has_file) != 1 {
                return Err(bad_step("text", "put requires exactly one of 'text', 'bytes_b64', or 'file'"));
            }
            let bytes = if has_text {
                req_str(obj, "text")?.as_bytes().to_vec()
            } else if has_b64 {
                let encoded = req_str(obj, "bytes_b64")?;
                if (encoded.len() / 4).saturating_mul(3) > MAX_DOC_BYTES + 2 {
                    return Err(bad_step("document", "document exceeds 16 MiB"));
                }
                decode_base64(encoded)?
            } else {
                read_bounded_file_result(req_str(obj, "file")?, "file", MAX_DOC_BYTES, "document", "document exceeds 16 MiB")?
            };
            validate_doc_bytes(&bytes)?;
            let proof: Option<Value> = match (obj.get("tape_proof"), obj.get("tape_proof_file")) {
                (Some(_), Some(_)) => return Err(bad_step("tape_proof", "specify at most one of 'tape_proof' or 'tape_proof_file'")),
                (Some(v), None) if !v.is_null() => Some(v.clone()),
                (Some(_), None) => None,
                (None, Some(v)) if !v.is_null() => {
                    let path = v.as_str().ok_or_else(|| bad_step("tape_proof_file", "expected string path"))?;
                    Some(read_checked_json_value_result(path, "tape_proof_file")?)
                }
                _ => None,
            };
            if let Some(ref p) = proof {
                validate_safe_integers(p)?;
            }
            Ok(PreparedBatchStep::Put { doc, bytes, proof })
        }
        "submit" => {
            check_allowed_keys(obj, &["step", "actor", "task", "lines", "lines_file"])?;
            let task = req_str(obj, "task")?.to_string();
            validate_identifier(&task, "task")?;
            let has_inline = obj.contains_key("lines");
            let has_file = obj.contains_key("lines_file");
            if usize::from(has_inline) + usize::from(has_file) != 1 {
                return Err(bad_step("lines", "submit requires exactly one of 'lines' or 'lines_file'"));
            }
            if has_inline {
                let arr = obj.get("lines").and_then(Value::as_array).ok_or_else(|| bad_step("lines", "expected JSON array for 'lines'"))?;
                if concept_records {
                    if let Some(raw) = raw_lines {
                        if let Some(error) = repeated_key(raw) {
                            return Err(Box::new(error));
                        }
                    }
                }
                for line in arr {
                    validate_safe_integers(line)?;
                }
                let raw_for_concepts = if concept_records { None } else { raw_lines.map(str::to_string) };
                Ok(PreparedBatchStep::Submit { task, lines: arr.clone(), raw_for_concepts, checked_concepts: concept_records })
            } else {
                let path = req_str(obj, "lines_file")?;
                let text = read_utf8_result(path, "lines_file")?;
                check_no_reserved_serde_key(&text)?;
                if concept_records {
                    if let Some(error) = repeated_key(&text) {
                        return Err(Box::new(error));
                    }
                }
                let lines = parse_json_lines_result(&text, path, "lines_file")?;
                for line in &lines {
                    validate_safe_integers(line)?;
                }
                let raw_for_concepts = if concept_records { None } else { Some(text) };
                Ok(PreparedBatchStep::Submit { task, lines, raw_for_concepts, checked_concepts: concept_records })
            }
        }
        "checkpoint" => {
            check_allowed_keys(obj, &["step", "actor", "records", "records_file", "sources", "raw_context", "manifest", "manifest_file"])?;
            let records: Option<Vec<String>> = match (obj.get("records"), obj.get("records_file")) {
                (Some(_), Some(_)) => return Err(bad_step("records", "specify at most one of 'records' or 'records_file'")),
                (Some(v), None) if !v.is_null() => {
                    let arr = v.as_array().ok_or_else(|| bad_step("records", "expected JSON array of record ids"))?;
                    Some(
                        arr.iter()
                            .map(|item| item.as_str().map(str::to_string).ok_or_else(|| bad_step("records", "each record id must be a string")))
                            .collect::<StepResult<Vec<_>>>()?,
                    )
                }
                (None, Some(v)) if !v.is_null() => {
                    let path = v.as_str().ok_or_else(|| bad_step("records_file", "expected string path"))?;
                    let text = read_utf8_result(path, "records_file")?;
                    check_no_reserved_serde_key(&text)?;
                    let vals = parse_json_lines_result(&text, path, "records_file")?;
                    Some(
                        vals.iter()
                            .map(|item| item.as_str().map(str::to_string).ok_or_else(|| bad_step("records_file", "each record id must be a JSON string")))
                            .collect::<StepResult<Vec<_>>>()?,
                    )
                }
                _ => None,
            };
            let sources: Option<Vec<String>> = match obj.get("sources") {
                None | Some(Value::Null) => None,
                Some(Value::Array(arr)) => Some(
                    arr.iter()
                        .map(|v| v.as_str().map(str::to_string).ok_or_else(|| bad_step("sources", "each source id must be a string")))
                        .collect::<StepResult<Vec<_>>>()?,
                ),
                Some(_) => return Err(bad_step("sources", "expected JSON array of source ids")),
            };
            let raw_context = opt_str(obj, "raw_context")?.map(str::to_string);
            let manifest: Option<Value> = match (obj.get("manifest"), obj.get("manifest_file")) {
                (Some(_), Some(_)) => return Err(bad_step("manifest", "specify at most one of 'manifest' or 'manifest_file'")),
                (Some(v), None) if !v.is_null() => Some(v.clone()),
                (Some(_), None) => None,
                (None, Some(v)) if !v.is_null() => {
                    let path = v.as_str().ok_or_else(|| bad_step("manifest_file", "expected string path"))?;
                    Some(read_checked_json_value_result(path, "manifest_file")?)
                }
                _ => None,
            };
            if let Some(ref m) = manifest {
                validate_safe_integers(m)?;
            }
            Ok(PreparedBatchStep::Checkpoint { records, sources, raw_context, manifest })
        }
        "withdraw" => {
            check_allowed_keys(obj, &["step", "actor", "reason_source_id", "record", "doc_id", "exact_quote", "file", "quote_at"])?;
            let reason = req_str(obj, "reason_source_id")?.to_string();
            validate_identifier(&reason, "reason_source_id")?;
            let rec_opt = opt_str(obj, "record")?;
            let doc_opt = opt_str(obj, "doc_id")?;
            match (rec_opt, doc_opt) {
                (Some(record), None) => {
                    if obj.contains_key("exact_quote") || obj.contains_key("file") || obj.contains_key("quote_at") {
                        return Err(bad_step("record", "withdraw with 'record' does not take 'exact_quote', 'file', or 'quote_at'"));
                    }
                    Ok(PreparedBatchStep::WithdrawRecord { reason, record: record.to_string() })
                }
                (None, Some(doc)) => {
                    validate_doc_name(doc)?;
                    let text = match (opt_str(obj, "exact_quote")?, opt_str(obj, "file")?) {
                        (Some(t), None) => {
                            if t.len() > MAX_DOC_BYTES {
                                return Err(bad_step("exact_quote", "exact_quote exceeds 16 MiB"));
                            }
                            t.to_string()
                        }
                        (None, Some(path)) => read_bounded_utf8_result(path, "file", MAX_DOC_BYTES, "document", "document exceeds 16 MiB")?,
                        _ => return Err(bad_step("exact_quote", "withdraw with 'doc_id' requires exactly one of 'exact_quote' or 'file'")),
                    };
                    let quote_at = match obj.get("quote_at") {
                        None | Some(Value::Null) => None,
                        Some(v) => Some(
                            v.as_u64()
                                .filter(|&n| n <= MAX_SAFE_INT)
                                .and_then(|n| usize::try_from(n).ok())
                                .ok_or_else(|| bad_step("quote_at", "quote_at must be a non-negative integer byte offset"))?,
                        ),
                    };
                    Ok(PreparedBatchStep::WithdrawText { reason, doc: doc.to_string(), text, quote_at })
                }
                _ => Err(bad_step("record", "withdraw requires either 'record' or 'doc_id'")),
            }
        }
        "seal" => {
            check_allowed_keys(obj, &["step", "actor"])?;
            Ok(PreparedBatchStep::Seal)
        }
        "close" => {
            check_allowed_keys(obj, &["step", "actor"])?;
            Ok(PreparedBatchStep::Close)
        }
        other => Err(bad_step("step", format!("unknown step '{other}': expected start, put, submit, checkpoint, withdraw, seal or close"))),
    }
}

fn apply_batch_step(state: &mut AuditState, actor: &str, prepared: PreparedBatchStep) -> StepResult<(Value, bool)> {
    match prepared {
        PreparedBatchStep::Put { doc, bytes, proof } => {
            let known = state.source_document(&doc).is_some();
            state.put_document_with_proof(actor, &doc, &bytes, proof.as_ref())?;
            Ok((
                json!({
                    "status": "PUT",
                    "doc_id": doc,
                    "bytes": bytes.len(),
                    "raw_sha256": to_hex(&sha256(&bytes)),
                    "new_version_of_a_known_document": known,
                    "documents": state.source_document_count(),
                }),
                false,
            ))
        }
        PreparedBatchStep::Submit { task, lines, raw_for_concepts, checked_concepts } => {
            if !checked_concepts && state.concept_records() {
                if let Some(raw) = raw_for_concepts.as_deref() {
                    if let Some(error) = repeated_key(raw) {
                        return Err(Box::new(error));
                    }
                }
            }
            let scope = state.scope_of_lines(actor, &task, &lines);
            let id = format!("stream-{}", state.entries().unwrap_or(0));
            let report = state.submit_records_id(&id, actor, &task, &scope, &lines);
            let accepted: Vec<String> = report.accepted.iter().map(|r| to_hex(&r.0)).collect();
            match &report.error {
                None => Ok((json!({"status": "COMMITTED", "accepted": accepted}), false)),
                Some(error) => {
                    Ok((json!({"status": "REPAIR_REQUIRED", "accepted": accepted, "failed_index": report.failed_index, "error": error.to_json()}), true))
                }
            }
        }
        PreparedBatchStep::Checkpoint { records, sources, raw_context, manifest } => {
            let records: Vec<RecordId> = match records {
                Some(names) => names.iter().map(|n| record_named_result(state, n)).collect::<StepResult<Vec<_>>>()?,
                None => state.claims_with_states().into_iter().filter(|(_, s)| *s == RecordState::Active).map(|(r, _)| r.id).collect(),
            };
            let sources = sources.unwrap_or_else(|| state.docs());
            let written = state.context_checkpoint(actor, &records, &sources, raw_context.as_deref(), manifest)?;
            Ok((
                json!({
                    "status": "CHECKPOINTED",
                    "checkpoint": written["checkpoint"],
                    "epoch": written["epoch"],
                    "cursor": written["cursor"],
                    "listed": records.len(),
                    "sources": sources.len(),
                }),
                false,
            ))
        }
        PreparedBatchStep::WithdrawRecord { reason, record } => {
            let also = state.revoke_observation_for(actor, &record_named_result(state, &record)?, &reason)?;
            Ok((json!({"status": "WITHDRAWN", "also_revoked": also, "reason_source_id": reason}), false))
        }
        PreparedBatchStep::WithdrawText { reason, doc, text, quote_at } => {
            let also = match quote_at {
                Some(at) => state.withdraw_text_at_for(actor, &doc, &text, at, &reason)?,
                None => state.withdraw_text_for(actor, &doc, &text, &reason)?,
            };
            Ok((json!({"status": "WITHDRAWN", "also_revoked": also, "reason_source_id": reason}), false))
        }
        PreparedBatchStep::Seal => {
            let seal = state.seal()?;
            Ok((json!({"status": "SEALED", "seal": seal}), false))
        }
        PreparedBatchStep::Close => {
            let closed = state.close_run()?;
            Ok((json!({"status": "CLOSED", "close": closed}), false))
        }
    }
}

fn start_batch_journal(
    wal: &str,
    obj: &Map<String, Value>,
    sync_mode: SyncMode,
    tape_dir: Option<&Path>,
    cli_rules: Option<&str>,
) -> StepResult<(AuditState, Value)> {
    check_allowed_keys(obj, &["step", "actor", "run_id", "rules", "base_ontology"])?;
    if std::fs::metadata(wal).map(|m| m.len() > 0).unwrap_or(false) {
        return Err(bad_step("wal", format!("{wal} already holds a run: its sources are added with `audit-stream put`")));
    }
    let run_id = req_str(obj, "run_id")?;
    let effective_rules = match (opt_str(obj, "rules")?, cli_rules) {
        (Some(step_r), Some(cli_r)) if step_r != cli_r => {
            return Err(bad_step("rules", format!("conflicting rules: --rules '{cli_r}' differs from start.rules '{step_r}'")));
        }
        (Some(step_r), _) => Some(step_r),
        (None, Some(cli_r)) => Some(cli_r),
        (None, None) => None,
    };
    let base = match obj.get("base_ontology") {
        None | Some(Value::Null) => AuditOntology::base(),
        Some(Value::String(path)) => read_checked_json_value_result(path, "base_ontology")?,
        Some(Value::Object(_)) => obj["base_ontology"].clone(),
        Some(_) => return Err(bad_step("base_ontology", "base_ontology must be a path string or JSON object")),
    };
    let mut st = AuditState::prepare_from_docs(&base, run_id, Vec::new())?;
    if let Some(rules) = effective_rules {
        st.set_rules_version(rules)?;
    }
    if let Some(dir) = tape_dir {
        st.attach_external_store(dir.to_path_buf())?;
    }
    st.set_sync_each_frame(sync_mode == SyncMode::Step);
    st.start_journal(Path::new(wal), &GenesisSpec::default())?;
    let out = json!({
        "status": "STARTED",
        "run_id": st.run_id(),
        "rules_version": st.rules_version(),
        "documents": 0,
    });
    Ok((st, out))
}

fn cmd_audit_stream_batch(a: &Args) {
    let wal = a.req("wal");
    let steps_arg = a.req("steps");
    let default_actor = a.get("actor").unwrap_or("owner").to_string();
    let tape_dir = a.get("tape-dir").map(PathBuf::from);
    let cli_rules = a.get("rules").map(str::to_string);
    let sync_mode = match a.get("sync").unwrap_or("step") {
        "step" => SyncMode::Step,
        "batch" => SyncMode::Batch,
        other => fail(&format!("--sync {other}: expected 'step' or 'batch'")),
    };
    let pretty = a.sw("pretty");

    let mut state: Option<AuditState> = None;
    let mut pending: Vec<Value> = Vec::new();
    let mut step_index: usize = 0;

    if let Err(err) = validate_identifier(&default_actor, "actor") {
        let payload = json!({"status": "REFUSED", "step": "batch", "step_index": 0, "wal": wal, "error": err.to_json()});
        flush_and_fail(&mut state, sync_mode, &mut pending, &wal, 0, payload, pretty);
    }

    if let Some(r) = cli_rules.as_deref() {
        if let Err(err) = validate_rules_version(r) {
            let payload = json!({"status": "REFUSED", "step": "batch", "step_index": 0, "wal": wal, "error": err.to_json()});
            flush_and_fail(&mut state, sync_mode, &mut pending, &wal, 0, payload, pretty);
        }
    }

    let reader: Box<dyn BufRead> = if steps_arg == "-" {
        Box::new(BufReader::new(io::stdin()))
    } else {
        let file = File::open(&steps_arg).unwrap_or_else(|e| fail(&format!("cannot read --steps {steps_arg}: {e}")));
        Box::new(BufReader::new(file))
    };

    for raw_result in reader.lines() {
        let raw_line = match raw_result {
            Ok(line) => line,
            Err(e) => {
                let err = bad_step("steps", format!("cannot read --steps {steps_arg}: {e}"));
                let payload = json!({"status": "REFUSED", "step": "batch", "step_index": step_index, "wal": wal, "error": err.to_json()});
                flush_and_fail(&mut state, sync_mode, &mut pending, &wal, step_index, payload, pretty);
            }
        };
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let raw_lines = match inspect_batch_step_json(trimmed) {
            Ok(rl) => rl,
            Err(err) => {
                let payload = json!({"status": "REFUSED", "step": "batch", "step_index": step_index, "wal": wal, "error": err.to_json()});
                flush_and_fail(&mut state, sync_mode, &mut pending, &wal, step_index, payload, pretty);
            }
        };
        let value: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err = bad_step("steps", format!("step {step_index} is not JSON: {e}"));
                let payload = json!({"status": "REFUSED", "step": "batch", "step_index": step_index, "wal": wal, "error": err.to_json()});
                flush_and_fail(&mut state, sync_mode, &mut pending, &wal, step_index, payload, pretty);
            }
        };
        let Some(obj) = value.as_object() else {
            let err = bad_step("steps", format!("step {step_index} must be a JSON object"));
            let payload = json!({"status": "REFUSED", "step": "batch", "step_index": step_index, "wal": wal, "error": err.to_json()});
            flush_and_fail(&mut state, sync_mode, &mut pending, &wal, step_index, payload, pretty);
        };
        let step_name = match req_str(obj, "step") {
            Ok(s) => s.to_string(),
            Err(err) => {
                let payload = json!({"status": "REFUSED", "step": "batch", "step_index": step_index, "wal": wal, "error": err.to_json()});
                flush_and_fail(&mut state, sync_mode, &mut pending, &wal, step_index, payload, pretty);
            }
        };
        let step_actor = match opt_str(obj, "actor") {
            Ok(Some(act)) => act.to_string(),
            Ok(None) => default_actor.clone(),
            Err(err) => {
                let payload = json!({"status": "REFUSED", "step": step_name, "step_index": step_index, "wal": wal, "error": err.to_json()});
                flush_and_fail(&mut state, sync_mode, &mut pending, &wal, step_index, payload, pretty);
            }
        };
        if let Err(err) = validate_identifier(&step_actor, "actor") {
            let payload = json!({"status": "REFUSED", "step": step_name, "step_index": step_index, "wal": wal, "error": err.to_json()});
            flush_and_fail(&mut state, sync_mode, &mut pending, &wal, step_index, payload, pretty);
        }

        if step_name == "start" {
            if step_index > 0 || state.is_some() {
                let err = bad_step("step", "'start' is only permitted as the first step of a batch");
                let payload = json!({"status": "REFUSED", "step": "start", "step_index": step_index, "wal": wal, "error": err.to_json()});
                flush_and_fail(&mut state, sync_mode, &mut pending, &wal, step_index, payload, pretty);
            }
            match start_batch_journal(&wal, obj, sync_mode, tape_dir.as_deref(), cli_rules.as_deref()) {
                Ok((st, out)) => {
                    let stamped = stamp_state(&st, "start", step_index, out);
                    state = Some(st);
                    if sync_mode == SyncMode::Step {
                        emit_and_flush_stdout(&stamped, pretty);
                    } else {
                        pending.push(stamped);
                    }
                    step_index += 1;
                    continue;
                }
                Err(err) => {
                    let payload = json!({"status": "REFUSED", "step": "start", "step_index": step_index, "wal": wal, "error": err.to_json()});
                    flush_and_fail(&mut state, sync_mode, &mut pending, &wal, step_index, payload, pretty);
                }
            }
        }

        if step_index == 0 && cli_rules.is_some() {
            let err = bad_step("rules", "--rules is only permitted when the first batch step is 'start'");
            let payload = json!({"status": "REFUSED", "step": step_name, "step_index": step_index, "wal": wal, "error": err.to_json()});
            flush_and_fail(&mut state, sync_mode, &mut pending, &wal, step_index, payload, pretty);
        }

        // Validate step fields and read/check all referenced external files BEFORE lazily opening the WAL.
        let concept_records = match state.as_ref() {
            Some(st) => st.concept_records(),
            None => AuditState::peek_concept_records(Path::new(&wal)).unwrap_or(false),
        };
        let prepared = match prepare_batch_step(&step_name, obj, raw_lines, concept_records) {
            Ok(p) => p,
            Err(err) => {
                let payload = json!({"status": "REFUSED", "step": step_name, "step_index": step_index, "wal": wal, "error": err.to_json()});
                flush_and_fail(&mut state, sync_mode, &mut pending, &wal, step_index, payload, pretty);
            }
        };

        if state.is_none() {
            super::audit_mcp::refuse_locked_whole(&wal);
            match AuditState::open(Path::new(&wal)) {
                Ok(mut st) => {
                    if !st.is_v3() {
                        let err = bad_step("wal", format!("{wal} is a journal of the 0.1 format: audit-stream writes the 0.2 format only"));
                        let payload = json!({"status": "REFUSED", "step": step_name, "step_index": step_index, "wal": wal, "error": err.to_json()});
                        flush_and_fail(&mut state, sync_mode, &mut pending, &wal, step_index, payload, pretty);
                    }
                    if let Some(dir) = tape_dir.as_deref() {
                        if let Err(err) = st.attach_external_store(dir.to_path_buf()) {
                            let payload = json!({"status": "REFUSED", "step": step_name, "step_index": step_index, "wal": wal, "error": err.to_json()});
                            flush_and_fail(&mut state, sync_mode, &mut pending, &wal, step_index, payload, pretty);
                        }
                    }
                    st.set_sync_each_frame(sync_mode == SyncMode::Step);
                    state = Some(st);
                }
                Err(err) => {
                    let payload = json!({"status": "REFUSED", "step": step_name, "step_index": step_index, "wal": wal, "error": err.to_json()});
                    flush_and_fail(&mut state, sync_mode, &mut pending, &wal, step_index, payload, pretty);
                }
            }
        }

        let st = state.as_mut().expect("opened state");
        match apply_batch_step(st, &step_actor, prepared) {
            Ok((out, repair)) => {
                let stamped = stamp_state(st, &step_name, step_index, out);
                if repair {
                    flush_and_fail(&mut state, sync_mode, &mut pending, &wal, step_index, stamped, pretty);
                }
                if sync_mode == SyncMode::Step {
                    emit_and_flush_stdout(&stamped, pretty);
                } else {
                    pending.push(stamped);
                    if pending.len() >= MAX_PENDING_ACKS {
                        flush_pending_batch(st, &mut pending, &wal, step_index, pretty);
                    }
                }
                step_index += 1;
            }
            Err(err) => {
                let payload = json!({"status": "REFUSED", "step": step_name, "step_index": step_index, "wal": wal, "error": err.to_json()});
                flush_and_fail(&mut state, sync_mode, &mut pending, &wal, step_index, payload, pretty);
            }
        }
    }

    if step_index == 0 {
        if cli_rules.is_some() {
            let err = bad_step("rules", "--rules is only permitted when the first batch step is 'start' (batch has no steps)");
            let payload = json!({"status": "REFUSED", "step": "batch", "step_index": 0, "wal": wal, "error": err.to_json()});
            flush_and_fail(&mut state, sync_mode, &mut pending, &wal, 0, payload, pretty);
        }
        fail(&format!("--steps {steps_arg}: no steps to run"));
    }

    if sync_mode == SyncMode::Batch {
        if let Some(st) = state.as_mut() {
            flush_pending_batch(st, &mut pending, &wal, step_index.saturating_sub(1), pretty);
        }
    }
}

/// The answer of a step with where the journal stands after it.
fn finish(a: &Args, state: &AuditState, mut out: Value) {
    out["entries"] = json!(state.entries());
    out["records"] = json!(state.head());
    out["audit_root"] = json!(to_hex(&state.audit_root()));
    out["wal_head"] = json!(state.wal_head().map(|h| to_hex(&h)));
    emit_and_flush_stdout(&out, a.sw("pretty"));
}
