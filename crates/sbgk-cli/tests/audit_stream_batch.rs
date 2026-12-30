//! Integration tests for `sbgk audit-stream batch`:
//! - Exact equivalence with step-by-step `audit-stream` under both `--sync step` and `--sync batch` (and `--steps -` stdin),
//!   checked by `audit-verify` and the independent `yuce-verify.mjs` verifier (rules 4).
//! - All step types (`start`, `put` via `text`/`bytes_b64`/`file`, `submit` via inline `lines`/`lines_file` including concept
//!   records, `checkpoint`, `withdraw` via `doc_id`+`exact_quote`/`file`/`quote_at` and via `record`, `seal`, `close`).
//! - Fail-closed error handling: `tape:*` without proof (rules 6), duplicate axis keys in inline `submit.lines` (`repeated_key`),
//!   mutually exclusive source fields, mid-batch `REPAIR_REQUIRED` durability and fail-fast exit, and resuming an existing WAL.

use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

const BIN: &str = env!("CARGO_BIN_EXE_sbgk");
static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Folder(PathBuf);

impl Folder {
    fn new(tag: &str) -> Folder {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let root = std::env::temp_dir().join(format!("sbgk_batch_{tag}_{}_{}_{}", std::process::id(), nanos, n));
        std::fs::create_dir_all(&root).unwrap();
        Folder(root)
    }

    fn file(&self, name: &str, text: &str) -> String {
        let path = self.0.join(name);
        std::fs::write(&path, text).unwrap();
        path.to_str().unwrap().to_string()
    }

    fn wal(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_string()
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sbgk(args: &[&str]) -> (i32, Value) {
    let out = Command::new(BIN).args(args).output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let value = serde_json::from_str(text.trim()).unwrap_or_else(|e| panic!("{args:?}: {e}: {text} {}", String::from_utf8_lossy(&out.stderr)));
    (out.status.code().unwrap_or(-1), value)
}

fn sbgk_jsonl(args: &[&str], stdin_data: Option<&str>) -> (i32, Vec<Value>, String) {
    let mut cmd = Command::new(BIN);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().unwrap();
    if let Some(data) = stdin_data {
        child.stdin.take().unwrap().write_all(data.as_bytes()).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let mut lines = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            let v: Value = serde_json::from_str(trimmed).unwrap_or_else(|e| panic!("{args:?}: non-JSON stdout line {trimmed:?}: {e}; stderr={stderr}"));
            lines.push(v);
        }
    }
    (out.status.code().unwrap_or(-1), lines, stderr)
}

fn step_ok(wal: &str, step: &str, args: &[&str]) -> Value {
    let all: Vec<&str> = ["audit-stream", step, "--wal", wal, "--actor", "agent"].into_iter().chain(args.iter().copied()).collect();
    let (code, out) = sbgk(&all);
    assert_eq!(code, 0, "{step} {args:?}: {out}");
    out
}

fn run_yuce_verify(wal: &str, empty_docs: &Path) -> (i32, Value, String) {
    let mjs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../verifier/yuce-verify/dist/yuce-verify.mjs");
    let out =
        Command::new("node").arg(&mjs).args(["journal", wal, "--docs", empty_docs.to_str().unwrap(), "--json"]).output().expect("run node yuce-verify.mjs");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let parsed = serde_json::from_str::<Value>(stdout.trim()).unwrap_or_else(|_| json!({"raw_stdout": stdout}));
    (out.status.code().unwrap_or(-1), parsed, stderr)
}

/// Canonical RFC 4648 base64 encoder for test vectors.
fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn quote(local_id: &str, doc: &str, text: &str) -> Value {
    json!({"kind": "observe", "local_id": local_id, "doc_id": doc, "exact_quote": text, "terms": []})
}

fn fact(local_id: &str, key: &str, value: &str, based_on: &[&str]) -> Value {
    json!({"kind": "claim", "local_id": local_id, "text": format!("{key} is {value}."), "subject": key, "object": value, "stance": "reported", "based_on": based_on})
}

#[test]
fn submission_receipt_is_stable_across_processes_and_newer_seals() {
    let dir = Folder::new("receipt");
    let wal = dir.wal("run.wal");
    step_ok(&wal, "start", &["--run-id", "receipts"]);
    let src = dir.file("source.txt", "A. B. C. D. E. F.");
    step_ok(&wal, "put", &["--doc-id", "doc", "--file", &src]);
    let lines: Vec<_> = ["A.", "B.", "C.", "D.", "E.", "F."].iter().enumerate().map(|(i, q)| quote(&format!("r{i}"), "doc", q).to_string()).collect();
    let mut bad = lines.clone();
    bad[2] = quote("r2", "doc", "missing").to_string();
    let first = dir.file("partial.jsonl", &bad.join("\n"));
    let tail = dir.file("tail.jsonl", &lines[2..].join("\n"));
    let send =
        |id: &str, path: &str| sbgk(&["audit-stream", "submit", "--wal", &wal, "--task", "t", "--actor", "agent", "--submission-id", id, "--lines", path]);
    let (rc, a) = send("first", &first);
    assert_eq!(rc, 1, "{a}");
    assert_eq!(a["status"], "REPAIR_REQUIRED");
    assert_eq!(a["replayed"], false);
    assert_eq!(a["accepted_prefix_len"], 2);
    assert_eq!(a["failed_index"], 2);
    let before = std::fs::read(&wal).unwrap();
    let (rc, retry) = send("first", &first);
    assert_eq!(rc, 1);
    assert_eq!(retry["replayed"], true);
    assert_eq!(retry["accepted_ids"], a["accepted"]);
    let (rc, conflict) = send("first", &tail);
    assert_eq!(rc, 1);
    assert_eq!(conflict["code"], "IDEMPOTENCY_KEY_CONFLICT");
    assert_eq!(std::fs::read(&wal).unwrap(), before);
    let (rc, b) = send("second", &tail);
    assert_eq!(rc, 0, "{b}");
    assert_eq!(b["accepted_prefix_len"], 4);
    let seal = step_ok(&wal, "seal", &[]);
    let before = std::fs::read(&wal).unwrap();
    let (rc, status) = sbgk(&["audit-read", "submission-status", &wal, "--actor", "agent", "--submission-id", "first"]);
    assert_eq!(rc, 0);
    assert_eq!(status["status"], "PARTIAL");
    assert_eq!(status["committed_wal_head"], a["wal_head"]);
    assert_eq!(status["current_wal_head"], seal["wal_head"]);
    assert_eq!(status["accepted_ids"], a["accepted_ids"]);
    let (rc, last) = send("second", &tail);
    assert_eq!(rc, 0);
    assert_eq!(last["replayed"], true);
    assert_eq!(last["committed_wal_head"], b["wal_head"]);
    assert_eq!(last["wal_head"], seal["wal_head"]);
    assert_eq!(last["records"], 6);
    assert_eq!(std::fs::read(&wal).unwrap(), before);
    let empty = dir.0.join("empty");
    std::fs::create_dir(&empty).unwrap();
    let (rc, report, stderr) = run_yuce_verify(&wal, &empty);
    assert_eq!(rc, 0, "{report} {stderr}");
}

#[test]
fn batch_matches_step_by_step_byte_for_byte_and_passes_independent_verifier() {
    let dir = Folder::new("equiv_rules4");
    let empty_docs = dir.0.join("empty_docs");
    std::fs::create_dir_all(&empty_docs).unwrap();

    let c1_text = "A = 10.\nB = 5.\nC = 7.\n";
    let c2_text = "A = 12, as planned for the second quarter.\nB = 6.\n";
    let c3_text = "Correction: the earlier statement of B was a typing error.\n";
    let c1_file = dir.file("c1.txt", c1_text);
    let c2_file = dir.file("c2.txt", c2_text);
    let c3_file = dir.file("c3.txt", c3_text);

    // 1. Reference journal written step by step (rules 4).
    let wal_step = dir.wal("step_by_step.wal");
    step_ok(&wal_step, "start", &["--run-id", "batch-equiv-r4", "--rules", "r2r-audit-rules/4"]);
    step_ok(&wal_step, "put", &["--doc-id", "context-1", "--file", &c1_file]);
    let e1_lines = json!([
        quote("oa", "context-1", "A = 10."),
        quote("ob", "context-1", "B = 5."),
        quote("oc", "context-1", "C = 7."),
        fact("a", "A", "10", &["oa"]),
        fact("b", "B", "5", &["ob"]),
        fact("c", "C", "7", &["oc"]),
        fact("ab", "A*B", "50", &["a", "b"]),
        {"kind": "question", "local_id": "q", "text": "Is A final for the year?", "about": ["A"], "needed": "the plan of the second quarter", "about_record": "a"},
    ]);
    let e1_file = dir.file("e1.json", &e1_lines.to_string());
    let e1 = step_ok(&wal_step, "submit", &["--task", "epoch-1", "--lines", &e1_file]);
    let ids: Vec<String> = e1["accepted"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
    step_ok(&wal_step, "checkpoint", &["--raw-context", "context-1"]);
    step_ok(&wal_step, "put", &["--doc-id", "context-2", "--file", &c2_file]);
    let old_a = format!("@{}", ids[3]);
    let old_quote = format!("@{}", ids[0]);
    let e2_lines = json!([
        quote("oa", "context-2", "A = 12, as planned for the second quarter."),
        quote("ob", "context-2", "B = 6."),
        fact("a", "A", "12", &["oa"]),
        fact("b", "B", "6", &["ob"]),
        {"kind": "relation", "local_id": "s", "from": "a", "rel": "supersedes", "to": old_a, "based_on": ["oa", old_quote]},
    ]);
    let e2_file = dir.file("e2.json", &e2_lines.to_string());
    step_ok(&wal_step, "submit", &["--task", "epoch-2", "--lines", &e2_file]);
    step_ok(&wal_step, "checkpoint", &["--raw-context", "context-2"]);
    step_ok(&wal_step, "put", &["--doc-id", "context-3", "--file", &c3_file]);
    step_ok(&wal_step, "withdraw", &["--doc-id", "context-1", "--exact-quote", "B = 5.", "--reason-source-id", "context-3"]);
    step_ok(&wal_step, "checkpoint", &["--raw-context", "context-3"]);
    step_ok(&wal_step, "seal", &[]);
    step_ok(&wal_step, "close", &[]);

    let ref_bytes = std::fs::read(&wal_step).unwrap();
    let (v_code, ref_ver) = sbgk(&["audit-verify", "--wal", &wal_step]);
    assert_eq!((v_code, ref_ver["status"].as_str()), (0, Some("VERIFIED")), "{ref_ver}");

    // 2. Identical scenario via `audit-stream batch` mixing text, bytes_b64, file, inline lines, and lines_file.
    let steps_jsonl = [
        json!({"step": "start", "run_id": "batch-equiv-r4", "rules": "r2r-audit-rules/4"}),
        json!({"step": "put", "doc_id": "context-1", "text": c1_text}),
        json!({"step": "submit", "task": "epoch-1", "lines": e1_lines}),
        json!({"step": "checkpoint", "raw_context": "context-1"}),
        json!({"step": "put", "doc_id": "context-2", "bytes_b64": encode_base64(c2_text.as_bytes())}),
        json!({"step": "submit", "task": "epoch-2", "lines_file": e2_file}),
        json!({"step": "checkpoint", "raw_context": "context-2"}),
        json!({"step": "put", "doc_id": "context-3", "file": c3_file}),
        json!({"step": "withdraw", "doc_id": "context-1", "exact_quote": "B = 5.", "reason_source_id": "context-3"}),
        json!({"step": "checkpoint", "raw_context": "context-3"}),
        json!({"step": "seal"}),
        json!({"step": "close"}),
    ]
    .iter()
    .map(Value::to_string)
    .collect::<Vec<_>>()
    .join("\n")
        + "\n";
    let steps_file = dir.file("steps.jsonl", &steps_jsonl);

    for (mode, via_stdin) in [("step", false), ("batch", false), ("batch", true)] {
        let wal_b = dir.wal(&format!("batch_{mode}_{via_stdin}.wal"));
        let steps_arg = if via_stdin { "-" } else { steps_file.as_str() };
        let (code, lines, stderr) = sbgk_jsonl(
            &["audit-stream", "batch", "--wal", &wal_b, "--steps", steps_arg, "--actor", "agent", "--sync", mode],
            if via_stdin { Some(steps_jsonl.as_str()) } else { None },
        );
        assert_eq!(code, 0, "mode={mode} stdin={via_stdin} stderr={stderr} lines={lines:?}");
        assert_eq!(lines.len(), 12);
        for (i, line) in lines.iter().enumerate() {
            assert_eq!(line["step_index"].as_u64(), Some(i as u64), "{line}");
        }
        assert_eq!(lines[0]["status"], "STARTED");
        assert_eq!(lines[11]["status"], "CLOSED");

        // Exact byte-for-byte WAL equality with step-by-step output.
        let batch_bytes = std::fs::read(&wal_b).unwrap();
        assert_eq!(batch_bytes, ref_bytes, "WAL diverged for mode={mode} stdin={via_stdin}");

        // Kernel verifier check.
        let (vc, ver) = sbgk(&["audit-verify", "--wal", &wal_b]);
        assert_eq!((vc, ver["status"].as_str()), (0, Some("VERIFIED")), "{ver}");
        assert_eq!(ver["audit_root"], ref_ver["audit_root"]);
        assert_eq!(ver["wal_head"], ref_ver["wal_head"]);
        assert_eq!(ver["records"], ref_ver["records"]);

        // Independent verifier (`yuce-verify.mjs`) check on rules 4 journal.
        let (yc, yv, yerr) = run_yuce_verify(&wal_b, &empty_docs);
        assert_eq!(yc, 0, "yuce-verify failed mode={mode}: {yv} {yerr}");
        assert_eq!(yv["verdict"], "PASS", "yuce-verify verdict mode={mode}: {yv}");
    }
}

#[test]
fn batch_supports_concepts_resume_withdraw_by_record_and_quote_at() {
    let dir = Folder::new("concepts_resume");
    let wal = dir.wal("concepts.wal");
    let doc_a = "Trial one. Dose is 5 mg. Trial two. Dose is 5 mg.\nBaicalin is a flavonoid glycoside.\n";
    let notice = "First trial retracted.\n";

    // Batch 1: start + put + submit (concepts + pinned quotes) + checkpoint with explicit sources & manifest.
    let heart = json!({"cell": "CMECs", "organ": "heart"});
    let batch1 = [
        json!({"step": "start", "run_id": "concepts-batch", "rules": "r2r-audit-rules/5"}),
        json!({"step": "put", "doc_id": "study-a", "text": doc_a}),
        json!({"step": "put", "doc_id": "notice", "text": notice}),
        json!({
            "step": "submit",
            "actor": "worker-1",
            "task": "t1",
            "lines": [
                {"kind": "observe", "local_id": "o1", "doc_id": "study-a", "exact_quote": "Dose is 5 mg.", "terms": [], "quote_at": 11},
                {"kind": "observe", "local_id": "o2", "doc_id": "study-a", "exact_quote": "Dose is 5 mg.", "terms": [], "quote_at": 36},
                {"kind": "observe", "local_id": "o3", "doc_id": "study-a", "exact_quote": "Baicalin is a flavonoid glycoside.", "terms": ["baicalin"]},
                {"kind": "concept", "local_id": "cpt", "label": "baicalin"},
                {"kind": "definition", "local_id": "def", "concept": "cpt", "text": "Baicalin is a flavonoid glycoside.", "scope": {"domain": "pharmacology"}, "based_on": ["o3"]},
                {"kind": "claim", "local_id": "c1", "text": "Trial 1 dose 5 mg.", "subject": "dose1", "stance": "reported", "based_on": ["o1"], "concept_refs": [{"concept": "cpt", "polarity": "asserted", "scope": heart}]},
                {"kind": "claim", "local_id": "c2", "text": "Trial 2 dose 5 mg.", "subject": "dose2", "stance": "reported", "based_on": ["o2"], "concept_refs": [{"concept": "cpt", "polarity": "asserted", "scope": heart}]},
                {"kind": "same_as", "local_id": "sa", "from": "c1", "to": "c2", "concept": "cpt", "scope": heart, "grounds": [{"record": "o3", "polarity": "asserted"}, {"record": "def", "polarity": "asserted"}]},
            ]
        }),
        json!({"step": "checkpoint", "sources": ["study-a", "notice"], "raw_context": "study-a", "manifest": {"phase": 1}}),
    ]
    .iter()
    .map(Value::to_string)
    .collect::<Vec<_>>()
    .join("\n")
        + "\n";
    let b1_file = dir.file("b1.jsonl", &batch1);
    let (code, lines, stderr) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal, "--steps", &b1_file, "--actor", "agent", "--sync", "batch"], None);
    assert_eq!(code, 0, "batch1 failed: {stderr} {lines:?}");
    assert_eq!(lines.len(), 5);
    let accepted = lines[3]["accepted"].as_array().unwrap();
    assert_eq!(accepted.len(), 8);
    let o2_id = accepted[1].as_str().unwrap().to_string();

    // Batch 2: resume existing WAL without `start`, withdraw pinned quote_at + withdraw by record id, seal, close.
    let batch2 = [
        json!({"step": "withdraw", "doc_id": "study-a", "exact_quote": "Dose is 5 mg.", "quote_at": 11, "reason_source_id": "notice"}),
        json!({"step": "withdraw", "record": o2_id, "reason_source_id": "notice"}),
        json!({"step": "seal"}),
        json!({"step": "close"}),
    ]
    .iter()
    .map(Value::to_string)
    .collect::<Vec<_>>()
    .join("\n")
        + "\n";
    let b2_file = dir.file("b2.jsonl", &batch2);
    let (code, lines2, stderr2) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal, "--steps", &b2_file, "--actor", "agent", "--sync", "batch"], None);
    assert_eq!(code, 0, "batch2 failed: {stderr2} {lines2:?}");
    assert_eq!(lines2.len(), 4);
    assert_eq!(lines2[0]["status"], "WITHDRAWN");
    assert_eq!(lines2[1]["status"], "WITHDRAWN");
    assert_eq!(lines2[2]["status"], "SEALED");
    assert_eq!(lines2[3]["status"], "CLOSED");

    let (vc, ver) = sbgk(&["audit-verify", "--wal", &wal]);
    assert_eq!((vc, ver["status"].as_str(), ver["records"].as_u64()), (0, Some("VERIFIED"), Some(8)), "{ver}");
}

#[test]
fn batch_refuses_repeated_axis_key_in_inline_concept_lines_before_commit() {
    let dir = Folder::new("repeated_key");
    let wal = dir.wal("run.wal");

    // Raw JSON string with duplicate `"area"` key inside inline `submit.lines` scope.
    let raw_submit = r#"{"step":"submit","task":"read","lines":[{"kind":"observe","local_id":"o1","doc_id":"study-a","exact_quote":"Baicalin is a flavonoid glycoside.","terms":[]},{"kind":"concept","local_id":"cpt","label":"baicalin"},{"kind":"definition","local_id":"def","concept":"cpt","text":"Baicalin is a flavonoid glycoside.","based_on":["o1"],"scope":{"kind":"district","local_id":"s1","area":"south","area":"north"}}]}"#;
    let steps = format!(
        "{}\n{}\n{}\n{}\n",
        json!({"step": "start", "run_id": "batch-repeated-key", "rules": "r2r-audit-rules/5"}),
        json!({"step": "put", "doc_id": "study-a", "text": "Baicalin is a flavonoid glycoside.\n"}),
        raw_submit,
        json!({"step": "seal"})
    );
    let steps_file = dir.file("steps.jsonl", &steps);

    let (code, lines, stderr) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal, "--steps", &steps_file, "--actor", "agent", "--sync", "batch"], None);
    assert_eq!(code, 1, "expected refusal, stderr={stderr} lines={lines:?}");
    // Steps 0 and 1 succeeded and were synced; step 2 was refused with SCOPE_INVALID; step 3 (seal) never ran.
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert_eq!(lines[0]["status"], "STARTED");
    assert_eq!(lines[1]["status"], "PUT");
    assert_eq!(lines[2]["status"], "REFUSED");
    assert_eq!(lines[2]["step"], "submit");
    assert_eq!(lines[2]["step_index"], 2);
    assert_eq!(lines[2]["error"]["code"], "SCOPE_INVALID");

    // Journal on disk is durable and holds 0 records (nothing from the refused submit was written).
    let (vc, ver) = sbgk(&["audit-verify", "--wal", &wal]);
    assert_eq!((vc, ver["status"].as_str(), ver["records"].as_u64()), (0, Some("VERIFIED"), Some(0)), "{ver}");
}

#[test]
fn batch_refuses_tape_doc_without_proof_and_mutually_exclusive_put_sources() {
    let dir = Folder::new("negative_put");

    // 1. `tape:*` without `tape_proof` under rules 6 is refused identically to step-by-step `put`.
    let wal_tape = dir.wal("tape.wal");
    let steps_tape = [
        json!({"step": "start", "run_id": "tape-neg", "rules": "r2r-audit-rules/6"}),
        json!({"step": "put", "doc_id": "tape:excerpt-1", "text": "Unproved tape bytes.\n"}),
        json!({"step": "seal"}),
    ]
    .iter()
    .map(Value::to_string)
    .collect::<Vec<_>>()
    .join("\n")
        + "\n";
    let f_tape = dir.file("tape.jsonl", &steps_tape);
    let (code, lines, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal_tape, "--steps", &f_tape, "--sync", "batch"], None);
    assert_eq!(code, 1, "{lines:?}");
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[0]["status"], "STARTED");
    assert_eq!(lines[1]["status"], "REFUSED");
    assert_eq!(lines[1]["step"], "put");
    assert_eq!(lines[1]["step_index"], 1);
    let (vc, ver) = sbgk(&["audit-verify", "--wal", &wal_tape]);
    assert_eq!((vc, ver["status"].as_str()), (0, Some("VERIFIED")), "{ver}");

    // 2. Simultaneous `text` and `file` in `put` is refused.
    let wal_excl = dir.wal("excl.wal");
    let sample = dir.file("sample.txt", "Hello.\n");
    let steps_excl = [json!({"step": "start", "run_id": "excl-neg"}), json!({"step": "put", "doc_id": "d1", "text": "Hello.\n", "file": sample})]
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    let f_excl = dir.file("excl.jsonl", &steps_excl);
    let (code, lines, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal_excl, "--steps", &f_excl, "--sync", "step"], None);
    assert_eq!(code, 1, "{lines:?}");
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[1]["status"], "REFUSED");
    assert_eq!(lines[1]["step_index"], 1);

    // 3. `start` on existing non-empty WAL and `start` at step_index > 0 are refused.
    let dup_start =
        [json!({"step": "start", "run_id": "first"}), json!({"step": "start", "run_id": "second"})].iter().map(Value::to_string).collect::<Vec<_>>().join("\n")
            + "\n";
    let wal_dup = dir.wal("dup.wal");
    let f_dup = dir.file("dup.jsonl", &dup_start);
    let (code, lines, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal_dup, "--steps", &f_dup], None);
    assert_eq!(code, 1, "{lines:?}");
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[1]["status"], "REFUSED");
    assert_eq!(lines[1]["step_index"], 1);

    let restart = format!("{}\n", json!({"step": "start", "run_id": "overwrite"}));
    let f_restart = dir.file("restart.jsonl", &restart);
    let (code, lines, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal_dup, "--steps", &f_restart], None);
    assert_eq!(code, 1, "{lines:?}");
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["status"], "REFUSED");
    assert_eq!(lines[0]["step_index"], 0);
}

#[test]
fn batch_stops_fail_fast_on_repair_required_and_syncs_accepted_prefix() {
    let dir = Folder::new("repair_failfast");

    for mode in ["step", "batch"] {
        let wal = dir.wal(&format!("repair_{mode}.wal"));
        // Rules 3 forbids claim-on-claim: lines 0 and 1 are accepted, line 2 fails with REPAIR_REQUIRED.
        // Step 3 (`seal`) must NOT run.
        let steps = [
            json!({"step": "start", "run_id": "repair-check", "rules": "r2r-audit-rules/3"}),
            json!({"step": "put", "doc_id": "s1", "text": "A = 10.\n"}),
            json!({
                "step": "submit",
                "task": "t1",
                "lines": [
                    quote("o", "s1", "A = 10."),
                    fact("a", "A", "10", &["o"]),
                    fact("a2", "2A", "20", &["a"]),
                ]
            }),
            json!({"step": "seal"}),
        ]
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n")
            + "\n";
        let f = dir.file(&format!("repair_{mode}.jsonl"), &steps);
        let (code, lines, stderr) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal, "--steps", &f, "--actor", "agent", "--sync", mode], None);
        assert_eq!(code, 1, "mode={mode} stderr={stderr} lines={lines:?}");
        assert_eq!(lines.len(), 3, "mode={mode}: step 3 must not execute: {lines:?}");
        assert_eq!(lines[0]["status"], "STARTED");
        assert_eq!(lines[1]["status"], "PUT");
        assert_eq!(lines[2]["status"], "REPAIR_REQUIRED");
        assert_eq!(lines[2]["step"], "submit");
        assert_eq!(lines[2]["step_index"], 2);
        assert_eq!(lines[2]["failed_index"], 2);
        assert_eq!(lines[2]["accepted"].as_array().map(Vec::len), Some(2));
        assert_eq!(lines[2]["error"]["code"], "NOT_AN_EVIDENCE");

        // Durable journal verifies cleanly with the 2 accepted records and is NOT sealed.
        let (vc, ver) = sbgk(&["audit-verify", "--wal", &wal]);
        assert_eq!((vc, ver["status"].as_str(), ver["records"].as_u64()), (0, Some("VERIFIED"), Some(2)), "mode={mode}: {ver}");
        let (sc, st) = sbgk(&["audit-read", "status", "--wal", &wal]);
        assert_eq!((sc, st["closed"].as_bool()), (0, Some(false)), "mode={mode}: {st}");
    }
}

#[test]
fn batch_and_step_reject_raw_value_wrappers_and_duplicate_top_level_keys() {
    let dir = Folder::new("raw_value_and_dup_keys");
    let wal = dir.wal("run.wal");

    // Seed a valid rules-5 journal first.
    let seed = [
        json!({"step": "start", "run_id": "raw-value-guard", "rules": "r2r-audit-rules/5"}),
        json!({"step": "put", "doc_id": "d1", "text": "Alpha is one.\n"}),
    ]
    .iter()
    .map(Value::to_string)
    .collect::<Vec<_>>()
    .join("\n")
        + "\n";
    let seed_file = dir.file("seed.jsonl", &seed);
    let (code, lines, stderr) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal, "--steps", &seed_file, "--sync", "batch"], None);
    assert_eq!(code, 0, "seed failed: {stderr} {lines:?}");
    let baseline = std::fs::read(&wal).unwrap();

    // 1. P1-1: reserved `$serde_json::private::RawValue` wrapper at step level (literal and \u0024-escaped)
    //    and inside inline `submit.lines`, plus P2-1 duplicate top-level keys (including \u0065 escape).
    let bad_steps = [
        ("root_raw_wrapper", r#"{"$serde_json::private::RawValue":"{\"step\":\"seal\"}"}"#),
        ("escaped_root_raw_wrapper", r#"{"\u0024serde_json::private::RawValue":"{\"step\":\"seal\"}"}"#),
        (
            "inline_lines_raw_wrapper",
            r#"{"step":"submit","task":"t1","lines":[{"$serde_json::private::RawValue":"{\"kind\":\"observe\",\"local_id\":\"o1\",\"doc_id\":\"d1\",\"exact_quote\":\"Alpha is one.\",\"terms\":[]}"}]}"#,
        ),
        (
            "escaped_inline_lines_raw_wrapper",
            r#"{"step":"submit","task":"t1","lines":[{"\u0024serde_json::private::RawValue":"{\"kind\":\"definition\",\"local_id\":\"d\",\"scope\":{\"a\":\"1\",\"a\":\"2\"}}"}]}"#,
        ),
        ("dup_escaped_step_key", r#"{"step":"seal","st\u0065p":"close"}"#),
        ("dup_lines_key", r#"{"step":"submit","task":"t1","lines":[],"lines":[]}"#),
    ];
    for (tag, raw_step) in bad_steps {
        let f = dir.file(&format!("{tag}.jsonl"), &format!("{raw_step}\n"));
        let (code, out, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal, "--steps", &f, "--sync", "batch"], None);
        assert_eq!(code, 1, "{tag}: expected exit 1, got {out:?}");
        assert_eq!(out.len(), 1, "{tag}: {out:?}");
        assert_eq!(out[0]["status"], "REFUSED", "{tag}: {out:?}");
        assert_eq!(out[0]["step_index"], 0, "{tag}: {out:?}");
        assert_eq!(out[0]["error"]["code"], "BAD_JSON", "{tag}: {out:?}");
        assert_eq!(std::fs::read(&wal).unwrap(), baseline, "{tag}: WAL must stay unchanged");
    }

    // 2. P1-1 in step-by-step `audit-stream submit --lines` AND `batch` `lines_file`:
    //    both whole-array wrapper and element-level wrapper (literal and \u-escaped) must be refused.
    let bad_lines_files = [
        (
            "whole_array_raw",
            r#"{"$serde_json::private::RawValue":"[{\"kind\":\"observe\",\"local_id\":\"o1\",\"doc_id\":\"d1\",\"exact_quote\":\"Alpha is one.\",\"terms\":[]}]"}"#,
        ),
        (
            "escaped_whole_array_raw",
            r#"{"\u0024serde_json::private::RawValue":"[{\"kind\":\"observe\",\"local_id\":\"o1\",\"doc_id\":\"d1\",\"exact_quote\":\"Alpha is one.\",\"terms\":[]}]"}"#,
        ),
        (
            "element_raw",
            r#"[{"$serde_json::private::RawValue":"{\"kind\":\"observe\",\"local_id\":\"o1\",\"doc_id\":\"d1\",\"exact_quote\":\"Alpha is one.\",\"terms\":[]}"}]"#,
        ),
        (
            "escaped_element_raw",
            r#"[{"\u0024serde_json::private::RawValue":"{\"kind\":\"observe\",\"local_id\":\"o1\",\"doc_id\":\"d1\",\"exact_quote\":\"Alpha is one.\",\"terms\":[]}"}]"#,
        ),
    ];
    for (tag, content) in bad_lines_files {
        let lf = dir.file(&format!("{tag}.json"), content);
        let (code, out) = sbgk(&["audit-stream", "submit", "--wal", &wal, "--task", "t1", "--lines", &lf]);
        assert_eq!(code, 1, "step {tag}: {out}");
        assert_eq!(out["status"], "REFUSED", "step {tag}: {out}");
        assert_eq!(out["error"]["code"], "BAD_JSON", "step {tag}: {out}");

        let bf = dir.file(&format!("batch_{tag}.jsonl"), &format!("{}\n", json!({"step": "submit", "task": "t1", "lines_file": lf})));
        let (bcode, bout, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal, "--steps", &bf, "--sync", "batch"], None);
        assert_eq!(bcode, 1, "batch {tag}: {bout:?}");
        assert_eq!(bout[0]["status"], "REFUSED", "batch {tag}: {bout:?}");
        assert_eq!(bout[0]["error"]["code"], "BAD_JSON", "batch {tag}: {bout:?}");
        assert_eq!(std::fs::read(&wal).unwrap(), baseline, "{tag}: WAL must stay unchanged");
    }
}

#[test]
fn external_excerpt_bytes_batch_and_step_by_step_match_with_and_without_tape_dir() {
    use sbgk_core::audit::onto::AuditOntology;
    use sbgk_core::audit::sign::NoteSigner;
    use sbgk_core::audit::state::{AuditState, GenesisSpec, RULES_VERSION_6};
    use sbgk_core::audit::tape::{build_excerpt_and_proof, build_tape_head, scrub_blobs, TapeStore};
    use sbgk_core::hash::{to_hex, ZERO_HASH};

    let dir = Folder::new("external_excerpt_parity");
    let run_id = "ext-excerpt-parity";
    let signer = NoteSigner::generate("scribe").unwrap();
    let vkey = signer.verifier().text();
    let tape_dir = dir.0.join("tape");

    let start_genesis = |name: &str| -> (String, String) {
        let wal_path = dir.0.join(name);
        let mut st = AuditState::prepare_from_docs(&AuditOntology::base(), run_id, Vec::new()).unwrap();
        st.set_rules_version(RULES_VERSION_6).unwrap();
        let spec =
            GenesisSpec { questions: json!([]), settings: json!({}), operator_meta: Some(json!({"scribe_pubkeys": [vkey], "external_excerpt_bytes": true})) };
        st.start_journal(&wal_path, &spec).unwrap();
        let genesis_hash = to_hex(&st.wal_head().unwrap());
        (wal_path.to_str().unwrap().to_string(), genesis_hash)
    };

    let (seed_wal, genesis_hash) = start_genesis("seed.wal");
    let mut tape = TapeStore::open_or_create(&tape_dir, run_id).unwrap();
    tape.bind(&genesis_hash, Some(&vkey)).unwrap();
    tape.append("worker", "client_to_server", "request", Some("read"), json!(1), b"{\"path\":\"secret.txt\"}").unwrap();
    tape.append("worker", "server_to_client", "response", Some("read"), json!(1), b"External excerpt secret fact: value is 42.\n").unwrap();
    let (anchor, sig) = build_tape_head(run_id, "scribe", &signer, &genesis_hash, &tape, 0, &ZERO_HASH).unwrap();
    {
        let mut st = AuditState::open(Path::new(&seed_wal)).unwrap();
        st.append_tape_head("scribe", &anchor, &sig).unwrap();
    }
    let seeded_bytes = std::fs::read(&seed_wal).unwrap();

    let init_ext_wal = |name: &str| -> String {
        let p = dir.0.join(name);
        std::fs::write(&p, &seeded_bytes).unwrap();
        p.to_str().unwrap().to_string()
    };

    let (doc_id, excerpt_bytes, proof) = build_excerpt_and_proof(&tape_dir, tape.events(), tape.len(), &[1, 2]).unwrap();
    drop(tape);
    let excerpt_text = String::from_utf8(excerpt_bytes).unwrap();
    let excerpt_file = dir.file("excerpt.txt", &excerpt_text);
    let proof_file = dir.file("proof.json", &proof.to_string());
    let obs_lines = json!([{"kind": "observe", "local_id": "o1", "doc_id": doc_id, "exact_quote": "External excerpt secret fact: value is 42.", "terms": []}]);
    let obs_file = dir.file("obs.json", &obs_lines.to_string());
    let steps_text =
        [json!({"step": "put", "doc_id": doc_id, "text": excerpt_text, "tape_proof": proof}), json!({"step": "submit", "task": "t1", "lines": obs_lines})]
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
    let steps_file = dir.file("ext_steps.jsonl", &steps_text);

    // (a) WITHOUT `--tape-dir`: both step-by-step and `batch` write the external descriptor on `put`
    //     and identically refuse `submit` with `REPAIR_REQUIRED` / `QUOTE_NOT_FOUND_IN_BYTES`, with byte-identical WALs.
    let wal_step_no_dir = init_ext_wal("step_no_dir.wal");
    let wal_batch_no_dir = init_ext_wal("batch_no_dir.wal");

    let (p_code, p_out) = sbgk(&[
        "audit-stream",
        "put",
        "--wal",
        &wal_step_no_dir,
        "--actor",
        "agent",
        "--doc-id",
        &doc_id,
        "--file",
        &excerpt_file,
        "--tape-proof",
        &proof_file,
    ]);
    assert_eq!((p_code, p_out["status"].as_str()), (0, Some("PUT")), "{p_out}");
    let (s_code, s_out) = sbgk(&["audit-stream", "submit", "--wal", &wal_step_no_dir, "--actor", "agent", "--task", "t1", "--lines", &obs_file]);
    assert_eq!((s_code, s_out["status"].as_str(), s_out["error"]["code"].as_str()), (1, Some("REPAIR_REQUIRED"), Some("QUOTE_NOT_FOUND_IN_BYTES")), "{s_out}");

    let (b_code, b_out, _) =
        sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal_batch_no_dir, "--steps", &steps_file, "--actor", "agent", "--sync", "batch"], None);
    assert_eq!(b_code, 1, "{b_out:?}");
    assert_eq!(b_out.len(), 2, "{b_out:?}");
    assert_eq!(b_out[0]["status"], "PUT");
    assert_eq!((b_out[1]["status"].as_str(), b_out[1]["error"]["code"].as_str()), (Some("REPAIR_REQUIRED"), Some("QUOTE_NOT_FOUND_IN_BYTES")), "{b_out:?}");
    assert_eq!(std::fs::read(&wal_batch_no_dir).unwrap(), std::fs::read(&wal_step_no_dir).unwrap(), "WALs without --tape-dir must be byte-identical");

    // (b) WITH `--tape-dir` and live external blob: both step-by-step and `batch` accept `put` + `submit`, byte-identical WALs.
    let tape_dir_str = tape_dir.to_str().unwrap();
    let wal_step_dir = init_ext_wal("step_with_dir.wal");
    let wal_batch_dir = init_ext_wal("batch_with_dir.wal");

    let (p_code, p_out) = sbgk(&[
        "audit-stream",
        "put",
        "--wal",
        &wal_step_dir,
        "--actor",
        "agent",
        "--tape-dir",
        tape_dir_str,
        "--doc-id",
        &doc_id,
        "--file",
        &excerpt_file,
        "--tape-proof",
        &proof_file,
    ]);
    assert_eq!((p_code, p_out["status"].as_str()), (0, Some("PUT")), "{p_out}");
    let (s_code, s_out) =
        sbgk(&["audit-stream", "submit", "--wal", &wal_step_dir, "--actor", "agent", "--tape-dir", tape_dir_str, "--task", "t1", "--lines", &obs_file]);
    assert_eq!((s_code, s_out["status"].as_str()), (0, Some("COMMITTED")), "{s_out}");

    let (b_code, b_out, b_err) = sbgk_jsonl(
        &["audit-stream", "batch", "--wal", &wal_batch_dir, "--steps", &steps_file, "--actor", "agent", "--tape-dir", tape_dir_str, "--sync", "batch"],
        None,
    );
    assert_eq!(b_code, 0, "{b_err} {b_out:?}");
    assert_eq!((b_out[0]["status"].as_str(), b_out[1]["status"].as_str()), (Some("PUT"), Some("COMMITTED")));
    assert_eq!(std::fs::read(&wal_batch_dir).unwrap(), std::fs::read(&wal_step_dir).unwrap(), "WALs with --tape-dir must be byte-identical");
    let (vc, ver) = sbgk(&["audit-verify", "--wal", &wal_batch_dir]);
    assert_eq!((vc, ver["status"].as_str(), ver["records"].as_u64()), (0, Some("VERIFIED"), Some(1)), "{ver}");

    // (c) WITH `--tape-dir` after scrubbing the blob before `submit`: both step-by-step and `batch` refuse `submit`.
    let wal_step_scrub = init_ext_wal("step_scrub.wal");
    let wal_batch_scrub = init_ext_wal("batch_scrub.wal");
    // Put while blob exists so WAL has descriptor, then scrub blob before running submit.
    for w in [&wal_step_scrub, &wal_batch_scrub] {
        let (pc, po) = sbgk(&[
            "audit-stream",
            "put",
            "--wal",
            w,
            "--actor",
            "agent",
            "--tape-dir",
            tape_dir_str,
            "--doc-id",
            &doc_id,
            "--file",
            &excerpt_file,
            "--tape-proof",
            &proof_file,
        ]);
        assert_eq!((pc, po["status"].as_str()), (0, Some("PUT")), "{po}");
    }
    assert_eq!(scrub_blobs(&tape_dir, &[2]).unwrap(), vec![2]);

    let (sc, so) =
        sbgk(&["audit-stream", "submit", "--wal", &wal_step_scrub, "--actor", "agent", "--tape-dir", tape_dir_str, "--task", "t1", "--lines", &obs_file]);
    assert_eq!((sc, so["status"].as_str(), so["error"]["code"].as_str()), (1, Some("REPAIR_REQUIRED"), Some("QUOTE_NOT_FOUND_IN_BYTES")), "{so}");

    let sub_only_file = dir.file("sub_only.jsonl", &format!("{}\n", json!({"step": "submit", "task": "t1", "lines": obs_lines})));
    let (bc, bo, _) = sbgk_jsonl(
        &["audit-stream", "batch", "--wal", &wal_batch_scrub, "--steps", &sub_only_file, "--actor", "agent", "--tape-dir", tape_dir_str, "--sync", "batch"],
        None,
    );
    assert_eq!(bc, 1, "{bo:?}");
    assert_eq!((bo[0]["status"].as_str(), bo[0]["error"]["code"].as_str()), (Some("REPAIR_REQUIRED"), Some("QUOTE_NOT_FOUND_IN_BYTES")), "{bo:?}");
    assert_eq!(std::fs::read(&wal_batch_scrub).unwrap(), std::fs::read(&wal_step_scrub).unwrap(), "scrubbed WALs must be byte-identical");

    // (d) Starting a standard batch journal with `--tape-dir` is cleanly refused (`requires external excerpts`).
    let wal_bad_start = dir.wal("bad_start.wal");
    let start_file = dir.file("start_only.jsonl", &format!("{}\n", json!({"step": "start", "run_id": "no-ext"})));
    let (rc, ro, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal_bad_start, "--steps", &start_file, "--tape-dir", tape_dir_str], None);
    assert_eq!(rc, 1, "{ro:?}");
    assert_eq!(ro[0]["status"], "REFUSED");
    assert!(ro[0]["error"]["message"].as_str().unwrap_or("").contains("requires external excerpts"), "{ro:?}");
}

#[test]
fn batch_flushes_pending_acks_across_five_thousand_idempotent_seals() {
    let dir = Folder::new("pending_cap");
    let wal = dir.wal("seals.wal");
    let mut buf = String::with_capacity(5002 * 24);
    buf.push_str(&format!("{}\n", json!({"step": "start", "run_id": "cap-check"})));
    buf.push_str(&format!("{}\n", json!({"step": "put", "doc_id": "d1", "text": "Hello.\n"})));
    for _ in 0..5000 {
        buf.push_str("{\"step\":\"seal\"}\n");
    }
    let steps_file = dir.file("seals.jsonl", &buf);

    let (code, lines, stderr) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal, "--steps", &steps_file, "--sync", "batch"], None);
    assert_eq!(code, 0, "5000 seals failed: {stderr}");
    assert_eq!(lines.len(), 5002);
    assert_eq!(lines[0]["status"], "STARTED");
    assert_eq!(lines[1]["status"], "PUT");
    assert_eq!(lines[4096]["step_index"], 4096);
    assert_eq!(lines[5001]["step_index"], 5001);
    assert_eq!(lines[5001]["status"], "SEALED");

    let (vc, ver) = sbgk(&["audit-verify", "--wal", &wal]);
    assert_eq!((vc, ver["status"].as_str()), (0, Some("VERIFIED")), "{ver}");
}

#[test]
fn all_json_inputs_reject_reserved_serde_private_keys_without_corrupting_wal() {
    let dir = Folder::new("reserved_serde_all_inputs");
    let wal = dir.wal("run.wal");

    // Seed a valid journal.
    step_ok(&wal, "start", &["--run-id", "serde-all-inputs", "--rules", "r2r-audit-rules/5"]);
    let d1 = dir.file("d1.txt", "Alpha = 1.\n");
    step_ok(&wal, "put", &["--doc-id", "d1", "--file", &d1]);
    let baseline = std::fs::read(&wal).unwrap();

    // Payloads where the reserved key is SECOND (so serde_json::from_str parses it normally,
    // while JCS would sort '$' before 'x' and brick the WAL on reopen), plus \u-escaped and Number variants.
    let payloads = [
        ("second_raw", r#"{"x":1,"$serde_json::private::RawValue":"{}"}"#),
        ("escaped_second_raw", r#"{"x":1,"\u0024serde_json::private::RawValue":"{}"}"#),
        ("second_number", r#"{"x":1,"$serde_json::private::Number":"42"}"#),
        ("escaped_number", r#"{"x":1,"\u0024serde_json::private::Number":"42"}"#),
    ];

    for (tag, raw) in payloads {
        let pfile = dir.file(&format!("{tag}.json"), raw);

        // 1. Batch checkpoint with `manifest_file` (exact secondary-position JCS bricking reproducer).
        let bf = dir.file(&format!("batch_mf_{tag}.jsonl"), &format!("{}\n", json!({"step": "checkpoint", "manifest_file": pfile})));
        let (code, out, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal, "--steps", &bf, "--sync", "batch"], None);
        assert_eq!(
            (code, out[0]["status"].as_str(), out[0]["error"]["code"].as_str()),
            (1, Some("REFUSED"), Some("BAD_JSON")),
            "batch manifest_file {tag}: {out:?}"
        );

        // 2. Batch checkpoint with inline `manifest`.
        let inline_mf = format!("{{\"step\":\"checkpoint\",\"manifest\":{raw}}}\n");
        let ibf = dir.file(&format!("batch_inline_mf_{tag}.jsonl"), &inline_mf);
        let (code, out, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal, "--steps", &ibf, "--sync", "batch"], None);
        assert_eq!(
            (code, out[0]["status"].as_str(), out[0]["error"]["code"].as_str()),
            (1, Some("REFUSED"), Some("BAD_JSON")),
            "batch inline manifest {tag}: {out:?}"
        );

        // 3. Step-by-step `audit-stream checkpoint --manifest`.
        let (code, out) = sbgk(&["audit-stream", "checkpoint", "--wal", &wal, "--actor", "agent", "--manifest", &pfile]);
        assert_eq!((code, out["status"].as_str(), out["error"]["code"].as_str()), (1, Some("REFUSED"), Some("BAD_JSON")), "step manifest {tag}: {out}");

        // 4. Step-by-step `audit-stream checkpoint --records` and batch `records_file`.
        let (code, out) = sbgk(&["audit-stream", "checkpoint", "--wal", &wal, "--actor", "agent", "--records", &pfile]);
        assert_eq!((code, out["status"].as_str(), out["error"]["code"].as_str()), (1, Some("REFUSED"), Some("BAD_JSON")), "step records {tag}: {out}");
        let rf = dir.file(&format!("batch_rf_{tag}.jsonl"), &format!("{}\n", json!({"step": "checkpoint", "records_file": pfile})));
        let (code, out, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal, "--steps", &rf, "--sync", "batch"], None);
        assert_eq!(
            (code, out[0]["status"].as_str(), out[0]["error"]["code"].as_str()),
            (1, Some("REFUSED"), Some("BAD_JSON")),
            "batch records_file {tag}: {out:?}"
        );

        // 5. Step-by-step `audit-stream put --tape-proof` and batch `tape_proof_file`.
        let (code, out) = sbgk(&["audit-stream", "put", "--wal", &wal, "--actor", "agent", "--doc-id", "d2", "--file", &d1, "--tape-proof", &pfile]);
        assert_eq!((code, out["status"].as_str(), out["error"]["code"].as_str()), (1, Some("REFUSED"), Some("BAD_JSON")), "step tape-proof {tag}: {out}");
        let tpf = dir.file(&format!("batch_tp_{tag}.jsonl"), &format!("{}\n", json!({"step": "put", "doc_id": "d2", "text": "hi", "tape_proof_file": pfile})));
        let (code, out, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal, "--steps", &tpf, "--sync", "batch"], None);
        assert_eq!(
            (code, out[0]["status"].as_str(), out[0]["error"]["code"].as_str()),
            (1, Some("REFUSED"), Some("BAD_JSON")),
            "batch tape_proof_file {tag}: {out:?}"
        );

        // 6. Step-by-step `start --base-ontology` and batch `start.base_ontology` (file & inline).
        let onto_wal = dir.wal(&format!("onto_{tag}.wal"));
        let (code, out) = sbgk(&["audit-stream", "start", "--wal", &onto_wal, "--run-id", "onto-neg", "--base-ontology", &pfile]);
        assert_eq!((code, out["status"].as_str(), out["error"]["code"].as_str()), (1, Some("REFUSED"), Some("BAD_JSON")), "step base-ontology {tag}: {out}");
        let bof = dir.file(&format!("batch_bo_{tag}.jsonl"), &format!("{}\n", json!({"step": "start", "run_id": "onto-neg", "base_ontology": pfile})));
        let (code, out, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &onto_wal, "--steps", &bof], None);
        assert_eq!(
            (code, out[0]["status"].as_str(), out[0]["error"]["code"].as_str()),
            (1, Some("REFUSED"), Some("BAD_JSON")),
            "batch base_ontology file {tag}: {out:?}"
        );
        let bo_inline = dir.file(&format!("batch_bo_inline_{tag}.jsonl"), &format!("{{\"step\":\"start\",\"run_id\":\"onto-neg\",\"base_ontology\":{raw}}}\n"));
        let (code, out, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &onto_wal, "--steps", &bo_inline], None);
        assert_eq!(
            (code, out[0]["status"].as_str(), out[0]["error"]["code"].as_str()),
            (1, Some("REFUSED"), Some("BAD_JSON")),
            "batch base_ontology inline {tag}: {out:?}"
        );
        assert!(!Path::new(&onto_wal).exists(), "{tag}: refused start must not create WAL");

        // WAL must remain untouched, verifiable, and re-openable.
        assert_eq!(std::fs::read(&wal).unwrap(), baseline, "{tag}: WAL mutated after refusal");
    }

    // Confirm WAL verifies cleanly AND a separate process can open and seal it cleanly.
    let (vc, ver) = sbgk(&["audit-verify", "--wal", &wal]);
    assert_eq!((vc, ver["status"].as_str()), (0, Some("VERIFIED")), "{ver}");
    let sealed = step_ok(&wal, "seal", &[]);
    assert_eq!(sealed["status"], "SEALED");
    let (vc2, ver2) = sbgk(&["audit-verify", "--wal", &wal]);
    assert_eq!((vc2, ver2["status"].as_str()), (0, Some("VERIFIED")), "{ver2}");
}

#[test]
fn cli_rules_flag_is_honored_for_batch_start_and_refused_on_conflict_or_non_start() {
    let dir = Folder::new("cli_rules_flag");

    // 1. Exact reproducer: `batch --rules r2r-audit-rules/6` with `start` lacking `"rules"` creates a /6 journal
    //    and refuses unproved `tape:x:1-2` put with rc=1.
    let wal_r6 = dir.wal("r6.wal");
    let steps_r6 = [json!({"step": "start", "run_id": "review"}), json!({"step": "put", "doc_id": "tape:x:1-2", "text": "unproved tape bytes\n"})]
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    let f_r6 = dir.file("r6.jsonl", &steps_r6);
    let (code, out, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal_r6, "--rules", "r2r-audit-rules/6", "--steps", &f_r6, "--sync", "batch"], None);
    assert_eq!(code, 1, "unproved tape put under --rules r2r-audit-rules/6 must be refused: {out:?}");
    assert_eq!(out.len(), 2, "{out:?}");
    assert_eq!((out[0]["status"].as_str(), out[0]["rules_version"].as_str()), (Some("STARTED"), Some("r2r-audit-rules/6")), "{out:?}");
    assert_eq!((out[1]["status"].as_str(), out[1]["step"].as_str(), out[1]["step_index"].as_u64()), (Some("REFUSED"), Some("put"), Some(1)), "{out:?}");
    let (vc, ver) = sbgk(&["audit-verify", "--wal", &wal_r6]);
    assert_eq!((vc, ver["status"].as_str()), (0, Some("VERIFIED")), "{ver}");

    // 2. Agreeing `--rules` and `start.rules` succeeds cleanly.
    let wal_match = dir.wal("match.wal");
    let f_match = dir.file("match.jsonl", &format!("{}\n", json!({"step": "start", "run_id": "agree", "rules": "r2r-audit-rules/6"})));
    let (code, out, stderr) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal_match, "--rules", "r2r-audit-rules/6", "--steps", &f_match], None);
    assert_eq!(code, 0, "{stderr} {out:?}");
    assert_eq!(out[0]["rules_version"], "r2r-audit-rules/6");

    // 3. Conflicting `--rules` vs `start.rules` fails BEFORE creating WAL (rc=1).
    let wal_conflict = dir.wal("conflict.wal");
    let f_conflict = dir.file("conflict.jsonl", &format!("{}\n", json!({"step": "start", "run_id": "conflict", "rules": "r2r-audit-rules/5"})));
    let (code, out, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal_conflict, "--rules", "r2r-audit-rules/6", "--steps", &f_conflict], None);
    assert_eq!(code, 1, "{out:?}");
    assert_eq!(out[0]["status"], "REFUSED");
    assert_eq!(out[0]["error"]["field"], "rules");
    assert!(!Path::new(&wal_conflict).exists(), "conflicting --rules must not create WAL");

    // 4. Invalid `--rules` value fails immediately with rc=1 before touching WAL.
    let wal_invalid = dir.wal("invalid.wal");
    let (code, out, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal_invalid, "--rules", "r2r-audit-rules/99", "--steps", &f_r6], None);
    assert_eq!(code, 1, "{out:?}");
    assert_eq!(out[0]["status"], "REFUSED");
    assert!(!Path::new(&wal_invalid).exists());

    // 5. `--rules` on a batch that does NOT start with `start` (resume OR empty batch) fails with rc=1.
    let before = std::fs::read(&wal_match).unwrap();
    let f_seal = dir.file("seal.jsonl", "{\"step\":\"seal\"}\n");
    let (code, out, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal_match, "--rules", "r2r-audit-rules/6", "--steps", &f_seal], None);
    assert_eq!(code, 1, "{out:?}");
    assert_eq!(out[0]["status"], "REFUSED");
    assert_eq!(out[0]["error"]["field"], "rules");
    assert_eq!(std::fs::read(&wal_match).unwrap(), before, "WAL must stay untouched");

    let f_empty = dir.file("empty.jsonl", "\n   \n");
    let (code, out, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal_match, "--rules", "r2r-audit-rules/6", "--steps", &f_empty], None);
    assert_eq!(code, 1, "{out:?}");
    assert_eq!(out[0]["status"], "REFUSED");
    assert_eq!(out[0]["error"]["field"], "rules");

    // 6. Step-by-step non-`start` subcommands reject `--rules` with rc=1 before touching WAL.
    for sub in ["seal", "close", "checkpoint"] {
        let (code, out) = sbgk(&["audit-stream", sub, "--wal", &wal_match, "--rules", "r2r-audit-rules/6"]);
        assert_eq!((code, out["status"].as_str(), out["error"]["field"].as_str()), (1, Some("REFUSED"), Some("rules")), "sub={sub}: {out}");
    }
    assert_eq!(std::fs::read(&wal_match).unwrap(), before, "WAL must stay untouched after step --rules refusals");
}

#[test]
fn cli_submit_withdraw_and_batch_filter_candidate_spans_while_keeping_canonical_wal() {
    const DOSE: &str = "Dose is 10 mg.";
    let mut nine_doc = String::new();
    for i in 0..9 {
        nine_doc.push_str(&format!("Arm {i}: {DOSE}\n"));
    }
    let offsets: Vec<usize> = nine_doc.match_indices(DOSE).map(|(idx, _)| idx).collect();
    assert_eq!(offsets.len(), 9);
    let first_eight: Vec<Value> = offsets.iter().take(8).map(|&s| json!([s, s + DOSE.len()])).collect();
    let ninth = offsets[8];
    let ninth_span = json!([[ninth, ninth + DOSE.len()]]);

    let dir = Folder::new("cli_cand_filter");
    let doc_file = dir.file("nine.txt", &nine_doc);
    let reason_file = dir.file("reason.txt", "Withdrawn first eight.");
    let manifest_file = dir.file("m.json", "{\"test\":\"upgrade\"}");
    let amb_lines = dir.file("amb.json", &json!([{"kind": "observe", "local_id": "o1", "doc_id": "m", "exact_quote": DOSE, "terms": []}]).to_string());
    let wrong_lines = dir.file(
        "wrong.json",
        &json!([{"kind": "observe", "local_id": "o2", "doc_id": "m", "exact_quote": DOSE, "quote_at": ninth + 1, "terms": []}]).to_string(),
    );

    let wal = dir.wal("step.wal");
    step_ok(&wal, "start", &["--run-id", "cli-cand", "--rules", "r2r-audit-rules/6"]);
    step_ok(&wal, "put", &["--doc-id", "m", "--file", &doc_file]);
    step_ok(&wal, "put", &["--doc-id", "reason", "--file", &reason_file]);
    for &at in &offsets[..8] {
        step_ok(&wal, "withdraw", &["--doc-id", "m", "--exact-quote", DOSE, "--quote-at", &at.to_string(), "--reason-source-id", "reason"]);
    }

    let (c1, out1) = sbgk(&["audit-stream", "submit", "--wal", &wal, "--task", "t1", "--lines", &amb_lines]);
    assert_eq!((c1, out1["status"].as_str(), out1["error"]["code"].as_str()), (1, Some("REPAIR_REQUIRED"), Some("AMBIGUOUS_QUOTE_SPAN")), "{out1}");
    assert_eq!(out1["error"]["expected_by_kernel"]["candidate_spans"], ninth_span, "{out1}");

    let (c2, out2) = sbgk(&["audit-stream", "submit", "--wal", &wal, "--task", "t2", "--lines", &wrong_lines]);
    assert_eq!((c2, out2["status"].as_str(), out2["error"]["field"].as_str()), (1, Some("REPAIR_REQUIRED"), Some("quote_at")), "{out2}");
    assert_eq!(out2["error"]["expected_by_kernel"]["candidate_spans"], ninth_span, "{out2}");

    let (c3, out3) = sbgk(&[
        "audit-stream",
        "withdraw",
        "--wal",
        &wal,
        "--doc-id",
        "m",
        "--exact-quote",
        DOSE,
        "--quote-at",
        &(ninth + 1).to_string(),
        "--reason-source-id",
        "reason",
    ]);
    assert_eq!((c3, out3["status"].as_str(), out3["error"]["field"].as_str()), (1, Some("REFUSED"), Some("quote_at")), "{out3}");
    assert_eq!(out3["error"]["expected_by_kernel"]["candidate_spans"], ninth_span, "{out3}");

    let raw_frames: Vec<Value> = std::fs::read_to_string(&wal).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    let n = raw_frames.len();
    assert_eq!(raw_frames[n - 3]["body"]["outcome"]["result"]["error"]["expected_by_kernel"]["candidate_spans"], json!(first_eight));
    assert_eq!(raw_frames[n - 2]["body"]["outcome"]["result"]["error"]["expected_by_kernel"]["candidate_spans"], json!(first_eight));
    assert_eq!(raw_frames[n - 1]["body"]["outcome"]["error"]["expected_by_kernel"]["candidate_spans"], json!(first_eight));

    let (vc, ver) = sbgk(&["audit-verify", "--wal", &wal]);
    assert_eq!((vc, ver["status"].as_str()), (0, Some("VERIFIED")), "{ver}");
    step_ok(&wal, "checkpoint", &["--manifest", &manifest_file]);
    let (vc2, ver2) = sbgk(&["audit-verify", "--wal", &wal]);
    assert_eq!((vc2, ver2["status"].as_str()), (0, Some("VERIFIED")), "{ver2}");

    let bwal = dir.wal("batch.wal");
    let mut bsteps = vec![
        json!({"step": "start", "run_id": "cli-batch-cand", "rules": "r2r-audit-rules/6"}),
        json!({"step": "put", "doc_id": "m", "text": nine_doc}),
        json!({"step": "put", "doc_id": "reason", "text": "Withdrawn first eight."}),
    ];
    for &at in &offsets[..8] {
        bsteps.push(json!({"step": "withdraw", "doc_id": "m", "exact_quote": DOSE, "quote_at": at, "reason_source_id": "reason"}));
    }
    bsteps.push(json!({"step": "submit", "task": "tb", "lines": [{"kind": "observe", "local_id": "ob", "doc_id": "m", "exact_quote": DOSE, "terms": []}]}));
    let bfile = dir.file("steps.jsonl", &(bsteps.iter().map(Value::to_string).collect::<Vec<_>>().join("\n") + "\n"));
    let (bc, bout, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &bwal, "--steps", &bfile, "--sync", "batch"], None);
    assert_eq!(bc, 1, "{bout:?}");
    let last = bout.last().unwrap();
    assert_eq!((last["status"].as_str(), last["error"]["code"].as_str()), (Some("REPAIR_REQUIRED"), Some("AMBIGUOUS_QUOTE_SPAN")), "{last}");
    assert_eq!(last["error"]["expected_by_kernel"]["candidate_spans"], ninth_span, "{last}");
    let (vc3, ver3) = sbgk(&["audit-verify", "--wal", &bwal]);
    assert_eq!((vc3, ver3["status"].as_str()), (0, Some("VERIFIED")), "{ver3}");
}

#[test]
fn pre_open_file_validation_never_truncates_torn_wal_or_creates_torn_sidecar() {
    use sbgk_core::hash::sha256;

    let dir = Folder::new("torn_pre_open");
    let wal = dir.wal("run.wal");

    // Create a valid rules/5 journal, then append 2 bytes `{"` to simulate an incomplete torn tail.
    step_ok(&wal, "start", &["--run-id", "torn-guard", "--rules", "r2r-audit-rules/5"]);
    let d1 = dir.file("d1.txt", "Baicalin is a flavonoid glycoside.\n");
    step_ok(&wal, "put", &["--doc-id", "study-a", "--file", &d1]);
    let mut torn_bytes = std::fs::read(&wal).unwrap();
    torn_bytes.extend_from_slice(b"{\"");
    std::fs::write(&wal, &torn_bytes).unwrap();
    let expected_len = torn_bytes.len();
    let expected_sha = sha256(&torn_bytes);

    let assert_wal_untouched = |label: &str| {
        let cur = std::fs::read(&wal).unwrap();
        assert_eq!(cur.len(), expected_len, "{label}: WAL length changed (torn tail was truncated!)");
        assert_eq!(sha256(&cur), expected_sha, "{label}: WAL SHA-256 changed");
        let torn_files: Vec<_> = std::fs::read_dir(&dir.0)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".torn-"))
            .collect();
        assert!(torn_files.is_empty(), "{label}: unexpected .torn-* sidecars created: {torn_files:?}");
    };

    let bad_manifest = dir.file("bad_manifest.json", r#"{"x":1,"$serde_json::private::RawValue":"{}"}"#);
    let bad_raw_lines = dir.file("bad_raw_lines.json", r#"{"$serde_json::private::RawValue":"[]"}"#);
    let dup_axis_lines = dir.file(
        "dup_axis_lines.json",
        r#"[{"kind":"observe","local_id":"o1","doc_id":"study-a","exact_quote":"Baicalin is a flavonoid glycoside.","terms":[]},{"kind":"concept","local_id":"cpt","label":"baicalin"},{"kind":"definition","local_id":"def","concept":"cpt","text":"Baicalin is a flavonoid glycoside.","based_on":["o1"],"scope":{"area":"south","area":"north"}}]"#,
    );
    let missing_path = dir.0.join("does_not_exist.json").to_str().unwrap().to_string();

    // 1. Step-by-step invalid manifest_file (`RawValue`) -> rc=1, BAD_JSON, WAL untouched.
    let (c, o) = sbgk(&["audit-stream", "checkpoint", "--wal", &wal, "--manifest", &bad_manifest]);
    assert_eq!((c, o["status"].as_str(), o["error"]["code"].as_str()), (1, Some("REFUSED"), Some("BAD_JSON")), "step manifest: {o}");
    assert_wal_untouched("step manifest_file RawValue");

    // 2. Batch step 0 invalid manifest_file (`RawValue`) -> rc=1, BAD_JSON, WAL untouched.
    let f = dir.file("b_mf.jsonl", &format!("{}\n", json!({"step": "checkpoint", "manifest_file": bad_manifest})));
    let (c, o, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal, "--steps", &f, "--sync", "batch"], None);
    assert_eq!((c, o[0]["status"].as_str(), o[0]["error"]["code"].as_str()), (1, Some("REFUSED"), Some("BAD_JSON")), "batch manifest: {o:?}");
    assert_wal_untouched("batch manifest_file RawValue");

    // 3. Step-by-step & batch `lines_file` with RawValue -> rc=1, BAD_JSON, WAL untouched.
    let (c, o) = sbgk(&["audit-stream", "submit", "--wal", &wal, "--task", "t1", "--lines", &bad_raw_lines]);
    assert_eq!((c, o["status"].as_str(), o["error"]["code"].as_str()), (1, Some("REFUSED"), Some("BAD_JSON")), "step raw lines: {o}");
    assert_wal_untouched("step lines_file RawValue");

    let f = dir.file("b_rl.jsonl", &format!("{}\n", json!({"step": "submit", "task": "t1", "lines_file": bad_raw_lines})));
    let (c, o, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal, "--steps", &f, "--sync", "batch"], None);
    assert_eq!((c, o[0]["status"].as_str(), o[0]["error"]["code"].as_str()), (1, Some("REFUSED"), Some("BAD_JSON")), "batch raw lines: {o:?}");
    assert_wal_untouched("batch lines_file RawValue");

    // 4. Step-by-step & batch `lines_file` with duplicate scope axis on rules/5 -> rc=1, SCOPE_INVALID, WAL untouched.
    let (c, o) = sbgk(&["audit-stream", "submit", "--wal", &wal, "--task", "t1", "--lines", &dup_axis_lines]);
    assert_eq!((c, o["status"].as_str(), o["error"]["code"].as_str()), (1, Some("REFUSED"), Some("SCOPE_INVALID")), "step dup lines: {o}");
    assert_wal_untouched("step lines_file repeated_key");

    let f = dir.file("b_dl.jsonl", &format!("{}\n", json!({"step": "submit", "task": "t1", "lines_file": dup_axis_lines})));
    let (c, o, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal, "--steps", &f, "--sync", "batch"], None);
    assert_eq!((c, o[0]["status"].as_str(), o[0]["error"]["code"].as_str()), (1, Some("REFUSED"), Some("SCOPE_INVALID")), "batch dup lines: {o:?}");
    assert_wal_untouched("batch lines_file repeated_key");

    // 5. Step-by-step & batch with nonexistent files -> rc=1, REFUSED, WAL untouched.
    let (c, o) = sbgk(&["audit-stream", "checkpoint", "--wal", &wal, "--manifest", &missing_path]);
    assert_eq!((c, o["status"].as_str()), (1, Some("REFUSED")), "step missing manifest: {o}");
    assert_wal_untouched("step nonexistent manifest");

    let (c, o) = sbgk(&["audit-stream", "submit", "--wal", &wal, "--task", "t1", "--lines", &missing_path]);
    assert_eq!((c, o["status"].as_str()), (1, Some("REFUSED")), "step missing lines: {o}");
    assert_wal_untouched("step nonexistent lines");

    let (c, o) = sbgk(&["audit-stream", "put", "--wal", &wal, "--doc-id", "d2", "--file", &missing_path]);
    assert_eq!((c, o["status"].as_str()), (1, Some("REFUSED")), "step missing file: {o}");
    assert_wal_untouched("step nonexistent put file");

    for (tag, step_obj) in [
        ("batch missing manifest_file", json!({"step": "checkpoint", "manifest_file": missing_path})),
        ("batch missing lines_file", json!({"step": "submit", "task": "t1", "lines_file": missing_path})),
        ("batch missing put file", json!({"step": "put", "doc_id": "d2", "file": missing_path})),
    ] {
        let f = dir.file(&format!("{}.jsonl", tag.replace(' ', "_")), &format!("{step_obj}\n"));
        let (c, o, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal, "--steps", &f, "--sync", "batch"], None);
        assert_eq!((c, o[0]["status"].as_str()), (1, Some("REFUSED")), "{tag}: {o:?}");
        assert_wal_untouched(tag);
    }

    // 6. `put` static pre-validation (non-UTF-8 `bytes_b64: "/w=="`, non-UTF-8 0xFF file, 16 MiB + 1 byte file,
    //    oversized `doc_id` > MAX_DOC_NAME_BYTES, invalid `--actor ""`) in both step-by-step and batch -> rc=1, WAL untouched.
    let non_utf8_path = dir.0.join("non_utf8.bin");
    std::fs::write(&non_utf8_path, [0xffu8]).unwrap();
    let non_utf8_str = non_utf8_path.to_str().unwrap().to_string();

    let oversize_path = dir.0.join("oversize_16m_plus_1.txt");
    std::fs::write(&oversize_path, vec![b'a'; sbgk_core::audit::state::MAX_DOC_BYTES + 1]).unwrap();
    let oversize_str = oversize_path.to_str().unwrap().to_string();

    let long_doc_id = "d".repeat(sbgk_core::audit::state::MAX_DOC_NAME_BYTES + 1);

    // 6a. `bytes_b64: "/w=="` (0xFF non-UTF-8) in batch.
    let f = dir.file("b_b64_ff.jsonl", &format!("{}\n", json!({"step": "put", "doc_id": "d_b64", "bytes_b64": "/w=="})));
    let (c, o, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal, "--steps", &f, "--sync", "batch"], None);
    assert_eq!((c, o[0]["status"].as_str(), o[0]["error"]["field"].as_str()), (1, Some("REFUSED"), Some("document")), "batch b64 0xFF: {o:?}");
    assert_wal_untouched("batch put bytes_b64 0xFF");

    // 6b. 0xFF file in step-by-step and batch.
    let (c, o) = sbgk(&["audit-stream", "put", "--wal", &wal, "--doc-id", "d_ff", "--file", &non_utf8_str]);
    assert_eq!((c, o["status"].as_str(), o["error"]["field"].as_str()), (1, Some("REFUSED"), Some("document")), "step put 0xFF: {o}");
    assert_wal_untouched("step put file 0xFF");

    let f = dir.file("b_file_ff.jsonl", &format!("{}\n", json!({"step": "put", "doc_id": "d_ff", "file": non_utf8_str})));
    let (c, o, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal, "--steps", &f, "--sync", "batch"], None);
    assert_eq!((c, o[0]["status"].as_str(), o[0]["error"]["field"].as_str()), (1, Some("REFUSED"), Some("document")), "batch put 0xFF: {o:?}");
    assert_wal_untouched("batch put file 0xFF");

    // 6c. 16 MiB + 1 byte file in step-by-step and batch.
    let (c, o) = sbgk(&["audit-stream", "put", "--wal", &wal, "--doc-id", "d_big", "--file", &oversize_str]);
    assert_eq!((c, o["status"].as_str(), o["error"]["field"].as_str()), (1, Some("REFUSED"), Some("document")), "step put 16M+1: {o}");
    assert_wal_untouched("step put file 16M+1");

    let f = dir.file("b_file_big.jsonl", &format!("{}\n", json!({"step": "put", "doc_id": "d_big", "file": oversize_str})));
    let (c, o, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal, "--steps", &f, "--sync", "batch"], None);
    assert_eq!((c, o[0]["status"].as_str(), o[0]["error"]["field"].as_str()), (1, Some("REFUSED"), Some("document")), "batch put 16M+1: {o:?}");
    assert_wal_untouched("batch put file 16M+1");

    // 6d. Oversized `doc_id` (> MAX_DOC_NAME_BYTES) in step-by-step and batch.
    let (c, o) = sbgk(&["audit-stream", "put", "--wal", &wal, "--doc-id", &long_doc_id, "--file", &d1]);
    assert_eq!((c, o["status"].as_str(), o["error"]["field"].as_str()), (1, Some("REFUSED"), Some("doc_id")), "step long doc_id: {o}");
    assert_wal_untouched("step put long doc_id");

    let f = dir.file("b_long_doc.jsonl", &format!("{}\n", json!({"step": "put", "doc_id": long_doc_id, "text": "hello"})));
    let (c, o, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal, "--steps", &f, "--sync", "batch"], None);
    assert_eq!((c, o[0]["status"].as_str(), o[0]["error"]["field"].as_str()), (1, Some("REFUSED"), Some("doc_id")), "batch long doc_id: {o:?}");
    assert_wal_untouched("batch put long doc_id");

    // 6e. Invalid `--actor ""` (step-by-step, batch CLI flag, and batch per-step `"actor": ""`).
    let (c, o) = sbgk(&["audit-stream", "seal", "--wal", &wal, "--actor", ""]);
    assert_eq!((c, o["status"].as_str(), o["error"]["field"].as_str()), (1, Some("REFUSED"), Some("actor")), "step empty actor: {o}");
    assert_wal_untouched("step empty actor");

    let f_seal = dir.file("b_seal.jsonl", "{\"step\":\"seal\"}\n");
    let (c, o, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal, "--actor", "", "--steps", &f_seal], None);
    assert_eq!((c, o[0]["status"].as_str(), o[0]["error"]["field"].as_str()), (1, Some("REFUSED"), Some("actor")), "batch empty CLI actor: {o:?}");
    assert_wal_untouched("batch empty CLI actor");

    let f_step_actor = dir.file("b_step_actor.jsonl", "{\"step\":\"seal\",\"actor\":\"\"}\n");
    let (c, o, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal, "--steps", &f_step_actor], None);
    assert_eq!((c, o[0]["status"].as_str(), o[0]["error"]["field"].as_str()), (1, Some("REFUSED"), Some("actor")), "batch empty step actor: {o:?}");
    assert_wal_untouched("batch empty step actor");

    // 6f. Unsafe integer (`-1`) in `manifest_file` (step-by-step and batch) -> rc=1, WAL untouched.
    let bad_int_mf = dir.file("bad_int_mf.json", r#"{"bad":-1}"#);
    let (c, o) = sbgk(&["audit-stream", "checkpoint", "--wal", &wal, "--manifest", &bad_int_mf]);
    assert_eq!((c, o["status"].as_str()), (1, Some("REFUSED")), "step unsafe int manifest: {o}");
    assert_wal_untouched("step unsafe int manifest");

    let f = dir.file("b_bad_int_mf.jsonl", &format!("{}\n", json!({"step": "checkpoint", "manifest_file": bad_int_mf})));
    let (c, o, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal, "--steps", &f, "--sync", "batch"], None);
    assert_eq!((c, o[0]["status"].as_str()), (1, Some("REFUSED")), "batch unsafe int manifest: {o:?}");
    assert_wal_untouched("batch unsafe int manifest");

    // 7. Step-by-step `withdraw --record` with incompatible `--quote-at` / `--exact-quote` / `--file` -> rc=1, REFUSED, WAL untouched.
    let fake_id = "0".repeat(64);
    let (c, o) = sbgk(&["audit-stream", "withdraw", "--wal", &wal, "--reason-source-id", "study-a", "--record", &fake_id, "--quote-at", "bad"]);
    assert_eq!((c, o["status"].as_str(), o["error"]["field"].as_str()), (1, Some("REFUSED"), Some("record")), "step withdraw --record --quote-at: {o}");
    assert_wal_untouched("step withdraw --record --quote-at");

    let (c, o) = sbgk(&["audit-stream", "withdraw", "--wal", &wal, "--reason-source-id", "study-a", "--record", &fake_id, "--exact-quote", "x"]);
    assert_eq!((c, o["status"].as_str(), o["error"]["field"].as_str()), (1, Some("REFUSED"), Some("record")), "step withdraw --record --exact-quote: {o}");
    assert_wal_untouched("step withdraw --record --exact-quote");

    let (c, o) = sbgk(&["audit-stream", "withdraw", "--wal", &wal, "--reason-source-id", "study-a", "--record", &fake_id, "--file", &d1]);
    assert_eq!((c, o["status"].as_str(), o["error"]["field"].as_str()), (1, Some("REFUSED"), Some("record")), "step withdraw --record --file: {o}");
    assert_wal_untouched("step withdraw --record --file");

    // 8. Negative / out-of-range `quote_at` across step `submit`, step `withdraw`, batch `submit`, and batch `withdraw` ->
    //    rc=1, REFUSED with `error.field == "quote_at"`, WAL untouched.
    for bad_at in [json!(-1), json!(11.5), json!(1u64 << 53)] {
        let bad_q_lines = dir.file(
            "bad_quote_at_lines.json",
            &json!([{"kind": "observe", "local_id": "o1", "doc_id": "study-a", "exact_quote": "Dose is 5 mg.", "terms": [], "quote_at": bad_at}]).to_string(),
        );
        let (c, o) = sbgk(&["audit-stream", "submit", "--wal", &wal, "--task", "t-bad-at", "--lines", &bad_q_lines]);
        assert_eq!(
            (c, o["status"].as_str(), o["error"]["code"].as_str(), o["error"]["field"].as_str()),
            (1, Some("REFUSED"), Some("BAD_FIELD"), Some("quote_at")),
            "step submit bad quote_at {bad_at}: {o}"
        );
        assert_wal_untouched("step submit bad quote_at");

        let f_sub = dir.file(
            "b_bad_quote_at_sub.jsonl",
            &format!(
                "{}\n",
                json!({"step": "submit", "task": "t-bad-at", "lines": [{"kind": "observe", "local_id": "o1", "doc_id": "study-a", "exact_quote": "Dose is 5 mg.", "terms": [], "quote_at": bad_at}]})
            ),
        );
        let (c, o, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal, "--steps", &f_sub, "--sync", "batch"], None);
        assert_eq!(
            (c, o[0]["status"].as_str(), o[0]["error"]["code"].as_str(), o[0]["error"]["field"].as_str()),
            (1, Some("REFUSED"), Some("BAD_FIELD"), Some("quote_at")),
            "batch submit bad quote_at {bad_at}: {o:?}"
        );
        assert_wal_untouched("batch submit bad quote_at");

        let f_wd = dir.file(
            "b_bad_quote_at_wd.jsonl",
            &format!(
                "{}\n",
                json!({"step": "withdraw", "doc_id": "study-a", "exact_quote": "Dose is 5 mg.", "quote_at": bad_at, "reason_source_id": "study-a"})
            ),
        );
        let (c, o, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal, "--steps", &f_wd, "--sync", "batch"], None);
        assert_eq!(
            (c, o[0]["status"].as_str(), o[0]["error"]["code"].as_str(), o[0]["error"]["field"].as_str()),
            (1, Some("REFUSED"), Some("BAD_FIELD"), Some("quote_at")),
            "batch withdraw bad quote_at {bad_at}: {o:?}"
        );
        assert_wal_untouched("batch withdraw bad quote_at");
    }
    for bad_cli_at in ["-1", "11.5", "9007199254740992", "bad"] {
        let (c, o) = sbgk(&[
            "audit-stream",
            "withdraw",
            "--wal",
            &wal,
            "--reason-source-id",
            "study-a",
            "--doc-id",
            "study-a",
            "--exact-quote",
            "Dose is 5 mg.",
            "--quote-at",
            bad_cli_at,
        ]);
        assert_eq!(
            (c, o["status"].as_str(), o["error"]["code"].as_str(), o["error"]["field"].as_str()),
            (1, Some("REFUSED"), Some("BAD_FIELD"), Some("quote_at")),
            "step withdraw --quote-at {bad_cli_at}: {o}"
        );
        assert_wal_untouched("step withdraw --quote-at");
    }
}

#[test]
fn duplicate_cli_flags_are_refused_with_exit_1_before_touching_wal() {
    let dir = Folder::new("dup_cli_flags");
    let steps = [json!({"step": "start", "run_id": "dup-flag-check"}), json!({"step": "put", "doc_id": "tape:x:1-2", "text": "unproved tape bytes\n"})]
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    let f = dir.file("steps.jsonl", &steps);

    // 1. Exact downgrade reproducer: `--rules r2r-audit-rules/6 --rules r2r-audit-rules/5` -> rc=1, WAL not created.
    let wal1 = dir.wal("downgrade.wal");
    let (c, o, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal1, "--rules", "r2r-audit-rules/6", "--rules", "r2r-audit-rules/5", "--steps", &f], None);
    assert_eq!((c, o[0]["status"].as_str(), o[0]["error"]["field"].as_str()), (1, Some("REFUSED"), Some("rules")), "{o:?}");
    assert!(!Path::new(&wal1).exists(), "WAL must not be created on duplicate --rules");

    // 2. Invalid first `--rules` masked by valid second `--rules` -> rc=1, WAL not created.
    let wal2 = dir.wal("masked_invalid.wal");
    let (c, o, _) =
        sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal2, "--rules", "r2r-audit-rules/99", "--rules", "r2r-audit-rules/6", "--steps", &f], None);
    assert_eq!((c, o[0]["status"].as_str(), o[0]["error"]["field"].as_str()), (1, Some("REFUSED"), Some("rules")), "{o:?}");
    assert!(!Path::new(&wal2).exists());

    // 3. Identical repeated `--rules` (mixed space and `=` forms) -> rc=1, WAL not created.
    let wal3 = dir.wal("same_rules.wal");
    let (c, o, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal3, "--rules", "r2r-audit-rules/6", "--rules=r2r-audit-rules/6", "--steps", &f], None);
    assert_eq!((c, o[0]["status"].as_str(), o[0]["error"]["field"].as_str()), (1, Some("REFUSED"), Some("rules")), "{o:?}");
    assert!(!Path::new(&wal3).exists());

    // 4. Duplicate `--rules` on step-by-step `audit-stream start` -> rc=1, WAL not created.
    let wal4 = dir.wal("step_start_dup.wal");
    let (c, o) = sbgk(&["audit-stream", "start", "--wal", &wal4, "--run-id", "dup", "--rules", "r2r-audit-rules/6", "--rules", "r2r-audit-rules/5"]);
    assert_eq!((c, o["status"].as_str(), o["error"]["field"].as_str()), (1, Some("REFUSED"), Some("rules")), "{o}");
    assert!(!Path::new(&wal4).exists());

    // 5. Duplicate single-valued flags (`--sync`, `--wal`, `--actor`) -> rc=1, WAL not created.
    let wal5 = dir.wal("dup_sync.wal");
    let (c, o, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal5, "--sync", "batch", "--sync", "step", "--steps", &f], None);
    assert_eq!((c, o[0]["status"].as_str(), o[0]["error"]["field"].as_str()), (1, Some("REFUSED"), Some("sync")), "{o:?}");
    assert!(!Path::new(&wal5).exists());

    let wal6a = dir.wal("dup_wal_a.wal");
    let wal6b = dir.wal("dup_wal_b.wal");
    let (c, o, _) = sbgk_jsonl(&["audit-stream", "batch", "--wal", &wal6a, "--wal", &wal6b, "--steps", &f], None);
    assert_eq!((c, o[0]["status"].as_str(), o[0]["error"]["field"].as_str()), (1, Some("REFUSED"), Some("wal")), "{o:?}");
    assert!(!Path::new(&wal6a).exists() && !Path::new(&wal6b).exists());

    let wal7 = dir.wal("dup_actor.wal");
    let (c, o) = sbgk(&["audit-stream", "start", "--wal", &wal7, "--run-id", "dup", "--actor", "a", "--actor", "b"]);
    assert_eq!((c, o["status"].as_str(), o["error"]["field"].as_str()), (1, Some("REFUSED"), Some("actor")), "{o}");
    assert!(!Path::new(&wal7).exists());
}

/// Ignored scale benchmark reproducing the 42,012-record Gene Ontology topology (13,732 docs + retraction notice,
/// 13,732 observe + 13,732 claim + 14,548 relation = 42,012 records, 7 withdrawals, seal, close) and reporting
/// exact phase timings (`stage/commit/roots`, `write`, `sync_data`, `open`, `audit-verify`) for `--sync batch`
/// and `--sync step`, plus asserting byte-identical WALs across both sync modes.
#[test]
#[ignore]
fn scale_42k_phase_breakdown() {
    use sbgk_core::audit::onto::AuditOntology;
    use sbgk_core::audit::state::{AuditState, GenesisSpec, RULES_VERSION_4};
    use std::time::Instant;

    const N_DOCS: usize = 13_732;
    const N_RELATIONS: usize = 14_548;
    const N_WITHDRAWALS: usize = 7;

    let docs: Vec<(String, String)> = (0..N_DOCS)
        .map(|i| {
            let pmid = 10_000_000 + i;
            (format!("go_{i:05}"), format!("GO:{i:07} biological_process term_{i} supported by PMID:{pmid} curated evidence.\n"))
        })
        .collect();

    let mut batches: Vec<(String, Vec<Value>)> = Vec::new();
    let mut rel_budget = N_RELATIONS;
    let mut total_records = 0usize;
    let mut base = 0usize;
    while base < N_DOCS {
        let end = (base + 80).min(N_DOCS);
        let span = end - base;
        let mut lines = Vec::with_capacity(256);
        for i in base..end {
            let doc_id = format!("go_{i:05}");
            let pmid = 10_000_000 + i;
            let q = format!("GO:{i:07} biological_process term_{i} supported by PMID:{pmid}");
            lines.push(json!({"kind": "observe", "local_id": format!("o{i}"), "doc_id": doc_id, "exact_quote": q, "terms": [format!("GO:{i:07}")]}));
            lines.push(json!({
                "kind": "claim",
                "local_id": format!("c{i}"),
                "text": format!("GO:{i:07} is supported by PMID:{pmid}."),
                "subject": format!("GO:{i:07}"),
                "predicate": "supported_by",
                "object": format!("PMID:{pmid}"),
                "stance": "reported",
                "based_on": [format!("o{i}")],
            }));
        }
        let max_here = rel_budget.min(256 - lines.len()).min(span * 2);
        let mut added = 0usize;
        if span >= 2 {
            for offset in [1usize, 2usize] {
                for j in 0..span {
                    if added >= max_here {
                        break;
                    }
                    let a = base + j;
                    let b = base + ((j + offset) % span);
                    if a == b {
                        continue;
                    }
                    lines.push(json!({
                        "kind": "relation",
                        "local_id": format!("r{a}_{offset}"),
                        "from": format!("c{a}"),
                        "rel": "supports",
                        "to": format!("c{b}"),
                        "based_on": [format!("o{a}")],
                    }));
                    added += 1;
                }
            }
        }
        rel_budget -= added;
        total_records += lines.len();
        batches.push((format!("go_t_{base:05}"), lines));
        base = end;
    }
    assert_eq!(total_records, 42_012);

    let run_workload = |st: &mut AuditState| -> (f64, f64, f64) {
        let t_put = Instant::now();
        for (doc_id, text) in &docs {
            st.put_document("go-loader", doc_id, text.as_bytes()).unwrap();
        }
        st.put_document("go-loader", "retraction_notice", b"Curated retraction notice for seven Gene Ontology PMIDs.\n").unwrap();
        let put_s = t_put.elapsed().as_secs_f64();

        let t_sub = Instant::now();
        for (idx, (task, lines)) in batches.iter().enumerate() {
            let scope = st.scope_of_lines("go-loader", task, lines);
            let id = format!("stream-{}", st.entries().unwrap_or(idx));
            let rep = st.submit_records_id(&id, "go-loader", task, &scope, lines);
            assert!(rep.error.is_none(), "{:?}", rep.error);
        }
        let sub_s = t_sub.elapsed().as_secs_f64();

        let t_tail = Instant::now();
        for w in 0..N_WITHDRAWALS {
            let doc_id = format!("go_{w:05}");
            let pmid = 10_000_000 + w;
            let q = format!("GO:{w:07} biological_process term_{w} supported by PMID:{pmid}");
            st.withdraw_text_for("go-loader", &doc_id, &q, "retraction_notice").unwrap();
        }
        st.seal().unwrap();
        st.close_run().unwrap();
        let tail_s = t_tail.elapsed().as_secs_f64();
        (put_s, sub_s, tail_s)
    };

    // 1. WAL with --sync batch (deferred sync + single final sync_wal()).
    let dir = Folder::new("scale42k");
    let wal_batch = dir.0.join("batch.wal");
    let t_start_b = Instant::now();
    let mut st_b = AuditState::prepare_from_docs(&AuditOntology::base(), "go-42k", Vec::new()).unwrap();
    st_b.set_rules_version(RULES_VERSION_4).unwrap();
    st_b.set_sync_each_frame(false);
    st_b.start_journal(&wal_batch, &GenesisSpec::default()).unwrap();
    let (b_put, b_sub, b_tail) = run_workload(&mut st_b);
    let t_sync_b = Instant::now();
    st_b.sync_wal().unwrap();
    let b_sync = t_sync_b.elapsed().as_secs_f64();
    let b_total = t_start_b.elapsed().as_secs_f64();
    drop(st_b);

    // 2. WAL with --sync step (per-frame sync_data()).
    let wal_step = dir.0.join("step.wal");
    let t_start_s = Instant::now();
    let mut st_s = AuditState::prepare_from_docs(&AuditOntology::base(), "go-42k", Vec::new()).unwrap();
    st_s.set_rules_version(RULES_VERSION_4).unwrap();
    st_s.set_sync_each_frame(true);
    st_s.start_journal(&wal_step, &GenesisSpec::default()).unwrap();
    let (s_put, s_sub, s_tail) = run_workload(&mut st_s);
    let s_total = t_start_s.elapsed().as_secs_f64();
    drop(st_s);

    assert_eq!(std::fs::read(&wal_batch).unwrap(), std::fs::read(&wal_step).unwrap(), "batch and step WALs must be byte-identical");

    // 3. AuditState::open and AuditState::verify on the 42,012-record WAL.
    let t_open = Instant::now();
    let opened = AuditState::open(&wal_batch).unwrap();
    let open_s = t_open.elapsed().as_secs_f64();
    drop(opened);

    let t_ver = Instant::now();
    let (_verified, _read) = AuditState::verify(&wal_batch, &mut |_, _, _, _| {}).unwrap();
    let verify_s = t_ver.elapsed().as_secs_f64();

    let wal_mb = std::fs::metadata(&wal_batch).unwrap().len() as f64 / (1024.0 * 1024.0);
    println!(
        "{}",
        json!({
            "docs": N_DOCS + 1,
            "records": total_records,
            "withdrawals": N_WITHDRAWALS,
            "wal_mb": (wal_mb * 100.0).round() / 100.0,
            "wal_sync_batch_sec": {
                "put_stage_commit_roots_write": b_put,
                "submit_stage_commit_roots_write": b_sub,
                "tail_withdraw_seal_close": b_tail,
                "final_sync_wal": b_sync,
                "total": b_total,
            },
            "wal_sync_step_sec": {
                "put_stage_commit_roots_write_sync": s_put,
                "submit_stage_commit_roots_write_sync": s_sub,
                "tail_withdraw_seal_close_sync": s_tail,
                "total": s_total,
                "sync_data_delta_put": (s_put - b_put).max(0.0),
                "sync_data_delta_submit": (s_sub - b_sub).max(0.0),
                "sync_data_delta_total": (s_total - b_total).max(0.0),
            },
            "open_sec": open_s,
            "verify_sec": verify_s,
        })
    );
}
