//! WAL canonical replay compatibility and client/dispatcher `candidate_spans` filtering tests.
//!
//! Verifies that:
//! 1. Committed WAL frames and `core.data.receipts` (hashed into `audit_root`) always record canonical
//!    unfiltered `candidate_spans` across `r2r-audit-rules/3`, `/4`, and `/5`, preserving replay of
//!    historical journals and strict `outcome`/`audit_root` verification.
//! 2. All client-facing and dispatcher-facing surfaces return filtered copies excluding withdrawn
//!    `whole_texts` and single-occurrence `quote_at` spans, recomputing from live document bytes
//!    BEFORE `.take(8)` so withdrawing occurrences 1..=8 of 9 still surfaces the 9th occurrence.
//! 3. Idempotent retries with the same `submission_id`, `operations_receipt`, and post-reopen
//!    `receipt_outcome` re-reads return filtered copies without mutating canonical receipts or roots.
//! 4. Historical journals verify, support `checkpoint` continuation + reopen, keep error codes and
//!    `task-repair` counters intact, and reject tampered frames or rc1-style filtered WAL frames.

use sbgk_core::audit::directives::{DispatchConfig, Dispatcher};
use sbgk_core::audit::onto::AuditOntology;
use sbgk_core::audit::state::{AuditState, GenesisSpec, RULES_VERSION_3, RULES_VERSION_4};
use sbgk_core::audit::{AuditStore, Scope};
use sbgk_core::error::Code;
use sbgk_core::hash::{sha256, sha256_parts, to_hex};
use sbgk_core::jcs::to_jcs;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const RULES_VERSION_5: &str = "r2r-audit-rules/5";

struct Folder(PathBuf);

impl Folder {
    fn new(tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!("sbgk-wal-compat-{tag}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn wal(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn start_wal(path: &Path, run_id: &str, rules: &str, docs: Vec<(String, Vec<u8>)>) -> AuditState {
    let mut s = AuditState::prepare_from_docs(&AuditOntology::base(), run_id, docs).unwrap();
    s.set_rules_version(rules).unwrap();
    s.start_journal(path, &GenesisSpec::default()).unwrap();
    s
}

fn observe(local_id: &str, doc_id: &str, quote: &str, quote_at: Option<usize>) -> Value {
    let mut v = json!({"kind": "observe", "local_id": local_id, "doc_id": doc_id, "exact_quote": quote, "terms": []});
    if let Some(at) = quote_at {
        v["quote_at"] = json!(at);
    }
    v
}

fn read_wal_frames(path: &Path) -> Vec<Value> {
    std::fs::read_to_string(path).unwrap().lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect()
}

/// Re-chain outer v3 frame hashes (`body_hash`, `previous`, `hash`) so a tampered `body.outcome`
/// or `body.audit_root` passes framing integrity and specifically exercises semantic replay verification.
fn rechain_v3(mut frames: Vec<Value>) -> String {
    let mut previous = "0".repeat(64);
    for f in &mut frames {
        let bh = sha256_parts(&[b"R2R-FRAME-BODY/2\0", to_jcs(&f["body"]).as_bytes()]);
        f["header"]["body_hash"] = json!(to_hex(&bh));
        f["header"]["previous"] = json!(previous);
        let h = sha256_parts(&[b"R2R-FRAME-HDR/2\0", to_jcs(&f["header"]).as_bytes()]);
        f["hash"] = json!(to_hex(&h));
        previous = to_hex(&h);
    }
    frames.into_iter().map(|f| format!("{}\n", to_jcs(&f))).collect()
}

#[test]
fn canonical_wal_is_preserved_while_all_client_surfaces_filter_and_surface_ninth_occurrence() {
    const DOSE: &str = "Dose is 10 mg.";
    let mut nine_doc = String::new();
    for i in 0..9 {
        nine_doc.push_str(&format!("Arm {i}: {DOSE}\n"));
    }
    let all_offsets: Vec<usize> = nine_doc.match_indices(DOSE).map(|(idx, _)| idx).collect();
    assert_eq!(all_offsets.len(), 9);
    let first_eight_canonical: Vec<Value> = all_offsets.iter().take(8).map(|&s| json!([s, s + DOSE.len()])).collect();
    let ninth = all_offsets[8];
    let ninth_span = json!([[ninth, ninth + DOSE.len()]]);
    let scope = Scope { docs: vec!["m".into()], topic: None, ranges: Vec::new() };

    for rules in [RULES_VERSION_3, RULES_VERSION_4, RULES_VERSION_5] {
        // Test BOTH whole-text withdrawal (all rules) and single-occurrence `quote_at` withdrawal (rules/5).
        let modes: &[bool] = if rules == RULES_VERSION_5 { &[false, true] } else { &[false] };
        for &use_quote_at_withdraw in modes {
            let dir = Folder::new("ninth");
            let wal = dir.wal("run.wal");
            let mut s = start_wal(&wal, "ninth", rules, vec![("m".into(), nine_doc.as_bytes().to_vec()), ("reason".into(), b"Withdrawn.".to_vec())]);

            for (i, &at) in all_offsets.iter().enumerate().take(8) {
                if use_quote_at_withdraw {
                    s.withdraw_text_at_for("owner", "m", DOSE, at, "reason").unwrap();
                } else if rules == RULES_VERSION_3 {
                    s.withdraw_text("owner", "m", &format!("Arm {i}: {DOSE}")).unwrap();
                } else {
                    s.withdraw_text_for("owner", "m", &format!("Arm {i}: {DOSE}"), "reason").unwrap();
                }
            }

            let amb_lines = [observe("o_amb", "m", DOSE, None)];
            let wrong_lines = [observe("o_wrong", "m", DOSE, Some(ninth + 1))];

            // 1. preview_scoped_records_id (does not write WAL)
            let prev = s.preview_scoped_records_id("prev-1", "a", "T1", &scope, &[], &amb_lines);
            let prev_err = prev.error.expect("preview ambiguous");
            assert_eq!((prev_err.code, prev_err.field.as_deref()), (Code::AmbiguousQuoteSpan, Some("exact_quote")));
            assert_eq!(prev_err.expected_by_kernel["candidate_spans"], ninth_span, "{rules} quote_at={use_quote_at_withdraw}");

            // 2. submit_records_id + idempotent repeat with same submission_id
            let rep = s.submit_records_id("sub-amb", "a", "T1", &scope, &amb_lines);
            let err = rep.error.expect("submit ambiguous");
            assert_eq!(err.code, Code::AmbiguousQuoteSpan);
            assert_eq!(err.expected_by_kernel["candidate_spans"], ninth_span, "{rules} quote_at={use_quote_at_withdraw}");
            let entries_after_sub = s.entries().unwrap();
            let root_after_sub = s.audit_root();
            let head_after_sub = s.wal_head();

            // Idempotent retry with identical submission_id must return filtered copy without mutating WAL or roots.
            let retry = s.submit_records_id("sub-amb", "a", "T1", &scope, &amb_lines);
            assert_eq!(retry.error.unwrap().expected_by_kernel["candidate_spans"], ninth_span);
            assert_eq!((s.entries().unwrap(), s.audit_root(), s.wal_head()), (entries_after_sub, root_after_sub, head_after_sub));

            // Raw WAL frame MUST store the canonical unfiltered first-8 candidate_spans!
            let frames = read_wal_frames(&wal);
            let sub_frame = frames.last().unwrap();
            assert_eq!(
                sub_frame["body"]["outcome"]["result"]["error"]["expected_by_kernel"]["candidate_spans"],
                json!(first_eight_canonical),
                "WAL frame must keep canonical unfiltered candidate_spans ({rules})"
            );

            // 3. submit_scoped_records_id + idempotent repeat
            let scoped = s.submit_scoped_records_id("sub-scoped", "a", "T2", &scope, &[], &amb_lines);
            assert_eq!(scoped.error.unwrap().expected_by_kernel["candidate_spans"], ninth_span);
            let scoped_retry = s.submit_scoped_records_id("sub-scoped", "a", "T2", &scope, &[], &amb_lines);
            assert_eq!(scoped_retry.error.unwrap().expected_by_kernel["candidate_spans"], ninth_span);

            // 4. submit_operations_id (batch with submit) + operations_receipt + idempotent repeat
            let batch_ops = vec![json!({
                "kind": "submit",
                "directive": "T3",
                "scope": {"docs": ["m"], "topic": null, "ranges": []},
                "lines": amb_lines,
            })];
            let batch_res = s.submit_operations_id("batch-sub", "a", &batch_ops, None).unwrap();
            assert_eq!(batch_res["error"]["expected_by_kernel"]["candidate_spans"], ninth_span);
            assert_eq!(batch_res["results"][0]["error"]["expected_by_kernel"]["candidate_spans"], ninth_span);
            let batch_retry = s.submit_operations_id("batch-sub", "a", &batch_ops, None).unwrap();
            assert_eq!(batch_retry["error"]["expected_by_kernel"]["candidate_spans"], ninth_span);
            match s.operations_receipt("batch-sub", "a", &batch_ops, None) {
                sbgk_core::audit::Prior::Same(Ok(v)) => {
                    assert_eq!(v["error"]["expected_by_kernel"]["candidate_spans"], ninth_span);
                    assert_eq!(v["results"][0]["error"]["expected_by_kernel"]["candidate_spans"], ninth_span);
                }
                other => panic!("expected Prior::Same(Ok), got {other:?}"),
            }
            // Raw WAL batch frame still has canonical unfiltered spans.
            let frames = read_wal_frames(&wal);
            assert_eq!(frames.last().unwrap()["body"]["outcome"]["result"]["error"]["expected_by_kernel"]["candidate_spans"], json!(first_eight_canonical));

            // 5. Rules 5 wrong `quote_at` on submit, preview, withdraw_text_at, withdraw_text_at_for, preview_withdraw_text_at, and batch revoke_text
            if rules == RULES_VERSION_5 {
                let p_wrong = s.preview_scoped_records_id("prev-w", "a", "T4", &scope, &[], &wrong_lines);
                let p_err = p_wrong.error.unwrap();
                assert_eq!((p_err.code, p_err.field.as_deref()), (Code::QuoteNotFoundInBytes, Some("quote_at")));
                assert_eq!(p_err.expected_by_kernel["candidate_spans"], ninth_span);

                let s_wrong = s.submit_records_id("sub-wrong", "a", "T4", &scope, &wrong_lines);
                assert_eq!(s_wrong.error.unwrap().expected_by_kernel["candidate_spans"], ninth_span);
                let frames = read_wal_frames(&wal);
                assert_eq!(frames.last().unwrap()["body"]["outcome"]["result"]["error"]["expected_by_kernel"]["candidate_spans"], json!(first_eight_canonical));

                let pw = s.preview_withdraw_text_at("owner", "m", DOSE, ninth + 1).err().expect("wrong quote_at preview");
                assert_eq!((pw.code, pw.field.as_deref()), (Code::QuoteNotFoundInBytes, Some("quote_at")));
                assert_eq!(pw.expected_by_kernel["candidate_spans"], ninth_span);

                let w1 = s.withdraw_text_at("owner", "m", DOSE, ninth + 1).unwrap_err();
                assert_eq!(w1.expected_by_kernel["candidate_spans"], ninth_span);
                let frames = read_wal_frames(&wal);
                assert_eq!(frames.last().unwrap()["body"]["outcome"]["error"]["expected_by_kernel"]["candidate_spans"], json!(first_eight_canonical));

                let w2 = s.withdraw_text_at_for("owner", "m", DOSE, ninth + 1, "reason").unwrap_err();
                assert_eq!(w2.expected_by_kernel["candidate_spans"], ninth_span);

                let batch_rev = vec![json!({"kind": "revoke_text", "doc_id": "m", "exact_quote": DOSE, "quote_at": ninth + 1})];
                let brev = s.submit_operations_id("batch-rev", "owner", &batch_rev, None).unwrap();
                assert_eq!(brev["error"]["expected_by_kernel"]["candidate_spans"], ninth_span);
                let frames = read_wal_frames(&wal);
                assert_eq!(frames.last().unwrap()["body"]["outcome"]["result"]["error"]["expected_by_kernel"]["candidate_spans"], json!(first_eight_canonical));
            }

            let final_roots = (s.audit_root(), s.wal_head());
            drop(s);

            // 6. Verify + reopen + re-read stored refusals via `receipt_outcome` (all must hide withdrawn spans)
            let (verified, vj) = AuditState::verify(&wal, &mut |_, _, _, _| {}).unwrap();
            assert_eq!((verified.audit_root(), Some(vj.wal_head)), final_roots);
            assert_eq!(verified.receipt_outcome("sub-amb", "a").unwrap()["result"]["error"]["expected_by_kernel"]["candidate_spans"], ninth_span);
            assert_eq!(verified.receipt_outcome("batch-sub", "a").unwrap()["error"]["expected_by_kernel"]["candidate_spans"], ninth_span);
            if rules == RULES_VERSION_5 {
                assert_eq!(verified.receipt_outcome("sub-wrong", "a").unwrap()["result"]["error"]["expected_by_kernel"]["candidate_spans"], ninth_span);
                assert_eq!(verified.receipt_outcome("batch-rev", "owner").unwrap()["error"]["expected_by_kernel"]["candidate_spans"], ninth_span);
            }
            drop(verified);

            let mut reopened = AuditState::open(&wal).unwrap();
            assert_eq!((reopened.audit_root(), reopened.wal_head()), final_roots);
            assert_eq!(reopened.receipt_outcome("sub-amb", "a").unwrap()["result"]["error"]["expected_by_kernel"]["candidate_spans"], ninth_span);
            // Appending a checkpoint and verifying again must succeed cleanly.
            if rules == RULES_VERSION_3 {
                let ck = json!({"key": "upgrade:test", "from": 0, "to": 0, "context": {"test": "upgrade"}});
                let res = reopened.submit_operations_id("ck-1", "owner", &[], Some(ck)).unwrap();
                assert_eq!(res["checkpointed"], true);
            } else {
                reopened.context_checkpoint("owner", &[], &["m".into(), "reason".into()], None, Some(json!({"test": "upgrade"}))).unwrap();
            }
            drop(reopened);
            AuditState::verify(&wal, &mut |_, _, _, _| {}).unwrap();
        }
    }
}

#[test]
fn historical_wal_compatibility_matrix_reopen_checkpoint_and_tamper_rejection() {
    // Covers across /3, /4, /5:
    // (i) no-withdrawal control,
    // (ii) whole-text withdrawal + ambiguous quote refusal,
    // (iii) quote_at single-occurrence withdrawal + ambiguous quote refusal (/5),
    // (iv) quote_at single-occurrence withdrawal + wrong quote_at submit refusal (/5),
    // (v) quote_at single-occurrence withdrawal + wrong quote_at withdraw refusal (/5),
    // plus tamper checks and rc1-filtered-frame divergence rejection.
    const TEXT: &str = "Word and Word, done.";
    let scope = Scope { docs: vec!["a".into()], topic: None, ranges: Vec::new() };
    let cases: &[(&str, &str)] = &[
        (RULES_VERSION_3, "ctrl"),
        (RULES_VERSION_3, "whole_amb"),
        (RULES_VERSION_4, "ctrl"),
        (RULES_VERSION_4, "whole_amb"),
        (RULES_VERSION_5, "ctrl"),
        (RULES_VERSION_5, "whole_amb"),
        (RULES_VERSION_5, "at_amb"),
        (RULES_VERSION_5, "at_wrong_submit"),
        (RULES_VERSION_5, "at_wrong_withdraw"),
    ];

    for &(rules, mode) in cases {
        let dir = Folder::new(&format!("matrix_{mode}"));
        let wal = dir.wal("hist.wal");
        let mut s = start_wal(&wal, &format!("q02-{mode}"), rules, vec![]);
        s.put_document("agent", "a", TEXT.as_bytes()).unwrap();
        s.put_document("agent", "reason", b"Withdraw first.").unwrap();
        match mode {
            "ctrl" => {}
            "whole_amb" => {
                if rules == RULES_VERSION_3 {
                    s.withdraw_text("agent", "a", "Word").unwrap();
                } else {
                    s.withdraw_text_for("agent", "a", "Word", "reason").unwrap();
                }
            }
            "at_amb" | "at_wrong_submit" | "at_wrong_withdraw" => {
                s.withdraw_text_at_for("agent", "a", "Word", 0, "reason").unwrap();
            }
            _ => unreachable!(),
        }

        let (sub_id, expected_code, expected_filtered) = match mode {
            "ctrl" => {
                let rep = s.submit_records_id("refusal-1", "agent", "t", &scope, &[observe("o", "a", "Word", None)]);
                assert_eq!(rep.error.as_ref().unwrap().expected_by_kernel["candidate_spans"], json!([[0, 4], [9, 13]]));
                ("refusal-1", Code::AmbiguousQuoteSpan, json!([[0, 4], [9, 13]]))
            }
            "whole_amb" => {
                let rep = s.submit_records_id("refusal-1", "agent", "t", &scope, &[observe("o", "a", "Word", None)]);
                assert_eq!(rep.error.as_ref().unwrap().expected_by_kernel["candidate_spans"], json!([]));
                ("refusal-1", Code::AmbiguousQuoteSpan, json!([]))
            }
            "at_amb" => {
                let rep = s.submit_records_id("refusal-1", "agent", "t", &scope, &[observe("o", "a", "Word", None)]);
                assert_eq!(rep.error.as_ref().unwrap().expected_by_kernel["candidate_spans"], json!([[9, 13]]));
                ("refusal-1", Code::AmbiguousQuoteSpan, json!([[9, 13]]))
            }
            "at_wrong_submit" => {
                let rep = s.submit_records_id("refusal-1", "agent", "t", &scope, &[observe("o", "a", "Word", Some(3))]);
                assert_eq!(rep.error.as_ref().unwrap().expected_by_kernel["candidate_spans"], json!([[9, 13]]));
                ("refusal-1", Code::QuoteNotFoundInBytes, json!([[9, 13]]))
            }
            "at_wrong_withdraw" => {
                let err = s.withdraw_text_at_for("agent", "a", "Word", 3, "reason").unwrap_err();
                assert_eq!(err.expected_by_kernel["candidate_spans"], json!([[9, 13]]));
                ("", Code::QuoteNotFoundInBytes, json!([[9, 13]]))
            }
            _ => unreachable!(),
        };
        drop(s);

        // Confirm the WAL frame itself recorded canonical unfiltered [[0,4],[9,13]].
        let frames = read_wal_frames(&wal);
        let last = frames.last().unwrap();
        let wal_err = if mode == "at_wrong_withdraw" { &last["body"]["outcome"]["error"] } else { &last["body"]["outcome"]["result"]["error"] };
        assert_eq!(wal_err["code"], expected_code.as_str(), "{rules} {mode}");
        assert_eq!(wal_err["expected_by_kernel"]["candidate_spans"], json!([[0, 4], [9, 13]]), "{rules} {mode}");

        // Verify, re-read filtered refusal via receipt_outcome, append checkpoint on separate copy, reopen, re-verify.
        let (verified, _) = AuditState::verify(&wal, &mut |_, _, _, _| {}).unwrap();
        if !sub_id.is_empty() {
            let reread = verified.receipt_outcome(sub_id, "agent").unwrap();
            assert_eq!(reread["result"]["error"]["expected_by_kernel"]["candidate_spans"], expected_filtered, "{rules} {mode}");
        }
        drop(verified);

        let cont = dir.wal("continue.wal");
        std::fs::copy(&wal, &cont).unwrap();
        let mut reopened = AuditState::open(&cont).unwrap();
        if rules == RULES_VERSION_3 {
            let ck = json!({"key": "upgrade:checkpoint", "from": 0, "to": 0, "context": {"test": "upgrade"}});
            assert_eq!(reopened.submit_operations_id("ck-1", "agent", &[], Some(ck)).unwrap()["checkpointed"], true);
        } else {
            reopened.context_checkpoint("agent", &[], &["a".into(), "reason".into()], None, Some(json!({"test": "upgrade"}))).unwrap();
        }
        drop(reopened);
        AuditState::verify(&cont, &mut |_, _, _, _| {}).unwrap();
        AuditState::open(&cont).unwrap();

        // Negative tamper check 1: mutating a raw byte breaks framing/checksum verification.
        let mut raw = std::fs::read(&wal).unwrap();
        let pos = raw.len() - 10;
        raw[pos] ^= 0x01;
        let bad_byte = dir.wal("tamper_byte.wal");
        std::fs::write(&bad_byte, raw).unwrap();
        assert!(AuditState::verify(&bad_byte, &mut |_, _, _, _| {}).is_err(), "{rules} {mode}: byte tamper must fail");

        // Negative tamper check 2 (also models an rc1-created filtered refusal WAL):
        // replacing candidate_spans with filtered spans and re-chaining outer frame hashes MUST fail semantic replay.
        if mode != "ctrl" {
            let mut rc1_like = frames.clone();
            let last_mut = rc1_like.last_mut().unwrap();
            if mode == "at_wrong_withdraw" {
                last_mut["body"]["outcome"]["error"]["expected_by_kernel"]["candidate_spans"] = expected_filtered.clone();
            } else {
                last_mut["body"]["outcome"]["result"]["error"]["expected_by_kernel"]["candidate_spans"] = expected_filtered.clone();
            }
            let rc1_wal = dir.wal("rc1_filtered.wal");
            std::fs::write(&rc1_wal, rechain_v3(rc1_like)).unwrap();
            let err = AuditState::verify(&rc1_wal, &mut |_, _, _, _| {}).err().expect("rc1-like filtered outcome must diverge");
            assert!(err.message.contains("diverged"), "{rules} {mode}: expected divergence, got {err}");
        }

        // Negative tamper check 3: mutating audit_root and re-chaining MUST fail semantic replay.
        let mut forged_root = frames;
        forged_root.last_mut().unwrap()["body"]["audit_root"] = json!("0".repeat(64));
        let forged_wal = dir.wal("tamper_root.wal");
        std::fs::write(&forged_wal, rechain_v3(forged_root)).unwrap();
        let err = AuditState::verify(&forged_wal, &mut |_, _, _, _| {}).err().expect("forged audit_root must fail");
        assert!(err.message.contains("diverged"), "{rules} {mode}: expected divergence, got {err}");
    }
}

#[test]
fn dispatcher_repair_cards_filter_candidate_spans_and_preserve_task_repair_counters() {
    const ARMS: &str = "arms.md";
    const QUOTE: &str = "The dose was 10 mg daily.";
    let text = format!("## First arm\n\n{QUOTE}\n\n## Second arm\n\n{QUOTE}\n");
    let first = text.find(QUOTE).unwrap();
    let second = text.rfind(QUOTE).unwrap();

    let dir = Folder::new("dispatch_repair");
    let wal = dir.wal("run.wal");
    let mut s = AuditState::prepare_from_docs(&AuditOntology::base(), "disp-repair", vec![(ARMS.into(), text.as_bytes().to_vec())]).unwrap();
    s.set_rules_version(RULES_VERSION_5).unwrap();
    s.start_journal(&wal, &GenesisSpec::default()).unwrap();
    s.withdraw_text_at("owner", ARMS, QUOTE, second).unwrap();

    let mut d = Dispatcher::new(DispatchConfig::default(), Vec::new());
    let t = loop {
        let card = d.acquire(&s, "w1", false, 0);
        if card["prompt"].as_str().unwrap_or("").contains("## First arm") {
            break card;
        }
        assert_eq!(d.submit(&mut s, card["task_id"].as_str().unwrap(), "w1", &[], 0)["status"], "COMMITTED");
    };
    let task_id = t["task_id"].as_str().unwrap().to_string();
    let p = t["local_id_prefix"].as_str().unwrap();

    // Ambiguous quote after withdrawing second occurrence: card error, refused[0], and problems[0] all show only [first, first+len].
    let r = d.submit(&mut s, &task_id, "w1", &[observe(&format!("{p}o1"), ARMS, QUOTE, None)], 0);
    assert_eq!(r["status"], "REPAIR_REQUIRED", "{r}");
    assert_eq!(r["error"]["code"], "AMBIGUOUS_QUOTE_SPAN");
    assert_eq!(r["error"]["expected_by_kernel"]["candidate_spans"], json!([[first, first + QUOTE.len()]]), "{r}");
    assert_eq!(r["refused"][0]["error"]["expected_by_kernel"]["candidate_spans"], json!([[first, first + QUOTE.len()]]), "{r}");
    assert_eq!(r["problems"][0]["error"]["expected_by_kernel"]["candidate_spans"], json!([[first, first + QUOTE.len()]]), "{r}");
    assert_eq!(d.stats.repairs, 1);

    // Wrong quote_at also hides withdrawn occurrence and increments repair counter + persists task-repair checkpoint mark.
    let r2 = d.submit(&mut s, &task_id, "w1", &[observe(&format!("{p}o2"), ARMS, QUOTE, Some(second + 1))], 0);
    assert_eq!(r2["status"], "REPAIR_REQUIRED", "{r2}");
    assert_eq!((r2["error"]["code"].as_str(), r2["error"]["field"].as_str()), (Some("QUOTE_NOT_FOUND_IN_BYTES"), Some("quote_at")));
    assert_eq!(r2["error"]["expected_by_kernel"]["candidate_spans"], json!([[first, first + QUOTE.len()]]), "{r2}");
    assert_eq!(d.stats.repairs, 2);

    let repair_keys = s.checkpoint_keys(&format!("task-repair:{task_id}:"));
    assert_eq!(repair_keys.len(), 2, "{repair_keys:?}");
    let mark1 = &s.checkpoint(&repair_keys[0]).unwrap()["context"]["refused"][0];
    assert_eq!(mark1["code"], "AMBIGUOUS_QUOTE_SPAN");
    assert_eq!(mark1["field"], "exact_quote");
    let mark2 = &s.checkpoint(&repair_keys[1]).unwrap()["context"]["refused"][0];
    assert_eq!(mark2["code"], "QUOTE_NOT_FOUND_IN_BYTES");
    assert_eq!(mark2["rule"], "byte_quote");

    drop(s);
    AuditState::verify(&wal, &mut |_, _, _, _| {}).unwrap();
}

#[test]
fn canonical_wal_bytes_match_0_3_2_reference_sha256_for_post_withdrawal_refusal() {
    // Reproduces the exact 0.3.2 CLI sequence:
    // - Control (no withdrawal) -> 23,755 bytes, SHA-256 4ef84167626c0cf43c01e8b9f675f3c76a80bbe6b8e6681ff3bf99d14945c514
    // - Whole-text withdrawal + ambiguous submit -> 24,659 bytes, SHA-256 18178459018180421b0ede509af16b1a576a8601060c8db1fbd6dc85d43ca5e6
    // While the WAL bytes match 0.3.2 byte-for-byte, the caller-facing SubmitReport and reopened receipt_outcome hide withdrawn spans.
    let dir = Folder::new("ref032");
    let scope = Scope { docs: vec!["a".into()], topic: None, ranges: Vec::new() };
    let lines = [observe("o", "a", "Word", None)];

    let ctrl_wal = dir.wal("ctrl.wal");
    let mut c = start_wal(&ctrl_wal, "q02", RULES_VERSION_4, Vec::new());
    c.put_document("agent", "a", b"Word and Word, done.").unwrap();
    c.put_document("agent", "reason", b"Withdraw first.").unwrap();
    let rep_c = c.submit_records_id("stream-3", "agent", "t", &scope, &lines);
    assert_eq!(rep_c.error.unwrap().expected_by_kernel["candidate_spans"], json!([[0, 4], [9, 13]]));
    drop(c);
    let ctrl_bytes = std::fs::read(&ctrl_wal).unwrap();
    assert_eq!(ctrl_bytes.len(), 23_755);
    assert_eq!(to_hex(&sha256(&ctrl_bytes)), "4ef84167626c0cf43c01e8b9f675f3c76a80bbe6b8e6681ff3bf99d14945c514");

    let ref_wal = dir.wal("ref.wal");
    let mut s = start_wal(&ref_wal, "q02", RULES_VERSION_4, Vec::new());
    s.put_document("agent", "a", b"Word and Word, done.").unwrap();
    s.put_document("agent", "reason", b"Withdraw first.").unwrap();
    s.withdraw_text_for("agent", "a", "Word", "reason").unwrap();
    let rep = s.submit_records_id("stream-4", "agent", "t", &scope, &lines);
    assert_eq!(rep.error.unwrap().expected_by_kernel["candidate_spans"], json!([]), "client sees filtered candidate_spans");
    assert_eq!(to_hex(&s.audit_root()), "f0bdec9ecacca89ae4731bc91a3bb35c1de8b23c0039ec84b29b118bcf8a4cd6");
    assert_eq!(to_hex(&s.wal_head().unwrap()), "2aa2add00448df3bb0bdf56f59f7a86fd55d13cc07509f919d550edd2f5a94e9");
    drop(s);

    let ref_bytes = std::fs::read(&ref_wal).unwrap();
    assert_eq!(ref_bytes.len(), 24_659);
    assert_eq!(to_hex(&sha256(&ref_bytes)), "18178459018180421b0ede509af16b1a576a8601060c8db1fbd6dc85d43ca5e6");

    let (verified, _) = AuditState::verify(&ref_wal, &mut |_, _, _, _| {}).unwrap();
    assert_eq!(verified.receipt_outcome("stream-4", "agent").unwrap()["result"]["error"]["expected_by_kernel"]["candidate_spans"], json!([]));
}

#[test]
fn receipt_outcome_preserves_full_non_hint_errors_and_filtered_controls_across_rules() {
    let scope = Scope { docs: vec!["d".into()], topic: None, ranges: Vec::new() };
    let report_json = |r: &sbgk_core::audit::SubmitReport| -> Value {
        json!({
            "accepted": r.accepted.iter().map(|id| to_hex(&id.0)).collect::<Vec<_>>(),
            "failed_index": r.failed_index,
            "error": r.error.as_ref().map(|e| e.to_json()),
        })
    };

    for rules in [RULES_VERSION_3, RULES_VERSION_4, RULES_VERSION_5] {
        let dir = Folder::new("receipt_non_hint");
        let wal = dir.wal("run.wal");
        let mut s = start_wal(&wal, "receipt-non-hint", rules, vec![("d".into(), b"one two one".to_vec()), ("reason".into(), b"Withdrawn.".to_vec())]);

        // 1. Missing quote (no candidate_spans / SpanHint::None)
        let missing_lines = [observe("o_missing", "d", "absent", None)];
        let rep_missing = s.submit_records_id("missing", "agent", "task", &scope, &missing_lines);
        let missing_expected = report_json(&rep_missing);
        assert_eq!(missing_expected["accepted"], json!([]));
        assert_eq!(missing_expected["failed_index"], json!(0));
        assert_eq!(missing_expected["error"]["code"], "QUOTE_NOT_FOUND_IN_BYTES");
        assert_eq!(missing_expected["error"]["field"], "exact_quote");
        let wal_missing = read_wal_frames(&wal).last().unwrap()["body"]["outcome"]["result"].clone();
        assert_eq!(wal_missing, missing_expected, "{rules}: missing WAL mismatch");
        assert_eq!(s.receipt_outcome("missing", "agent").unwrap()["result"], missing_expected, "{rules}: immediate missing receipt_outcome");
        let len_before = std::fs::metadata(&wal).unwrap().len();
        let retry_missing = s.submit_records_id("missing", "agent", "task", &scope, &missing_lines);
        assert_eq!(report_json(&retry_missing), missing_expected, "{rules}: missing idempotent retry");
        assert_eq!(std::fs::metadata(&wal).unwrap().len(), len_before, "{rules}: retry must not grow WAL");

        // 2. Unknown record kind (no candidate_spans / SpanHint::None)
        let bad_kind_lines = [json!({"kind": "nonexistent_kind", "local_id": "bad1"})];
        let rep_kind = s.submit_records_id("bad-kind", "agent", "task", &scope, &bad_kind_lines);
        let kind_expected = report_json(&rep_kind);
        assert_eq!(kind_expected["accepted"], json!([]));
        assert_eq!(kind_expected["failed_index"], json!(0));
        assert_eq!(kind_expected["error"]["code"], "BAD_FIELD");
        let wal_kind = read_wal_frames(&wal).last().unwrap()["body"]["outcome"]["result"].clone();
        assert_eq!(wal_kind, kind_expected, "{rules}: bad-kind WAL mismatch");
        assert_eq!(s.receipt_outcome("bad-kind", "agent").unwrap()["result"], kind_expected, "{rules}: immediate bad-kind receipt_outcome");
        let len_before = std::fs::metadata(&wal).unwrap().len();
        let retry_kind = s.submit_records_id("bad-kind", "agent", "task", &scope, &bad_kind_lines);
        assert_eq!(report_json(&retry_kind), kind_expected, "{rules}: bad-kind idempotent retry");
        assert_eq!(std::fs::metadata(&wal).unwrap().len(), len_before, "{rules}: retry must not grow WAL");

        // 3. Partially accepted list: line 0 succeeds ("two"), line 1 fails ("absent")
        let partial_lines = [observe("o_ok", "d", "two", None), observe("o_miss2", "d", "absent", None)];
        let rep_partial = s.submit_records_id("partial", "agent", "task", &scope, &partial_lines);
        let partial_expected = report_json(&rep_partial);
        assert_eq!(partial_expected["accepted"].as_array().map(Vec::len), Some(1), "{rules}: {partial_expected}");
        assert_eq!(partial_expected["failed_index"], json!(1));
        assert_eq!(partial_expected["error"]["code"], "QUOTE_NOT_FOUND_IN_BYTES");
        assert_eq!(partial_expected["error"]["field"], "exact_quote");
        let wal_partial = read_wal_frames(&wal).last().unwrap()["body"]["outcome"]["result"].clone();
        assert_eq!(wal_partial, partial_expected, "{rules}: partial WAL mismatch");
        assert_eq!(s.receipt_outcome("partial", "agent").unwrap()["result"], partial_expected, "{rules}: immediate partial receipt_outcome");
        let len_before = std::fs::metadata(&wal).unwrap().len();
        let retry_partial = s.submit_records_id("partial", "agent", "task", &scope, &partial_lines);
        assert_eq!(report_json(&retry_partial), partial_expected, "{rules}: partial idempotent retry");
        assert_eq!(std::fs::metadata(&wal).unwrap().len(), len_before, "{rules}: retry must not grow WAL");

        // 4. Control before withdrawal: ambiguous "one" retains full error and [[0,3],[8,11]]
        let amb_lines = [observe("o_amb", "d", "one", None)];
        let rep_amb_before = s.submit_records_id("amb-before", "agent", "task", &scope, &amb_lines);
        let amb_before_expected = report_json(&rep_amb_before);
        assert_eq!(amb_before_expected["error"]["code"], "AMBIGUOUS_QUOTE_SPAN");
        assert_eq!(amb_before_expected["error"]["expected_by_kernel"]["candidate_spans"], json!([[0, 3], [8, 11]]));
        assert_eq!(s.receipt_outcome("amb-before", "agent").unwrap()["result"], amb_before_expected, "{rules}: immediate amb-before");

        // 5. Control after withdrawal: withdraw "one"; WAL keeps canonical [[0,3],[8,11]], client & receipt_outcome return []
        if rules == RULES_VERSION_3 {
            s.withdraw_text("owner", "d", "one").unwrap();
        } else {
            s.withdraw_text_for("owner", "d", "one", "reason").unwrap();
        }
        let rep_amb_after = s.submit_records_id("amb-after", "agent", "task", &scope, &amb_lines);
        let amb_after_expected = report_json(&rep_amb_after);
        assert_eq!(amb_after_expected["error"]["code"], "AMBIGUOUS_QUOTE_SPAN");
        assert_eq!(amb_after_expected["error"]["expected_by_kernel"]["candidate_spans"], json!([]));
        let wal_amb_after = read_wal_frames(&wal).last().unwrap()["body"]["outcome"]["result"].clone();
        assert_eq!(wal_amb_after["error"]["expected_by_kernel"]["candidate_spans"], json!([[0, 3], [8, 11]]));
        assert_eq!(s.receipt_outcome("amb-after", "agent").unwrap()["result"], amb_after_expected, "{rules}: immediate amb-after");
        // Earlier amb-before receipt re-read after withdrawal also hides withdrawn spans while preserving all other error fields.
        assert_eq!(s.receipt_outcome("amb-before", "agent").unwrap()["result"], amb_after_expected, "{rules}: amb-before filtered after withdrawal");
        let len_before = std::fs::metadata(&wal).unwrap().len();
        let retry_amb_after = s.submit_records_id("amb-after", "agent", "task", &scope, &amb_lines);
        assert_eq!(report_json(&retry_amb_after), amb_after_expected, "{rules}: amb-after idempotent retry");
        assert_eq!(std::fs::metadata(&wal).unwrap().len(), len_before, "{rules}: retry must not grow WAL");

        let final_roots = (s.audit_root(), s.wal_head());
        drop(s);

        // Check after AuditState::verify and after AuditState::open: full equality of error JSON, accepted, and failed_index.
        let (verified, vj) = AuditState::verify(&wal, &mut |_, _, _, _| {}).unwrap();
        assert_eq!((verified.audit_root(), Some(vj.wal_head)), final_roots);
        assert_eq!(verified.receipt_outcome("missing", "agent").unwrap()["result"], missing_expected, "{rules}: verify missing");
        assert_eq!(verified.receipt_outcome("bad-kind", "agent").unwrap()["result"], kind_expected, "{rules}: verify bad-kind");
        assert_eq!(verified.receipt_outcome("partial", "agent").unwrap()["result"], partial_expected, "{rules}: verify partial");
        assert_eq!(verified.receipt_outcome("amb-after", "agent").unwrap()["result"], amb_after_expected, "{rules}: verify amb-after");
        drop(verified);

        let reopened = AuditState::open(&wal).unwrap();
        assert_eq!((reopened.audit_root(), reopened.wal_head()), final_roots);
        assert_eq!(reopened.receipt_outcome("missing", "agent").unwrap()["result"], missing_expected, "{rules}: open missing");
        assert_eq!(reopened.receipt_outcome("bad-kind", "agent").unwrap()["result"], kind_expected, "{rules}: open bad-kind");
        assert_eq!(reopened.receipt_outcome("partial", "agent").unwrap()["result"], partial_expected, "{rules}: open partial");
        assert_eq!(reopened.receipt_outcome("amb-after", "agent").unwrap()["result"], amb_after_expected, "{rules}: open amb-after");
    }
}
