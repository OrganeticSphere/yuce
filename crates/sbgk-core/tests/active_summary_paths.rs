//! Live evidence is a path property. Use real, reopenable journals and a real dispatcher.
use sbgk_core::audit::directives::{DispatchConfig, Dispatcher, ResearchQuestion};
use sbgk_core::audit::onto::AuditOntology;
use sbgk_core::audit::state::AuditState;
use sbgk_core::audit::{read, AuditStore, RecordId, Scope};
use sbgk_core::hash::sha256;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};

struct Wal(std::path::PathBuf);
impl Drop for Wal {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}
fn dispatcher() -> Dispatcher {
    let rq = ResearchQuestion { id: "RQ".into(), text: "What holds about topic?".into(), about: vec!["topic".into()], ..Default::default() };
    Dispatcher::new(DispatchConfig::default(), vec![rq])
}
fn claim(id: &str, grounds: &[&str]) -> Value {
    json!({"kind":"claim","local_id":id,"text":format!("Topic {id}."),"subject":"topic","stance":"reported","based_on":grounds})
}
fn seed(broken_middle: bool, extra: bool) -> (Wal, AuditState, Vec<RecordId>) {
    seed_with_third(broken_middle, extra, false)
}
fn seed_with_third(broken_middle: bool, extra: bool, third: bool) -> (Wal, AuditState, Vec<RecordId>) {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let w = Wal(std::env::temp_dir().join(format!("summary_path_{}_{}.wal", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed))));
    assert!(!w.0.exists());
    let mut docs = vec![
        ("A".into(), b"+++\ndate = 2026-01-01\n+++\nTopic old.\nTopic alpha.\n".to_vec()),
        ("B".into(), b"+++\ndate = 2026-02-02\n+++\nTopic beta.\nTopic minor.\n".to_vec()),
    ];
    if third {
        docs.push(("C".into(), b"Topic third.\nTopic trigger.\nTopic fresh.\n".to_vec()));
    }
    let mut s = AuditState::create(&w.0, &AuditOntology::base(), &docs, "paths", sha256(b"paths")).unwrap();
    s.submit_operations_id(
        "config",
        "kernel",
        &[],
        Some(json!({"key":"audit:mcp:coverage","from":0,"to":0,
        "context":{"graph_quality":{"temporal_summary":true}}})),
    )
    .unwrap();
    let obs = |id: &str, doc: &str, text: &str| json!({"kind":"observe","local_id":id,"doc_id":doc,"terms":["topic"],"exact_quote":text});
    let mut rows = vec![obs("old", "A", "Topic old."), obs("alpha", "A", "Topic alpha."), obs("beta", "B", "Topic beta.")];
    let mut x = if broken_middle {
        rows.push(claim("y", &["old", "beta"]));
        claim("x", &["y", "alpha"])
    } else {
        claim("x", &["old", "beta"])
    };
    x["basis_rule"] = json!("any");
    rows.push(x);
    if extra {
        rows.push(claim("extra", if broken_middle { &["beta"] } else { &["alpha"] }));
    }
    if third {
        rows.push(obs("third", "C", "Topic third."));
        rows.push(claim("cc", &["third"]));
    }
    let scope = Scope { docs: docs.into_iter().map(|(id, _)| id).collect(), ..Default::default() };
    let r = s.submit_records("seed", "facts", &scope, &rows);
    assert!(r.error.is_none(), "{:?}", r.error);
    (w, s, r.accepted)
}
fn withdraw(s: &mut AuditState) {
    assert_eq!(s.withdraw_text("owner", "A", "Topic old.").unwrap(), 1);
}
fn docs(s: &AuditState, text: &str) -> Value {
    let view = read::active_claims(s, None, None);
    view["groups"].as_array().unwrap().iter().find(|g| g["text"] == text).unwrap()["documents"].clone()
}
fn window(d: &Dispatcher, s: &AuditState) -> Value {
    d.offline_diagnostics(s)["summary_windows"]["RQ"].clone()
}
fn records(win: &Value) -> &str {
    win["prompt"].as_str().unwrap().split_once("\nRECORDS:\n").unwrap().1.split_once("\nACCEPTED LINKS:").unwrap().0
}
fn task(s: &mut AuditState, d: &mut Dispatcher) -> Value {
    for i in 0..8 {
        let t = d.acquire(s, "reader", true, i);
        if t["kind"] == "SUMMARIZE" {
            return t;
        }
        assert_eq!(t["kind"], "EXTEND", "{t}");
        let r = d.submit(s, t["task_id"].as_str().unwrap(), "reader", &[], i);
        assert_eq!(r["status"], "COMMITTED", "{r}");
    }
    panic!("no summary task")
}
fn send(s: &mut AuditState, d: &mut Dispatcher, basis: &[&str], id: &str) -> Value {
    let t = task(s, d);
    let done = json!({"kind":"done","local_id":"end","rq_id":"RQ","directive_id":t["task_id"],"outcome":"answered","answer_ids":[id]});
    d.submit(s, t["task_id"].as_str().unwrap(), "reader", &[claim(id, basis), done], 12)
}
fn reopen(w: &Wal, s: AuditState) -> (AuditState, Dispatcher) {
    let roots = (s.wal_head(), s.audit_root(), s.session_root());
    drop(s);
    let before = std::fs::read(&w.0).unwrap();
    let (checked, receipt) = AuditState::verify(&w.0, &mut |_, _, _, _| {}).unwrap();
    assert_eq!(receipt.bytes, receipt.complete_bytes);
    assert_eq!((Some(receipt.wal_head), checked.audit_root(), checked.session_root()), roots);
    drop(checked);
    let s = AuditState::open(&w.0).unwrap();
    assert_eq!((s.wal_head(), s.audit_root(), s.session_root()), roots);
    let mut d = dispatcher();
    d.recover(&s);
    assert_eq!(before, std::fs::read(&w.0).unwrap());
    (s, d)
}
fn incomplete(middle: bool) {
    let (w, mut s, ids) = seed(middle, true);
    withdraw(&mut s);
    let mut d = dispatcher();
    assert_eq!(window(&d, &s)["reports_quoted"], json!(["A", "B"]));
    let x = ids[ids.len() - 2].short();
    let r = send(&mut s, &mut d, &[&x], "result");
    assert_eq!(r["status"], "REPAIR_REQUIRED", "{r}");
    assert_eq!(r["refused"][0]["error"]["code"], "NO_EVIDENCE", "{r}");
    assert_eq!(r["refused"][0]["error"]["expected_by_kernel"]["missing_reports"], json!([if middle { "B" } else { "A" }]));
    assert!(r["accepted_locals"]["end"].is_null());
    let (mut s, mut d) = reopen(&w, s);
    let fix = send(&mut s, &mut d, &[&ids[if middle { 2 } else { 1 }].short()], "delta");
    assert_eq!(fix["status"], "COMMITTED", "{fix}");
    let (s, mut d) = reopen(&w, s);
    assert_eq!(d.acquire(&s, "next", true, 25)["status"], "COMPLETE");
}
#[test]
fn p6a_missing_document_despite_a_live_sibling_in_the_issued_window() {
    incomplete(false)
}
#[test]
fn p7a_an_observation_beyond_a_fallen_intermediate_is_not_support() {
    incomplete(true)
}
#[test]
fn p7b_a_direct_alternative_restores_the_final_result_only() {
    let (w, mut s, ids) = seed(true, true);
    withdraw(&mut s);
    let mut d = dispatcher();
    let r = send(&mut s, &mut d, &[&ids[4].short(), &ids[2].short()], "result");
    assert_eq!(r["status"], "COMMITTED", "{r}");
    let (s, mut d) = reopen(&w, s);
    assert_eq!(d.acquire(&s, "next", true, 25)["status"], "COMPLETE");
    assert_eq!(docs(&s, "Topic result."), json!(["A", "B"]));
    assert_eq!(docs(&s, "Topic x."), json!(["A"]));
}
#[test]
fn multi_date_any_loses_only_the_withdrawn_report_and_its_prompt_reference() {
    let (_w, mut s, ids) = seed(false, false);
    let mut d = dispatcher();
    let before = window(&d, &s);
    assert_eq!(before["reports_relevant"], json!(["A", "B"]));
    assert!(records(&before).contains("2026-01-01"));
    withdraw(&mut s);
    let after = window(&d, &s);
    assert_eq!(after["reports_relevant"], json!(["B"]));
    assert_eq!(after["reports_quoted"], json!(["B"]));
    assert!(!records(&after).contains("2026-01-01"));
    assert!(records(&after).contains("2026-02-02"));
    assert!(!records(&after).contains(&ids[0].short()));
    assert!(records(&after).contains(&ids[2].short()));
    assert_eq!(send(&mut s, &mut d, &[&ids[3].short()], "honest")["status"], "COMMITTED");
}
#[test]
fn fallen_middle_cannot_lend_a_quote_or_an_id_to_a_standing_parent() {
    let (_w, mut s, ids) = seed(true, false);
    withdraw(&mut s);
    let win = window(&dispatcher(), &s);
    assert!(s.is_grounded(&ids[2]));
    assert!(!s.is_grounded(&ids[3]));
    assert!(s.is_grounded(&ids[4]));
    assert!(!records(&win).contains(&ids[3].short()), "{}", records(&win));
    assert_eq!(win["reports_relevant"], json!(["A"]));
    assert_eq!(docs(&s, "Topic x."), json!(["A"]));
    let original = s.record(&ids[4]).unwrap().based_on;
    assert!(original.contains(&ids[3]) && original.contains(&ids[1]));
}

#[test]
fn a_live_alternative_with_both_documents_remains_complete_across_recovery() {
    let (w, mut s, ids) = seed(true, true);
    let mut d = dispatcher();
    let r = send(&mut s, &mut d, &[&ids[4].short(), &ids[2].short()], "result");
    assert_eq!(r["status"], "COMMITTED", "{r}");
    withdraw(&mut s);
    assert!(d.accepted_outcomes(&s)["RQ"].is_object());
    let (s, d) = reopen(&w, s);
    assert!(d.accepted_outcomes(&s)["RQ"].is_object());
    assert_eq!(docs(&s, "Topic result."), json!(["A", "B"]));
}

#[test]
fn losing_the_only_path_to_a_still_required_report_reopens_live_and_on_recovery() {
    let (w, mut s, ids) = seed(true, true);
    let mut d = dispatcher();
    let r = send(&mut s, &mut d, &[&ids[4].short()], "result");
    assert_eq!(r["status"], "COMMITTED", "{r}");
    let complete = d.accepted_outcomes(&s);
    let done = complete["RQ"]["done"].as_str().unwrap();
    let checkpoint = s.checkpoint("task:rq:RQ").unwrap();
    let issued = checkpoint["context"]["summary_observations"].as_array().unwrap();
    assert_eq!(issued.len(), 3);
    for id in &ids[..3] {
        assert!(issued.contains(&json!(sbgk_core::hash::to_hex(&id.0))));
    }
    let (mut s, d) = reopen(&w, s);
    assert_eq!(d.accepted_outcomes(&s), complete);
    withdraw(&mut s);
    let live = d.accepted_outcomes(&s);
    assert_eq!(live["RQ"]["requires_repair"], true, "{live}");
    assert_eq!(live["RQ"]["source_done"], done);
    assert!(live["RQ"]["done"].is_null());
    assert_eq!(s.checkpoint("task:rq:RQ").unwrap(), checkpoint);
    let (mut s, mut d) = reopen(&w, s);
    assert_eq!(live, d.accepted_outcomes(&s));
    let r = send(&mut s, &mut d, &[&ids[2].short()], "replacement");
    assert_eq!(r["status"], "COMMITTED", "{r}");
    let (s, d) = reopen(&w, s);
    let repaired = d.accepted_outcomes(&s);
    assert_ne!(repaired["RQ"]["done"].as_str().unwrap(), done);
    assert_eq!(repaired["RQ"]["answer_ids"].as_array().unwrap().len(), 2);
}

#[test]
fn no_coverage_debt_when_the_only_shown_observation_of_a_report_is_withdrawn() {
    let (w, mut s, ids) = seed(false, false);
    let mut d = dispatcher();
    assert_eq!(send(&mut s, &mut d, &[&ids[3].short()], "result")["status"], "COMMITTED");
    withdraw(&mut s);
    // An unissued, still-standing quote in A cannot create a coverage requirement.
    assert!(s.is_grounded(&ids[1]));
    assert!(d.accepted_outcomes(&s)["RQ"]["done"].is_string());
    let (s, d) = reopen(&w, s);
    assert!(d.accepted_outcomes(&s)["RQ"]["done"].is_string());
}

#[test]
fn an_explicit_empty_unknown_never_promises_coverage() {
    let (w, mut s, _) = seed(false, false);
    let mut d = dispatcher();
    let t = task(&mut s, &mut d);
    let done = json!({"kind":"done","local_id":"end","rq_id":"RQ","directive_id":t["task_id"],"outcome":"unknown","answer_ids":[]});
    let r = d.submit(&mut s, t["task_id"].as_str().unwrap(), "reader", &[done], 12);
    assert_eq!(r["status"], "COMMITTED", "{r}");
    assert!(s.checkpoint("task:rq:RQ").unwrap()["context"].get("summary_observations").is_none());
    withdraw(&mut s);
    let (s, d) = reopen(&w, s);
    assert_eq!(d.accepted_outcomes(&s)["RQ"]["outcome"], "unknown");
}

#[test]
fn a_malformed_window_does_not_get_legacy_treatment() {
    let (_w, mut s, ids) = seed(true, true);
    let mut d = dispatcher();
    assert_eq!(send(&mut s, &mut d, &[&ids[4].short()], "result")["status"], "COMMITTED");
    let mut ctx = s.checkpoint("task:rq:RQ").unwrap()["context"].clone();
    let checkpoint = |c: &Value| json!({"key":"task:rq:RQ","from":0,"to":0,"context":c});
    let valid = sbgk_core::hash::to_hex(&ids[2].0);
    let claim_id = sbgk_core::hash::to_hex(&ids[4].0);
    for (i, bad) in [json!(null), json!(["not-an-id"]), json!([claim_id]), json!(vec![valid; 257])].into_iter().enumerate() {
        ctx["summary_observations"] = bad;
        s.submit_operations_id(&format!("bad-{i}"), "kernel", &[], Some(checkpoint(&ctx))).unwrap();
        let mut recovered = dispatcher();
        recovered.recover(&s);
        assert!(recovered.accepted_outcomes(&s)["RQ"].is_null());
    }
    ctx.as_object_mut().unwrap().remove("summary_observations");
    s.submit_operations_id("legacy", "kernel", &[], Some(checkpoint(&ctx))).unwrap();
    withdraw(&mut s);
    let mut recovered = dispatcher();
    recovered.recover(&s);
    assert!(recovered.accepted_outcomes(&s)["RQ"]["done"].is_string());
    assert_eq!(docs(&s, "Topic x."), json!(["A"]));
}

fn two_withdrawals(restart_mid: bool, direct: bool) {
    let (w, mut s, ids) = seed_with_third(true, true, true);
    let mut d = dispatcher();
    let t = task(&mut s, &mut d);
    let done = json!({"kind":"done","local_id":"end1","rq_id":"RQ","directive_id":t["task_id"],"outcome":"answered","answer_ids":["rowx","rowc"]});
    let x = ids[4].short();
    let c = ids[6].short();
    let b = ids[2].short();
    let first = if direct { claim("rowx", &[&x, &b]) } else { claim("rowx", &[&x]) };
    let init = d.submit(&mut s, t["task_id"].as_str().unwrap(), "reader", &[first, claim("rowc", &[&c]), done], 12);
    assert_eq!(init["status"], "COMMITTED", "{init}");
    let original = s.checkpoint("task:rq:RQ").unwrap()["context"].clone();
    let window = &original["summary_observations"];
    assert!(window.as_array().unwrap().contains(&json!(sbgk_core::hash::to_hex(&ids[2].0))));
    assert_eq!(s.withdraw_text("owner", "C", "Topic third.").unwrap(), 1);
    if restart_mid {
        (s, d) = reopen(&w, s);
    }
    let repair = task(&mut s, &mut d);
    assert_eq!(repair["retained_answer_ids"].as_array().unwrap().len(), 1);
    let next = json!({"kind":"done","local_id":"end2","rq_id":"RQ","directive_id":repair["task_id"],"outcome":"answered","answer_ids":[]});
    let r = d.submit(&mut s, repair["task_id"].as_str().unwrap(), "reader", &[next], 17);
    assert_eq!(r["status"], "COMMITTED", "{r}");
    let repaired = s.checkpoint("task:rq:RQ").unwrap()["context"].clone();
    assert_eq!(repaired["composition"]["mode"], "incremental_repair");
    assert_eq!(&repaired["summary_observations"], window);
    assert_ne!(repaired["done"], original["done"]);
    assert_eq!(d.acquire(&s, "next", true, 25)["status"], "COMPLETE");
    withdraw(&mut s);
    assert!(s.is_grounded(&ids[2]));
    assert_eq!(docs(&s, "Topic rowx."), if direct { json!(["A", "B"]) } else { json!(["A"]) });
    let next_task = d.acquire(&s, "next", true, 28);
    let (mut s, mut d) = reopen(&w, s);
    if direct {
        assert_eq!(next_task["status"], "COMPLETE");
        assert_eq!(d.acquire(&s, "next", true, 30)["status"], "COMPLETE");
    } else {
        assert_eq!(next_task["kind"], "SUMMARIZE");
        let r = send(&mut s, &mut d, &[&b], "add_b");
        assert_eq!(r["status"], "COMMITTED", "{r}");
        let final_ctx = s.checkpoint("task:rq:RQ").unwrap()["context"].clone();
        assert_eq!(final_ctx["answer_ids"].as_array().unwrap().len(), 2);
        assert!(final_ctx["summary_observations"].as_array().unwrap().starts_with(window.as_array().unwrap()));
        let (s, mut d) = reopen(&w, s);
        assert_eq!(d.acquire(&s, "next", true, 35)["status"], "COMPLETE");
    }
}

#[test]
fn a_second_withdrawal_reopens_missing_coverage_after_row_repair() {
    for restart in [false, true] {
        two_withdrawals(restart, false);
    }
}

#[test]
fn independent_direct_coverage_survives_a_second_withdrawal_after_row_repair() {
    for restart in [false, true] {
        two_withdrawals(restart, true);
    }
}

#[test]
fn unresolved_repair_retains_the_original_window_after_recovery() {
    let (w, mut s, ids) = seed_with_third(true, true, true);
    let mut d = dispatcher();
    let t = task(&mut s, &mut d);
    let done = json!({"kind":"done","local_id":"end","rq_id":"RQ","directive_id":t["task_id"],"outcome":"answered","answer_ids":["rowx","rowc"]});
    let lines = [claim("rowx", &[&ids[4].short()]), claim("rowc", &[&ids[6].short()]), done];
    assert_eq!(d.submit(&mut s, t["task_id"].as_str().unwrap(), "reader", &lines, 12)["status"], "COMMITTED");
    let original = s.checkpoint("task:rq:RQ").unwrap()["context"].clone();
    assert!(original["summary_observations"].is_array());
    s.withdraw_text("owner", "C", "Topic third.").unwrap();
    for n in 0..3 {
        let t = d.acquire(&s, "retry", true, 100 + n);
        assert_eq!(t["kind"], "SUMMARIZE");
        let id = t["task_id"].as_str().unwrap();
        assert_eq!(d.submit(&mut s, id, "retry", &[], 100 + n)["status"], "REPAIR_REQUIRED");
        d.release_durable(&mut s, id, "retry");
    }
    let ctx = s.checkpoint("task:rq:RQ").unwrap()["context"].clone();
    assert_eq!(ctx["unresolved"], true);
    assert_eq!(ctx["retained_answer"]["summary_observations"], original["summary_observations"]);
    let (s, d) = reopen(&w, s);
    let held = d.accepted_outcomes(&s);
    assert_eq!(held["RQ"]["requires_repair"], true);
    assert_eq!(held["RQ"]["answer_ids"].as_array().unwrap().len(), 1);
}

// C is still readable after its only answer row falls. X retains an obligation to
// B through the old intermediate. A fresh observation from C creates a new obligation.
fn only_removed_rows_release_their_reports(simultaneous: bool, fresh_c: bool) {
    let (w, mut s, ids) = seed_with_third(true, true, true);
    let scope = Scope { docs: vec!["C".into()], ..Default::default() };
    let add = |s: &mut AuditState, name: &str| {
        let obs = json!({"kind":"observe","local_id":"o","doc_id":"C","terms":["topic"],"exact_quote":format!("Topic {name}.")});
        let batch = s.submit_records("another", name, &scope, &[obs, claim(name, &["o"])]);
        assert!(batch.error.is_none(), "{:?}", batch.error);
        batch.accepted[0]
    };
    let trigger = add(&mut s, "trigger");
    let mut d = dispatcher();
    let t = task(&mut s, &mut d);
    let done = json!({"kind":"done","local_id":"end","rq_id":"RQ","directive_id":t["task_id"],"outcome":"answered","answer_ids":["x_kept","remove"]});
    let rows = [claim("x_kept", &[&ids[4].short()]), claim("remove", &[&ids[6].short(), &trigger.short()]), done];
    let init = d.submit(&mut s, t["task_id"].as_str().unwrap(), "reader", &rows, 18);
    assert_eq!(init["status"], "COMMITTED", "{init}");
    let first = s.checkpoint("task:rq:RQ").unwrap()["context"]["summary_observations"].clone();
    assert!(first.as_array().unwrap().contains(&json!(sbgk_core::hash::to_hex(&ids[6].0))));
    s.revoke_observation("owner", &trigger).unwrap();
    assert!(s.is_grounded(&ids[6]));
    if simultaneous {
        withdraw(&mut s);
    }
    let (mut s, mut d) = reopen(&w, s);
    let repair = task(&mut s, &mut d);
    let close = json!({"kind":"done","local_id":"close","rq_id":"RQ","directive_id":repair["task_id"],"outcome":"answered","answer_ids":[]});
    let r = d.submit(&mut s, repair["task_id"].as_str().unwrap(), "reader", &[close], 21);
    if simultaneous {
        assert_eq!(r["status"], "REPAIR_REQUIRED", "{r}");
        assert_eq!(r["refused"][0]["error"]["expected_by_kernel"]["missing_reports"], json!(["B"]));
        let (s, d) = reopen(&w, s);
        assert_eq!(d.accepted_outcomes(&s)["RQ"]["requires_repair"], true);
        return;
    }
    assert_eq!(r["status"], "COMMITTED", "{r}");
    assert_eq!(s.checkpoint("task:rq:RQ").unwrap()["context"]["summary_observations"], first);
    assert_eq!(d.acquire(&s, "next", true, 25)["status"], "COMPLETE");
    let (mut s, mut d) = reopen(&w, s);
    assert_eq!(d.acquire(&s, "next", true, 26)["status"], "COMPLETE");
    if fresh_c {
        add(&mut s, "fresh");
    }
    withdraw(&mut s);
    let (mut s, mut d) = reopen(&w, s);
    let r = send(&mut s, &mut d, &[&ids[2].short()], "add_b");
    if fresh_c {
        assert_eq!(r["status"], "REPAIR_REQUIRED", "{r}");
        assert_eq!(r["refused"][0]["error"]["expected_by_kernel"]["missing_reports"], json!(["C"]));
    } else {
        assert_eq!(r["status"], "COMMITTED", "{r}");
        let (s, mut d) = reopen(&w, s);
        assert_eq!(d.acquire(&s, "next", true, 29)["status"], "COMPLETE");
    }
}

#[test]
fn simultaneous_losses_preserve_debt_on_the_surviving_row_only() {
    only_removed_rows_release_their_reports(true, false);
}

#[test]
fn an_old_observation_of_a_removed_report_stays_exempt_but_a_new_one_does_not() {
    only_removed_rows_release_their_reports(false, false);
    only_removed_rows_release_their_reports(false, true);
}

fn assert_slice(s: &AuditState, subject: RecordId, quotes: &[RecordId]) -> Value {
    use sbgk_core::audit::snapshot::{read_snapshot_from_live_state, LiveStateProof, SnapshotRequest};
    use sbgk_core::hash::to_hex;
    let key = to_hex(&subject.0);
    let req = SnapshotRequest { targets: Some(vec![key.clone()]), expect_wal_head: Some(to_hex(&s.wal_head().unwrap())), ..Default::default() };
    let view = read_snapshot_from_live_state(s, &req, LiveStateProof::JournalBacked);
    assert_eq!(view["verified"], true, "{view}");
    let row = &view["cone_prov"]["records"][&key];
    assert_eq!(row["active_quotes"], json!(quotes.iter().map(|id| to_hex(&id.0)).collect::<Vec<_>>()));
    view
}

// A focused repair inherits the original evidence window, even when a reader adds another
// source before the repair is issued or while the repair is in flight. A later full summary
// does have to account for newly issued evidence. The snapshot is read from the very same WAL.
#[test]
fn new_evidence_during_focused_repair_does_not_rewrite_the_issued_window() {
    use sbgk_core::audit::snapshot::{read_snapshot_from_wal, SnapshotRequest};
    use sbgk_core::hash::to_hex;
    for restart in [false, true] {
        let (w, mut s, ids) = seed_with_third(true, true, true);
        let mut d = dispatcher();
        let initial = task(&mut s, &mut d);
        let done = json!({"kind":"done","local_id":"end","rq_id":"RQ","directive_id":initial["task_id"],"outcome":"answered","answer_ids":["keep","drop"]});
        let lines = [claim("keep", &[&ids[4].short()]), claim("drop", &[&ids[6].short()]), done];
        let r = d.submit(&mut s, initial["task_id"].as_str().unwrap(), "reader", &lines, 12);
        assert_eq!(r["status"], "COMMITTED", "{r}");
        let original = s.checkpoint("task:rq:RQ").unwrap()["context"]["summary_observations"].clone();
        assert_slice(&s, ids[4], &ids[..3]);
        s.withdraw_text("owner", "C", "Topic third.").unwrap();
        let add = |s: &mut AuditState, name: &str| {
            let scope = Scope { docs: vec!["C".into()], ..Default::default() };
            let obs = json!({"kind":"observe","doc_id":"C","terms":["topic"],"local_id":"o","exact_quote":format!("Topic {name}.")});
            let rep = s.submit_records("peer", name, &scope, &[obs, claim(name, &["o"])]);
            assert!(rep.error.is_none(), "{:?}", rep.error);
            rep.accepted[0]
        };
        let early = add(&mut s, "trigger");
        if restart {
            (s, d) = reopen(&w, s);
        }
        let repair = task(&mut s, &mut d);
        assert_eq!(repair["retained_answer_ids"].as_array().unwrap().len(), 1);
        let late = add(&mut s, "fresh");
        let close = json!({"kind":"done","local_id":"finish","rq_id":"RQ","directive_id":repair["task_id"],"outcome":"answered","answer_ids":[]});
        let r = d.submit(&mut s, repair["task_id"].as_str().unwrap(), "reader", &[close], 19);
        assert_eq!(r["status"], "COMMITTED", "{r}");
        let cp = s.checkpoint("task:rq:RQ").unwrap();
        assert_eq!(cp["context"]["composition"]["mode"], "incremental_repair");
        assert_eq!(cp["context"]["summary_observations"], original);
        assert_eq!(d.acquire(&s, "next", true, 23)["status"], "COMPLETE");
        assert_slice(&s, ids[4], &ids[..3]);
        withdraw(&mut s);
        let view = assert_slice(&s, ids[4], &[ids[1]]);
        assert!(s.is_grounded(&ids[2]));
        assert_eq!(docs(&s, "Topic keep."), json!(["A"]));
        assert_eq!(d.acquire(&s, "next", true, 24)["kind"], "SUMMARIZE");
        let req = SnapshotRequest { targets: Some(vec![to_hex(&ids[4].0)]), ..Default::default() };
        drop(s);
        assert_eq!(read_snapshot_from_wal(&w.0, &req), view);
        let mut s = AuditState::open(&w.0).unwrap();
        let mut d = dispatcher();
        d.recover(&s);
        assert_eq!(s.checkpoint("task:rq:RQ").unwrap(), cp);
        assert_eq!(assert_slice(&s, ids[4], &[ids[1]]), view);
        assert_eq!(docs(&s, "Topic keep."), json!(["A"]));
        let win = window(&d, &s);
        for id in [early, late] {
            assert!(records(&win).contains(&id.short()));
        }
        let r = send(&mut s, &mut d, &[&ids[2].short()], "only_b");
        assert_eq!(r["status"], "REPAIR_REQUIRED", "{r}");
        assert_eq!(r["refused"][0]["error"]["expected_by_kernel"]["missing_reports"], json!(["C"]));
    }
}

// No synthetic checkpoint. Each successive answer survives on A but loses its only path to
// a still-live B source, reopening ordinary coverage. Each new window is individually legal.
#[test]
fn sequential_summary_windows_reach_256_and_preserve_done_on_257() {
    use sbgk_core::hash::to_hex;
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let w = Wal(std::env::temp_dir().join(format!("summary_growth_{}_{}.wal", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed))));
    assert!(!w.0.exists());
    let body = (0..255).map(|i| format!("Reading {i:03}.\n")).collect::<String>();
    let mut s = AuditState::create(
        &w.0,
        &AuditOntology::base(),
        &[("A".into(), b"Anchor.".to_vec()), ("B".into(), format!("Stable.\n{body}").into_bytes())],
        "growth",
        sha256(b"growth"),
    )
    .unwrap();
    let scope = Scope { docs: vec!["A".into(), "B".into()], ..Default::default() };
    let obs = |name: &str, doc: &str, text: &str| json!({"kind":"observe","doc_id":doc,"local_id":name,"terms":["topic"],"exact_quote":text});
    let anchors = s.submit_records("peer", "base", &scope, &[obs("a", "A", "Anchor."), obs("b", "B", "Stable.")]);
    assert!(anchors.error.is_none());
    let mut expected: Vec<_> = anchors.accepted.iter().map(|id| to_hex(&id.0)).collect();
    let mut d = dispatcher();
    let mut offset = 0;
    for (round, count) in [63, 64, 64, 63, 1].into_iter().enumerate() {
        let mut basis = vec![anchors.accepted[1].short()];
        let mut trigger = None;
        for start in (offset..offset + count).step_by(16) {
            let lines: Vec<_> = (start..(start + 16).min(offset + count)).map(|i| obs(&format!("v{i}"), "B", &format!("Reading {i:03}."))).collect();
            let r = s.submit_records("peer", &format!("seed{start}"), &scope, &lines);
            assert!(r.error.is_none(), "{:?}", r.error);
            for id in r.accepted {
                trigger.get_or_insert(id);
                basis.push(id.short());
                expected.push(to_hex(&id.0));
            }
        }
        offset += count;
        let all = claim("all_b", &basis.iter().map(String::as_str).collect::<Vec<_>>());
        let mut root = claim(&format!("root{round}"), &[&anchors.accepted[0].short(), "all_b"]);
        root["basis_rule"] = json!("any");
        let r = s.submit_records("peer", &format!("group{round}"), &scope, &[all, root]);
        assert!(r.error.is_none(), "{:?}", r.error);
        let before = s.checkpoint("task:rq:RQ");
        let result = send(&mut s, &mut d, &[&r.accepted[1].short()], &format!("answer{round}"));
        if expected.len() == 257 {
            assert_eq!(result["status"], "REPAIR_REQUIRED", "{result}");
            let why = &result["refused"][0]["error"]["expected_by_kernel"];
            assert_eq!(why["rule"], "summary_window_limit", "{result}");
            assert_eq!(why["needed"], 257);
            assert!(result["accepted_locals"].get("end").is_none());
            assert_eq!(s.checkpoint("task:rq:RQ"), before);
            let (s, mut d) = reopen(&w, s);
            assert_eq!(s.checkpoint("task:rq:RQ"), before);
            assert_ne!(d.acquire(&s, "next", true, 40)["status"], "COMPLETE");
            return;
        }
        assert_eq!(result["status"], "COMMITTED", "{result}");
        let cp = s.checkpoint("task:rq:RQ").unwrap();
        assert!(cp["context"]["done"].is_string());
        assert_eq!(cp["context"]["summary_observations"], json!(expected));
        assert_eq!(d.acquire(&s, "next", true, 20)["status"], "COMPLETE");
        (s, d) = reopen(&w, s);
        assert_eq!(s.checkpoint("task:rq:RQ").unwrap(), cp);
        assert_eq!(d.acquire(&s, "next", true, 21)["status"], "COMPLETE");
        s.revoke_observation("owner", &trigger.unwrap()).unwrap();
        assert!(s.is_grounded(&anchors.accepted[1]));
        assert!(s.is_grounded(&r.accepted[1]));
    }
    panic!("did not exercise the overflow");
}

// Two independent B quotes. A still-supported row from B can maintain document coverage.
// A quote left only on a dropped row cannot. Neither test asks whether the text entails a claim.
fn different_quotes(keep_minor: bool) {
    let (w, mut s, ids) = seed_with_third(true, true, true);
    let new = s.submit_records(
        "seed",
        "second",
        &Scope { docs: vec!["B".into()], ..Default::default() },
        &[json!({"kind":"observe","local_id":"minor","doc_id":"B","terms":["topic"],"exact_quote":"Topic minor."}), claim("minor_statement", &["minor"])],
    );
    assert!(new.error.is_none(), "{:?}", new.error);
    let other = new.accepted[0];
    let mut d = dispatcher();
    let t = task(&mut s, &mut d);

    let mut first = claim("x", &[&ids[1].short(), &ids[2].short()]);
    first["basis_rule"] = json!("any");
    let (rows, answers) = if keep_minor {
        (vec![claim("rowx", &[&ids[4].short()]), claim("rowm", &[&other.short()]), claim("rowc", &[&ids[6].short()])], json!(["rowx", "rowm", "rowc"]))
    } else {
        (vec![first, claim("rowc", &[&other.short(), &ids[6].short()])], json!(["x", "rowc"]))
    };
    let mut r = rows;
    r.push(json!({"kind":"done","local_id":"close","rq_id":"RQ","directive_id":t["task_id"],"outcome":"answered","answer_ids":answers}));
    let init = d.submit(&mut s, t["task_id"].as_str().unwrap(), "reader", &r, 15);
    assert_eq!(init["status"], "COMMITTED", "{init}");
    let cp = s.checkpoint("task:rq:RQ").unwrap();
    let obs = cp["context"]["summary_observations"].as_array().unwrap();
    for id in [other, ids[2], ids[6]] {
        assert!(obs.contains(&json!(sbgk_core::hash::to_hex(&id.0))));
    }
    s.revoke_observation("owner", &ids[6]).unwrap();
    let (mut s, mut d) = reopen(&w, s);
    if keep_minor {
        let repair = task(&mut s, &mut d);
        let done = json!({"kind":"done","local_id":"close2","rq_id":"RQ","directive_id":repair["task_id"],"outcome":"answered","answer_ids":[]});
        let result = d.submit(&mut s, repair["task_id"].as_str().unwrap(), "reader", &[done], 25);
        assert_eq!(result["status"], "COMMITTED", "{result}");
        withdraw(&mut s);
    } else {
        s.revoke_observation("owner", &ids[2]).unwrap();
    }
    let (mut s, mut d) = reopen(&w, s);
    assert!(s.is_grounded(&other));
    if keep_minor {
        assert_eq!(docs(&s, "Topic rowx."), json!(["A"]));
        assert_eq!(docs(&s, "Topic rowm."), json!(["B"]));
        let r = d.acquire(&s, "reader", true, 30);
        assert_eq!(r["status"], "COMPLETE");
    } else {
        let t = task(&mut s, &mut d);
        let done = json!({"kind":"done","local_id":"close2","rq_id":"RQ","directive_id":t["task_id"],"outcome":"answered","answer_ids":[]});
        let r = d.submit(&mut s, t["task_id"].as_str().unwrap(), "reader", &[done], 30);
        assert_eq!(r["status"], "REPAIR_REQUIRED", "{r}");
        assert_eq!(r["refused"][0]["error"]["expected_by_kernel"]["missing_reports"], json!(["B"]));
    };
    let (s, mut d) = reopen(&w, s);
    let next = d.acquire(&s, "reader", true, 35);
    assert_eq!(next["status"] == "COMPLETE", keep_minor);
}
#[test]
fn another_surviving_row_covers_the_same_document() {
    different_quotes(true)
}
#[test]
fn a_surviving_quote_on_a_dropped_row_does_not_discharge_another_rows_debt() {
    different_quotes(false)
}
