//! Two limits found on outside data (ChronoMedKG 2.5, 09.12.2026), closed under the rules 5:
//!
//! - a quote that occurs more than once in its document: an observation may name the occurrence it means (`quote_at`, the
//!   byte offset of its start), and the kernel takes it only where the bytes there are the quote; a withdrawal of text may
//!   name one occurrence too, and leaves the others standing. Without the offset both answer as before;
//! - a claim that rests on alternatives (`basis_rule: "any"`): it stands while one of its grounds stands and falls when all
//!   have fallen, and a lost ground is shown, not silent. Without the rule a claim needs every ground, as before.
//!
//! Journals of the rules 3 and 4 refuse both fields and replay as before.

use sbgk_core::audit::directives::{DispatchConfig, Dispatcher, TaskKind};
use sbgk_core::audit::onto::AuditOntology;
use sbgk_core::audit::read;
use sbgk_core::audit::state::{AuditState, GenesisSpec};
use sbgk_core::audit::{AuditStore, RecordId, Scope, SubmitReport};
use sbgk_core::error::Code;
use sbgk_core::hash::to_hex;
use serde_json::{json, Value};
use std::path::PathBuf;

/// "Dose is 5 mg." occurs twice in `a`, at the offsets `FIRST` and `SECOND`.
const A: &str = "Trial one. Dose is 5 mg. Trial two. Dose is 5 mg. End.\n";
const B: &str = "A second paper reports the same effect of the drug.\n";
const C: &str = "A third paper reports the same effect of the drug.\n";
const DOSE: &str = "Dose is 5 mg.";
const FIRST: usize = 11;
const SECOND: usize = 36;

struct Folder(PathBuf);

impl Folder {
    fn new(tag: &str) -> Folder {
        static UNIQUE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = UNIQUE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let root = std::env::temp_dir().join(format!("r2r_pinned_any_{tag}_{}_{nanos}_{n}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        Folder(root)
    }

    fn wal(&self) -> PathBuf {
        self.0.join("run.wal")
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(dir: &Folder, rules: Option<&str>) -> AuditState {
    let docs = vec![("a".to_string(), A.as_bytes().to_vec()), ("b".to_string(), B.as_bytes().to_vec()), ("c".to_string(), C.as_bytes().to_vec())];
    let mut s = AuditState::prepare_from_docs(&AuditOntology::base(), "pinned-any", docs).unwrap();
    if let Some(rules) = rules {
        s.set_rules_version(rules).unwrap();
    }
    s.start_journal(&dir.wal(), &GenesisSpec::default()).unwrap();
    s
}

fn all() -> Scope {
    Scope { docs: vec!["a".into(), "b".into(), "c".into()], topic: None, ranges: Vec::new() }
}

fn observe(local: &str, doc: &str, quote: &str, at: Option<usize>) -> Value {
    let mut line = json!({"kind": "observe", "local_id": local, "doc_id": doc, "exact_quote": quote, "terms": ["dose"]});
    if let Some(at) = at {
        line["quote_at"] = json!(at);
    }
    line
}

fn claim(local: &str, grounds: &[&str], rule: Option<&str>) -> Value {
    let mut line = json!({"kind": "claim", "local_id": local, "text": format!("The drug works ({local})."), "subject": "drug",
                          "stance": "reported", "based_on": grounds});
    if let Some(rule) = rule {
        line["basis_rule"] = json!(rule);
    }
    line
}

fn taken(report: SubmitReport) -> Vec<RecordId> {
    assert!(report.error.is_none(), "{:?} at line {:?}", report.error, report.failed_index);
    report.accepted
}

fn refused(report: SubmitReport) -> (Code, Option<String>) {
    let error = report.error.expect("the line is refused");
    (error.code, error.field)
}

fn hex(id: &RecordId) -> String {
    to_hex(&id.0)
}

/// The status row of a record in the sealed projection (one row per record): whether it stands, and its direct grounds that fell.
fn row(s: &AuditState, id: &RecordId) -> Option<(bool, Value)> {
    let (rows, _, _) = s.projections();
    rows.iter().find(|row| row[0] == json!(hex(id))).map(|row| (row[2] == true, row[4].clone()))
}

fn stands(s: &AuditState, id: &RecordId) -> bool {
    row(s, id).expect("a row for every record").0
}

#[test]
fn the_newest_rules_are_five() {
    let dir = Folder::new("rules");
    assert_eq!(run(&dir, None).rules_version(), "r2r-audit-rules/5");
}

#[test]
fn a_repeated_quote_is_refused_unless_its_occurrence_is_named() {
    let dir = Folder::new("observe");
    let mut s = run(&dir, None);
    assert_eq!(&A[FIRST..FIRST + DOSE.len()], DOSE);
    assert_eq!(&A[SECOND..SECOND + DOSE.len()], DOSE);
    // as before: a repeated quote without an occurrence is ambiguous
    assert_eq!(refused(s.submit_records("r", "T1", &all(), &[observe("o", "a", DOSE, None)])).0, Code::AmbiguousQuoteSpan);
    // a wrong occurrence: the bytes there are not the quote
    assert_eq!(
        refused(s.submit_records("r", "T1", &all(), &[observe("o", "a", DOSE, Some(SECOND + 1))])),
        (Code::QuoteNotFoundInBytes, Some("quote_at".into()))
    );
    // past the end of the document
    assert_eq!(refused(s.submit_records("r", "T1", &all(), &[observe("o", "a", DOSE, Some(A.len()))])).0, Code::QuoteNotFoundInBytes);
    // each occurrence, named, is taken; a unique quote may name its occurrence too, and must name it rightly
    let ids = taken(s.submit_records(
        "r",
        "T1",
        &all(),
        &[observe("o1", "a", DOSE, Some(FIRST)), observe("o2", "a", DOSE, Some(SECOND)), observe("o3", "b", B.trim_end(), Some(0))],
    ));
    assert_eq!(ids.len(), 3);
    assert_eq!(refused(s.submit_records("r", "T1", &all(), &[observe("o4", "b", B.trim_end(), Some(1))])).0, Code::QuoteNotFoundInBytes);
}

#[test]
fn an_offset_must_be_a_whole_number() {
    let dir = Folder::new("offset");
    let mut s = run(&dir, None);
    let mut line = observe("o", "a", DOSE, None);
    for bad_at in [json!("11"), Value::Null, json!(-1), json!(11.5), json!(1u64 << 53), json!(u64::MAX)] {
        line["quote_at"] = bad_at.clone();
        assert_eq!(
            refused(s.submit_records("r", "T1", &all(), std::slice::from_ref(&line))),
            (Code::BadField, Some("quote_at".into())),
            "bad quote_at {bad_at}"
        );
    }
    // `revoke_text` / batch operations also report `field: "quote_at"` on unsafe numeric `quote_at`.
    for bad_at in [json!(-1), json!(11.5), json!(1u64 << 53)] {
        let op = json!({"kind": "revoke_text", "doc_id": "a", "exact_quote": DOSE, "quote_at": bad_at});
        let err = s.submit_operations_id("bad-revoke-at", "owner", &[op], None).unwrap_err();
        assert_eq!((err.code, err.field.as_deref()), (Code::BadField, Some("quote_at")), "bad revoke_text quote_at {bad_at}");
    }
}

#[test]
fn withdrawing_one_named_occurrence_leaves_the_other_standing() {
    let dir = Folder::new("withdraw");
    let mut s = run(&dir, None);
    let ids = taken(s.submit_records("r", "T1", &all(), &[observe("o1", "a", DOSE, Some(FIRST)), observe("o2", "a", DOSE, Some(SECOND))]));
    let (o1, o2) = (ids[0], ids[1]);
    // a wrong occurrence is refused and withdraws nothing
    assert_eq!(s.withdraw_text_at("owner", "a", DOSE, SECOND + 2).unwrap_err().code, Code::QuoteNotFoundInBytes);
    assert_eq!(s.withdraw_text_at("owner", "a", DOSE, FIRST).unwrap(), 1);
    assert!(!stands(&s, &o1));
    assert!(stands(&s, &o2));
    // the withdrawn occurrence takes no new quote; the other occurrence still does
    assert_eq!(refused(s.submit_records("r", "T2", &all(), &[observe("o3", "a", DOSE, Some(FIRST))])).0, Code::EvidenceRevoked);
    taken(s.submit_records("r", "T2", &all(), &[observe("o4", "a", "Trial two. Dose", None)]));
    // the same occurrence is not withdrawn twice
    assert_eq!(s.withdraw_text_at("owner", "a", DOSE, FIRST).unwrap_err().code, Code::AlreadyRevoked);
    // a withdrawal without an occurrence takes every occurrence, as before
    assert_eq!(s.withdraw_text("owner", "a", DOSE).unwrap(), 2);
    assert!(!stands(&s, &o2));
}

#[test]
fn withdrawals_with_one_start_keep_each_closed_range_after_replay_and_replacement() {
    const WIDER: &str = "Dose is 5 mg. Trial two.";
    for by_record in [false, true] {
        let dir = Folder::new("range");
        let mut s = run(&dir, None);
        let ids = taken(s.submit_records(
            "r",
            "T1",
            &all(),
            &[observe("wider", "a", WIDER, Some(FIRST)), observe("tail", "a", "Trial two.", None), observe("other", "a", DOSE, Some(SECOND))],
        ));
        s.withdraw_text_at("owner", "a", DOSE, FIRST).unwrap();
        assert!(!stands(&s, &ids[0]));
        assert!(stands(&s, &ids[1]));
        if by_record {
            assert_eq!(s.revoke_observation("owner", &ids[0]).unwrap(), 1);
        } else {
            assert_eq!(s.withdraw_text_at("owner", "a", WIDER, FIRST).unwrap(), 1);
        }
        assert!(!stands(&s, &ids[1]));
        assert!(stands(&s, &ids[2]));
        assert_eq!(s.withdraw_text_at("owner", "a", DOSE, FIRST).unwrap_err().code, Code::AlreadyRevoked);
        assert_eq!(s.withdraw_text_at("owner", "a", WIDER, FIRST).unwrap_err().code, Code::AlreadyRevoked);
        s.seal().unwrap();
        let root = s.audit_root();
        drop(s);

        let mut reopened = AuditState::open(&dir.wal()).unwrap();
        assert_eq!(reopened.audit_root(), root);
        assert!(stands(&reopened, &ids[2]));
        reopened.put_document("owner", "a", b"Dose is 5 mg. A separate sentence.").unwrap();
        assert_eq!(refused(reopened.submit_records("r", "T2", &all(), &[observe("replacement", "a", DOSE, Some(0))])).0, Code::EvidenceRevoked);
        reopened.put_document("owner", "a", A.as_bytes()).unwrap();
        assert!(!stands(&reopened, &ids[2]));
        reopened.seal().unwrap();
        let final_root = reopened.audit_root();
        drop(reopened);
        assert_eq!(AuditState::open(&dir.wal()).unwrap().audit_root(), final_root);
    }
}

#[test]
fn a_link_check_uses_standing_alternatives_and_masks_closed_bytes_in_the_selected_sections() {
    let dir = Folder::new("link");
    let mut s = run(&dir, None);
    let ids = taken(s.submit_records(
        "reader",
        "T1",
        &all(),
        &[
            observe("oa", "a", A.trim_end(), Some(0)),
            observe("ob", "b", B.trim_end(), None),
            observe("oc", "c", "reports the same effect of the drug.", None),
            claim("left", &["oa", "ob"], Some("any")),
            claim("right", &["oc"], None),
        ],
    ));
    s.withdraw_text_at("owner", "a", A.trim_end(), 0).unwrap();
    s.withdraw_text_at("owner", "c", "A third paper", 0).unwrap();
    assert!(stands(&s, &ids[3]) && stands(&s, &ids[4]));
    s.add_link("builder", &ids[3], "supports", &ids[4], &[ids[1]]).unwrap();
    let mut dispatcher = Dispatcher::new(DispatchConfig::default(), vec![]);
    let task = dispatcher.acquire_for(&s, "checker", true, None, Some(&[TaskKind::VerifyLink]), 1);
    assert_eq!(task["kind"], "VERIFY_LINK", "{task}");
    let prompt = task["prompt"].as_str().unwrap();
    assert!(!prompt.contains("SECTION doc_id=\"a\""), "{prompt}");
    assert!(prompt.contains("SECTION doc_id=\"b\"") && prompt.contains("SECTION doc_id=\"c\""), "{prompt}");
    assert!(!prompt.contains("A third paper") && prompt.contains("[withdrawn: 13 bytes]"), "{prompt}");
}

#[test]
fn an_any_of_claim_stands_while_one_ground_stands_and_shows_the_lost_one() {
    let dir = Folder::new("any");
    let mut s = run(&dir, None);
    let lines = [
        observe("ob", "b", B.trim_end(), None),
        observe("oc", "c", C.trim_end(), None),
        claim("any", &["ob", "oc"], Some("any")),
        claim("every", &["ob", "oc"], None),
        claim("on_any", &["any"], None),
    ];
    let ids = taken(s.submit_records("r", "T1", &all(), &lines));
    let (ob, oc, any, every, on_any) = (ids[0], ids[1], ids[2], ids[3], ids[4]);
    assert_eq!(row(&s, &any), Some((true, json!([]))), "nothing has fallen yet");

    s.withdraw_text("owner", "b", B.trim_end()).unwrap();
    // the claim on alternatives stands, and what rests on it; the claim on every ground falls, as before
    assert!(stands(&s, &any));
    assert!(stands(&s, &on_any));
    assert!(!stands(&s, &every));
    // the lost ground is shown: in the sealed projection, in the fallen report and on the record
    assert_eq!(row(&s, &any), Some((true, json!([hex(&ob)]))));
    let fallen = read::fallen(&s, 0, None, None);
    let weakened = fallen["weakened"].as_array().expect("a list of weakened records");
    assert_eq!(weakened.len(), 1, "{fallen}");
    assert_eq!(weakened[0]["id"], json!(hex(&any)));
    assert_eq!(weakened[0]["lost_grounds"], json!([hex(&ob)]));
    let rows = fallen["rows"].as_array().expect("rows");
    assert!(rows.iter().all(|r| r["id"] != json!(hex(&any)) && r["id"] != json!(hex(&on_any))), "a standing claim and what rests on it are no fallen rows");
    assert!(rows.iter().any(|r| r["id"] == json!(hex(&every))), "the claim on every ground fell");
    let record = read::record_projection(&s, &any);
    assert_eq!((record["projection"]["grounded"].clone(), record["lost_grounds"].clone()), (json!(true), json!([hex(&ob)])));

    s.withdraw_text("owner", "c", C.trim_end()).unwrap();
    assert!(!stands(&s, &any));
    assert!(!stands(&s, &on_any));
    assert_eq!(
        row(&s, &any).map(|r| r.1),
        Some(json!([hex(&ob), hex(&oc)].iter().cloned().collect::<std::collections::BTreeSet<_>>().into_iter().collect::<Vec<_>>()))
    );
    let fallen = read::fallen(&s, 0, None, None);
    assert_eq!(fallen["weakened"], json!([]), "a fallen claim is no longer weakened");
}

/// A reference to a claim on alternatives inside a batch of operations. A batch begins without the flags of the state before
/// it, so the kernel reads the standing of the claim from the claim's own grounds: by its rule, one that stands is enough.
#[test]
fn a_batch_rests_on_an_any_of_claim_that_lost_a_ground_and_not_on_one_that_fell() {
    let dir = Folder::new("batch");
    let mut s = run(&dir, None);
    let lines = [observe("ob", "b", B.trim_end(), None), observe("oc", "c", C.trim_end(), None), claim("any", &["ob", "oc"], Some("any"))];
    let ids = taken(s.submit_records("r", "T1", &all(), &lines));
    let any = format!("@{}", hex(&ids[2]));
    // one operation of a batch: a claim that rests on the claim on alternatives
    let batch = |s: &mut AuditState, id: &str| {
        let submit = json!({"kind": "submit", "directive": id, "scope": {"docs": ["a", "b", "c"], "topic": null, "ranges": []},
                            "lines": [claim(id, &[&any], None)]});
        s.submit_operations_id(id, "r", &[submit], None).expect("the batch is a frame of the journal")
    };

    s.withdraw_text("owner", "b", B.trim_end()).unwrap();
    assert!(stands(&s, &ids[2]), "one ground is left");
    let taken = batch(&mut s, "B1");
    assert_eq!((taken["error"].clone(), taken["accepted_operations"].clone()), (Value::Null, json!(1)), "{taken}");
    assert_eq!(taken["results"][0]["accepted"].as_array().map(Vec::len), Some(1), "{taken}");
    // outside a batch the same reference is taken, as it was
    let alone = s.submit_records("r", "T2", &all(), &[claim("alone", &[&any], None)]);
    assert_eq!(self::taken(alone).len(), 1);

    s.withdraw_text("owner", "c", C.trim_end()).unwrap();
    assert!(!stands(&s, &ids[2]), "no ground is left");
    let refused = batch(&mut s, "B2");
    assert_eq!((refused["error"]["code"].as_str(), refused["error"]["field"].as_str()), (Some("EVIDENCE_NOT_ACTIVE"), Some("based_on")), "{refused}");

    // the journal replays to the same state
    let root = s.audit_root();
    drop(s);
    let (again, _) = AuditState::verify(&dir.wal(), &mut |_, _, _, _| {}).unwrap();
    assert_eq!(again.audit_root(), root);
}

#[test]
fn a_basis_rule_is_any_or_all_and_any_needs_two_grounds() {
    let dir = Folder::new("rule");
    let mut s = run(&dir, None);
    let ids = taken(s.submit_records("r", "T1", &all(), &[observe("ob", "b", B.trim_end(), None), observe("oc", "c", C.trim_end(), None)]));
    let (ob, oc) = (format!("@{}", hex(&ids[0])), format!("@{}", hex(&ids[1])));
    assert_eq!(refused(s.submit_records("r", "T2", &all(), &[claim("one", &[&ob], Some("any"))])), (Code::BadField, Some("basis_rule".into())));
    assert_eq!(refused(s.submit_records("r", "T2", &all(), &[claim("some", &[&ob, &oc], Some("some"))])), (Code::BadField, Some("basis_rule".into())));
    // Both repeated references and distinct spellings of one record have a single resolved ground.
    for grounds in [[&ob, &ob], [&ob, &ids[0].short()]] {
        let grounds = grounds.map(String::as_str);
        assert_eq!(refused(s.submit_records("r", "T2", &all(), &[claim("duplicate", &grounds, Some("any"))])), (Code::BadField, Some("basis_rule".into())));
    }
    // "all" may be written out; it is the rule without the field
    taken(s.submit_records("r", "T2", &all(), &[claim("all", &[&ob, &oc], Some("all"))]));
}

#[test]
fn journals_of_the_rules_four_refuse_both_fields() {
    let dir = Folder::new("rules4");
    let mut s = run(&dir, Some("r2r-audit-rules/4"));
    assert_eq!(s.rules_version(), "r2r-audit-rules/4");
    assert_eq!(refused(s.submit_records("r", "T1", &all(), &[observe("o", "a", DOSE, Some(FIRST))])), (Code::BadField, Some("quote_at".into())));
    taken(s.submit_records("r", "T1", &all(), &[observe("ob", "b", B.trim_end(), None), observe("oc", "c", C.trim_end(), None)]));
    assert_eq!(refused(s.submit_records("r", "T1", &all(), &[claim("any", &["ob", "oc"], Some("any"))])), (Code::BadField, Some("basis_rule".into())));
    assert_eq!(s.withdraw_text_at("owner", "a", DOSE, FIRST).unwrap_err().code, Code::BadField);
}

#[test]
fn a_journal_with_both_fields_replays_and_verifies() {
    let dir = Folder::new("replay");
    let mut s = run(&dir, None);
    let lines = [
        observe("o1", "a", DOSE, Some(FIRST)),
        observe("o2", "a", DOSE, Some(SECOND)),
        observe("ob", "b", B.trim_end(), None),
        claim("any", &["o1", "ob"], Some("any")),
        claim("on_any", &["any"], None),
    ];
    taken(s.submit_records("r", "T1", &all(), &lines));
    // refused lines are in the journal too, with their refusals
    refused(s.submit_records("r", "T1", &all(), &[observe("bad", "a", DOSE, None)]));
    s.seal().unwrap();
    s.withdraw_text_at("owner", "a", DOSE, FIRST).unwrap();
    s.seal().unwrap();
    s.close_run().unwrap();
    let roots = (s.audit_root(), s.engine_root(), s.session_root(), s.wal_head());
    let rows = s.projections();
    let fallen = read::fallen(&s, 0, None, None);
    drop(s);

    let reopened = AuditState::open(&dir.wal()).unwrap();
    assert_eq!((reopened.audit_root(), reopened.engine_root(), reopened.session_root(), reopened.wal_head()), roots);
    assert_eq!(reopened.projections(), rows);
    assert_eq!(read::fallen(&reopened, 0, None, None), fallen);
    drop(reopened);
    let (verified, journal) = AuditState::verify(&dir.wal(), &mut |_, _, _, _| {}).unwrap();
    assert_eq!((verified.audit_root(), journal.bytes == journal.complete_bytes), (roots.0, true));
}

#[test]
fn a_journal_of_the_rules_four_replays_as_before() {
    let dir = Folder::new("old");
    let mut s = run(&dir, Some("r2r-audit-rules/4"));
    let ids = taken(s.submit_records(
        "r",
        "T1",
        &all(),
        &[observe("ob", "b", B.trim_end(), None), observe("oc", "c", C.trim_end(), None), claim("every", &["ob", "oc"], None)],
    ));
    s.withdraw_text("owner", "b", B.trim_end()).unwrap();
    s.seal().unwrap();
    assert!(!stands(&s, &ids[2]));
    let roots = (s.audit_root(), s.wal_head());
    let rows = s.projections();
    drop(s);
    let reopened = AuditState::open(&dir.wal()).unwrap();
    assert_eq!((reopened.audit_root(), reopened.wal_head()), roots);
    assert_eq!(reopened.projections(), rows);
    assert_eq!(reopened.rules_version(), "r2r-audit-rules/4");
}

#[test]
fn candidate_spans_in_ambiguous_and_wrong_offset_refusals_exclude_withdrawn_ranges() {
    // 1. Rules 5: withdrawing one occurrence removes its coordinates from BOTH `quote_span` (`AmbiguousQuoteSpan`)
    //    and `occurrence_at` (`QuoteNotFoundInBytes` on wrong `quote_at` in `submit` and `withdraw_text_at`),
    //    while preserving deterministic WAL replay.
    let dir = Folder::new("cand5");
    let mut s = run(&dir, None);
    s.withdraw_text_at("owner", "a", DOSE, FIRST).unwrap();

    let amb = s.submit_records("r", "T1", &all(), &[observe("o_amb", "a", DOSE, None)]).error.expect("still ambiguous");
    assert_eq!((amb.code, amb.field.as_deref()), (Code::AmbiguousQuoteSpan, Some("exact_quote")));
    assert_eq!(amb.expected_by_kernel["candidate_spans"], json!([[SECOND, SECOND + DOSE.len()]]));

    let wrong = s.submit_records("r", "T2", &all(), &[observe("o_wrong", "a", DOSE, Some(SECOND + 1))]).error.expect("wrong offset");
    assert_eq!((wrong.code, wrong.field.as_deref()), (Code::QuoteNotFoundInBytes, Some("quote_at")));
    assert_eq!(wrong.expected_by_kernel["candidate_spans"], json!([[SECOND, SECOND + DOSE.len()]]));

    let w_err = s.withdraw_text_at("owner", "a", DOSE, SECOND + 1).unwrap_err();
    assert_eq!((w_err.code, w_err.field.as_deref()), (Code::QuoteNotFoundInBytes, Some("quote_at")));
    assert_eq!(w_err.expected_by_kernel["candidate_spans"], json!([[SECOND, SECOND + DOSE.len()]]));

    // Partial overlap with a whole-text withdrawal also hides that occurrence from candidate_spans,
    // and when all occurrences overlap withdrawn bytes, candidate_spans is empty (`[]`).
    s.withdraw_text("owner", "a", "Trial two. Dose").unwrap();
    let amb_all = s.submit_records("r", "T3", &all(), &[observe("o_none", "a", DOSE, None)]).error.expect("still ambiguous");
    assert_eq!(amb_all.code, Code::AmbiguousQuoteSpan);
    assert_eq!(amb_all.expected_by_kernel["candidate_spans"], json!([]));

    let wrong_all = s.submit_records("r", "T4", &all(), &[observe("o_none_at", "a", DOSE, Some(0))]).error.expect("wrong offset");
    assert_eq!((wrong_all.code, wrong_all.field.as_deref()), (Code::QuoteNotFoundInBytes, Some("quote_at")));
    assert_eq!(wrong_all.expected_by_kernel["candidate_spans"], json!([]));

    s.seal().unwrap();
    let roots = (s.audit_root(), s.wal_head());
    drop(s);
    let reopened = AuditState::open(&dir.wal()).unwrap();
    assert_eq!((reopened.audit_root(), reopened.wal_head()), roots);
    drop(reopened);

    // 2. Rules 3 and 4 + >8 occurrences: withdrawing the first 8 occurrences via overlapping whole-text withdrawals
    //    must still surface the 9th standing occurrence (`filter` before `take(8)`).
    for rules in [Some("r2r-audit-rules/3"), Some("r2r-audit-rules/4"), None] {
        let dir = Folder::new("cand_many");
        let mut s = run(&dir, rules);
        let mut many = String::new();
        for i in 0..9 {
            many.push_str(&format!("Arm {i}: {DOSE}\n"));
        }
        let ninth = many.rfind(DOSE).unwrap();
        s.put_document("owner", "m", many.as_bytes()).unwrap();
        for i in 0..8 {
            s.withdraw_text("owner", "m", &format!("Arm {i}: {DOSE}")).unwrap();
        }
        let scope = Scope { docs: vec!["m".into()], topic: None, ranges: Vec::new() };
        let err = s.submit_records("r", "Tm", &scope, &[observe("om", "m", DOSE, None)]).error.expect("ambiguous");
        assert_eq!(err.code, Code::AmbiguousQuoteSpan);
        assert_eq!(err.expected_by_kernel["candidate_spans"], json!([[ninth, ninth + DOSE.len()]]), "{rules:?}");
    }
}
