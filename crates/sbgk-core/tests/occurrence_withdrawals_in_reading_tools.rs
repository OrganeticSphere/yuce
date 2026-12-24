//! The withdrawal of one occurrence (the rules 5, `quote_at`) in the reading tools. The summary of a run counts it, and the
//! difference between two points of the journal names it with the version and the bytes of the occurrence, so that two
//! occurrences of one text are two withdrawals. A text withdrawn whole is named as it was, and so is every withdrawal of a
//! journal of the rules 3 and 4.
//!
//! Before, the reading tools read the texts withdrawn whole only (Codex review of eb5ff395): after the withdrawal of an
//! occurrence the summary counted no withdrawn text and the difference named none, and where nobody had quoted the occurrence
//! nothing showed it at all, though a new quote of it was refused.

use sbgk_core::audit::onto::AuditOntology;
use sbgk_core::audit::read::{self, Snapshot};
use sbgk_core::audit::state::{AuditState, GenesisSpec};
use sbgk_core::audit::{AuditStore, RecordId, Scope, SubmitReport};
use sbgk_core::hash::{sha256, to_hex};
use serde_json::{json, Value};
use std::path::PathBuf;

/// "Dose is 5 mg." occurs twice in `a`, at the offsets `FIRST` and `SECOND`.
const A: &str = "Trial one. Dose is 5 mg. Trial two. Dose is 5 mg. End.\n";
const B: &str = "A second paper reports the same effect of the drug.\n";
const DOSE: &str = "Dose is 5 mg.";
/// A text that starts where the first occurrence of `DOSE` does and is longer.
const WIDER: &str = "Dose is 5 mg. Trial two.";
const FIRST: usize = 11;
const SECOND: usize = 36;

struct Folder(PathBuf);

impl Folder {
    fn new(tag: &str) -> Folder {
        static UNIQUE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = UNIQUE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let root = std::env::temp_dir().join(format!("r2r_occurrence_read_{tag}_{}_{nanos}_{n}", std::process::id()));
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
    let docs = vec![("a".to_string(), A.as_bytes().to_vec()), ("b".to_string(), B.as_bytes().to_vec())];
    let mut s = AuditState::prepare_from_docs(&AuditOntology::base(), "occurrence-read", docs).unwrap();
    if let Some(rules) = rules {
        s.set_rules_version(rules).unwrap();
    }
    s.start_journal(&dir.wal(), &GenesisSpec::default()).unwrap();
    s
}

fn all() -> Scope {
    Scope { docs: vec!["a".into(), "b".into()], topic: None, ranges: Vec::new() }
}

fn observe(local: &str, doc: &str, quote: &str, at: Option<usize>) -> Value {
    let mut line = json!({"kind": "observe", "local_id": local, "doc_id": doc, "exact_quote": quote, "terms": ["dose"]});
    if let Some(at) = at {
        line["quote_at"] = json!(at);
    }
    line
}

fn taken(report: SubmitReport) -> Vec<RecordId> {
    assert!(report.error.is_none(), "{:?} at line {:?}", report.error, report.failed_index);
    report.accepted
}

/// The state as the reading tools take it at the point of its last frame.
fn now(s: &AuditState) -> Snapshot {
    Snapshot::of(s, s.entries().unwrap())
}

/// The row of a text withdrawn whole: the document, the hash and the length of the text.
fn whole(doc: &str, text: &str) -> Value {
    json!({"doc_id": doc, "sha256": to_hex(&sha256(text.as_bytes())), "bytes": text.len()})
}

/// The row of one occurrence of `text` withdrawn in the present version of `a`: the row of its text, the version and the bytes.
fn occurrence(s: &AuditState, text: &str, start: usize) -> Value {
    let mut row = whole("a", text);
    row["version"] = json!(to_hex(&AuditStore::doc_stamp(s, "a").expect("the document")));
    row["span"] = json!([start, start + text.len()]);
    row
}

fn sorted(rows: &Value) -> Vec<String> {
    let mut out: Vec<String> = rows.as_array().expect("a list of rows").iter().map(Value::to_string).collect();
    out.sort();
    out
}

#[test]
fn the_summary_counts_the_withdrawal_of_one_occurrence_and_the_diff_names_it_by_version_and_bytes() {
    let dir = Folder::new("one");
    let mut s = run(&dir, None);
    let ids = taken(s.submit_records("r", "T1", &all(), &[observe("o1", "a", DOSE, Some(FIRST)), observe("o2", "a", DOSE, Some(SECOND))]));
    let before = now(&s);
    assert_eq!(read::summary(&s)["withdrawn"], json!({"texts": 0, "whole_texts": 0, "occurrences": 0, "by_document": {}}));

    assert_eq!(s.withdraw_text_at("owner", "a", DOSE, SECOND).unwrap(), 1);
    assert_eq!(read::summary(&s)["withdrawn"], json!({"texts": 1, "whole_texts": 0, "occurrences": 1, "by_document": {"a": 1}}));
    assert_eq!(
        read::status(&s, s.entries().unwrap())["projections"]["withdrawn"],
        json!({"texts": 1, "whole_texts": 0, "occurrences": 1, "by_document": {"a": 1}})
    );
    let d = read::diff(&before, &now(&s), None);
    assert_eq!(d["withdrawn_added"], json!([occurrence(&s, DOSE, SECOND)]), "{d}");
    // the same words as the fate of the quote that went with it
    let fate = s.quote_fate(&ids[1]).expect("the fate of an observation");
    assert_eq!(d["withdrawn_added"][0], fate["withdrawal"], "{fate}");
    assert_eq!(d["fell"]["count"], 1, "the quote at the second occurrence: {d}");
    assert!(!d.to_string().contains(DOSE), "a withdrawal is named by its hash, never by its text: {d}");
    // nothing new between the state and itself
    assert_eq!(read::diff(&now(&s), &now(&s), None)["withdrawn_added"], json!([]));
}

#[test]
fn two_occurrences_of_one_text_withdrawn_apart_are_two_withdrawals() {
    let dir = Folder::new("two");
    let mut s = run(&dir, None);
    let before = now(&s);
    s.withdraw_text_at("owner", "a", DOSE, FIRST).unwrap();
    let between = now(&s);
    s.withdraw_text_at("owner", "a", DOSE, SECOND).unwrap();
    assert_eq!(read::summary(&s)["withdrawn"], json!({"texts": 2, "whole_texts": 0, "occurrences": 2, "by_document": {"a": 2}}));
    let d = read::diff(&before, &now(&s), None);
    assert_eq!(d["withdrawn_added"], json!([occurrence(&s, DOSE, FIRST), occurrence(&s, DOSE, SECOND)]), "in the order of their bytes: {d}");
    assert_eq!(read::diff(&between, &now(&s), None)["withdrawn_added"], json!([occurrence(&s, DOSE, SECOND)]));

    // two ranges that start at one byte are two withdrawals too
    let two = now(&s);
    s.withdraw_text_at("owner", "a", WIDER, FIRST).unwrap();
    assert_eq!(read::summary(&s)["withdrawn"], json!({"texts": 3, "whole_texts": 0, "occurrences": 3, "by_document": {"a": 3}}));
    assert_eq!(read::diff(&two, &now(&s), None)["withdrawn_added"], json!([occurrence(&s, WIDER, FIRST)]));
    let all_three = read::diff(&before, &now(&s), None);
    let mut want = vec![occurrence(&s, DOSE, FIRST).to_string(), occurrence(&s, WIDER, FIRST).to_string(), occurrence(&s, DOSE, SECOND).to_string()];
    want.sort();
    assert_eq!(sorted(&all_three["withdrawn_added"]), want, "{all_three}");
}

#[test]
fn the_withdrawal_of_an_occurrence_nobody_quoted_is_in_the_diff() {
    let dir = Folder::new("unquoted");
    let mut s = run(&dir, None);
    taken(s.submit_records("r", "T1", &all(), &[observe("ob", "b", B.trim_end(), None)]));
    let before = now(&s);
    assert_eq!(s.withdraw_text_at("owner", "a", DOSE, FIRST).unwrap(), 0, "no quote stood there");
    let d = read::diff(&before, &now(&s), None);
    // no record fell, none was added and the projections are what they were: the withdrawal alone says what changed
    assert_eq!((d["fell"]["count"].clone(), d["rose"]["count"].clone(), d["records_added"]["total"].clone()), (json!(0), json!(0), json!(0)), "{d}");
    assert_eq!(d["projections"]["from"], d["projections"]["to"], "{d}");
    assert_eq!(d["withdrawn_added"], json!([occurrence(&s, DOSE, FIRST)]), "{d}");
    assert_eq!(read::summary(&s)["withdrawn"], json!({"texts": 1, "whole_texts": 0, "occurrences": 1, "by_document": {"a": 1}}));
    // and it is a withdrawal: a new quote of the occurrence is refused
    let refused = s.submit_records("r", "T2", &all(), &[observe("o", "a", DOSE, Some(FIRST))]);
    assert_eq!(refused.error.map(|e| e.code), Some(sbgk_core::error::Code::EvidenceRevoked));
}

#[test]
fn a_text_withdrawn_whole_is_named_as_it_was_under_any_rules() {
    for rules in [None, Some("r2r-audit-rules/4"), Some("r2r-audit-rules/3")] {
        let dir = Folder::new("whole");
        let mut s = run(&dir, rules);
        taken(s.submit_records("r", "T1", &all(), &[observe("ob", "b", B.trim_end(), None)]));
        let before = now(&s);
        assert_eq!(s.withdraw_text("owner", "b", B.trim_end()).unwrap(), 1);
        // a text that occurs twice, withdrawn without an occurrence, is one text withdrawn whole
        s.withdraw_text("owner", "a", DOSE).unwrap();
        assert_eq!(read::summary(&s)["withdrawn"], json!({"texts": 2, "whole_texts": 2, "occurrences": 0, "by_document": {"a": 1, "b": 1}}), "{rules:?}");
        let d = read::diff(&before, &now(&s), None);
        assert_eq!(d["withdrawn_added"], json!([whole("a", DOSE), whole("b", B.trim_end())]), "{rules:?}: {d}");
    }
}

#[test]
fn the_journal_reads_as_the_live_state_and_a_new_version_closes_the_text_of_the_occurrence_whole() {
    let dir = Folder::new("journal");
    let mut s = run(&dir, None);
    taken(s.submit_records("r", "T1", &all(), &[observe("o1", "a", DOSE, Some(FIRST))]));
    let n0 = s.entries().unwrap();
    s.withdraw_text_at("owner", "a", DOSE, FIRST).unwrap();
    let n1 = s.entries().unwrap();
    let named = occurrence(&s, DOSE, FIRST);
    // the points of the journal a live state replays for itself, and those a reader of the file replays
    let own = read::own_points(&mut s, &[n0, n1]).unwrap();
    let live = read::diff(&own[&n0], &own[&n1], None);
    assert_eq!(live["withdrawn_added"], json!([named]), "{live}");
    let (end, _, entries, points) = read::journal_points(&dir.wal(), &[n0, n1]).unwrap();
    assert_eq!(entries, n1);
    assert_eq!(read::diff(&points[&n0], &points[&n1], None), live);
    assert_eq!(read::summary(&end), read::summary(&s));

    // other bytes under the name: the occurrence cannot be told among the occurrences of the new bytes, and its text closes
    // whole. That is one more withdrawal, a text withdrawn whole; the occurrence stays named in the version it was withdrawn in
    s.put_document("owner", "a", b"Dose is 5 mg. A separate sentence. Dose is 5 mg.").unwrap();
    let d = read::diff(&own[&n1], &now(&s), None);
    assert_eq!(d["withdrawn_added"], json!([whole("a", DOSE)]), "{d}");
    assert_eq!(read::diff(&own[&n0], &now(&s), None)["withdrawn_added"], json!([whole("a", DOSE), named]));
    assert_eq!(read::summary(&s)["withdrawn"], json!({"texts": 2, "whole_texts": 1, "occurrences": 1, "by_document": {"a": 2}}));
}

#[test]
fn summary_separates_whole_text_and_occurrence_withdrawals_across_documents() {
    let dir = Folder::new("mixed");
    let mut s = run(&dir, None);
    s.withdraw_text("owner", "b", B.trim_end()).unwrap();
    s.withdraw_text_at("owner", "a", DOSE, FIRST).unwrap();
    s.withdraw_text_at("owner", "a", WIDER, FIRST).unwrap();
    assert_eq!(
        read::summary(&s)["withdrawn"],
        json!({
            "texts": 3,
            "whole_texts": 1,
            "occurrences": 2,
            "by_document": {"a": 2, "b": 1},
        })
    );
}
