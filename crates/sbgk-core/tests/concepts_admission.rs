//! The kernel's own rules for the concept records of 0.3.2 (`concept`, `definition`, `same_as`, `claim.concept_refs`), beside
//! the vectors of their specification (`concepts_vectors.rs`):
//!
//! - who sees a concept, and that a claim is still seen only where its sources are;
//! - what a definition and a `same_as` rest on stands when they are admitted;
//! - a concept record decides nothing: it is no answer, no end of a relation or of a link, makes no link, and a journal with
//!   concept records has the observation report of the same journal without them;
//! - a journal with concept records is replayed and verified as any other.

use sbgk_core::audit::cut::Journal;
use sbgk_core::audit::directives::{DispatchConfig, Dispatcher, TaskKind};
use sbgk_core::audit::observation;
use sbgk_core::audit::onto::AuditOntology;
use sbgk_core::audit::state::{AuditState, GenesisSpec};
use sbgk_core::audit::{AuditStore, RecordId, RecordKind, Scope, SubmitReport};
use sbgk_core::error::Code;
use sbgk_core::hash::to_hex;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::PathBuf;

const A: &str = "Baicalin is a flavonoid glycoside.\nIn hypoxic heart cells baicalin inhibited ferroptosis.\n";
const B: &str = "Treatment with baicalin attenuated ferroptosis in heart cells.\n";

struct Folder(PathBuf);

impl Folder {
    fn new(tag: &str) -> Folder {
        static UNIQUE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = UNIQUE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let root = std::env::temp_dir().join(format!("r2r_concept_rules_{tag}_{}_{nanos}_{n}", std::process::id()));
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

fn fresh(dir: &Folder) -> AuditState {
    let docs = vec![("a".to_string(), A.as_bytes().to_vec()), ("b".to_string(), B.as_bytes().to_vec())];
    let mut s = AuditState::prepare_from_docs(&AuditOntology::base(), "concept-rules", docs).unwrap();
    s.start_journal(&dir.wal(), &GenesisSpec::default()).unwrap();
    assert_eq!(s.rules_version(), "r2r-audit-rules/4");
    s
}

fn scope(docs: &[&str]) -> Scope {
    Scope { docs: docs.iter().map(|d| d.to_string()).collect(), topic: None, ranges: Vec::new() }
}

fn heart() -> Value {
    json!({"cell": "CMECs", "model": "hypoxia", "organ": "heart"})
}

fn observe(local: &str, doc: &str, quote: &str) -> Value {
    json!({"kind": "observe", "local_id": local, "doc_id": doc, "exact_quote": quote, "terms": ["baicalin"]})
}

fn claim(local: &str, text: &str, ground: &str, refs: Option<Value>) -> Value {
    let mut line = json!({"kind": "claim", "local_id": local, "text": text, "subject": "baicalin", "stance": "reported", "based_on": [ground]});
    if let Some(refs) = refs {
        line["concept_refs"] = refs;
    }
    line
}

fn asserted(concept: &str) -> Value {
    json!([{"concept": concept, "polarity": "asserted", "scope": heart()}])
}

/// The quotes of both documents, a concept, its definition, and two claims that name the concept in one scope: seven
/// records of the task `T1` of the agent `a`, under the local ids `o1 o2 o3 cpt def c1 c2`.
fn prefix() -> Vec<Value> {
    vec![
        observe("o1", "a", "Baicalin is a flavonoid glycoside."),
        observe("o2", "a", "In hypoxic heart cells baicalin inhibited ferroptosis."),
        observe("o3", "b", "Treatment with baicalin attenuated ferroptosis in heart cells."),
        json!({"kind": "concept", "local_id": "cpt", "label": "baicalin"}),
        json!({"kind": "definition", "local_id": "def", "concept": "cpt", "text": "Baicalin is a flavonoid glycoside.", "based_on": ["o1"]}),
        claim("c1", "Baicalin inhibited ferroptosis in hypoxic heart cells.", "o2", Some(asserted("cpt"))),
        claim("c2", "Baicalin attenuated ferroptosis in heart cells.", "o3", Some(asserted("cpt"))),
    ]
}

fn same_as(local: &str, from: &str, to: &str, grounds: &[&str]) -> Value {
    json!({"kind": "same_as", "local_id": local, "from": from, "to": to, "concept": "cpt", "scope": heart(),
           "grounds": grounds.iter().map(|g| json!({"record": g, "polarity": "asserted"})).collect::<Vec<_>>()})
}

fn taken(report: SubmitReport) -> Vec<RecordId> {
    assert!(report.error.is_none(), "{:?} at line {:?}", report.error, report.failed_index);
    report.accepted
}

fn refused(report: SubmitReport) -> (Code, Option<String>) {
    let error = report.error.expect("the line is refused");
    (error.code, error.field)
}

fn at(id: &RecordId) -> String {
    format!("@{}", to_hex(&id.0))
}

/// The status row of a record: whether it stands, and whether it is established.
fn flags(s: &AuditState, id: &RecordId) -> (bool, bool) {
    let (rows, _, _) = s.projections();
    let row = rows.iter().find(|row| row[0] == json!(to_hex(&id.0))).expect("a row for the record");
    (row[2] == true, row[3] == true)
}

#[test]
fn a_concept_is_seen_from_every_task_and_a_claim_only_where_its_sources_are() {
    let dir = Folder::new("seen");
    let mut s = fresh(&dir);
    let ids = taken(s.submit_records("a", "T1", &scope(&["a", "b"]), &prefix()));
    let (cpt, c1) = (ids[3], ids[5]);

    // Another agent in another task, whose scope is the document `b` alone: it names the concept of `a` by its id, in a claim,
    // in a definition and in a same_as. A concept rests on nothing and is bound to no document: without a rule of its own no
    // task but its author's would see it.
    let lines = vec![
        observe("o", "b", "Treatment with baicalin attenuated ferroptosis in heart cells."),
        claim("c", "Baicalin attenuated ferroptosis.", "o", Some(asserted(&at(&cpt)))),
        json!({"kind": "definition", "local_id": "d", "concept": at(&cpt), "text": "Baicalin attenuates ferroptosis.", "based_on": ["o"]}),
    ];
    let own = taken(s.submit_records("b", "T2", &scope(&["b"]), &lines));
    // a claim of `a` on the document `a` is not seen from that scope, as before: a same_as cannot name it there
    let mut line = same_as("s", &at(&c1), "c", &["o"]);
    line["concept"] = json!(at(&cpt));
    assert_eq!(refused(s.submit_records("b", "T2", &scope(&["b"]), &[line.clone()])), (Code::BadField, Some("reference".to_string())));
    // with both documents in its scope the same line is taken
    taken(s.submit_records("b", "T2", &scope(&["a", "b"]), &[line]));

    // A task that was issued its records names only those and its own. The concept is one record among them.
    let line = claim("c", "Baicalin attenuated ferroptosis.", &at(&own[0]), Some(asserted(&at(&cpt))));
    let not_issued = s.submit_scoped_records_id("issued-1", "c", "T3", &scope(&["b"]), &[own[0]], std::slice::from_ref(&line));
    assert_eq!(refused(not_issued), (Code::BadField, Some("reference".to_string())));
    taken(s.submit_scoped_records_id("issued-2", "c", "T3", &scope(&["b"]), &[own[0], cpt], &[line]));
    // and a concept of the task's own needs no issue
    let lines = vec![
        json!({"kind": "concept", "local_id": "mine", "label": "ferroptosis"}),
        claim("c9", "Ferroptosis was attenuated.", &at(&own[0]), Some(asserted("mine"))),
    ];
    taken(s.submit_scoped_records_id("issued-3", "c", "T3", &scope(&["b"]), &[own[0]], &lines));
}

#[test]
fn what_a_definition_and_a_same_as_rest_on_stands_when_they_are_admitted() {
    let dir = Folder::new("stands");
    let mut s = fresh(&dir);
    let all = scope(&["a", "b"]);
    let ids = taken(s.submit_records("a", "T1", &all, &prefix()));
    // the quote of the document `b` is withdrawn: `o3` and the claim `c2` on it fall
    s.withdraw_text("owner", "b", "Treatment with baicalin attenuated ferroptosis in heart cells.").unwrap();
    assert_eq!((flags(&s, &ids[2]).0, flags(&s, &ids[6]).0), (false, false));
    // a definition on the fallen quote
    let definition = json!({"kind": "definition", "local_id": "def2", "concept": "cpt", "text": "Baicalin attenuates ferroptosis.", "based_on": ["o3"]});
    assert_eq!(refused(s.submit_records("a", "T1", &all, &[definition])), (Code::EvidenceNotActive, Some("based_on".to_string())));
    // a same_as to the fallen claim, and one that rests on the fallen quote
    assert_eq!(refused(s.submit_records("a", "T1", &all, &[same_as("s1", "c1", "c2", &["o2"])])), (Code::EvidenceNotActive, Some("to".to_string())));
    assert_eq!(refused(s.submit_records("a", "T1", &all, &[same_as("s1", "c2", "c1", &["o2"])])), (Code::EvidenceNotActive, Some("from".to_string())));
    let again = claim("c3", "Baicalin inhibited ferroptosis.", "o2", Some(asserted("cpt")));
    taken(s.submit_records("a", "T1", &all, &[again]));
    assert_eq!(refused(s.submit_records("a", "T1", &all, &[same_as("s1", "c1", "c3", &["o3"])])), (Code::EvidenceNotActive, Some("grounds".to_string())));
    // on what stands, it is taken: the concept itself never stands, and is not asked to
    assert!(!flags(&s, &ids[3]).0);
    taken(s.submit_records("a", "T1", &all, &[same_as("s1", "c1", "c3", &["o2", "def"])]));
}

#[test]
fn every_reference_of_a_line_is_resolved_before_any_of_them_is_judged() {
    let dir = Folder::new("order");
    let mut s = fresh(&dir);
    let all = scope(&["a", "b"]);
    taken(s.submit_records("a", "T1", &all, &prefix()));
    // a definition on a claim (no quote) whose concept is not found: the reference is refused first
    let line = json!({"kind": "definition", "local_id": "d", "concept": "nowhere", "text": "A text.", "based_on": ["c1"]});
    assert_eq!(refused(s.submit_records("a", "T1", &all, &[line])).0, Code::UnknownLocalId);
    let line = json!({"kind": "definition", "local_id": "d", "concept": "cpt", "text": "A text.", "based_on": ["c1"]});
    assert_eq!(refused(s.submit_records("a", "T1", &all, &[line])).0, Code::DefinitionUngrounded);
    // a same_as from a quote, with a ground that is not found
    assert_eq!(refused(s.submit_records("a", "T1", &all, &[same_as("s", "o1", "c2", &["nowhere"])])).0, Code::UnknownLocalId);
    assert_eq!(refused(s.submit_records("a", "T1", &all, &[same_as("s", "o1", "c2", &["o2"])])).0, Code::SameAsEndpointKind);
    // of one claim to itself; of a quote to itself, where the kind of the ends is judged first
    assert_eq!(refused(s.submit_records("a", "T1", &all, &[same_as("s", "c1", "c1", &["o2"])])).0, Code::SameAsSelfLink);
    assert_eq!(refused(s.submit_records("a", "T1", &all, &[same_as("s", "o1", "o1", &["o2"])])).0, Code::SameAsEndpointKind);
    // a claim: its grounds, then its concepts; a name that is a quote is no concept
    let line = claim("c", "A text.", "o2", Some(asserted("nowhere")));
    assert_eq!(refused(s.submit_records("a", "T1", &all, &[line])).0, Code::UnknownLocalId);
    let line = claim("c", "A text.", "o2", Some(asserted("o1")));
    assert_eq!(refused(s.submit_records("a", "T1", &all, &[line])).0, Code::InvalidConceptRef);
    // nothing of the refused lines was stored, and their local ids are free
    assert_eq!(s.records_since(0).len(), 7);
    taken(s.submit_records("a", "T1", &all, &[same_as("s", "c1", "c2", &["o2"])]));
}

#[test]
fn a_concept_record_decides_nothing() {
    let dir = Folder::new("nothing");
    let mut s = fresh(&dir);
    let all = scope(&["a", "b"]);
    let mut lines = prefix();
    lines.push(same_as("sa", "c1", "c2", &["o2", "def"]));
    let ids = taken(s.submit_records("a", "T1", &all, &lines));
    let (o2, o3, cpt, def, c1, c2, sa) = (ids[1], ids[2], ids[3], ids[4], ids[5], ids[6], ids[7]);
    // a concept never stands; a definition and a same_as stand on their grounds; none is established
    assert_eq!((flags(&s, &cpt), flags(&s, &def), flags(&s, &sa)), ((false, false), (true, false), (true, false)));
    assert_eq!((flags(&s, &c1), flags(&s, &c2)), ((true, true), (true, true)));
    for id in [&cpt, &def, &sa] {
        assert!(!s.is_answer_support(id));
    }
    // the same_as made no link, and the body of each record names its references by their whole ids
    assert!(s.links().is_empty());
    let body = s.record(&sa).unwrap().body;
    assert_eq!((body["from"].clone(), body["to"].clone(), body["concept"].clone()), (json!(at(&c1)), json!(at(&c2)), json!(at(&cpt))));
    assert_eq!(body["grounds"], json!([{"record": at(&o2), "polarity": "asserted"}, {"record": at(&def), "polarity": "asserted"}]));
    assert_eq!(body["scope"], heart());
    assert_eq!(s.record(&c1).unwrap().body["concept_refs"], json!([{"concept": at(&cpt), "polarity": "asserted", "scope": heart()}]));
    let view = s.record(&sa).unwrap();
    assert_eq!((view.kind, view.based_on.clone(), view.ends.clone()), (RecordKind::SameAs, vec![o2, def], Some((c1, "same_as".to_string(), c2))));

    // no answer rests on one, no relation and no link of the builder ends on one, no claim rests on one
    for answer in ["sa", "def", "cpt"] {
        let done = json!({"kind": "done", "local_id": "d", "rq_id": "RQ1", "directive_id": "T1", "answer_ids": [answer], "outcome": "answered"});
        assert_eq!(refused(s.submit_records("a", "T1", &all, &[done])).1.as_deref(), Some("answer_ids"), "{answer}");
    }
    for end in ["sa", "def", "cpt"] {
        let relation = json!({"kind": "relation", "local_id": "r", "from": "c1", "rel": "supports", "to": end, "based_on": ["o2"]});
        assert_eq!(refused(s.submit_records("a", "T1", &all, &[relation])).1.as_deref(), Some("rel"), "{end}");
        let rests = claim("c", "A text.", end, None);
        assert_eq!(refused(s.submit_records("a", "T1", &all, &[rests])).0, Code::NotAnEvidence, "{end}");
    }
    for end in [&sa, &def, &cpt] {
        assert!(s.add_link("builder", &c1, "same_as", end, &[o2]).is_err());
        assert!(s.add_link("builder", end, "supports", &c1, &[o2]).is_err());
    }
    assert!(s.links().is_empty());

    // the quote under one claim is withdrawn: that claim and the same_as fall, and nothing else moves
    s.withdraw_text("owner", "b", "Treatment with baicalin attenuated ferroptosis in heart cells.").unwrap();
    assert_eq!((flags(&s, &o3), flags(&s, &c2), flags(&s, &sa)), ((false, false), (false, false), (false, false)));
    assert_eq!((flags(&s, &c1), flags(&s, &def), flags(&s, &cpt)), ((true, true), (true, false), (false, false)));
    let (rows, _, _) = s.projections();
    let row = rows.iter().find(|row| row[0] == json!(to_hex(&sa.0))).unwrap();
    assert_eq!(row[4], json!([to_hex(&c2.0)]), "the same_as fell by the claim that fell; its own grounds stand");
}

/// The claims, the debt and the conflicts of the observation report of a journal, at its last seal.
fn report_of(dir: &Folder) -> (Value, Value, Value) {
    let journal = Journal::read(&dir.wal()).unwrap();
    let part = journal.part(journal.last_seal().unwrap(), Some(false), &BTreeSet::new()).unwrap();
    let report = observation::of_journal(&part);
    (report["claims"].clone(), report["debt"]["total"].clone(), report["key_conflicts"].clone())
}

#[test]
fn the_observation_report_of_a_journal_is_the_same_with_concept_records_and_without() {
    let plain = |s: &mut AuditState| {
        let lines = vec![
            observe("o2", "a", "In hypoxic heart cells baicalin inhibited ferroptosis."),
            observe("o3", "b", "Treatment with baicalin attenuated ferroptosis in heart cells."),
            claim("c1", "Baicalin inhibited ferroptosis in hypoxic heart cells.", "o2", None),
            claim("c2", "Baicalin attenuated ferroptosis in heart cells.", "o3", None),
            json!({"kind": "question", "local_id": "q", "text": "Is it the same effect?", "about": ["baicalin"], "needed": "a third study", "about_record": "c1"}),
        ];
        taken(s.submit_records("a", "T1", &scope(&["a", "b"]), &lines))
    };
    let without = Folder::new("without");
    let mut s = fresh(&without);
    plain(&mut s);
    s.withdraw_text("owner", "b", "Treatment with baicalin attenuated ferroptosis in heart cells.").unwrap();
    s.seal().unwrap();
    drop(s);

    // the same journal, and beside it another task that writes a concept, its definition and a question about each
    let with = Folder::new("with");
    let mut s = fresh(&with);
    plain(&mut s);
    let lines = vec![
        observe("o1", "a", "Baicalin is a flavonoid glycoside."),
        json!({"kind": "concept", "local_id": "cpt", "label": "baicalin"}),
        json!({"kind": "definition", "local_id": "def", "concept": "cpt", "text": "Baicalin is a flavonoid glycoside.", "based_on": ["o1"]}),
        json!({"kind": "question", "local_id": "q1", "text": "Is the label enough?", "about": ["baicalin"], "needed": "a second definition", "about_record": "cpt"}),
        json!({"kind": "question", "local_id": "q2", "text": "Is the definition whole?", "about": ["baicalin"], "needed": "a second source", "about_record": "def"}),
    ];
    taken(s.submit_records("b", "T2", &scope(&["a"]), &lines));
    s.withdraw_text("owner", "b", "Treatment with baicalin attenuated ferroptosis in heart cells.").unwrap();
    s.seal().unwrap();
    drop(s);

    let (claims, debt, conflicts) = report_of(&without);
    assert_eq!(claims.as_array().map(Vec::len), Some(2));
    assert_eq!(debt["questions_about_claims"], 1, "{debt}");
    assert_eq!(report_of(&with), (claims, debt, conflicts), "a concept record and a question about one change no row and no counter");
}

#[test]
fn a_journal_with_concept_records_is_replayed_and_verified_as_any_other() {
    let dir = Folder::new("replay");
    let mut s = fresh(&dir);
    let all = scope(&["a", "b"]);
    let mut lines = prefix();
    lines.push(same_as("sa", "c1", "c2", &["o2", "def"]));
    let ids = taken(s.submit_records("a", "T1", &all, &lines));
    // a refused line is in the journal too, with its refusal: a replay gives the same refusal
    let (code, _) = refused(s.submit_records(
        "a",
        "T1",
        &all,
        &[json!({"kind": "same_as", "local_id": "bad", "from": "c1", "to": "c2", "concept": "cpt", "scope": {},
                                                                       "grounds": [{"record": "o2", "polarity": "negated"}]})],
    ));
    assert_eq!(code, Code::ScopeEmpty);
    s.withdraw_text("owner", "b", "Treatment with baicalin attenuated ferroptosis in heart cells.").unwrap();
    s.seal().unwrap();
    s.close_run().unwrap();
    let roots = (s.audit_root(), s.engine_root(), s.session_root(), s.wal_head());
    let rows = s.projections();
    drop(s);

    let reopened = AuditState::open(&dir.wal()).unwrap();
    assert_eq!((reopened.audit_root(), reopened.engine_root(), reopened.session_root(), reopened.wal_head()), roots);
    assert_eq!(reopened.projections(), rows);
    assert_eq!(reopened.record(&ids[7]).unwrap().kind, RecordKind::SameAs);
    drop(reopened);
    let (verified, read) = AuditState::verify(&dir.wal(), &mut |_, _, _, _| {}).unwrap();
    assert_eq!((verified.audit_root(), read.bytes == read.complete_bytes), (roots.0, true));
}

/// A task of the dispatcher takes a concept record as it takes any line the store admits: its reader may declare a concept
/// and name it in a claim of the same answer. No prompt asks for it, and the task is closed by its claim as before.
#[test]
fn a_reading_task_of_the_dispatcher_takes_concept_records_with_its_claims() {
    let dir = Folder::new("task");
    let mut s = fresh(&dir);
    let mut d = Dispatcher::new(DispatchConfig::default(), vec![]);
    let task = d.acquire_for(&s, "w1", true, None, Some(&[TaskKind::Extend]), 1);
    assert_eq!(task["kind"], "EXTEND", "{task}");
    let (id, p) = (task["task_id"].as_str().unwrap().to_string(), task["local_id_prefix"].as_str().unwrap().to_string());
    let doc = task["key"].as_str().unwrap()[4..].split('#').next().unwrap().to_string();
    let quote = if doc == "a" { "Baicalin is a flavonoid glycoside." } else { "Treatment with baicalin attenuated ferroptosis in heart cells." };
    let local = |name: &str| format!("{p}{name}");
    let lines = vec![
        observe(&local("o1"), &doc, quote),
        json!({"kind": "concept", "local_id": local("cpt"), "label": "baicalin"}),
        json!({"kind": "definition", "local_id": local("def"), "concept": local("cpt"), "text": "Baicalin is what the source names.", "based_on": [local("o1")]}),
        claim(&local("c1"), "The source speaks of baicalin.", &local("o1"), Some(asserted(&local("cpt")))),
    ];
    let answer = d.submit(&mut s, &id, "w1", &lines, 2);
    assert_eq!(answer["status"], "COMMITTED", "{answer}");
    let kinds: Vec<RecordKind> = s.records_since(0).iter().map(|r| r.kind).collect();
    assert_eq!(kinds, [RecordKind::Observe, RecordKind::Concept, RecordKind::Definition, RecordKind::Claim]);
    // a refusal of a concept record reaches the agent under the name the specification gives it
    let task = d.acquire_for(&s, "w1", true, None, Some(&[TaskKind::Extend]), 3);
    let (id, p) = (task["task_id"].as_str().unwrap().to_string(), task["local_id_prefix"].as_str().unwrap().to_string());
    let doc = task["key"].as_str().unwrap()[4..].split('#').next().unwrap().to_string();
    let quote = if doc == "a" { "Baicalin is a flavonoid glycoside." } else { "Treatment with baicalin attenuated ferroptosis in heart cells." };
    let lines = vec![
        observe(&format!("{p}o1"), &doc, quote),
        json!({"kind": "concept", "local_id": format!("{p}cpt"), "label": "baicalin"}),
        json!({"kind": "claim", "local_id": format!("{p}c1"), "text": "The source speaks of baicalin.", "subject": "baicalin", "stance": "reported",
               "based_on": [format!("{p}o1")], "concept_refs": [{"concept": format!("{p}cpt"), "polarity": "asserted", "scope": {}}]}),
    ];
    let answer = d.submit(&mut s, &id, "w1", &lines, 4);
    assert_eq!(answer["status"], "REPAIR_REQUIRED", "{answer}");
    assert!(answer.to_string().contains("SCOPE_EMPTY"), "{answer}");
}
