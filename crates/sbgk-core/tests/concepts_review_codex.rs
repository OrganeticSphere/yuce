//! The four findings of Codex's review of PR 88 (0.3.2, the concept records), each with the older form beside it, which must
//! keep what 0.3.1 did:
//!
//! 1. a claim that names concepts resolves every reference of the line before any ground is judged (section 5.2, step 4);
//! 2. a refusal the journal keeps of a line of an older form names its field as 0.3.1 did;
//! 3. the dispatcher orders an answer by the references of the concept records too;
//! 4. a line of the concept records that names a key twice is found in its text, before a parser keeps the last value.

use sbgk_core::audit::directives::{DispatchConfig, Dispatcher, TaskKind};
use sbgk_core::audit::onto::AuditOntology;
use sbgk_core::audit::records::repeated_key_in_concept_line;
use sbgk_core::audit::state::{AuditState, GenesisSpec};
use sbgk_core::audit::{AuditStore, RecordKind, Scope};
use sbgk_core::error::Code;
use serde_json::{json, Value};
use std::path::PathBuf;

const A: &str = "Baicalin is a flavonoid glycoside.\nIn hypoxic heart cells baicalin inhibited ferroptosis.\n";
const B: &str = "Treatment with baicalin attenuated ferroptosis in heart cells.\n";

struct Folder(PathBuf);

impl Folder {
    fn new(tag: &str) -> Folder {
        static UNIQUE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = UNIQUE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let root = std::env::temp_dir().join(format!("r2r_concept_review_{tag}_{}_{nanos}_{n}", std::process::id()));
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

fn fresh(dir: &Folder, rules: &str) -> AuditState {
    let docs = vec![("a".to_string(), A.as_bytes().to_vec()), ("b".to_string(), B.as_bytes().to_vec())];
    let mut s = AuditState::prepare_from_docs(&AuditOntology::base(), "concept-review", docs).unwrap();
    s.set_rules_version(rules).unwrap();
    s.start_journal(&dir.wal(), &GenesisSpec::default()).unwrap();
    s
}

fn all() -> Scope {
    Scope { docs: vec!["a".to_string(), "b".to_string()], topic: None, ranges: Vec::new() }
}

fn heart() -> Value {
    json!({"cell": "CMECs", "model": "hypoxia", "organ": "heart"})
}

fn observe(local: &str, doc: &str, quote: &str) -> Value {
    json!({"kind": "observe", "local_id": local, "doc_id": doc, "exact_quote": quote, "terms": ["baicalin"]})
}

fn claim(local: &str, grounds: &[&str], concept: Option<&str>) -> Value {
    let mut line = json!({"kind": "claim", "local_id": local, "text": "Baicalin inhibited ferroptosis.", "subject": "baicalin", "stance": "reported",
                          "based_on": grounds});
    if let Some(concept) = concept {
        line["concept_refs"] = json!([{"concept": concept, "polarity": "asserted", "scope": heart()}]);
    }
    line
}

fn refused_code(s: &mut AuditState, lines: &[Value]) -> Code {
    s.submit_records("a", "T1", &all(), lines).error.expect("the line is refused").code
}

#[test]
fn finding_1_a_claim_naming_concepts_resolves_every_reference_before_a_ground_is_judged() {
    let dir = Folder::new("order");
    let mut s = fresh(&dir, "r2r-audit-rules/4");
    let prefix =
        vec![observe("o1", "a", "In hypoxic heart cells baicalin inhibited ferroptosis."), json!({"kind": "concept", "local_id": "cpt", "label": "baicalin"})];
    assert!(s.submit_records("a", "T1", &all(), &prefix).error.is_none());
    // a ground that is a concept (no evidence), and a concept that is found nowhere: the reference is refused first
    assert_eq!(refused_code(&mut s, &[claim("c", &["cpt"], Some("missing"))]), Code::UnknownLocalId);
    // the grounds are resolved first, then the concepts: an unresolved ground after a concept ground is found too
    assert_eq!(refused_code(&mut s, &[claim("c", &["cpt", "missing"], Some("cpt"))]), Code::UnknownLocalId);
    // with every reference found, the ground is judged
    assert_eq!(refused_code(&mut s, &[claim("c", &["cpt"], Some("cpt"))]), Code::NotAnEvidence);
    // a claim without concepts keeps the order of 0.3.1: ground by ground
    assert_eq!(refused_code(&mut s, &[claim("c", &["cpt", "missing"], None)]), Code::NotAnEvidence);
    assert!(s.submit_records("a", "T1", &all(), &[claim("c", &["o1"], Some("cpt"))]).error.is_none());
}

/// What the journal keeps of an answer to a task: the `refused` or the `excluded` marks of its `task-repair` checkpoints.
fn marks(dir: &Folder, which: &str) -> Vec<Value> {
    fn walk(v: &Value, which: &str, out: &mut Vec<Value>) {
        match v {
            Value::Object(m) => {
                if m.get("key").and_then(Value::as_str).is_some_and(|k| k.starts_with("task-repair:")) {
                    out.extend(m["context"][which].as_array().cloned().unwrap_or_default());
                }
                m.values().for_each(|x| walk(x, which, out));
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, which, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    for line in std::fs::read_to_string(dir.wal()).unwrap().lines() {
        walk(&serde_json::from_str(line).unwrap(), which, &mut out);
    }
    out
}

fn refusal_marks(dir: &Folder) -> Vec<Value> {
    marks(dir, "refused")
}

/// One answer to a reading task: the first quote of the task's document, and `extra` (a function of the prefix and the
/// document) after it.
fn answer(s: &mut AuditState, extra: impl Fn(&str, &str, &str) -> Vec<Value>) -> Value {
    let mut d = Dispatcher::new(DispatchConfig::default(), vec![]);
    let task = d.acquire_for(s, "w1", true, None, Some(&[TaskKind::Extend]), 1);
    assert_eq!(task["kind"], "EXTEND", "{task}");
    let (id, p) = (task["task_id"].as_str().unwrap().to_string(), task["local_id_prefix"].as_str().unwrap().to_string());
    let doc = task["key"].as_str().unwrap()[4..].split('#').next().unwrap().to_string();
    let quote = if doc == "a" { "Baicalin is a flavonoid glycoside." } else { "Treatment with baicalin attenuated ferroptosis in heart cells." };
    let mut lines = vec![observe(&format!("{p}o"), &doc, quote)];
    lines.extend(extra(&p, &doc, quote));
    d.submit(s, &id, "w1", &lines, 2)
}

#[test]
fn finding_2_a_refusal_of_a_line_of_an_older_form_is_kept_as_0_3_1_kept_it() {
    // a claim with a field unknown to it, named like a field of the concept records: under the rules 4 and under the rules 3
    for rules in ["r2r-audit-rules/4", "r2r-audit-rules/3"] {
        let dir = Folder::new("marks");
        let mut s = fresh(&dir, rules);
        let out = answer(&mut s, |p, _, _| {
            let mut line = claim(&format!("{p}c"), &[&format!("{p}o")], None);
            line["scope"] = heart();
            vec![line]
        });
        assert_eq!(out["status"], "REPAIR_REQUIRED", "{out}");
        let marks = refusal_marks(&dir);
        assert_eq!(marks.len(), 1, "{rules}: {marks:?}");
        assert!(marks[0].get("field").is_none(), "{rules}: 0.3.1 named no field it does not know: {}", marks[0]);
    }
    // under the rules 3 a claim with concept_refs is a claim with an unknown field, as in 0.3.1
    let dir = Folder::new("marks3");
    let mut s = fresh(&dir, "r2r-audit-rules/3");
    answer(&mut s, |p, _, _| vec![claim(&format!("{p}c"), &[&format!("{p}o")], Some("@0000000000000000"))]);
    let marks = refusal_marks(&dir);
    assert!(marks[0].get("field").is_none(), "{}", marks[0]);
    // a line of the concept records under the rules 4 names its field: a scope that is no scope
    let dir = Folder::new("marks4");
    let mut s = fresh(&dir, "r2r-audit-rules/4");
    answer(&mut s, |p, _, _| {
        vec![
            json!({"kind": "concept", "local_id": format!("{p}cpt"), "label": "baicalin"}),
            json!({"kind": "definition", "local_id": format!("{p}def"), "concept": format!("{p}cpt"), "text": "Baicalin.", "based_on": [format!("{p}o")],
                   "scope": {"Organ": "heart"}}),
        ]
    });
    let marks = refusal_marks(&dir);
    assert_eq!((marks[0]["code"].as_str(), marks[0]["field"].as_str()), (Some("SCOPE_INVALID"), Some("scope")), "{marks:?}");
}

#[test]
fn finding_3_the_dispatcher_orders_an_answer_by_the_references_of_the_concept_records() {
    let dir = Folder::new("dispatch");
    let mut s = fresh(&dir, "r2r-audit-rules/4");
    // a claim that names a concept declared below it, and a same_as whose ground is a definition declared below it
    let out = answer(&mut s, |p, _, _| {
        let o = format!("{p}o");
        vec![
            claim(&format!("{p}c1"), &[&o], Some(&format!("{p}cpt"))),
            claim(&format!("{p}c2"), &[&o], Some(&format!("{p}cpt"))),
            json!({"kind": "same_as", "local_id": format!("{p}sa"), "from": format!("{p}c1"), "to": format!("{p}c2"), "concept": format!("{p}cpt"),
                   "scope": heart(), "grounds": [{"record": format!("{p}def"), "polarity": "asserted"}]}),
            json!({"kind": "definition", "local_id": format!("{p}def"), "concept": format!("{p}cpt"), "text": "Baicalin.", "based_on": [o]}),
            json!({"kind": "concept", "local_id": format!("{p}cpt"), "label": "baicalin"}),
        ]
    });
    assert_eq!(out["status"], "COMMITTED", "{out}");
    let kinds: Vec<RecordKind> = s.records_since(0).iter().map(|r| r.kind).collect();
    assert_eq!(kinds.len(), 6, "{kinds:?}");
    let at = |k: RecordKind| kinds.iter().position(|x| *x == k).unwrap();
    assert!(at(RecordKind::Concept) < at(RecordKind::Claim) && at(RecordKind::Definition) < at(RecordKind::SameAs), "{kinds:?}");

    // a concept refused: the lines resting on it are left out with it, not refused one by one
    let dir = Folder::new("dispatch-out");
    let mut s = fresh(&dir, "r2r-audit-rules/4");
    let out = answer(&mut s, |p, _, _| {
        vec![claim(&format!("{p}c1"), &[&format!("{p}o")], Some(&format!("{p}cpt"))), json!({"kind": "concept", "local_id": format!("{p}cpt"), "label": ""})]
    });
    assert_eq!(out["status"], "REPAIR_REQUIRED", "{out}");
    // the concept (line 2) refused, the claim on it (line 1) left out with it
    let refused: Vec<u64> = refusal_marks(&dir).iter().filter_map(|m| m["index"].as_u64()).collect();
    let excluded: Vec<u64> = marks(&dir, "excluded").iter().filter_map(|m| m["index"].as_u64()).collect();
    assert_eq!((refused, excluded), (vec![2], vec![1]), "{out}");
}

#[test]
fn finding_4_a_line_of_the_concept_records_that_names_a_key_twice_is_found_in_its_text() {
    let line = |kind: &str, scope: &str| format!(r#"{{"kind":"{kind}","local_id":"d","concept":"c","text":"t","based_on":["o"],"scope":{scope}}}"#);
    // a scope that names an axis twice: a parser would keep north and the journal would never show south
    let refused = repeated_key_in_concept_line(&line("definition", r#"{"area":"south","area":"north"}"#)).expect("found");
    assert_eq!((refused.code, refused.field.as_deref()), (Code::ScopeInvalid, Some("scope")));
    // written another way, the key is the same key
    assert!(repeated_key_in_concept_line(&line("definition", r#"{"kind":"district","local_id":"section1","area":"south","ar\u0065a":"north"}"#)).is_some());
    // in a claim's concept_refs
    let text = r#"{"kind":"claim","local_id":"c","text":"t","based_on":["o"],"concept_refs":[{"concept":"k","polarity":"asserted","polarity":"negated","scope":{"a":"b"}}]}"#;
    let refused = repeated_key_in_concept_line(text).expect("found");
    assert_eq!((refused.code, refused.field.as_deref()), (Code::BadJson, Some("concept_refs[0]")));
    let text =
        r#"{"kind":"claim","local_id":"c","text":"t","based_on":["o"],"concept_refs":[{"concept":"k","polarity":"asserted","scope":{"a":"b","a":"c"}}]}"#;
    assert_eq!(repeated_key_in_concept_line(text).expect("found").field.as_deref(), Some("concept_refs[0].scope"));
    // a line of an older form is read as 0.3.1 read it, and so is a scope without a repetition
    let text = r#"{"kind":"claim","local_id":"c","text":"one","text":"two","based_on":["o"]}"#;
    assert!(repeated_key_in_concept_line(text).is_none());
    assert!(repeated_key_in_concept_line(&line("definition", r#"{"area":"south","zone":"north"}"#)).is_none());
    // the submission's own scope (the documents of a task) is no line
    let text = r#"{"scope":{"docs":["a"],"docs":["b"]},"lines":[{"kind":"concept","local_id":"k","label":"x"}]}"#;
    assert!(repeated_key_in_concept_line(text).is_none());
}

#[test]
fn the_store_takes_the_concept_records_under_the_rules_4_only() {
    let dir = Folder::new("rules");
    assert!(fresh(&dir, "r2r-audit-rules/4").concept_records());
    let dir = Folder::new("rules3");
    assert!(!fresh(&dir, "r2r-audit-rules/3").concept_records());
}
