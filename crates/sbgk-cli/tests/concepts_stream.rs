//! The concept records of 0.3.2 (`concept`, `definition`, `same_as`, `claim.concept_refs`) through the command line: a journal
//! written a step at a time by `sbgk audit-stream`, checked by `audit-verify`, read by `audit-read` and reported by
//! `audit-observation`. The rules themselves are tested in the library (`concepts_vectors.rs`, `concepts_admission.rs`); this
//! test shows that the commands carry the records and their refusals without knowing them.

use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_sbgk");
const A: &str = "Baicalin is a flavonoid glycoside.\nIn hypoxic heart cells baicalin inhibited ferroptosis.\n";
const B: &str = "Treatment with baicalin attenuated ferroptosis in heart cells.\n";
const C: &str =
    "In brain cells after oxygen and glucose deprivation baicalin reduced injury.\nSalvianolic acid B, not baicalin, was given to the third group.\n";

struct Folder(PathBuf);

impl Folder {
    fn new(tag: &str) -> Folder {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let root = std::env::temp_dir().join(format!("sbgk_concepts_{tag}_{}_{nanos}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        Folder(root)
    }

    fn file(&self, name: &str, text: &str) -> String {
        let path = self.0.join(name);
        std::fs::write(&path, text).unwrap();
        path.to_str().unwrap().to_string()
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

fn step(wal: &str, step: &str, args: &[&str]) -> (i32, Value) {
    let all: Vec<&str> = ["audit-stream", step, "--wal", wal, "--actor", "agent"].into_iter().chain(args.iter().copied()).collect();
    sbgk(&all)
}

fn done(wal: &str, name: &str, args: &[&str]) -> Value {
    let (code, out) = step(wal, name, args);
    assert_eq!(code, 0, "{name} {args:?}: {out}");
    out
}

fn heart() -> Value {
    json!({"cell": "CMECs", "model": "hypoxia", "organ": "heart"})
}

fn claim(local: &str, text: &str, ground: &str, polarity: &str, scope: Value) -> Value {
    json!({"kind": "claim", "local_id": local, "text": text, "subject": "baicalin", "stance": "reported", "based_on": [ground],
           "concept_refs": [{"concept": "cpt", "polarity": polarity, "scope": scope}]})
}

fn same_as(local: &str, from: &str, to: &str, scope: Value, grounds: Value) -> Value {
    json!({"kind": "same_as", "local_id": local, "from": from, "to": to, "concept": "cpt", "scope": scope, "grounds": grounds})
}

#[test]
fn a_journal_with_concept_records_is_written_verified_read_and_reported_by_the_commands() {
    let dir = Folder::new("stream");
    let wal = dir.0.join("run.wal").to_str().unwrap().to_string();
    assert_eq!(done(&wal, "start", &["--run-id", "concepts"])["rules_version"], "r2r-audit-rules/4");
    for (doc, text) in [("study-a", A), ("study-b", B), ("study-c", C)] {
        done(&wal, "put", &["--doc-id", doc, "--file", &dir.file(&format!("{doc}.txt"), text)]);
    }
    let brain = json!({"cell": "BMECs", "model": "OGD", "organ": "brain"});
    let lines = json!([
        {"kind": "observe", "local_id": "o1", "doc_id": "study-a", "exact_quote": "Baicalin is a flavonoid glycoside.", "terms": ["baicalin"]},
        {"kind": "observe", "local_id": "o2", "doc_id": "study-a", "exact_quote": "In hypoxic heart cells baicalin inhibited ferroptosis.", "terms": ["baicalin"]},
        {"kind": "observe", "local_id": "o3", "doc_id": "study-b", "exact_quote": "Treatment with baicalin attenuated ferroptosis in heart cells.", "terms": ["baicalin"]},
        {"kind": "observe", "local_id": "o4", "doc_id": "study-c", "exact_quote": "In brain cells after oxygen and glucose deprivation baicalin reduced injury.", "terms": ["baicalin"]},
        {"kind": "observe", "local_id": "o5", "doc_id": "study-c", "exact_quote": "Salvianolic acid B, not baicalin, was given to the third group.", "terms": ["baicalin"]},
        {"kind": "concept", "local_id": "cpt", "label": "baicalin", "aliases": ["baicalein 7-O-glucuronide"]},
        {"kind": "definition", "local_id": "def", "concept": "cpt", "text": "Baicalin is a flavonoid glycoside.", "scope": {"domain": "pharmacology"}, "based_on": ["o1"]},
        claim("c1", "Baicalin inhibited ferroptosis in hypoxic heart cells.", "o2", "asserted", heart()),
        claim("c2", "Baicalin attenuated ferroptosis in heart cells.", "o3", "asserted", heart()),
        claim("c3", "Baicalin reduced injury in brain cells.", "o4", "asserted", brain.clone()),
        claim("c4", "The third group was not given baicalin.", "o5", "excluded", heart()),
        same_as("sa", "c1", "c2", heart(), json!([{"record": "o2", "polarity": "asserted"}, {"record": "def", "polarity": "asserted"}])),
    ]);
    let taken = done(&wal, "submit", &["--task", "read", "--lines", &dir.file("lines.json", &lines.to_string())]);
    assert_eq!((taken["status"].as_str(), taken["accepted"].as_array().map(Vec::len)), (Some("COMMITTED"), Some(12)), "{taken}");
    let ids: Vec<String> = taken["accepted"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
    let (c2, sa) = (ids[8].clone(), ids[11].clone());

    // The two traps of the experiment the format came from, as the command answers them: no text is read, the author of the
    // line said which organ and which polarity, and the kernel compares.
    // 1. the same substance and the same process in another organ: the scopes differ
    let (code, heart_to_brain) = step(
        &wal,
        "submit",
        &[
            "--task",
            "read",
            "--lines",
            &dir.file("h15.json", &json!([same_as("s2", "c1", "c3", heart(), json!([{"record": "o2", "polarity": "asserted"}]))]).to_string()),
        ],
    );
    assert_eq!((code, heart_to_brain["error"]["code"].as_str()), (1, Some("SAME_AS_SCOPE_MISMATCH")), "{heart_to_brain}");
    // 2. a source that names the substance only to exclude it: as a ground, and as an endpoint
    let negated = json!([same_as("s3", "c1", "c2", heart(), json!([{"record": "o2", "polarity": "asserted"}, {"record": "o5", "polarity": "excluded"}]))]);
    let (code, by_ground) = step(&wal, "submit", &["--task", "read", "--lines", &dir.file("ground.json", &negated.to_string())]);
    assert_eq!((code, by_ground["error"]["code"].as_str()), (1, Some("SAME_AS_GROUND_POLARITY")), "{by_ground}");
    let excluded = json!([same_as("s4", "c1", "c4", heart(), json!([{"record": "o2", "polarity": "asserted"}]))]);
    let (code, by_end) = step(&wal, "submit", &["--task", "read", "--lines", &dir.file("end.json", &excluded.to_string())]);
    assert_eq!((code, by_end["error"]["code"].as_str()), (1, Some("SAME_AS_ENDPOINT_POLARITY")), "{by_end}");
    // a scope without an axis, and a polarity that is none of the three
    let empty = json!([same_as("s5", "c1", "c2", json!({}), json!([{"record": "o2", "polarity": "asserted"}]))]);
    assert_eq!(step(&wal, "submit", &["--task", "read", "--lines", &dir.file("empty.json", &empty.to_string())]).1["error"]["code"], "SCOPE_EMPTY");
    let odd = json!([claim("c5", "A text.", "o2", "perhaps", heart())]);
    assert_eq!(step(&wal, "submit", &["--task", "read", "--lines", &dir.file("odd.json", &odd.to_string())]).1["error"]["code"], "INVALID_POLARITY");

    // a context checkpoint of every claim active now lists the claims and no concept record
    let checkpoint = done(&wal, "checkpoint", &[]);
    assert_eq!(checkpoint["listed"], 4, "{checkpoint}");
    let (code, refused) = step(&wal, "checkpoint", &["--records", &dir.file("ids.json", &json!([sa]).to_string())]);
    assert_eq!((code, refused["status"].as_str()), (1, Some("REFUSED")), "{refused}");

    // the quote under one claim is withdrawn: the claim falls, the same_as falls with it
    done(&wal, "put", &["--doc-id", "notice", "--file", &dir.file("notice.txt", "The second study is withdrawn.\n")]);
    let withdrawn = done(
        &wal,
        "withdraw",
        &["--doc-id", "study-b", "--exact-quote", "Treatment with baicalin attenuated ferroptosis in heart cells.", "--reason-source-id", "notice"],
    );
    assert_eq!(withdrawn["status"], "WITHDRAWN", "{withdrawn}");
    assert_eq!(done(&wal, "seal", &[])["status"], "SEALED");
    assert_eq!(done(&wal, "close", &[])["status"], "CLOSED");

    let (code, verified) = sbgk(&["audit-verify", "--wal", &wal]);
    assert_eq!((code, verified["status"].as_str(), verified["records"].as_u64()), (0, Some("VERIFIED"), Some(12)), "{verified}");
    let (code, fallen) = sbgk(&["audit-read", "fallen", "--wal", &wal]);
    assert_eq!(code, 0, "{fallen}");
    let text = fallen.to_string();
    assert!(text.contains(&c2) && text.contains(&sa), "the claim and the same_as are among the fallen: {fallen}");
    let (code, status) = sbgk(&["audit-read", "status", "--wal", &wal]);
    assert_eq!((code, status["closed"].as_bool()), (0, Some(true)), "{status}");

    // the observation report is of the claims: four of them, one fallen on its withdrawn quote, and no row for a concept record
    let out = dir.0.join("report.json");
    let (code, answer) = sbgk(&["audit-observation", "--wal", &wal, "--out", out.to_str().unwrap()]);
    assert_eq!((code, answer["claims"].as_u64()), (0, Some(4)), "{answer}");
    let report: Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    let rows = report["claims"].as_array().unwrap();
    assert!(rows.iter().all(|row| ids[7..11].contains(&row["id"].as_str().unwrap().to_string())), "{report}");
    let fell = rows.iter().find(|row| row["id"] == json!(c2)).unwrap();
    assert_ne!(fell["support"], "grounded", "{fell}");
    assert_eq!(rows.iter().filter(|row| row["support"] == "grounded").count(), 3);
}

#[test]
fn a_journal_of_rules_3_takes_no_concept_record() {
    let dir = Folder::new("rules3");
    let wal = dir.0.join("run.wal").to_str().unwrap().to_string();
    assert_eq!(done(&wal, "start", &["--run-id", "old-rules", "--rules", "r2r-audit-rules/3"])["rules_version"], "r2r-audit-rules/3");
    done(&wal, "put", &["--doc-id", "study-a", "--file", &dir.file("a.txt", A)]);
    // a concept is no kind under those rules, and a claim has no field for a concept
    let lines = json!([{"kind": "concept", "local_id": "cpt", "label": "baicalin"}]);
    let (code, refused) = step(&wal, "submit", &["--task", "read", "--lines", &dir.file("lines.json", &lines.to_string())]);
    assert_eq!((code, refused["error"]["message"].as_str()), (1, Some("unknown record kind")), "{refused}");
    let lines = json!([
        {"kind": "observe", "local_id": "o1", "doc_id": "study-a", "exact_quote": "Baicalin is a flavonoid glycoside.", "terms": []},
        claim("c1", "Baicalin is a flavonoid glycoside.", "o1", "asserted", heart()),
    ]);
    let (code, refused) = step(&wal, "submit", &["--task", "read", "--lines", &dir.file("claim.json", &lines.to_string())]);
    assert_eq!((code, refused["error"]["field"].as_str()), (1, Some("concept_refs")), "{refused}");
    let text = r#"[{"kind":"observe","local_id":"o2","doc_id":"study-a","exact_quote":"Baicalin is a flavonoid glycoside."},
        {"kind":"definition","local_id":"d","scope":{"area":"south","area":"north"}}]"#;
    let (code, refused) = step(&wal, "submit", &["--task", "read", "--lines", &dir.file("repeated-rules3.json", text)]);
    assert_eq!(code, 1, "{refused}");
    assert_eq!(refused["status"], "REPAIR_REQUIRED", "{refused}");
    assert_eq!(refused["error"]["message"], "unknown record kind", "{refused}");
    assert_eq!(refused["accepted"].as_array().unwrap().len(), 1, "{refused}");
    assert_eq!(done(&wal, "seal", &[])["status"], "SEALED");
    assert_eq!(sbgk(&["audit-verify", "--wal", &wal]).0, 0);
}

/// Codex's review of PR 88, finding 4: a definition whose scope names an axis twice. A parser keeps the last value and the
/// journal would show only it, so the command reads the text of the file first: the submit is refused and nothing is written.
#[test]
fn a_scope_that_names_an_axis_twice_is_refused_before_the_line_is_read() {
    let dir = Folder::new("repeated");
    let wal = dir.0.join("run.wal").to_str().unwrap().to_string();
    done(&wal, "start", &["--run-id", "repeated-axis"]);
    done(&wal, "put", &["--doc-id", "study-a", "--file", &dir.file("a.txt", A)]);
    let before = std::fs::read(&wal).unwrap();
    let text = r#"[{"kind":"observe","local_id":"o1","doc_id":"study-a","exact_quote":"Baicalin is a flavonoid glycoside.","terms":[]},
{"kind":"concept","local_id":"cpt","label":"baicalin"},
{"kind":"definition","local_id":"def","concept":"cpt","text":"Baicalin is a flavonoid glycoside.","based_on":["o1"],"scope":{"kind":"district","local_id":"section1","area":"south","area":"north"}}]"#;
    let (code, refused) = step(&wal, "submit", &["--task", "read", "--lines", &dir.file("lines.json", text)]);
    assert_eq!((code, refused["status"].as_str(), refused["error"]["code"].as_str()), (1, Some("REFUSED"), Some("SCOPE_INVALID")), "{refused}");
    assert_eq!(std::fs::read(&wal).unwrap(), before, "nothing of the refused submit is written");
    // one line a line, the same
    let jsonl = text.trim_start_matches('[').trim_end_matches(']').replace("},\n{", "}\n{");
    let (code, refused) = step(&wal, "submit", &["--task", "read", "--lines", &dir.file("lines.jsonl", &jsonl)]);
    assert_eq!((code, refused["error"]["code"].as_str()), (1, Some("SCOPE_INVALID")), "{refused}");
    // the same lines with two axes are taken
    let taken = done(&wal, "submit", &["--task", "read", "--lines", &dir.file("ok.json", &text.replace(r#""area":"north""#, r#""zone":"north""#))]);
    assert_eq!(taken["status"], "COMMITTED", "{taken}");
}

/// The review of the port of 0.3.2 (P2): a `same_as` written in a submission of its own, whose ground is a quote of another
/// document than the quotes under its two claims. The command takes the documents of the grounds into the scope of the line, so
/// the record is taken; before, the ground was outside the scope and the line was refused.
#[test]
fn a_same_as_on_a_quote_of_another_document_is_taken_in_a_submission_of_its_own() {
    let dir = Folder::new("grounds_scope");
    let wal = dir.0.join("run.wal").to_str().unwrap().to_string();
    done(&wal, "start", &["--run-id", "grounds-scope"]);
    done(&wal, "put", &["--doc-id", "study-a", "--file", &dir.file("a.txt", A)]);
    done(&wal, "put", &["--doc-id", "study-b", "--file", &dir.file("b.txt", B)]);
    let lines = json!([
        {"kind": "observe", "local_id": "o1", "doc_id": "study-a", "exact_quote": "In hypoxic heart cells baicalin inhibited ferroptosis.", "terms": []},
        {"kind": "observe", "local_id": "o2", "doc_id": "study-b", "exact_quote": "Treatment with baicalin attenuated ferroptosis in heart cells.", "terms": []},
        {"kind": "concept", "local_id": "cpt", "label": "baicalin"},
        claim("c1", "Baicalin inhibited ferroptosis in hypoxic heart cells.", "o1", "asserted", heart()),
        claim("c2", "Baicalin acts on ferroptosis in heart cells.", "o1", "asserted", heart()),
    ]);
    let taken = done(&wal, "submit", &["--task", "read", "--lines", &dir.file("lines.json", &lines.to_string())]);
    let ids: Vec<String> = taken["accepted"].as_array().unwrap().iter().map(|v| format!("@{}", v.as_str().unwrap())).collect();
    let line = json!([{"kind": "same_as", "local_id": "sa", "from": ids[3], "to": ids[4], "concept": ids[2], "scope": heart(),
                        "grounds": [{"record": ids[1], "polarity": "asserted"}]}]);
    let taken = done(&wal, "submit", &["--task", "join", "--lines", &dir.file("same_as.json", &line.to_string())]);
    assert_eq!(taken["status"], "COMMITTED", "{taken}");
    assert_eq!(done(&wal, "seal", &[])["status"], "SEALED");
    assert_eq!(sbgk(&["audit-verify", "--wal", &wal]).0, 0);
}
