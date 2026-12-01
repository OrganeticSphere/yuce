//! The vectors of `verifier/spec/SPEC_CONCEPTS_AND_SCOPED_SAME_AS_v1.md` (0.3.2: `concept`, `definition`, `same_as` and
//! `claim.concept_refs` under the rules 4), run through the kernel's own store.
//!
//! Each vector is a small journal: its documents, its frames and what a check of it must say. The kernel is given the same
//! documents and the same commands, and must
//! - accept exactly the lines the vector says are accepted, under the record ids the vector names;
//! - refuse the line the vector says is refused, at that frame and that line, for the reason the vector names;
//! - write frames whose records roots are the vector's, and end at the status rows and the dependency pairs of the vector.
//!
//! The vectors were written by the author of the specification with a program of his own, and recomputed by its reviewer with
//! another: this test is the third computation, and the first by the kernel.
//!
//! A refusal of the kernel carries the kernel's code. The specification names the refusals of the verifier, and the two
//! vocabularies meet as `spec_code` says: the refusals of 0.3.2 have one name on both sides.

use sbgk_core::audit::onto::AuditOntology;
use sbgk_core::audit::state::{AuditState, GenesisSpec};
use sbgk_core::audit::{AuditStore, LinkId, LinkStatus, RecordId, Scope};
use sbgk_core::error::{Code, KernelError};
use sbgk_core::hash::{from_hex, to_hex};
use serde_json::{json, Value};
use std::path::PathBuf;

struct Folder(PathBuf);

impl Folder {
    fn new(tag: &str) -> Folder {
        static UNIQUE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = UNIQUE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let root = std::env::temp_dir().join(format!("r2r_concepts_{tag}_{}_{nanos}_{n}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        Folder(root)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn vectors() -> Vec<Value> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../verifier/inputs/concepts/vectors.json");
    let suite: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(suite["vector_count"], suite["vectors"].as_array().unwrap().len());
    suite["vectors"].as_array().unwrap().clone()
}

fn id_of(hex: &Value) -> RecordId {
    RecordId(from_hex(hex.as_str().unwrap()).unwrap_or_else(|| panic!("no record id: {hex}")))
}

/// The refusal of the specification that a refusal of the kernel is. A reference that does not resolve is refused by the
/// kernel under one of two of its older codes; a line whose form is wrong, under three.
fn spec_code(error: &KernelError) -> &'static str {
    match error.code {
        Code::UnknownLocalId => "UNRESOLVED_REFERENCE",
        Code::BadField if error.field.as_deref() == Some("reference") => "UNRESOLVED_REFERENCE",
        Code::BadJson | Code::MissingField | Code::BadField => "RECORD_FORM",
        other => other.as_str(),
    }
}

/// What the kernel says of a vector: `None` when every frame is as the vector gives it, or the first place where it is not,
/// as the specification names a failure: the code, the frame (from 1) and the line, when the failure is of a line.
struct Run {
    failure: Option<(String, usize, Option<usize>)>,
    frame_roots: Vec<String>,
    status: Vec<Value>,
    dependencies: Vec<Value>,
    hashes: (String, String),
    links: usize,
}

fn run(vector: &Value) -> Run {
    let id = vector["id"].as_str().unwrap();
    let dir = Folder::new(&id.replace('-', "_"));
    let wal = dir.0.join("run.wal");
    let docs: Vec<(String, Vec<u8>)> =
        vector["documents"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), v.as_str().unwrap().as_bytes().to_vec())).collect();
    let mut s = AuditState::prepare_from_docs(&AuditOntology::base(), id, docs).unwrap();
    s.set_rules_version(vector["rules_version"].as_str().unwrap()).unwrap();
    s.start_journal(&wal, &GenesisSpec::default()).unwrap();
    let mut failure = None;
    'frames: for (i, frame) in vector["frames"].as_array().unwrap().iter().enumerate() {
        let number = i + 1;
        match frame["op"].as_str().unwrap() {
            "submit" => {
                let scope = Scope {
                    docs: frame["scope"]["docs"].as_array().unwrap().iter().map(|d| d.as_str().unwrap().to_string()).collect(),
                    topic: None,
                    ranges: Vec::new(),
                };
                let lines = frame["lines"].as_array().unwrap();
                let report = s.submit_records(frame["actor"].as_str().unwrap(), frame["directive"].as_str().unwrap(), &scope, lines);
                if let Some(error) = &report.error {
                    failure = Some((spec_code(error).to_string(), number, report.failed_index));
                    break 'frames;
                }
                // the kernel took every line: each has the id the vector names
                let named = frame["accepted"].as_array().unwrap();
                assert_eq!(report.accepted.len(), lines.len(), "{id}, frame {number}");
                if let Some(j) = (0..lines.len()).find(|j| named.get(*j).and_then(Value::as_str) != Some(to_hex(&report.accepted[*j].0).as_str())) {
                    failure = Some(("RECORD_ID_MISMATCH".to_string(), number, Some(j)));
                    break 'frames;
                }
            }
            "add_link" => {
                let basis: Vec<RecordId> = frame["basis"].as_array().unwrap().iter().map(id_of).collect();
                s.add_link("builder", &id_of(&frame["from"]), frame["rel"].as_str().unwrap(), &id_of(&frame["to"]), &basis)
                    .unwrap_or_else(|e| panic!("{id}: {e:?}"));
            }
            "set_link_status" => {
                let basis: Vec<RecordId> = frame["basis"].as_array().unwrap().iter().map(id_of).collect();
                let status = match frame["status"].as_str().unwrap() {
                    "accepted" => LinkStatus::Accepted,
                    "rejected" => LinkStatus::Rejected,
                    other => panic!("{id}: status {other}"),
                };
                let link = LinkId(from_hex(frame["link"].as_str().expect("a link is named by its id (Amendment 6, P6-6)")).unwrap());
                s.set_link_status(&link, status, "checker", &basis).unwrap_or_else(|e| panic!("{id}: {e:?}"));
            }
            "revoke_text" => {
                let quote = frame["exact_quote"].as_str().expect("the text is named exact_quote (Amendment 6, P6-5)");
                s.withdraw_text("owner", frame["doc_id"].as_str().unwrap(), quote).unwrap_or_else(|e| panic!("{id}: {e:?}"));
            }
            other => panic!("{id}: a frame of an unknown kind {other}"),
        }
    }
    let (status, dependencies, hashes) = s.projections();
    let links = s.links().len();
    drop(s);
    // the records root of every frame the kernel wrote, from the journal itself (frame 0 is the genesis)
    let journal = std::fs::read_to_string(&wal).unwrap();
    let frame_roots: Vec<String> =
        journal.lines().skip(1).map(|line| serde_json::from_str::<Value>(line).unwrap()["header"]["records_root"].as_str().unwrap().to_string()).collect();
    if failure.is_none() {
        let named = vector["frames"].as_array().unwrap();
        assert_eq!(frame_roots.len(), named.len(), "{id}: a frame of the journal for every frame of the vector");
        if let Some(i) = (0..named.len()).find(|i| named[*i]["records_root"] != json!(frame_roots[*i])) {
            failure = Some(("RECORDS_ROOT_MISMATCH".to_string(), i + 1, None));
        }
    }
    Run { failure, frame_roots, status, dependencies, hashes: (to_hex(&hashes.0), to_hex(&hashes.1)), links }
}

#[test]
fn every_vector_of_the_specification_of_concepts_is_what_the_kernel_does() {
    let vectors = vectors();
    assert_eq!(vectors.len(), 46);
    let mut codes = std::collections::BTreeSet::new();
    for vector in &vectors {
        let id = vector["id"].as_str().unwrap();
        let expected = &vector["expected"];
        let got = run(vector);
        if expected["verdict"] == "PASS" {
            assert!(got.failure.is_none(), "{id}: the kernel refuses a vector that passes: {:?}", got.failure);
            assert_eq!(json!(got.frame_roots), expected["j3_frame_roots"], "{id}: the records roots of the frames");
            assert_eq!(json!(got.status), expected["j4a_status_rows"], "{id}: the status rows");
            assert_eq!(json!(got.dependencies), expected["j4a_dependencies"], "{id}: the dependency pairs");
            assert_eq!(json!(got.hashes.0), expected["j4a_status_hash"], "{id}");
            assert_eq!(json!(got.hashes.1), expected["j4a_dependencies_hash"], "{id}");
        } else {
            let (code, frame, line) = got.failure.unwrap_or_else(|| panic!("{id}: the kernel accepts a vector that fails with {}", expected["code"]));
            assert_eq!(
                (json!(code), json!(frame), json!(line)),
                (expected["code"].clone(), expected["frame"].clone(), expected["line_index"].clone()),
                "{id}: the code, the frame and the line of the refusal"
            );
            codes.insert(code);
        }
        // a concept record never makes a link: only the vector with the builder's own add_link has one
        assert_eq!(got.links, usize::from(id == "V-CON-06"), "{id}: links");
    }
    // every refusal the specification lists is met by a vector
    let listed = [
        "RECORD_FORM",
        "DUPLICATE_LOCAL_ID",
        "DEFINITION_UNGROUNDED",
        "SAME_AS_UNGROUNDED",
        "SCOPE_EMPTY",
        "SCOPE_INVALID",
        "INVALID_POLARITY",
        "UNRESOLVED_REFERENCE",
        "INVALID_CONCEPT_REF",
        "DUPLICATE_CONCEPT_REF",
        "SAME_AS_ENDPOINT_KIND",
        "SAME_AS_SELF_LINK",
        "SAME_AS_GROUND_KIND",
        "SAME_AS_GROUND_POLARITY",
        "SAME_AS_CONCEPT_UNREFERENCED",
        "SAME_AS_SCOPE_MISMATCH",
        "SAME_AS_ENDPOINT_POLARITY",
        "RECORD_ID_MISMATCH",
        "RECORDS_ROOT_MISMATCH",
    ];
    assert_eq!(codes.iter().map(String::as_str).collect::<Vec<_>>(), {
        let mut sorted = listed.to_vec();
        sorted.sort_unstable();
        sorted
    });
}
