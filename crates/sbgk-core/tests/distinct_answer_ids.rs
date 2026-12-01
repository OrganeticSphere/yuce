//! An answer lists each of its records once (0.2.1): the scenarios of Codex's review of 3d994d04, DID-01 (the done record and the
//! report of what fell) and DID-02 (a recovered answer of 0.2.0 written again), and its checks of what must not change.
use sbgk_core::audit::directives::{DispatchConfig, Dispatcher, ResearchQuestion};
use sbgk_core::audit::onto::AuditOntology;
use sbgk_core::audit::read::{self, Target};
use sbgk_core::audit::state::AuditState;
use sbgk_core::audit::{AuditStore, RecordId, Scope};
use sbgk_core::hash::{sha256, to_hex};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
static NEXT: AtomicU64 = AtomicU64::new(0);

fn dispatcher() -> Dispatcher {
    dispatcher_with(DispatchConfig::default())
}
fn dispatcher_with(cfg: DispatchConfig) -> Dispatcher {
    Dispatcher::new(cfg, vec![ResearchQuestion { id: "RQ1".into(), text: "What holds about topic?".into(), about: vec!["topic".into()], ..Default::default() }])
}
fn claim(id: &str, on: &str, text: &str) -> Value {
    json!({"kind":"claim","local_id":id,"text":text,"subject":"topic","stance":"reported","based_on":[on]})
}
fn done(t: &Value, ids: &[&str]) -> Value {
    json!({"kind":"done","local_id":"done","rq_id":"RQ1","directive_id":t["task_id"],"outcome":"answered","answer_ids":ids})
}
fn strings(v: &Value) -> Vec<String> {
    v.as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect()
}
fn assert_unique(v: &Value) {
    let ids = strings(v);
    assert_eq!(ids.len(), ids.iter().collect::<BTreeSet<_>>().len(), "{v}");
}
struct Wal(PathBuf);
impl Drop for Wal {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}
struct Prepared {
    wal: PathBuf,
    _guard: Wal,
    s: AuditState,
    d: Dispatcher,
    obs: Vec<RecordId>,
    seeds: Vec<RecordId>,
    task: Value,
}
fn prepared() -> Prepared {
    prepared_with(DispatchConfig::default())
}
fn prepared_with(cfg: DispatchConfig) -> Prepared {
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let wal = std::env::temp_dir().join(format!("distinct_answer_ids_{}_{nonce}_{}.wal", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
    let docs = vec![("a".into(), b"Topic alpha holds.\n".to_vec()), ("b".into(), b"Topic beta holds.\n".to_vec())];
    let mut s = AuditState::create(&wal, &AuditOntology::base(), &docs, "distinct-review", sha256(b"offline")).unwrap();
    let (mut obs, mut seeds) = (Vec::new(), Vec::new());
    for (doc, quote) in [("a", "Topic alpha holds."), ("b", "Topic beta holds.")] {
        let r = s.submit_records(
            "reader",
            doc,
            &Scope { docs: vec![doc.into()], ..Default::default() },
            &[json!({"kind":"observe","local_id":"o","doc_id":doc,"exact_quote":quote,"terms":["topic"]}), claim("c", "o", "Topic is reported on this page.")],
        );
        assert!(r.error.is_none(), "{:?}", r.error);
        obs.push(r.accepted[0]);
        seeds.push(r.accepted[1]);
    }
    let mut d = dispatcher_with(cfg);
    for n in 0..2 {
        let t = d.acquire(&s, "reader", true, n);
        assert_eq!(t["kind"], "EXTEND", "{t}");
        assert_eq!(d.submit(&mut s, t["task_id"].as_str().unwrap(), "reader", &[], n)["status"], "COMMITTED");
    }
    let task = d.acquire(&s, "summary", true, 3);
    assert_eq!(task["kind"], "SUMMARIZE", "{task}");
    Prepared { _guard: Wal(wal.clone()), wal, s, d, obs, seeds, task }
}

#[test]
fn coverage_prefix_resolves_aliases_once_across_attempts_and_physical_recovery() {
    let mut p = prepared();
    let tid = p.task["task_id"].as_str().unwrap().to_string();
    let first = p.d.submit(&mut p.s, &tid, "summary", &[claim("only_a", &p.obs[0].short(), "Topic alpha holds."), done(&p.task, &["only_a", "only_a"])], 4);
    assert_eq!(first["status"], "REPAIR_REQUIRED", "{first}");
    let a = first["accepted_locals"]["only_a"].as_str().unwrap().to_string();
    let prefix = p.s.checkpoint("summary-prefix:RQ1").unwrap();
    assert_unique(&prefix["context"]["answer_ids"]);
    assert_eq!(prefix["context"]["answer_ids"].as_array().unwrap().len(), 1);
    let n = p.s.records_since(0).len();
    // The local alias was accepted earlier. The kernel now also inserts the same record as @id.
    let retry = p.d.submit(&mut p.s, &tid, "summary", &[done(&p.task, &["only_a"])], 5);
    assert_eq!(retry["status"], "REPAIR_REQUIRED", "{retry}");
    assert_eq!(p.s.records_since(0).len(), n);
    assert_eq!(retry["retained_answer_ids"], json!([a]));
    assert_unique(&p.s.checkpoint("summary-prefix:RQ1").unwrap()["context"]["answer_ids"]);
    drop(p.s);
    let mut s = AuditState::open(&p.wal).unwrap();
    let mut d = dispatcher();
    d.recover(&s);
    let t = d.acquire(&s, "repair", true, 6);
    assert_eq!(t["retained_answer_ids"], json!([a]));
    let r = d.submit(
        &mut s,
        t["task_id"].as_str().unwrap(),
        "repair",
        &[claim("only_b", &p.obs[1].short(), "Topic beta holds."), done(&t, &["only_b", &a, "only_b", &a])],
        7,
    );
    assert_eq!(r["status"], "COMMITTED", "{r}");
    let b = r["accepted_locals"]["only_b"].as_str().unwrap().to_string();
    let expected = json!([b, a]);
    assert_eq!(d.accepted_outcomes(&s)["RQ1"]["answer_ids"], expected);
    let context = s.checkpoint("task:rq:RQ1").unwrap();
    assert_unique(&context["context"]["answer_ids"]);
    drop(s);
    let s = AuditState::open(&p.wal).unwrap();
    let mut d = dispatcher();
    d.recover(&s);
    assert_eq!(d.accepted_outcomes(&s)["RQ1"]["answer_ids"], expected);
    assert_eq!(d.acquire(&s, "next", true, 8)["status"], "COMPLETE");
}

#[test]
fn equal_words_on_different_quotes_keep_both_record_ids() {
    let mut p = prepared();
    assert_ne!(p.seeds[0], p.seeds[1]);
    let (a, b) = (p.seeds[0].short(), p.seeds[1].short());
    let r = p.d.submit(&mut p.s, p.task["task_id"].as_str().unwrap(), "summary", &[done(&p.task, &[&b, &a, &b, &a])], 4);
    assert_eq!(r["status"], "COMMITTED", "{r}");
    assert_eq!(p.d.accepted_outcomes(&p.s)["RQ1"]["answer_ids"], json!([b, a]));
}

#[test]
fn a_bad_reference_among_repeats_still_prevents_completion() {
    let mut p = prepared();
    let a = p.seeds[0].short();
    let r = p.d.submit(&mut p.s, p.task["task_id"].as_str().unwrap(), "summary", &[done(&p.task, &[&a, "not_a_record", &a])], 4);
    assert_eq!(r["status"], "REPAIR_REQUIRED", "{r}");
    assert!(p.s.checkpoint("task:rq:RQ1").is_none());
    assert!(p.d.accepted_outcomes(&p.s).as_object().unwrap().is_empty());
}

#[test]
fn a_done_record_names_each_record_once_and_the_fallen_report_counts_distinct_grounds() {
    let mut p = prepared();
    let (a, b) = (p.seeds[0].short(), p.seeds[1].short());
    let r = p.d.submit(&mut p.s, p.task["task_id"].as_str().unwrap(), "summary", &[done(&p.task, &[&a, &b, &a, &b])], 4);
    assert_eq!(r["status"], "COMMITTED", "{r}");
    assert_eq!(p.d.accepted_outcomes(&p.s)["RQ1"]["answer_ids"], json!([a, b]));
    let done_id = p.s.records_since(0).into_iter().find(|r| r.kind == sbgk_core::audit::RecordKind::Done).unwrap().id;
    let done = p.s.record(&done_id).unwrap();
    assert_eq!(done.body["answer_ids"].as_array().unwrap().len(), 2, "the stored done names each record once");
    assert_eq!(done.based_on.len(), 2);
    p.s.revoke_observation("owner", &p.obs[0]).unwrap();
    let report = read::fallen(&p.s, 0, None, None);
    let row = report["rows"].as_array().unwrap().iter().find(|r| r["id"] == to_hex(&done_id.0)).unwrap();
    let active = read::active_claims(&p.s, None, None);
    for group in active["groups"].as_array().unwrap() {
        assert_unique(&group["ids"]);
    }
    let dependents = read::dependents(&p.s, &Target::Record(p.obs[0]), None);
    let ids = dependents["dependents"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap()).collect::<Vec<_>>();
    assert_eq!(ids.len(), ids.iter().collect::<BTreeSet<_>>().len());
    let distinct_standing = done.based_on.iter().filter(|id| p.s.is_grounded(id)).copied().collect::<BTreeSet<_>>().len();
    // one distinct claim still stands under the done, and the report says one
    assert_eq!(row["grounds_standing"], json!(distinct_standing), "DID-01: the report of what fell counts distinct grounds");
}

#[test]
fn a_recovered_answer_with_repeats_is_written_once_in_a_new_unresolved_checkpoint() {
    let mut p = prepared();
    let (a, b) = (p.seeds[0].short(), p.seeds[1].short());
    let r = p.d.submit(&mut p.s, p.task["task_id"].as_str().unwrap(), "summary", &[done(&p.task, &[&a, &b, &a, &b])], 4);
    assert_eq!(r["status"], "COMMITTED", "{r}");
    // Seed exactly the legacy checkpoint shape observed in both frozen K02 WALs.
    let mut old = p.s.checkpoint("task:rq:RQ1").unwrap();
    old["context"]["answer_ids"] = json!([to_hex(&p.seeds[0].0), to_hex(&p.seeds[1].0), to_hex(&p.seeds[0].0), to_hex(&p.seeds[1].0)]);
    p.s.submit_operations_id("legacy-shape-fixture", "kernel", &[], Some(old)).unwrap();
    drop(p.s);
    let mut s = AuditState::open(&p.wal).unwrap();
    let mut d = dispatcher();
    d.recover(&s);
    assert_eq!(d.accepted_outcomes(&s)["RQ1"]["answer_ids"], json!([a, b, a, b]), "legacy replay remains unchanged");
    s.revoke_observation("owner", &p.obs[0]).unwrap();
    for n in 0..3 {
        let t = d.acquire(&s, "fail", true, 100 + n);
        assert_eq!(t["kind"], "SUMMARIZE", "{t}");
        assert_eq!(d.submit(&mut s, t["task_id"].as_str().unwrap(), "fail", &[], 100 + n)["status"], "REPAIR_REQUIRED");
        d.release_durable(&mut s, t["task_id"].as_str().unwrap(), "fail");
    }
    let cp = s.checkpoint("task:rq:RQ1").unwrap();
    assert_eq!(cp["context"]["unresolved"], true, "{cp}");
    let ids = &cp["context"]["retained_answer"]["answer_ids"];
    assert_unique(ids);
    assert_unique(&cp["context"]["retained_answer"]["fallen_ids"]);
}

/// The record a done line names by a local name of this attempt is that record, even where the name is spelled like the short id
/// of a retained row: the store reads local names first (Codex's DID-03 of c9126019, its test kept as it was written).
#[test]
fn a_current_local_name_spelled_like_a_short_id_keeps_its_own_record_in_the_answer() {
    let mut p = prepared();
    let tid = p.task["task_id"].as_str().unwrap().to_string();
    let first = p.d.submit(&mut p.s, &tid, "summary", &[claim("kept", &p.obs[0].short(), "Topic alpha holds."), done(&p.task, &["kept"])], 4);
    assert_eq!(first["status"], "REPAIR_REQUIRED", "{first}");
    let kept = first["accepted_locals"]["kept"].as_str().unwrap().to_string();
    let r = p.d.submit(
        &mut p.s,
        &tid,
        "summary",
        &[
            claim(&kept, &p.obs[0].short(), "Topic alpha is additionally qualified by the page."),
            claim("cover_b", &p.obs[1].short(), "Topic beta holds."),
            done(&p.task, &["kept", &kept, "cover_b"]),
        ],
        5,
    );
    assert_eq!(r["status"], "COMMITTED", "{r}");
    let extra = r["accepted_locals"][&kept].as_str().unwrap().to_string();
    let cover = r["accepted_locals"]["cover_b"].as_str().unwrap().to_string();
    assert_ne!(extra, kept);
    assert_eq!(p.d.accepted_outcomes(&p.s)["RQ1"]["answer_ids"], json!([kept, extra, cover]), "DID-03: a distinct record was left out");
}

/// A retained row the done does not name is added to the answer under a name no local name of the answer shadows: here its short
/// id is the local name of another record of the attempt.
#[test]
fn a_retained_row_is_added_under_a_name_no_local_name_shadows() {
    let mut p = prepared();
    let tid = p.task["task_id"].as_str().unwrap().to_string();
    let first = p.d.submit(&mut p.s, &tid, "summary", &[claim("kept", &p.obs[0].short(), "Topic alpha holds."), done(&p.task, &["kept"])], 4);
    assert_eq!(first["status"], "REPAIR_REQUIRED", "{first}");
    let kept = first["accepted_locals"]["kept"].as_str().unwrap().to_string();
    let r = p.d.submit(
        &mut p.s,
        &tid,
        "summary",
        &[
            claim(&kept, &p.obs[0].short(), "Topic alpha is additionally qualified by the page."),
            claim("cover_b", &p.obs[1].short(), "Topic beta holds."),
            done(&p.task, &[&kept, "cover_b"]),
        ],
        5,
    );
    assert_eq!(r["status"], "COMMITTED", "{r}");
    let extra = r["accepted_locals"][&kept].as_str().unwrap().to_string();
    let cover = r["accepted_locals"]["cover_b"].as_str().unwrap().to_string();
    assert_eq!(p.d.accepted_outcomes(&p.s)["RQ1"]["answer_ids"], json!([extra, cover, kept]), "the retained row stays in the answer");
}

/// A reference the store takes, an "@" and 16..64 hex digits of either case, is read the same way before the done is stored, and
/// the done names its record once (Codex's DID-01R of c9126019).
#[test]
fn another_spelling_of_a_record_is_that_record_once() {
    let mut p = prepared();
    let (a, b) = (p.seeds[0].short(), p.seeds[1].short());
    let full = format!("@{}", to_hex(&p.seeds[0].0));
    // the shortest prefix with a letter: a prefix of digits only has one spelling (ids are random, and the sixteen digits of a
    // short id are all digits about once in 2000 runs)
    let n = (17..=65).find(|&n| full[1..n].bytes().any(|c| c.is_ascii_alphabetic())).expect("a sha256 id has a letter");
    let upper = full[..n].to_ascii_uppercase();
    assert_ne!(upper, a);
    let r = p.d.submit(&mut p.s, p.task["task_id"].as_str().unwrap(), "summary", &[done(&p.task, &[&upper, &a, &full, &b])], 4);
    assert_eq!(r["status"], "COMMITTED", "{r}");
    assert_eq!(p.d.accepted_outcomes(&p.s)["RQ1"]["answer_ids"], json!([a, b]));
    let record = p.s.records_since(0).into_iter().find(|r| r.kind == sbgk_core::audit::RecordKind::Done).expect("the done is stored");
    assert_eq!(record.body["answer_ids"], json!([full, format!("@{}", to_hex(&p.seeds[1].0))]), "the stored done names each record once");
    assert_eq!(record.based_on, vec![p.seeds[0], p.seeds[1]]);
    p.s.revoke_observation("owner", &p.obs[1]).unwrap();
    let fallen = read::fallen(&p.s, 0, None, None);
    let row = fallen["rows"].as_array().unwrap().iter().find(|v| v["id"] == to_hex(&record.id.0)).unwrap();
    assert_eq!(row["grounds_standing"], json!(1), "{row}");
}

/// A name the dispatcher cannot read as a record this answer may cite is refused before the done is stored: no done record is
/// left behind a refusal (DID-01R: the late check refused after the store had taken the done).
#[test]
fn a_reference_the_answer_may_not_cite_is_refused_before_the_done_is_stored() {
    let mut p = prepared();
    let a = p.seeds[0].short();
    for name in ["not_a_record", "@0123456789abcdef", "@ab"] {
        let r = p.d.submit(&mut p.s, p.task["task_id"].as_str().unwrap(), "summary", &[done(&p.task, &[&a, name])], 4);
        assert_eq!(r["status"], "REPAIR_REQUIRED", "{name}: {r}");
        assert!(p.s.records_since(0).into_iter().all(|r| r.kind != sbgk_core::audit::RecordKind::Done), "{name}: a done was stored");
    }
}

/// A kept row whose short and full names are both local names of other records of the attempt is added under another free prefix
/// of its id, and stays in the answer (Codex's DID-04 of 11c38def, its test kept as it was written).
#[test]
fn a_retained_row_survives_when_both_its_short_and_full_names_are_local_names() {
    let mut p = prepared();
    let tid = p.task["task_id"].as_str().unwrap().to_string();
    let first = p.d.submit(&mut p.s, &tid, "summary", &[claim("kept", &p.obs[0].short(), "Topic alpha holds."), done(&p.task, &["kept"])], 4);
    assert_eq!(first["status"], "REPAIR_REQUIRED", "{first}");
    let kept = first["accepted_locals"]["kept"].as_str().unwrap().to_string();
    let kept_id = p.s.records_since(0).into_iter().find(|r| r.id.short() == kept).unwrap().id;
    let full = format!("@{}", to_hex(&kept_id.0));
    let result = p.d.submit(
        &mut p.s,
        &tid,
        "summary",
        &[
            claim(&kept, &p.obs[0].short(), "Topic alpha is additionally qualified by the page."),
            claim(&full, &p.obs[0].short(), "Topic alpha is also reported by the page."),
            claim("cover_b", &p.obs[1].short(), "Topic beta holds."),
            done(&p.task, &[&kept, &full, "cover_b"]),
        ],
        5,
    );
    assert_eq!(result["status"], "COMMITTED", "{result}");
    let got = p.d.accepted_outcomes(&p.s)["RQ1"]["answer_ids"].clone();
    assert!(got.as_array().unwrap().contains(&json!(kept)), "DID-04: the kept row left the answer: {got}");
    assert_eq!(got.as_array().unwrap().len(), 4, "{got}");
}

/// When every name of a kept row is a local name of the answer, the done line is refused before it is stored: the kernel does not
/// claim a row it could not name (DID-04).
#[test]
fn a_kept_row_with_no_free_name_refuses_the_done_before_it_is_stored() {
    let mut p = prepared_with(DispatchConfig { summary_lines: 200, ..DispatchConfig::default() });
    let task = p.task.clone();
    let tid = task["task_id"].as_str().unwrap().to_string();
    let first = p.d.submit(&mut p.s, &tid, "summary", &[claim("kept", &p.obs[0].short(), "Topic alpha holds."), done(&task, &["kept"])], 4);
    assert_eq!(first["status"], "REPAIR_REQUIRED", "{first}");
    let kept = first["accepted_locals"]["kept"].as_str().unwrap().to_string();
    let hex = to_hex(&p.s.records_since(0).into_iter().find(|r| r.id.short() == kept).unwrap().id.0);
    // every spelling of the id once: a prefix of digits only has no second spelling in capitals (ids are random; in the Windows CI
    // run of 0.3.2 the id began with eighteen digits, and the repeated name was refused as a repeated local id first)
    let lower: Vec<String> = (16..=64).map(|n| format!("@{}", &hex[..n])).collect();
    let upper = (16..=64).map(|n| format!("@{}", hex[..n].to_ascii_uppercase())).filter(|n| !lower.contains(n));
    let names: Vec<String> = lower.iter().cloned().chain(upper).collect();
    let mut lines: Vec<Value> =
        names.iter().enumerate().map(|(i, n)| claim(n, &p.obs[0].short(), &format!("Topic alpha is reported on the page, reading {i}."))).collect();
    lines.push(claim("cover_b", &p.obs[1].short(), "Topic beta holds."));
    lines.push(done(&task, &["cover_b"]));
    let r = p.d.submit(&mut p.s, &tid, "summary", &lines, 5);
    assert_eq!(r["status"], "REPAIR_REQUIRED", "{r}");
    assert!(r["refused"].as_array().unwrap().iter().any(|x| x["error"]["expected_by_kernel"]["rule"] == "kept_rows_named"), "{r}");
    assert!(p.s.records_since(0).into_iter().all(|r| r.kind != sbgk_core::audit::RecordKind::Done), "no done record is stored");
}
