//! Tests for 0.3.2 P4 kernel tails 2, 3, and 4 (`quality/stale.rs`):
//! - Tail 2: `extended_quotes` is no longer written into the `task:<key>` completion checkpoint.
//! - Tail 3: the dispatcher pre-validates lines against the store so a line the store refuses never
//!   enters a WAL `submit` frame (its index, SHA-256 and refusal code stay in `task-repair:`).
//! - Tail 4 (`quality/stale.rs`): aligned with `SPEC_OBSERVATION_REPORT_v1` section 5 for `supersedes`
//!   links (rejected links excluded, relation-declared links counted, replacement stands while `from`
//!   stands regardless of link basis usability), keeping `evidence_gap` and ignoring unverified `proposed`
//!   external `add_link` proposals.
//!
//! Each test fails on the pre-P4 code (`c622c921`) and passes after P4.

use sbgk_core::audit::directives::{DispatchConfig, Dispatcher};
use sbgk_core::audit::onto::AuditOntology;
use sbgk_core::audit::quality;
use sbgk_core::audit::state::{AuditState, GenesisSpec};
use sbgk_core::audit::{AuditStore, LinkStatus, Scope};
use sbgk_core::hash::{sha256, to_hex};
use serde_json::{json, Value};
use std::path::PathBuf;

fn temp_wal(tag: &str) -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!("yuce_p4_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let wal = dir.join("run.wal");
    (dir, wal)
}

#[test]
fn p4_tail2_task_completion_checkpoint_omits_extended_quotes() {
    let (dir, wal) = temp_wal("tail2");
    const DOC: &str = "# Wrap\nThe valve stays closed when\npressure exceeds the limit.\n";
    let spec = GenesisSpec { questions: json!([]), settings: json!({}), operator_meta: None };
    let mut s = AuditState::create_with(&wal, &AuditOntology::base(), &[("d1".to_string(), DOC.as_bytes().to_vec())], "p4-tail2", sha256(b"m"), &spec).unwrap();
    let mut d = Dispatcher::new(DispatchConfig { section_bytes: 4000, ..Default::default() }, vec![]);

    let task = d.acquire(&s, "w1", true, 0);
    let task_id = task["task_id"].as_str().unwrap().to_string();
    let p = task["local_id_prefix"].as_str().unwrap().to_string();
    let work_key = task["key"].as_str().unwrap().to_string();
    // Send quote with space instead of newline so soft-wrap normalization fires (`extended` non-empty).
    let lines = [
        json!({"kind": "observe", "local_id": format!("{p}o1"), "doc_id": "d1", "exact_quote": "The valve stays closed when pressure exceeds the limit.", "terms": ["valve"]}),
        json!({"kind": "claim", "local_id": format!("{p}c1"), "text": "The valve stays closed above the pressure limit.", "subject": "valve", "stance": "reported", "based_on": [format!("{p}o1")]}),
    ];
    let resp = d.submit(&mut s, &task_id, "w1", &lines, 1);
    assert_eq!(resp["status"], "COMMITTED", "{resp}");
    assert!(resp["extended"].as_array().is_some_and(|a| !a.is_empty()), "response still reports whitespace normalization: {resp}");

    let cp = s.checkpoint(&format!("task:{work_key}")).expect("completion checkpoint");
    assert!(cp["context"].get("extended_quotes").is_none(), "completion checkpoint must omit extended_quotes: {cp}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn p4_tail3_store_refused_line_never_enters_wal_submit_frame() {
    let (dir, wal) = temp_wal("tail3");
    const DOC: &str = "# Section\nAlpha reading is 42.\nBeta reading is 99.\n";
    let spec = GenesisSpec { questions: json!([]), settings: json!({}), operator_meta: None };
    let mut s = AuditState::create_with(&wal, &AuditOntology::base(), &[("d1".to_string(), DOC.as_bytes().to_vec())], "p4-tail3", sha256(b"m"), &spec).unwrap();
    let mut d = Dispatcher::new(DispatchConfig { section_bytes: 4000, ..Default::default() }, vec![]);

    let task = d.acquire(&s, "w1", true, 0);
    let task_id = task["task_id"].as_str().unwrap().to_string();
    let p = task["local_id_prefix"].as_str().unwrap().to_string();
    let sentinel = "SECRET_REFUSED_QUOTE_TEXT_NOT_IN_DOCUMENT_9f2a7c";

    // Case A: mixed answer where line 2 (`c_bad`) passes dispatcher heuristics (`answer_problems`)
    // and is refused ONLY by the store itself (unknown `@` reference in `based_on`).
    // Before P4, `c_bad` (containing `sentinel`) was written whole inside the WAL `submit` frame.
    let lines = [
        json!({"kind": "observe", "local_id": format!("{p}o1"), "doc_id": "d1", "exact_quote": "Alpha reading is 42.", "terms": ["alpha"]}),
        json!({"kind": "claim", "local_id": format!("{p}c1"), "text": "Alpha reading is 42.", "subject": "alpha", "stance": "reported", "based_on": [format!("{p}o1")]}),
        json!({"kind": "claim", "local_id": format!("{p}c_bad"), "text": sentinel, "subject": "secret", "stance": "reported", "based_on": ["@0000000000000000"]}),
        json!({"kind": "claim", "local_id": format!("{p}c2"), "text": "Depends on refused claim.", "subject": "secret", "stance": "reported", "based_on": [format!("{p}c_bad")]}),
        json!({"kind": "observe", "local_id": format!("{p}o3"), "doc_id": "d1", "exact_quote": "Beta reading is 99.", "terms": ["beta"]}),
    ];
    let resp = d.submit(&mut s, &task_id, "w1", &lines, 1);
    assert_eq!(resp["status"], "REPAIR_REQUIRED", "{resp}");
    assert_eq!(resp["accepted"].as_array().map(Vec::len), Some(3), "o1, c1, o3 stored: {resp}");
    assert_eq!(resp["refused"].as_array().map(Vec::len), Some(1), "{resp}");
    assert_eq!(resp["excluded"].as_array().map(Vec::len), Some(1), "{resp}");
    assert_eq!(resp["audit_persisted"], json!(true), "{resp}");

    // Case B: all-refused retry (store-only refusal: unknown stance) — must write NO `submit` frame at all, only `task-repair:`.
    let sentinel_all = "SECRET_ALL_REFUSED_TEXT_7e4b1d";
    let bad_only = [
        json!({"kind": "claim", "local_id": format!("{p}c_bad2"), "text": sentinel_all, "subject": "x", "stance": "not_a_stance", "based_on": [format!("{p}o1")]}),
    ];
    let resp2 = d.submit(&mut s, &task_id, "w1", &bad_only, 2);
    assert_eq!(resp2["status"], "REPAIR_REQUIRED", "{resp2}");
    assert_eq!(resp2["accepted"].as_array().map(Vec::len), Some(0), "{resp2}");
    assert_eq!(resp2["audit_persisted"], json!(true), "{resp2}");
    drop(s);

    // Inspect the raw WAL bytes: neither refused sentinel may appear anywhere in the journal,
    // while `task-repair:` checkpoints carry the index, SHA-256 and refusal code.
    let wal_text = std::fs::read_to_string(&wal).unwrap();
    assert!(!wal_text.contains(sentinel), "refused line text leaked into WAL");
    assert!(!wal_text.contains(sentinel_all), "all-refused line text leaked into WAL");
    let frames: Vec<Value> = wal_text.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    let submit_frames: Vec<&Value> = frames.iter().filter(|f| f["body"]["command"]["kind"] == "submit").collect();
    assert_eq!(submit_frames.len(), 1, "only the clean accepted prefix produces a submit frame");
    assert_eq!(submit_frames[0]["body"]["command"]["lines"].as_array().map(Vec::len), Some(3));
    let repair_frames: Vec<&Value> =
        frames.iter().filter(|f| f["body"]["command"]["checkpoint"]["key"].as_str().is_some_and(|k| k.starts_with("task-repair:"))).collect();
    assert_eq!(repair_frames.len(), 2, "both refusals recorded in task-repair checkpoints");
    for rf in repair_frames {
        let mark = &rf["body"]["command"]["checkpoint"]["context"]["refused"][0];
        assert!(mark["line_sha256"].as_str().is_some_and(|h| h.len() == 64), "{mark}");
        assert!(mark["code"].is_string(), "{mark}");
    }
    // Reopening / replaying the journal succeeds cleanly.
    let reopened = AuditState::open(&wal).unwrap();
    assert_eq!(reopened.records_since(0).len(), 3);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn p4_tail4_stale_aligns_supersedes_with_observation_report_section_5() {
    let (dir, wal) = temp_wal("tail4");
    let docs = vec![
        ("d0".to_string(), b"+++\ndate = \"2026-10-01\"\n+++\nReactor state is 0.\n".to_vec()),
        ("d1".to_string(), b"+++\ndate = \"2026-10-02\"\n+++\nReactor state is 1.\n".to_vec()),
        ("d2".to_string(), b"+++\ndate = \"2026-10-03\"\n+++\nBasis witness note.\n".to_vec()),
    ];
    let spec = GenesisSpec { questions: json!([]), settings: json!({"graph_quality":{"stale_suspect":true}}), operator_meta: None };
    let mut s = AuditState::create_with(&wal, &AuditOntology::base(), &docs, "p4-tail4", sha256(b"m"), &spec).unwrap();
    s.submit_operations_id("cfg", "kernel", &[], Some(json!({"key":"audit:mcp:coverage","from":0,"to":0,"context":{"graph_quality":{"stale_suspect":true}}})))
        .unwrap();
    let scope = Scope { docs: vec!["d0".into(), "d1".into(), "d2".into()], ..Default::default() };
    let r = s.submit_records(
        "w1",
        "seed",
        &scope,
        &[
            json!({"kind":"observe","local_id":"o0","doc_id":"d0","exact_quote":"Reactor state is 0.","terms":["reactor"]}),
            json!({"kind":"observe","local_id":"o1","doc_id":"d1","exact_quote":"Reactor state is 1.","terms":["reactor"]}),
            json!({"kind":"observe","local_id":"o2","doc_id":"d2","exact_quote":"Basis witness note.","terms":["witness"]}),
            json!({"kind":"claim","local_id":"c0","text":"Reactor state is 0.","subject":"reactor","object":"0","stance":"reported","based_on":["o0"]}),
            json!({"kind":"claim","local_id":"c1","text":"Reactor state is 1.","subject":"reactor","object":"1","stance":"reported","based_on":["o1"]}),
        ],
    );
    assert!(r.error.is_none(), "{r:?}");
    let (o2, c0, c1) = (r.accepted[2], r.accepted[3], r.accepted[4]);

    // 1. Unverified Proposed external `add_link` (not declared by a relation record):
    //    3b-ii keeps `stale_suspect` quiet so `INVESTIGATE` does not fire before `VERIFY_LINK`.
    let link = s.add_link("builder", &c1, "supersedes", &c0, &[o2]).unwrap().id;
    assert!(quality::stale::annotation(&s, c0).is_null(), "proposed add_link does not trigger stale_suspect");
    assert!(quality::stale::suspects(&s).is_empty());

    // 2. Accept the link using o2 as acceptance basis, then withdraw o2 (link becomes non-usable while `from` = c1 STILL stands).
    //    Section 5: `from` stands and link is Accepted -> SUPERSEDED / CITES_REPLACED (old code checked link_usable and lost SUPERSEDED!).
    s.set_link_status(&link, LinkStatus::Accepted, "checker", &[o2]).unwrap();
    assert_eq!(quality::stale::annotation(&s, c0)["temporal_status"], "SUPERSEDED");
    s.revoke_observation("owner", &o2).unwrap();
    assert!(!s.link_usable(&link), "link acceptance basis fell");
    assert!(s.is_grounded(&c1), "replacement claim c1 still stands");
    assert_eq!(quality::stale::annotation(&s, c0)["temporal_status"], "SUPERSEDED", "aligned with report section 5: from stands");
    assert_eq!(quality::stale::answer_status(&s, c0, false)["temporal_status"], "CITES_REPLACED");

    // 3. Reject the previously accepted link: Section 5 excludes rejected links -> LATEST_KNOWN (null annotation), NOT stale_suspect.
    //    (Old code used supersession_history() which retained rejected links forever.)
    s.set_link_status(&link, LinkStatus::Rejected, "checker", &[r.accepted[1]]).unwrap();
    assert!(quality::stale::annotation(&s, c0).is_null(), "rejected link is excluded per section 5");
    assert_eq!(quality::stale::answer_status(&s, c0, false)["temporal_status"], "LATEST_KNOWN");

    // 4. Relation record declaring `supersedes` (still Proposed, never accepted!):
    //    Section 5 counts a relation-declared link whenever `from` stands (old code ignored Proposed relation links).
    let (dir2, wal2) = temp_wal("tail4_rel");
    let mut s2 = AuditState::create_with(&wal2, &AuditOntology::base(), &docs, "p4-tail4-rel", sha256(b"m2"), &spec).unwrap();
    s2.submit_operations_id("cfg", "kernel", &[], Some(json!({"key":"audit:mcp:coverage","from":0,"to":0,"context":{"graph_quality":{"stale_suspect":true}}})))
        .unwrap();
    let r2 = s2.submit_records(
        "w1",
        "seed",
        &scope,
        &[
            json!({"kind":"observe","local_id":"o0","doc_id":"d0","exact_quote":"Reactor state is 0.","terms":["reactor"]}),
            json!({"kind":"observe","local_id":"o1","doc_id":"d1","exact_quote":"Reactor state is 1.","terms":["reactor"]}),
            json!({"kind":"observe","local_id":"o2","doc_id":"d2","exact_quote":"Basis witness note.","terms":["witness"]}),
            json!({"kind":"claim","local_id":"c0","text":"Reactor state is 0.","subject":"reactor","object":"0","stance":"reported","based_on":["o0"]}),
            json!({"kind":"claim","local_id":"c1","text":"Reactor state is 1.","subject":"reactor","object":"1","stance":"reported","based_on":["o1"]}),
            json!({"kind":"relation","local_id":"rel1","from":"c1","rel":"supersedes","to":"c0","based_on":["o2"]}),
        ],
    );
    assert!(r2.error.is_none(), "{r2:?}");
    let (o1_2, o2_2, c0_2, c1_2) = (r2.accepted[1], r2.accepted[2], r2.accepted[3], r2.accepted[4]);
    let rel_link = s2.links().pop().unwrap();
    assert_eq!(rel_link.status, LinkStatus::Proposed);
    assert_eq!(quality::stale::annotation(&s2, c0_2)["temporal_status"], "SUPERSEDED", "declared relation counts even while Proposed");
    assert_eq!(quality::stale::answer_status(&s2, c0_2, false)["temporal_status"], "CITES_REPLACED");

    // Even if the relation record's own basis o2_2 falls while c1_2 (`from`) stands, section 5 still says SUPERSEDED.
    s2.revoke_observation("owner", &o2_2).unwrap();
    assert!(s2.is_grounded(&c1_2));
    assert_eq!(quality::stale::annotation(&s2, c0_2)["temporal_status"], "SUPERSEDED");

    // Once `from` (c1_2) falls, annotation switches to CURRENT_UNCERTAIN + stale_suspect = true.
    s2.revoke_observation("owner", &o1_2).unwrap();
    assert!(!s2.is_grounded(&c1_2));
    let a = quality::stale::annotation(&s2, c0_2);
    assert_eq!((a["temporal_status"].as_str(), a["stale_suspect"].as_bool()), (Some("CURRENT_UNCERTAIN"), Some(true)), "{a}");
    assert!(quality::stale::suspects(&s2).contains(&c0_2));

    let _ = (to_hex(&c0.0), std::fs::remove_dir_all(&dir), std::fs::remove_dir_all(&dir2));
}
