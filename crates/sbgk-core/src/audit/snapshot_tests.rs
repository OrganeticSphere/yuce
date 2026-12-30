use super::*;
use crate::audit::onto::AuditOntology;
use crate::audit::read;
use crate::audit::state::GenesisSpec;
use crate::audit::Scope;
use crate::hash::sha256;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

struct TempWalDir(PathBuf);

impl TempWalDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("yuce_034_p1b_snap_{}_{}_{}_{}", tag, std::process::id(), nanos, NEXT.fetch_add(1, Ordering::Relaxed)));
        std::fs::create_dir_all(&dir).expect("create temp wal dir");
        Self(dir)
    }

    fn wal(&self) -> PathBuf {
        self.0.join("run.wal")
    }
}

impl Drop for TempWalDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const FORBIDDEN_ACTIONABLE_KEYS_ON_ERROR: &[&str] = &[
    "active_claims",
    "weakened",
    "fallen",
    "cone_prov",
    "records",
    "record",
    "grounded",
    "quote",
    "based_on",
    "groups",
    "rows",
    "supersedes",
    "verified",
    "complete",
];

fn assert_pure_fail_closed_error(resp: &Value, expected_code: &str) {
    assert_eq!(resp.get("status").and_then(Value::as_str), Some("error"), "expected error status: {resp}");
    let err = resp.get("error").and_then(Value::as_object).expect("error object");
    assert_eq!(err.get("code").and_then(Value::as_str), Some(expected_code), "wrong error code in {resp}");
    let obj = resp.as_object().expect("top-level object");
    for forbidden in FORBIDDEN_ACTIONABLE_KEYS_ON_ERROR {
        assert!(!obj.contains_key(*forbidden), "error response leaked forbidden actionable key '{forbidden}': {resp}");
    }
}

/// Self-contained structural & single-slice coherence checker applied to every snapshot (including inside concurrency stress threads).
fn assert_single_slice_invariants(snap: &Value, forbidden_markers: &[&str]) {
    assert_eq!(snap["schema"], "audit-snapshot/1");
    assert_eq!(snap["verified"], json!(true));
    assert_eq!(snap["complete"], json!(true));
    let head = snap["wal_head"].as_str().expect("wal_head str");
    assert_eq!(head.len(), 64);
    assert!(head.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    assert!(snap["entry_count"].as_u64().unwrap_or(0) >= 1);

    let active: BTreeSet<String> =
        snap["active_claims"].as_array().expect("active_claims array").iter().map(|v| v.as_str().expect("id str").to_string()).collect();
    let weakened = snap["weakened"].as_array().expect("weakened array");
    let fallen = snap["fallen"].as_array().expect("fallen array");

    let mut fallen_ids = BTreeSet::new();
    for f in fallen {
        let fid = f["id"].as_str().expect("fallen id").to_string();
        assert!(!active.contains(&fid), "active_claims and fallen overlap on {fid}");
        fallen_ids.insert(fid);
    }
    for w in weakened {
        let wid = w["id"].as_str().expect("weakened id");
        assert!(w["grounds_standing"].as_u64().unwrap_or(0) >= 1);
        assert!(!w["lost_grounds"].as_array().unwrap().is_empty());
        assert!(active.contains(wid), "weakened claim {wid} with remaining standing ground must belong to active_claims");
    }

    let records = snap["cone_prov"]["records"].as_object().expect("cone_prov.records map");
    let supersedes = snap["cone_prov"]["supersedes"].as_array().expect("cone_prov.supersedes array");

    for (rid, rec) in records {
        assert_eq!(rec["id"].as_str(), Some(rid.as_str()));
        let kind = rec["kind"].as_str().expect("kind");
        let grounded = rec["grounded"].as_bool().expect("grounded bool");
        if kind == "claim" {
            if grounded {
                assert!(active.contains(rid), "grounded claim {rid} missing from active_claims");
            } else {
                assert!(!active.contains(rid), "ungrounded claim {rid} present in active_claims");
            }
        }
        if let Some(deps) = rec.get("based_on").and_then(Value::as_array) {
            for dep in deps {
                let dep_id = dep.as_str().expect("dep str");
                assert!(records.contains_key(dep_id), "record {rid} references based_on {dep_id} missing from cone_prov.records");
            }
        }
        if kind == "observe" {
            if !grounded {
                assert_eq!(rec["quote_redacted"], json!(true));
                assert!(rec.get("quote").is_none(), "fallen observe {rid} must omit quote field");
                assert_eq!(rec["quote_binding"]["status"], "fallen");
                let span = rec["span"].as_array().expect("span");
                assert_eq!(span.len(), 2);
            } else {
                assert_eq!(rec["quote_redacted"], json!(false));
                assert!(rec["quote"].as_str().is_some(), "standing observe {rid} must carry quote");
                assert_eq!(rec["quote_binding"]["status"], "standing");
            }
        }
    }

    for edge in supersedes {
        let f_id = edge["from"].as_str().expect("from");
        let t_id = edge["to"].as_str().expect("to");
        assert_eq!(edge["rel"], "supersedes");
        let f_rec = records.get(f_id).expect("supersedes from endpoint must be in cone_prov.records");
        let t_rec = records.get(t_id).expect("supersedes to endpoint must be in cone_prov.records");
        assert_eq!(edge["from_grounded"], f_rec["grounded"]);
        assert_eq!(edge["to_grounded"], t_rec["grounded"]);
        for dep in edge["based_on"].as_array().expect("edge based_on") {
            let dep_id = dep.as_str().expect("edge dep");
            assert!(records.contains_key(dep_id), "supersedes edge references based_on {dep_id} missing from cone_prov.records");
        }
        if let Some(acc) = edge.get("acceptance_basis").and_then(Value::as_array) {
            for dep in acc {
                let dep_id = dep.as_str().expect("edge acceptance dep");
                assert!(records.contains_key(dep_id), "supersedes edge references acceptance_basis {dep_id} missing from cone_prov.records");
            }
        }
        if edge.get("origin").and_then(Value::as_str) == Some("link") && edge["grounded"] == json!(false) {
            let fb = edge.get("fallen_by").and_then(Value::as_array).expect("fallen link edge must explain fallen_by");
            assert!(!fb.is_empty(), "fallen link edge must have non-empty fallen_by");
            assert!(fallen_ids.contains(edge["id"].as_str().unwrap()), "fallen link edge must appear in top-level fallen");
        }
    }

    if !forbidden_markers.is_empty() {
        let raw = serde_json::to_string(snap).unwrap();
        for marker in forbidden_markers {
            assert!(!raw.contains(marker), "withdrawn marker '{marker}' leaked in snapshot JSON");
            if marker.len() >= 10 {
                for i in 0..=(marker.len() - 10) {
                    if let Some(sub) = marker.get(i..i + 10) {
                        assert!(!raw.contains(sub), "10-byte substring '{sub}' of withdrawn marker leaked");
                    }
                }
            }
        }
    }
}

fn seed_two_slice_fixture(wal_path: &Path) -> (AuditState, BTreeMap<&'static str, RecordId>) {
    let mut s = AuditState::create_from_docs(wal_path, &AuditOntology::base(), "run-034-p1-reg01", Vec::new()).unwrap();
    let marker = "Thermal trip threshold beta-774 is 118.5 C.";
    let doc_target = format!("Section 4.1: {marker}\nSection 4.2: Secondary sensor remains active.\n");
    let doc_coinc = format!("Independent Lab Annex B: {marker}\n");
    let doc_backup = "Redundant spec: fallback thermal ceiling is 118.5 C.\n";
    let doc_hist = "Legacy rev-1: initial trip threshold was 110.0 C.\n";
    let doc_reason = "Erratum E-19: Section 4.1 sensor calibration retracted.\n";

    s.put_document("owner", "doc_target", doc_target.as_bytes()).unwrap();
    s.put_document("owner", "doc_coincidence", doc_coinc.as_bytes()).unwrap();
    s.put_document("owner", "doc_backup", doc_backup.as_bytes()).unwrap();
    s.put_document("owner", "doc_history", doc_hist.as_bytes()).unwrap();
    s.put_document("owner", "doc_reason_w", doc_reason.as_bytes()).unwrap();

    let scope = Scope { docs: vec!["doc_target".into(), "doc_coincidence".into(), "doc_backup".into(), "doc_history".into()], topic: None, ranges: Vec::new() };
    let lines = vec![
        json!({"kind": "observe", "local_id": "obs_target_1", "doc_id": "doc_target", "exact_quote": marker, "quote_at": 13}),
        json!({"kind": "observe", "local_id": "obs_other_doc", "doc_id": "doc_coincidence", "exact_quote": marker, "quote_at": 25}),
        json!({"kind": "observe", "local_id": "obs_backup_2", "doc_id": "doc_backup", "exact_quote": "fallback thermal ceiling is 118.5 C.", "quote_at": 16}),
        json!({"kind": "observe", "local_id": "obs_hist_1", "doc_id": "doc_history", "exact_quote": "initial trip threshold was 110.0 C.", "quote_at": 14}),
        json!({"kind": "claim", "local_id": "claim_any_w", "text": "Thermal ceiling holds via primary or fallback", "subject": "ceiling.any", "stance": "confirmed", "basis_rule": "any", "based_on": ["obs_target_1", "obs_backup_2"]}),
        json!({"kind": "claim", "local_id": "claim_all_f", "text": "Joint dual certification holds", "subject": "cert.all", "stance": "confirmed", "basis_rule": "all", "based_on": ["obs_target_1", "obs_backup_2"]}),
        json!({"kind": "claim", "local_id": "claim_other_doc", "text": "Lab Annex B confirms threshold", "subject": "annex.b", "stance": "confirmed", "based_on": ["obs_other_doc"]}),
        json!({"kind": "claim", "local_id": "claim_v1", "text": "Schedule rev-1 is 110.0 C", "subject": "schedule", "stance": "confirmed", "based_on": ["obs_hist_1"]}),
        json!({"kind": "claim", "local_id": "claim_v2", "text": "Schedule rev-2 is fallback 118.5 C", "subject": "schedule", "stance": "confirmed", "based_on": ["obs_backup_2"]}),
        json!({"kind": "claim", "local_id": "claim_v3", "text": "Schedule rev-3 is primary 118.5 C", "subject": "schedule", "stance": "confirmed", "based_on": ["obs_target_1"]}),
        json!({"kind": "relation", "local_id": "rel_v2_v1", "from": "claim_v2", "rel": "supersedes", "to": "claim_v1", "based_on": ["obs_hist_1", "obs_backup_2"]}),
        json!({"kind": "relation", "local_id": "rel_v3_v2", "from": "claim_v3", "rel": "supersedes", "to": "claim_v2", "based_on": ["obs_backup_2", "obs_target_1"]}),
    ];
    let rep = s.submit_records_id("sub-seed", "worker", "t_init", &scope, &lines);
    assert!(rep.error.is_none(), "seed submit failed: {:?}", rep.error);
    s.seal().unwrap();

    let names = [
        "obs_target_1",
        "obs_other_doc",
        "obs_backup_2",
        "obs_hist_1",
        "claim_any_w",
        "claim_all_f",
        "claim_other_doc",
        "claim_v1",
        "claim_v2",
        "claim_v3",
        "rel_v2_v1",
        "rel_v3_v2",
    ];
    let map = names.into_iter().zip(rep.accepted).collect();
    (s, map)
}

#[test]
fn reg01_schema_partition_closure_and_transitive_supersedes_on_real_wal() {
    let dir = TempWalDir::new("reg01");
    let (mut state, sym) = seed_two_slice_fixture(&dir.wal());

    let (snap_disk_pre, prov_disk) = read_snapshot_from_wal_with_provenance(&dir.wal(), &SnapshotRequest::default(), default_active_quotes_of);
    let (snap_live_pre, prov_live) =
        read_snapshot_from_live_state_with_provenance(&state, &SnapshotRequest::default(), LiveStateProof::JournalBacked, default_active_quotes_of);
    assert_eq!(snap_disk_pre, snap_live_pre, "disk replay and live state must emit identical JSON");
    assert_eq!(prov_disk.wal_head_source, WalHeadSource::ReplayedWalLastCompleteFrame);
    assert_eq!(prov_disk.verification_origin, VerificationOrigin::FullCryptographicWalReplay);
    assert_eq!(prov_live.lock_discipline, LockDiscipline::CallerHeldStateBorrow);
    assert_eq!(prov_live.wal_head_source, WalHeadSource::LiveJournalCommittedHead);
    assert_eq!(prov_live.verification_origin, VerificationOrigin::JournalBackedLiveState);

    assert_single_slice_invariants(&snap_disk_pre, &[]);
    assert_eq!(snap_disk_pre["active_claims"].as_array().unwrap().len(), 6);
    assert!(snap_disk_pre["weakened"].as_array().unwrap().is_empty());
    assert!(snap_disk_pre["fallen"].as_array().unwrap().is_empty());

    let h_pre = snap_disk_pre["wal_head"].as_str().unwrap().to_string();

    state.withdraw_text_at_for("owner", "doc_target", "Thermal trip threshold beta-774 is 118.5 C.", 13, "doc_reason_w").unwrap();
    state.seal().unwrap();

    let snap_post = read_snapshot_from_wal(&dir.wal(), &SnapshotRequest::default());
    assert_single_slice_invariants(&snap_post, &[]);
    let h_post = snap_post["wal_head"].as_str().unwrap();
    assert_ne!(h_pre, h_post);

    let act_post: BTreeSet<String> = snap_post["active_claims"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect();
    assert!(act_post.contains(&to_hex(&sym["claim_any_w"].0)));
    assert!(act_post.contains(&to_hex(&sym["claim_other_doc"].0)));
    assert!(!act_post.contains(&to_hex(&sym["claim_all_f"].0)));
    assert!(!act_post.contains(&to_hex(&sym["claim_v3"].0)));

    let weakened = snap_post["weakened"].as_array().unwrap();
    assert_eq!(weakened.len(), 1);
    assert_eq!(weakened[0]["id"], to_hex(&sym["claim_any_w"].0));
    assert_eq!(weakened[0]["grounds_standing"], 1);
    assert_eq!(weakened[0]["lost_grounds"], json!([to_hex(&sym["obs_target_1"].0)]));
    assert_eq!(weakened[0]["active_grounds"], json!([to_hex(&sym["obs_backup_2"].0)]));

    let fallen_ids: BTreeSet<String> = snap_post["fallen"].as_array().unwrap().iter().map(|x| x["id"].as_str().unwrap().to_string()).collect();
    let expected_fallen: BTreeSet<String> = [sym["claim_all_f"], sym["claim_v3"], sym["rel_v3_v2"]].into_iter().map(|id| to_hex(&id.0)).collect();
    assert_eq!(fallen_ids, expected_fallen);

    let targeted_req = SnapshotRequest {
        targets: Some(vec![sym["claim_v1"].short()]),
        expect_run_id: Some("run-034-p1-reg01".into()),
        expect_wal_head: Some(h_post.to_string()),
        ..Default::default()
    };
    let snap_targeted = read_snapshot_from_wal(&dir.wal(), &targeted_req);
    assert_single_slice_invariants(&snap_targeted, &[]);
    let t_recs = snap_targeted["cone_prov"]["records"].as_object().unwrap();
    let t_sups = snap_targeted["cone_prov"]["supersedes"].as_array().unwrap();
    assert_eq!(t_sups.len(), 2, "must include both 1-hop and 2-hop transitive supersedes edges");
    assert!(t_recs.contains_key(&to_hex(&sym["claim_v1"].0)));
    assert!(t_recs.contains_key(&to_hex(&sym["claim_v2"].0)));
    assert!(t_recs.contains_key(&to_hex(&sym["claim_v3"].0)));
    assert_eq!(t_recs[&to_hex(&sym["claim_v2"].0)]["grounded"], json!(true));
    assert_eq!(t_recs[&to_hex(&sym["claim_v3"].0)]["grounded"], json!(false));
    assert!(!t_recs.contains_key(&to_hex(&sym["claim_other_doc"].0)));
}

#[test]
fn reg01b_builder_accepted_supersedes_link_without_relation_record_closes_transitively() {
    let dir = TempWalDir::new("reg01b_links");
    let mut s = AuditState::create_from_docs(&dir.wal(), &AuditOntology::base(), "run-builder-links", Vec::new()).unwrap();
    s.put_document("owner", "d_evol", b"2024 report: limit was 10.\n2025 report: limit updated to 20.\nZeta-330 ceiling finalized at 30.\n").unwrap();
    s.put_document("owner", "d_reason", b"2026 report retracted.\n").unwrap();

    let rep = s.submit_records_id(
        "sub-ev",
        "worker",
        "t_ev",
        &Scope { docs: vec!["d_evol".into()], topic: None, ranges: Vec::new() },
        &[
            json!({"kind": "observe", "local_id": "o1", "doc_id": "d_evol", "exact_quote": "2024 report: limit was 10.", "quote_at": 0}),
            json!({"kind": "observe", "local_id": "o2", "doc_id": "d_evol", "exact_quote": "2025 report: limit updated to 20.", "quote_at": 27}),
            json!({"kind": "observe", "local_id": "o3", "doc_id": "d_evol", "exact_quote": "Zeta-330 ceiling finalized at 30.", "quote_at": 61}),
            json!({"kind": "claim", "local_id": "c1", "text": "Limit 10", "subject": "lim", "stance": "confirmed", "based_on": ["o1"]}),
            json!({"kind": "claim", "local_id": "c2", "text": "Limit 20", "subject": "lim", "stance": "confirmed", "based_on": ["o2"]}),
            json!({"kind": "claim", "local_id": "c3", "text": "Limit 30", "subject": "lim", "stance": "confirmed", "based_on": ["o3"]}),
        ],
    );
    assert!(rep.error.is_none());
    let (o1, o2, o3, c1, c2, c3) = (rep.accepted[0], rep.accepted[1], rep.accepted[2], rep.accepted[3], rep.accepted[4], rep.accepted[5]);

    let l12 = s.add_link("builder", &c2, "supersedes", &c1, &[o1, o2]).unwrap();
    s.decide_link(&l12.id, LinkStatus::Accepted, "owner", &[o1, o2], false).unwrap();
    let l23 = s.add_link("builder", &c3, "supersedes", &c2, &[o2, o3]).unwrap();
    s.decide_link(&l23.id, LinkStatus::Accepted, "owner", &[o2, o3], false).unwrap();

    let snap1 = read_snapshot_from_wal(&dir.wal(), &SnapshotRequest { targets: Some(vec![c1.short()]), ..Default::default() });
    assert_single_slice_invariants(&snap1, &[]);
    assert_eq!(snap1["cone_prov"]["supersedes"].as_array().unwrap().len(), 2);

    s.withdraw_text_at_for("owner", "d_evol", "Zeta-330 ceiling finalized at 30.", 61, "d_reason").unwrap();
    let snap2 = read_snapshot_from_wal(&dir.wal(), &SnapshotRequest { targets: Some(vec![c1.short()]), ..Default::default() });
    assert_single_slice_invariants(&snap2, &["Zeta-330 ceiling finalized at 30."]);
    let sups2 = snap2["cone_prov"]["supersedes"].as_array().unwrap();
    assert_eq!(sups2.len(), 2);
    let e12 = sups2.iter().find(|e| e["id"] == to_hex(&l12.id.0)).unwrap();
    let e23 = sups2.iter().find(|e| e["id"] == to_hex(&l23.id.0)).unwrap();
    assert_eq!(e12["grounded"], json!(true));
    assert_eq!(e12["origin"], "link");
    assert_eq!(e23["grounded"], json!(false));
    assert_eq!(e23["origin"], "link");
    assert_eq!(e23["from_grounded"], json!(false));
    let mut expected_fb = vec![to_hex(&o3.0), to_hex(&c3.0)];
    expected_fb.sort();
    assert_eq!(e23["fallen_by"], json!(expected_fb));
}

#[test]
fn reg01c_builder_first_relation_first_coexisting_origins_and_transitive_closure() {
    // Part A: `builder_first` — builder proposes & owner accepts LinkView on `(c2, supersedes, c1)` with durable bases,
    // then worker submits a `RecordKind::Relation` on the same `(c2, supersedes, c1)` with a fragile basis, plus a 2nd hop
    // `c3 --supersedes--> c2`. When the fragile basis is withdrawn, `Relation` falls while `Accepted` `LinkView` stays usable.
    // BOTH origins MUST be preserved and targeted closure from `c1` MUST reach `c3` transitively across standing edges.
    let dir_bf = TempWalDir::new("reg01c_builder_first");
    let mut s_bf = AuditState::create_from_docs(&dir_bf.wal(), &AuditOntology::base(), "run-builder-first", Vec::new()).unwrap();
    let doc_bf = concat!(
        "Rev-1 base reading is 100.\n",
        "Rev-2 base reading is 200.\n",
        "Rev-3 base reading is 300.\n",
        "Link proposal witness stable.\n",
        "Link owner approval witness.\n",
        "Fragile relation note Bf-771.\n",
    );
    s_bf.put_document("owner", "d_bf", doc_bf.as_bytes()).unwrap();
    s_bf.put_document("owner", "d_why", b"Retract fragile relation note.\n").unwrap();

    let off = |needle: &str| doc_bf.find(needle).unwrap();
    let scope_bf = Scope { docs: vec!["d_bf".into()], topic: None, ranges: Vec::new() };
    let rep = s_bf.submit_records_id(
        "sub-bf-1",
        "worker",
        "t_bf_1",
        &scope_bf,
        &[
            json!({"kind": "observe", "local_id": "o1", "doc_id": "d_bf", "exact_quote": "Rev-1 base reading is 100.", "quote_at": off("Rev-1 base reading is 100.")}),
            json!({"kind": "observe", "local_id": "o2", "doc_id": "d_bf", "exact_quote": "Rev-2 base reading is 200.", "quote_at": off("Rev-2 base reading is 200.")}),
            json!({"kind": "observe", "local_id": "o3", "doc_id": "d_bf", "exact_quote": "Rev-3 base reading is 300.", "quote_at": off("Rev-3 base reading is 300.")}),
            json!({"kind": "observe", "local_id": "o_prop", "doc_id": "d_bf", "exact_quote": "Link proposal witness stable.", "quote_at": off("Link proposal witness stable.")}),
            json!({"kind": "observe", "local_id": "o_acc", "doc_id": "d_bf", "exact_quote": "Link owner approval witness.", "quote_at": off("Link owner approval witness.")}),
            json!({"kind": "observe", "local_id": "o_frag", "doc_id": "d_bf", "exact_quote": "Fragile relation note Bf-771.", "quote_at": off("Fragile relation note Bf-771.")}),
            json!({"kind": "claim", "local_id": "c1", "text": "Reading 100", "subject": "r", "stance": "confirmed", "based_on": ["o1"]}),
            json!({"kind": "claim", "local_id": "c2", "text": "Reading 200", "subject": "r", "stance": "confirmed", "based_on": ["o2"]}),
            json!({"kind": "claim", "local_id": "c3", "text": "Reading 300", "subject": "r", "stance": "confirmed", "based_on": ["o3"]}),
        ],
    );
    assert!(rep.error.is_none(), "{:?}", rep.error);
    let (o2, o3, o_prop, o_acc, o_frag, c1, c2, c3) =
        (rep.accepted[1], rep.accepted[2], rep.accepted[3], rep.accepted[4], rep.accepted[5], rep.accepted[6], rep.accepted[7], rep.accepted[8]);

    // 1. Builder proposes & owner accepts link FIRST
    let l12 = s_bf.add_link("builder", &c2, "supersedes", &c1, &[o_prop]).unwrap();
    s_bf.decide_link(&l12.id, LinkStatus::Accepted, "owner", &[o_acc], false).unwrap();

    // 2. Worker later submits fragile `Relation` on `(c2, supersedes, c1)` AND standing 2nd hop `Relation` `(c3, supersedes, c2)`
    let rep2 = s_bf.submit_records_id(
        "sub-bf-2",
        "worker2",
        "t_bf_2",
        &scope_bf,
        &[
            json!({"kind": "relation", "local_id": "r12_frag", "from": c2.short(), "rel": "supersedes", "to": c1.short(), "based_on": [o_frag.short()]}),
            json!({"kind": "relation", "local_id": "r23_live", "from": c3.short(), "rel": "supersedes", "to": c2.short(), "based_on": [o2.short(), o3.short()]}),
        ],
    );
    assert!(rep2.error.is_none(), "{:?}", rep2.error);
    let (r12_frag, r23_live) = (rep2.accepted[0], rep2.accepted[1]);

    // 3. Withdraw fragile relation basis -> `r12_frag` falls while `l12` and `r23_live` remain usable!
    s_bf.withdraw_text_at_for("owner", "d_bf", "Fragile relation note Bf-771.", off("Fragile relation note Bf-771."), "d_why").unwrap();

    for req in [SnapshotRequest::default(), SnapshotRequest { targets: Some(vec![c1.short()]), ..Default::default() }] {
        let snap_live = read_snapshot_from_live_state(&s_bf, &req, LiveStateProof::JournalBacked);
        let snap_disk = read_snapshot_from_wal(&dir_bf.wal(), &req);
        assert_eq!(snap_live, snap_disk, "live and disk snapshots must match identically on builder_first");
        assert_single_slice_invariants(&snap_disk, &["Fragile relation note Bf-771."]);

        let sups = snap_disk["cone_prov"]["supersedes"].as_array().unwrap();
        assert_eq!(sups.len(), 3, "must preserve fallen Relation r12, standing Accepted Link l12, and 2nd-hop r23: {sups:?}");
        let e_rel = sups.iter().find(|e| e["id"] == to_hex(&r12_frag.0)).expect("r12_frag preserved");
        let e_link = sups.iter().find(|e| e["id"] == to_hex(&l12.id.0)).expect("l12 preserved");
        let e_hop2 = sups.iter().find(|e| e["id"] == to_hex(&r23_live.0)).expect("2nd-hop r23 reached transitively");

        assert_eq!(e_rel["grounded"], json!(false));
        assert!(e_rel.get("origin").is_none());
        assert_eq!(e_link["grounded"], json!(true));
        assert_eq!(e_link["origin"], "link");
        assert_eq!(e_link["based_on"], json!([to_hex(&o_prop.0)]));
        assert_eq!(e_link["acceptance_basis"], json!([to_hex(&o_acc.0)]));
        assert_eq!(e_hop2["grounded"], json!(true));

        let recs = snap_disk["cone_prov"]["records"].as_object().unwrap();
        assert!(recs.contains_key(&to_hex(&c3.0)), "transitive closure from c1 must reach c3");
        assert!(recs.contains_key(&to_hex(&o_prop.0)), "link proposal basis must be in cone");
        assert!(recs.contains_key(&to_hex(&o_acc.0)), "link acceptance_basis must be in cone");
    }

    // Part B: `relation_first` — worker submits standing `Relation` `(c2, supersedes, c1)` first (creating auto `Proposed` link),
    // owner accepts the link with an independent `acceptance_basis` (`o_acc_frag`), plus a 2nd hop `c3 --supersedes--> c2`.
    // Withdrawing `o_acc_frag` kills ONLY the accepted `LinkView` while `Relation` remains grounded & standing!
    let dir_rf = TempWalDir::new("reg01c_relation_first");
    let mut s_rf = AuditState::create_from_docs(&dir_rf.wal(), &AuditOntology::base(), "run-relation-first", Vec::new()).unwrap();
    let doc_rf = concat!(
        "Stage-1 baseline is 10.\n",
        "Stage-2 baseline is 20.\n",
        "Stage-3 baseline is 30.\n",
        "Durable relation basis Rf-1.\n",
        "Retracted owner signoff Qz-992.\n",
    );
    s_rf.put_document("owner", "d_rf", doc_rf.as_bytes()).unwrap();
    s_rf.put_document("owner", "d_why", b"Retract owner approval basis.\n").unwrap();

    let off_rf = |needle: &str| doc_rf.find(needle).unwrap();
    let scope_rf = Scope { docs: vec!["d_rf".into()], topic: None, ranges: Vec::new() };
    let rep_rf = s_rf.submit_records_id(
        "sub-rf-1",
        "worker",
        "t_rf_1",
        &scope_rf,
        &[
            json!({"kind": "observe", "local_id": "o1", "doc_id": "d_rf", "exact_quote": "Stage-1 baseline is 10.", "quote_at": off_rf("Stage-1 baseline is 10.")}),
            json!({"kind": "observe", "local_id": "o2", "doc_id": "d_rf", "exact_quote": "Stage-2 baseline is 20.", "quote_at": off_rf("Stage-2 baseline is 20.")}),
            json!({"kind": "observe", "local_id": "o3", "doc_id": "d_rf", "exact_quote": "Stage-3 baseline is 30.", "quote_at": off_rf("Stage-3 baseline is 30.")}),
            json!({"kind": "observe", "local_id": "o_rel", "doc_id": "d_rf", "exact_quote": "Durable relation basis Rf-1.", "quote_at": off_rf("Durable relation basis Rf-1.")}),
            json!({"kind": "observe", "local_id": "o_acc_frag", "doc_id": "d_rf", "exact_quote": "Retracted owner signoff Qz-992.", "quote_at": off_rf("Retracted owner signoff Qz-992.")}),
            json!({"kind": "claim", "local_id": "c1", "text": "Stage 10", "subject": "st", "stance": "confirmed", "based_on": ["o1"]}),
            json!({"kind": "claim", "local_id": "c2", "text": "Stage 20", "subject": "st", "stance": "confirmed", "based_on": ["o2"]}),
            json!({"kind": "claim", "local_id": "c3", "text": "Stage 30", "subject": "st", "stance": "confirmed", "based_on": ["o3"]}),
            json!({"kind": "relation", "local_id": "r12", "from": "c2", "rel": "supersedes", "to": "c1", "based_on": ["o_rel"]}),
            json!({"kind": "relation", "local_id": "r23", "from": "c3", "rel": "supersedes", "to": "c2", "based_on": ["o2", "o3"]}),
        ],
    );
    assert!(rep_rf.error.is_none(), "{:?}", rep_rf.error);
    let (o_rel, o_acc_frag, c1, c2, c3, r12, r23) =
        (rep_rf.accepted[3], rep_rf.accepted[4], rep_rf.accepted[5], rep_rf.accepted[6], rep_rf.accepted[7], rep_rf.accepted[8], rep_rf.accepted[9]);

    let auto_l12 = s_rf.links().into_iter().find(|l| l.from == c2 && l.to == c1 && l.rel == "supersedes").expect("auto link for r12");
    s_rf.decide_link(&auto_l12.id, LinkStatus::Accepted, "owner", &[o_acc_frag], false).unwrap();

    // Withdraw ONLY `o_acc_frag` -> `r12` stays standing, `auto_l12` falls with `fallen_by: [o_acc_frag]`!
    s_rf.withdraw_text_at_for("owner", "d_rf", "Retracted owner signoff Qz-992.", off_rf("Retracted owner signoff Qz-992."), "d_why").unwrap();

    for req in [SnapshotRequest::default(), SnapshotRequest { targets: Some(vec![c1.short()]), ..Default::default() }] {
        let snap_live = read_snapshot_from_live_state(&s_rf, &req, LiveStateProof::JournalBacked);
        let snap_disk = read_snapshot_from_wal(&dir_rf.wal(), &req);
        assert_eq!(snap_live, snap_disk, "live and disk snapshots must match identically on relation_first");
        assert_single_slice_invariants(&snap_disk, &["Retracted owner signoff Qz-992."]);

        let sups = snap_disk["cone_prov"]["supersedes"].as_array().unwrap();
        assert_eq!(sups.len(), 3, "must preserve standing Relation r12, fallen Accepted Link auto_l12, and 2nd-hop r23");
        let e_rel = sups.iter().find(|e| e["id"] == to_hex(&r12.0)).expect("r12 preserved");
        let e_link = sups.iter().find(|e| e["id"] == to_hex(&auto_l12.id.0)).expect("auto_l12 preserved");
        let e_hop2 = sups.iter().find(|e| e["id"] == to_hex(&r23.0)).expect("2nd-hop r23 reached transitively");

        assert_eq!(e_rel["grounded"], json!(true));
        assert_eq!(e_link["grounded"], json!(false));
        assert_eq!(e_link["origin"], "link");
        assert_eq!(e_link["based_on"], json!([to_hex(&o_rel.0)]));
        assert_eq!(e_link["acceptance_basis"], json!([to_hex(&o_acc_frag.0)]));
        assert_eq!(e_link["fallen_by"], json!([to_hex(&o_acc_frag.0)]));
        assert_eq!(e_hop2["grounded"], json!(true));

        let fallen_entry = snap_disk["fallen"].as_array().unwrap().iter().find(|f| f["id"] == to_hex(&auto_l12.id.0)).expect("fallen link in top-level fallen");
        assert_eq!(fallen_entry["kind"], "link");
        assert_eq!(fallen_entry["fallen_by"], json!([to_hex(&o_acc_frag.0)]));
        assert_eq!(fallen_entry["gone"].as_array().unwrap().len(), 1);
        assert_eq!(fallen_entry["gone"][0]["id"], to_hex(&o_acc_frag.0));

        let recs = snap_disk["cone_prov"]["records"].as_object().unwrap();
        assert!(recs.contains_key(&to_hex(&c3.0)), "transitive closure from c1 must reach c3");
        assert!(recs.contains_key(&to_hex(&o_acc_frag.0)), "fallen acceptance_basis record must be in cone");
        assert_eq!(recs[&to_hex(&o_acc_frag.0)]["quote_redacted"], json!(true));
    }
}

#[test]
fn reg01d_accepted_link_acceptance_basis_projection_closure_and_fallen_by() {
    // Independent claim-level `acceptance_basis` (`c_acc` resting on `o_acc_leaf`) distinct from proposal `based_on` (`o_prop`).
    // Verifies:
    // 1. Separate `based_on` vs `acceptance_basis` fields on the `supersedes` edge;
    // 2. Targeted cone on `c_old` pulls in BOTH `o_prop` AND transitive `acceptance_basis` (`c_acc` + `o_acc_leaf`);
    // 3. Withdrawing `o_acc_leaf` alone causes the accepted link to lose usability while both endpoints (`c_old`, `c_new`)
    //    and proposal basis (`o_prop`) stay grounded, with `fallen_by == [c_acc]` on both the edge and top-level `fallen`
    //    and `gone` naming `o_acc_leaf` with full redaction.
    let dir = TempWalDir::new("reg01d_acc_basis");
    let mut s = AuditState::create_from_docs(&dir.wal(), &AuditOntology::base(), "run-acc-basis", Vec::new()).unwrap();
    let doc = concat!("Baseline spec A is 11.\n", "Updated spec B is 22.\n", "Builder link proposal memo.\n", "Board stamp Acc-4041 verified.\n",);
    s.put_document("owner", "d_acc", doc.as_bytes()).unwrap();
    s.put_document("owner", "d_why", b"Governance signoff revoked.\n").unwrap();
    let off = |n: &str| doc.find(n).unwrap();

    let rep = s.submit_records_id(
        "sub-acc",
        "worker",
        "t_acc",
        &Scope { docs: vec!["d_acc".into()], topic: None, ranges: Vec::new() },
        &[
            json!({"kind": "observe", "local_id": "o_old", "doc_id": "d_acc", "exact_quote": "Baseline spec A is 11.", "quote_at": off("Baseline spec A is 11.")}),
            json!({"kind": "observe", "local_id": "o_new", "doc_id": "d_acc", "exact_quote": "Updated spec B is 22.", "quote_at": off("Updated spec B is 22.")}),
            json!({"kind": "observe", "local_id": "o_prop", "doc_id": "d_acc", "exact_quote": "Builder link proposal memo.", "quote_at": off("Builder link proposal memo.")}),
            json!({"kind": "observe", "local_id": "o_acc_leaf", "doc_id": "d_acc", "exact_quote": "Board stamp Acc-4041 verified.", "quote_at": off("Board stamp Acc-4041 verified.")}),
            json!({"kind": "claim", "local_id": "c_old", "text": "Spec 11", "subject": "spec", "stance": "confirmed", "based_on": ["o_old"]}),
            json!({"kind": "claim", "local_id": "c_new", "text": "Spec 22", "subject": "spec", "stance": "confirmed", "based_on": ["o_new"]}),
            json!({"kind": "claim", "local_id": "c_acc", "text": "Governance authorizes supersession", "subject": "gov", "stance": "confirmed", "based_on": ["o_acc_leaf"]}),
        ],
    );
    assert!(rep.error.is_none(), "{:?}", rep.error);
    let (o_prop, o_acc_leaf, c_old, c_new, c_acc) = (rep.accepted[2], rep.accepted[3], rep.accepted[4], rep.accepted[5], rep.accepted[6]);

    let link = s.add_link("builder", &c_new, "supersedes", &c_old, &[o_prop]).unwrap();
    s.decide_link(&link.id, LinkStatus::Accepted, "owner", &[c_acc], false).unwrap();

    // Before withdrawal: targeted snapshot on `c_old` must pull in `c_acc` AND `o_acc_leaf`!
    let target_req = SnapshotRequest { targets: Some(vec![c_old.short()]), ..Default::default() };
    let snap_pre = read_snapshot_from_wal(&dir.wal(), &target_req);
    assert_eq!(snap_pre, read_snapshot_from_live_state(&s, &target_req, LiveStateProof::JournalBacked));
    assert_single_slice_invariants(&snap_pre, &[]);
    let recs_pre = snap_pre["cone_prov"]["records"].as_object().unwrap();
    assert!(recs_pre.contains_key(&to_hex(&o_prop.0)));
    assert!(recs_pre.contains_key(&to_hex(&c_acc.0)));
    assert!(recs_pre.contains_key(&to_hex(&o_acc_leaf.0)));
    let edge_pre = &snap_pre["cone_prov"]["supersedes"].as_array().unwrap()[0];
    assert_eq!(edge_pre["id"], to_hex(&link.id.0));
    assert_eq!(edge_pre["origin"], "link");
    assert_eq!(edge_pre["based_on"], json!([to_hex(&o_prop.0)]));
    assert_eq!(edge_pre["acceptance_basis"], json!([to_hex(&c_acc.0)]));
    assert_eq!(edge_pre["grounded"], json!(true));
    assert!(edge_pre.get("fallen_by").is_none());

    // After withdrawing `o_acc_leaf`: link falls SOLELY via `acceptance_basis` (`c_acc`)!
    s.withdraw_text_at_for("owner", "d_acc", "Board stamp Acc-4041 verified.", off("Board stamp Acc-4041 verified."), "d_why").unwrap();
    let snap_post = read_snapshot_from_wal(&dir.wal(), &target_req);
    assert_eq!(snap_post, read_snapshot_from_live_state(&s, &target_req, LiveStateProof::JournalBacked));
    assert_single_slice_invariants(&snap_post, &["Board stamp Acc-4041 verified."]);

    let edge_post = &snap_post["cone_prov"]["supersedes"].as_array().unwrap()[0];
    assert_eq!(edge_post["grounded"], json!(false));
    assert_eq!(edge_post["from_grounded"], json!(true));
    assert_eq!(edge_post["to_grounded"], json!(true));
    assert_eq!(edge_post["based_on"], json!([to_hex(&o_prop.0)]));
    assert_eq!(edge_post["acceptance_basis"], json!([to_hex(&c_acc.0)]));
    assert_eq!(edge_post["fallen_by"], json!([to_hex(&c_acc.0)]));

    let fallen_link = snap_post["fallen"].as_array().unwrap().iter().find(|f| f["id"] == to_hex(&link.id.0)).expect("fallen link row");
    assert_eq!(fallen_link["kind"], "link");
    assert_eq!(fallen_link["fallen_by"], json!([to_hex(&c_acc.0)]));
    assert_eq!(fallen_link["gone"].as_array().unwrap().len(), 1);
    assert_eq!(fallen_link["gone"][0]["id"], to_hex(&o_acc_leaf.0));
    assert_eq!(fallen_link["gone"][0]["reason_source_id"], "d_why");
}

#[test]
fn reg02_fail_closed_guards_zero_actionable_payload() {
    let dir = TempWalDir::new("reg02");
    let (state, sym) = seed_two_slice_fixture(&dir.wal());
    let head_hex = to_hex(&state.wal_head().unwrap());
    let mutex_state = Mutex::new(state);

    let mut wrong_head = head_hex[..63].to_string();
    wrong_head.push(if head_hex.ends_with('0') { '1' } else { '0' });
    let req_head = SnapshotRequest { expect_wal_head: Some(wrong_head), ..Default::default() };
    assert_pure_fail_closed_error(&read_snapshot_from_wal(&dir.wal(), &req_head), "HEAD_MISMATCH");
    assert_pure_fail_closed_error(&read_snapshot_under_mutex(&mutex_state, &req_head, LiveStateProof::JournalBacked), "HEAD_MISMATCH");

    let req_run = SnapshotRequest { expect_run_id: Some("wrong-run-id".into()), ..Default::default() };
    assert_pure_fail_closed_error(&read_snapshot_from_wal(&dir.wal(), &req_run), "RUN_ID_MISMATCH");

    let id_a = RecordId(from_hex("778899aabbccddeeff00112233445566778899aabbccddeeff00112233440001").unwrap());
    let id_b = RecordId(from_hex("778899aabbccddeeff00112233445566778899aabbccddeeff00112233440002").unwrap());
    let ambig = resolve_target_tokens(&["@778899aabbccddee".to_string()], &[id_a, id_b]);
    assert_eq!(ambig.unwrap_err().0, "AMBIGUOUS_RECORD_PREFIX");

    for bad_tok in [
        vec![],
        vec!["".to_string()],
        vec![format!("@{}", sym["claim_v1"].short())],
        vec!["@0123456789abcde".to_string()],
        vec![to_hex(&sym["claim_v1"].0).to_uppercase()],
        vec!["not-a-hex-id".to_string()],
    ] {
        let r = read_snapshot_from_wal(&dir.wal(), &SnapshotRequest { targets: Some(bad_tok), ..Default::default() });
        assert_pure_fail_closed_error(&r, "BAD_TARGET_IDENTIFIER");
    }

    for unknown_tok in ["ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_string(), "@ffffffffffffffff".to_string()] {
        let r = read_snapshot_from_wal(&dir.wal(), &SnapshotRequest { targets: Some(vec![unknown_tok]), ..Default::default() });
        assert_pure_fail_closed_error(&r, "UNKNOWN_TARGET_RECORD");
    }

    let baseline = read_snapshot_from_wal(&dir.wal(), &SnapshotRequest::default());
    let exact_records = baseline["cone_prov"]["records"].as_object().unwrap().len();
    let exact_bytes = serde_json::to_vec(&baseline).unwrap().len();

    let ok_exact =
        read_snapshot_from_wal(&dir.wal(), &SnapshotRequest { max_records: Some(exact_records), max_bytes: Some(exact_bytes), ..Default::default() });
    assert_eq!(ok_exact["complete"], json!(true));

    assert_pure_fail_closed_error(
        &read_snapshot_from_wal(&dir.wal(), &SnapshotRequest { max_records: Some(exact_records - 1), ..Default::default() }),
        "SNAPSHOT_LIMIT_EXCEEDED",
    );
    assert_pure_fail_closed_error(
        &read_snapshot_from_wal(&dir.wal(), &SnapshotRequest { max_bytes: Some(exact_bytes - 1), ..Default::default() }),
        "SNAPSHOT_LIMIT_EXCEEDED",
    );

    let unjournaled = AuditState::new(&AuditOntology::base(), &[]).unwrap();
    assert_pure_fail_closed_error(
        &read_snapshot_from_live_state(&unjournaled, &SnapshotRequest::default(), LiveStateProof::JournalBacked),
        "UNVERIFIED_UNJOURNALED_STATE",
    );

    drop(mutex_state);
    let torn_wal = dir.0.join("torn.wal");
    std::fs::copy(dir.wal(), &torn_wal).unwrap();
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().append(true).open(&torn_wal).unwrap();
        f.write_all(b"{\"header\":{\"broken_tail_without_lf\"").unwrap();
    }
    assert_pure_fail_closed_error(&read_snapshot_from_wal(&torn_wal, &SnapshotRequest::default()), "TORN_WAL_TAIL");

    let corrupt_wal = dir.0.join("corrupt.wal");
    let mut raw = std::fs::read(dir.wal()).unwrap();
    let pos = raw.windows(8).position(|w| w == b"run-034-").unwrap();
    raw[pos + 4] ^= 0x01;
    std::fs::write(&corrupt_wal, &raw).unwrap();
    assert_pure_fail_closed_error(&read_snapshot_from_wal(&corrupt_wal, &SnapshotRequest::default()), "WAL_VERIFICATION_FAILED");
}

#[test]
fn reg02b_boundary_zero_usize_max_order_symmetry_and_coexisting_link_relation() {
    // 1. Boundary inputs: genesis-only WAL (0 records, entry_count == 1), max_records = 0 / usize::MAX, max_bytes = 0 / usize::MAX.
    let dir0 = TempWalDir::new("reg02b_empty");
    let _s0 = AuditState::create_from_docs(&dir0.wal(), &AuditOntology::base(), "run-empty-034", Vec::new()).unwrap();

    let snap_zero_ok = read_snapshot_from_wal(&dir0.wal(), &SnapshotRequest { max_records: Some(0), max_bytes: Some(usize::MAX), ..Default::default() });
    assert_single_slice_invariants(&snap_zero_ok, &[]);
    assert_eq!(snap_zero_ok["entry_count"], json!(1));
    assert_eq!(snap_zero_ok["active_claims"], json!([]));
    assert_eq!(snap_zero_ok["weakened"], json!([]));
    assert_eq!(snap_zero_ok["fallen"], json!([]));
    assert_eq!(snap_zero_ok["cone_prov"]["records"], json!({}));
    assert_eq!(snap_zero_ok["cone_prov"]["supersedes"], json!([]));

    let snap_zero_bytes_err = read_snapshot_from_wal(&dir0.wal(), &SnapshotRequest { max_records: Some(usize::MAX), max_bytes: Some(0), ..Default::default() });
    assert_pure_fail_closed_error(&snap_zero_bytes_err, "SNAPSHOT_LIMIT_EXCEEDED");

    // 2. Coexisting fallen and standing `RecordKind::Relation` records on the same `(c_new, c_old)` pair
    //    PLUS accepted auto-created `LinkView` with an explicit owner decision & `acceptance_basis`:
    //    Under Phase 1b Item 1, because `auto_link` has an explicit owner decision and `acceptance_basis`,
    //    ALL THREE origins (`r_frag`, `r_strong`, and `auto_link`) are preserved distinctly!
    let dir_co = TempWalDir::new("reg02b_coexist");
    let mut sc = AuditState::create_from_docs(&dir_co.wal(), &AuditOntology::base(), "run-coexist", Vec::new()).unwrap();
    sc.put_document("owner", "d_co", b"Old spec limit is 5.\nNew spec limit is 9.\nFragile note alpha-991.\n").unwrap();
    sc.put_document("owner", "d_why", b"Retract fragile note.\n").unwrap();
    let rep_c = sc.submit_records_id(
        "sub-co",
        "worker",
        "t_co",
        &Scope { docs: vec!["d_co".into()], topic: None, ranges: Vec::new() },
        &[
            json!({"kind": "observe", "local_id": "o_old", "doc_id": "d_co", "exact_quote": "Old spec limit is 5.", "quote_at": 0}),
            json!({"kind": "observe", "local_id": "o_new", "doc_id": "d_co", "exact_quote": "New spec limit is 9.", "quote_at": 21}),
            json!({"kind": "observe", "local_id": "o_frag", "doc_id": "d_co", "exact_quote": "Fragile note alpha-991.", "quote_at": 42}),
            json!({"kind": "claim", "local_id": "c_old", "text": "Limit 5", "subject": "l", "stance": "confirmed", "based_on": ["o_old"]}),
            json!({"kind": "claim", "local_id": "c_new", "text": "Limit 9", "subject": "l", "stance": "confirmed", "based_on": ["o_new"]}),
            json!({"kind": "relation", "local_id": "r_frag", "from": "c_new", "rel": "supersedes", "to": "c_old", "based_on": ["o_frag"]}),
        ],
    );
    assert!(rep_c.error.is_none());
    let (o_old, o_new, o_frag, c_old, c_new, r_frag) =
        (rep_c.accepted[0], rep_c.accepted[1], rep_c.accepted[2], rep_c.accepted[3], rep_c.accepted[4], rep_c.accepted[5]);
    let rep_c2 = sc.submit_records_id(
        "sub-co-2",
        "worker2",
        "t_co2",
        &Scope { docs: vec!["d_co".into()], topic: None, ranges: Vec::new() },
        &[json!({
            "kind": "relation",
            "local_id": "r_strong",
            "from": c_new.short(),
            "rel": "supersedes",
            "to": c_old.short(),
            "based_on": [o_old.short(), o_new.short()]
        })],
    );
    assert!(rep_c2.error.is_none(), "{:?}", rep_c2.error);
    let r_strong = rep_c2.accepted[0];

    let auto_link = sc.links().into_iter().find(|l| l.from == c_new && l.to == c_old).expect("auto link");
    sc.decide_link(&auto_link.id, LinkStatus::Accepted, "owner", &[o_old, o_new], false).unwrap();
    sc.withdraw_text_at_for("owner", "d_co", "Fragile note alpha-991.", 42, "d_why").unwrap();

    let snap_co = read_snapshot_from_wal(&dir_co.wal(), &SnapshotRequest { targets: Some(vec![c_old.short()]), ..Default::default() });
    assert_single_slice_invariants(&snap_co, &["Fragile note alpha-991."]);
    let sups_co = snap_co["cone_prov"]["supersedes"].as_array().unwrap();
    assert_eq!(sups_co.len(), 3, "both distinct Relation records AND explicitly decided Accepted LinkView are preserved");
    let frag_edge = sups_co.iter().find(|e| e["id"] == to_hex(&r_frag.0)).expect("fallen relation edge");
    let strong_edge = sups_co.iter().find(|e| e["id"] == to_hex(&r_strong.0)).expect("standing relation edge");
    let link_edge = sups_co.iter().find(|e| e["id"] == to_hex(&auto_link.id.0)).expect("decided link edge");
    assert_eq!(frag_edge["grounded"], json!(false));
    assert_eq!(strong_edge["grounded"], json!(true));
    assert_eq!(link_edge["origin"], "link");
    assert_eq!(link_edge["grounded"], json!(false));
    assert_eq!(link_edge["acceptance_basis"], json!([to_hex(&o_old.0), to_hex(&o_new.0)]));
    assert_eq!(link_edge["fallen_by"], json!([to_hex(&o_frag.0)]));

    // 3. Order / queue symmetry: submitting two independent document/claim branches in A->B vs B->A order
    //    yields identical sorted `active_claims`, `weakened`, `fallen`, and `cone_prov.records` maps.
    let dir_ab = TempWalDir::new("reg02b_ab");
    let dir_ba = TempWalDir::new("reg02b_ba");
    for (wal_p, reverse) in [(&dir_ab.wal(), false), (&dir_ba.wal(), true)] {
        let mut st = AuditState::create_from_docs(wal_p, &AuditOntology::base(), "run-sym", Vec::new()).unwrap();
        let docs = [("doc_a", &b"Quote A holds.\n"[..]), ("doc_b", &b"Quote B holds.\n"[..])];
        let ordered_docs: Vec<_> = if reverse { docs.into_iter().rev().collect() } else { docs.into_iter().collect() };
        for (did, bytes) in ordered_docs {
            st.put_document("owner", did, bytes).unwrap();
        }
        let branch_a = [
            json!({"kind": "observe", "local_id": "oa", "doc_id": "doc_a", "exact_quote": "Quote A holds.", "quote_at": 0}),
            json!({"kind": "claim", "local_id": "ca", "text": "Claim A", "subject": "a", "stance": "confirmed", "based_on": ["oa"]}),
        ];
        let branch_b = [
            json!({"kind": "observe", "local_id": "ob", "doc_id": "doc_b", "exact_quote": "Quote B holds.", "quote_at": 0}),
            json!({"kind": "claim", "local_id": "cb", "text": "Claim B", "subject": "b", "stance": "confirmed", "based_on": ["ob"]}),
        ];
        let scope = Scope { docs: vec!["doc_a".into(), "doc_b".into()], topic: None, ranges: Vec::new() };
        if !reverse {
            assert!(st.submit_records_id("s1", "w1", "t1", &scope, &branch_a).error.is_none());
            assert!(st.submit_records_id("s2", "w1", "t2", &scope, &branch_b).error.is_none());
        } else {
            assert!(st.submit_records_id("s2", "w1", "t2", &scope, &branch_b).error.is_none());
            assert!(st.submit_records_id("s1", "w1", "t1", &scope, &branch_a).error.is_none());
        }
    }
    let snap_ab = read_snapshot_from_wal(&dir_ab.wal(), &SnapshotRequest::default());
    let snap_ba = read_snapshot_from_wal(&dir_ba.wal(), &SnapshotRequest::default());
    assert_eq!(snap_ab["active_claims"], snap_ba["active_claims"]);
    assert_eq!(snap_ab["weakened"], snap_ba["weakened"]);
    assert_eq!(snap_ab["fallen"], snap_ba["fallen"]);
    assert_eq!(snap_ab["cone_prov"]["records"], snap_ba["cone_prov"]["records"]);
}

#[test]
fn reg03_unconditional_withdrawn_redaction_across_all_causes_and_coincidence() {
    let dir = TempWalDir::new("reg03_causes");
    let mut s = AuditState::create_from_docs(&dir.wal(), &AuditOntology::base(), "run-reg03", Vec::new()).unwrap();

    let m_whole = "WHOLE_WITHDRAW_ALPHA_884411_MARKER";
    let m_at = "OCCURRENCE_WITHDRAW_BETA_773322_MARKER";
    let m_rev = "RECORD_REVOKE_GAMMA_662233_MARKER";
    let m_ver = "VERSION_REPLACED_DELTA_551144_MARKER";

    s.put_document("owner", "d_whole", format!("Line: {m_whole}\n").as_bytes()).unwrap();
    s.put_document("owner", "d_at", format!("Line: {m_at}\n").as_bytes()).unwrap();
    s.put_document("owner", "d_rev", format!("Line: {m_rev}\n").as_bytes()).unwrap();
    s.put_document("owner", "d_ver", format!("Line: {m_ver}\n").as_bytes()).unwrap();
    s.put_document("owner", "d_reason", b"Audit retraction notice R-99.\n").unwrap();

    let scope = Scope { docs: vec!["d_whole".into(), "d_at".into(), "d_rev".into(), "d_ver".into()], topic: None, ranges: Vec::new() };
    let rep = s.submit_records_id(
        "sub-1",
        "worker",
        "t1",
        &scope,
        &[
            json!({"kind": "observe", "local_id": "o_whole", "doc_id": "d_whole", "exact_quote": m_whole, "quote_at": 6}),
            json!({"kind": "observe", "local_id": "o_at", "doc_id": "d_at", "exact_quote": m_at, "quote_at": 6}),
            json!({"kind": "observe", "local_id": "o_rev", "doc_id": "d_rev", "exact_quote": m_rev, "quote_at": 6}),
            json!({"kind": "observe", "local_id": "o_ver", "doc_id": "d_ver", "exact_quote": m_ver, "quote_at": 6}),
            json!({"kind": "claim", "local_id": "c_whole", "text": "Derived summary A", "subject": "a", "stance": "confirmed", "based_on": ["o_whole"]}),
            json!({"kind": "claim", "local_id": "c_ver", "text": "Derived summary D", "subject": "d", "stance": "confirmed", "based_on": ["o_ver"]}),
        ],
    );
    assert!(rep.error.is_none(), "{:?}", rep.error);
    let (id_whole, id_at, id_rev, id_ver) = (rep.accepted[0], rep.accepted[1], rep.accepted[2], rep.accepted[3]);

    s.withdraw_text_for("owner", "d_whole", m_whole, "d_reason").unwrap();
    s.withdraw_text_at_for("owner", "d_at", m_at, 6, "d_reason").unwrap();
    s.revoke_observation_for("owner", &id_rev, "d_reason").unwrap();
    s.put_document("owner", "d_ver", b"Replaced clean v2 text without old clause.\n").unwrap();

    let snap = read_snapshot_from_wal(&dir.wal(), &SnapshotRequest::default());
    assert_single_slice_invariants(&snap, &[m_whole, m_at, m_rev, m_ver]);

    let recs = snap["cone_prov"]["records"].as_object().unwrap();
    for (rid, exp_doc, exp_cause, exp_reason) in [
        (id_whole, "d_whole", "withdrawn", json!("d_reason")),
        (id_at, "d_at", "withdrawn", json!("d_reason")),
        (id_rev, "d_rev", "withdrawn", json!("d_reason")),
        (id_ver, "d_ver", "version_replaced", Value::Null),
    ] {
        let obj = &recs[&to_hex(&rid.0)];
        assert_eq!(obj["grounded"], json!(false));
        assert_eq!(obj["quote_redacted"], json!(true));
        assert!(obj.get("quote").is_none());
        assert_eq!(obj["doc_id"], exp_doc);
        assert_eq!(obj["quote_binding"]["cause"], exp_cause);
        assert_eq!(obj["quote_binding"]["reason_source_id"], exp_reason);
    }

    let dir2 = TempWalDir::new("reg03_coinc");
    let mut s2 = AuditState::create_from_docs(&dir2.wal(), &AuditOntology::base(), "run-coinc", Vec::new()).unwrap();
    let shared_phrase = "Shared calibration constant kappa-901 equals 42.0 units.";
    let d1_txt = format!("First: {shared_phrase}\nSecond: {shared_phrase}\n");
    let off1 = d1_txt.find(shared_phrase).unwrap();
    let off2 = d1_txt.rfind(shared_phrase).unwrap();
    assert_ne!(off1, off2);
    let d2_txt = format!("Other document Annex: {shared_phrase}\n");
    let off_d2 = d2_txt.find(shared_phrase).unwrap();

    s2.put_document("owner", "doc_primary", d1_txt.as_bytes()).unwrap();
    s2.put_document("owner", "doc_coincidence", d2_txt.as_bytes()).unwrap();
    s2.put_document("owner", "doc_reason", b"Withdraw first occurrence only.\n").unwrap();

    let rep2 = s2.submit_records_id(
        "sub-c",
        "worker",
        "tc",
        &Scope { docs: vec!["doc_primary".into(), "doc_coincidence".into()], topic: None, ranges: Vec::new() },
        &[
            json!({"kind": "observe", "local_id": "o_p1", "doc_id": "doc_primary", "exact_quote": shared_phrase, "quote_at": off1}),
            json!({"kind": "observe", "local_id": "o_p2", "doc_id": "doc_primary", "exact_quote": shared_phrase, "quote_at": off2}),
            json!({"kind": "observe", "local_id": "o_other", "doc_id": "doc_coincidence", "exact_quote": shared_phrase, "quote_at": off_d2}),
        ],
    );
    assert!(rep2.error.is_none());
    let (o_p1, o_p2, o_other) = (rep2.accepted[0], rep2.accepted[1], rep2.accepted[2]);
    s2.withdraw_text_at_for("owner", "doc_primary", shared_phrase, off1, "doc_reason").unwrap();

    let snap2 = read_snapshot_from_wal(&dir2.wal(), &SnapshotRequest::default());
    assert_single_slice_invariants(&snap2, &[]);
    let recs2 = snap2["cone_prov"]["records"].as_object().unwrap();

    let r_p1 = &recs2[&to_hex(&o_p1.0)];
    assert_eq!(r_p1["grounded"], json!(false));
    assert!(r_p1.get("quote").is_none());
    assert!(!serde_json::to_string(r_p1).unwrap().contains("kappa-901"));

    assert_eq!(recs2[&to_hex(&o_p2.0)]["grounded"], json!(true));
    assert_eq!(recs2[&to_hex(&o_p2.0)]["quote"], shared_phrase);
    assert_eq!(recs2[&to_hex(&o_other.0)]["grounded"], json!(true));
    assert_eq!(recs2[&to_hex(&o_other.0)]["quote"], shared_phrase);
}

#[test]
fn reg03b_genesis1_exact_span_overlap_masking_and_modern_rules_controls() {
    // Part A: Genuine historical `r2r-audit-genesis/1` (`!withdrawal_closes_bytes`) copied from shipped test fixture
    // `tests/data/unattested_3592a94.wal` into a temp directory.
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("data").join("unattested_3592a94.wal");
    assert!(fixture.exists(), "shipped historical r2r-audit-genesis/1 WAL fixture must exist");
    let dir_g1 = TempWalDir::new("reg03b_genesis1");
    std::fs::copy(&fixture, dir_g1.wal()).unwrap();

    let mut s_g1 = AuditState::open(&dir_g1.wal()).unwrap();
    assert!(s_g1.is_exact_span_genesis(), "fixture must be historical r2r-audit-genesis/1");
    assert_eq!(s_g1.rules_version(), "r2r-audit-rules/3");

    let narrow_tok = "G1_SPAN_TOKEN_7392AB.";
    let wide_quote = format!("Prefix {narrow_tok} Omega.");
    let disjoint_line = "Later: G1_SPAN_TOKEN_7392CD. Delta.";
    let doc_g1 = format!("{wide_quote}\n{disjoint_line}\n");
    let doc_other = format!("Other doc exact copy: {narrow_tok}\n");

    s_g1.put_document("owner", "doc_g1", doc_g1.as_bytes()).unwrap();
    s_g1.put_document("owner", "doc_g1_other", doc_other.as_bytes()).unwrap();

    let scope_g1 = Scope { docs: vec!["doc_g1".into(), "doc_g1_other".into()], topic: None, ranges: Vec::new() };
    let rep = s_g1.submit_records_id(
        "sub-g1",
        "worker",
        "t_g1",
        &scope_g1,
        &[
            json!({"kind": "observe", "local_id": "o_narrow", "doc_id": "doc_g1", "exact_quote": narrow_tok}),
            json!({"kind": "observe", "local_id": "o_wide", "doc_id": "doc_g1", "exact_quote": wide_quote}),
            json!({"kind": "observe", "local_id": "o_disjoint", "doc_id": "doc_g1", "exact_quote": disjoint_line}),
            json!({"kind": "observe", "local_id": "o_other_doc", "doc_id": "doc_g1_other", "exact_quote": narrow_tok}),
        ],
    );
    assert!(rep.error.is_none(), "{:?}", rep.error);
    let (o_narrow, o_wide, o_disjoint, o_other_doc) = (rep.accepted[0], rep.accepted[1], rep.accepted[2], rep.accepted[3]);

    // Under `r2r-audit-genesis/1`, `revoke_observation` revokes ONLY the exact span `[7, 28)` and leaves `o_wide` grounded!
    assert_eq!(s_g1.revoke_observation("owner", &o_narrow).unwrap(), 0);
    assert!(!s_g1.is_grounded(&o_narrow));
    assert!(s_g1.is_grounded(&o_wide), "r2r-audit-genesis/1 keeps overlapping wide observe grounded");

    // Both live and WAL replay paths must emit identical JSON with `[withheld]` masking on `o_wide` ONLY.
    let snap_live = read_snapshot_from_live_state(&s_g1, &SnapshotRequest::default(), LiveStateProof::JournalBacked);
    let snap_disk = read_snapshot_from_wal(&dir_g1.wal(), &SnapshotRequest::default());
    assert_eq!(snap_live, snap_disk, "live and WAL snapshot paths must apply genesis/1 masking identically");
    assert_single_slice_invariants(&snap_disk, &[]);

    let recs = snap_disk["cone_prov"]["records"].as_object().unwrap();
    let r_narrow = &recs[&to_hex(&o_narrow.0)];
    let r_wide = &recs[&to_hex(&o_wide.0)];
    let r_disjoint = &recs[&to_hex(&o_disjoint.0)];
    let r_other = &recs[&to_hex(&o_other_doc.0)];

    assert_eq!(r_narrow["grounded"], json!(false));
    assert_eq!(r_narrow["quote_redacted"], json!(true));
    assert!(r_narrow.get("quote").is_none());

    assert_eq!(r_wide["grounded"], json!(true), "wide record keeps grounded=true under genesis/1");
    assert_eq!(r_wide["quote_redacted"], json!(false));
    assert_eq!(r_wide["quote"], "Prefix [withheld] Omega.");
    assert_eq!(r_wide["withheld"], json!([[7, 28]]));
    let wide_serialized = serde_json::to_string(r_wide).unwrap();
    for i in 0..=(narrow_tok.len() - 10) {
        assert!(!wide_serialized.contains(&narrow_tok[i..i + 10]), "masked wide observe leaked 10-byte substring of revoked span");
    }

    // Independent disjoint occurrence in SAME document and exact-text copy in OTHER document remain unmasked!
    assert_eq!(r_disjoint["grounded"], json!(true));
    assert_eq!(r_disjoint["quote"], disjoint_line);
    assert!(r_disjoint.get("withheld").is_none());

    assert_eq!(r_other["grounded"], json!(true));
    assert_eq!(r_other["quote"], narrow_tok);
    assert!(r_other.get("withheld").is_none());

    // Version isolation on `r2r-audit-genesis/1`: a new version of `doc_g1` containing the same text at the same offset
    // MUST NOT be masked by the revoked span from version 1!
    let doc_g1_v2 = format!("Prefix {narrow_tok} Version2.\n");
    s_g1.put_document("owner", "doc_g1", doc_g1_v2.as_bytes()).unwrap();
    let rep_v2 = s_g1.submit_records_id(
        "sub-g1-v2",
        "worker",
        "t_g1_v2",
        &Scope { docs: vec!["doc_g1".into()], topic: None, ranges: Vec::new() },
        &[json!({"kind": "observe", "local_id": "o_v2", "doc_id": "doc_g1", "exact_quote": narrow_tok})],
    );
    assert!(rep_v2.error.is_none(), "{:?}", rep_v2.error);
    let o_v2 = rep_v2.accepted[0];
    let snap_v2 = read_snapshot_from_wal(&dir_g1.wal(), &SnapshotRequest::default());
    assert_eq!(snap_v2, read_snapshot_from_live_state(&s_g1, &SnapshotRequest::default(), LiveStateProof::JournalBacked));
    let r_v2 = &snap_v2["cone_prov"]["records"][&to_hex(&o_v2.0)];
    assert_eq!(r_v2["grounded"], json!(true));
    assert_eq!(r_v2["quote"], narrow_tok);
    assert!(r_v2.get("withheld").is_none(), "gone span from doc v1 must not mask standing observe on doc v2");

    // Part B: Modern controls on fresh `r2r-audit-rules/3`, `r2r-audit-rules/4`, and `r2r-audit-rules/5` (`r2r-audit-genesis/3`).
    // All three have `withdrawal_closes_bytes == true` (`!is_exact_span_genesis()`): revoking the narrow span closes
    // overlapping bytes in the kernel so the wide observe becomes `grounded: false` + `quote_redacted: true` (omitting `quote`),
    // while disjoint same-doc and other-doc quotes remain standing and unmasked.
    for rv in ["r2r-audit-rules/3", "r2r-audit-rules/4", "r2r-audit-rules/5"] {
        let dir_m = TempWalDir::new("reg03b_modern");
        let mut sm = AuditState::prepare_from_docs(&AuditOntology::base(), "run-modern-ctrl", Vec::new()).unwrap();
        sm.set_rules_version(rv).unwrap();
        sm.start_journal(&dir_m.wal(), &GenesisSpec::default()).unwrap();
        assert!(!sm.is_exact_span_genesis(), "fresh {rv} uses r2r-audit-genesis/3 with closed bytes");
        assert_eq!(sm.rules_version(), rv);

        sm.put_document("owner", "doc_m", doc_g1.as_bytes()).unwrap();
        sm.put_document("owner", "doc_m_other", doc_other.as_bytes()).unwrap();
        sm.put_document("owner", "doc_why", b"Retract modern narrow span.\n").unwrap();

        let lines = if rv == "r2r-audit-rules/5" {
            vec![
                json!({"kind": "observe", "local_id": "om_n", "doc_id": "doc_m", "exact_quote": narrow_tok, "quote_at": 7}),
                json!({"kind": "observe", "local_id": "om_w", "doc_id": "doc_m", "exact_quote": wide_quote, "quote_at": 0}),
                json!({"kind": "observe", "local_id": "om_d", "doc_id": "doc_m", "exact_quote": disjoint_line, "quote_at": 36}),
                json!({"kind": "observe", "local_id": "om_o", "doc_id": "doc_m_other", "exact_quote": narrow_tok, "quote_at": 22}),
            ]
        } else {
            vec![
                json!({"kind": "observe", "local_id": "om_n", "doc_id": "doc_m", "exact_quote": narrow_tok}),
                json!({"kind": "observe", "local_id": "om_w", "doc_id": "doc_m", "exact_quote": wide_quote}),
                json!({"kind": "observe", "local_id": "om_d", "doc_id": "doc_m", "exact_quote": disjoint_line}),
                json!({"kind": "observe", "local_id": "om_o", "doc_id": "doc_m_other", "exact_quote": narrow_tok}),
            ]
        };
        let rep_m = sm.submit_records_id(
            "sub-m",
            "worker",
            "t_m",
            &Scope { docs: vec!["doc_m".into(), "doc_m_other".into()], topic: None, ranges: Vec::new() },
            &lines,
        );
        assert!(rep_m.error.is_none(), "{rv}: {:?}", rep_m.error);
        let (om_n, om_w, om_d, om_o) = (rep_m.accepted[0], rep_m.accepted[1], rep_m.accepted[2], rep_m.accepted[3]);

        let also = if rv == "r2r-audit-rules/5" {
            sm.revoke_observation_for("owner", &om_n, "doc_why").unwrap()
        } else {
            sm.revoke_observation("owner", &om_n).unwrap()
        };
        assert_eq!(also, 1, "fresh {rv} closes overlapping wide quote in kernel");

        let snap_m = read_snapshot_from_wal(&dir_m.wal(), &SnapshotRequest::default());
        assert_eq!(snap_m, read_snapshot_from_live_state(&sm, &SnapshotRequest::default(), LiveStateProof::JournalBacked));
        assert_single_slice_invariants(&snap_m, &[]);

        let rm = snap_m["cone_prov"]["records"].as_object().unwrap();
        assert_eq!(rm[&to_hex(&om_w.0)]["grounded"], json!(false), "{rv}: wide quote must fall");
        assert_eq!(rm[&to_hex(&om_w.0)]["quote_redacted"], json!(true));
        assert!(rm[&to_hex(&om_w.0)].get("quote").is_none());
        assert!(rm[&to_hex(&om_w.0)].get("withheld").is_none());
        assert_eq!(rm[&to_hex(&om_d.0)]["grounded"], json!(true));
        assert_eq!(rm[&to_hex(&om_d.0)]["quote"], disjoint_line);
        assert_eq!(rm[&to_hex(&om_o.0)]["grounded"], json!(true));
        assert_eq!(rm[&to_hex(&om_o.0)]["quote"], narrow_tok);
    }
}

#[derive(Clone, Debug)]
struct EpochGroundTruth {
    full_snapshot: Value,
    targeted_snapshot: Option<Value>,
    withdrawn_markers_so_far: Vec<String>,
}

#[test]
fn reg04a_concurrency_stress_production_mutex_lock_zero_torn_slices() {
    let dir = TempWalDir::new("reg04_mutex");
    let mut init_state = AuditState::create_from_docs(&dir.wal(), &AuditOntology::base(), "stress-mutex-034", Vec::new()).unwrap();
    init_state.put_document("owner", "reason", b"Stress withdrawal reason.\n").unwrap();
    init_state.put_document("owner", "anchor", b"Permanent anchor statement stays true.\n").unwrap();
    let base_rep = init_state.submit_records_id(
        "sub-anchor",
        "worker",
        "t_anchor",
        &Scope { docs: vec!["anchor".into()], topic: None, ranges: Vec::new() },
        &[
            json!({"kind": "observe", "local_id": "o_anc", "doc_id": "anchor", "exact_quote": "Permanent anchor statement stays true.", "quote_at": 0}),
            json!({"kind": "claim", "local_id": "c_anc", "text": "Anchor holds", "subject": "anchor", "stance": "confirmed", "based_on": ["o_anc"]}),
        ],
    );
    assert!(base_rep.error.is_none());
    let anchor_claim_short = base_rep.accepted[1].short();
    let target_req = SnapshotRequest { targets: Some(vec![anchor_claim_short.clone()]), ..Default::default() };

    let mut known_epochs: BTreeMap<String, EpochGroundTruth> = BTreeMap::new();
    let init_full = read_snapshot_from_live_state(&init_state, &SnapshotRequest::default(), LiveStateProof::JournalBacked);
    let init_targ = read_snapshot_from_live_state(&init_state, &target_req, LiveStateProof::JournalBacked);
    known_epochs.insert(
        init_full["wal_head"].as_str().unwrap().to_string(),
        EpochGroundTruth { full_snapshot: init_full, targeted_snapshot: Some(init_targ), withdrawn_markers_so_far: Vec::new() },
    );

    let shared_state = Arc::new(Mutex::new(init_state));
    let epoch_ledger = Arc::new(Mutex::new(known_epochs));
    let writer_done = Arc::new(AtomicBool::new(false));
    let start_barrier = Arc::new(Barrier::new(5));

    // A yield does not guarantee another thread runs. Ask for two live reads
    // between commits, leaving all other reader/writer interleavings free.
    let sample_requested = Arc::new(AtomicBool::new(false));
    let (head_tx, head_rx) = std::sync::mpsc::channel();

    let mut reader_handles = Vec::new();
    for reader_idx in 0..4usize {
        let st = Arc::clone(&shared_state);
        let done = Arc::clone(&writer_done);
        let bar = Arc::clone(&start_barrier);
        let requested = Arc::clone(&sample_requested);
        let tx = head_tx.clone();
        let target_short = anchor_claim_short.clone();
        reader_handles.push(thread::spawn(move || -> Vec<(bool, Value, SnapshotProvenance)> {
            bar.wait();
            let mut observed = Vec::new();
            let mut step = 0usize;
            while !done.load(Ordering::Acquire) || step < 40 {
                let is_targeted = (step + reader_idx).is_multiple_of(3);
                let req =
                    if is_targeted { SnapshotRequest { targets: Some(vec![target_short.clone()]), ..Default::default() } } else { SnapshotRequest::default() };
                // Claim a request before entering the normal snapshot path. An
                // earlier read cannot acknowledge a later commit.
                let report_head = requested.swap(false, Ordering::AcqRel);
                let (snap, prov) = read_snapshot_under_mutex_with_provenance(&st, &req, LiveStateProof::JournalBacked, default_active_quotes_of);
                if report_head {
                    tx.send(snap["wal_head"].as_str().unwrap().to_owned()).unwrap();
                }
                observed.push((is_targeted, snap, prov));
                step += 1;
                thread::yield_now();
            }
            observed
        }));
    }
    drop(head_tx);

    {
        let st = Arc::clone(&shared_state);
        let ledger = Arc::clone(&epoch_ledger);
        let bar = Arc::clone(&start_barrier);
        let t_req = target_req.clone();
        bar.wait();
        let mut withdrawn_markers: Vec<String> = Vec::new();

        const DISTINCT_ROUND_MARKERS: [&str; 12] = [
            "Alpha00#K9mP2vQ7xL4n",
            "Bravo01$W3zR8jT5cF6y",
            "Charl02%H1bN9dG4sM8k",
            "Delta03^J7vC2pX6wB3q",
            "Echoo04&L5tZ1rY9nV2m",
            "Foxtr05*Q8hK4fD7gS1w",
            "Golff06(M2xP9cB5vN3z",
            "Hotel07)R6jW1tL8kF4p",
            "India08_T4nG7yH2mD9s",
            "Julie09+V9cS3qK6xR1b",
            "Kiloo10=B1fM8wP4zJ7v",
            "Limaa11~Z5rD2nX9tC6g",
        ];

        for (round, &secret_tok) in DISTINCT_ROUND_MARKERS.iter().enumerate() {
            let doc_id = format!("doc_r{round}");
            let secret = secret_tok.to_string();
            let doc_body = format!("Header {round}: {secret}\nBackup {round}: stable clause {round}.\n");
            let off_secret = doc_body.find(&secret).unwrap();
            let backup_q = format!("stable clause {round}.");
            let off_backup = doc_body.find(&backup_q).unwrap();

            let committed_head = {
                let mut g = st.lock().unwrap();
                g.put_document("owner", &doc_id, doc_body.as_bytes()).unwrap();
                let full = read_snapshot_from_live_state(&g, &SnapshotRequest::default(), LiveStateProof::JournalBacked);
                let targ = read_snapshot_from_live_state(&g, &t_req, LiveStateProof::JournalBacked);
                let head = full["wal_head"].as_str().unwrap().to_owned();
                ledger.lock().unwrap().insert(
                    head.clone(),
                    EpochGroundTruth { full_snapshot: full, targeted_snapshot: Some(targ), withdrawn_markers_so_far: withdrawn_markers.clone() },
                );
                head
            };
            if round == 0 || round == DISTINCT_ROUND_MARKERS.len() / 2 {
                // Wait outside both locks. Only a reader can supply the head.
                sample_requested.store(true, Ordering::Release);
                let seen = head_rx.recv_timeout(std::time::Duration::from_secs(30));
                if seen.as_ref() != Ok(&committed_head) {
                    writer_done.store(true, Ordering::Release);
                    panic!("missing or incorrect live snapshot at round {round}: {seen:?}");
                }
            }
            thread::yield_now();

            {
                let mut g = st.lock().unwrap();
                let rep = g.submit_records_id(
                    &format!("sub-r{round}"),
                    "worker",
                    &format!("task-r{round}"),
                    &Scope { docs: vec![doc_id.clone(), "anchor".into()], topic: None, ranges: Vec::new() },
                    &[
                        json!({"kind": "observe", "local_id": format!("o_sec_{round}"), "doc_id": doc_id, "exact_quote": secret, "quote_at": off_secret}),
                        json!({"kind": "observe", "local_id": format!("o_bak_{round}"), "doc_id": doc_id, "exact_quote": backup_q, "quote_at": off_backup}),
                        json!({"kind": "claim", "local_id": format!("c_any_{round}"), "text": format!("Any claim {round}"), "subject": "s", "stance": "confirmed", "basis_rule": "any", "based_on": [format!("o_sec_{round}"), format!("o_bak_{round}")]}),
                        json!({"kind": "claim", "local_id": format!("c_all_{round}"), "text": format!("All claim {round}"), "subject": "s", "stance": "confirmed", "basis_rule": "all", "based_on": [format!("o_sec_{round}"), format!("o_bak_{round}")]}),
                    ],
                );
                assert!(rep.error.is_none(), "{:?}", rep.error);
                let full = read_snapshot_from_live_state(&g, &SnapshotRequest::default(), LiveStateProof::JournalBacked);
                let targ = read_snapshot_from_live_state(&g, &t_req, LiveStateProof::JournalBacked);
                ledger.lock().unwrap().insert(
                    full["wal_head"].as_str().unwrap().to_string(),
                    EpochGroundTruth { full_snapshot: full, targeted_snapshot: Some(targ), withdrawn_markers_so_far: withdrawn_markers.clone() },
                );
            }
            thread::yield_now();

            {
                let mut g = st.lock().unwrap();
                g.withdraw_text_at_for("owner", &doc_id, &secret, off_secret, "reason").unwrap();
                withdrawn_markers.push(secret);
                let full = read_snapshot_from_live_state(&g, &SnapshotRequest::default(), LiveStateProof::JournalBacked);
                let targ = read_snapshot_from_live_state(&g, &t_req, LiveStateProof::JournalBacked);
                ledger.lock().unwrap().insert(
                    full["wal_head"].as_str().unwrap().to_string(),
                    EpochGroundTruth { full_snapshot: full, targeted_snapshot: Some(targ), withdrawn_markers_so_far: withdrawn_markers.clone() },
                );
            }
            thread::yield_now();
        }
        writer_done.store(true, Ordering::Release);
    }

    let final_ledger = epoch_ledger.lock().unwrap().clone();
    let mut total_reads = 0usize;
    let mut distinct_heads_seen = BTreeSet::new();

    for h in reader_handles {
        let observations = h.join().expect("reader thread panicked");
        total_reads += observations.len();
        for (is_targeted, snap, prov) in observations {
            assert_eq!(prov.lock_discipline, LockDiscipline::ProductionServerStateMutex);
            assert_eq!(prov.wal_head_source, WalHeadSource::LiveJournalCommittedHead);
            assert_eq!(prov.verification_origin, VerificationOrigin::JournalBackedLiveState);

            let head = snap["wal_head"].as_str().expect("snapshot must succeed under mutex").to_string();
            let truth = final_ledger.get(&head).unwrap_or_else(|| panic!("reader saw unknown/unrecorded wal_head {head}"));
            let marker_refs: Vec<&str> = truth.withdrawn_markers_so_far.iter().map(String::as_str).collect();
            assert_single_slice_invariants(&snap, &marker_refs);

            // Full-JSON equality against the exact committed epoch (zero torn/mixed fields anywhere in the response!)
            let expected = if is_targeted { truth.targeted_snapshot.as_ref().unwrap() } else { &truth.full_snapshot };
            assert_eq!(&snap, expected, "full-JSON mismatch (torn/mixed epoch) at wal_head {head}");
            distinct_heads_seen.insert(head);
        }
    }

    assert!(total_reads >= 160, "expected >= 160 concurrent mutex reads, got {total_reads}");
    assert!(distinct_heads_seen.len() >= 2, "expected multiple epochs observed");
}

#[test]
fn reg04b_concurrency_stress_live_wal_file_reader_vs_writer_lock() {
    let dir = TempWalDir::new("reg04_file");
    let wal_path = dir.wal();
    let mut writer_state = AuditState::create_from_docs(&wal_path, &AuditOntology::base(), "stress-wal-file-034", Vec::new()).unwrap();
    writer_state.put_document("owner", "reason", b"File stress retraction.\n").unwrap();

    let mut known_epochs: BTreeMap<String, EpochGroundTruth> = BTreeMap::new();
    let init_snap = read_snapshot_from_live_state(&writer_state, &SnapshotRequest::default(), LiveStateProof::JournalBacked);
    known_epochs.insert(
        init_snap["wal_head"].as_str().unwrap().to_string(),
        EpochGroundTruth { full_snapshot: init_snap, targeted_snapshot: None, withdrawn_markers_so_far: Vec::new() },
    );

    let writer_done = Arc::new(AtomicBool::new(false));
    let start_barrier = Arc::new(Barrier::new(4));

    let mut reader_handles = Vec::new();
    for _ in 0..3usize {
        let wp = wal_path.clone();
        let done = Arc::clone(&writer_done);
        let bar = Arc::clone(&start_barrier);
        reader_handles.push(thread::spawn(move || -> Vec<(Value, SnapshotProvenance)> {
            bar.wait();
            let mut snaps = Vec::new();
            let mut count = 0usize;
            while !done.load(Ordering::Acquire) || count < 12 {
                let pair = read_snapshot_from_wal_with_provenance(&wp, &SnapshotRequest::default(), default_active_quotes_of);
                snaps.push(pair);
                count += 1;
                thread::yield_now();
            }
            snaps
        }));
    }

    start_barrier.wait();
    let mut withdrawn_markers: Vec<String> = Vec::new();
    const DISTINCT_FILE_MARKERS: [&str; 8] = [
        "F0_9aK3mX7pQ2wL8vR1z",
        "F1_4cN8tB2jY6hG5sD9f",
        "F2_7vP1xM5kW9rC3qZ4n",
        "F3_2hT6gF8dL1bV7yS3m",
        "F4_5qR9wJ3zN4pX8cK2t",
        "F5_8mD2sV6fH9yB1nG7q",
        "F6_3zL7cQ1xT5wR4jM8p",
        "F7_6kW4nP9vS2gY7dF1b",
    ];
    for (round, &secret_tok) in DISTINCT_FILE_MARKERS.iter().enumerate() {
        let doc_id = format!("fdoc_{round}");
        let secret = secret_tok.to_string();
        let body = format!("Entry {round}: {secret}\nKeep {round}: permanent line {round}.\n");
        let off_s = body.find(&secret).unwrap();
        let keep_q = format!("permanent line {round}.");
        let off_k = body.find(&keep_q).unwrap();

        writer_state.put_document("owner", &doc_id, body.as_bytes()).unwrap();
        let s_put = read_snapshot_from_live_state(&writer_state, &SnapshotRequest::default(), LiveStateProof::JournalBacked);
        known_epochs.insert(
            s_put["wal_head"].as_str().unwrap().to_string(),
            EpochGroundTruth { full_snapshot: s_put, targeted_snapshot: None, withdrawn_markers_so_far: withdrawn_markers.clone() },
        );

        let rep = writer_state.submit_records_id(
            &format!("fsub-{round}"),
            "worker",
            &format!("ftask-{round}"),
            &Scope { docs: vec![doc_id.clone()], topic: None, ranges: Vec::new() },
            &[
                json!({"kind": "observe", "local_id": format!("fo_s_{round}"), "doc_id": doc_id, "exact_quote": secret, "quote_at": off_s}),
                json!({"kind": "observe", "local_id": format!("fo_k_{round}"), "doc_id": doc_id, "exact_quote": keep_q, "quote_at": off_k}),
                json!({"kind": "claim", "local_id": format!("fc_any_{round}"), "text": format!("File any {round}"), "subject": "f", "stance": "confirmed", "basis_rule": "any", "based_on": [format!("fo_s_{round}"), format!("fo_k_{round}")]}),
                json!({"kind": "claim", "local_id": format!("fc_all_{round}"), "text": format!("File all {round}"), "subject": "f", "stance": "confirmed", "basis_rule": "all", "based_on": [format!("fo_s_{round}"), format!("fo_k_{round}")]}),
            ],
        );
        assert!(rep.error.is_none());
        let s_sub = read_snapshot_from_live_state(&writer_state, &SnapshotRequest::default(), LiveStateProof::JournalBacked);
        known_epochs.insert(
            s_sub["wal_head"].as_str().unwrap().to_string(),
            EpochGroundTruth { full_snapshot: s_sub, targeted_snapshot: None, withdrawn_markers_so_far: withdrawn_markers.clone() },
        );

        writer_state.withdraw_text_at_for("owner", &doc_id, &secret, off_s, "reason").unwrap();
        withdrawn_markers.push(secret);
        let s_wd = read_snapshot_from_live_state(&writer_state, &SnapshotRequest::default(), LiveStateProof::JournalBacked);
        known_epochs.insert(
            s_wd["wal_head"].as_str().unwrap().to_string(),
            EpochGroundTruth { full_snapshot: s_wd, targeted_snapshot: None, withdrawn_markers_so_far: withdrawn_markers.clone() },
        );
    }
    writer_done.store(true, Ordering::Release);

    let mut total_file_reads = 0usize;
    for h in reader_handles {
        let snaps = h.join().expect("file reader thread panicked");
        total_file_reads += snaps.len();
        for (snap, prov) in snaps {
            assert!(matches!(prov.lock_discipline, LockDiscipline::WalFileAtomicFrameCut { .. }));
            assert_eq!(prov.wal_head_source, WalHeadSource::ReplayedWalLastCompleteFrame);
            assert_eq!(prov.verification_origin, VerificationOrigin::FullCryptographicWalReplay);
            assert_ne!(snap.get("status").and_then(Value::as_str), Some("error"), "live WAL file read failed unexpectedly while writer was active: {snap}");

            let head = snap["wal_head"].as_str().unwrap();
            let truth = known_epochs.get(head).unwrap_or_else(|| panic!("file reader saw unknown wal_head {head}"));
            let marker_refs: Vec<&str> = truth.withdrawn_markers_so_far.iter().map(String::as_str).collect();
            assert_single_slice_invariants(&snap, &marker_refs);
            assert_eq!(&snap, &truth.full_snapshot, "file reader full-JSON mismatch at wal_head {head}");
        }
    }
    assert!(total_file_reads >= 36);
}

fn custom_empty_quote_resolver(_state: &AuditState, _root: RecordId) -> Vec<RecordId> {
    Vec::new()
}

const PORTABLE_S_PRE_SHA256: &str = "eb6c6e507ac6a89ea321891941784fe8dc8fa96b4bccb3d91a1f6977bf01c91e";
const PORTABLE_S_POST_SHA256: &str = "9a4919daa2998f40611da1c9cab323f9713ebc4b60a95d46631cb107362da54c";
const PORTABLE_ORACLE_SHA256: &str = "2df9e71407191924e1879d5539dbe0748598d610c30f9af2c8bbd24617a0f63c";

const INTERNAL_ORACLE_V1_SHA256: &str = "49fced63008bfd1aa0a3d11e6dc6f5fddf05728ca20f36d07bc73fe72a7a11b0";
const INTERNAL_ORACLE_V2_SHA256: &str = "52200b866da28e143f1f7493b7a2c2186987e52dfb04d49423450527db92081a";
const INTERNAL_VERIFIER_PY_SHA256: &str = "c18c71622721e711e340d0eb8ae48c725751c04bb4b06bd1389b8e2368ad6cc6";
const INTERNAL_S_PRE_WAL_SHA256: &str = "55094a8970cf56801b55b92ebd63a14544814cc09cff8d9cea3588d9fe5c69eb";
const INTERNAL_S_POST_WAL_SHA256: &str = "090f7745190bb735094a07178c3b79d28d8c0aa76820d106f9715395c3c7dee6";

const MANDATORY_SNAPSHOT_KEYS_CONTRACT: &[&str] =
    &["schema", "run_id", "rules", "wal_head", "entry_count", "verified", "complete", "active_claims", "weakened", "fallen", "cone_prov"];

const FORBIDDEN_ACTIONABLE_KEYS_CONTRACT: &[&str] =
    &["active_claims", "weakened", "fallen", "cone_prov", "records", "record", "grounded", "quote", "based_on", "groups", "rows", "supersedes"];

const ALLOWED_REDACTED_OBSERVE_KEYS: &[&str] = &["id", "kind", "doc_id", "span", "grounded", "quote_redacted", "quote_binding", "quote"];

#[derive(Clone, Debug, PartialEq, Eq)]
struct ContractVerdict {
    verdict_pass: bool,
    expected_error_code: Option<&'static str>,
    matched_slice: Option<String>,
    failure_codes: Vec<&'static str>,
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_short_prefix(s: &str) -> bool {
    s.len() == 17 && s.starts_with('@') && s.as_bytes()[1..].iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn resolve_all_known_ids_oracle(oracle: &Value) -> Vec<String> {
    let mut ids = BTreeSet::new();
    for slice_name in ["S_pre", "S_post"] {
        if let Some(recs) = oracle["slices"][slice_name]["records"].as_object() {
            for k in recs.keys() {
                ids.insert(k.clone());
            }
        }
    }
    if let Some(arr) = oracle["prefix_collision_fixture"]["matching_record_ids"].as_array() {
        for v in arr {
            if let Some(s) = v.as_str() {
                ids.insert(s.to_string());
            }
        }
    }
    ids.into_iter().collect()
}

fn resolve_target_token_oracle(tok: &str, known_ids: &[String]) -> (&'static str, Vec<String>) {
    if is_hex64(tok) {
        let matches = if known_ids.iter().any(|k| k == tok) { vec![tok.to_string()] } else { Vec::new() };
        return ("exact", matches);
    }
    if is_short_prefix(tok) {
        let pfx = &tok[1..];
        let matches = known_ids.iter().filter(|rid| rid.starts_with(pfx)).cloned().collect();
        return ("prefix", matches);
    }
    ("malformed", Vec::new())
}

fn compute_expected_cone_ids_oracle(slice_spec: &Value, target_ids: Option<&[String]>) -> (BTreeSet<String>, BTreeSet<String>) {
    let all_recs = slice_spec["records"].as_object().expect("oracle slice records object");
    let all_sup = slice_spec["supersedes"].as_array().expect("oracle slice supersedes array");

    let Some(targets) = target_ids else {
        let recs = all_recs.keys().cloned().collect();
        let sups = all_sup.iter().map(|e| e["id"].as_str().unwrap().to_string()).collect();
        return (recs, sups);
    };
    if targets.is_empty() {
        let recs = all_recs.keys().cloned().collect();
        let sups = all_sup.iter().map(|e| e["id"].as_str().unwrap().to_string()).collect();
        return (recs, sups);
    }

    let mut req_records: BTreeSet<String> = targets.iter().cloned().collect();
    let mut req_sup_edges: BTreeSet<String> = BTreeSet::new();

    let mut changed = true;
    while changed {
        changed = false;
        for edge in all_sup {
            let from_id = edge["from"].as_str().unwrap();
            let to_id = edge["to"].as_str().unwrap();
            let edge_id = edge["id"].as_str().unwrap();
            if req_records.contains(to_id) || req_records.contains(from_id) {
                if req_sup_edges.insert(edge_id.to_string()) {
                    changed = true;
                }
                for end_id in [from_id, to_id, edge_id] {
                    if req_records.insert(end_id.to_string()) {
                        changed = true;
                    }
                }
            }
        }
        let snapshot_rids: Vec<String> = req_records.iter().cloned().collect();
        for rid in snapshot_rids {
            if let Some(deps) = all_recs.get(&rid).and_then(|r| r.get("based_on")).and_then(Value::as_array) {
                for dep in deps {
                    if let Some(dep_id) = dep.as_str() {
                        if req_records.insert(dep_id.to_string()) {
                            changed = true;
                        }
                    }
                }
            }
        }
    }

    (req_records, req_sup_edges)
}

fn expected_guard_error_oracle(oracle: &Value, request: &Value) -> Option<&'static str> {
    let eval_slice_name = request.get("evaluated_against_slice").and_then(Value::as_str).unwrap_or("either");
    let admissible_slices: Vec<&Value> =
        if eval_slice_name == "either" { vec![&oracle["slices"]["S_pre"], &oracle["slices"]["S_post"]] } else { vec![&oracle["slices"][eval_slice_name]] };

    if let Some(exp_run) = request.get("expect_run_id").filter(|v| !v.is_null()) {
        if exp_run != &oracle["run_id"] {
            return Some("RUN_ID_MISMATCH");
        }
    }

    if let Some(exp_head) = request.get("expect_wal_head").and_then(Value::as_str) {
        let admissible_heads: BTreeSet<&str> = admissible_slices.iter().filter_map(|s| s["wal_head"].as_str()).collect();
        if !admissible_heads.contains(exp_head) {
            return Some("HEAD_MISMATCH");
        }
    }

    let known_ids = resolve_all_known_ids_oracle(oracle);
    let op = request.get("op").and_then(Value::as_str).unwrap_or("audit_snapshot");
    let mut raw_targets: Vec<String> = Vec::new();
    if op == "audit_record" {
        if let Some(rec) = request.get("record").filter(|v| !v.is_null()) {
            raw_targets.push(rec.as_str().map(str::to_string).unwrap_or_else(|| rec.to_string()));
        }
    } else if let Some(arr) = request.get("targets").and_then(Value::as_array) {
        for t in arr {
            raw_targets.push(t.as_str().map(str::to_string).unwrap_or_else(|| t.to_string()));
        }
    }

    let mut resolved_targets: Vec<String> = Vec::new();
    for tok in &raw_targets {
        let (kind, matches) = resolve_target_token_oracle(tok, &known_ids);
        if kind == "malformed" {
            return Some("BAD_TARGET_IDENTIFIER");
        }
        if kind == "prefix" && matches.len() >= 2 {
            return Some("AMBIGUOUS_RECORD_PREFIX");
        }
        if matches.len() == 1 {
            resolved_targets.push(matches[0].clone());
        }
    }

    if op == "audit_snapshot" {
        let max_records = request.get("max_records").and_then(Value::as_i64);
        let max_bytes = request.get("max_bytes").and_then(Value::as_i64);
        if max_records.is_some() || max_bytes.is_some() {
            let target_opt = if raw_targets.is_empty() { None } else { Some(resolved_targets.as_slice()) };
            for sl in &admissible_slices {
                let (req_recs, _) = compute_expected_cone_ids_oracle(sl, target_opt);
                if let Some(mr) = max_records {
                    if (req_recs.len() as i64) > mr {
                        return Some("SNAPSHOT_LIMIT_EXCEEDED");
                    }
                }
                if let Some(mb) = max_bytes {
                    if mb < 512 {
                        return Some("SNAPSHOT_LIMIT_EXCEEDED");
                    }
                }
            }
        }
    }

    None
}

fn verify_error_envelope_oracle(oracle: &Value, response: &Value, expected_code: &'static str) -> Vec<&'static str> {
    let mut failures = Vec::new();
    if response.get("status").and_then(Value::as_str) != Some("error") || !response.get("error").is_some_and(Value::is_object) {
        failures.push("EXPECTED_FAIL_CLOSED_ERROR");
        return failures;
    }

    if response["error"].get("code").and_then(Value::as_str) != Some(expected_code) {
        failures.push("WRONG_ERROR_CODE");
    }

    if let Some(obj) = response.as_object() {
        if FORBIDDEN_ACTIONABLE_KEYS_CONTRACT.iter().any(|k| obj.contains_key(*k)) {
            failures.push("ERROR_LEAKS_ACTIONABLE_DATA");
        }
    }

    if response.get("verified") == Some(&Value::Bool(true)) || response.get("complete") == Some(&Value::Bool(true)) {
        failures.push("ERROR_CLAIMS_VERIFIED_OR_COMPLETE");
    }

    let marker = oracle["unique_withdrawn_marker"].as_str().unwrap();
    if serde_json::to_string(response).unwrap().contains(marker) {
        failures.push("WITHDRAWN_QUOTE_LEAKED");
    }

    failures
}

fn normalize_records_map_oracle(cone_records: &Value) -> Result<BTreeMap<String, &Value>, ()> {
    if let Some(map) = cone_records.as_object() {
        let mut out = BTreeMap::new();
        for (k, v) in map {
            if !v.is_object() || v.get("id").and_then(Value::as_str) != Some(k.as_str()) {
                return Err(());
            }
            out.insert(k.clone(), v);
        }
        return Ok(out);
    }
    if let Some(arr) = cone_records.as_array() {
        let mut out = BTreeMap::new();
        for item in arr {
            let Some(rid) = item.as_object().and_then(|o| o.get("id")).and_then(Value::as_str) else {
                return Err(());
            };
            if out.insert(rid.to_string(), item).is_some() {
                return Err(());
            }
        }
        return Ok(out);
    }
    Err(())
}

fn contains_any_10char_window(haystack: &str, marker: &str) -> bool {
    let chars: Vec<char> = marker.chars().collect();
    if chars.len() < 10 {
        return haystack.contains(marker);
    }
    for i in 0..=(chars.len() - 10) {
        let window: String = chars[i..i + 10].iter().collect();
        if haystack.contains(&window) {
            return true;
        }
    }
    false
}

fn verify_snapshot_success_oracle(oracle: &Value, request: &Value, response: &Value) -> (Vec<&'static str>, Option<String>) {
    let mut failures = Vec::new();
    let Some(resp_obj) = response.as_object() else {
        failures.push("MISSING_MANDATORY_FIELD");
        return (failures, None);
    };

    if resp_obj.get("status").and_then(Value::as_str) == Some("error") || resp_obj.contains_key("error") {
        failures.push("UNEXPECTED_ERROR_ENVELOPE");
        return (failures, None);
    }

    if MANDATORY_SNAPSHOT_KEYS_CONTRACT.iter().any(|k| !resp_obj.contains_key(*k)) {
        failures.push("MISSING_MANDATORY_FIELD");
        return (failures, None);
    }

    if resp_obj.get("schema").and_then(Value::as_str) != Some("audit-snapshot/1") {
        failures.push("BAD_SCHEMA");
    }

    if resp_obj.get("verified") != Some(&Value::Bool(true)) || resp_obj.get("complete") != Some(&Value::Bool(true)) {
        failures.push("INCOMPLETE_OR_UNVERIFIED_SNAPSHOT");
    }

    if resp_obj.get("run_id") != Some(&oracle["run_id"]) {
        failures.push("BAD_RUN_ID");
    }
    if resp_obj.get("rules") != Some(&oracle["rules"]) {
        failures.push("BAD_RULES");
    }

    let wal_head = resp_obj.get("wal_head").and_then(Value::as_str);
    if !wal_head.is_some_and(is_hex64) {
        failures.push("BAD_WAL_HEAD");
    }

    let entry_count = resp_obj.get("entry_count").and_then(Value::as_u64);
    if !entry_count.is_some_and(|n| n >= 1) {
        failures.push("BAD_ENTRY_COUNT");
    }

    let Some(active_arr) = resp_obj.get("active_claims").and_then(Value::as_array) else {
        failures.push("BAD_ACTIVE_CLAIMS");
        return (failures, None);
    };
    let mut active_claims: Vec<String> = Vec::with_capacity(active_arr.len());
    for item in active_arr {
        let Some(s) = item.as_str().filter(|x| is_hex64(x)) else {
            failures.push("BAD_ACTIVE_CLAIMS");
            return (failures, None);
        };
        active_claims.push(s.to_string());
    }
    let active_set: BTreeSet<String> = active_claims.iter().cloned().collect();
    if active_set.len() != active_claims.len() {
        failures.push("DUPLICATE_ACTIVE_CLAIM");
    }

    let Some(weakened_arr) = resp_obj.get("weakened").and_then(Value::as_array) else {
        failures.push("BAD_WEAKENED");
        return (failures, None);
    };
    if !weakened_arr.iter().all(|w| w.is_object() && w.get("id").and_then(Value::as_str).is_some()) {
        failures.push("BAD_WEAKENED");
        return (failures, None);
    }

    let Some(fallen_arr) = resp_obj.get("fallen").and_then(Value::as_array) else {
        failures.push("BAD_FALLEN");
        return (failures, None);
    };
    if !fallen_arr.iter().all(|f| f.is_object() && f.get("id").and_then(Value::as_str).is_some()) {
        failures.push("BAD_FALLEN");
        return (failures, None);
    }

    let Some(cone_obj) = resp_obj.get("cone_prov").and_then(Value::as_object) else {
        failures.push("BAD_CONE_PROV");
        return (failures, None);
    };
    if !cone_obj.contains_key("records") || !cone_obj.contains_key("supersedes") {
        failures.push("BAD_CONE_PROV");
        return (failures, None);
    }

    let weakened_ids: Vec<String> = weakened_arr.iter().map(|w| w["id"].as_str().unwrap().to_string()).collect();
    let fallen_ids: Vec<String> = fallen_arr.iter().map(|f| f["id"].as_str().unwrap().to_string()).collect();

    for w in weakened_arr {
        let gs = w.get("grounds_standing").and_then(Value::as_u64);
        let lost = w.get("lost_grounds").and_then(Value::as_array);
        if !(gs.is_some_and(|n| n >= 1) && lost.is_some_and(|a| !a.is_empty())) {
            failures.push("BAD_WEAKENED_ENTRY");
        }
        if !active_set.contains(w["id"].as_str().unwrap()) {
            failures.push("WEAKENED_NOT_SUBSET_OF_ACTIVE");
        }
    }

    if fallen_ids.iter().any(|fid| active_set.contains(fid)) {
        failures.push("ACTIVE_FALLEN_OVERLAP");
    }

    let Ok(rec_map) = normalize_records_map_oracle(&cone_obj["records"]) else {
        failures.push("BAD_CONE_RECORDS");
        return (failures, None);
    };

    let Some(sup_list) = cone_obj["supersedes"].as_array() else {
        failures.push("BAD_CONE_SUPERSEDES");
        return (failures, None);
    };
    if !sup_list.iter().all(|e| e.is_object() && e.get("id").and_then(Value::as_str).is_some()) {
        failures.push("BAD_CONE_SUPERSEDES");
        return (failures, None);
    }

    let eval_slice_name = request.get("evaluated_against_slice").and_then(Value::as_str).unwrap_or("either");
    let pre_sl = &oracle["slices"]["S_pre"];
    let post_sl = &oracle["slices"]["S_post"];
    let matched: Option<(&str, &Value, &Value)> = match wal_head {
        Some(h) if Some(h) == pre_sl["wal_head"].as_str() => Some(("S_pre", pre_sl, post_sl)),
        Some(h) if Some(h) == post_sl["wal_head"].as_str() => Some(("S_post", post_sl, pre_sl)),
        _ => None,
    };

    let Some((matched_slice_name, sl, other_sl)) = matched else {
        failures.push("UNKNOWN_SLICE_WAL_HEAD");
        return (failures, None);
    };

    if matches!(eval_slice_name, "S_pre" | "S_post") && matched_slice_name != eval_slice_name {
        failures.push("UNEXPECTED_SLICE_FOR_FIXED_STATE");
    }

    if entry_count != sl["entry_count"].as_u64() {
        if entry_count == other_sl["entry_count"].as_u64() {
            failures.push("MIXED_SLICE_TORN_STATE");
        } else {
            failures.push("ENTRY_COUNT_MISMATCH");
        }
    }

    let mut sorted_active = active_claims;
    sorted_active.sort();
    let expected_active: Vec<String> = sl["active_claims"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
    let other_active: Vec<String> = other_sl["active_claims"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
    if sorted_active != expected_active {
        if sorted_active == other_active {
            failures.push("MIXED_SLICE_TORN_STATE");
        } else {
            failures.push("ACTIVE_CLAIMS_MISMATCH");
        }
    }

    let expected_fallen_by_id: BTreeMap<&str, &Value> = sl["fallen"].as_array().unwrap().iter().map(|x| (x["id"].as_str().unwrap(), x)).collect();
    let mut other_fallen_ids: Vec<String> = other_sl["fallen"].as_array().unwrap().iter().map(|x| x["id"].as_str().unwrap().to_string()).collect();
    other_fallen_ids.sort();
    let mut sorted_fallen_ids = fallen_ids;
    sorted_fallen_ids.sort();
    let expected_fallen_ids: Vec<String> = expected_fallen_by_id.keys().map(|k| (*k).to_string()).collect();

    if sorted_fallen_ids != expected_fallen_ids {
        if sorted_fallen_ids == other_fallen_ids {
            failures.push("MIXED_SLICE_TORN_STATE");
        } else {
            failures.push("FALLEN_SET_MISMATCH");
        }
    } else {
        for f_item in fallen_arr {
            let exp_f = expected_fallen_by_id[f_item["id"].as_str().unwrap()];
            if f_item.get("kind") != Some(&exp_f["kind"]) || f_item.get("fallen_by") != Some(&exp_f["fallen_by"]) || f_item.get("gone") != Some(&exp_f["gone"])
            {
                failures.push("FALLEN_DETAIL_MISMATCH");
            }
        }
    }

    let expected_weakened_by_id: BTreeMap<&str, &Value> = sl["weakened"].as_array().unwrap().iter().map(|x| (x["id"].as_str().unwrap(), x)).collect();
    let mut other_weakened_ids: Vec<String> = other_sl["weakened"].as_array().unwrap().iter().map(|x| x["id"].as_str().unwrap().to_string()).collect();
    other_weakened_ids.sort();
    let mut sorted_weakened_ids = weakened_ids;
    sorted_weakened_ids.sort();
    let expected_weakened_ids: Vec<String> = expected_weakened_by_id.keys().map(|k| (*k).to_string()).collect();

    if sorted_weakened_ids != expected_weakened_ids {
        if sorted_weakened_ids == other_weakened_ids {
            failures.push("MIXED_SLICE_TORN_STATE");
        } else {
            failures.push("WEAKENED_SET_MISMATCH");
        }
    } else {
        for w_item in weakened_arr {
            let exp_w = expected_weakened_by_id[w_item["id"].as_str().unwrap()];
            if w_item.get("lost_grounds") != Some(&exp_w["lost_grounds"])
                || w_item.get("active_grounds") != Some(&exp_w["active_grounds"])
                || w_item.get("grounds_standing") != Some(&exp_w["grounds_standing"])
            {
                failures.push("WEAKENED_DETAIL_MISMATCH");
            }
        }
    }

    let known_ids = resolve_all_known_ids_oracle(oracle);
    let resolved_targets: Option<Vec<String>> = request.get("targets").and_then(Value::as_array).filter(|a| !a.is_empty()).map(|arr| {
        let mut out = Vec::new();
        for tok in arr {
            let s = tok.as_str().map(str::to_string).unwrap_or_else(|| tok.to_string());
            let (_, matches) = resolve_target_token_oracle(&s, &known_ids);
            if matches.len() == 1 {
                out.push(matches[0].clone());
            }
        }
        out
    });

    let (req_rec_ids, req_sup_ids) = compute_expected_cone_ids_oracle(sl, resolved_targets.as_deref());
    if req_rec_ids.iter().any(|rid| !rec_map.contains_key(rid)) {
        failures.push("MISSING_CLOSURE_RECORD");
    }

    let marker = oracle["unique_withdrawn_marker"].as_str().unwrap();
    let sl_records = sl["records"].as_object().unwrap();
    let other_records = other_sl["records"].as_object().unwrap();

    for (rid, rec) in &rec_map {
        let Some(exp_rec) = sl_records.get(rid) else {
            failures.push("UNKNOWN_CONE_RECORD");
            continue;
        };
        let other_rec = other_records.get(rid);

        if rec.get("kind") != Some(&exp_rec["kind"]) {
            failures.push("RECORD_KIND_MISMATCH");
        }

        if rec.get("grounded") != Some(&exp_rec["grounded"]) {
            if other_rec.is_some_and(|or| rec.get("grounded") == Some(&or["grounded"])) {
                failures.push("MIXED_SLICE_TORN_STATE");
            } else {
                failures.push("GROUNDED_MISMATCH");
            }
        }

        let exp_kind = exp_rec["kind"].as_str().unwrap();
        if matches!(exp_kind, "claim" | "relation") {
            if rec.get("based_on") != Some(&exp_rec["based_on"]) {
                failures.push("BASED_ON_MISMATCH");
            }
            if let Some(deps) = rec.get("based_on").and_then(Value::as_array) {
                for dep in deps {
                    if let Some(dep_id) = dep.as_str() {
                        if !rec_map.contains_key(dep_id) {
                            failures.push("MISSING_CLOSURE_RECORD");
                        }
                    }
                }
            }
        }

        if exp_kind == "observe" {
            if exp_rec["quote_redacted"] == Value::Bool(true) {
                let extra_keys = rec.as_object().is_some_and(|o| o.keys().any(|k| !ALLOWED_REDACTED_OBSERVE_KEYS.contains(&k.as_str())));
                let rec_serialized = serde_json::to_string(rec).unwrap();
                let sub_leaked = contains_any_10char_window(&rec_serialized, marker);
                if rec.get("quote").is_some_and(|v| !v.is_null()) || rec_serialized.contains(marker) || sub_leaked || extra_keys {
                    failures.push("WITHDRAWN_QUOTE_LEAKED");
                }
                let qb = rec.get("quote_binding").and_then(Value::as_object);
                if rec.get("id") != Some(&exp_rec["id"])
                    || rec.get("doc_id") != Some(&exp_rec["doc_id"])
                    || rec.get("span") != Some(&exp_rec["span"])
                    || qb.is_none()
                    || qb.and_then(|o| o.get("cause")) != Some(&exp_rec["quote_binding"]["cause"])
                    || qb.and_then(|o| o.get("reason_source_id")) != Some(&exp_rec["quote_binding"]["reason_source_id"])
                {
                    failures.push("REDACTED_OBSERVE_METADATA_LOST");
                }
            } else if rec.get("doc_id") != Some(&exp_rec["doc_id"]) || rec.get("span") != Some(&exp_rec["span"]) || rec.get("quote") != Some(&exp_rec["quote"])
            {
                failures.push("STANDING_OBSERVE_QUOTE_CORRUPTED_OR_OVERREDACTED");
            }
        }
    }

    let summary_serialized = serde_json::to_string(&json!({"weakened": weakened_arr, "fallen": fallen_arr})).unwrap();
    if summary_serialized.contains(marker) {
        failures.push("WITHDRAWN_QUOTE_LEAKED");
    }

    let sup_by_id: BTreeMap<&str, &Value> = sup_list.iter().map(|e| (e["id"].as_str().unwrap(), e)).collect();
    if req_sup_ids.iter().any(|sid| !sup_by_id.contains_key(sid.as_str())) {
        failures.push("MISSING_TRANSITIVE_SUPERSEDES");
    }

    let oracle_sup_by_id: BTreeMap<&str, &Value> = sl["supersedes"].as_array().unwrap().iter().map(|e| (e["id"].as_str().unwrap(), e)).collect();
    let other_sup_by_id: BTreeMap<&str, &Value> = other_sl["supersedes"].as_array().unwrap().iter().map(|e| (e["id"].as_str().unwrap(), e)).collect();

    for (sid, edge) in sup_by_id {
        let Some(exp_edge) = oracle_sup_by_id.get(sid) else {
            failures.push("UNKNOWN_SUPERSEDES_EDGE");
            continue;
        };
        let oth_edge = other_sup_by_id.get(sid);
        let f_id = edge.get("from").and_then(Value::as_str);
        let t_id = edge.get("to").and_then(Value::as_str);
        if f_id != exp_edge["from"].as_str() || t_id != exp_edge["to"].as_str() || edge.get("rel").and_then(Value::as_str) != Some("supersedes") {
            failures.push("BAD_SUPERSEDES_ENDS");
            continue;
        }
        let (Some(f_id), Some(t_id)) = (f_id, t_id) else {
            failures.push("BAD_SUPERSEDES_ENDS");
            continue;
        };
        if !rec_map.contains_key(f_id) || !rec_map.contains_key(t_id) {
            failures.push("MISSING_SUPERSEDES_ENDPOINT");
            continue;
        }
        if edge.get("grounded") != Some(&exp_edge["grounded"])
            || edge.get("from_grounded") != Some(&exp_edge["from_grounded"])
            || edge.get("to_grounded") != Some(&exp_edge["to_grounded"])
        {
            if oth_edge.is_some_and(|oe| edge.get("grounded") == Some(&oe["grounded"]) || edge.get("from_grounded") == Some(&oe["from_grounded"])) {
                failures.push("MIXED_SLICE_TORN_STATE");
            } else {
                failures.push("SUPERSEDES_GROUNDED_MISMATCH");
            }
        }
        if edge.get("from_grounded") != rec_map[f_id].get("grounded") || edge.get("to_grounded") != rec_map[t_id].get("grounded") {
            failures.push("SUPERSEDES_ENDPOINT_INCONSISTENT");
        }
    }

    (failures, Some(matched_slice_name.to_string()))
}

fn verify_payload_against_two_slices_oracle(oracle: &Value, request: &Value, response: &Value) -> ContractVerdict {
    let exp_err = expected_guard_error_oracle(oracle, request);
    let (failures, matched_slice) = if let Some(code) = exp_err {
        (verify_error_envelope_oracle(oracle, response, code), None)
    } else {
        verify_snapshot_success_oracle(oracle, request, response)
    };
    ContractVerdict { verdict_pass: failures.is_empty(), expected_error_code: exp_err, matched_slice, failure_codes: failures }
}

fn portable_reg05_paths() -> (PathBuf, PathBuf, PathBuf) {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("data").join("audit_snapshot_reg05");
    (base.join("s_pre.wal"), base.join("s_post.wal"), base.join("two_slices_portable_oracle_v1.json"))
}

struct RequiredExternalOracles {
    v3_root: PathBuf,
    verifier_py: PathBuf,
    oracle_v1: PathBuf,
    oracle_v2: PathBuf,
    pre_wal: PathBuf,
    post_wal: PathBuf,
}

fn parse_strict_internal_flag(raw_flag: Option<&str>, has_path_override: bool) -> Result<bool, String> {
    match raw_flag {
        None => Ok(has_path_override),
        Some(v) => {
            let norm = v.trim().to_ascii_lowercase();
            match norm.as_str() {
                "1" | "true" => Ok(true),
                "0" | "false" => Ok(has_path_override),
                _ => Err(format!(
                    "INCOMPLETE_ACCEPTANCE: invalid YUCE_034_STRICT_INTERNAL_ORACLE value '{v}' (expected '1'/'true' or '0'/'false'; silent fallback forbidden)"
                )),
            }
        }
    }
}

fn strict_internal_oracle_requested_from_env() -> Result<bool, String> {
    let flag_str = match std::env::var_os("YUCE_034_STRICT_INTERNAL_ORACLE") {
        None => None,
        Some(os) => {
            let s = os.to_str().ok_or_else(|| "INCOMPLETE_ACCEPTANCE: non-UTF8 YUCE_034_STRICT_INTERNAL_ORACLE env var".to_string())?;
            Some(s.to_string())
        }
    };
    let has_path_override = std::env::var_os("YUCE_034_V3_ORACLE_ROOT").is_some() || std::env::var_os("YUCE_034_ORACLE_V2_PATH").is_some();
    parse_strict_internal_flag(flag_str.as_deref(), has_path_override)
}

/// Strictly resolves the opt-in external acceptance bundle (`v1` frozen oracle + verifier + anchor WALs + `v2` oracle).
///
/// Never substitutes the portable in-tree fixture bundle. When strict internal mode is requested and any artifact is
/// missing, returns `Err("INCOMPLETE_ACCEPTANCE: ...")` so `cargo test` exits with status `101`.
fn resolve_external_oracles_strict(v3_override: Option<PathBuf>, v2_override: Option<PathBuf>) -> Result<RequiredExternalOracles, String> {
    // Both external inputs must be explicit. A sibling checkout must never change acceptance.
    let required = |path: Option<PathBuf>, name: &str| {
        path.filter(|p| !p.as_os_str().is_empty()).ok_or_else(|| format!("INCOMPLETE_ACCEPTANCE: strict mode requires a nonempty {name}"))
    };
    let v3_root = required(v3_override, "YUCE_034_V3_ORACLE_ROOT")?;
    let oracle_v2 = required(v2_override, "YUCE_034_ORACLE_V2_PATH")?;

    let verifier_py = v3_root.join("verify_snapshot_contract.py");
    let oracle_v1 = v3_root.join("spec").join("two_slices_oracle_v1.json");
    let pre_wal = v3_root.join("anchor_journal_locked").join("s_pre.wal");
    let post_wal = v3_root.join("anchor_journal_locked").join("s_post.wal");

    let missing: Vec<String> = [
        ("YUCE_034_V3_ORACLE_ROOT", &v3_root),
        ("verify_snapshot_contract.py", &verifier_py),
        ("two_slices_oracle_v1.json", &oracle_v1),
        ("s_pre.wal", &pre_wal),
        ("s_post.wal", &post_wal),
        ("two_slices_oracle_v2.json", &oracle_v2),
    ]
    .into_iter()
    .filter(|(_, p)| !p.exists())
    .map(|(label, p)| format!("{label} ({})", p.display()))
    .collect();

    if !missing.is_empty() {
        return Err(format!("INCOMPLETE_ACCEPTANCE: required external oracle artifacts missing (portable substitution forbidden): {}", missing.join(", ")));
    }

    Ok(RequiredExternalOracles { v3_root, verifier_py, oracle_v1, oracle_v2, pre_wal, post_wal })
}

fn run_external_verifier(verifier_py: &Path, oracle_path: &Path, req_path: &Path, resp_path: &Path, out_path: &Path) -> Result<(i32, Value), String> {
    let output = std::process::Command::new("python")
        .args([
            "-I",
            "-B",
            "-X",
            "utf8",
            verifier_py.to_str().unwrap(),
            "--oracle",
            oracle_path.to_str().unwrap(),
            "--request",
            req_path.to_str().unwrap(),
            "--response",
            resp_path.to_str().unwrap(),
            "--out",
            out_path.to_str().unwrap(),
        ])
        .output()
        .map_err(|e| format!("INCOMPLETE_ACCEPTANCE: failed to invoke python verifier {}: {e}", verifier_py.display()))?;
    let code = output.status.code().unwrap_or(-1);
    let raw_out = std::fs::read(out_path).map_err(|e| {
        format!(
            "INCOMPLETE_ACCEPTANCE: missing verifier output {} (rc={code}): stdout={} stderr={} err={e}",
            out_path.display(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })?;
    let verdict: Value = serde_json::from_slice(&raw_out).map_err(|e| format!("INCOMPLETE_ACCEPTANCE: invalid verifier verdict JSON: {e}"))?;
    Ok((code, verdict))
}

fn run_strict_internal_oracle_10_of_10(v3_override: Option<PathBuf>, v2_override: Option<PathBuf>) -> Result<(), String> {
    let ext = resolve_external_oracles_strict(v3_override, v2_override)?;
    if !ext.v3_root.exists() {
        return Err("INCOMPLETE_ACCEPTANCE: v3_root disappeared".to_string());
    }

    let v1_bytes = std::fs::read(&ext.oracle_v1).map_err(|e| format!("INCOMPLETE_ACCEPTANCE: read v1 oracle: {e}"))?;
    let v2_bytes = std::fs::read(&ext.oracle_v2).map_err(|e| format!("INCOMPLETE_ACCEPTANCE: read v2 oracle: {e}"))?;
    let verifier_bytes = std::fs::read(&ext.verifier_py).map_err(|e| format!("INCOMPLETE_ACCEPTANCE: read verifier py: {e}"))?;
    let pre_bytes = std::fs::read(&ext.pre_wal).map_err(|e| format!("INCOMPLETE_ACCEPTANCE: read internal s_pre.wal: {e}"))?;
    let post_bytes = std::fs::read(&ext.post_wal).map_err(|e| format!("INCOMPLETE_ACCEPTANCE: read internal s_post.wal: {e}"))?;

    for (label, actual, expected) in [
        ("two_slices_oracle_v1.json", to_hex(&sha256(&v1_bytes)), INTERNAL_ORACLE_V1_SHA256),
        ("two_slices_oracle_v2.json", to_hex(&sha256(&v2_bytes)), INTERNAL_ORACLE_V2_SHA256),
        ("verify_snapshot_contract.py", to_hex(&sha256(&verifier_bytes)), INTERNAL_VERIFIER_PY_SHA256),
        ("s_pre.wal", to_hex(&sha256(&pre_bytes)), INTERNAL_S_PRE_WAL_SHA256),
        ("s_post.wal", to_hex(&sha256(&post_bytes)), INTERNAL_S_POST_WAL_SHA256),
    ] {
        if actual != expected {
            return Err(format!("INCOMPLETE_ACCEPTANCE: pinned SHA-256 mismatch on {label}: expected {expected}, got {actual}"));
        }
    }

    let oracle_v1: Value = serde_json::from_slice(&v1_bytes).map_err(|e| format!("INCOMPLETE_ACCEPTANCE: parse v1 oracle: {e}"))?;
    let oracle_v2: Value = serde_json::from_slice(&v2_bytes).map_err(|e| format!("INCOMPLETE_ACCEPTANCE: parse v2 oracle: {e}"))?;

    let rel_v3_v2_id = oracle_v2["symbols"]["rel_v3_v2"].as_str().unwrap().to_string();
    let claim_v3_id = oracle_v2["symbols"]["claim_v3"].as_str().unwrap().to_string();
    let obs_target_1_id = oracle_v2["symbols"]["obs_target_1"].as_str().unwrap().to_string();

    // Direct `read::fallen` parity check on locked internal `s_post.wal`.
    let (post_state, _) = AuditState::verify_states(&ext.post_wal, &mut |_, _, _| {}).unwrap();
    let read_fallen_out = read::fallen(&post_state, 0, None, Some(100));
    let read_rel_row = read_fallen_out["rows"].as_array().unwrap().iter().find(|row| row["id"] == rel_v3_v2_id).expect("read::fallen must report rel_v3_v2");
    assert_eq!(read_rel_row["fallen_by"], json!([claim_v3_id, obs_target_1_id]));

    for (slice_key, wal_p) in [("S_pre", &ext.pre_wal), ("S_post", &ext.post_wal)] {
        let sl_v2 = &oracle_v2["slices"][slice_key];
        let actual = read_snapshot_from_wal(wal_p, &SnapshotRequest::default());
        assert_single_slice_invariants(&actual, &[]);
        assert_eq!(actual["run_id"], oracle_v2["run_id"]);
        assert_eq!(actual["rules"], oracle_v2["rules"]);
        assert_eq!(actual["wal_head"], sl_v2["wal_head"]);
        assert_eq!(actual["entry_count"], sl_v2["entry_count"]);
        assert_eq!(actual["active_claims"], sl_v2["active_claims"]);
        assert_eq!(actual["weakened"], sl_v2["weakened"]);
        assert_eq!(actual["fallen"], sl_v2["fallen"]);
        assert_eq!(actual["cone_prov"]["supersedes"], sl_v2["supersedes"]);
        assert_eq!(actual["cone_prov"]["records"].as_object().unwrap().len(), sl_v2["records"].as_object().unwrap().len());
        if slice_key == "S_post" {
            let v1_rel = oracle_v1["slices"]["S_post"]["fallen"].as_array().unwrap().iter().find(|r| r["id"] == rel_v3_v2_id).unwrap();
            assert_eq!(v1_rel["fallen_by"], json!([obs_target_1_id]));
        }
    }

    let scratch = TempWalDir::new("reg05c_strict_internal_10");
    let h1 = oracle_v2["slices"]["S_pre"]["wal_head"].as_str().unwrap().to_string();
    let h2 = oracle_v2["slices"]["S_post"]["wal_head"].as_str().unwrap().to_string();
    let claim_v1 = oracle_v2["symbols"]["claim_v1"].as_str().unwrap().to_string();
    let claim_any_w = oracle_v2["symbols"]["claim_any_w"].as_str().unwrap().to_string();
    let claim_v1_short = format!("@{}", &claim_v1[..16]);

    let s_post_full_resp = read_snapshot_from_wal(&ext.post_wal, &SnapshotRequest::default());
    let s_post_targeted_req_json = json!({
        "op": "audit_snapshot",
        "targets": [claim_v1_short.clone(), claim_any_w.clone()],
        "expect_run_id": oracle_v2["run_id"],
        "expect_wal_head": h2,
        "evaluated_against_slice": "S_post"
    });
    let s_post_targeted_resp = read_snapshot_from_wal(
        &ext.post_wal,
        &SnapshotRequest {
            targets: Some(vec![claim_v1_short, claim_any_w]),
            expect_run_id: Some(oracle_v2["run_id"].as_str().unwrap().to_string()),
            expect_wal_head: Some(h2),
            ..Default::default()
        },
    );

    // 1..6: Six v2 PASS cases (both Python verifier and pure-Rust verifier must agree 100%).
    let v2_pass_cases: Vec<(&str, Value, Value)> = vec![
        (
            "v2_s_pre_full",
            json!({"op": "audit_snapshot", "evaluated_against_slice": "S_pre"}),
            read_snapshot_from_wal(&ext.pre_wal, &SnapshotRequest::default()),
        ),
        ("v2_s_post_full", json!({"op": "audit_snapshot", "evaluated_against_slice": "S_post"}), s_post_full_resp.clone()),
        ("v2_s_post_targeted_2hop", s_post_targeted_req_json.clone(), s_post_targeted_resp.clone()),
        (
            "v2_err_head_mismatch",
            json!({"op": "audit_snapshot", "expect_wal_head": h1, "evaluated_against_slice": "S_post"}),
            read_snapshot_from_wal(&ext.post_wal, &SnapshotRequest { expect_wal_head: Some(h1), ..Default::default() }),
        ),
        (
            "v2_err_run_id_mismatch",
            json!({"op": "audit_snapshot", "expect_run_id": "wrong-run-99", "evaluated_against_slice": "S_post"}),
            read_snapshot_from_wal(&ext.post_wal, &SnapshotRequest { expect_run_id: Some("wrong-run-99".into()), ..Default::default() }),
        ),
        (
            "v2_err_limit_exceeded",
            json!({"op": "audit_snapshot", "max_records": 3, "evaluated_against_slice": "S_post"}),
            read_snapshot_from_wal(&ext.post_wal, &SnapshotRequest { max_records: Some(3), ..Default::default() }),
        ),
    ];

    for (name, req_json, resp_json) in v2_pass_cases {
        let req_p = scratch.0.join(format!("{name}_req.json"));
        let resp_p = scratch.0.join(format!("{name}_resp.json"));
        let out_p = scratch.0.join(format!("{name}_verdict.json"));
        std::fs::write(&req_p, serde_json::to_vec_pretty(&req_json).unwrap()).unwrap();
        std::fs::write(&resp_p, serde_json::to_vec_pretty(&resp_json).unwrap()).unwrap();
        let (rc, py_v) = run_external_verifier(&ext.verifier_py, &ext.oracle_v2, &req_p, &resp_p, &out_p)?;
        assert_eq!(rc, 0, "expected rc=0 on {name} against v2 oracle, got rc={rc}: {py_v}");
        assert_eq!(py_v["verdict"], "PASS", "expected PASS on {name}: {py_v}");

        let rust_v = verify_payload_against_two_slices_oracle(&oracle_v2, &req_json, &resp_json);
        assert!(rust_v.verdict_pass, "pure-Rust verifier disagreed with Python PASS on {name}: {rust_v:?}");
        assert!(rust_v.failure_codes.is_empty());
    }

    // 7..8: Two v2 single-cause negative controls (both Python and Rust must return FALLEN_DETAIL_MISMATCH).
    for (ctrl_name, remaining_cause) in [("drop_claim_v3_only", obs_target_1_id.as_str()), ("drop_obs_target_1_only", claim_v3_id.as_str())] {
        let mut mutated = s_post_full_resp.clone();
        let rel_entry = mutated["fallen"].as_array_mut().unwrap().iter_mut().find(|f| f["id"] == rel_v3_v2_id).unwrap();
        rel_entry["fallen_by"] = json!([remaining_cause]);

        let req_json = json!({"op": "audit_snapshot", "evaluated_against_slice": "S_post"});
        let req_p = scratch.0.join(format!("v2_neg_{ctrl_name}_req.json"));
        let resp_p = scratch.0.join(format!("v2_neg_{ctrl_name}_resp.json"));
        let out_p = scratch.0.join(format!("v2_neg_{ctrl_name}_verdict.json"));
        std::fs::write(&req_p, serde_json::to_vec_pretty(&req_json).unwrap()).unwrap();
        std::fs::write(&resp_p, serde_json::to_vec_pretty(&mutated).unwrap()).unwrap();
        let (rc, py_v) = run_external_verifier(&ext.verifier_py, &ext.oracle_v2, &req_p, &resp_p, &out_p)?;
        assert_eq!(rc, 1, "expected rc=1 negative control on {ctrl_name}, got rc={rc}: {py_v}");
        assert_eq!(py_v["failure_codes"], json!(["FALLEN_DETAIL_MISMATCH"]));

        let rust_v = verify_payload_against_two_slices_oracle(&oracle_v2, &req_json, &mutated);
        assert!(!rust_v.verdict_pass);
        assert_eq!(rust_v.failure_codes, vec!["FALLEN_DETAIL_MISMATCH"]);
    }

    // 9..10: Two preserved frozen v1 refusals (both Python and Rust must return FALLEN_DETAIL_MISMATCH).
    for (name, req_json, resp_json) in [
        ("v1_s_post_full", json!({"op": "audit_snapshot", "evaluated_against_slice": "S_post"}), s_post_full_resp),
        ("v1_s_post_targeted_2hop", s_post_targeted_req_json, s_post_targeted_resp),
    ] {
        let req_p = scratch.0.join(format!("{name}_req.json"));
        let resp_p = scratch.0.join(format!("{name}_resp.json"));
        let out_p = scratch.0.join(format!("{name}_verdict.json"));
        std::fs::write(&req_p, serde_json::to_vec_pretty(&req_json).unwrap()).unwrap();
        std::fs::write(&resp_p, serde_json::to_vec_pretty(&resp_json).unwrap()).unwrap();
        let (rc, py_v) = run_external_verifier(&ext.verifier_py, &ext.oracle_v1, &req_p, &resp_p, &out_p)?;
        assert_eq!(rc, 1, "preserved v1 oracle must refuse S_post with rc=1 on {name}: {py_v}");
        assert_eq!(py_v["failure_codes"], json!(["FALLEN_DETAIL_MISMATCH"]));

        let rust_v = verify_payload_against_two_slices_oracle(&oracle_v1, &req_json, &resp_json);
        assert!(!rust_v.verdict_pass);
        assert_eq!(rust_v.failure_codes, vec!["FALLEN_DETAIL_MISMATCH"]);
    }

    // Confirm post-run byte immutability of all 5 external files.
    assert_eq!(v1_bytes, std::fs::read(&ext.oracle_v1).unwrap());
    assert_eq!(v2_bytes, std::fs::read(&ext.oracle_v2).unwrap());
    assert_eq!(verifier_bytes, std::fs::read(&ext.verifier_py).unwrap());
    assert_eq!(pre_bytes, std::fs::read(&ext.pre_wal).unwrap());
    assert_eq!(post_bytes, std::fs::read(&ext.post_wal).unwrap());
    Ok(())
}

#[test]
fn reg05_active_quote_seam_dead_intermediate_branch_and_portable_wal_parity() {
    // 1. Verify narrow `ActiveQuoteResolver` seam on dead intermediate branch:
    let dir = TempWalDir::new("reg05_seam");
    let mut s = AuditState::create_from_docs(&dir.wal(), &AuditOntology::base(), "run-p7a-seam", Vec::new()).unwrap();
    s.put_document("owner", "d_main", b"Live branch quote alpha.\nSurviving leaf under dead Y.\nDoomed leaf under dead Y.\n").unwrap();
    s.put_document("owner", "d_reason", b"Retract doomed leaf.\n").unwrap();

    let rep = s.submit_records_id(
        "sub-seam",
        "worker",
        "t_seam",
        &Scope { docs: vec!["d_main".into()], topic: None, ranges: Vec::new() },
        &[
            json!({"kind": "observe", "local_id": "q_live", "doc_id": "d_main", "exact_quote": "Live branch quote alpha.", "quote_at": 0}),
            json!({"kind": "observe", "local_id": "q_under_dead_y", "doc_id": "d_main", "exact_quote": "Surviving leaf under dead Y.", "quote_at": 25}),
            json!({"kind": "observe", "local_id": "q_gone", "doc_id": "d_main", "exact_quote": "Doomed leaf under dead Y.", "quote_at": 54}),
            json!({"kind": "claim", "local_id": "y_dead", "text": "Intermediate conjunction Y", "subject": "y", "stance": "confirmed", "basis_rule": "all", "based_on": ["q_under_dead_y", "q_gone"]}),
            json!({"kind": "claim", "local_id": "z_any", "text": "Top-level alternative Z", "subject": "z", "stance": "confirmed", "basis_rule": "any", "based_on": ["q_live", "y_dead"]}),
        ],
    );
    assert!(rep.error.is_none(), "{:?}", rep.error);
    let (q_live, q_under_dead_y, _q_gone, y_dead, z_any) = (rep.accepted[0], rep.accepted[1], rep.accepted[2], rep.accepted[3], rep.accepted[4]);

    s.withdraw_text_at_for("owner", "d_main", "Doomed leaf under dead Y.", 54, "d_reason").unwrap();
    s.seal().unwrap();

    assert!(s.is_grounded(&q_live));
    assert!(s.is_grounded(&q_under_dead_y));
    assert!(!s.is_grounded(&y_dead));
    assert!(s.is_grounded(&z_any));

    assert_eq!(default_active_quotes_of(&s, z_any), vec![q_live]);
    assert!(default_active_quotes_of(&s, y_dead).is_empty());

    let wal_sha_before = sha256(&std::fs::read(dir.wal()).unwrap());
    let snap_default = read_snapshot_from_wal(&dir.wal(), &SnapshotRequest::default());
    let snap_repeat = read_snapshot_from_wal(&dir.wal(), &SnapshotRequest::default());
    let (snap_custom, _) = read_snapshot_from_wal_with_provenance(&dir.wal(), &SnapshotRequest::default(), custom_empty_quote_resolver);
    let wal_sha_after = sha256(&std::fs::read(dir.wal()).unwrap());

    assert_eq!(wal_sha_before, wal_sha_after, "read_snapshot_from_wal must never mutate WAL bytes");
    assert_eq!(snap_default, snap_repeat, "repeated reads must be deterministic");
    assert_eq!(snap_default["cone_prov"]["records"][&to_hex(&z_any.0)]["active_quotes"], json!([to_hex(&q_live.0)]));
    assert_eq!(snap_custom["cone_prov"]["records"][&to_hex(&z_any.0)]["active_quotes"], json!([]));

    // 2. Portable in-tree synthetic fixture parity (zero external directories, zero silent skip):
    let (pre_wal, post_wal, oracle_path) = portable_reg05_paths();
    let pre_bytes = std::fs::read(&pre_wal).expect("shipped portable s_pre.wal must exist");
    let post_bytes = std::fs::read(&post_wal).expect("shipped portable s_post.wal must exist");
    let oracle_bytes = std::fs::read(&oracle_path).expect("shipped portable two_slices_portable_oracle_v1.json must exist");

    assert_eq!(to_hex(&sha256(&pre_bytes)), PORTABLE_S_PRE_SHA256, "portable s_pre.wal SHA-256 mismatch");
    assert_eq!(to_hex(&sha256(&post_bytes)), PORTABLE_S_POST_SHA256, "portable s_post.wal SHA-256 mismatch");
    assert_eq!(to_hex(&sha256(&oracle_bytes)), PORTABLE_ORACLE_SHA256, "portable oracle SHA-256 mismatch");

    let oracle: Value = serde_json::from_slice(&oracle_bytes).expect("valid portable oracle JSON");
    assert_eq!(oracle["slices"]["S_pre"]["anchor_wal_sha256"], PORTABLE_S_PRE_SHA256);
    assert_eq!(oracle["slices"]["S_post"]["anchor_wal_sha256"], PORTABLE_S_POST_SHA256);

    let rel_v3_v2_id = oracle["symbols"]["rel_v3_v2"].as_str().unwrap();
    let claim_v3_id = oracle["symbols"]["claim_v3"].as_str().unwrap();
    let obs_target_1_id = oracle["symbols"]["obs_target_1"].as_str().unwrap();
    let mut expected_rel_causes = vec![claim_v3_id.to_string(), obs_target_1_id.to_string()];
    expected_rel_causes.sort();

    // Verify directly against real `audit::read::fallen` on portable `s_post.wal`.
    let (post_state, _) = AuditState::verify_states(&post_wal, &mut |_, _, _| {}).unwrap();
    let read_fallen_out = read::fallen(&post_state, 0, None, Some(100));
    let read_rel_row = read_fallen_out["rows"].as_array().unwrap().iter().find(|row| row["id"] == rel_v3_v2_id).expect("read::fallen must report rel_v3_v2");
    assert_eq!(read_rel_row["fallen_by"], json!(expected_rel_causes), "real read::fallen must report both [claim_v3, obs_target_1] for rel_v3_v2");

    for (slice_key, wal_p) in [("S_pre", &pre_wal), ("S_post", &post_wal)] {
        let sl = &oracle["slices"][slice_key];
        let actual = read_snapshot_from_wal(wal_p, &SnapshotRequest::default());
        assert_single_slice_invariants(&actual, &[]);
        assert_eq!(actual["run_id"], oracle["run_id"]);
        assert_eq!(actual["rules"], oracle["rules"]);
        assert_eq!(actual["wal_head"], sl["wal_head"]);
        assert_eq!(actual["entry_count"], sl["entry_count"]);
        assert_eq!(actual["active_claims"], sl["active_claims"]);
        assert_eq!(actual["weakened"], sl["weakened"]);
        assert_eq!(actual["fallen"], sl["fallen"], "exact parity with portable oracle on {slice_key}");
        assert_eq!(actual["cone_prov"]["supersedes"], sl["supersedes"]);
        assert_eq!(actual["cone_prov"]["records"].as_object().unwrap().len(), sl["records"].as_object().unwrap().len());
    }

    // Confirm post-read immutability of all 3 shipped fixture files.
    assert_eq!(pre_bytes, std::fs::read(&pre_wal).unwrap());
    assert_eq!(post_bytes, std::fs::read(&post_wal).unwrap());
    assert_eq!(oracle_bytes, std::fs::read(&oracle_path).unwrap());
}

#[test]
fn reg05b_portable_two_slice_contract_verifier_and_negative_controls() {
    let (pre_wal, post_wal, oracle_path) = portable_reg05_paths();
    let oracle: Value = serde_json::from_slice(&std::fs::read(&oracle_path).expect("portable oracle")).expect("valid portable oracle JSON");

    let h1 = oracle["slices"]["S_pre"]["wal_head"].as_str().unwrap().to_string();
    let h2 = oracle["slices"]["S_post"]["wal_head"].as_str().unwrap().to_string();
    let run_id = oracle["run_id"].as_str().unwrap().to_string();
    let claim_v1 = oracle["symbols"]["claim_v1"].as_str().unwrap().to_string();
    let claim_any_w = oracle["symbols"]["claim_any_w"].as_str().unwrap().to_string();
    let claim_v3 = oracle["symbols"]["claim_v3"].as_str().unwrap().to_string();
    let obs_target_1 = oracle["symbols"]["obs_target_1"].as_str().unwrap().to_string();
    let obs_other_doc = oracle["symbols"]["obs_other_doc"].as_str().unwrap().to_string();
    let rel_v3_v2 = oracle["symbols"]["rel_v3_v2"].as_str().unwrap().to_string();
    let marker = oracle["unique_withdrawn_marker"].as_str().unwrap();
    let claim_v1_short = format!("@{}", &claim_v1[..16]);

    let s_pre_full_resp = read_snapshot_from_wal(&pre_wal, &SnapshotRequest::default());
    let s_post_full_resp = read_snapshot_from_wal(&post_wal, &SnapshotRequest::default());
    let s_post_targeted_req = json!({
        "op": "audit_snapshot",
        "targets": [claim_v1_short.clone(), claim_any_w.clone()],
        "expect_run_id": run_id,
        "expect_wal_head": h2,
        "evaluated_against_slice": "S_post"
    });
    let s_post_targeted_resp = read_snapshot_from_wal(
        &post_wal,
        &SnapshotRequest { targets: Some(vec![claim_v1_short, claim_any_w]), expect_run_id: Some(run_id), expect_wal_head: Some(h2), ..Default::default() },
    );
    let err_head_req = json!({"op": "audit_snapshot", "expect_wal_head": h1.clone(), "evaluated_against_slice": "S_post"});
    let err_head_resp = read_snapshot_from_wal(&post_wal, &SnapshotRequest { expect_wal_head: Some(h1), ..Default::default() });
    let err_run_req = json!({"op": "audit_snapshot", "expect_run_id": "wrong-portable-run-99", "evaluated_against_slice": "S_post"});
    let err_run_resp = read_snapshot_from_wal(&post_wal, &SnapshotRequest { expect_run_id: Some("wrong-portable-run-99".into()), ..Default::default() });
    let err_limit_req = json!({"op": "audit_snapshot", "max_records": 3, "evaluated_against_slice": "S_post"});
    let err_limit_resp = read_snapshot_from_wal(&post_wal, &SnapshotRequest { max_records: Some(3), ..Default::default() });

    // Part A: 6 positive portable contract cases MUST all PASS.
    for (name, req_json, resp_json, expected_slice) in [
        ("portable_s_pre_full", json!({"op": "audit_snapshot", "evaluated_against_slice": "S_pre"}), s_pre_full_resp, Some("S_pre")),
        ("portable_s_post_full", json!({"op": "audit_snapshot", "evaluated_against_slice": "S_post"}), s_post_full_resp.clone(), Some("S_post")),
        ("portable_s_post_targeted_2hop", s_post_targeted_req.clone(), s_post_targeted_resp.clone(), Some("S_post")),
        ("portable_err_head_mismatch", err_head_req.clone(), err_head_resp.clone(), None),
        ("portable_err_run_id_mismatch", err_run_req, err_run_resp, None),
        ("portable_err_limit_exceeded", err_limit_req, err_limit_resp, None),
    ] {
        let v = verify_payload_against_two_slices_oracle(&oracle, &req_json, &resp_json);
        assert!(v.verdict_pass, "portable contract case {name} must PASS, got {v:?}");
        assert!(v.failure_codes.is_empty());
        assert_eq!(v.matched_slice.as_deref(), expected_slice);
    }

    // Part B: 9 negative controls proving portable REG-05 assertions genuinely catch contract violations.
    let s_post_full_req = json!({"op": "audit_snapshot", "evaluated_against_slice": "S_post"});

    // 1 & 2: Single-cause removal on `rel_v3_v2.fallen_by` (full `S_post`) MUST fail with `FALLEN_DETAIL_MISMATCH`.
    for (ctrl_name, remaining_cause) in [("drop_claim_v3_only", obs_target_1.as_str()), ("drop_obs_target_1_only", claim_v3.as_str())] {
        let mut mutated = s_post_full_resp.clone();
        let rel_entry = mutated["fallen"].as_array_mut().unwrap().iter_mut().find(|f| f["id"] == rel_v3_v2).unwrap();
        rel_entry["fallen_by"] = json!([remaining_cause]);
        let v = verify_payload_against_two_slices_oracle(&oracle, &s_post_full_req, &mutated);
        assert!(!v.verdict_pass, "negative control {ctrl_name} must FAIL");
        assert_eq!(v.failure_codes, vec!["FALLEN_DETAIL_MISMATCH"], "unexpected codes on {ctrl_name}: {v:?}");
    }

    // 3: Single-cause removal on targeted 2-hop `S_post` MUST fail with `FALLEN_DETAIL_MISMATCH`.
    {
        let mut mutated = s_post_targeted_resp.clone();
        let rel_entry = mutated["fallen"].as_array_mut().unwrap().iter_mut().find(|f| f["id"] == rel_v3_v2).unwrap();
        rel_entry["fallen_by"] = json!([obs_target_1]);
        let v = verify_payload_against_two_slices_oracle(&oracle, &s_post_targeted_req, &mutated);
        assert!(!v.verdict_pass);
        assert_eq!(v.failure_codes, vec!["FALLEN_DETAIL_MISMATCH"]);
    }

    // 4: Leaking a 10-byte substring of withdrawn marker in redacted `obs_target_1` MUST fail with `WITHDRAWN_QUOTE_LEAKED`.
    {
        let mut mutated = s_post_full_resp.clone();
        let snippet: String = marker.chars().take(10).collect();
        mutated["cone_prov"]["records"][&obs_target_1]["quote"] = json!(snippet);
        let v = verify_payload_against_two_slices_oracle(&oracle, &s_post_full_req, &mutated);
        assert!(!v.verdict_pass);
        assert!(v.failure_codes.contains(&"WITHDRAWN_QUOTE_LEAKED"), "got {:?}", v.failure_codes);
    }

    // 5: Over-redacting standing cross-document coincidence `obs_other_doc` MUST fail with `STANDING_OBSERVE_QUOTE_CORRUPTED_OR_OVERREDACTED`.
    {
        let mut mutated = s_post_full_resp.clone();
        mutated["cone_prov"]["records"][&obs_other_doc].as_object_mut().unwrap().remove("quote");
        let v = verify_payload_against_two_slices_oracle(&oracle, &s_post_full_req, &mutated);
        assert!(!v.verdict_pass);
        assert_eq!(v.failure_codes, vec!["STANDING_OBSERVE_QUOTE_CORRUPTED_OR_OVERREDACTED"]);
    }

    // 6: Dropping 2-hop transitive `rel_v3_v2` from targeted `S_post` `cone_prov.supersedes` MUST fail with `MISSING_TRANSITIVE_SUPERSEDES`.
    {
        let mut mutated = s_post_targeted_resp.clone();
        mutated["cone_prov"]["supersedes"].as_array_mut().unwrap().retain(|e| e["id"] != rel_v3_v2);
        let v = verify_payload_against_two_slices_oracle(&oracle, &s_post_targeted_req, &mutated);
        assert!(!v.verdict_pass);
        assert!(v.failure_codes.contains(&"MISSING_TRANSITIVE_SUPERSEDES"), "got {:?}", v.failure_codes);
    }

    // 7: Leaking an actionable field (`active_claims`) in a fail-closed error envelope MUST fail with `ERROR_LEAKS_ACTIONABLE_DATA`.
    {
        let mut mutated = err_head_resp;
        mutated.as_object_mut().unwrap().insert("active_claims".to_string(), json!([]));
        let v = verify_payload_against_two_slices_oracle(&oracle, &err_head_req, &mutated);
        assert!(!v.verdict_pass);
        assert_eq!(v.failure_codes, vec!["ERROR_LEAKS_ACTIONABLE_DATA"]);
    }

    // 8: Mixed-slice torn state (`claim_v3.grounded = true` from `S_pre` inside `S_post`) MUST fail with `MIXED_SLICE_TORN_STATE`.
    {
        let mut mutated = s_post_full_resp.clone();
        mutated["cone_prov"]["records"][&claim_v3]["grounded"] = json!(true);
        let v = verify_payload_against_two_slices_oracle(&oracle, &s_post_full_req, &mutated);
        assert!(!v.verdict_pass);
        assert!(v.failure_codes.contains(&"MIXED_SLICE_TORN_STATE"), "got {:?}", v.failure_codes);
    }

    // 9: `active_claims` / `fallen` overlap MUST fail with `ACTIVE_FALLEN_OVERLAP`.
    {
        let mut mutated = s_post_full_resp;
        mutated["active_claims"].as_array_mut().unwrap().push(json!(claim_v3));
        let v = verify_payload_against_two_slices_oracle(&oracle, &s_post_full_req, &mutated);
        assert!(!v.verdict_pass);
        assert!(v.failure_codes.contains(&"ACTIVE_FALLEN_OVERLAP"), "got {:?}", v.failure_codes);
    }
}

#[test]
fn reg05c_strict_internal_oracle_mode_and_missing_data_guard() {
    // 1. Always prove fail-closed behavior of the strict external oracle resolver (never substitutes portable fixtures):
    let scratch = TempWalDir::new("missing");
    let missing_v3 = scratch.0.join("absent");
    let missing_v2 = scratch.0.join("absent.json");
    for (root, file, name) in [
        (None, Some(missing_v2.clone()), "YUCE_034_V3_ORACLE_ROOT"),
        (Some(missing_v3.clone()), None, "YUCE_034_ORACLE_V2_PATH"),
        (Some(missing_v3.clone()), Some(PathBuf::new()), "YUCE_034_ORACLE_V2_PATH"),
    ] {
        let err = resolve_external_oracles_strict(root, file).err().expect("a missing path must fail closed");
        assert!(err.starts_with("INCOMPLETE_ACCEPTANCE:") && err.contains(name), "{err}");
    }
    let err = run_strict_internal_oracle_10_of_10(Some(missing_v3), Some(missing_v2))
        .expect_err("missing external oracle set must return Err(INCOMPLETE_ACCEPTANCE), never substitute portable fixture");
    assert!(err.starts_with("INCOMPLETE_ACCEPTANCE:"), "expected INCOMPLETE_ACCEPTANCE prefix, got: {err}");
    assert!(err.contains("YUCE_034_V3_ORACLE_ROOT"), "error must name missing v3 root: {err}");
    assert!(err.contains("two_slices_oracle_v2.json"), "error must name missing v2 oracle: {err}");

    let empty_err = resolve_external_oracles_strict(Some(PathBuf::new()), None).err().expect("empty override must fail closed");
    assert!(empty_err.starts_with("INCOMPLETE_ACCEPTANCE:"));

    let bad_flag_err = parse_strict_internal_flag(Some("maybe"), false).expect_err("invalid flag value must fail closed");
    assert!(bad_flag_err.starts_with("INCOMPLETE_ACCEPTANCE:"));
    assert!(!parse_strict_internal_flag(None, false).unwrap());
    assert!(!parse_strict_internal_flag(Some("0"), false).unwrap());
    assert!(parse_strict_internal_flag(Some("1"), false).unwrap());
    assert!(parse_strict_internal_flag(None, true).unwrap());
    assert!(parse_strict_internal_flag(Some("0"), true).unwrap());

    // 2. When strict internal acceptance is explicitly requested via environment variables, run all 10/10 external
    //    `v2` (`52200b86...`) + frozen `v1` (`49fced63...`) outcomes without portable substitution. Missing data panics
    //    with `INCOMPLETE_ACCEPTANCE:` so `cargo test` exits with code 101.
    let requested = strict_internal_oracle_requested_from_env().unwrap_or_else(|e| panic!("{e}"));
    if requested {
        let v3_env = std::env::var_os("YUCE_034_V3_ORACLE_ROOT").map(PathBuf::from);
        let v2_env = std::env::var_os("YUCE_034_ORACLE_V2_PATH").map(PathBuf::from);
        run_strict_internal_oracle_10_of_10(v3_env, v2_env).unwrap_or_else(|e| panic!("{e}"));
    }
}
