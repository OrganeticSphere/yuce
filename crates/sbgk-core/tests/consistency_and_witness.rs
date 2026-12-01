//! Integration tests for `SPEC_SEAL_CONSISTENCY_AND_WITNESS_v1` (draft 4):
//! verifies all 59 vectors in `verifier/inputs/consistency/vectors.json`, byte-for-byte
//! prover agreement with the vectors, minimal first seal (frame 1, tree_size 2), step-6
//! reachability, failure report fields, non-canonical `R` rejection in `verify_strict`,
//! ordering guarantees, and strict JSON / witness edge mutations.

use ed25519_dalek::{Signature, SigningKey};
use sbgk_core::audit::consistency;
use sbgk_core::audit::onto::AuditOntology;
use sbgk_core::audit::sign::{self, CheckpointExpect, NoteSigner, WitnessSigner, WitnessVerifier};
use sbgk_core::audit::state::{AuditState, GenesisSpec};
use sbgk_core::audit::Scope;
use sbgk_core::hash::{from_hex, sha256, to_hex};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap().to_path_buf()
}

fn inputs_root() -> PathBuf {
    repo_root().join("verifier/inputs")
}

fn load_vectors() -> Value {
    let path = inputs_root().join("consistency/vectors.json");
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    serde_json::from_str(&raw).expect("valid vectors.json")
}

#[test]
fn all_checkpoint_vectors_match_spec() {
    let data = load_vectors();
    let list = data["checkpoint_vectors"].as_array().unwrap();
    assert_eq!(list.len(), 7);
    for v in list {
        let id = v["id"].as_str().unwrap();
        let body = v["checkpoint_body"].as_str().unwrap();
        let want_verdict = v["expected_verdict"].as_str().unwrap();
        let want_code = v["expected_code"].as_str();
        match sign::parse_checkpoint_strict(body) {
            Ok((origin, size, root)) => {
                assert_eq!(want_verdict, "PASS", "{id}: expected FAIL({want_code:?}), got PASS");
                if let Some(eo) = v["expected_origin"].as_str() {
                    assert_eq!(origin, eo, "{id}: origin");
                }
                if let Some(es) = v["expected_size"].as_u64() {
                    assert_eq!(size, es as usize, "{id}: size");
                }
                if let Some(er) = v["expected_root"].as_str() {
                    assert_eq!(to_hex(&root), er, "{id}: root");
                }
                if let Some(wal_rel) = v["wal"].as_str() {
                    let sf = v["seal_frame"].as_u64().unwrap() as usize;
                    let exported = consistency::export_checkpoint(&inputs_root().join(wal_rel), Some(sf), None).unwrap();
                    assert_eq!(exported.text, body, "{id}: export_checkpoint body differs from vector");
                    assert_eq!(exported.origin, origin, "{id}: exported origin");
                    assert_eq!(exported.tree_size, size, "{id}: exported tree_size");
                    assert_eq!(exported.tree_root, root, "{id}: exported tree_root");
                }
                if let Some(signed_note) = v["signed_note"].as_str() {
                    let opened = sign::open_note_strict(signed_note.as_bytes()).unwrap();
                    assert_eq!(opened.body, body, "{id}: signed_note body");
                }
            }
            Err(e) => {
                assert_eq!(want_verdict, "FAIL", "{id}: expected PASS, got FAIL({})", e.code);
                assert_eq!(Some(e.code), want_code, "{id}: failure code mismatch ({})", e.detail);
            }
        }
    }
}

#[test]
fn all_consistency_vectors_match_spec_and_prover_reproduces_positive_vectors_byte_for_byte() {
    let data = load_vectors();
    let list = data["consistency_vectors"].as_array().unwrap();
    assert_eq!(list.len(), 25);
    for v in list {
        let id = v["id"].as_str().unwrap();
        let proof_raw = v["proof_json"].as_str().unwrap().as_bytes();
        let cp1 = v["first_checkpoint"].as_str().map(str::as_bytes);
        let cp2 = v["second_checkpoint"].as_str().map(str::as_bytes);
        let wal_path = v["wal"].as_str().map(|rel| inputs_root().join(rel));
        let want_verdict = v["expected_verdict"].as_str().unwrap();
        let want_code = v["expected_code"].as_str();

        let report = consistency::verify(proof_raw, cp1, cp2, wal_path.as_deref());
        assert_eq!(report["format"], consistency::REPORT_FORMAT, "{id}");
        assert_eq!(report["verdict"].as_str(), Some(want_verdict), "{id}: report={report}");
        let got_code = report["failure"].as_object().and_then(|f| f["code"].as_str());
        assert_eq!(got_code, want_code, "{id}: report={report}");

        // For every positive vector tied to a real WAL, consistency::build must reproduce proof_json byte for byte.
        if want_verdict == "PASS" {
            if let Some(wal) = &wal_path {
                let parsed: Value = serde_json::from_slice(proof_raw).unwrap();
                let s1 = parsed["first"]["seal_frame"].as_u64().unwrap() as usize;
                let s2 = parsed["second"]["seal_frame"].as_u64().unwrap() as usize;
                let built = consistency::build(wal, s1, s2).unwrap_or_else(|e| panic!("{id}: build failed: {e:?}"));
                assert_eq!(consistency::to_file(&built), proof_raw, "{id}: built proof differs byte for byte from vector");
            }
        }
    }

    // All step-6 WAL-binding negative vectors MUST pass offline (proving step 6 is genuinely exercised).
    for id in ["V-CON-13", "V-CON-15", "V-CON-16", "V-CON-24", "V-CON-25"] {
        let vec_entry = list.iter().find(|v| v["id"] == id).unwrap();
        let offline = consistency::verify(vec_entry["proof_json"].as_str().unwrap().as_bytes(), None, None, None);
        assert_eq!(offline["verdict"], "PASS", "{id} should pass offline before step-6 WAL check: {offline}");
    }
}

#[test]
fn all_witness_vectors_match_spec() {
    let data = load_vectors();
    let list = data["witness_vectors"].as_array().unwrap();
    assert_eq!(list.len(), 27);
    for v in list {
        let id = v["id"].as_str().unwrap();
        let note = v["note"].as_str().unwrap().as_bytes();
        let vkeys: Vec<String> = v["witness_vkeys"].as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect();
        let quorum = v["quorum"].as_u64().unwrap() as usize;
        let expect_obj = &v["expect"];
        let expect = CheckpointExpect {
            origin: expect_obj["origin"].as_str().map(str::to_string),
            size: expect_obj["size"].as_u64().map(|n| n as usize),
            root: expect_obj["root"].as_str().map(|h| from_hex(h).unwrap()),
        };
        let now = v["now"].as_u64();
        let max_skew = v["max_skew"].as_u64().unwrap_or(0);
        let want_verdict = v["expected_verdict"].as_str().unwrap();
        let want_code = v["expected_code"].as_str();

        let report =
            sign::verify_witness_cosignatures(note, &vkeys, quorum, &expect, now, max_skew).unwrap_or_else(|e| panic!("{id}: unexpected usage error: {e}"));
        assert_eq!(report["format"], "yuce-witness-report/1", "{id}");
        assert_eq!(report["verdict"].as_str(), Some(want_verdict), "{id}: report={report}");
        let got_code = report["failure"].as_object().and_then(|f| f["code"].as_str());
        assert_eq!(got_code, want_code, "{id}: report={report}");

        // SPEC-DEFECT-29: verify V-WIT-19 fails specifically for y >= p (not key length),
        // and V-WIT-24 fails for key length (not y >= p).
        if id == "V-WIT-19" {
            let detail = report["failure"]["detail"].as_str().unwrap();
            assert!(detail.contains("y >= 2^255 - 19"), "V-WIT-19 must fail for y >= p, got: {detail}");
        }
        if id == "V-WIT-24" {
            let detail = report["failure"]["detail"].as_str().unwrap();
            assert!(!detail.contains("y >= 2^255 - 19"), "V-WIT-24 must fail for length, got: {detail}");
        }
        // SPEC-DEFECT-30: V-WIT-16 verifies witness-1 before witness-2 fails, so verified_witnesses has 1 entry.
        if id == "V-WIT-16" {
            let vw = report["verified_witnesses"].as_array().unwrap();
            assert_eq!(vw.len(), 1, "V-WIT-16 must keep witnesses verified prior to failure: {report}");
            assert_eq!(vw[0]["name"], "witness.example/v1");
            assert_eq!(report["origin"], "yuce/reference-small");
            assert_eq!(report["tree_size"], 3);
            assert_eq!(report["quorum"], 1);
            assert_eq!(report["timestamp_bound"], "checked");
        }
        // SPEC-DEFECT-35: V-WIT-27 rejects non-canonical R (y >= p).
        if id == "V-WIT-27" {
            let detail = report["failure"]["detail"].as_str().unwrap();
            assert!(detail.contains("y >= 2^255 - 19"), "V-WIT-27 must reject non-canonical R, got: {detail}");
        }

        if let Some(tb) = v["expected_timestamp_bound"].as_str() {
            assert_eq!(report["timestamp_bound"].as_str(), Some(tb), "{id}");
            if tb == "not_checked" {
                let nv = report["not_verified"].as_array().unwrap();
                assert!(nv.iter().any(|x| x == "witness_timestamp_not_bounded"), "{id}: missing not_verified item");
            }
        }
        if let Some(want_ts) = v["expected_timestamps"].as_array() {
            let got_ts: Vec<u64> = report["verified_witnesses"].as_array().unwrap().iter().map(|w| w["timestamp"].as_u64().unwrap()).collect();
            let exp_ts: Vec<u64> = want_ts.iter().map(|x| x.as_u64().unwrap()).collect();
            assert_eq!(got_ts, exp_ts, "{id}: timestamps");
        }
    }
}

#[test]
fn minimal_first_seal_at_frame_1_and_witness_cosignature_round_trip() {
    let dir = std::env::temp_dir().join(format!("yuce_p2_core_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let wal = dir.join("run.wal");

    let spec = GenesisSpec { questions: json!([]), settings: json!({"format": "fixture"}), operator_meta: None };
    let mut s = AuditState::create_with(&wal, &AuditOntology::base(), &[("d".to_string(), b"Minimal line.\n".to_vec())], "min-first-seal", sha256(b"m"), &spec)
        .unwrap();
    // Seal 1 immediately after genesis: seal_frame = 1, tree_size = 2 (power of two).
    s.seal().unwrap();
    let scope = Scope { docs: vec!["d".into()], topic: Some("t".into()), ranges: Vec::new() };
    let r = s.submit_records_id(
        "a",
        "worker",
        "a",
        &scope,
        &[json!({"kind": "observe", "local_id": "o", "doc_id": "d", "exact_quote": "Minimal line.", "terms": ["t"]})],
    );
    assert!(r.error.is_none());
    // Seal 2 at frame 3: tree_size = 4.
    s.seal().unwrap();
    s.close_run().unwrap();
    drop(s);

    let proof = consistency::build(&wal, 1, 3).unwrap();
    let proof_bytes = consistency::to_file(&proof);
    let op = NoteSigner::generate("op.example/yuce").unwrap();
    let cp1 = consistency::export_checkpoint(&wal, Some(1), Some(&op)).unwrap();
    let cp2 = consistency::export_checkpoint(&wal, Some(3), Some(&op)).unwrap();
    assert_eq!((cp1.tree_size, cp2.tree_size), (2, 4));

    let rep = consistency::verify(&proof_bytes, Some(cp1.text.as_bytes()), Some(cp2.text.as_bytes()), Some(&wal));
    assert_eq!(rep["verdict"], "PASS", "{rep}");
    assert_eq!(rep["proof_len"], 1);

    // Prover refusal codes
    assert_eq!(consistency::build(&wal, 3, 1).unwrap_err().code, "CONSISTENCY_ORDER");
    assert_eq!(consistency::build(&wal, 1, 99).unwrap_err().code, "CONSISTENCY_SIZE_EXCEEDS_JOURNAL");
    assert_eq!(consistency::build(&wal, 2, 3).unwrap_err().code, "CONSISTENCY_NOT_A_SEAL");
    assert_eq!(consistency::build(&wal, 1, 4).unwrap_err().code, "CONSISTENCY_NOT_A_SEAL");

    // Witness cosignature added onto operator-signed checkpoint
    let w_signer = WitnessSigner::from_seed("witness.example/min", &sha256(b"min-wit-seed")).unwrap();
    let raw_body = consistency::export_checkpoint(&wal, Some(3), None).unwrap().text;
    let cosigned = format!("{}{}", cp2.text, w_signer.cosign_line(&raw_body, 1_795_737_600).unwrap());
    let w_rep = sign::verify_witness_cosignatures(
        cosigned.as_bytes(),
        &[w_signer.verifier().text()],
        1,
        &CheckpointExpect { origin: Some(cp2.origin.clone()), size: Some(cp2.tree_size), root: Some(cp2.tree_root) },
        Some(1_795_737_610),
        0,
    )
    .unwrap();
    assert_eq!(w_rep["verdict"], "PASS", "{w_rep}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn strict_json_and_witness_edge_mutations_are_refused_with_exact_codes() {
    let data = load_vectors();
    let v1_raw = data["consistency_vectors"][0]["proof_json"].as_str().unwrap();

    // BOM, duplicate key, lone surrogate, unsafe integer >= 2^53
    let mut with_bom = vec![0xef, 0xbb, 0xbf];
    with_bom.extend_from_slice(v1_raw.as_bytes());
    assert_eq!(consistency::verify(&with_bom, None, None, None)["failure"]["code"], "CONSISTENCY_FORM");

    let dup_key = v1_raw.replacen("\"format\":\"yuce-consistency/1\"", "\"format\":\"yuce-consistency/1\",\"format\":\"yuce-consistency/1\"", 1);
    assert_eq!(consistency::verify(dup_key.as_bytes(), None, None, None)["failure"]["code"], "CONSISTENCY_FORM");

    let lone_surr = v1_raw.replacen("yuce/reference-small", "yuce/\\uD800bad", 1);
    assert_eq!(consistency::verify(lone_surr.as_bytes(), None, None, None)["failure"]["code"], "CONSISTENCY_FORM");

    let big_int = v1_raw.replacen("\"seal_frame\":2", "\"seal_frame\":9007199254740992", 1);
    assert_eq!(consistency::verify(big_int.as_bytes(), None, None, None)["failure"]["code"], "CONSISTENCY_FORM");

    // Witness key edge cases: operator 0x01 vkey refused, ambiguous pair refused, order check,
    // non-canonical y >= p and off-curve y = 2 refused, timestamp >= 2^53 refused, quorum usage errors.
    let v_wit1 = &data["witness_vectors"][0];
    let note = v_wit1["note"].as_str().unwrap().as_bytes();
    let op_vkey = data["test_keys"]["operator_1"]["vkey"].as_str().unwrap().to_string();
    let r_alg = sign::verify_witness_cosignatures(note, &[op_vkey], 1, &CheckpointExpect::default(), None, 0).unwrap();
    assert_eq!(r_alg["failure"]["code"], "WITNESS_KEY_INVALID");

    // SPEC-DEFECT-29: non-canonical y = 3 + p (valid 33-byte length and key_id 38f503b3),
    // wrong-length 34-byte key, and off-curve y = 2 rejected directly by WitnessVerifier::parse
    let non_canon = "noncanon.example/v1+38f503b3+BPD///////////////////////////////////////9/";
    let wrong_len = "wronglen.example/v1+ee3dc6da+BPD/////////////////////////////////////////fw==";
    let off_curve = "offcurve.example/v1+9b2c544c+BAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let err_non_canon = WitnessVerifier::parse(non_canon).unwrap_err();
    assert_eq!(err_non_canon.code, "WITNESS_KEY_INVALID");
    assert!(err_non_canon.detail.contains("y >= 2^255 - 19"), "unexpected detail: {}", err_non_canon.detail);
    let err_wrong_len = WitnessVerifier::parse(wrong_len).unwrap_err();
    assert_eq!(err_wrong_len.code, "WITNESS_KEY_INVALID");
    assert!(!err_wrong_len.detail.contains("y >= 2^255 - 19"), "unexpected detail: {}", err_wrong_len.detail);
    assert_eq!(WitnessVerifier::parse(off_curve).unwrap_err().code, "WITNESS_KEY_INVALID");

    // P2-6 & P2-3 Case B: real 32-bit key_id collision pair (3b36b340) and step-1 validation order
    let ambig_a = "ambig.example/v1+3b36b340+BCjcAgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQ".to_string();
    let ambig_b = "ambig.example/v1+3b36b340+BOukAwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQ".to_string();
    let r_ambig = sign::verify_witness_cosignatures(note, &[ambig_a.clone(), ambig_b.clone()], 1, &CheckpointExpect::default(), None, 0).unwrap();
    assert_eq!(r_ambig["failure"]["code"], "WITNESS_KEY_AMBIGUOUS");
    let r_order =
        sign::verify_witness_cosignatures(note, &[ambig_a, ambig_b, "not-a-valid-vkey".to_string()], 1, &CheckpointExpect::default(), None, 0).unwrap();
    assert_eq!(r_order["failure"]["code"], "WITNESS_KEY_INVALID");

    // P2-5: quorum bounds & post-dedup quorum > distinct trusted witnesses return Err (usage error, exit 2)
    let w1_vkey = data["test_keys"]["witness_1"]["vkey"].as_str().unwrap().to_string();
    assert!(sign::verify_witness_cosignatures(note, &[], 1, &CheckpointExpect::default(), None, 0).is_err());
    assert!(sign::verify_witness_cosignatures(note, std::slice::from_ref(&w1_vkey), 0, &CheckpointExpect::default(), None, 0).is_err());
    assert!(sign::verify_witness_cosignatures(note, std::slice::from_ref(&w1_vkey), 2, &CheckpointExpect::default(), None, 0).is_err());
    assert!(sign::verify_witness_cosignatures(note, &[w1_vkey.clone(), w1_vkey.clone()], 2, &CheckpointExpect::default(), None, 0).is_err());

    // Timestamp >= 2^53 (2^53 = 9007199254740992)
    let w = WitnessSigner::from_seed("witness.example/ts53", &sha256(b"ts53-seed")).unwrap();
    let body = data["checkpoint_vectors"][0]["checkpoint_body"].as_str().unwrap();
    let huge_note = w.cosign(body, 1u64 << 53).unwrap();
    let r_ts = sign::verify_witness_cosignatures(huge_note.as_bytes(), &[w.verifier().text()], 1, &CheckpointExpect::default(), None, 0).unwrap();
    assert_eq!(r_ts["failure"]["code"], "WITNESS_TIMESTAMP_FUTURE");

    // Valid WitnessVerifier::parse round-trip with '+' in base64 and C1 control U+0080 in name
    let parsed = WitnessVerifier::parse(&w1_vkey).unwrap();
    assert_eq!(parsed.text(), w1_vkey);
    let wc1_vkey = data["test_keys"]["witness_c1"]["vkey"].as_str().unwrap();
    assert_eq!(WitnessVerifier::parse(wc1_vkey).unwrap().text(), wc1_vkey);

    // P2-1: export_checkpoint reports CONSISTENCY_SIZE_EXCEEDS_JOURNAL for out-of-range seal (including usize::MAX)
    // on a valid journal, while still reporting CONSISTENCY_JOURNAL_FAILED on a corrupt short journal.
    let valid_wal = inputs_root().join("valid/withdrawal-version-close.wal");
    assert_eq!(consistency::export_checkpoint(&valid_wal, Some(99), None).unwrap_err().code, "CONSISTENCY_SIZE_EXCEEDS_JOURNAL");
    assert_eq!(consistency::export_checkpoint(&valid_wal, Some(usize::MAX), None).unwrap_err().code, "CONSISTENCY_SIZE_EXCEEDS_JOURNAL");
    let corrupt_wal = inputs_root().join("corrupt/tampered-prev-hash.wal");
    assert_eq!(consistency::export_checkpoint(&corrupt_wal, Some(99), None).unwrap_err().code, "CONSISTENCY_JOURNAL_FAILED");
}

#[test]
fn witness_failure_report_fields_and_non_canonical_r_in_verify_strict() {
    let data = load_vectors();
    let v_wit1 = &data["witness_vectors"][0];
    let note1 = v_wit1["note"].as_str().unwrap().as_bytes();
    let w1_vkey = data["test_keys"]["witness_1"]["vkey"].as_str().unwrap().to_string();
    let w2_vkey = data["test_keys"]["witness_2"]["vkey"].as_str().unwrap().to_string();

    // SPEC-DEFECT-30 (step 6 WITNESS_SIGNATURE_MISSING): 1 of 2 witnesses verified before quorum fails.
    let rep_quorum_fail = sign::verify_witness_cosignatures(note1, &[w1_vkey.clone(), w2_vkey], 2, &CheckpointExpect::default(), None, 0).unwrap();
    assert_eq!(rep_quorum_fail["verdict"], "FAIL");
    assert_eq!(rep_quorum_fail["failure"]["code"], "WITNESS_SIGNATURE_MISSING");
    assert_eq!(rep_quorum_fail["origin"], "yuce/reference-small");
    assert_eq!(rep_quorum_fail["tree_size"], 3);
    assert_eq!(rep_quorum_fail["quorum"], 2);
    assert_eq!(rep_quorum_fail["verified_witnesses"].as_array().unwrap().len(), 1);
    assert_eq!(rep_quorum_fail["verified_witnesses"][0]["name"], "witness.example/v1");
    assert_eq!(rep_quorum_fail["timestamp_bound"], "not_checked");
    assert!(rep_quorum_fail["not_verified"].as_array().unwrap().iter().any(|v| v == "witness_timestamp_not_bounded"));

    // SPEC-DEFECT-30 (failure before step 3): origin/tree_size/tree_root are null, verified_witnesses is [].
    let rep_note_fail = sign::verify_witness_cosignatures(b"bad-note", std::slice::from_ref(&w1_vkey), 1, &CheckpointExpect::default(), Some(100), 0).unwrap();
    assert_eq!(rep_note_fail["verdict"], "FAIL");
    assert_eq!(rep_note_fail["failure"]["code"], "NOTE_FORM");
    assert!(rep_note_fail["origin"].is_null());
    assert!(rep_note_fail["tree_size"].is_null());
    assert!(rep_note_fail["tree_root"].is_null());
    assert_eq!(rep_note_fail["quorum"], 1);
    assert_eq!(rep_note_fail["verified_witnesses"].as_array().unwrap().len(), 0);
    assert_eq!(rep_note_fail["timestamp_bound"], "checked");

    // SPEC-DEFECT-30 (consistency checked_against means "supplied", even on CONSISTENCY_FORM failure).
    let cp1 = data["checkpoint_vectors"][0]["checkpoint_body"].as_str().unwrap().as_bytes();
    let rep_con_fail = consistency::verify(b"{not-json", Some(cp1), None, None);
    assert_eq!(rep_con_fail["verdict"], "FAIL");
    assert_eq!(rep_con_fail["failure"]["code"], "CONSISTENCY_FORM");
    assert_eq!(rep_con_fail["checked_against"], json!({"first_checkpoint": true, "second_checkpoint": false, "wal": false}));
    assert!(rep_con_fail["origin"].is_null());

    // SPEC-DEFECT-35: verify directly that ed25519-dalek's `verify_strict` rejects signatures whose R has y >= p.
    let v_wit27 = data["witness_vectors"].as_array().unwrap().iter().find(|v| v["id"] == "V-WIT-27").unwrap();
    let opened27 = sign::open_note_strict(v_wit27["note"].as_str().unwrap().as_bytes()).unwrap();
    let payload27 = &opened27.signatures[0].2;
    let ts27 = u64::from_be_bytes(payload27[0..8].try_into().unwrap());
    let sig27_bytes: [u8; 64] = payload27[8..72].try_into().unwrap();
    let msg27 = format!("cosignature/v1\ntime {ts27}\n{}", opened27.body);
    let wit1_sk = SigningKey::from_bytes(&sha256(b"yuce-v032-test-witness-1"));
    let wit1_vk = wit1_sk.verifying_key();
    // Case A: R encodes y = 1 + p (non-canonical identity) with mathematically computed S = (k * a) mod L.
    assert_eq!(sig27_bytes[0], 0xee);
    assert_eq!(sig27_bytes[31], 0x7f);
    assert!(wit1_vk.verify_strict(msg27.as_bytes(), &Signature::from_bytes(&sig27_bytes)).is_err());
    // Case B: R encodes y = 3 + p (non-canonical non-small-order curve point) with canonical S = 1.
    let mut sig_y3p = [0u8; 64];
    sig_y3p[0] = 0xf0;
    sig_y3p[1..31].fill(0xff);
    sig_y3p[31] = 0x7f;
    sig_y3p[32] = 1;
    assert!(wit1_vk.verify_strict(msg27.as_bytes(), &Signature::from_bytes(&sig_y3p)).is_err());
}
