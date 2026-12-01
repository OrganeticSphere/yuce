//! CLI integration tests for `sbgk audit-consistency`, `audit-consistency-verify`,
//! `audit-checkpoint`, and `audit-witness-verify` (`SPEC_SEAL_CONSISTENCY_AND_WITNESS_v1`, draft 3).

use sbgk_core::audit::sign::WitnessSigner;
use sbgk_core::hash::sha256;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_sbgk");

fn inputs_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap().join("verifier/inputs")
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sbgk_cli_p2_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn cli_end_to_end_consistency_checkpoint_and_witness_verify() {
    let dir = temp_dir("e2e");
    let wal = inputs_root().join("valid/withdrawal-version-close.wal");
    let key_file = dir.join("op.key");

    // 1. Keygen
    let kg = Command::new(BIN).args(["keygen", "--name", "op.example/cli", "--out", key_file.to_str().unwrap()]).output().unwrap();
    assert!(kg.status.success(), "keygen failed: {}", String::from_utf8_lossy(&kg.stderr));
    let kg_json: Value = serde_json::from_slice(&kg.stdout).unwrap();
    let op_vkey = kg_json["verifier_key"].as_str().unwrap().to_string();

    // 2. audit-checkpoint (signed) matches audit-sign byte for byte
    let sign_dir = dir.join("signed_all");
    let as_out = Command::new(BIN)
        .args(["audit-sign", "--wal", wal.to_str().unwrap(), "--signing-key", key_file.to_str().unwrap(), "--out", sign_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(as_out.status.success(), "audit-sign failed");

    let cp2_path = dir.join("cp-seal-2.txt");
    let cp6_path = dir.join("cp-seal-6.txt");
    let ac2 = Command::new(BIN)
        .args([
            "audit-checkpoint",
            "--wal",
            wal.to_str().unwrap(),
            "--seal",
            "2",
            "--signing-key",
            key_file.to_str().unwrap(),
            "--out",
            cp2_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(ac2.status.success(), "audit-checkpoint 2 failed: {}", String::from_utf8_lossy(&ac2.stdout));
    assert_eq!(std::fs::read(&cp2_path).unwrap(), std::fs::read(sign_dir.join("seal-2.txt")).unwrap());

    // Raw 3-line checkpoint to stdout (default = last seal, frame 6)
    let ac6_raw = Command::new(BIN).args(["audit-checkpoint", "--wal", wal.to_str().unwrap()]).output().unwrap();
    assert!(ac6_raw.status.success());
    let raw_body_6 = String::from_utf8(ac6_raw.stdout).unwrap();
    assert_eq!(raw_body_6.lines().count(), 3);
    std::fs::write(&cp6_path, &raw_body_6).unwrap();

    // 3. audit-consistency (2 -> 6) and audit-consistency-verify (offline, with checkpoints, with WAL)
    let proof_path = dir.join("con-2-6.json");
    let build = Command::new(BIN)
        .args(["audit-consistency", "--wal", wal.to_str().unwrap(), "--from-seal", "2", "--to-seal", "6", "--out", proof_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(build.status.success(), "audit-consistency failed: {}", String::from_utf8_lossy(&build.stdout));

    let v_offline = Command::new(BIN).args(["audit-consistency-verify", "--proof", proof_path.to_str().unwrap()]).output().unwrap();
    assert!(v_offline.status.success());
    let v_offline_json: Value = serde_json::from_slice(&v_offline.stdout).unwrap();
    assert_eq!(v_offline_json["verdict"], "PASS");
    assert_eq!(v_offline_json["proof_len"], 4);

    let v_full = Command::new(BIN)
        .args([
            "audit-consistency-verify",
            "--proof",
            proof_path.to_str().unwrap(),
            "--first-checkpoint",
            cp2_path.to_str().unwrap(),
            "--second-checkpoint",
            cp6_path.to_str().unwrap(),
            "--wal",
            wal.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(v_full.status.success(), "{}", String::from_utf8_lossy(&v_full.stdout));

    // 4. Witness cosignature on top of operator-signed checkpoint (quorum 2 via --witness-keys file)
    let w1 = WitnessSigner::from_seed("w1.example/cli", &sha256(b"cli-w1")).unwrap();
    let w2 = WitnessSigner::from_seed("w2.example/cli", &sha256(b"cli-w2")).unwrap();
    let raw2 = Command::new(BIN).args(["audit-checkpoint", "--wal", wal.to_str().unwrap(), "--seal", "2"]).output().unwrap();
    let body2 = String::from_utf8(raw2.stdout).unwrap();
    let cosigned = format!(
        "{}{}{}",
        std::fs::read_to_string(&cp2_path).unwrap(),
        w1.cosign_line(&body2, 1_795_737_600).unwrap(),
        w2.cosign_line(&body2, 1_795_737_650).unwrap()
    );
    let cosigned_path = dir.join("cp-seal-2-cosigned.txt");
    std::fs::write(&cosigned_path, &cosigned).unwrap();

    // Existing audit-verify still accepts the cosigned checkpoint
    let av = Command::new(BIN)
        .args(["audit-verify", "--wal", wal.to_str().unwrap(), "--checkpoint", cosigned_path.to_str().unwrap(), "--key", &op_vkey])
        .output()
        .unwrap();
    assert!(av.status.success(), "audit-verify must stay compatible with cosigned note");

    let wkeys_path = dir.join("witnesses.keys");
    std::fs::write(&wkeys_path, format!("# test witnesses\n\n{}\n{}\n", w1.verifier().text(), w2.verifier().text())).unwrap();

    let wv_ok = Command::new(BIN)
        .args([
            "audit-witness-verify",
            "--checkpoint",
            cosigned_path.to_str().unwrap(),
            "--witness-keys",
            wkeys_path.to_str().unwrap(),
            "--quorum",
            "2",
            "--wal",
            wal.to_str().unwrap(),
            "--seal",
            "2",
            "--now",
            "1795737600",
            "--max-skew",
            "60",
        ])
        .output()
        .unwrap();
    assert!(wv_ok.status.success(), "{}", String::from_utf8_lossy(&wv_ok.stdout));
    let wv_json: Value = serde_json::from_slice(&wv_ok.stdout).unwrap();
    assert_eq!(wv_json["verdict"], "PASS");
    assert_eq!(wv_json["verified_witnesses"].as_array().unwrap().len(), 2);

    // Future timestamp refusal (exit 1, WITNESS_TIMESTAMP_FUTURE)
    let wv_future = Command::new(BIN)
        .args(["audit-witness-verify", "--checkpoint", cosigned_path.to_str().unwrap(), "--witness-key", &w1.verifier().text(), "--now", "1795737599"])
        .output()
        .unwrap();
    assert_eq!(wv_future.status.code(), Some(1));
    let wv_future_json: Value = serde_json::from_slice(&wv_future.stdout).unwrap();
    assert_eq!(wv_future_json["failure"]["code"], "WITNESS_TIMESTAMP_FUTURE");

    // --witness-key from a file path works too
    let w1_file = dir.join("w1.vkey");
    std::fs::write(&w1_file, format!("{}\n", w1.verifier().text())).unwrap();
    let wv_file = Command::new(BIN)
        .args(["audit-witness-verify", "--checkpoint", cosigned_path.to_str().unwrap(), "--witness-key", w1_file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(wv_file.status.success());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_refuses_overwrite_of_inputs_torn_tail_and_conflicting_flags() {
    let dir = temp_dir("guards");
    let src_wal = inputs_root().join("valid/withdrawal-version-close.wal");
    let wal_copy = dir.join("run.wal");
    std::fs::copy(&src_wal, &wal_copy).unwrap();

    // 1. audit-consistency --out pointing to --wal is refused without altering --wal
    let before = std::fs::read(&wal_copy).unwrap();
    let over1 = Command::new(BIN)
        .args(["audit-consistency", "--wal", wal_copy.to_str().unwrap(), "--from-seal", "2", "--to-seal", "6", "--out", wal_copy.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!over1.status.success());
    assert_eq!(std::fs::read(&wal_copy).unwrap(), before, "journal must not be overwritten");

    // 2. audit-checkpoint --out pointing to --wal is refused without altering --wal
    let over2 =
        Command::new(BIN).args(["audit-checkpoint", "--wal", wal_copy.to_str().unwrap(), "--seal", "2", "--out", wal_copy.to_str().unwrap()]).output().unwrap();
    assert!(!over2.status.success());
    assert_eq!(std::fs::read(&wal_copy).unwrap(), before, "journal must not be overwritten");

    // 3. Torn tail: audit-checkpoint without --seal refuses; with --seal 2 succeeds
    let torn_wal = dir.join("torn.wal");
    let mut torn_bytes = before.clone();
    torn_bytes.extend_from_slice(b"{\"partial\":");
    std::fs::write(&torn_wal, &torn_bytes).unwrap();

    let torn_no_seal = Command::new(BIN).args(["audit-checkpoint", "--wal", torn_wal.to_str().unwrap()]).output().unwrap();
    assert_eq!(torn_no_seal.status.code(), Some(1));

    let torn_with_seal = Command::new(BIN).args(["audit-checkpoint", "--wal", torn_wal.to_str().unwrap(), "--seal", "2"]).output().unwrap();
    assert!(torn_with_seal.status.success(), "explicit --seal on torn journal prefix should succeed");

    // 4. audit-witness-verify conflicting --wal + --expect-size -> exit 2
    let w1 = WitnessSigner::from_seed("w1.example/g", &sha256(b"guard-w1")).unwrap();
    let cp_text = String::from_utf8(torn_with_seal.stdout).unwrap();
    let note_path = dir.join("note.txt");
    std::fs::write(&note_path, w1.cosign(&cp_text, 1_795_737_600).unwrap()).unwrap();

    let conflict = Command::new(BIN)
        .args([
            "audit-witness-verify",
            "--checkpoint",
            note_path.to_str().unwrap(),
            "--witness-key",
            &w1.verifier().text(),
            "--wal",
            wal_copy.to_str().unwrap(),
            "--seal",
            "2",
            "--expect-size",
            "7",
        ])
        .output()
        .unwrap();
    assert_eq!(conflict.status.code(), Some(2), "conflicting --wal and --expect-size must exit 2");

    // 5. Missing witness key -> exit 2
    let no_key = Command::new(BIN).args(["audit-witness-verify", "--checkpoint", note_path.to_str().unwrap()]).output().unwrap();
    assert_eq!(no_key.status.code(), Some(2));

    // 6. --seal without --wal -> exit 2
    let seal_no_wal = Command::new(BIN)
        .args(["audit-witness-verify", "--checkpoint", note_path.to_str().unwrap(), "--witness-key", &w1.verifier().text(), "--seal", "2"])
        .output()
        .unwrap();
    assert_eq!(seal_no_wal.status.code(), Some(2));

    let _ = std::fs::remove_dir_all(&dir);
}

fn assert_fatal_exit_2(output: &std::process::Output, label: &str) {
    assert_eq!(
        output.status.code(),
        Some(2),
        "{label}: expected exit 2, got {:?}, stdout={}, stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let err_json: Value = serde_json::from_slice(&output.stderr)
        .unwrap_or_else(|e| panic!("{label}: stderr is not valid JSON ({e}): {}", String::from_utf8_lossy(&output.stderr)));
    assert_eq!(err_json["status"], "fatal", "{label}: expected status=fatal in stderr JSON: {err_json}");
}

#[test]
fn cli_enforces_p2_and_p3_exit_codes_json_errors_and_witness_checks() {
    let dir = temp_dir("hold_fixes");
    let wal = inputs_root().join("valid/withdrawal-version-close.wal");
    let missing_wal = dir.join("does-not-exist.wal");
    let empty_wal = dir.join("empty.wal");
    std::fs::write(&empty_wal, b"").unwrap();

    // Build a valid proof and cosigned checkpoint first
    let proof_path = dir.join("proof.json");
    let b = Command::new(BIN)
        .args(["audit-consistency", "--wal", wal.to_str().unwrap(), "--from-seal", "2", "--to-seal", "6", "--out", proof_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(b.status.success());

    let raw2 = Command::new(BIN).args(["audit-checkpoint", "--wal", wal.to_str().unwrap(), "--seal", "2"]).output().unwrap();
    assert!(raw2.status.success());
    let body2 = String::from_utf8(raw2.stdout).unwrap();
    let w1 = WitnessSigner::from_seed("w1.example/fix", &sha256(b"fix-w1")).unwrap();
    let note_path = dir.join("note.txt");
    std::fs::write(&note_path, w1.cosign(&body2, 1_795_737_600).unwrap()).unwrap();

    // P2-1: audit-checkpoint and audit-witness-verify --seal out of range -> exit 1, CONSISTENCY_SIZE_EXCEEDS_JOURNAL
    for seal_arg in ["99", "18446744073709551615"] {
        let out = Command::new(BIN).args(["audit-checkpoint", "--wal", wal.to_str().unwrap(), "--seal", seal_arg]).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "audit-checkpoint --seal {seal_arg}");
        let j: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(j["failure"]["code"], "CONSISTENCY_SIZE_EXCEEDS_JOURNAL");
    }
    let wv_exceed = Command::new(BIN)
        .args([
            "audit-witness-verify",
            "--checkpoint",
            note_path.to_str().unwrap(),
            "--witness-key",
            &w1.verifier().text(),
            "--wal",
            wal.to_str().unwrap(),
            "--seal",
            "99",
        ])
        .output()
        .unwrap();
    assert_eq!(wv_exceed.status.code(), Some(1));
    let wv_exceed_json: Value = serde_json::from_slice(&wv_exceed.stdout).unwrap();
    assert_eq!(wv_exceed_json["failure"]["code"], "CONSISTENCY_SIZE_EXCEEDS_JOURNAL");

    // P2-2: missing --wal file -> exit 2 + fatal JSON on stderr for all 4 commands
    let m1 = Command::new(BIN).args(["audit-consistency", "--wal", missing_wal.to_str().unwrap(), "--from-seal", "2", "--to-seal", "6"]).output().unwrap();
    assert_fatal_exit_2(&m1, "audit-consistency missing wal");

    let m2 =
        Command::new(BIN).args(["audit-consistency-verify", "--proof", proof_path.to_str().unwrap(), "--wal", missing_wal.to_str().unwrap()]).output().unwrap();
    assert_fatal_exit_2(&m2, "audit-consistency-verify missing wal");

    let m3 = Command::new(BIN).args(["audit-checkpoint", "--wal", missing_wal.to_str().unwrap()]).output().unwrap();
    assert_fatal_exit_2(&m3, "audit-checkpoint missing wal");

    let m4 = Command::new(BIN)
        .args([
            "audit-witness-verify",
            "--checkpoint",
            note_path.to_str().unwrap(),
            "--witness-key",
            &w1.verifier().text(),
            "--wal",
            missing_wal.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_fatal_exit_2(&m4, "audit-witness-verify missing wal");

    // P2-2: existing 0-byte --wal file -> exit 1 (CONSISTENCY_JOURNAL_FAILED), NOT exit 2
    let e1 = Command::new(BIN).args(["audit-checkpoint", "--wal", empty_wal.to_str().unwrap()]).output().unwrap();
    assert_eq!(e1.status.code(), Some(1), "0-byte wal must be exit 1");
    let e1_json: Value = serde_json::from_slice(&e1.stdout).unwrap();
    assert_eq!(e1_json["failure"]["code"], "CONSISTENCY_JOURNAL_FAILED");

    // P2-4: non-canonical y = 3 + p and off-curve y = 2 -> exit 1, WITNESS_KEY_INVALID
    for bad_vk in [
        "noncanon.example/v1+ee3dc6da+BPD/////////////////////////////////////////fw==",
        "offcurve.example/v1+9b2c544c+BAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ] {
        let out = Command::new(BIN).args(["audit-witness-verify", "--checkpoint", note_path.to_str().unwrap(), "--witness-key", bad_vk]).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "bad ed25519 key {bad_vk}");
        let j: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(j["failure"]["code"], "WITNESS_KEY_INVALID");
    }

    // P2-5: quorum > distinct trusted witnesses -> exit 2 + fatal JSON on stderr (both 1 key and 2 duplicate keys)
    let q_one = Command::new(BIN)
        .args(["audit-witness-verify", "--checkpoint", note_path.to_str().unwrap(), "--witness-key", &w1.verifier().text(), "--quorum", "2"])
        .output()
        .unwrap();
    assert_fatal_exit_2(&q_one, "quorum 2 on 1 key");

    let dup_keys_path = dir.join("dup.keys");
    std::fs::write(&dup_keys_path, format!("{}\n{}\n", w1.verifier().text(), w1.verifier().text())).unwrap();
    let q_dup = Command::new(BIN)
        .args(["audit-witness-verify", "--checkpoint", note_path.to_str().unwrap(), "--witness-keys", dup_keys_path.to_str().unwrap(), "--quorum", "2"])
        .output()
        .unwrap();
    assert_fatal_exit_2(&q_dup, "quorum 2 on 2 identical duplicate keys");

    // P2-5: C1 control U+0080 in witness name -> PASS (exit 0)
    let wc1 = WitnessSigner::from_seed("wit\u{0080}ness.example/cli", &sha256(b"cli-c1")).unwrap();
    let c1_note_path = dir.join("c1_note.txt");
    std::fs::write(&c1_note_path, wc1.cosign(&body2, 1_795_737_600).unwrap()).unwrap();
    let c1_keys_path = dir.join("c1.keys");
    std::fs::write(&c1_keys_path, format!("{}\n", wc1.verifier().text())).unwrap();
    let c1_ok = Command::new(BIN)
        .args(["audit-witness-verify", "--checkpoint", c1_note_path.to_str().unwrap(), "--witness-keys", c1_keys_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(c1_ok.status.success(), "C1 U+0080 witness name should PASS: {}", String::from_utf8_lossy(&c1_ok.stdout));

    // P3-1: invalid CLI argument -> exit 2 + fatal JSON on stderr
    let bad_arg = Command::new(BIN).args(["audit-consistency", "--wal", wal.to_str().unwrap(), "--from-seal", "notanint", "--to-seal", "6"]).output().unwrap();
    assert_fatal_exit_2(&bad_arg, "invalid --from-seal integer");

    let _ = std::fs::remove_dir_all(&dir);
}
