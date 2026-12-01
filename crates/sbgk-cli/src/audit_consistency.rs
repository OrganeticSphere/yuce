//! `sbgk audit-consistency`, `audit-consistency-verify`, `audit-checkpoint`, and `audit-witness-verify`
//! (`verifier/spec/SPEC_SEAL_CONSISTENCY_AND_WITNESS_v1.md`, draft 4).

use super::audit_mcp::{not_over_inputs, refuse_locked_whole, write_aside};
use super::{fail, Args};
use sbgk_core::audit::consistency;
use sbgk_core::audit::sign::{self, CheckpointExpect, NoteSigner};
use sbgk_core::hash::{from_hex, to_hex};
use sbgk_core::jcs::to_jcs;
use serde_json::json;
use std::io::Read;
use std::path::{Path, PathBuf};

fn parse_usize_arg(flag: &str, v: &str) -> usize {
    v.parse::<usize>().unwrap_or_else(|_| fail(&format!("--{flag}: expected non-negative integer, got '{v}'")))
}

fn parse_u64_safe_arg(flag: &str, v: &str) -> u64 {
    let n = v.parse::<u64>().unwrap_or_else(|_| fail(&format!("--{flag}: expected non-negative integer, got '{v}'")));
    if n >= (1u64 << 53) {
        fail(&format!("--{flag}: integer must be < 2^53"));
    }
    n
}

fn read_bytes_or_exit2(path: &str, label: &str) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|e| fail(&format!("cannot read {label} {path}: {e}")))
}

fn read_string_or_exit2(path: &str, label: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| fail(&format!("cannot read {label} {path}: {e}")))
}

/// Check that `--wal` can be opened and read (exit 2 on missing file / I/O error, matching `audit-verify`).
/// An existing 0-byte file returns `Ok(0)` here and proceeds to the verifier, where it fails with exit 1.
fn check_wal_readable(wal: &str) {
    refuse_locked_whole(wal);
    if let Err(e) = std::fs::File::open(wal).and_then(|mut f| f.read(&mut [0u8; 1])) {
        fail(&format!("cannot read {wal}: {e}"));
    }
}

/// `sbgk audit-consistency --wal <run.wal> --from-seal <n1> --to-seal <n2> [--out <file>]`
pub fn cmd_audit_consistency(a: &Args) {
    let wal = a.req("wal");
    let from_seal = parse_usize_arg("from-seal", &a.req("from-seal"));
    let to_seal = parse_usize_arg("to-seal", &a.req("to-seal"));
    let out = PathBuf::from(a.get("out").map_or_else(|| format!("{wal}.proofs/consistency-{from_seal}-{to_seal}.json"), str::to_string));
    let inputs = [(PathBuf::from(&wal), "the journal")];
    not_over_inputs(&wal, &out, &inputs, "the consistency proof");
    check_wal_readable(&wal);
    match consistency::build(Path::new(&wal), from_seal, to_seal) {
        Ok(proof) => {
            if let Some(dir) = out.parent().filter(|d| !d.as_os_str().is_empty()) {
                std::fs::create_dir_all(dir).unwrap_or_else(|e| fail(&format!("cannot create {}: {e}", dir.display())));
            }
            not_over_inputs(&wal, &out, &inputs, "the consistency proof");
            let bytes = consistency::to_file(&proof);
            write_aside(&out, &bytes).unwrap_or_else(|e| fail(&format!("cannot write {}: {e}", out.display())));
            println!(
                "{}",
                json!({
                    "status": "CONSISTENCY_PROOF",
                    "file": out.display().to_string(),
                    "origin": proof["origin"],
                    "from_seal": from_seal,
                    "to_seal": to_seal,
                    "proof_len": proof["proof"].as_array().map_or(0, Vec::len),
                    "bytes": bytes.len(),
                })
            );
        }
        Err(e) => {
            println!("{}", json!({"status": "REFUSED", "wal": wal, "failure": e.to_json()}));
            std::process::exit(1);
        }
    }
}

/// `sbgk audit-consistency-verify --proof <file> [--first-checkpoint <file>] [--second-checkpoint <file>] [--wal <run.wal>]`
pub fn cmd_audit_consistency_verify(a: &Args) {
    let proof_path = a.req("proof");
    let proof_bytes = read_bytes_or_exit2(&proof_path, "proof");
    let cp1 = a.get("first-checkpoint").map(|p| read_bytes_or_exit2(p, "first-checkpoint"));
    let cp2 = a.get("second-checkpoint").map(|p| read_bytes_or_exit2(p, "second-checkpoint"));
    let wal_path = a.get("wal").map(Path::new);
    if let Some(w) = a.get("wal") {
        check_wal_readable(w);
    }
    let report = consistency::verify(&proof_bytes, cp1.as_deref(), cp2.as_deref(), wal_path);
    println!("{}", to_jcs(&report));
    if report["verdict"] != "PASS" {
        std::process::exit(1);
    }
}

/// `sbgk audit-checkpoint --wal <run.wal> [--seal <n>] [--signing-key <file>] [--out <file>]`
pub fn cmd_audit_checkpoint(a: &Args) {
    let wal = a.req("wal");
    let seal = a.get("seal").map(|v| parse_usize_arg("seal", v));
    let signing_key_path = a.get("signing-key");
    let out_path = a.get("out").map(PathBuf::from);

    let mut inputs = vec![(PathBuf::from(&wal), "the journal")];
    if let Some(kp) = signing_key_path {
        inputs.push((PathBuf::from(kp), "the signing key"));
    }
    if let Some(out) = &out_path {
        not_over_inputs(&wal, out, &inputs, "the checkpoint");
    }

    let signer = signing_key_path.map(|kp| {
        let text = read_string_or_exit2(kp, "signing-key");
        NoteSigner::parse(&text).unwrap_or_else(|e| fail(&format!("--signing-key {kp}: {}", e.to_json())))
    });

    check_wal_readable(&wal);
    match consistency::export_checkpoint(Path::new(&wal), seal, signer.as_ref()) {
        Ok(exported) => {
            if let Some(out) = &out_path {
                if let Some(dir) = out.parent().filter(|d| !d.as_os_str().is_empty()) {
                    std::fs::create_dir_all(dir).unwrap_or_else(|e| fail(&format!("cannot create {}: {e}", dir.display())));
                }
                not_over_inputs(&wal, out, &inputs, "the checkpoint");
                write_aside(out, exported.text.as_bytes()).unwrap_or_else(|e| fail(&format!("cannot write {}: {e}", out.display())));
                println!(
                    "{}",
                    json!({
                        "status": "CHECKPOINT",
                        "file": out.display().to_string(),
                        "origin": exported.origin,
                        "seal_frame": exported.seal_frame,
                        "tree_size": exported.tree_size,
                        "tree_root": to_hex(&exported.tree_root),
                        "seal_hash": to_hex(&exported.seal_hash),
                        "signed": exported.signed,
                        "verifier_key": exported.verifier_key,
                    })
                );
            } else {
                print!("{}", exported.text);
            }
        }
        Err(e) => {
            println!("{}", json!({"status": "REFUSED", "wal": wal, "failure": e.to_json()}));
            std::process::exit(1);
        }
    }
}

/// `sbgk audit-witness-verify --checkpoint <file> [--witness-key <vkey-or-file>] [--witness-keys <file>]
///   [--quorum <k>] [--expect-origin <origin>] [--expect-size <n>] [--expect-root <hex>]
///   [--wal <run.wal>] [--seal <n>] [--now <unix_sec>] [--max-skew <sec>]`
pub fn cmd_audit_witness_verify(a: &Args) {
    let checkpoint_path = a.req("checkpoint");
    let note_bytes = read_bytes_or_exit2(&checkpoint_path, "checkpoint");

    let mut vkeys: Vec<String> = Vec::new();
    if let Some(wk) = a.get("witness-key") {
        let p = Path::new(wk);
        if p.is_file() {
            let text = read_string_or_exit2(wk, "witness-key");
            vkeys.push(text.trim_end_matches(['\n', '\r']).to_string());
        } else {
            vkeys.push(wk.to_string());
        }
    }
    if let Some(wkf) = a.get("witness-keys") {
        let text = read_string_or_exit2(wkf, "witness-keys");
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            vkeys.push(line.to_string());
        }
    }
    if vkeys.is_empty() {
        fail("at least one of --witness-key or --witness-keys is required");
    }

    let quorum = match a.get("quorum") {
        Some(v) => {
            let q = parse_usize_arg("quorum", v);
            if q == 0 {
                fail("--quorum must be at least 1");
            }
            q
        }
        None => 1,
    };
    if quorum > vkeys.len() {
        fail(&format!("--quorum ({quorum}) exceeds number of supplied witness keys ({})", vkeys.len()));
    }
    let now = a.get("now").map(|v| parse_u64_safe_arg("now", v));
    let max_skew = a.get("max-skew").map_or(0, |v| parse_u64_safe_arg("max-skew", v));

    let explicit_origin = a.get("expect-origin").map(str::to_string);
    let explicit_size = a.get("expect-size").map(|v| {
        let sz = parse_usize_arg("expect-size", v);
        if sz < 2 {
            fail("--expect-size must be at least 2");
        }
        sz
    });
    let explicit_root =
        a.get("expect-root").map(|h| from_hex(h).filter(|x| to_hex(x) == h).unwrap_or_else(|| fail("--expect-root: expected 64 lowercase hex digits")));

    let seal_arg = a.get("seal").map(|v| parse_usize_arg("seal", v));
    if seal_arg.is_some() && a.get("wal").is_none() {
        fail("--seal requires --wal");
    }

    let expect = if let Some(wal) = a.get("wal") {
        check_wal_readable(wal);
        let exported = match consistency::export_checkpoint(Path::new(wal), seal_arg, None) {
            Ok(e) => e,
            Err(e) => {
                println!("{}", json!({"status": "REFUSED", "wal": wal, "failure": e.to_json()}));
                std::process::exit(1);
            }
        };
        if let Some(o) = &explicit_origin {
            if o != &exported.origin {
                fail("--expect-origin conflicts with --wal");
            }
        }
        if let Some(sz) = explicit_size {
            if sz != exported.tree_size {
                fail("--expect-size conflicts with --wal");
            }
        }
        if let Some(r) = &explicit_root {
            if r != &exported.tree_root {
                fail("--expect-root conflicts with --wal");
            }
        }
        CheckpointExpect { origin: Some(exported.origin), size: Some(exported.tree_size), root: Some(exported.tree_root) }
    } else {
        CheckpointExpect { origin: explicit_origin, size: explicit_size, root: explicit_root }
    };

    match sign::verify_witness_cosignatures(&note_bytes, &vkeys, quorum, &expect, now, max_skew) {
        Ok(report) => {
            println!("{}", to_jcs(&report));
            if report["verdict"] != "PASS" {
                std::process::exit(1);
            }
        }
        Err(usage_msg) => fail(&usage_msg),
    }
}
