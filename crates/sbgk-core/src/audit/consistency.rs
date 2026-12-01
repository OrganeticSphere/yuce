//! Seal consistency proofs (`yuce-consistency/1`) and C2SP `tlog-checkpoint@v1.1.0` export
//! (`verifier/spec/SPEC_SEAL_CONSISTENCY_AND_WITNESS_v1.md`, draft 2).
//!
//! A consistency proof proves offline, without reading the journal, that:
//! - both endpoints are real kernel seal frames (`r2r-seal/2`) of the same `origin = yuce/<run_id>`, with verified
//!   `seal_hash = H("R2R-SEAL/2", JCS(P))`, verified `P.log_root` via `log_prefix_root`, and verified RFC 6962 inclusion
//!   at leaf `seal_frame` under `tree_root` of size `seal_frame + 1`;
//! - the later tree `(second.tree_size, second.tree_root)` is an append-only RFC 6962 / RFC 9162 extension of the earlier
//!   tree `(first.tree_size, first.tree_root)`.

use super::persistence::{body_hash, header_hash, header_v3, lower_hex, AuditJournal, FrameFormat, JournalScan, FORMAT_V3, HEADER_KEYS_V3};
use super::sign::{self, NoteSigner, SpecFailure};
use super::state::{seal_hash, AuditState};
use super::trees;
use crate::hash::{to_hex, Hash, ZERO_HASH};
use crate::jcs::to_jcs;
use serde_json::{json, Map, Value};
use std::collections::HashSet;
use std::path::Path;

/// The format identifier of a consistency proof file.
pub const FORMAT: &str = "yuce-consistency/1";
/// The format identifier of a consistency verification report.
pub const REPORT_FORMAT: &str = "yuce-consistency-report/1";

const SEAL_FORMAT: &str = "r2r-seal/2";
const BODY_KEYS: [&str; 7] = ["actor", "audit_root", "command", "engine_root", "outcome", "request_hash", "submission_id"];
const SEAL_KEYS: [&str; 8] = ["audit_root", "engine_root", "format", "log_root", "log_size", "projections", "run_id", "wal_head"];

fn is_seal_body(body: &Value) -> bool {
    body["actor"] == "kernel" && body["command"]["kind"] == "seal" && body["outcome"]["kind"] == "value"
}

fn hexes(hashes: &[Hash]) -> Vec<String> {
    hashes.iter().map(|h| to_hex(h)).collect()
}

/// Canonical bytes of a `yuce-consistency/1` file: JCS + single LF.
pub fn to_file(proof: &Value) -> Vec<u8> {
    let mut bytes = to_jcs(proof).into_bytes();
    bytes.push(b'\n');
    bytes
}

/// Result of exporting one seal of a journal as a C2SP `tlog-checkpoint@v1.1.0`.
#[derive(Clone, Debug)]
pub struct CheckpointExport {
    pub origin: String,
    pub seal_frame: usize,
    pub tree_size: usize,
    pub tree_root: Hash,
    pub seal_hash: Hash,
    /// Raw 3-line checkpoint body, or full C2SP `signed-note` when a signing key was supplied.
    pub text: String,
    pub signed: bool,
    pub verifier_key: Option<String>,
    pub live: bool,
    pub frames_read: usize,
}

fn validate_run_id_for_checkpoint(run_id: &str) -> Result<String, SpecFailure> {
    if run_id.is_empty() || sign::has_control_strict(run_id) || run_id.contains('\n') {
        return Err(SpecFailure::new("CHECKPOINT_FORM", "journal run_id cannot be represented in a C2SP checkpoint origin"));
    }
    Ok(sign::origin(run_id))
}

fn frame_header_from_scan(scan: &JournalScan, k: usize) -> Result<Value, SpecFailure> {
    let previous = if k == 0 { ZERO_HASH } else { scan.heads[k - 1] };
    let header = header_v3(k as u64, &previous, &body_hash(&scan.payloads.get(k)), &scan.records_roots[k]);
    if header_hash(&header) != scan.heads[k] {
        return Err(SpecFailure::new("CONSISTENCY_JOURNAL_FAILED", format!("frame {k}: header hash mismatch")));
    }
    Ok(header)
}

/// Export one seal of `path` as a C2SP `tlog-checkpoint@v1.1.0` (raw 3-line body, or signed note with `signing_key`).
/// When `seal` is `None`, reads the whole journal without torn tail and chooses its last seal.
/// When `seal` is `Some(n)`, reads and verifies frames `0..=n` (allowing growing journals).
pub fn export_checkpoint(path: &Path, seal: Option<usize>, signing_key: Option<&NoteSigner>) -> Result<CheckpointExport, SpecFailure> {
    let scan = match seal {
        Some(n) => {
            let prefix_res = n
                .checked_add(1)
                .ok_or_else(|| SpecFailure::new("CONSISTENCY_SIZE_EXCEEDS_JOURNAL", format!("seal frame {n} exceeds journal frame count")))
                .and_then(|need| {
                    AuditJournal::read_prefix(path, need, false).map(|(scan, _)| scan).map_err(|e| SpecFailure::new("CONSISTENCY_JOURNAL_FAILED", e.message))
                });
            match prefix_res {
                Ok(scan) => scan,
                Err(prefix_err) => {
                    // Distinguish a valid journal that is simply shorter than `n + 1`
                    // from a corrupt journal (SPEC §5: CONSISTENCY_SIZE_EXCEEDS_JOURNAL vs CONSISTENCY_JOURNAL_FAILED).
                    let full = AuditJournal::read(path).map_err(|e| SpecFailure::new("CONSISTENCY_JOURNAL_FAILED", e.message))?;
                    if full.format != FrameFormat::V3 {
                        return Err(SpecFailure::new("CONSISTENCY_JOURNAL_FAILED", "only sbgk-session-log/3 journals have seals"));
                    }
                    AuditState::verify_scan(&full, &mut |_, _, _| {}).map_err(|e| SpecFailure::new("CONSISTENCY_JOURNAL_FAILED", e.message))?;
                    let frame_count = full.payloads.len();
                    if !full.live && full.bytes > full.complete_bytes && n == frame_count {
                        return Err(SpecFailure::new(
                            "CONSISTENCY_JOURNAL_FAILED",
                            format!("frame {n} is incomplete ({} torn tail bytes)", full.bytes - full.complete_bytes),
                        ));
                    }
                    if n >= frame_count {
                        return Err(SpecFailure::new(
                            "CONSISTENCY_SIZE_EXCEEDS_JOURNAL",
                            format!("seal frame {n} requires {} frames, journal has {frame_count}", (n as u128) + 1),
                        ));
                    }
                    return Err(prefix_err);
                }
            }
        }
        None => AuditJournal::read(path).map_err(|e| SpecFailure::new("CONSISTENCY_JOURNAL_FAILED", e.message))?,
    };
    if scan.format != FrameFormat::V3 {
        return Err(SpecFailure::new("CONSISTENCY_JOURNAL_FAILED", "only sbgk-session-log/3 journals have seals"));
    }
    if seal.is_none() && !scan.live && scan.bytes > scan.complete_bytes {
        return Err(SpecFailure::new(
            "CONSISTENCY_JOURNAL_FAILED",
            format!("journal has {} torn tail bytes; pass --seal <n> to export a sealed prefix", scan.bytes - scan.complete_bytes),
        ));
    }
    AuditState::verify_scan(&scan, &mut |_, _, _| {}).map_err(|e| SpecFailure::new("CONSISTENCY_JOURNAL_FAILED", e.message))?;
    let frame_count = scan.payloads.len();
    let target = match seal {
        Some(n) => {
            if n >= frame_count {
                return Err(SpecFailure::new(
                    "CONSISTENCY_SIZE_EXCEEDS_JOURNAL",
                    format!("seal frame {n} requires {} frames, journal has {frame_count}", (n as u128) + 1),
                ));
            }
            if n == 0 || !is_seal_body(&scan.payloads.get(n)) {
                return Err(SpecFailure::new("CONSISTENCY_NOT_A_SEAL", format!("frame {n} is not a kernel seal frame")));
            }
            n
        }
        None => (1..frame_count)
            .rev()
            .find(|&k| is_seal_body(&scan.payloads.get(k)))
            .ok_or_else(|| SpecFailure::new("CONSISTENCY_NOT_A_SEAL", "journal has no seal frame"))?,
    };
    let run_id = scan.payloads.get(0)["run_id"].as_str().unwrap_or_default().to_string();
    let origin = validate_run_id_for_checkpoint(&run_id)?;
    let tree_size = target + 1;
    let tree_root = trees::log_root(&scan.heads[..tree_size]);
    let seal_body = scan.payloads.get(target);
    let sh = seal_hash(&seal_body["command"]["seal"]);
    let body = sign::checkpoint_body(&origin, &scan.heads[..tree_size]);
    sign::parse_checkpoint_strict(&body)?;
    let (text, signed, verifier_key) = match signing_key {
        Some(signer) => {
            let signed_text = signer.sign(&body).map_err(|e| SpecFailure::new("CHECKPOINT_FORM", e.message))?;
            (signed_text, true, Some(signer.verifier().text()))
        }
        None => (body, false, None),
    };
    Ok(CheckpointExport {
        origin,
        seal_frame: target,
        tree_size,
        tree_root,
        seal_hash: sh,
        text,
        signed,
        verifier_key,
        live: scan.live,
        frames_read: frame_count,
    })
}

/// Build a `yuce-consistency/1` proof between two seals `from_seal` and `to_seal` of `path`
/// (`SPEC_SEAL_CONSISTENCY_AND_WITNESS_v1`, section 3.2). Verified by `verify` before returning.
pub fn build(path: &Path, from_seal: usize, to_seal: usize) -> Result<Value, SpecFailure> {
    let scan = AuditJournal::read(path).map_err(|e| SpecFailure::new("CONSISTENCY_JOURNAL_FAILED", e.message))?;
    if scan.format != FrameFormat::V3 {
        return Err(SpecFailure::new("CONSISTENCY_JOURNAL_FAILED", "only sbgk-session-log/3 journals support consistency proofs"));
    }
    if !scan.live && scan.bytes > scan.complete_bytes {
        return Err(SpecFailure::new("CONSISTENCY_JOURNAL_FAILED", format!("journal ends in {} torn tail bytes", scan.bytes - scan.complete_bytes)));
    }
    AuditState::verify_scan(&scan, &mut |_, _, _| {}).map_err(|e| SpecFailure::new("CONSISTENCY_JOURNAL_FAILED", e.message))?;

    if from_seal > to_seal {
        return Err(SpecFailure::new("CONSISTENCY_ORDER", format!("from_seal ({from_seal}) must be <= to_seal ({to_seal})")));
    }
    let n = scan.payloads.len();
    if from_seal >= n || to_seal >= n {
        return Err(SpecFailure::new("CONSISTENCY_SIZE_EXCEEDS_JOURNAL", format!("seals ({from_seal}, {to_seal}) exceed journal frame count ({n})")));
    }
    for &s in &[from_seal, to_seal] {
        if s == 0 || !is_seal_body(&scan.payloads.get(s)) {
            return Err(SpecFailure::new("CONSISTENCY_NOT_A_SEAL", format!("frame {s} is not a kernel seal frame")));
        }
    }
    let run_id = scan.payloads.get(0)["run_id"].as_str().unwrap_or_default().to_string();
    let origin = validate_run_id_for_checkpoint(&run_id)?;

    let make_endpoint = |s: usize| -> Result<Value, SpecFailure> {
        let size = s + 1;
        let heads = &scan.heads[..size];
        let header = frame_header_from_scan(&scan, s)?;
        let body = scan.payloads.get(s);
        let sh = seal_hash(&body["command"]["seal"]);
        let root = trees::log_root(heads);
        let path = trees::log_path(heads, s);
        Ok(json!({
            "seal_frame": s,
            "seal_hash": to_hex(&sh),
            "tree_size": size,
            "tree_root": to_hex(&root),
            "seal": {
                "header": header,
                "body": body,
                "path": hexes(&path),
            }
        }))
    };

    let first = make_endpoint(from_seal)?;
    let second = make_endpoint(to_seal)?;
    let proof_hashes = trees::log_consistency_proof(&scan.heads, from_seal + 1, to_seal + 1);
    let proof_obj = json!({
        "format": FORMAT,
        "origin": origin,
        "first": first,
        "second": second,
        "proof": hexes(&proof_hashes),
    });

    // Self-check before returning
    let bytes = to_file(&proof_obj);
    let report = verify(&bytes, None, None, None);
    if report["verdict"] != "PASS" {
        return Err(SpecFailure::new("CONSISTENCY_PROOF_MISMATCH", format!("internal consistency self-check failed: {}", report["failure"])));
    }
    Ok(proof_obj)
}

// ---- Strict JSON parser (RFC 8259 + no BOM + no duplicate keys + no lone surrogates + safe integers in [0, 2^53 - 1]) ----

fn parse_strict_json_object(bytes: &[u8]) -> Result<Value, SpecFailure> {
    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        return Err(SpecFailure::new("CONSISTENCY_FORM", "proof starts with a UTF-8 BOM"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| SpecFailure::new("CONSISTENCY_FORM", "proof is not valid UTF-8"))?;
    if !scan_strict_json(text) {
        return Err(SpecFailure::new(
            "CONSISTENCY_FORM",
            "proof is not a valid strict JSON object (RFC 8259, no duplicate keys, no lone surrogates, safe integers)",
        ));
    }
    let val: Value = serde_json::from_str(text).map_err(|e| SpecFailure::new("CONSISTENCY_FORM", format!("invalid JSON: {e}")))?;
    if !val.is_object() {
        return Err(SpecFailure::new("CONSISTENCY_FORM", "proof must be a JSON object"));
    }
    Ok(val)
}

fn scan_strict_json(text: &str) -> bool {
    struct Scanner<'a> {
        b: &'a [u8],
        s: &'a str,
        i: usize,
    }
    impl<'a> Scanner<'a> {
        fn skip_ws(&mut self) {
            while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\r' | b'\n') {
                self.i += 1;
            }
        }
        fn parse_hex4(&mut self) -> Option<u16> {
            let slice = self.s.get(self.i..self.i + 4)?;
            if !slice.bytes().all(|c| c.is_ascii_hexdigit()) {
                return None;
            }
            self.i += 4;
            u16::from_str_radix(slice, 16).ok()
        }
        fn parse_string(&mut self) -> Option<String> {
            if self.b.get(self.i) != Some(&b'"') {
                return None;
            }
            let start = self.i;
            self.i += 1;
            while self.i < self.b.len() {
                let c = self.b[self.i];
                if c < 0x20 {
                    return None;
                }
                if c == b'"' {
                    self.i += 1;
                    return serde_json::from_str(&self.s[start..self.i]).ok();
                }
                if c == b'\\' {
                    self.i += 1;
                    let esc = *self.b.get(self.i)?;
                    self.i += 1;
                    match esc {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                        b'u' => {
                            let u1 = self.parse_hex4()?;
                            if (0xd800..=0xdbff).contains(&u1) {
                                if self.b.get(self.i..self.i + 2) != Some(b"\\u") {
                                    return None;
                                }
                                self.i += 2;
                                let u2 = self.parse_hex4()?;
                                if !(0xdc00..=0xdfff).contains(&u2) {
                                    return None;
                                }
                            } else if (0xdc00..=0xdfff).contains(&u1) {
                                return None;
                            }
                        }
                        _ => return None,
                    }
                } else {
                    // Advance by full UTF-8 character
                    let ch = self.s[self.i..].chars().next()?;
                    self.i += ch.len_utf8();
                }
            }
            None
        }
        fn parse_value(&mut self, depth: usize) -> bool {
            if depth > 128 {
                return false;
            }
            self.skip_ws();
            let Some(&c) = self.b.get(self.i) else { return false };
            match c {
                b'{' => {
                    self.i += 1;
                    self.skip_ws();
                    if self.b.get(self.i) == Some(&b'}') {
                        self.i += 1;
                        return true;
                    }
                    let mut keys = HashSet::new();
                    loop {
                        self.skip_ws();
                        let Some(k) = self.parse_string() else { return false };
                        if !keys.insert(k) {
                            return false;
                        }
                        self.skip_ws();
                        if self.b.get(self.i) != Some(&b':') {
                            return false;
                        }
                        self.i += 1;
                        if !self.parse_value(depth + 1) {
                            return false;
                        }
                        self.skip_ws();
                        match self.b.get(self.i) {
                            Some(&b'}') => {
                                self.i += 1;
                                return true;
                            }
                            Some(&b',') => self.i += 1,
                            _ => return false,
                        }
                    }
                }
                b'[' => {
                    self.i += 1;
                    self.skip_ws();
                    if self.b.get(self.i) == Some(&b']') {
                        self.i += 1;
                        return true;
                    }
                    loop {
                        if !self.parse_value(depth + 1) {
                            return false;
                        }
                        self.skip_ws();
                        match self.b.get(self.i) {
                            Some(&b']') => {
                                self.i += 1;
                                return true;
                            }
                            Some(&b',') => self.i += 1,
                            _ => return false,
                        }
                    }
                }
                b'"' => self.parse_string().is_some(),
                b't' => {
                    if self.b.get(self.i..self.i + 4) == Some(b"true") {
                        self.i += 4;
                        true
                    } else {
                        false
                    }
                }
                b'f' => {
                    if self.b.get(self.i..self.i + 5) == Some(b"false") {
                        self.i += 5;
                        true
                    } else {
                        false
                    }
                }
                b'n' => {
                    if self.b.get(self.i..self.i + 4) == Some(b"null") {
                        self.i += 4;
                        true
                    } else {
                        false
                    }
                }
                b'0'..=b'9' => {
                    let start = self.i;
                    if c == b'0' {
                        self.i += 1;
                        if self.b.get(self.i).is_some_and(u8::is_ascii_digit) {
                            return false;
                        }
                    } else {
                        while self.b.get(self.i).is_some_and(u8::is_ascii_digit) {
                            self.i += 1;
                        }
                    }
                    if matches!(self.b.get(self.i), Some(b'.' | b'e' | b'E')) {
                        return false;
                    }
                    self.s[start..self.i].parse::<u64>().ok().is_some_and(|n| n < (1u64 << 53))
                }
                _ => false,
            }
        }
    }
    let mut sc = Scanner { b: text.as_bytes(), s: text, i: 0 };
    if !sc.parse_value(0) {
        return false;
    }
    sc.skip_ws();
    sc.i == sc.b.len()
}

fn exact_keys<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a Map<String, Value>> {
    let m = v.as_object()?;
    (m.len() == keys.len() && keys.iter().all(|k| m.contains_key(*k))).then_some(m)
}

fn safe_usize(v: &Value) -> Option<usize> {
    v.as_u64().filter(|&n| n < (1u64 << 53)).map(|n| n as usize)
}

fn parse_hash_array(v: &Value) -> Option<Vec<Hash>> {
    v.as_array()?.iter().map(lower_hex).collect()
}

struct ParsedEndpoint<'a> {
    seal_frame: usize,
    tree_size: usize,
    seal_hash: Hash,
    tree_root: Hash,
    header: &'a Value,
    body: &'a Value,
    path: Vec<Hash>,
}

fn parse_endpoint<'a>(v: &'a Value) -> Option<ParsedEndpoint<'a>> {
    let m = exact_keys(v, &["seal", "seal_frame", "seal_hash", "tree_root", "tree_size"])?;
    let seal_frame = safe_usize(&m["seal_frame"]).filter(|&s| s >= 1)?;
    let tree_size = safe_usize(&m["tree_size"]).filter(|&sz| sz == seal_frame.saturating_add(1))?;
    let seal_hash = lower_hex(&m["seal_hash"])?;
    let tree_root = lower_hex(&m["tree_root"])?;
    let seal = exact_keys(&m["seal"], &["body", "header", "path"])?;
    let header = &seal["header"];
    let hm = exact_keys(header, &HEADER_KEYS_V3)?;
    lower_hex(&hm["body_hash"])?;
    lower_hex(&hm["previous"])?;
    lower_hex(&hm["records_root"])?;
    if !hm["format"].is_string() || !hm["wal_op"].is_string() || safe_usize(&hm["seq"]).is_none() {
        return None;
    }
    let body = &seal["body"];
    exact_keys(body, &BODY_KEYS)?;
    let path = parse_hash_array(&seal["path"])?;
    Some(ParsedEndpoint { seal_frame, tree_size, seal_hash, tree_root, header, body, path })
}

fn verify_endpoint_seal(end: &ParsedEndpoint<'_>, origin: &str) -> Result<(), SpecFailure> {
    let s = end.seal_frame;
    // 3.1 Header frame match
    if end.header["format"] != FORMAT_V3 || safe_usize(&end.header["seq"]) != Some(s) || end.header["wal_op"] != "audit" {
        return Err(SpecFailure::new("CONSISTENCY_SEAL_INVALID", format!("seal header format/seq/wal_op mismatch at frame {s}")));
    }
    // 3.2 Body hash integrity
    let expected_body_hash = lower_hex(&end.header["body_hash"]).expect("validated in step 1");
    if body_hash(end.body) != expected_body_hash {
        return Err(SpecFailure::new("CONSISTENCY_SEAL_INVALID", format!("seal body_hash mismatch at frame {s}")));
    }
    // 3.3 Kernel seal frame check
    let Some(cmd) = exact_keys(&end.body["command"], &["kind", "seal"]) else {
        return Err(SpecFailure::new("CONSISTENCY_NOT_A_SEAL", format!("frame {s} is not a kernel seal frame")));
    };
    if end.body["actor"] != "kernel" || cmd["kind"] != "seal" || end.body["submission_id"] != format!("seal-{s}") {
        return Err(SpecFailure::new("CONSISTENCY_NOT_A_SEAL", format!("frame {s} is not a kernel seal frame")));
    }
    // 3.4 Seal object P
    let p = &cmd["seal"];
    let Some(pm) = exact_keys(p, &SEAL_KEYS) else {
        return Err(SpecFailure::new("CONSISTENCY_SEAL_INVALID", format!("malformed seal P at frame {s}")));
    };
    let Some(proj) = exact_keys(&pm["projections"], &["dependencies", "status"]) else {
        return Err(SpecFailure::new("CONSISTENCY_SEAL_INVALID", format!("malformed seal P.projections at frame {s}")));
    };
    let prev = lower_hex(&end.header["previous"]).expect("validated in step 1");
    let (Some(_), Some(_), Some(p_log_root), Some(p_wal_head), Some(_), Some(_)) = (
        lower_hex(&pm["audit_root"]),
        lower_hex(&pm["engine_root"]),
        lower_hex(&pm["log_root"]),
        lower_hex(&pm["wal_head"]),
        lower_hex(&proj["dependencies"]),
        lower_hex(&proj["status"]),
    ) else {
        return Err(SpecFailure::new("CONSISTENCY_SEAL_INVALID", format!("invalid hash field in seal P at frame {s}")));
    };
    let Some(run_id) = pm["run_id"].as_str() else {
        return Err(SpecFailure::new("CONSISTENCY_SEAL_INVALID", format!("seal P.run_id is not a string at frame {s}")));
    };
    if pm["format"] != SEAL_FORMAT || safe_usize(&pm["log_size"]) != Some(s) || p_wal_head != prev {
        return Err(SpecFailure::new("CONSISTENCY_SEAL_INVALID", format!("seal P format/log_size/wal_head mismatch at frame {s}")));
    }
    // 3.5 Origin match
    if sign::origin(run_id) != origin {
        return Err(SpecFailure::new("CONSISTENCY_ORIGIN_MISMATCH", format!("seal P.run_id origin differs from proof origin at frame {s}")));
    }
    // 3.6 Normative seal_hash and outcome check
    let computed = seal_hash(p);
    let Some(outcome) = exact_keys(&end.body["outcome"], &["kind", "result"]) else {
        return Err(SpecFailure::new("CONSISTENCY_SEAL_INVALID", format!("malformed seal outcome at frame {s}")));
    };
    let Some(result) = exact_keys(&outcome["result"], &["seal", "seal_hash"]) else {
        return Err(SpecFailure::new("CONSISTENCY_SEAL_INVALID", format!("malformed seal outcome.result at frame {s}")));
    };
    if outcome["kind"] != "value" || to_jcs(&result["seal"]) != to_jcs(p) || lower_hex(&result["seal_hash"]) != Some(computed) || computed != end.seal_hash {
        return Err(SpecFailure::new("CONSISTENCY_SEAL_INVALID", format!("seal_hash or outcome mismatch at frame {s}")));
    }
    // 3.7 Seal inclusion path and P.log_root prefix fold
    let seal_frame_hash = header_hash(end.header);
    if !trees::verify_log_path(&seal_frame_hash, s, end.tree_size, &end.path, &end.tree_root) {
        return Err(SpecFailure::new("CONSISTENCY_SEAL_PATH_MISMATCH", format!("seal inclusion path does not verify at frame {s}")));
    }
    if trees::log_prefix_root(&end.path) != Some(p_log_root) {
        return Err(SpecFailure::new("CONSISTENCY_SEAL_PATH_MISMATCH", format!("log_prefix_root disagrees with P.log_root at frame {s}")));
    }
    Ok(())
}

fn extract_checkpoint_body(bytes: &[u8]) -> Result<String, SpecFailure> {
    if bytes.windows(2).any(|w| w == b"\n\n") {
        Ok(sign::open_note_strict(bytes)?.body)
    } else {
        let s = std::str::from_utf8(bytes).map_err(|_| SpecFailure::new("CHECKPOINT_FORM", "checkpoint is not valid UTF-8"))?;
        Ok(s.to_string())
    }
}

/// Verify a `yuce-consistency/1` proof per `SPEC_SEAL_CONSISTENCY_AND_WITNESS_v1`, section 3.3,
/// returning a `yuce-consistency-report/1` JSON object (section 6.1).
pub fn verify(proof_bytes: &[u8], first_checkpoint: Option<&[u8]>, second_checkpoint: Option<&[u8]>, wal: Option<&Path>) -> Value {
    let checked_against = json!({
        "first_checkpoint": first_checkpoint.is_some(),
        "second_checkpoint": second_checkpoint.is_some(),
        "wal": wal.is_some(),
    });
    let not_verified = json!(["withdrawal_cascade", "signatures"]);
    let form_fail = |e: SpecFailure| {
        json!({
            "format": REPORT_FORMAT,
            "verdict": "FAIL",
            "failure": e.to_json(),
            "origin": null,
            "first": null,
            "second": null,
            "proof_len": null,
            "checked_against": checked_against,
            "not_verified": not_verified,
        })
    };

    // Step 1: Form
    let obj = match parse_strict_json_object(proof_bytes) {
        Ok(v) => v,
        Err(e) => return form_fail(e),
    };
    let Some(top) = exact_keys(&obj, &["first", "format", "origin", "proof", "second"]) else {
        return form_fail(SpecFailure::new("CONSISTENCY_FORM", "proof must have exact keys format, origin, first, second, proof"));
    };
    if top["format"] != FORMAT {
        return form_fail(SpecFailure::new("CONSISTENCY_FORM", format!("format must be {FORMAT}")));
    }
    let Some(origin) = top["origin"].as_str() else {
        return form_fail(SpecFailure::new("CONSISTENCY_FORM", "origin must be a string"));
    };
    if !origin.starts_with("yuce/") || origin.len() <= 5 || sign::has_control_strict(origin) || origin.contains('\n') {
        return form_fail(SpecFailure::new("CONSISTENCY_FORM", "invalid origin"));
    }
    let (Some(first), Some(second)) = (parse_endpoint(&top["first"]), parse_endpoint(&top["second"])) else {
        return form_fail(SpecFailure::new("CONSISTENCY_FORM", "invalid first or second seal endpoint"));
    };
    let Some(proof_hashes) = parse_hash_array(&top["proof"]) else {
        return form_fail(SpecFailure::new("CONSISTENCY_FORM", "proof must be an array of 64 lowercase hex hashes"));
    };

    let end_json = |e: &ParsedEndpoint<'_>| {
        json!({
            "seal_frame": e.seal_frame,
            "tree_size": e.tree_size,
            "tree_root": to_hex(&e.tree_root),
            "seal_hash": to_hex(&e.seal_hash),
        })
    };
    let fail_with = |e: SpecFailure| {
        json!({
            "format": REPORT_FORMAT,
            "verdict": "FAIL",
            "failure": e.to_json(),
            "origin": origin,
            "first": end_json(&first),
            "second": end_json(&second),
            "proof_len": proof_hashes.len(),
            "checked_against": checked_against,
            "not_verified": not_verified,
        })
    };

    // Step 2: Order
    if first.tree_size > second.tree_size {
        return fail_with(SpecFailure::new("CONSISTENCY_ORDER", format!("first.tree_size ({}) > second.tree_size ({})", first.tree_size, second.tree_size)));
    }

    // Step 3: Endpoint seal verification (offline)
    if let Err(e) = verify_endpoint_seal(&first, origin) {
        return fail_with(e);
    }
    if let Err(e) = verify_endpoint_seal(&second, origin) {
        return fail_with(e);
    }

    // Step 4: Tree consistency (RFC 9162 section 2.1.4.2)
    if !trees::verify_log_consistency(first.tree_size, second.tree_size, &first.tree_root, &second.tree_root, &proof_hashes) {
        return fail_with(SpecFailure::new("CONSISTENCY_PROOF_MISMATCH", "RFC 9162 consistency proof verification failed"));
    }

    // Step 5: External checkpoint binding
    for (cp_opt, end, label) in [(first_checkpoint, &first, "first_checkpoint"), (second_checkpoint, &second, "second_checkpoint")] {
        let Some(cp_bytes) = cp_opt else { continue };
        let body = match extract_checkpoint_body(cp_bytes) {
            Ok(b) => b,
            Err(e) => return fail_with(e),
        };
        let (cp_origin, cp_size, cp_root) = match sign::parse_checkpoint_strict(&body) {
            Ok(cp) => cp,
            Err(e) => return fail_with(e),
        };
        if cp_origin != origin {
            return fail_with(SpecFailure::new("CONSISTENCY_ORIGIN_MISMATCH", format!("{label} origin {cp_origin:?} != proof origin {origin:?}")));
        }
        if cp_size != end.tree_size || cp_root != end.tree_root {
            return fail_with(SpecFailure::new("CONSISTENCY_CHECKPOINT_MISMATCH", format!("{label} disagrees on tree_size or tree_root")));
        }
    }

    // Step 6: Optional journal binding
    if let Some(wal_path) = wal {
        let scan = match AuditJournal::read(wal_path) {
            Ok(s) => s,
            Err(e) => return fail_with(SpecFailure::new("CONSISTENCY_JOURNAL_FAILED", e.message)),
        };
        if scan.format != FrameFormat::V3 || (!scan.live && scan.bytes > scan.complete_bytes) {
            return fail_with(SpecFailure::new("CONSISTENCY_JOURNAL_FAILED", "journal is not a complete sbgk-session-log/3 file"));
        }
        if let Err(e) = AuditState::verify_scan(&scan, &mut |_, _, _| {}) {
            return fail_with(SpecFailure::new("CONSISTENCY_JOURNAL_FAILED", e.message));
        }
        let genesis = scan.payloads.get(0);
        let run_id = genesis["run_id"].as_str().unwrap_or_default();
        if sign::origin(run_id) != origin {
            return fail_with(SpecFailure::new("CONSISTENCY_ORIGIN_MISMATCH", "journal run_id differs from proof origin"));
        }
        let n = scan.payloads.len();
        if first.tree_size > n || second.tree_size > n {
            return fail_with(SpecFailure::new("CONSISTENCY_SIZE_EXCEEDS_JOURNAL", format!("proof tree_size exceeds journal frame count ({n})")));
        }
        for end in [&first, &second] {
            let s = end.seal_frame;
            if s == 0 || !is_seal_body(&scan.payloads.get(s)) {
                return fail_with(SpecFailure::new("CONSISTENCY_NOT_A_SEAL", format!("journal frame {s} is not a kernel seal")));
            }
        }
        for end in [&first, &second] {
            let s = end.seal_frame;
            let body = scan.payloads.get(s);
            let header = match frame_header_from_scan(&scan, s) {
                Ok(h) => h,
                Err(e) => return fail_with(e),
            };
            let wal_sh = seal_hash(&body["command"]["seal"]);
            let wal_root = trees::log_root(&scan.heads[..end.tree_size]);
            if wal_sh != end.seal_hash || wal_root != end.tree_root || to_jcs(&header) != to_jcs(end.header) || to_jcs(&body) != to_jcs(end.body) {
                return fail_with(SpecFailure::new("CONSISTENCY_JOURNAL_MISMATCH", format!("journal seal at frame {s} disagrees with proof")));
            }
        }
    }

    json!({
        "format": REPORT_FORMAT,
        "verdict": "PASS",
        "failure": null,
        "origin": origin,
        "first": end_json(&first),
        "second": end_json(&second),
        "proof_len": proof_hashes.len(),
        "checked_against": checked_against,
        "not_verified": not_verified,
    })
}
