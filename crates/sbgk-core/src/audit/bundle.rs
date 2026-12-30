//! Local, read-only export of a verified WAL prefix and the event bytes it anchors.
//! The read barrier is the immutable buffer already held by JournalScan. No second
//! open of the WAL and no recovery, signing, or sealing of either input.
use super::persistence::{AuditJournal, JournalScan};
use super::state::{AuditState, RULES_VERSION_6};
use super::{sign, tape, AuditStore};
use crate::hash::{sha256, to_hex, Hash};
use crate::jcs::to_jcs;
use serde_json::{json, Value};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, PartialEq, Eq)]
pub enum BarrierError {
    Unsealed,
    Conflict,
    Output,
    Checkpoint,
}

impl BarrierError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Unsealed => "TAPE_HEAD_UNSEALED",
            Self::Conflict => "CROSS_FILE_BARRIER_CONFLICT",
            Self::Output => "BUNDLE_OUTPUT_UNAVAILABLE",
            Self::Checkpoint => "CHECKPOINT_INVALID",
        }
    }

    pub fn exit_code(&self) -> i32 {
        if *self == Self::Unsealed {
            1
        } else {
            2
        }
    }
}
use BarrierError::{Checkpoint, Conflict, Output, Unsealed};
type Result<T> = std::result::Result<T, BarrierError>;

fn absent(path: &Path) -> bool {
    path.symlink_metadata().is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
}

fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = fs::File::create_new(path).map_err(|_| Output)?;
    f.write_all(bytes).and_then(|()| f.sync_all()).map_err(|_| Output)
}

// Never interpret an untrusted journal id as a path. This is also the
// portable subset when a bundle made on Unix is copied to Windows.
fn component(id: &str) -> bool {
    !id.is_empty()
        && !id.ends_with(['.', ' '])
        && !id.contains(['/', '\\', ':', '"', '<', '>', '|', '?', '*'])
        && !id.chars().any(char::is_control)
        && !matches!(
            id.split('.').next().unwrap_or("").to_ascii_uppercase().as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        )
}

struct Stage(PathBuf);
impl Drop for Stage {
    fn drop(&mut self) {
        if !self.0.as_os_str().is_empty() {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}
impl Stage {
    fn new(out: &Path, tape: &Path, wal: &Path) -> Result<Self> {
        if !absent(out) || out.file_name().is_none() {
            return Err(Output);
        }
        let parent = out.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let real = parent.canonicalize().map_err(|_| Output)?;
        for input in [tape, &checkpoint_dir(wal)] {
            if input.canonicalize().is_ok_and(|p| real.starts_with(p)) {
                return Err(Output);
            }
        }
        let path = parent.join(format!(".yuce-{}", sign::random_hex(8).map_err(|_| Output)?));
        let builder = &mut fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(builder, 0o700);
        builder.create(&path).map_err(|_| Output)?;
        Ok(Self(path))
    }
    fn publish(mut self, out: &Path) -> Result<()> {
        if !absent(out) {
            return Err(Output);
        }
        fs::rename(&self.0, out).map_err(|_| Output)?;
        self.0.clear();
        Ok(())
    }
}

struct Cut {
    scan: JournalScan,
    state: AuditState,
    anchors: Vec<Value>,
    docs: Vec<(String, Vec<u8>)>,
}

impl Cut {
    fn read(wal: &Path, include_docs: bool) -> Result<Self> {
        let scan = AuditJournal::read(wal).map_err(|_| Conflict)?;
        if scan.complete_bytes != scan.bytes {
            return Err(Conflict);
        }
        let mut docs = Vec::new();
        let mut invalid = false;
        let (state, _) = AuditState::verify_scan(&scan, &mut |n, state, _| {
            if include_docs && n == 1 {
                for id in state.docs() {
                    if let Some(bytes) = state.genesis_source_bytes(&id) {
                        let digest = to_hex(&sha256(bytes));
                        if state.source_document(&id).is_none_or(|d| d["raw_sha256"] != digest) {
                            invalid = true;
                        }
                        docs.push((digest, bytes.to_vec()));
                    } else {
                        invalid = true;
                    }
                }
            }
        })
        .map_err(|_| Conflict)?;
        if invalid {
            return Err(Conflict);
        }
        let mut anchors = Vec::new();
        if state.rules_version() == RULES_VERSION_6 {
            for mut frame in scan.payloads.iter().skip(1) {
                if frame["command"]["kind"] == "tape_head" && frame["outcome"]["kind"] == "value" {
                    anchors.push(frame["command"]["anchor"].take());
                }
            }
        }
        Ok(Self { scan, state, anchors, docs })
    }

    fn summary(&self) -> Value {
        json!({"wal_head":to_hex(self.scan.heads.last().expect("verified genesis")),
               "wal_byte_len":self.scan.complete_bytes, "wal_frames":self.scan.heads.len(),
               "audit_root":to_hex(&self.state.audit_root()), "engine_root":to_hex(&self.state.engine_root()),
               "tape_bindings":self.state.tape_bindings()})
    }

    fn checkpoint(&self, n: usize, note: &[u8], key: &sign::NoteVerifier) -> Result<()> {
        if !self.state.seals().iter().any(|(seq, _)| *seq == n) {
            return Err(Checkpoint);
        }
        let parsed = sign::open_note(std::str::from_utf8(note).map_err(|_| Checkpoint)?).map_err(|_| Checkpoint)?;
        if !key.signed(&parsed) || parsed.body != sign::checkpoint_body(&sign::origin(self.state.run_id()), &self.scan.heads[..=n]) {
            return Err(Checkpoint);
        }
        Ok(())
    }

    fn checkpoints(&self, wal: &Path, stage: &Path) -> Result<()> {
        let src = checkpoint_dir(wal);
        let dst = stage.join("run.wal.checkpoints");
        let mut verifier = None;
        for &(n, _) in self.state.seals() {
            let name = format!("seal-{n}.txt");
            let path = src.join(&name);
            if absent(&path) {
                continue;
            }
            if verifier.is_none() {
                let key_bytes = regular_bytes(&src.join("verifier.key"), 4096)?;
                verifier = Some(parse_key(&key_bytes)?);
                fs::create_dir(&dst).map_err(|_| Output)?;
                write(&dst.join("verifier.key"), &key_bytes)?;
            }
            let note = regular_bytes(&path, 1024 * 1024)?;
            self.checkpoint(n, &note, verifier.as_ref().unwrap())?;
            write(&dst.join(name), &note)?;
        }
        Ok(())
    }

    fn check_tape(&self, src: &Path, dst: Option<&Path>, report: &mut Value) -> Result<()> {
        let mut present = Vec::new();
        let mut missing = Vec::new();
        if !self.anchors.is_empty() {
            let path = src.join("tape.jsonl");
            if !path.symlink_metadata().is_ok_and(|m| m.is_file()) {
                return Err(Conflict);
            }
            let mut file = if let Some(folder) = dst {
                fs::create_dir_all(folder.join("blobs")).map_err(|_| Output)?;
                Some(fs::File::create_new(folder.join("tape.jsonl")).map_err(|_| Output)?)
            } else {
                None
            };
            let mut sink = io::sink();
            let target: &mut dyn Write = match &mut file {
                Some(f) => f,
                None => &mut sink,
            };
            let events = tape::anchored_prefix(&path, &self.anchors, target).map_err(|_| Conflict)?;
            if let Some(f) = file {
                f.sync_all().map_err(|_| Output)?;
            }
            for event in events {
                let seq = event.tape_seq;
                if copy_blob(&event, src, dst)? {
                    present.push(seq)
                } else {
                    missing.push(seq)
                }
            }
        }
        let mut not_verified = vec!["host_storage_erasure"];
        let status = if missing.is_empty() {
            "present_verified"
        } else {
            not_verified.push("absent_excerpt_payloads");
            "absent_from_bundle"
        };
        report["bundle_bytes"] = json!(status);
        report["present_blob_seqs"] = json!(present);
        report["absent_blob_seqs"] = json!(missing);
        report["not_verified"] = json!(not_verified);
        if let Some(b) = report["tape_bindings"].as_array_mut().and_then(|b| b.first_mut()) {
            b["bundle_bytes"] = json!(status);
            b["present_blob_seqs"] = json!(present);
            b["absent_blob_seqs"] = json!(missing);
        }
        Ok(())
    }
}

fn checkpoint_dir(wal: &Path) -> PathBuf {
    let mut dir = wal.as_os_str().to_owned();
    dir.push(".checkpoints");
    PathBuf::from(dir)
}

fn parse_key(data: &[u8]) -> Result<sign::NoteVerifier> {
    sign::NoteVerifier::parse(std::str::from_utf8(data).map_err(|_| Checkpoint)?).map_err(|_| Checkpoint)
}

fn regular_bytes(path: &Path, limit: u64) -> Result<Vec<u8>> {
    if !path.symlink_metadata().is_ok_and(|m| m.is_file() && m.len() <= limit) {
        return Err(Conflict);
    }
    let mut buf = Vec::new();
    fs::File::open(path).and_then(|f| f.take(limit + 1).read_to_end(&mut buf)).map_err(|_| Conflict)?;
    if buf.len() as u64 > limit {
        return Err(Conflict);
    }
    Ok(buf)
}

// Inspect and copy the exact same bytes. Missing during scrub is not a hash failure.
fn copy_blob(event: &tape::TapeEvent, src: &Path, dst: Option<&Path>) -> Result<bool> {
    use sha2::{Digest, Sha256};
    let path = tape::blob_path(src, event.tape_seq);
    match path.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Ok(meta) if meta.is_file() && meta.len() == event.payload_size as u64 => {}
        _ => return Err(Conflict),
    }
    let mut input = match fs::File::open(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        other => other.map_err(|_| Conflict)?,
    };
    let mut output = if let Some(dir) = dst {
        let path = tape::blob_path(dir, event.tape_seq);
        fs::create_dir_all(path.parent().unwrap()).map_err(|_| Output)?;
        Some(fs::File::create_new(path).map_err(|_| Output)?)
    } else {
        None
    };
    let mut digest = Sha256::new();
    let mut block = [0u8; 16384];
    let mut remaining = event.payload_size;
    loop {
        let n = input.read(&mut block).map_err(|_| Conflict)?;
        if n == 0 {
            break;
        }
        remaining = remaining.checked_sub(n).ok_or(Conflict)?;
        digest.update(&block[..n]);
        if let Some(f) = &mut output {
            f.write_all(&block[..n]).map_err(|_| Output)?;
        }
    }
    let hash: Hash = digest.finalize().into();
    if remaining != 0 || hash != event.payload_sha256 {
        return Err(Conflict);
    }
    if let Some(f) = output {
        f.sync_all().map_err(|_| Output)?;
    }
    Ok(true)
}

/// Materialize one sealed C1 prefix. No output or staging directory on a refused seal.
pub fn export(wal: &Path, tape_dir: &Path, out: &Path) -> Result<Value> {
    let cut = Cut::read(wal, true)?;
    let mut manifest = cut.summary();
    if cut.state.rules_version() != RULES_VERSION_6 || !component(cut.state.run_id()) {
        return Err(Conflict);
    }
    if !cut.anchors.is_empty() && manifest["tape_bindings"][0]["sealed"] != true {
        return Err(Unsealed);
    }
    let stage = Stage::new(out, tape_dir, wal)?;
    let dir = &stage.0;
    manifest["schema"] = json!("yuce-bundle/1");
    write(&dir.join("run.wal"), cut.scan.payloads.committed_bytes())?;
    cut.checkpoints(wal, dir).map_err(|e| if e == Checkpoint { Conflict } else { e })?;
    let docs = dir.join("docs");
    fs::create_dir(&docs).map_err(|_| Output)?;
    let mut copied = std::collections::BTreeSet::new();
    for (hash, bytes) in &cut.docs {
        if copied.insert(hash) {
            write(&docs.join(hash), bytes)?;
        }
    }
    manifest["document_sha256"] = json!(copied);
    let tape_out = dir.join("tapes").join(cut.state.run_id());
    cut.check_tape(tape_dir, Some(&tape_out), &mut manifest)?;
    write(&dir.join("bundle_manifest.json"), (to_jcs(&manifest) + "\n").as_bytes())?;
    stage.publish(out)?;
    Ok(manifest)
}

/// Owner-only. The caller holds the server borrow. Accept a seal number and
/// optional public key, never client-supplied paths. Verification cannot sign.
pub fn verify_at(wal: &Path, live: Option<&AuditState>, checkpoint: Option<usize>, key: Option<&str>) -> Result<Value> {
    let cut = Cut::read(wal, false)?;
    if live.is_some_and(|live| {
        live.wal_head().as_ref() != cut.scan.heads.last()
            || live.entries() != Some(cut.scan.heads.len())
            || live.tape_bindings() != cut.state.tape_bindings()
            || live.audit_root() != cut.state.audit_root()
            || live.engine_root() != cut.state.engine_root()
    }) {
        return Err(Conflict);
    }
    let mut report = cut.summary();
    report["status"] = json!("VERIFIED");
    report["checkpoint"] = Value::Null;
    if let Some(n) = checkpoint {
        let folder = checkpoint_dir(wal);
        let note = regular_bytes(&folder.join(format!("seal-{n}.txt")), 1024 * 1024).map_err(|_| Checkpoint)?;
        let verifier = match key {
            Some(text) => parse_key(text.as_bytes())?,
            None => parse_key(&regular_bytes(&folder.join("verifier.key"), 4096).map_err(|_| Checkpoint)?)?,
        };
        cut.checkpoint(n, &note, &verifier)?;
        report["checkpoint"] = json!({"seal":n, "signature_valid":true,"key_supplied":key.is_some()});
    } else if key.is_some() {
        return Err(Checkpoint);
    }
    report["tape_check"] = if cut.anchors.is_empty() {
        json!("NO_BINDING")
    } else if let Some(dir) = live.and_then(AuditState::tape_dir) {
        cut.check_tape(dir, None, &mut report)?;
        json!("PREFIX_VERIFIED")
    } else {
        report["not_verified"] = json!(["tape_files", "host_storage_erasure"]);
        json!("WAL_BINDING_ONLY")
    };
    Ok(report)
}
