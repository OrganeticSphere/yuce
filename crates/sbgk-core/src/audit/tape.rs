//! fast append-only event tape (`yuce-tape/1`) with content-addressed/per-sequence erasable blobs,
//! signed scribe anchor heads (`yuce-tape-head/1`), Merkle-proved excerpts (`yuce-excerpt/1` + `yuce-tape-proof/1`),
//! and the open pre-execution gate verdict schema (`GateVerdict`).

use super::persistence::{lower_hex, safe_integers};
use super::sign::{open_note, verified_by, NoteSigner, NoteVerifier};
use super::trees;
use crate::error::{Code, KResult, KernelError};
use crate::hash::{sha256, sha256_parts, to_hex, Hash, ZERO_HASH};
use crate::jcs::to_jcs;
use serde_json::{json, Map, Value};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

mod recovery;

pub const TAPE_FORMAT: &str = "yuce-tape/1";
pub const TAPE_HEAD_FORMAT: &str = "yuce-tape-head/1";
pub const TAPE_PROOF_FORMAT: &str = "yuce-tape-proof/1";
pub const EXCERPT_HEADER_PREFIX: &str = "yuce-excerpt/1";
pub const TAPE_DOC_PREFIX: &str = "tape:";
pub const EVENT_DOMAIN: &[u8] = b"YUCE-TAPE-EVENT/1\0";
pub const HEAD_NOTE_PREFIX: &str = "YUCE-TAPE-HEAD/1\n";

const CHANNELS: [&str; 4] = ["mcp.tools", "msg.in", "msg.out", "gate"];

/// Closed list of gate reason codes agreed across the open C1 scribe and external gate brokers.
pub const REASON_CODES: [&str; 9] = [
    "OK",
    "GATE_UNAVAILABLE",
    "GROUND_WITHDRAWN",
    "GROUND_STALE",
    "SOURCE_SUPERSEDED",
    "SOURCE_CONTRADICTED",
    "CONDITION_CONTRADICTION",
    "CONDITION_UNDETERMINED",
    "CONDITION_CITED_CLAUSE_NOT_MET",
];

pub const SOURCE_SEAL_STATES: [&str; 3] = ["ACTIVE", "SUPERSEDED", "WITHDRAWN"];

const EVENT_BODY_KEYS: [&str; 12] =
    ["chan", "chan_seq", "corr_id", "format", "host_ts_ms", "kind", "meta", "payload_len", "payload_sha256", "prev_hash", "tape_id", "tape_seq"];
const HEAD_KEYS: [&str; 13] = [
    "channel_counts",
    "consistency_from_prev",
    "format",
    "genesis_hash",
    "open_requests",
    "prev_tape_root",
    "prev_tape_size",
    "run_id",
    "scribe_id",
    "scribe_pubkey",
    "tape_id",
    "tape_root",
    "tape_size",
];
const PROOF_KEYS: [&str; 5] = ["events", "format", "head_root", "head_size", "tape_id"];

fn bad(field: &str, message: impl Into<String>) -> KernelError {
    KernelError::new(Code::BadField, message).field(field)
}

fn exact_keys(obj: &Map<String, Value>, expected: &[&str], field: &str) -> KResult<()> {
    let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
    keys.sort_unstable();
    if keys != expected {
        return Err(bad(field, format!("expected exact keys {expected:?}, got {keys:?}")));
    }
    Ok(())
}

fn is_ident(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= 1024 && !s.chars().any(char::is_control)
}

/// Validates and canonicalizes a pinned scribe public key in C2SP verifier key format (`<name>+<id>+<base64>`).
/// Small-order weak Ed25519 public keys are rejected by `NoteVerifier::parse`.
pub fn normalize_scribe_pubkey(key_text: &str) -> KResult<String> {
    let v = NoteVerifier::parse(key_text.trim())?;
    Ok(v.text())
}

/// Computes `SHA256("YUCE-TAPE-EVENT/1\0" || JCS(body_without_event_hash))`.
pub fn compute_event_hash(body_without_hash: &Value) -> Hash {
    sha256_parts(&[EVENT_DOMAIN, to_jcs(body_without_hash).as_bytes()])
}

/// Path to `<tape_dir>/blobs/<shard>/<seq>.blob` where `<shard>` is `seq / 1000` formatted to 4 digits.
pub fn blob_path(tape_dir: &Path, seq: u64) -> PathBuf {
    tape_dir.join("blobs").join(format!("{:04}", seq / 1000)).join(format!("{seq}.blob"))
}

/// Header only. The payload is never part of the hash chain or the proof.
#[derive(Clone, Debug)]
pub struct TapeEvent {
    pub tape_seq: u64,
    pub run_id: String,
    pub event_kind: String,
    pub payload_size: usize,
    pub payload_sha256: Hash,
    pub prev_event_hash: Hash,
    pub event_hash: Hash,
    body: Value,
}

impl TapeEvent {
    fn parse(body: &Value) -> KResult<Self> {
        let obj = body.as_object().ok_or_else(|| bad("body", "missing event body"))?;
        exact_keys(obj, &EVENT_BODY_KEYS, "body")?;
        let get = |k: &str| body[k].as_str().filter(|s| is_ident(s)).ok_or_else(|| bad("body", format!("bad {k}")));
        let num = |k: &str| body[k].as_u64().ok_or_else(|| bad("body", format!("bad {k}")));
        if !safe_integers(body) || get("format")? != TAPE_FORMAT || !body["meta"].is_object() {
            return Err(bad("body", "bad tape event"));
        }
        let tape_seq = num("tape_seq")?;
        let kind = get("kind")?;
        let channel = get("chan")?;
        let _ = num("host_ts_ms")?;
        let _ = num("chan_seq")?;
        let corr = body["corr_id"].as_str().filter(|s| is_ident(s));
        let payload_size = usize::try_from(num("payload_len")?).map_err(|_| bad("payload_len", "bad length"))?;
        let payload_sha256 = lower_hex(&body["payload_sha256"]).ok_or_else(|| bad("payload_sha256", "invalid hash"))?;
        if (kind == "genesis") != (tape_seq == 0) || (matches!(kind, "genesis" | "no_response") && (payload_size != 0 || payload_sha256 != sha256(b""))) {
            return Err(bad("kind", "bad genesis or no_response"));
        }
        if tape_seq > 0 {
            let meta = &body["meta"];
            let id = &meta["jsonrpc_id"];
            let direction = match (channel, kind) {
                ("msg.in", _) | (_, "request") => "client_to_server",
                ("msg.out", _) | (_, "response") => "server_to_client",
                _ => "scribe_internal",
            };
            if !meta["actor_id"].as_str().is_some_and(is_ident)
                || meta["direction"] != direction
                || !(meta["method"].is_null() || meta["method"].as_str().is_some_and(is_ident))
                || !(id.is_u64() || id.as_str().is_some_and(|s| s.len() <= 1024 && !s.chars().any(char::is_control)) || (kind == "message" && id.is_null()))
                || (kind == "request" && body["corr_id"] != format!("mcp.tools:{}", body["chan_seq"]))
            {
                return Err(bad("meta", "invalid event metadata"));
            }
        }
        match kind {
            "genesis"
                if channel == "_tape"
                    && body["chan_seq"] == 0
                    && body["corr_id"].is_null()
                    && body["meta"]["channels"] == json!(CHANNELS)
                    && body["meta"]["run_id"] == body["tape_id"]
                    && lower_hex(&body["meta"]["genesis_hash"]).is_some() => {}
            "request" | "response" | "no_response" if channel == "mcp.tools" && corr.is_some() => {}
            "message" if matches!(channel, "msg.in" | "msg.out" | "gate") && body["corr_id"].is_null() => {}
            _ => return Err(bad("kind", "unexpected event on channel")),
        }
        Ok(Self {
            tape_seq,
            run_id: get("tape_id")?.to_string(),
            event_kind: kind.to_string(),
            payload_size,
            payload_sha256,
            prev_event_hash: lower_hex(&body["prev_hash"]).ok_or_else(|| bad("prev_hash", "invalid previous hash"))?,
            event_hash: compute_event_hash(body),
            body: body.clone(),
        })
    }
    pub(super) fn blob_matches(&self, dir: &Path) -> bool {
        let path = blob_path(dir, self.tape_seq);
        path.symlink_metadata().is_ok_and(|m| m.is_file() && m.len() == self.payload_size as u64)
            && std::fs::read(path).is_ok_and(|bytes| sha256(&bytes) == self.payload_sha256)
    }

    fn header(&self) -> String {
        format!(
            "Event {} [{}#{}] kind={} corr={} ts={} sha256={} len={}\nPayload:\n",
            self.tape_seq,
            self.body["chan"].as_str().unwrap(),
            self.body["chan_seq"],
            self.event_kind,
            self.body["corr_id"].as_str().unwrap_or("-"),
            self.body["host_ts_ms"],
            to_hex(&self.payload_sha256),
            self.payload_size
        )
    }
}

#[derive(Clone, Debug, Default)]
struct Channels {
    counts: [u64; 4],
    pending: std::collections::BTreeMap<String, String>,
}
impl Channels {
    fn accept(&mut self, e: &TapeEvent) -> KResult<()> {
        if e.tape_seq == 0 {
            return Ok(());
        }
        let b = &e.body;
        let slot = CHANNELS.iter().position(|&c| b["chan"] == c).ok_or_else(|| bad("chan", "undeclared channel"))?;
        if b["chan_seq"] != self.counts[slot] {
            return Err(bad("chan_seq", "channel gap"));
        }
        let key = to_jcs(&json!([b["meta"]["actor_id"], b["meta"]["jsonrpc_id"]]));
        match e.event_kind.as_str() {
            "request" => {
                let corr = format!("mcp.tools:{}", self.counts[slot]);
                if b["corr_id"] != corr || self.pending.len() >= 64 || self.pending.insert(key, corr).is_some() {
                    return Err(bad("corr_id", "duplicate or excess request"));
                }
            }
            "response" | "no_response" if self.pending.remove(&key).as_deref() != b["corr_id"].as_str() => {
                return Err(bad("corr_id", "orphan response"));
            }
            _ => {}
        }
        self.counts[slot] += 1;
        Ok(())
    }
}

fn parse_event_object(obj: &Map<String, Value>, proof: bool) -> KResult<(TapeEvent, Vec<Hash>)> {
    exact_keys(obj, if proof { &["audit_path", "body"] } else { &["body", "event_hash"] }, "tape_event")?;
    let ev = TapeEvent::parse(&obj["body"])?;
    let path = if proof {
        let arr = obj["audit_path"].as_array().filter(|a| a.len() <= 64).ok_or_else(|| bad("audit_path", "expected an inclusion path"))?;
        arr.iter().map(|v| lower_hex(v).ok_or_else(|| bad("audit_path", "bad hash"))).collect::<KResult<Vec<_>>>()?
    } else {
        if lower_hex(&obj["event_hash"]) != Some(ev.event_hash) {
            return Err(bad("event_hash", "incorrect event hash"));
        }
        vec![]
    };
    Ok((ev, path))
}

/// Append-only writer and reader for a local `yuce-tape/1` directory.
pub struct TapeStore {
    dir: PathBuf,
    run_id: String,
    events: Vec<TapeEvent>,
    channels: Channels,
    _lock: File,
    writer: File,
}

impl TapeStore {
    pub fn open_or_create(dir: &Path, run_id: &str) -> KResult<Self> {
        Self::open_inner(dir, run_id, None)
    }

    /// Check the bridge's scribe and recovery mode under the writer lock,
    /// before reconciling incomplete files left by an interrupted write.
    pub fn open_for_bridge(dir: &Path, run_id: &str, key: Option<&str>, recover: bool) -> KResult<Self> {
        Self::open_inner(dir, run_id, Some((key, recover)))
    }

    fn open_inner(dir: &Path, run_id: &str, bridge: Option<(Option<&str>, bool)>) -> KResult<Self> {
        if !is_ident(run_id) {
            return Err(bad("run_id", "run_id must be a valid identifier"));
        }
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(dir.join("blobs")).map_err(|e| bad("tape_dir", format!("cannot create {}: {e}", dir.display())))?;
        let tape_path = dir.join("tape.jsonl");
        let lock = lock_tape_until(dir, bridge.is_some())?;
        let writer = OpenOptions::new().create(true).append(true).open(&tape_path).map_err(|e| bad("tape_jsonl", e.to_string()))?;
        let mut channels = Channels::default();
        let (events, tail, len) = read_committed(&tape_path, &mut channels)?;
        if let Some(first) = events.first() {
            if first.run_id != run_id {
                return Err(bad("run_id", format!("existing tape run_id '{}' differs from '{}'", first.run_id, run_id)));
            }
            if let Some((key, recover)) = bridge {
                Self::check_recovery(first, &channels, key, recover)?;
            }
        }
        recovery::reconcile(dir, &events, &tail, len)?;
        Ok(Self { dir: dir.to_path_buf(), run_id: run_id.to_string(), events, channels, _lock: lock, writer })
    }

    fn check_recovery(first: &TapeEvent, channels: &Channels, key: Option<&str>, recover: bool) -> KResult<()> {
        if first.body["meta"]["scribe_pubkey"] != json!(key) {
            return Err(bad("tape", "INVALID_SCRIBE_SIGNATURE: existing tape belongs to another scribe"));
        }
        if !channels.pending.is_empty() && (!recover || key.is_none()) {
            return Err(bad("tape", "incomplete request at restart"));
        }
        Ok(())
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn events(&self) -> &[TapeEvent] {
        &self.events
    }

    pub fn event_hashes(&self) -> Vec<Hash> {
        self.events.iter().map(|e| e.event_hash).collect()
    }

    pub fn bind(&mut self, genesis_hash: &str, key: Option<&str>) -> KResult<()> {
        self.bind_for_bridge(genesis_hash, key, false)
    }

    /// A signed writer can complete unanswered requests left by an unclean shutdown.
    /// Readers never call this method. Check the stored binding before appending anything.
    pub fn bind_for_bridge(&mut self, genesis_hash: &str, key: Option<&str>, recover: bool) -> KResult<()> {
        let meta = json!({"channels":CHANNELS,"genesis_hash":genesis_hash,"run_id":self.run_id,"scribe_pubkey":key,"scribe_key_id":key.and_then(|s|s.split('+').nth(1))});
        if let Some(first) = self.events.first() {
            Self::check_recovery(first, &self.channels, key, recover)?;
            if first.body["meta"] != meta {
                return Err(bad("tape", "different tape genesis"));
            }
            if !self.channels.pending.is_empty() {
                self.drain_pending("bridge_shutdown", "unclean_restart_recovery")?;
            }
        } else {
            self.write("_tape", "genesis", None, meta, b"")?;
        }
        Ok(())
    }

    /// Preserve request sequence order, not JSON-RPC id order. Use the tape's own
    /// correlation table, which is reconstructed on restart and has at most 64 entries.
    pub fn drain_pending(&mut self, reason: &str, detail: &str) -> KResult<Vec<(usize, usize)>> {
        let mut remaining: Vec<_> = self.channels.pending.values().collect();
        let mut requests = Vec::new();
        for e in self.events.iter().rev() {
            if remaining.is_empty() {
                break;
            }
            if e.event_kind == "request" {
                if let Some(i) = remaining.iter().position(|v| e.body["corr_id"] == v.as_str()) {
                    requests.push((e.tape_seq as usize, remaining.swap_remove(i).clone(), e.body["meta"].clone()));
                }
            }
        }
        if !remaining.is_empty() {
            return Err(bad("corr_id", "missing pending request"));
        }
        let mut completed = Vec::new();
        for (seq, corr, mut meta) in requests.into_iter().rev() {
            meta["direction"] = json!("scribe_internal");
            meta["reason"] = json!(reason);
            meta["detail"] = json!(detail);
            let ev = self.write("mcp.tools", "no_response", Some(corr), meta, b"")?;
            completed.push((seq, ev.tape_seq as usize));
        }
        self.writer.sync_all().map_err(|e| bad("tape_jsonl", e.to_string()))?;
        Ok(completed)
    }

    pub fn append(&mut self, actor: &str, direction: &str, kind: &str, method: Option<&str>, id: Value, payload: &[u8]) -> KResult<TapeEvent> {
        if !is_ident(actor)
            || method.is_some_and(|m| !is_ident(m))
            || !(id.is_null() || id.is_u64() || id.as_str().is_some_and(|s| s.len() <= 1024 && !s.chars().any(char::is_control)))
        {
            return Err(bad("meta", "invalid actor, method or request id"));
        }
        let mut meta = json!({"actor_id":actor,"direction":direction,"method":method,"jsonrpc_id":id});
        let chan = match kind {
            "message" if direction == "client_to_server" => "msg.in",
            "message" => "msg.out",
            "gate_verdict" => "gate",
            _ => "mcp.tools",
        };
        let corr = match kind {
            "request" => Some(format!("mcp.tools:{}", self.channels.counts[0])),
            "response" | "no_response" => self.channels.pending.get(&to_jcs(&json!([actor, id]))).cloned(),
            _ => None,
        };
        if kind == "no_response" {
            meta["reason"] = json!("bridge_shutdown");
        }
        self.write(chan, if kind == "gate_verdict" { "message" } else { kind }, corr, meta, payload)
    }

    fn write(&mut self, chan: &str, kind: &str, corr: Option<String>, meta: Value, payload: &[u8]) -> KResult<TapeEvent> {
        let seq = self.events.len() as u64;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_millis() as u64;
        let body = json!({
            "chan":chan,"chan_seq":CHANNELS.iter().position(|&c|c==chan).map_or(0,|i|self.channels.counts[i]),
            "corr_id":corr,"format":TAPE_FORMAT,"host_ts_ms":now,"kind":kind,"meta":meta,"payload_len":payload.len(),
            "payload_sha256":to_hex(&sha256(payload)),"prev_hash":to_hex(&self.events.last().map_or(ZERO_HASH,|e|e.event_hash)),
            "tape_id":self.run_id,"tape_seq":seq
        });
        let ev = TapeEvent::parse(&body)?;
        let mut channels = self.channels.clone();
        channels.accept(&ev)?;
        let blob = blob_path(&self.dir, seq);
        if let Some(parent) = blob.parent() {
            std::fs::create_dir_all(parent).map_err(|e| bad("tape_blob", format!("cannot create shard {}: {e}", parent.display())))?;
        }
        {
            let mut bf =
                OpenOptions::new().write(true).create_new(true).open(&blob).map_err(|e| bad("tape_blob", format!("cannot write {}: {e}", blob.display())))?;
            bf.write_all(payload).and_then(|()| bf.sync_all()).map_err(|e| bad("tape_blob", format!("cannot sync {}: {e}", blob.display())))?;
        }

        let mut line = to_jcs(&json!({"body":body,"event_hash":to_hex(&ev.event_hash)}));
        line.push('\n');

        self.writer
            .write_all(line.as_bytes())
            .and_then(|()| self.writer.sync_all())
            .map_err(|e| bad("tape_jsonl", format!("cannot append tape event: {e}")))?;

        self.channels = channels;
        self.events.push(ev.clone());
        Ok(ev)
    }
}

/// Reads and validates the hash chain and JCS canonicality of `<tape_path>`.
pub fn read_tape_events(tape_path: &Path) -> KResult<Vec<TapeEvent>> {
    let (events, tail, _) = read_committed(tape_path, &mut Channels::default())?;
    if !tail.is_empty() {
        return Err(bad("tape_jsonl", "unterminated tape event"));
    }
    Ok(events)
}

fn read_committed(tape_path: &Path, channels: &mut Channels) -> KResult<(Vec<TapeEvent>, Vec<u8>, u64)> {
    read_prefix(tape_path, channels, usize::MAX, &mut std::io::sink())
}

fn read_prefix(tape_path: &Path, channels: &mut Channels, limit: usize, dst: &mut dyn Write) -> KResult<(Vec<TapeEvent>, Vec<u8>, u64)> {
    let f = File::open(tape_path).map_err(|e| bad("tape_jsonl", format!("cannot open {}: {e}", tape_path.display())))?;
    let mut out: Vec<TapeEvent> = Vec::new();
    let mut prev = ZERO_HASH;
    let mut reader = BufReader::new(f);
    let mut buf = Vec::new();
    let mut len = 0u64;
    while out.len() < limit {
        let idx = out.len();
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf).map_err(|e| bad("tape_jsonl", e.to_string()))?;
        if n == 0 || buf.last() != Some(&b'\n') {
            break;
        }
        len += n as u64;
        let line = std::str::from_utf8(&buf[..n - 1]).map_err(|_| bad("tape_jsonl", "TAPE_NON_CANONICAL_JSON: invalid UTF-8"))?;
        let val: Value = serde_json::from_str(line).map_err(|e| bad("tape_jsonl", format!("TAPE_NON_CANONICAL_JSON at line {}: {e}", idx + 1)))?;
        if !safe_integers(&val) || to_jcs(&val) != line {
            return Err(bad("tape_jsonl", format!("non-canonical JCS at tape line {}", idx + 1)));
        }
        let obj = val.as_object().ok_or_else(|| bad("tape_jsonl", "tape line is not a JSON object"))?;
        let (ev, _) = parse_event_object(obj, false)?;
        if ev.tape_seq != idx as u64 {
            return Err(bad("tape_seq", format!("expected tape_seq {idx}, got {}", ev.tape_seq)));
        }
        if ev.prev_event_hash != prev {
            return Err(bad("prev_event_hash", format!("broken tape chain at seq {idx}")));
        }
        if let Some(first) = out.first() {
            if ev.run_id != first.run_id {
                return Err(bad("run_id", format!("mixed run_id at seq {idx}")));
            }
        }
        prev = ev.event_hash;
        channels.accept(&ev)?;
        dst.write_all(&buf).map_err(|e| bad("tape_jsonl", e.to_string()))?;
        out.push(ev);
    }
    Ok((out, buf, len))
}

/// Read just the signed prefix. Neither reconcile the writer's tail nor touch its locks.
/// Each earlier anchor also has to describe the channels at its own boundary.
pub(super) fn anchored_prefix(path: &Path, anchors: &[Value], dst: &mut dyn Write) -> KResult<Vec<TapeEvent>> {
    let last = anchors.last().ok_or_else(|| bad("tape", "no anchor"))?;
    let n = last["tape_size"].as_u64().and_then(|x| usize::try_from(x).ok()).ok_or_else(|| bad("tape", "invalid size"))?;
    let (events, _, _) = read_prefix(path, &mut Channels::default(), n, dst)?;
    if n == 0
        || events.len() != n
        || events[0].run_id != last["run_id"]
        || events[0].body["meta"]["genesis_hash"] != last["genesis_hash"]
        || to_hex(&trees::log_root(&events.iter().map(|e| e.event_hash).collect::<Vec<_>>())) != last["tape_root"]
    {
        return Err(bad("tape", "prefix differs from the signed head"));
    }
    // Replay has already checked each signed consistency proof to the next root.
    let mut seen = 0;
    let mut channels = Channels::default();
    for a in anchors {
        let size = a["tape_size"].as_u64().and_then(|x| usize::try_from(x).ok()).ok_or_else(|| bad("tape", "invalid anchor"))?;
        for event in events.get(seen..size).ok_or_else(|| bad("tape", "invalid prefix"))? {
            channels.accept(event)?;
        }
        seen = size;
        let mut open: Vec<_> = channels.pending.values().collect();
        open.sort_unstable();
        if events[0].body["meta"]["scribe_pubkey"] != a["scribe_pubkey"]
            || a["open_requests"] != json!(open)
            || CHANNELS.iter().zip(channels.counts).any(|(&key, count)| a["channel_counts"][key] != count)
        {
            return Err(bad("tape", "anchor channel or scribe mismatch"));
        }
    }
    Ok(events)
}

// Lock a separate file: on Windows a lock on the tape itself also prevents
// independent readers from opening the committed prefix.
fn lock_tape(dir: &Path) -> KResult<File> {
    lock_tape_until(dir, false)
}

// A short scrub and a bridge startup can coincide. Queue only before
// reading the tape, never retry a write or resubmit an upstream call.
fn lock_tape_until(dir: &Path, wait: bool) -> KResult<File> {
    let file =
        OpenOptions::new().create(true).truncate(false).read(true).write(true).open(dir.join(".writer.lock")).map_err(|e| bad("tape_jsonl", e.to_string()))?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(std::fs::TryLockError::WouldBlock) if wait && std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(4));
            }
            Err(e) => return Err(bad("tape_jsonl", format!("tape already in use: {e}"))),
        }
    }
}

/// Unlink only the selected blob entries. Never overwrite a possibly shared
/// inode, and never claim to have erased copies retained by the host.
pub fn scrub_blobs(tape_dir: &Path, seqs: &[u64]) -> KResult<Vec<u64>> {
    let _lock = lock_tape(tape_dir)?;
    let events = read_tape_events(&tape_dir.join("tape.jsonl"))?;
    scrub::unlink(tape_dir, &events, seqs)
}

mod scrub;
pub use scrub::scrub_with_report;

/// Builds a `yuce-tape-head/1` anchor object and signs it with the external scribe's C2SP `NoteSigner`.
pub fn build_tape_head(
    run_id: &str,
    scribe_id: &str,
    signer: &NoteSigner,
    genesis_hash: &str,
    tape: &TapeStore,
    prev_size: usize,
    prev_root: &Hash,
) -> KResult<(Value, String)> {
    let hashes = tape.event_hashes();
    let event_hashes = hashes.as_slice();
    let mut open: Vec<_> = tape.channels.pending.values().collect();
    open.sort_unstable();
    let counts: std::collections::BTreeMap<_, _> = CHANNELS.iter().zip(tape.channels.counts).collect();
    let size = event_hashes.len();
    if size == 0 || size <= prev_size {
        return Err(bad("tape_size", "tape_head must advance beyond prev_tape_size"));
    }
    let root = trees::log_root(event_hashes);
    let consistency: Vec<String> = if prev_size == 0 {
        if *prev_root != ZERO_HASH {
            return Err(bad("prev_tape_root", "prev_tape_root must be zero when prev_tape_size is 0"));
        }
        Vec::new()
    } else {
        trees::log_consistency_proof(event_hashes, prev_size, size).iter().map(|h| to_hex(h)).collect()
    };
    let anchor = json!({
        "channel_counts":counts,
        "open_requests":open,
        "tape_id":run_id,
        "consistency_from_prev": consistency,
        "format": TAPE_HEAD_FORMAT,
        "genesis_hash": genesis_hash,
        "prev_tape_root": to_hex(prev_root),
        "prev_tape_size": prev_size,
        "run_id": run_id,
        "scribe_id": scribe_id,
        "scribe_pubkey": signer.verifier().text(),
        "tape_root": to_hex(&root),
        "tape_size": size,
    });
    let note_body = format!("{HEAD_NOTE_PREFIX}{}\n", to_jcs(&anchor));
    let sig = signer.sign(&note_body)?;
    Ok((anchor, sig))
}

/// Verifies a `yuce-tape-head/1` anchor and its strict RFC 8032 Ed25519 C2SP signature against pinned genesis scribe keys
/// and RFC 6962 consistency from `(prev_size, prev_root)`.
pub fn verify_tape_head(
    anchor: &Value,
    scribe_sig: &str,
    expected_run_id: &str,
    pinned_pubkeys: &[String],
    prev_size: usize,
    prev_root: &Hash,
) -> KResult<(usize, Hash)> {
    if pinned_pubkeys.is_empty() {
        return Err(bad("scribe_pubkey", "no scribe_pubkeys are pinned in genesis"));
    }
    if !safe_integers(anchor) {
        return Err(bad("anchor", "anchor contains non-safe integers"));
    }
    let obj = anchor.as_object().ok_or_else(|| bad("anchor", "anchor must be an object"))?;
    exact_keys(obj, &HEAD_KEYS, "anchor")?;
    if obj.get("format").and_then(Value::as_str) != Some(TAPE_HEAD_FORMAT) {
        return Err(bad("format", format!("expected {TAPE_HEAD_FORMAT}")));
    }
    if obj.get("run_id").and_then(Value::as_str) != Some(expected_run_id) {
        return Err(bad("run_id", "tape_head run_id does not match journal run_id"));
    }
    let _scribe_id = obj.get("scribe_id").and_then(Value::as_str).filter(|s| is_ident(s)).ok_or_else(|| bad("scribe_id", "invalid scribe_id"))?;
    let pubkey_str = obj.get("scribe_pubkey").and_then(Value::as_str).ok_or_else(|| bad("scribe_pubkey", "expected string"))?;
    let canonical_pub = normalize_scribe_pubkey(pubkey_str)?;
    if !pinned_pubkeys.iter().any(|k| k == &canonical_pub) {
        return Err(bad("scribe_pubkey", "scribe_pubkey is not pinned in genesis"));
    }
    let verifier = NoteVerifier::parse(&canonical_pub)?;
    let opened = open_note(scribe_sig)?;
    let expected_body = format!("{HEAD_NOTE_PREFIX}{}\n", to_jcs(anchor));
    if opened.body != expected_body {
        return Err(bad("scribe_sig", "signed note body does not match canonical JCS(anchor)"));
    }
    let signers = verified_by(&opened, &[&verifier])?;
    if signers.is_empty() {
        return Err(bad("scribe_sig", "scribe_sig does not carry a valid signature from scribe_pubkey"));
    }

    let declared_prev_size =
        obj.get("prev_tape_size").and_then(Value::as_u64).and_then(|n| usize::try_from(n).ok()).ok_or_else(|| bad("prev_tape_size", "expected integer"))?;
    let declared_prev_root = obj.get("prev_tape_root").and_then(lower_hex).ok_or_else(|| bad("prev_tape_root", "expected 64-hex hash"))?;
    let tape_size = obj.get("tape_size").and_then(Value::as_u64).and_then(|n| usize::try_from(n).ok()).ok_or_else(|| bad("tape_size", "expected integer"))?;
    let tape_root = obj.get("tape_root").and_then(lower_hex).ok_or_else(|| bad("tape_root", "expected 64-hex hash"))?;
    let counts =
        anchor["channel_counts"].as_object().filter(|c| c.len() == CHANNELS.len()).ok_or_else(|| bad("channel_counts", "expected channel counters"))?;
    let total = CHANNELS.iter().try_fold(1u64, |n, k| n.checked_add(counts.get(*k)?.as_u64()?));
    let open = anchor["open_requests"].as_array().ok_or_else(|| bad("open_requests", "expected request ids"))?;
    if anchor["tape_id"] != expected_run_id
        || total != Some(tape_size as u64)
        || open.len() > 64
        || open.iter().any(|v| v.as_str().is_none_or(|s| !is_ident(s)))
        || open.windows(2).any(|w| w[0].as_str() >= w[1].as_str())
    {
        return Err(bad("anchor", "invalid tape identity, channel counters or pending requests"));
    }
    let proof_arr = obj.get("consistency_from_prev").and_then(Value::as_array).ok_or_else(|| bad("consistency_from_prev", "expected array"))?;
    if proof_arr.len() > 64 {
        return Err(bad("consistency_from_prev", "consistency proof too long"));
    }
    let proof: Vec<Hash> =
        proof_arr.iter().map(|v| lower_hex(v).ok_or_else(|| bad("consistency_from_prev", "expected 64-hex hash"))).collect::<KResult<Vec<_>>>()?;

    if declared_prev_size != prev_size || declared_prev_root != *prev_root {
        return Err(bad("prev_tape_size", "tape_head prev_tape_size/prev_tape_root does not match the journal's last anchored tape_head"));
    }
    if tape_size == 0 || tape_size < prev_size || (tape_size == prev_size && (tape_root != *prev_root || !proof.is_empty())) {
        return Err(bad("tape_size", "a tape head cannot regress or rewrite its prefix"));
    }
    if prev_size == 0 {
        if !proof.is_empty() {
            return Err(bad("consistency_from_prev", "initial tape_head from 0 must have empty consistency_from_prev"));
        }
    } else if prev_size < tape_size && !trees::verify_log_consistency(prev_size, tape_size, prev_root, &tape_root, &proof) {
        return Err(bad("consistency_from_prev", "RFC 6962 consistency proof from previous tape_head failed"));
    }

    Ok((tape_size, tape_root))
}

/// Builds a canonical `yuce-excerpt/1` document (`doc_id = tape:<run_id>:<first>-<last>`) and its `yuce-tape-proof/1`
/// over the anchored prefix `events[..anchor_size]`.
pub fn build_excerpt_and_proof(tape_dir: &Path, events: &[TapeEvent], anchor_size: usize, seqs: &[usize]) -> KResult<(String, Vec<u8>, Value)> {
    if anchor_size == 0 || anchor_size > events.len() {
        return Err(bad("head_size", "invalid anchor_tape_size"));
    }
    if seqs.len() != 2 || seqs.windows(2).any(|w| w[0] >= w[1]) || seqs.iter().any(|&s| s >= anchor_size) {
        return Err(bad("entries", "excerpt sequence indices must be non-empty, strictly increasing, and < anchor_tape_size"));
    }
    let run_id = &events[0].run_id;
    let hashes: Vec<Hash> = events[..anchor_size].iter().map(|e| e.event_hash).collect();
    let anchor_root = trees::log_root(&hashes);
    let anchor_root_hex = to_hex(&anchor_root);

    let mut text = format!("{EXCERPT_HEADER_PREFIX} tape={run_id} head_size={anchor_size} head_root={anchor_root_hex}\n\n");
    let mut entries = Vec::with_capacity(seqs.len());
    for &s in seqs {
        let ev = &events[s];
        let bpath = blob_path(tape_dir, ev.tape_seq);
        let raw = std::fs::read(&bpath).map_err(|e| bad("tape_blob", format!("missing blob {}: {e}", bpath.display())))?;
        if raw.len() != ev.payload_size || sha256(&raw) != ev.payload_sha256 {
            return Err(bad("tape_blob", format!("blob {} failed SHA-256 integrity check", ev.tape_seq)));
        }
        let payload_utf8 = std::str::from_utf8(&raw).map_err(|_| bad("tape_blob", format!("blob {} is not valid UTF-8 for excerpt", ev.tape_seq)))?;
        text.push_str(&ev.header());
        text.push_str(payload_utf8);
        text.push('\n');
        let path_hex: Vec<String> = trees::log_path(&hashes, s).iter().map(|h| to_hex(h)).collect();
        entries.push(json!({"body":ev.body,"audit_path":path_hex}));
    }

    let first = events[seqs[0]].tape_seq;
    let last = events[*seqs.last().unwrap()].tape_seq;
    let doc_id = format!("{TAPE_DOC_PREFIX}{run_id}:{first}-{last}");
    let proof = json!({
        "head_root": anchor_root_hex,
        "head_size": anchor_size,
        "events": entries,
        "tape_id": run_id,
        "format": TAPE_PROOF_FORMAT,
    });
    Ok((doc_id, text.into_bytes(), proof))
}

fn excerpt_header(proof: &Value) -> String {
    format!(
        "{EXCERPT_HEADER_PREFIX} tape={} head_size={} head_root={}\n\n",
        proof["tape_id"].as_str().unwrap_or_default(),
        proof["head_size"],
        proof["head_root"].as_str().unwrap_or_default()
    )
}

pub(super) fn excerpt_len(proof: &Value, pair: &[TapeEvent]) -> Option<usize> {
    pair.iter().try_fold(excerpt_header(proof).len(), |n, e| n.checked_add(e.header().len() + 1)?.checked_add(e.payload_size))
}

pub(super) fn local_excerpt(dir: &Path, proof: &Value, pair: &[TapeEvent]) -> KResult<Option<Vec<u8>>> {
    let mut bytes = excerpt_header(proof).into_bytes();
    for event in pair {
        let path = blob_path(dir, event.tape_seq);
        match path.symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Ok(m) if m.is_file() && m.len() == event.payload_size as u64 => {}
            _ => return Err(bad("tape_blob", "invalid local payload")),
        }
        let data = match std::fs::read(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            other => other.map_err(|e| bad("tape_blob", e.to_string()))?,
        };
        if sha256(&data) != event.payload_sha256 {
            return Err(bad("tape_blob", "incorrect payload hash"));
        }
        bytes.extend(event.header().as_bytes());
        bytes.extend(data);
        bytes.push(b'\n');
    }
    Ok(Some(bytes))
}

/// Whether `doc_id` or `bytes` requires a mandatory `tape_proof` under `r2r-audit-rules/6`.
pub fn requires_tape_proof(doc_id: &str, bytes: Option<&[u8]>) -> bool {
    doc_id.starts_with(TAPE_DOC_PREFIX) || bytes.is_some_and(|b| b.starts_with(EXCERPT_HEADER_PREFIX.as_bytes()))
}

/// Verifies a `yuce-tape-proof/1` against an anchored `tape_head` lookup and (when `excerpt_bytes` is `Some`)
/// checks that every byte of the `yuce-excerpt/1` text comes strictly from the Merkle-proved events and matches `payload_sha256`.
pub fn verify_tape_proof(
    proof: &Value,
    expected_run_id: &str,
    lookup_anchored_root: impl Fn(usize) -> Option<Hash>,
    excerpt_bytes: Option<&[u8]>,
) -> KResult<Vec<TapeEvent>> {
    if !safe_integers(proof) {
        return Err(bad("tape_proof", "tape_proof contains non-safe integers"));
    }
    let obj = proof.as_object().ok_or_else(|| bad("tape_proof", "tape_proof must be an object"))?;
    exact_keys(obj, &PROOF_KEYS, "tape_proof")?;
    if obj.get("tape_id").and_then(Value::as_str) != Some(expected_run_id) || obj.get("format").and_then(Value::as_str) != Some(TAPE_PROOF_FORMAT) {
        return Err(bad("tape_proof", format!("expected {TAPE_PROOF_FORMAT}")));
    }
    let anchor_size = obj
        .get("head_size")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .filter(|&n| n >= 1)
        .ok_or_else(|| bad("head_size", "expected positive integer"))?;
    let anchor_root = obj.get("head_root").and_then(lower_hex).ok_or_else(|| bad("head_root", "expected 64-hex hash"))?;
    let Some(committed_root) = lookup_anchored_root(anchor_size) else {
        return Err(bad("head_size", format!("no anchored tape_head of size {anchor_size} in journal")));
    };
    if committed_root != anchor_root {
        return Err(bad("head_root", "anchor_tape_root does not match the journal's committed tape_head"));
    }

    let arr = obj.get("events").and_then(Value::as_array).filter(|a| !a.is_empty()).ok_or_else(|| bad("entries", "entries must be a non-empty array"))?;
    let mut parsed_events = Vec::with_capacity(arr.len());
    let mut prev_seq: Option<u64> = None;
    for item in arr {
        let eobj = item.as_object().ok_or_else(|| bad("entries", "entry must be an object"))?;
        let (ev, path) = parse_event_object(eobj, true)?;
        if ev.run_id != expected_run_id {
            return Err(bad("run_id", "tape_proof entry run_id differs from journal run_id"));
        }
        if prev_seq.is_some_and(|p| ev.tape_seq <= p) {
            return Err(bad("tape_seq", "tape_proof entries must be in strictly ascending tape_seq order"));
        }
        let idx = usize::try_from(ev.tape_seq).map_err(|_| bad("tape_seq", "tape_seq overflow"))?;
        if idx >= anchor_size {
            return Err(bad("tape_seq", "entry tape_seq exceeds anchor_tape_size"));
        }
        if !trees::verify_log_path(&ev.event_hash, idx, anchor_size, &path, &anchor_root) {
            return Err(bad("inclusion_path", format!("RFC 6962 inclusion proof failed for tape_seq {}", ev.tape_seq)));
        }
        prev_seq = Some(ev.tape_seq);
        parsed_events.push(ev);
    }

    let [req, res] = parsed_events.as_slice() else {
        return Err(bad("entries", "one excerpt requires exactly two events"));
    };
    if req.event_kind != "request"
        || !matches!(res.event_kind.as_str(), "response" | "no_response")
        || req.body["corr_id"] != res.body["corr_id"]
        || req.body["meta"]["actor_id"] != res.body["meta"]["actor_id"]
        || req.body["meta"]["jsonrpc_id"] != res.body["meta"]["jsonrpc_id"]
        || req.body["meta"]["method"] != res.body["meta"]["method"]
        || req.body["chan_seq"].as_u64() >= res.body["chan_seq"].as_u64()
    {
        return Err(bad("entries", "expected one correlated request and response or no_response"));
    }
    if let Some(bytes) = excerpt_bytes {
        let expected_header = excerpt_header(proof);
        let mut cursor = bytes
            .strip_prefix(expected_header.as_bytes())
            .ok_or_else(|| bad("text", "excerpt text does not start with canonical yuce-excerpt/1 header matching tape_proof"))?;
        for ev in &parsed_events {
            let entry_hdr = ev.header();
            cursor = cursor.strip_prefix(entry_hdr.as_bytes()).ok_or_else(|| bad("text", format!("excerpt framing mismatch at tape_seq {}", ev.tape_seq)))?;
            if cursor.len() < ev.payload_size + 1 {
                return Err(bad("text", format!("excerpt truncated inside payload of tape_seq {}", ev.tape_seq)));
            }
            let (payload_slice, rest) = cursor.split_at(ev.payload_size);
            if sha256(payload_slice) != ev.payload_sha256 {
                return Err(bad("text", format!("excerpt payload SHA-256 mismatch at tape_seq {}", ev.tape_seq)));
            }
            if rest.first() != Some(&b'\n') {
                return Err(bad("text", format!("missing trailing LF after payload of tape_seq {}", ev.tape_seq)));
            }
            cursor = &rest[1..];
        }
        if !cursor.is_empty() {
            return Err(bad("text", "excerpt contains unauthenticated trailing bytes outside tape_proof"));
        }
    }

    Ok(parsed_events)
}

/// Open schema of a synchronous pre-execution gate verdict (`GateVerdict`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GateVerdict {
    pub decision: String,
    pub stage: String,
    pub reason_code: String,
    pub source_seals: Vec<Value>,
    pub diff: Option<Value>,
}

impl GateVerdict {
    pub fn unavailable(stage: &str, reason: impl Into<String>) -> Self {
        Self {
            decision: "BLOCK".to_string(),
            stage: stage.to_string(),
            reason_code: "GATE_UNAVAILABLE".to_string(),
            source_seals: Vec::new(),
            diff: Some(json!({"unavailable": reason.into()})),
        }
    }

    pub fn from_value(v: &Value) -> KResult<Self> {
        if !safe_integers(v) {
            return Err(bad("verdict", "verdict contains non-safe integers"));
        }
        let obj = v.as_object().ok_or_else(|| bad("verdict", "verdict must be an object"))?;
        for k in obj.keys() {
            if !matches!(k.as_str(), "decision" | "stage" | "reason_code" | "source_seals" | "diff") {
                return Err(bad("verdict", format!("unknown verdict field '{k}'")));
            }
        }
        let decision = obj.get("decision").and_then(Value::as_str).ok_or_else(|| bad("decision", "expected string"))?;
        if !matches!(decision, "ALLOW" | "BLOCK") {
            return Err(bad("decision", "decision must be ALLOW or BLOCK"));
        }
        let stage = obj.get("stage").and_then(Value::as_str).ok_or_else(|| bad("stage", "expected string"))?;
        if stage.is_empty() || stage.len() > 64 || !stage.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') {
            return Err(bad("stage", "stage must be 1..64 lowercase ASCII letters, digits or '_'"));
        }
        let reason_code = obj.get("reason_code").and_then(Value::as_str).ok_or_else(|| bad("reason_code", "expected string"))?;
        if !REASON_CODES.contains(&reason_code) {
            return Err(bad("reason_code", format!("unknown reason_code '{reason_code}'")));
        }
        if decision == "ALLOW" && reason_code != "OK" {
            return Err(bad("reason_code", "ALLOW verdict requires reason_code OK"));
        }
        if decision == "BLOCK" && reason_code == "OK" {
            return Err(bad("reason_code", "BLOCK verdict cannot carry reason_code OK"));
        }
        let mut source_seals = Vec::new();
        if let Some(seals_val) = obj.get("source_seals") {
            let arr = seals_val.as_array().ok_or_else(|| bad("source_seals", "source_seals must be an array"))?;
            for s in arr {
                let sobj = s.as_object().ok_or_else(|| bad("source_seals", "source_seals entry must be an object"))?;
                exact_keys(sobj, &["claim_id", "source_journal", "source_seal_frame", "state"], "source_seals")?;
                let sj = sobj
                    .get("source_journal")
                    .and_then(Value::as_str)
                    .filter(|x| is_ident(x))
                    .ok_or_else(|| bad("source_journal", "invalid source_journal"))?;
                let ssf = sobj
                    .get("source_seal_frame")
                    .and_then(Value::as_u64)
                    .filter(|&n| (1..(1u64 << 53)).contains(&n))
                    .ok_or_else(|| bad("source_seal_frame", "expected positive integer"))?;
                let cid = sobj.get("claim_id").and_then(Value::as_str).filter(|x| is_ident(x)).ok_or_else(|| bad("claim_id", "invalid claim_id"))?;
                let st = sobj
                    .get("state")
                    .and_then(Value::as_str)
                    .filter(|x| SOURCE_SEAL_STATES.contains(x))
                    .ok_or_else(|| bad("state", "state must be ACTIVE, SUPERSEDED or WITHDRAWN"))?;
                source_seals.push(json!({
                    "claim_id": cid,
                    "source_journal": sj,
                    "source_seal_frame": ssf,
                    "state": st,
                }));
            }
        }
        let diff = match obj.get("diff") {
            None | Some(Value::Null) => None,
            Some(d @ Value::Object(_)) => Some(d.clone()),
            Some(_) => return Err(bad("diff", "diff must be an object or null")),
        };
        Ok(Self { decision: decision.to_string(), stage: stage.to_string(), reason_code: reason_code.to_string(), source_seals, diff })
    }

    pub fn to_value(&self) -> Value {
        let mut m = Map::new();
        m.insert("decision".into(), json!(self.decision));
        m.insert("reason_code".into(), json!(self.reason_code));
        m.insert("source_seals".into(), json!(self.source_seals));
        m.insert("stage".into(), json!(self.stage));
        if let Some(d) = &self.diff {
            m.insert("diff".into(), d.clone());
        }
        Value::Object(m)
    }
}
