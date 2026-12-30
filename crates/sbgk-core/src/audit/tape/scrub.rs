//! Preflight the selected event positions before unlinking any external payload.
use super::super::{persistence::AuditJournal, state::AuditState};
use super::*;
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn unlink(dir: &Path, events: &[TapeEvent], seqs: &[u64]) -> KResult<Vec<u64>> {
    let root = dir.canonicalize().map_err(|e| bad("tape_dir", e.to_string()))?;
    let mut paths = BTreeMap::new();
    for &seq in seqs {
        if seq >= events.len() as u64 {
            return Err(bad("seq", "select existing event numbers"));
        }
        let path = blob_path(&root, seq);
        match path.symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Ok(m) if m.is_file() && path.canonicalize().is_ok_and(|p| p == path) => {
                paths.insert(seq, path);
            }
            _ => return Err(bad("tape_scrub", "expected a regular blob inside the tape directory")),
        }
    }
    if seqs.is_empty() {
        return Err(bad("seq", "select one or more event numbers"));
    }
    let mut removed = Vec::new();
    for (seq, path) in paths {
        std::fs::remove_file(&path).map_err(|e| bad("tape_scrub", format!("removed {removed:?} before failure at {seq}: {e}")))?;
        removed.push(seq);
    }
    Ok(removed)
}

fn find_wal(dir: &Path) -> KResult<Option<PathBuf>> {
    let root = dir.canonicalize().map_err(|e| bad("tape_dir", e.to_string()))?;
    for parent in root.ancestors().skip(1).take(2) {
        let wal = parent.join("run.wal");
        if wal.try_exists().map_err(|e| bad("wal", e.to_string()))? {
            return Ok(Some(wal));
        }
    }
    Ok(None)
}

/// A cited excerpt needs both events to reproduce the sealed document version,
/// even if the quotation is wholly in just one of them.
pub fn scrub_with_report(dir: &Path, seqs: &[u64], wal: Option<&Path>, require_uncited: bool) -> KResult<Value> {
    let _tape = lock_tape_until(dir, !require_uncited)?;
    let events = read_tape_events(&dir.join("tape.jsonl"))?;
    let requested: BTreeSet<_> = seqs.iter().copied().collect();
    if requested.is_empty() || requested.iter().any(|&i| i >= events.len() as u64) {
        return Err(bad("seq", "select one or more existing event numbers"));
    }
    let wal = match wal {
        Some(p) => Some(p.to_owned()),
        None => find_wal(dir)?,
    };
    let mut cited = BTreeSet::new();
    let mut inline = false;
    let mut external = false;
    let mut live = false;
    let mut guard = None;
    if let Some(p) = &wal {
        // Hold the writer exclusion through the final unlink for a guarded operation.
        // Opening for a scan never repairs a torn tail.
        let scan = if require_uncited {
            let (journal, scan) = AuditJournal::open(p)?;
            guard = Some(journal);
            if scan.bytes != scan.complete_bytes {
                return Err(bad("wal", "a complete journal is required"));
            }
            scan
        } else {
            AuditJournal::read(p)?
        };
        live = scan.live;
        let (state, _) = AuditState::verify_scan(&scan, &mut |_, _, _| {})?;
        external = state.external_excerpt_bytes();
        let genesis = events.first().ok_or_else(|| bad("tape", "missing genesis"))?;
        if genesis.run_id != state.run_id() || lower_hex(&genesis.body["meta"]["genesis_hash"]) != scan.heads.first().copied() {
            return Err(bad("wal", "the tape belongs to a different journal"));
        }
        let mut docs = BTreeSet::new();
        for frame in scan.payloads.iter().skip(1) {
            let cmd = &frame["command"];
            if cmd["kind"] != "put_document" || frame["outcome"]["kind"] != "value" {
                continue;
            }
            let Some(proof) = cmd.get("tape_proof") else { continue };
            // Replay already checked the paths against the sealed heads.
            // Compare the actual tape positions without rehashing each prefix.
            let mut selected = false;
            for entry in proof["events"].as_array().ok_or_else(|| bad("tape", "expected events"))? {
                let body = &entry["body"];
                let event = body["tape_seq"].as_u64().and_then(|n| usize::try_from(n).ok()).and_then(|i| events.get(i));
                let e = event.filter(|v| v.event_hash == compute_event_hash(body)).ok_or_else(|| bad("tape", "journal excerpt differs from local tape"))?;
                selected |= requested.contains(&e.tape_seq);
            }
            if selected {
                let id = cmd["doc_id"].as_str().ok_or_else(|| bad("doc_id", "missing excerpt id"))?;
                docs.insert(id.to_owned());
            }
        }
        for i in 0..state.record_count() {
            let r = state.record_at(i);
            if r.kind == super::super::RecordKind::Observe && r.doc_id.as_ref().is_some_and(|id| docs.contains(id)) {
                cited.insert(to_hex(&r.id.0));
                inline |= r.quote.is_some();
            }
        }
    } else if require_uncited {
        return Err(bad("wal", "--require-uncited needs the matching journal"));
    }
    let blocked = require_uncited && !cited.is_empty();
    let removed = if blocked { Vec::new() } else { unlink(dir, &events, seqs)? };
    drop(guard);
    let mut report = json!({"status":if blocked {"SCRUB_CITED_EVENT_BLOCKED"}else{"SCRUBBED"},
        "removed":removed,"scrubbed_seqs":removed,"cited_by_records":cited,"wal_checked":wal.is_some(),"wal_live":live,
        "inline_quote_retained_in_wal":wal.is_some().then_some(inline),
        "new_self_contained_proofs_available":Value::Null,
        "not_verified":["host_storage_erasure"]});
    if blocked {
        report["code"] = json!("SCRUB_CITED_EVENT_BLOCKED");
    }
    if inline {
        report["action_required_for_quote_redaction"] = json!("withdraw_text");
    }
    if !blocked && !cited.is_empty() && external {
        report["new_self_contained_proofs_available"] = json!(false);
        report["hint"] = json!("Existing receipts remain valid. Use --proof-mode inclusion-only for the affected external excerpts.");
    }
    Ok(report)
}
