//! Single-epoch atomic journal snapshot (`schema: "audit-snapshot/1"`).
//!
//! Architectural boundaries:
//! 1. **Single verified `wal_head` epoch per response:** Every snapshot is derived from either
//!    (a) a single bounded read and full cryptographic replay of a WAL file (`read_snapshot_from_wal`), or
//!    (b) a journal-backed `AuditState` held under an exclusive state lock (`read_snapshot_under_mutex` /
//!    `read_snapshot_from_live_state`), never stitching state across separate lock acquisitions or file reads.
//! 2. **Narrow active-quote attribution seam (`ActiveQuoteResolver`):** Active standing quotes of a standing
//!    claim are attributed exclusively through `ActiveQuoteResolver` (`default_active_quotes_of` by default,
//!    traversing downward only across currently grounded nodes so dead intermediate branches never leak quotes).
//!    The default path is shared by the dispatcher, active reads, and snapshots.
//! 3. **Origin-preserving `supersedes` projection & `acceptance_basis` closure (`Phase 1b` Items 1-2):**
//!    `RecordKind::Relation` records and `Accepted` `LinkView` edges are never conflated solely by `(from, to)`.
//!    An `Accepted` `LinkView` is suppressed as a duplicate ONLY if it has no explicit `link_status` decision,
//!    an empty `acceptance_basis`, exact proposal-basis equality with a `Relation` on `(from, to)`, and identical
//!    usability/grounded status. Otherwise both origins are preserved, `acceptance_basis` is exposed separately
//!    from proposal `based_on` and pulled into targeted `cone_prov.records` closure, and loss of usability
//!    (including via `acceptance_basis`) is explained in `fallen_by` on both the edge and top-level `fallen`.
//! 4. **Unconditional redaction & historical `r2r-audit-genesis/1` byte-overlap masking (`REG-03`, Item 3):**
//!    Whenever an `observe` record is not grounded (`withdrawn`, `revoked`, or `version_replaced`), neither
//!    `RecordView.quote` nor `RecordView.body` is read or serialized; only closed structural metadata is emitted.
//!    Additionally, strictly for historical `r2r-audit-genesis/1` journals (`!withdrawal_closes_bytes`), any bytes
//!    of a standing `observe` quote overlapping revoked/withdrawn `observe` spans on the exact same `(doc_id, version)`
//!    are unconditionally masked with `[withheld]` (modeled on `read::without_gone`), preserving `grounded: true`
//!    while never touching independent occurrences or other documents/versions and offering no disable switch.
//! 5. **Fail-closed error hygiene (`REG-02`):** Any integrity, torn-tail, `expect_run_id`, `expect_wal_head`,
//!    target-resolution, or size-limit failure returns a pure error envelope containing zero actionable fields.

use super::read::{first_causes, Row};
use super::state::{AuditState, RULES_VERSION_6};
use super::{AuditStore, LinkId, LinkStatus, RecordId, RecordKind, RecordView};
use crate::hash::{from_hex, to_hex, Hash};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::Mutex;

/// Wire schema identifier of the `0.3.4` atomic single-journal snapshot contract.
pub const SNAPSHOT_SCHEMA_V1: &str = "audit-snapshot/1";

/// Narrow replaceable hook for attributing standing `observe` quotes to a standing record.
///
/// The default uses the shared `active_grounded_cone` implementation
/// without altering snapshot locking, error envelopes, closure, or redaction rules.
pub type ActiveQuoteResolver = fn(&AuditState, RecordId) -> Vec<RecordId>;

/// Default active-quote attribution over a single slice: traverses `based_on` downward **exclusively
/// through grounded nodes** (`state.is_grounded(&node) == true`).
///
/// Unlike an unfiltered structural cone walk, if an `any`-of claim `Z` rests on a live quote `Q_live`
/// and a fallen intermediate claim `Y` (which itself still has one live child quote `Q_dead_branch`
/// alongside a withdrawn quote `Q_gone`), traversal stops at ungrounded `Y` and returns only `[Q_live]`.
pub fn default_active_quotes_of(state: &AuditState, root: RecordId) -> Vec<RecordId> {
    super::read::standing_quotes(state, root).into_iter().map(|r| r.id).collect()
}

/// Explicit classification of the synchronization boundary protecting a snapshot read (`Item 3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockDiscipline {
    /// Reader-side single file read (`AuditJournal::read`) coordinated with the production writer's
    /// OS handle share/advisory lock (`LOCKED_WHOLE`): complete frames up to the last `\n` are replayed
    /// from one immutable byte buffer; non-live torn tails fail closed.
    WalFileAtomicFrameCut { writer_live_during_read: bool },
    /// Production server lock model (`Mutex<AuditState>`, mirroring `Server { state: Mutex<Run> }` in
    /// `audit-serve`), acquired for the entire duration of snapshot assembly so no concurrent writer
    /// transaction can interleave between `active_claims`, `weakened`, `fallen`, and `cone_prov`.
    ProductionServerStateMutex,
    /// Caller already holds an exclusive or immutable borrow `&AuditState` (e.g. inside an outer
    /// server `Mutex<Run>` guard or a single-threaded unit-test harness).
    CallerHeldStateBorrow,
}

/// Explicit source of the `wal_head` 64-hex digest reported by the snapshot (`Item 3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalHeadSource {
    /// Computed directly as the cryptographic frame hash of the last complete frame replayed from disk.
    ReplayedWalLastCompleteFrame,
    /// Read from the active `AuditJournal` writer handle (`AuditState::wal_head()`) maintained across
    /// durable `commit()` operations under the state lock.
    LiveJournalCommittedHead,
}

/// Explicit origin of `verified: true` on a successful snapshot (`Item 3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationOrigin {
    /// Full cryptographic replay of the WAL file on this call (frame JCS canonicality, sequence numbers,
    /// `previous` hash links, `body_hash`, genesis source hashes, and per-frame `records_root`).
    FullCryptographicWalReplay,
    /// Live journal-backed `AuditState` whose prefix was verified by `AuditState::open` / `create*`
    /// and advanced exclusively via checked `AuditJournal` commits under lock.
    JournalBackedLiveState,
}

/// Proof token required by live-state snapshot entry points so an unverified in-memory fixture
/// is never confused with a journal-backed state (`AuditState::wal_head()` and `entries()` are still
/// machine-checked and fail closed with `UNVERIFIED_UNJOURNALED_STATE` if absent).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveStateProof {
    /// State is backed by an open `AuditJournal` verified at startup/creation and mutated only via kernel commits.
    JournalBacked,
}

/// Sidecar provenance metadata accompanying a snapshot read in Rust callers/tests while keeping
/// the wire JSON strictly conformant to `schema: "audit-snapshot/1"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotProvenance {
    pub lock_discipline: LockDiscipline,
    pub wal_head_source: WalHeadSource,
    pub verification_origin: VerificationOrigin,
    pub wal_head: Option<Hash>,
    pub entry_count: Option<usize>,
    pub in_flight_bytes_ignored: u64,
}

/// Input parameters for `audit-snapshot/1`.
///
/// Security boundary: this request deliberately provides NO flag to disable withdrawn-quote redaction
/// or historical `r2r-audit-genesis/1` `[withheld]` overlap masking.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SnapshotRequest {
    /// Optional target record tokens (`64` lowercase hex chars or `@` + `16` lowercase hex chars).
    /// `None` requests the full journal cone; `Some(empty)` is rejected as `BAD_TARGET_IDENTIFIER`.
    pub targets: Option<Vec<String>>,
    /// Optional expected `run_id`; mismatch fails closed with `RUN_ID_MISMATCH`.
    pub expect_run_id: Option<String>,
    /// Optional expected 64-hex `wal_head`; mismatch fails closed with `HEAD_MISMATCH` and zero data.
    pub expect_wal_head: Option<String>,
    /// Every requested anchor must match on this exact WAL prefix.
    pub expect_tape_roots: BTreeMap<String, String>,
    /// Local, operator-selected payload store for offline reads only.
    pub tape_dir: Option<std::path::PathBuf>,
    /// Optional upper bound on `cone_prov.records.len()`; overflow fails closed with `SNAPSHOT_LIMIT_EXCEEDED`.
    pub max_records: Option<usize>,
    /// Optional upper bound on UTF-8 JSON byte length of the serialized response; overflow fails closed
    /// with `SNAPSHOT_LIMIT_EXCEEDED`.
    pub max_bytes: Option<usize>,
}

/// Pure fail-closed error envelope (`REG-02`): never carries any actionable snapshot or record fields.
pub fn snapshot_error_json(code: &str, message: impl Into<String>) -> Value {
    json!({
        "status": "error",
        "error": {
            "code": code,
            "message": message.into(),
        }
    })
}

/// Mode A: Read, cryptographically verify, and assemble an `audit-snapshot/1` response from a WAL file on disk.
pub fn read_snapshot_from_wal(wal_path: &Path, req: &SnapshotRequest) -> Value {
    read_snapshot_from_wal_with_provenance(wal_path, req, default_active_quotes_of).0
}

/// Mode A with custom `ActiveQuoteResolver` seam and explicit `SnapshotProvenance`.
pub fn read_snapshot_from_wal_with_provenance(wal_path: &Path, req: &SnapshotRequest, resolver: ActiveQuoteResolver) -> (Value, SnapshotProvenance) {
    let mut entry_count: usize = 0;
    let verified = super::persistence::AuditJournal::read(wal_path).and_then(|scan| {
        let (state, meta) = AuditState::verify_scan(&scan, &mut |n, _, _| entry_count = n)?;
        Ok((state, meta, scan))
    });
    let (mut state, read_meta, scan) = match verified {
        Ok(pair) => pair,
        Err(err) => {
            let prov = SnapshotProvenance {
                lock_discipline: LockDiscipline::WalFileAtomicFrameCut { writer_live_during_read: false },
                wal_head_source: WalHeadSource::ReplayedWalLastCompleteFrame,
                verification_origin: VerificationOrigin::FullCryptographicWalReplay,
                wal_head: None,
                entry_count: None,
                in_flight_bytes_ignored: 0,
            };
            return (snapshot_error_json("WAL_VERIFICATION_FAILED", format!("journal verification failed: {}", err.message)), prov);
        }
    };

    let prov = SnapshotProvenance {
        lock_discipline: LockDiscipline::WalFileAtomicFrameCut { writer_live_during_read: read_meta.live },
        wal_head_source: WalHeadSource::ReplayedWalLastCompleteFrame,
        verification_origin: VerificationOrigin::FullCryptographicWalReplay,
        wal_head: Some(read_meta.wal_head),
        entry_count: Some(entry_count),
        in_flight_bytes_ignored: read_meta.in_flight_bytes,
    };

    // Fail closed if no writer held the WAL (`!live`) yet trailing non-frame bytes exist after the last LF!
    if !read_meta.live && read_meta.bytes != read_meta.complete_bytes {
        let torn = read_meta.bytes.saturating_sub(read_meta.complete_bytes);
        return (
            snapshot_error_json(
                "TORN_WAL_TAIL",
                format!("journal has {torn} unverified trailing torn byte(s) after last complete frame with no active writer"),
            ),
            prov,
        );
    }

    if entry_count == 0 {
        return (snapshot_error_json("WAL_VERIFICATION_FAILED", "journal contains zero complete frames"), prov);
    }

    if state.external_excerpt_bytes() {
        if let Some(error) = guard_snapshot(&state, read_meta.wal_head, req) {
            return (error, prov);
        }
        if let Some(dir) = req.tape_dir.as_deref() {
            if state.hydrate_excerpts(dir, scan.payloads.iter(), |_| true).is_err() {
                return (snapshot_error_json("CROSS_FILE_BARRIER_CONFLICT", "invalid external excerpt"), prov);
            }
        }
    }
    let out = build_verified_snapshot(&state, read_meta.wal_head, entry_count, req, resolver);
    (out, prov)
}

/// Mode B (Production server lock model): Acquire `Mutex<AuditState>` once and build a single-epoch
/// `audit-snapshot/1` response while holding the lock across the entire read.
pub fn read_snapshot_under_mutex(locked_state: &Mutex<AuditState>, req: &SnapshotRequest, proof: LiveStateProof) -> Value {
    read_snapshot_under_mutex_with_provenance(locked_state, req, proof, default_active_quotes_of).0
}

/// Mode B (`Mutex<AuditState>`) with custom `ActiveQuoteResolver` seam and explicit `SnapshotProvenance`.
pub fn read_snapshot_under_mutex_with_provenance(
    locked_state: &Mutex<AuditState>,
    req: &SnapshotRequest,
    proof: LiveStateProof,
    resolver: ActiveQuoteResolver,
) -> (Value, SnapshotProvenance) {
    let Ok(guard) = locked_state.lock() else {
        let prov = SnapshotProvenance {
            lock_discipline: LockDiscipline::ProductionServerStateMutex,
            wal_head_source: WalHeadSource::LiveJournalCommittedHead,
            verification_origin: VerificationOrigin::JournalBackedLiveState,
            wal_head: None,
            entry_count: None,
            in_flight_bytes_ignored: 0,
        };
        return (snapshot_error_json("STATE_LOCK_POISONED", "audit state mutex is poisoned"), prov);
    };
    assemble_from_live_borrow(&guard, req, proof, LockDiscipline::ProductionServerStateMutex, resolver)
}

/// Mode B (Caller-held borrow, e.g. inside `Server`'s outer `Mutex<Run>` guard): build `audit-snapshot/1`
/// from a journal-backed `&AuditState`. Refuses unjournaled in-memory states fail-closed.
pub fn read_snapshot_from_live_state(state: &AuditState, req: &SnapshotRequest, proof: LiveStateProof) -> Value {
    read_snapshot_from_live_state_with_provenance(state, req, proof, default_active_quotes_of).0
}

/// Mode B (Caller-held borrow) with custom `ActiveQuoteResolver` seam and explicit `SnapshotProvenance`.
pub fn read_snapshot_from_live_state_with_provenance(
    state: &AuditState,
    req: &SnapshotRequest,
    proof: LiveStateProof,
    resolver: ActiveQuoteResolver,
) -> (Value, SnapshotProvenance) {
    assemble_from_live_borrow(state, req, proof, LockDiscipline::CallerHeldStateBorrow, resolver)
}

fn assemble_from_live_borrow(
    state: &AuditState,
    req: &SnapshotRequest,
    _proof: LiveStateProof,
    lock_discipline: LockDiscipline,
    resolver: ActiveQuoteResolver,
) -> (Value, SnapshotProvenance) {
    let head_opt = state.wal_head();
    let entries_opt = state.entries();
    let prov = SnapshotProvenance {
        lock_discipline,
        wal_head_source: WalHeadSource::LiveJournalCommittedHead,
        verification_origin: VerificationOrigin::JournalBackedLiveState,
        wal_head: head_opt,
        entry_count: entries_opt,
        in_flight_bytes_ignored: 0,
    };

    let (Some(wal_head), Some(entry_count)) = (head_opt, entries_opt) else {
        return (
            snapshot_error_json("UNVERIFIED_UNJOURNALED_STATE", "live AuditState is not backed by an active WAL journal (missing wal_head or entry_count)"),
            prov,
        );
    };
    if entry_count == 0 {
        return (snapshot_error_json("UNVERIFIED_UNJOURNALED_STATE", "live AuditState reports zero journal entries"), prov);
    }

    let out = build_verified_snapshot(state, wal_head, entry_count, req, resolver);
    (out, prov)
}

/// Deterministic target-token resolver over a slice's known `RecordId`s (`REG-02` & `REG-05`).
///
/// Accepts ONLY:
/// - exact 64-character lowercase hex (`^[0-9a-f]{64}$`), or
/// - `@` followed by exact 16-character lowercase hex (`^@[0-9a-f]{16}$`).
///
/// Rejects empty lists, malformed prefixes (`@@...`, uppercase hex, wrong lengths) as `BAD_TARGET_IDENTIFIER`,
/// zero matches as `UNKNOWN_TARGET_RECORD`, and `>= 2` matches on `@<16-hex>` as `AMBIGUOUS_RECORD_PREFIX`.
pub fn resolve_target_tokens(tokens: &[String], known_ids: &[RecordId]) -> Result<Vec<RecordId>, (&'static str, String)> {
    if tokens.is_empty() {
        return Err(("BAD_TARGET_IDENTIFIER", "targets array must not be empty when provided; omit targets to request the full journal".to_string()));
    }

    let known_set: BTreeSet<RecordId> = known_ids.iter().copied().collect();
    let mut resolved = Vec::with_capacity(tokens.len());
    let mut seen = BTreeSet::new();

    for tok in tokens {
        if is_lower_hex_of_len(tok, 64) {
            let Some(h) = from_hex(tok) else {
                return Err(("BAD_TARGET_IDENTIFIER", format!("invalid 64-hex record id '{tok}'")));
            };
            let rid = RecordId(h);
            if !known_set.contains(&rid) {
                return Err(("UNKNOWN_TARGET_RECORD", format!("record '{tok}' does not exist at this wal_head")));
            }
            if seen.insert(rid) {
                resolved.push(rid);
            }
        } else if tok.len() == 17 && tok.as_bytes()[0] == b'@' && is_lower_hex_of_len(&tok[1..], 16) {
            let pfx8 = parse_lower_hex_8(&tok[1..]);
            let matches: Vec<RecordId> = known_set.iter().copied().filter(|id| id.0[..8] == pfx8).collect();
            match matches.len() {
                0 => return Err(("UNKNOWN_TARGET_RECORD", format!("short prefix '{tok}' matches no record at this wal_head"))),
                1 => {
                    let rid = matches[0];
                    if seen.insert(rid) {
                        resolved.push(rid);
                    }
                }
                n => return Err(("AMBIGUOUS_RECORD_PREFIX", format!("short prefix '{tok}' is ambiguous ({n} records share this 16-hex prefix)"))),
            }
        } else {
            return Err(("BAD_TARGET_IDENTIFIER", format!("target '{tok}' must be 64 lowercase hex digits or '@' + 16 lowercase hex digits")));
        }
    }

    Ok(resolved)
}

fn is_lower_hex_of_len(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_lower_hex_8(s: &str) -> [u8; 8] {
    let mut out = [0u8; 8];
    let bytes = s.as_bytes();
    for i in 0..8 {
        let hi = hex_nibble(bytes[2 * i]);
        let lo = hex_nibble(bytes[2 * i + 1]);
        out[i] = (hi << 4) | lo;
    }
    out
}

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        _ => unreachable!("pre-validated lowercase hex"),
    }
}

#[derive(Clone)]
enum SupersedesOrigin {
    RelationRecord(RecordId),
    AcceptedLink { acceptance_basis: Vec<RecordId>, fallen_by: Vec<RecordId> },
}

#[derive(Clone)]
struct SupersedesEdge {
    id_hex: String,
    origin: SupersedesOrigin,
    from: RecordId,
    to: RecordId,
    based_on: Vec<RecordId>,
    grounded: bool,
}

impl SupersedesEdge {
    fn relation_record_id(&self) -> Option<RecordId> {
        match &self.origin {
            SupersedesOrigin::RelationRecord(rid) => Some(*rid),
            SupersedesOrigin::AcceptedLink { .. } => None,
        }
    }

    fn acceptance_basis(&self) -> &[RecordId] {
        match &self.origin {
            SupersedesOrigin::RelationRecord(_) => &[],
            SupersedesOrigin::AcceptedLink { acceptance_basis, .. } => acceptance_basis.as_slice(),
        }
    }
}

fn compute_link_fallen_by(
    from: RecordId,
    to: RecordId,
    proposal_basis: &[RecordId],
    acceptance_basis: &[RecordId],
    proof_admissible: &BTreeMap<RecordId, bool>,
    support: &BTreeMap<RecordId, (bool, bool)>,
) -> Vec<RecordId> {
    let mut causes = Vec::new();
    for id in [from, to].into_iter().chain(proposal_basis.iter().copied()).chain(acceptance_basis.iter().copied()) {
        let admissible = proof_admissible.get(&id) == Some(&true);
        let grounded = support.get(&id).is_some_and(|(g, _)| *g);
        if !admissible || !grounded {
            causes.push(id);
        }
    }
    causes.sort_unstable();
    causes.dedup();
    causes
}

fn guard_snapshot(state: &AuditState, head: Hash, req: &SnapshotRequest) -> Option<Value> {
    if let Some(run) = req.expect_run_id.as_deref() {
        if run != state.run_id() {
            return Some(snapshot_error_json("RUN_ID_MISMATCH", format!("expected run_id '{run}', journal has '{}'", state.run_id())));
        }
    }
    if let Some(expected) = req.expect_wal_head.as_deref() {
        let actual = to_hex(&head);
        if expected != actual {
            return Some(snapshot_error_json("HEAD_MISMATCH", format!("expected wal_head '{expected}', journal is at '{actual}'")));
        }
    }
    if !req.expect_tape_roots.is_empty() {
        let bindings = state.tape_bindings();
        if req.expect_tape_roots.iter().any(|(id, root)| !bindings.iter().any(|b| b["tape_id"] == *id && b["head_root"] == *root)) {
            return Some(snapshot_error_json("HEAD_MISMATCH", "expected tape root unavailable"));
        }
    }
    None
}

fn build_verified_snapshot(state: &AuditState, wal_head: Hash, entry_count: usize, req: &SnapshotRequest, resolver: ActiveQuoteResolver) -> Value {
    if let Some(error) = guard_snapshot(state, wal_head, req) {
        return error;
    }
    let run_id = state.run_id();
    let wal_head_hex = to_hex(&wal_head);

    // 2. Collect all records of this single slice once (shared Arc<RecordView>, zero deep cloning).
    let shared_records = state.records_shared(0);
    let mut rec_by_id: HashMap<RecordId, &RecordView> = HashMap::with_capacity(shared_records.len());
    let mut all_ids: Vec<RecordId> = Vec::with_capacity(shared_records.len());
    for r in &shared_records {
        rec_by_id.insert(r.id, r.as_ref());
        all_ids.push(r.id);
    }

    let support = state.support_map();
    let is_grounded = |id: &RecordId| -> bool { support.get(id).is_some_and(|(g, _)| *g) };
    let proof_admissible = state.proof_admissible_map();

    // 3. Resolve optional targets fail-closed (`REG-02` / `REG-05`).
    let resolved_targets: Option<Vec<RecordId>> = match req.targets.as_deref() {
        None => None,
        Some(tokens) => match resolve_target_tokens(tokens, &all_ids) {
            Ok(ids) => Some(ids),
            Err((code, msg)) => return snapshot_error_json(code, msg),
        },
    };

    // 4. Collect all `supersedes` edges (and any fallen non-duplicate accepted links for top-level `fallen`):
    //    (a) All `RecordKind::Relation` records with `rel == "supersedes"` (each keeps its own `RecordId` and `based_on`).
    //    (b) All `Accepted` `LinkView` edges (`rel == "supersedes"`). An `Accepted` `LinkView` is NEVER dropped merely
    //        by `(from, to)` pair: it is suppressed as a duplicate ONLY when:
    //          - no explicit `link_status` decision exists for `l.id`, AND
    //          - `acceptance_basis` is empty, AND
    //          - there exists a `RecordKind::Relation` on `(l.from, l.to)` with exact proposal basis equality
    //            (`r.based_on == l.basis`) and identical usability/grounding (`is_grounded(r) == link_usable`).
    //        Whenever a decision, independent `acceptance_basis`, different basis, or different usability exists,
    //        BOTH origins are preserved so neither builder-first nor relation-first loses an active or fallen edge.
    let mut all_supersedes: Vec<SupersedesEdge> = Vec::new();
    let mut relation_by_pair: HashMap<(RecordId, String, RecordId), Vec<(Vec<RecordId>, bool)>> = HashMap::new();
    for r in &shared_records {
        if r.kind == RecordKind::Relation {
            if let Some((from, rel, to)) = &r.ends {
                let g = is_grounded(&r.id);
                relation_by_pair.entry((*from, rel.clone(), *to)).or_default().push((r.based_on.clone(), g));
                if rel == "supersedes" {
                    all_supersedes.push(SupersedesEdge {
                        id_hex: to_hex(&r.id.0),
                        origin: SupersedesOrigin::RelationRecord(r.id),
                        from: *from,
                        to: *to,
                        based_on: r.based_on.clone(),
                        grounded: g,
                    });
                }
            }
        }
    }

    let usable_link_ids = state.usable_links();
    let mut accepted_links: Vec<_> = state.links().into_iter().filter(|l| l.status == LinkStatus::Accepted).collect();
    accepted_links.sort_by_key(|l| l.id);

    let mut fallen_accepted_links: Vec<(LinkId, String, RecordId, RecordId, Vec<RecordId>)> = Vec::new();
    // Index only this verified slice. Do not scan the whole decision log once per accepted link.
    let decided: HashSet<&str> = if accepted_links.is_empty() { HashSet::new() } else { state.link_status_decisions().collect() };
    for l in accepted_links {
        let link_usable = usable_link_ids.contains(&l.id);
        let has_decision = decided.contains(to_hex(&l.id.0).as_str());
        let acc_basis: Vec<RecordId> = state.link_acceptance_basis(&l.id).map(<[RecordId]>::to_vec).unwrap_or_default();
        let is_pure_duplicate = !has_decision
            && acc_basis.is_empty()
            && relation_by_pair
                .get(&(l.from, l.rel.clone(), l.to))
                .is_some_and(|rels| rels.iter().any(|(rel_basis, rel_grounded)| *rel_basis == l.basis && *rel_grounded == link_usable));
        if is_pure_duplicate {
            continue;
        }

        let fallen_by = if link_usable { Vec::new() } else { compute_link_fallen_by(l.from, l.to, &l.basis, &acc_basis, &proof_admissible, &support) };

        if !link_usable && !fallen_by.is_empty() {
            fallen_accepted_links.push((l.id, l.rel.clone(), l.from, l.to, fallen_by.clone()));
        }

        if l.rel == "supersedes" {
            all_supersedes.push(SupersedesEdge {
                id_hex: to_hex(&l.id.0),
                origin: SupersedesOrigin::AcceptedLink { acceptance_basis: acc_basis, fallen_by },
                from: l.from,
                to: l.to,
                based_on: l.basis.clone(),
                grounded: link_usable,
            });
        }
    }

    // 5. Compute closed provenance & transitive `supersedes` cone (`REG-01`, `REG-04`, Phase 1b Items 1-2).
    //    Targeted closure pulls in BOTH proposal `based_on` AND `acceptance_basis` (plus their transitive grounds).
    let (cone_record_ids, cone_sup_indices) = match &resolved_targets {
        None => {
            let set: BTreeSet<RecordId> = all_ids.iter().copied().collect();
            let sups: BTreeSet<usize> = (0..all_supersedes.len()).collect();
            (set, sups)
        }
        Some(targets) => {
            let mut rec_set: BTreeSet<RecordId> = targets.iter().copied().collect();
            let mut sup_set: BTreeSet<usize> = BTreeSet::new();
            let mut changed = true;
            while changed {
                changed = false;
                for (idx, edge) in all_supersedes.iter().enumerate() {
                    if rec_set.contains(&edge.to) || rec_set.contains(&edge.from) || edge.relation_record_id().is_some_and(|rid| rec_set.contains(&rid)) {
                        if sup_set.insert(idx) {
                            changed = true;
                        }
                        for end_id in [edge.from, edge.to] {
                            if rec_set.insert(end_id) {
                                changed = true;
                            }
                        }
                        if let Some(rel_id) = edge.relation_record_id() {
                            if rec_set.insert(rel_id) {
                                changed = true;
                            }
                        }
                        for b in &edge.based_on {
                            if rec_set.insert(*b) {
                                changed = true;
                            }
                        }
                        for ab in edge.acceptance_basis() {
                            if rec_set.insert(*ab) {
                                changed = true;
                            }
                        }
                    }
                }
                let snapshot_ids: Vec<RecordId> = rec_set.iter().copied().collect();
                for rid in snapshot_ids {
                    if let Some(r) = rec_by_id.get(&rid) {
                        for dep in &r.based_on {
                            if rec_set.insert(*dep) {
                                changed = true;
                            }
                        }
                        if let Some((from, _, to)) = &r.ends {
                            if rec_set.insert(*from) {
                                changed = true;
                            }
                            if rec_set.insert(*to) {
                                changed = true;
                            }
                        }
                    }
                }
            }
            (rec_set, sup_set)
        }
    };

    // Enforce `max_records` fail-closed BEFORE building partial output (`REG-02`).
    if let Some(max_rec) = req.max_records {
        if cone_record_ids.len() > max_rec {
            return snapshot_error_json(
                "SNAPSHOT_LIMIT_EXCEEDED",
                format!("closed cone requires {} records, exceeding max_records={max_rec}", cone_record_ids.len()),
            );
        }
    }

    // 6. Global partition of the slice: `active_claims`, `weakened`, `fallen` (`REG-01`, Item 2).
    let mut active_claims: Vec<String> = shared_records.iter().filter(|r| r.kind == RecordKind::Claim && is_grounded(&r.id)).map(|r| to_hex(&r.id.0)).collect();
    active_claims.sort_unstable();
    active_claims.dedup();

    let mut weakened_items: Vec<(String, Value)> = state
        .weakened_rows()
        .into_iter()
        .filter_map(|(id, lost)| {
            let r = rec_by_id.get(&id)?;
            let mut active_grounds: Vec<String> = Vec::new();
            for g in &r.based_on {
                if is_grounded(g) {
                    let h = to_hex(&g.0);
                    if !active_grounds.contains(&h) {
                        active_grounds.push(h);
                    }
                }
            }
            let grounds_standing = active_grounds.len();
            if grounds_standing == 0 || lost.is_empty() {
                return None;
            }
            let id_hex = to_hex(&id.0);
            let lost_hex: Vec<String> = lost.iter().map(|g| to_hex(&g.0)).collect();
            let val = json!({
                "id": id_hex,
                "kind": "claim",
                "basis_rule": "any",
                "lost_grounds": lost_hex,
                "active_grounds": active_grounds,
                "grounds_standing": grounds_standing,
            });
            Some((to_hex(&id.0), val))
        })
        .collect();
    weakened_items.sort_by(|a, b| a.0.cmp(&b.0));
    let weakened: Vec<Value> = weakened_items.into_iter().map(|(_, v)| v).collect();

    let ungrounded: Vec<Row> = state.ungrounded_rows();
    let ungrounded_index: HashMap<RecordId, usize> = ungrounded.iter().enumerate().map(|(i, r)| (r.id, i)).collect();
    let mut fallen_items: Vec<(String, Value)> = ungrounded
        .iter()
        .filter(|r| !r.grounded && r.kind != "observe" && !r.fallen_by.is_empty())
        .map(|r| {
            let id_hex = to_hex(&r.id.0);
            let fallen_by_hex: Vec<String> = r.fallen_by.iter().map(|g| to_hex(&g.0)).collect();
            let causes = first_causes(&ungrounded, &ungrounded_index, r.id);
            let gone: Vec<Value> = causes.into_iter().map(|g| serialize_gone_observe_metadata(state, g)).collect();
            let val = json!({
                "id": id_hex,
                "kind": r.kind,
                "fallen_by": fallen_by_hex,
                "gone": gone,
            });
            (to_hex(&r.id.0), val)
        })
        .collect();

    for (link_id, rel, from, to, link_fallen_by) in fallen_accepted_links {
        let id_hex = to_hex(&link_id.0);
        let fallen_by_hex: Vec<String> = link_fallen_by.iter().map(|g| to_hex(&g.0)).collect();
        let mut cause_obs: BTreeSet<RecordId> = BTreeSet::new();
        for cause_rec in &link_fallen_by {
            if rec_by_id.get(cause_rec).is_some_and(|r| r.kind == RecordKind::Observe) {
                cause_obs.insert(*cause_rec);
            } else if ungrounded_index.contains_key(cause_rec) {
                for g in first_causes(&ungrounded, &ungrounded_index, *cause_rec) {
                    cause_obs.insert(g);
                }
            }
        }
        let gone: Vec<Value> = cause_obs.into_iter().map(|g| serialize_gone_observe_metadata(state, g)).collect();
        let val = json!({
            "id": id_hex,
            "kind": "link",
            "rel": rel,
            "from": to_hex(&from.0),
            "to": to_hex(&to.0),
            "fallen_by": fallen_by_hex,
            "gone": gone,
        });
        fallen_items.push((to_hex(&link_id.0), val));
    }

    fallen_items.sort_by(|a, b| a.0.cmp(&b.0));
    let fallen: Vec<Value> = fallen_items.into_iter().map(|(_, v)| v).collect();

    // 7. Historical `r2r-audit-genesis/1` (`!withdrawal_closes_bytes`) gone-span index (`Phase 1b` Item 3):
    //    Strictly limited to `is_exact_span_genesis() == true` (never applied blindly to modern `rules/3`, `/4`, `/5`).
    //    Keyed by `(doc_id, version)` so only overlapping byte runs on the exact same document & version are masked.
    let exact_span_gone: Option<HashMap<(String, String), Vec<(usize, usize)>>> = if state.is_exact_span_genesis() {
        let mut map: HashMap<(String, String), Vec<(usize, usize)>> = HashMap::new();
        for r in ungrounded.iter().filter(|r| r.kind == "observe") {
            let Some(f) = state.quote_fate(&r.id) else {
                continue;
            };
            if let (Some(doc), Some(version), Some(a), Some(z)) = (f["doc_id"].as_str(), f["version"].as_str(), f["start"].as_u64(), f["end"].as_u64()) {
                map.entry((doc.to_string(), version.to_string())).or_default().push((a as usize, z as usize));
            }
        }
        Some(map)
    } else {
        None
    };

    // 8. Serialize `cone_prov.records` (with unconditional `REG-03` redaction + `r2r-audit-genesis/1` masking)
    //    and `cone_prov.supersedes`.
    let mut records_map = Map::with_capacity(cone_record_ids.len());
    let c1 = state.rules_version() == RULES_VERSION_6;
    let mut availability = HashMap::new();
    for rid in &cone_record_ids {
        if let Some(r) = rec_by_id.get(rid) {
            let grounded = is_grounded(rid);
            let mut rec_val = serialize_cone_record(state, r, grounded, exact_span_gone.as_ref(), resolver);
            if c1 && r.kind == RecordKind::Observe {
                let doc = rec_val["doc_id"].as_str().unwrap_or_default();
                let status = availability.entry(doc.to_owned()).or_insert_with(|| {
                    if !doc.starts_with("tape:") || !state.external_excerpt_bytes() {
                        "retained_inline_in_wal"
                    } else if state.excerpt_available(doc) {
                        "present_verified"
                    } else {
                        "absent_from_bundle"
                    }
                });
                rec_val["bundle_bytes"] = json!(status);
                if *status == "absent_from_bundle" {
                    rec_val.as_object_mut().unwrap().remove("quote");
                    rec_val["quote_redacted"] = json!(true);
                }
            }
            records_map.insert(to_hex(&rid.0), rec_val);
        }
    }

    let mut supersedes_json = Vec::with_capacity(cone_sup_indices.len());
    for idx in cone_sup_indices {
        let edge = &all_supersedes[idx];
        let based_on_hex: Vec<String> = edge.based_on.iter().map(|g| to_hex(&g.0)).collect();
        match &edge.origin {
            SupersedesOrigin::RelationRecord(_) => {
                supersedes_json.push(json!({
                    "id": edge.id_hex,
                    "from": to_hex(&edge.from.0),
                    "rel": "supersedes",
                    "to": to_hex(&edge.to.0),
                    "based_on": based_on_hex,
                    "grounded": edge.grounded,
                    "from_grounded": is_grounded(&edge.from),
                    "to_grounded": is_grounded(&edge.to),
                }));
            }
            SupersedesOrigin::AcceptedLink { acceptance_basis, fallen_by } => {
                let acc_hex: Vec<String> = acceptance_basis.iter().map(|g| to_hex(&g.0)).collect();
                let mut obj = json!({
                    "id": edge.id_hex,
                    "origin": "link",
                    "from": to_hex(&edge.from.0),
                    "rel": "supersedes",
                    "to": to_hex(&edge.to.0),
                    "based_on": based_on_hex,
                    "acceptance_basis": acc_hex,
                    "grounded": edge.grounded,
                    "from_grounded": is_grounded(&edge.from),
                    "to_grounded": is_grounded(&edge.to),
                });
                if !edge.grounded {
                    obj["fallen_by"] = json!(fallen_by.iter().map(|g| to_hex(&g.0)).collect::<Vec<_>>());
                }
                supersedes_json.push(obj);
            }
        }
    }

    let mut out = json!({
        "schema": SNAPSHOT_SCHEMA_V1,
        "run_id": run_id,
        "rules": state.rules_version(),
        "wal_head": wal_head_hex,
        "entry_count": entry_count,
        "verified": true,
        "complete": true,
        "active_claims": active_claims,
        "weakened": weakened,
        "fallen": fallen,
        "cone_prov": {
            "records": Value::Object(records_map),
            "supersedes": supersedes_json,
        }
    });

    if c1 {
        out["tape_bindings"] = json!(state.tape_bindings());
    }

    // 9. Enforce `max_bytes` fail-closed on the complete serialized response (`REG-02`).
    if let Some(max_b) = req.max_bytes {
        let actual_len = serde_json::to_vec(&out).map_or(usize::MAX, |v| v.len());
        if actual_len > max_b {
            return snapshot_error_json("SNAPSHOT_LIMIT_EXCEEDED", format!("serialized snapshot requires {actual_len} bytes, exceeding max_bytes={max_b}"));
        }
    }

    out
}

/// Masks overlapping withdrawn/revoked byte runs inside a standing quote under historical `r2r-audit-genesis/1`
/// (`!withdrawal_closes_bytes`), modeled directly on `read::without_gone` (`read.rs:525`) without modifying `read.rs`.
///
/// Only byte ranges `[a, z)` on the exact same `(doc_id, version)` overlapping `[start, start + quote.len())`
/// are replaced by `[withheld]`. Disjoint spans, other documents, and other versions are returned untouched.
/// Any cut not aligned to a UTF-8 character boundary withholds more rather than less (never panics).
fn mask_exact_span_gone_bytes(quote: &str, fate: &Value, gone: &HashMap<(String, String), Vec<(usize, usize)>>) -> (String, Vec<(usize, usize)>) {
    let (Some(doc), Some(version), Some(start)) = (fate["doc_id"].as_str(), fate["version"].as_str(), fate["start"].as_u64()) else {
        return (quote.to_string(), Vec::new());
    };
    let (start, end) = (start as usize, start as usize + quote.len());
    let mut cut: Vec<(usize, usize)> = gone
        .get(&(doc.to_string(), version.to_string()))
        .into_iter()
        .flatten()
        .filter(|(a, z)| *a < end && start < *z)
        .map(|(a, z)| ((*a).max(start), (*z).min(end)))
        .collect();
    if cut.is_empty() {
        return (quote.to_string(), Vec::new());
    }
    cut.sort_unstable();
    let mut runs: Vec<(usize, usize)> = Vec::new();
    for (a, z) in cut {
        match runs.last_mut() {
            Some(last) if a <= last.1 => last.1 = last.1.max(z),
            _ => runs.push((a, z)),
        }
    }
    let mut text = String::new();
    let mut at = start;
    for (a, z) in &runs {
        text.push_str(quote.get(at - start..a - start).unwrap_or_default());
        text.push_str("[withheld]");
        at = *z;
    }
    text.push_str(quote.get(at - start..).unwrap_or_default());
    (text, runs)
}

/// Emits strictly non-textual first-cause metadata for `fallen[*].gone` (`REG-03`).
fn serialize_gone_observe_metadata(state: &AuditState, obs_id: RecordId) -> Value {
    let fate = state.quote_fate(&obs_id);
    let doc_id = fate.as_ref().and_then(|f| f.get("doc_id")).and_then(Value::as_str).unwrap_or("").to_string();
    let start = fate.as_ref().and_then(|f| f.get("start")).and_then(Value::as_u64).unwrap_or(0);
    let end = fate.as_ref().and_then(|f| f.get("end")).and_then(Value::as_u64).unwrap_or(0);
    let cause = fate.as_ref().and_then(|f| f.get("cause")).and_then(Value::as_str).unwrap_or("withdrawn");
    let reason_source_id = fate.as_ref().and_then(|f| f.get("reason_source_id")).cloned().unwrap_or(Value::Null);

    json!({
        "id": to_hex(&obs_id.0),
        "doc_id": doc_id,
        "span": [start, end],
        "cause": cause,
        "reason_source_id": reason_source_id,
    })
}

/// Serializes one record inside `cone_prov.records`.
///
/// SECURITY INVARIANT (`REG-03`): When `r.kind == RecordKind::Observe` and `!grounded`, this function
/// **never accesses `r.quote` or `r.body`**, preventing any leak of `quote`, `exact_quote`, or body copies.
fn serialize_cone_record(
    state: &AuditState,
    r: &RecordView,
    grounded: bool,
    exact_span_gone: Option<&HashMap<(String, String), Vec<(usize, usize)>>>,
    resolver: ActiveQuoteResolver,
) -> Value {
    let id_hex = to_hex(&r.id.0);
    match r.kind {
        RecordKind::Observe => {
            let fate = state.quote_fate(&r.id);
            let doc_id = fate.as_ref().and_then(|f| f.get("doc_id")).and_then(Value::as_str).or(r.doc_id.as_deref()).unwrap_or("").to_string();
            let start = fate.as_ref().and_then(|f| f.get("start")).and_then(Value::as_u64).unwrap_or(0);
            let end = fate.as_ref().and_then(|f| f.get("end")).and_then(Value::as_u64).unwrap_or(0);

            if !grounded {
                let cause = fate.as_ref().and_then(|f| f.get("cause")).and_then(Value::as_str).unwrap_or("withdrawn");
                let reason_source_id = fate.as_ref().and_then(|f| f.get("reason_source_id")).cloned().unwrap_or(Value::Null);
                // Closed metadata-only object: `quote` is intentionally omitted (never read from `r.quote` or `r.body`).
                json!({
                    "id": id_hex,
                    "kind": "observe",
                    "doc_id": doc_id,
                    "span": [start, end],
                    "grounded": false,
                    "quote_redacted": true,
                    "quote_binding": {
                        "status": "fallen",
                        "cause": cause,
                        "reason_source_id": reason_source_id,
                    }
                })
            } else {
                let raw_quote = r.quote.as_deref().unwrap_or_default();
                let (quote_str, withheld_runs) = match (exact_span_gone, fate.as_ref()) {
                    (Some(gone_map), Some(fate_val)) if !gone_map.is_empty() => mask_exact_span_gone_bytes(raw_quote, fate_val, gone_map),
                    _ => (raw_quote.to_string(), Vec::new()),
                };
                let mut obj = json!({
                    "id": id_hex,
                    "kind": "observe",
                    "doc_id": doc_id,
                    "span": [start, end],
                    "grounded": true,
                    "quote_redacted": false,
                    "quote": quote_str,
                    "quote_binding": {
                        "status": "standing",
                        "cause": Value::Null,
                        "reason_source_id": Value::Null,
                    }
                });
                if !withheld_runs.is_empty() {
                    obj["withheld"] = json!(withheld_runs.iter().map(|(a, z)| json!([a, z])).collect::<Vec<_>>());
                }
                obj
            }
        }
        RecordKind::Claim => {
            let based_on_hex: Vec<String> = r.based_on.iter().map(|g| to_hex(&g.0)).collect();
            let basis_rule = if r.rests_on_any() { "any" } else { "all" };
            let active_quotes: Vec<String> = if grounded { resolver(state, r.id).into_iter().map(|q| to_hex(&q.0)).collect() } else { Vec::new() };
            json!({
                "id": id_hex,
                "kind": "claim",
                "text": r.text.clone().unwrap_or_default(),
                "basis_rule": basis_rule,
                "based_on": based_on_hex,
                "grounded": grounded,
                "active_quotes": active_quotes,
            })
        }
        RecordKind::Relation => {
            let based_on_hex: Vec<String> = r.based_on.iter().map(|g| to_hex(&g.0)).collect();
            let (from_hex, rel_str, to_hex_str) = match &r.ends {
                Some((f, rel, t)) => (to_hex(&f.0), rel.as_str(), to_hex(&t.0)),
                None => (String::new(), "", String::new()),
            };
            json!({
                "id": id_hex,
                "kind": "relation",
                "rel": rel_str,
                "from": from_hex,
                "to": to_hex_str,
                "based_on": based_on_hex,
                "grounded": grounded,
            })
        }
        other => {
            let based_on_hex: Vec<String> = r.based_on.iter().map(|g| to_hex(&g.0)).collect();
            let mut obj = json!({
                "id": id_hex,
                "kind": other.name(),
                "based_on": based_on_hex,
                "grounded": grounded,
            });
            if let Some(txt) = &r.text {
                obj["text"] = json!(txt);
            }
            if let Some((f, rel, t)) = &r.ends {
                obj["from"] = json!(to_hex(&f.0));
                obj["rel"] = json!(rel);
                obj["to"] = json!(to_hex(&t.0));
            }
            obj
        }
    }
}

#[cfg(test)]
#[path = "snapshot_tests.rs"]
mod tests;
