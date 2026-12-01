//! The observation report (`yuce-observation-report/1`), as `verifier/spec/SPEC_OBSERVATION_REPORT_v1.md` fixes it: for every
//! claim of one sealed journal, or of the journals of a cut, three independent axes and the map around them.
//!
//! - support: does the claim stand on its evidence now, and if not, on which withdrawn or replaced quotes it fell;
//! - dispute: is it contradicted by a standing claim;
//! - time: has a standing later claim replaced it.
//!
//! The axes are never merged into one status and the debt counters are never summed into one number. The report holds no
//! judgement of meaning: every value is read from the state the journal replays to. The independent verifier recomputes the
//! report from the same files and compares it byte for byte.

use super::cut::{utf16_order, Cut, Part};
use super::read::{first_causes, Row};
use super::state::RecordState;
use super::{AuditStore, LinkId, LinkStatus, LinkView, RecordId, RecordKind};
use crate::hash::{from_hex, to_hex, Hash};
use crate::jcs::{to_jcs, write_jcs, write_jcs_str};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{self, Write};
use std::sync::Arc;

/// The format a report names.
pub const REPORT_FORMAT: &str = "yuce-observation-report/1";

/// Debt counter keys in exact RFC 8785 / UTF-16 sorted order for streaming canonical JSON.
const DEBT_JCS_ORDER: [&str; 8] =
    ["affected", "contested", "key_conflicts", "late_submissions", "questions_about_claims", "rejected_submissions", "resting_on_contested", "stale"];

/// Summary metadata produced while streaming a `yuce-observation-report/1` without building a full JSON DOM.
pub struct ReportSummary {
    pub report_hash: Hash,
    pub cut_hash: Option<Hash>,
    pub journals: Vec<Value>,
    pub claims: usize,
    pub debt_total: Value,
    pub bytes: u64,
}

/// Debt counters for one journal (stack-allocated, zero heap allocations).
#[derive(Clone, Copy, Default)]
struct DebtCounts {
    affected: usize,
    contested: usize,
    key_conflicts: usize,
    late_submissions: usize,
    questions_about_claims: usize,
    rejected_submissions: usize,
    resting_on_contested: usize,
    stale: usize,
}

impl DebtCounts {
    fn get(&self, key: &str) -> usize {
        match key {
            "affected" => self.affected,
            "contested" => self.contested,
            "key_conflicts" => self.key_conflicts,
            "late_submissions" => self.late_submissions,
            "questions_about_claims" => self.questions_about_claims,
            "rejected_submissions" => self.rejected_submissions,
            "resting_on_contested" => self.resting_on_contested,
            "stale" => self.stale,
            _ => 0,
        }
    }

    fn to_json(self) -> Value {
        json!({
            "affected": self.affected,
            "contested": self.contested,
            "key_conflicts": self.key_conflicts,
            "late_submissions": self.late_submissions,
            "questions_about_claims": self.questions_about_claims,
            "rejected_submissions": self.rejected_submissions,
            "resting_on_contested": self.resting_on_contested,
            "stale": self.stale,
        })
    }

    fn write_jcs<W: Write + ?Sized>(&self, w: &mut W) -> io::Result<()> {
        w.write_all(b"{")?;
        for (i, key) in DEBT_JCS_ORDER.iter().enumerate() {
            if i > 0 {
                w.write_all(b",")?;
            }
            w.write_all(b"\"")?;
            w.write_all(key.as_bytes())?;
            write!(w, "\":{}", self.get(key))?;
        }
        w.write_all(b"}")
    }
}

/// Writer that streams canonical report bytes to `out` while feeding the pre-`report_hash` bytes into `Sha256`.
struct HashingWriter<'a, W: Write + ?Sized> {
    out: &'a mut W,
    hasher: Sha256,
    bytes: u64,
}

impl<'a, W: Write + ?Sized> HashingWriter<'a, W> {
    fn new(out: &'a mut W) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"YUCE-OBS-REPORT/1\0");
        Self { out, hasher, bytes: 0 }
    }

    /// Finish hashing the body without `"report_hash"` (by feeding the closing `}` to SHA-256),
    /// then emit `,"report_hash":"<hex>"}` to the underlying writer.
    fn finish_with_report_hash(mut self) -> io::Result<(Hash, u64)> {
        self.hasher.update(b"}");
        let hash: Hash = self.hasher.finalize().into();
        let out = self.out;
        let mut bytes = self.bytes;
        out.write_all(b",\"report_hash\":\"")?;
        write_hex_raw(out, &hash)?;
        out.write_all(b"\"}")?;
        bytes += (b",\"report_hash\":\"".len() + 64 + b"\"}".len()) as u64;
        Ok((hash, bytes))
    }
}

impl<W: Write + ?Sized> Write for HashingWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.out.write_all(buf)?;
        self.hasher.update(buf);
        self.bytes += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

/// Write lowercase hex of a 32-byte hash without heap allocation.
fn write_hex_raw<W: Write + ?Sized>(w: &mut W, hash: &[u8; 32]) -> io::Result<()> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 64];
    for (i, &b) in hash.iter().enumerate() {
        buf[2 * i] = HEX[(b >> 4) as usize];
        buf[2 * i + 1] = HEX[(b & 0x0f) as usize];
    }
    w.write_all(&buf)
}

fn write_hex_json<W: Write + ?Sized>(w: &mut W, hash: &[u8; 32]) -> io::Result<()> {
    w.write_all(b"\"")?;
    write_hex_raw(w, hash)?;
    w.write_all(b"\"")
}

/// What the report reads of one journal's part, without materializing `Snapshot::of` (`s.projections()`).
struct View<'a> {
    name: &'a str,
    part: &'a Part,
    standing: Arc<Vec<bool>>,
    ungrounded: Vec<Row>,
    ungrounded_index: HashMap<RecordId, usize>,
    links: Vec<LinkView>,
    contradicts_by_claim: HashMap<RecordId, Vec<usize>>,
    supersedes_to_claim: HashMap<RecordId, Vec<usize>>,
    usable: BTreeSet<LinkId>,
    /// The ends of every relation record: a link of such ends is declared by the journal itself (section 5).
    declared: BTreeSet<(RecordId, String, RecordId)>,
}

impl<'a> View<'a> {
    fn of(name: &'a str, part: &'a Part) -> Self {
        let standing = part.state.standing_flags();
        let ungrounded = part.state.ungrounded_rows();
        let ungrounded_index = ungrounded.iter().enumerate().map(|(i, row)| (row.id, i)).collect();
        let mut links = AuditStore::links(&part.state);
        links.sort_by_key(|link| link.id);
        let mut contradicts_by_claim: HashMap<RecordId, Vec<usize>> = HashMap::new();
        let mut supersedes_to_claim: HashMap<RecordId, Vec<usize>> = HashMap::new();
        for (idx, link) in links.iter().enumerate() {
            if link.rel == "contradicts" {
                contradicts_by_claim.entry(link.from).or_default().push(idx);
                if link.to != link.from {
                    contradicts_by_claim.entry(link.to).or_default().push(idx);
                }
            } else if link.rel == "supersedes" {
                supersedes_to_claim.entry(link.to).or_default().push(idx);
            }
        }
        let declared = part.state.records_of_kind(RecordKind::Relation).into_iter().filter_map(|r| r.ends).collect();
        View {
            name,
            part,
            standing,
            ungrounded,
            ungrounded_index,
            links,
            contradicts_by_claim,
            supersedes_to_claim,
            usable: part.state.usable_links(),
            declared,
        }
    }

    fn stands(&self, id: &RecordId) -> bool {
        self.part.position(id).is_some_and(|p| self.standing[p])
    }

    fn kind(&self, id: &RecordId) -> Option<RecordKind> {
        self.part.position(id).map(|p| self.part.state.record_at(p).kind)
    }

    /// Write a link object in exact JCS key order: `from`, `link`, `other_grounded`, `rel`, `status`, `to`, `usable`.
    fn write_link<W: Write + ?Sized>(&self, w: &mut W, link: &LinkView, other: &RecordId) -> io::Result<()> {
        w.write_all(b"{\"from\":")?;
        write_hex_json(w, &link.from.0)?;
        w.write_all(b",\"link\":")?;
        write_hex_json(w, &link.id.0)?;
        w.write_all(if self.stands(other) { b",\"other_grounded\":true,\"rel\":" } else { b",\"other_grounded\":false,\"rel\":" })?;
        write_jcs_str(&link.rel, w)?;
        w.write_all(b",\"status\":")?;
        write_jcs_str(link.status.name(), w)?;
        w.write_all(b",\"to\":")?;
        write_hex_json(w, &link.to.0)?;
        w.write_all(if self.usable.contains(&link.id) { b",\"usable\":true}" } else { b",\"usable\":false}" })
    }

    /// The dispute axis of a claim (section 4) and its `contradicts` link indices, already in link id order.
    fn dispute(&self, claim: &RecordId) -> (&'static str, &[usize]) {
        let indices = self.contradicts_by_claim.get(claim).map(Vec::as_slice).unwrap_or(&[]);
        let accepted = |status: LinkStatus| status == LinkStatus::Accepted;
        let other_of = |link: &LinkView| if link.from == *claim { link.to } else { link.from };
        let axis = if indices.iter().any(|&i| {
            let link = &self.links[i];
            accepted(link.status) && self.stands(&other_of(link))
        }) {
            "contested"
        } else if indices.iter().any(|&i| {
            let link = &self.links[i];
            link.status == LinkStatus::Proposed || (accepted(link.status) && !self.stands(&other_of(link)))
        }) {
            "unknown"
        } else {
            "uncontested"
        };
        (axis, indices)
    }

    /// The time axis of a claim (section 5) and its `supersedes` link indices, already in link id order.
    fn time(&self, claim: &RecordId) -> (&'static str, &[usize]) {
        let indices = self.supersedes_to_claim.get(claim).map(Vec::as_slice).unwrap_or(&[]);
        let mut any_kept = false;
        let mut stale = false;
        for &i in indices {
            let link = &self.links[i];
            if link.status == LinkStatus::Rejected {
                continue;
            }
            any_kept = true;
            if self.stands(&link.from) && (link.status == LinkStatus::Accepted || self.declared.contains(&(link.from, link.rel.clone(), link.to))) {
                stale = true;
                break;
            }
        }
        let axis = if stale {
            "stale"
        } else if any_kept {
            "unknown"
        } else {
            "current"
        };
        (axis, indices)
    }

    /// The record a question is about (`about_record`, rules 4), when it names one.
    fn about(&self, position: usize) -> Option<RecordId> {
        let about = self.part.state.record_at(position).body["about_record"].as_str()?;
        from_hex(about.trim_start_matches('@')).map(RecordId)
    }

    /// The conflicting values of exact keys (section 6), borrowing subjects from `AuditState` without cloning every claim.
    fn key_conflicts(&self) -> Vec<(&'a str, &'a str, Vec<String>)> {
        enum Seen {
            One(String),
            Many(BTreeSet<String>),
        }
        let mut by_subject: HashMap<&'a str, Seen> = HashMap::new();
        for pos in 0..self.part.state.record_count() {
            let claim = self.part.state.record_at(pos);
            if claim.kind != RecordKind::Claim || self.part.state.claim_state_at(pos, &self.standing) != RecordState::Active {
                continue;
            }
            let Some(subject) = claim.body["subject"].as_str() else { continue };
            let val = to_jcs(claim.body.get("object").unwrap_or(&Value::Null));
            match by_subject.get_mut(subject) {
                None => {
                    by_subject.insert(subject, Seen::One(val));
                }
                Some(Seen::One(first)) => {
                    if *first != val {
                        let mut set = BTreeSet::new();
                        set.insert(std::mem::take(first));
                        set.insert(val);
                        *by_subject.get_mut(subject).expect("present") = Seen::Many(set);
                    }
                }
                Some(Seen::Many(set)) => {
                    set.insert(val);
                }
            }
        }
        let mut conflicts: Vec<(&'a str, &'a str, Vec<String>)> = by_subject
            .into_iter()
            .filter_map(|(subject, seen)| match seen {
                Seen::One(_) => None,
                Seen::Many(set) => {
                    let mut values: Vec<String> = set.into_iter().collect();
                    values.sort_by(|a, b| utf16_order(a, b));
                    Some((self.name, subject, values))
                }
            })
            .collect();
        conflicts.sort_by(|a, b| utf16_order(a.1, b.1));
        conflicts
    }
}

/// Stream the canonical `yuce-observation-report/1` of one sealed journal directly to `out`.
pub fn write_journal<W: Write + ?Sized>(part: &Part, out: &mut W) -> io::Result<ReportSummary> {
    write_report(&[(part.state.run_id(), part)], None, &BTreeMap::new(), out)
}

/// Stream the canonical `yuce-observation-report/1` of a cut directly to `out`.
pub fn write_cut<W: Write + ?Sized>(cut: &Cut, out: &mut W) -> io::Result<ReportSummary> {
    let mut across: BTreeMap<(usize, RecordId), BTreeSet<(usize, RecordId)>> = BTreeMap::new();
    for hit in cut.across() {
        let delivery = &cut.deliveries[hit.delivery];
        across.entry((delivery.journal, hit.observation)).or_default().insert((cut.exports[delivery.export].journal, hit.record));
    }
    let parts: Vec<(&str, &Part)> = cut.parts.iter().map(|(name, part)| (name.as_str(), part)).collect();
    write_report(&parts, Some(cut.cut_hash), &across, out)
}

/// The report of one sealed journal alone: its name in the report is its run id, and `cut_hash` is null.
pub fn of_journal(part: &Part) -> Value {
    let mut bytes = Vec::new();
    write_journal(part, &mut bytes).expect("writing to Vec cannot fail");
    serde_json::from_slice(&bytes).expect("streamed report is valid JSON")
}

/// The report of the journals of a cut: `rests_on_across` names, for a claim that rests on a quote of a delivered export, the
/// journal the export was made from and the record of the paragraph quoted.
pub fn of_cut(cut: &Cut) -> Value {
    let mut bytes = Vec::new();
    write_cut(cut, &mut bytes).expect("writing to Vec cannot fail");
    serde_json::from_slice(&bytes).expect("streamed report is valid JSON")
}

/// `report_hash = H("YUCE-OBS-REPORT/1", JCS(report without "report_hash"))` (section 7).
pub fn report_hash(body: &Value) -> Hash {
    struct HashOnly(Sha256);
    impl Write for HashOnly {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.update(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut h = Sha256::new();
    h.update(b"YUCE-OBS-REPORT/1\0");
    let mut w = HashOnly(h);
    write_jcs(body, &mut w).expect("hashing cannot fail");
    w.0.finalize().into()
}

/// The bytes of a report file: canonical JSON, without a line feed after it.
pub fn report_bytes(report: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    write_jcs(report, &mut out).expect("writing to Vec cannot fail");
    out
}

/// Stream canonical JSON of the report in exact RFC 8785 top-level key order:
/// `claims`, `cut_hash`, `debt`, `format`, `journals`, `key_conflicts`, `mode`, `report_hash`.
fn write_report<W: Write + ?Sized>(
    parts: &[(&str, &Part)],
    cut_hash: Option<Hash>,
    across: &BTreeMap<(usize, RecordId), BTreeSet<(usize, RecordId)>>,
    out: &mut W,
) -> io::Result<ReportSummary> {
    let views: Vec<View> = parts.iter().map(|(name, part)| View::of(name, part)).collect();
    let mut w = HashingWriter::new(out);

    let mut contested: BTreeSet<(usize, RecordId)> = BTreeSet::new();
    // Only non-empty claim ground lists are stored (zero memory for claims resting only on quotes).
    let mut claim_grounds: Vec<Vec<Vec<(usize, RecordId)>>> = Vec::with_capacity(views.len());
    let mut counters: Vec<DebtCounts> = Vec::with_capacity(views.len());
    let mut total_claims: usize = 0;

    // 1. "claims": [...]
    w.write_all(b"{\"claims\":[")?;
    let mut first_claim = true;

    for (j, view) in views.iter().enumerate() {
        let mut debt = DebtCounts::default();
        let mut grounds_of_claims: Vec<Vec<(usize, RecordId)>> = Vec::new();
        let mut questions: BTreeMap<RecordId, BTreeSet<RecordId>> = BTreeMap::new();
        let record_count = view.part.state.record_count();

        for pos in 0..record_count {
            let rec = view.part.state.record_at(pos);
            if rec.kind != RecordKind::Question {
                continue;
            }
            let Some(about) = view.about(pos) else { continue };
            if view.kind(&about) == Some(RecordKind::Claim) {
                debt.questions_about_claims += 1;
                questions.entry(about).or_default().insert(rec.id);
            }
        }

        // Reusable per-claim scratch buffers to avoid repeated heap churn across 50k+ claims.
        let mut seen: BTreeSet<RecordId> = BTreeSet::new();
        let mut based_on: Vec<RecordId> = Vec::new();
        let mut quoted: BTreeSet<(Option<&str>, Hash, usize, usize)> = BTreeSet::new();
        let mut rests_on: Vec<RecordId> = Vec::new();
        let mut far: Vec<(usize, RecordId)> = Vec::new();

        for position in 0..record_count {
            let record = view.part.state.record_at(position);
            if record.kind != RecordKind::Claim {
                continue;
            }
            total_claims += 1;
            let grounded = view.standing[position];
            let (frame, author) = view.part.accepted_by(position);

            seen.clear();
            based_on.clear();
            for g in &record.based_on {
                if seen.insert(*g) {
                    based_on.push(*g);
                }
            }

            rests_on.clear();
            for g in &based_on {
                if view.kind(g) == Some(RecordKind::Claim) {
                    rests_on.push(*g);
                }
            }

            far.clear();
            if !across.is_empty() {
                for g in &based_on {
                    if let Some(targets) = across.get(&(j, *g)) {
                        far.extend(targets.iter().copied());
                    }
                }
                far.sort_by(|a, b| utf16_order(views[a.0].name, views[b.0].name).then(a.1.cmp(&b.1)));
                far.dedup();
            }

            let (dispute, dispute_indices) = view.dispute(&record.id);
            let (time, time_indices) = view.time(&record.id);

            if !grounded {
                debt.affected += 1;
            }
            if dispute == "contested" {
                debt.contested += 1;
                contested.insert((j, record.id));
            }
            if time == "stale" {
                debt.stale += 1;
            }

            if !first_claim {
                w.write_all(b",")?;
            }
            first_claim = false;

            // Claim keys in exact RFC 8785 / UTF-16 order:
            // author, dispute, dispute_links, frame, id, journal, questions, quotes,
            // rests_on, rests_on_across, root_causes, support, time, time_links
            w.write_all(b"{\"author\":")?;
            write_jcs_str(author, &mut w)?;

            w.write_all(b",\"dispute\":")?;
            write_jcs_str(dispute, &mut w)?;

            w.write_all(b",\"dispute_links\":[")?;
            for (k, &idx) in dispute_indices.iter().enumerate() {
                if k > 0 {
                    w.write_all(b",")?;
                }
                let link = &view.links[idx];
                let other = if link.from == record.id { &link.to } else { &link.from };
                view.write_link(&mut w, link, other)?;
            }

            write!(w, "],\"frame\":{frame},\"id\":")?;
            write_hex_json(&mut w, &record.id.0)?;

            w.write_all(b",\"journal\":")?;
            write_jcs_str(view.name, &mut w)?;

            w.write_all(b",\"questions\":[")?;
            if let Some(qset) = questions.get(&record.id) {
                for (k, qid) in qset.iter().enumerate() {
                    if k > 0 {
                        w.write_all(b",")?;
                    }
                    write_hex_json(&mut w, &qid.0)?;
                }
            }

            w.write_all(b"],\"quotes\":[")?;
            quoted.clear();
            let mut first_quote = true;
            for g in &based_on {
                if view.kind(g) != Some(RecordKind::Observe) {
                    continue;
                }
                let Some((_, version, start, end)) = view.part.state.evidence_binding(g) else { continue };
                let doc_id = view.part.position(g).and_then(|p| view.part.state.record_at(p).doc_id.as_deref());
                if quoted.insert((doc_id, version, start, end)) {
                    if !first_quote {
                        w.write_all(b",")?;
                    }
                    first_quote = false;
                    // Quote keys in exact JCS order: doc_id, end, start, version
                    w.write_all(b"{\"doc_id\":")?;
                    match doc_id {
                        Some(d) => write_jcs_str(d, &mut w)?,
                        None => w.write_all(b"null")?,
                    }
                    write!(w, ",\"end\":{end},\"start\":{start},\"version\":")?;
                    write_hex_json(&mut w, &version)?;
                    w.write_all(b"}")?;
                }
            }

            w.write_all(b"],\"rests_on\":[")?;
            for (k, g) in rests_on.iter().enumerate() {
                if k > 0 {
                    w.write_all(b",")?;
                }
                write_hex_json(&mut w, &g.0)?;
            }

            w.write_all(b"],\"rests_on_across\":[")?;
            for (k, &(source, rec_id)) in far.iter().enumerate() {
                if k > 0 {
                    w.write_all(b",")?;
                }
                w.write_all(b"{\"journal\":")?;
                write_jcs_str(views[source].name, &mut w)?;
                w.write_all(b",\"record\":")?;
                write_hex_json(&mut w, &rec_id.0)?;
                w.write_all(b"}")?;
            }

            w.write_all(b"],\"root_causes\":[")?;
            if !grounded {
                let causes = first_causes(&view.ungrounded, &view.ungrounded_index, record.id);
                for (k, cause) in causes.into_iter().enumerate() {
                    if k > 0 {
                        w.write_all(b",")?;
                    }
                    let fate = view.part.state.quote_fate(&cause).unwrap_or(Value::Null);
                    // Root cause keys in exact JCS order: reason, record
                    w.write_all(b"{\"reason\":")?;
                    write_jcs(&fate["cause"], &mut w)?;
                    w.write_all(b",\"record\":")?;
                    write_hex_json(&mut w, &cause.0)?;
                    w.write_all(b"}")?;
                }
            }

            w.write_all(if grounded { b"],\"support\":\"grounded\",\"time\":" } else { b"],\"support\":\"affected\",\"time\":" })?;
            write_jcs_str(time, &mut w)?;

            w.write_all(b",\"time_links\":[")?;
            for (k, &idx) in time_indices.iter().enumerate() {
                if k > 0 {
                    w.write_all(b",")?;
                }
                let link = &view.links[idx];
                view.write_link(&mut w, link, &link.from)?;
            }
            w.write_all(b"]}")?;

            if !rests_on.is_empty() || !far.is_empty() {
                let mut g = Vec::with_capacity(rests_on.len() + far.len());
                g.extend(rests_on.iter().map(|id| (j, *id)));
                g.extend(far.iter().copied());
                grounds_of_claims.push(g);
            }
        }
        claim_grounds.push(grounds_of_claims);
        counters.push(debt);
    }
    w.write_all(b"]")?;

    // Compute key_conflicts and remaining debt counters before emitting cut_hash, debt, format, journals, key_conflicts, mode.
    let mut key_conflicts: Vec<(&str, &str, Vec<String>)> = Vec::new();
    for (j, view) in views.iter().enumerate() {
        let found = view.key_conflicts();
        counters[j].key_conflicts = found.len();
        counters[j].rejected_submissions = view.part.rejected_submissions;
        counters[j].late_submissions = view.part.late_submissions;
        counters[j].resting_on_contested = claim_grounds[j].iter().filter(|grounds| grounds.iter().any(|g| contested.contains(g))).count();
        key_conflicts.extend(found);
    }
    key_conflicts.sort_by(|a, b| utf16_order(a.0, b.0).then(utf16_order(a.1, b.1)));

    let mut total = DebtCounts::default();
    for c in &counters {
        total.affected += c.affected;
        total.contested += c.contested;
        total.key_conflicts += c.key_conflicts;
        total.late_submissions += c.late_submissions;
        total.questions_about_claims += c.questions_about_claims;
        total.rejected_submissions += c.rejected_submissions;
        total.resting_on_contested += c.resting_on_contested;
        total.stale += c.stale;
    }

    // 2. "cut_hash"
    w.write_all(b",\"cut_hash\":")?;
    match cut_hash {
        Some(h) => write_hex_json(&mut w, &h)?,
        None => w.write_all(b"null")?,
    }

    // 3. "debt": {"by_journal": {...}, "total": {...}}
    w.write_all(b",\"debt\":{\"by_journal\":{")?;
    let mut journal_order: Vec<usize> = (0..views.len()).collect();
    journal_order.sort_by(|&a, &b| utf16_order(views[a].name, views[b].name));
    for (k, &j) in journal_order.iter().enumerate() {
        if k > 0 {
            w.write_all(b",")?;
        }
        write_jcs_str(views[j].name, &mut w)?;
        w.write_all(b":")?;
        counters[j].write_jcs(&mut w)?;
    }
    w.write_all(b"},\"total\":")?;
    total.write_jcs(&mut w)?;
    w.write_all(b"}")?;

    // 4. "format"
    w.write_all(b",\"format\":")?;
    write_jcs_str(REPORT_FORMAT, &mut w)?;

    // 5. "journals"
    w.write_all(b",\"journals\":[")?;
    let mut journals_json = Vec::with_capacity(views.len());
    for (k, view) in views.iter().enumerate() {
        if k > 0 {
            w.write_all(b",")?;
        }
        // Journal entry keys in exact JCS order: log_size, name, seal_hash
        write!(w, "{{\"log_size\":{},\"name\":", view.part.log_size)?;
        write_jcs_str(view.name, &mut w)?;
        w.write_all(b",\"seal_hash\":")?;
        write_hex_json(&mut w, &view.part.seal_hash)?;
        w.write_all(b"}")?;
        journals_json.push(json!({"name": view.name, "seal_hash": to_hex(&view.part.seal_hash), "log_size": view.part.log_size}));
    }
    w.write_all(b"]")?;

    // 6. "key_conflicts"
    w.write_all(b",\"key_conflicts\":[")?;
    for (k, (journal, subject, values)) in key_conflicts.iter().enumerate() {
        if k > 0 {
            w.write_all(b",")?;
        }
        w.write_all(b"{\"journal\":")?;
        write_jcs_str(journal, &mut w)?;
        w.write_all(b",\"subject\":")?;
        write_jcs_str(subject, &mut w)?;
        w.write_all(b",\"values\":[")?;
        for (vi, val_jcs) in values.iter().enumerate() {
            if vi > 0 {
                w.write_all(b",")?;
            }
            w.write_all(val_jcs.as_bytes())?;
        }
        w.write_all(b"]}")?;
    }
    w.write_all(b"]")?;

    // 7. "mode"
    w.write_all(b",\"mode\":\"observe\"")?;

    // 8. Finalize SHA-256 over the body without "report_hash" and write ,"report_hash":"<hex>"}
    let (hash, bytes) = w.finish_with_report_hash()?;

    Ok(ReportSummary { report_hash: hash, cut_hash, journals: journals_json, claims: total_claims, debt_total: total.to_json(), bytes })
}
