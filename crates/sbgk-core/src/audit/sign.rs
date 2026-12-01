//! Signed checkpoints of 0.2 (SPEC_V02_STEP4): a seal of a `/3` journal signed with Ed25519 in the C2SP `signed-note` format, as
//! a `tlog-checkpoint` whose root is the RFC 6962 tree over the journal's frames up to and with the seal frame. The journal does
//! not change: a checkpoint is a file beside it. The cryptography is `ed25519-dalek`'s; this module only writes and reads the
//! standard texts.
//!
//! A signature says only that the holder of the key claimed that the journal of this size has this root. An anchor out of the
//! writer's reach, and in 0.3 a witness, is what keeps the operator from rewriting it.

use super::persistence::AuditJournal;
use crate::error::{Code, KResult, KernelError};
use crate::hash::{sha256, Hash};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::path::Path;

/// The algorithm byte of an Ed25519 key in C2SP `signed-note`.
const ED25519: u8 = 0x01;
/// The algorithm byte of a timestamped Ed25519 cosignature v1 key in C2SP `tlog-cosignature@v1.1.0`.
const WITNESS_ED25519: u8 = 0x04;
/// The line a signature line begins with: an em dash and a space.
const SIGNATURE_START: &str = "\u{2014} ";

fn bad(field: &str, message: impl Into<String>) -> KernelError {
    KernelError::new(Code::BadField, message).field(field)
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding (RFC 4648), as the C2SP texts write it.
pub fn base64(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..4 {
            out.push(if i <= chunk.len() { B64[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    out
}

/// The bytes of a standard base64 text with padding; `None` for any other text.
pub fn unbase64(text: &str) -> Option<Vec<u8>> {
    let b = text.as_bytes();
    if !b.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(b.len() / 4 * 3);
    for (k, quad) in b.chunks(4).enumerate() {
        let last = k + 1 == b.len() / 4;
        let pad = quad.iter().rev().take_while(|c| **c == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return None;
        }
        let mut n = 0u32;
        for (i, c) in quad.iter().enumerate() {
            let v = if i >= 4 - pad { 0 } else { B64.iter().position(|x| x == c)? as u32 };
            n |= v << (18 - 6 * i);
        }
        let bytes = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        out.extend_from_slice(&bytes[..3 - pad]);
    }
    // one spelling only: the text must be what the bytes encode to
    (base64(&out) == text).then_some(out)
}

/// The key id of C2SP `signed-note`: the first four bytes of SHA-256(name, a line end, the algorithm byte, the public key).
pub fn key_id(name: &str, public: &[u8; 32]) -> u32 {
    let mut data = name.as_bytes().to_vec();
    data.push(b'\n');
    data.push(ED25519);
    data.extend_from_slice(public);
    let h = sha256(&data);
    u32::from_be_bytes([h[0], h[1], h[2], h[3]])
}

/// A key id as a key text writes it: eight hex digits, in either case, as the reference implementation of `signed-note` reads them
/// (golang.org/x/mod/sumdb/note; the vectors of `signed_note_vectors.json`). The kernel writes lower case.
fn parse_key_id(id: &str) -> Option<u32> {
    (id.len() == 8 && id.bytes().all(|b| b.is_ascii_hexdigit())).then(|| u32::from_str_radix(id, 16).ok()).flatten()
}

/// At most this many signature lines in a note, as the reference implementation allows: more is a malformed note.
const MAX_SIGNATURES: usize = 100;

/// Random bytes from the system as lowercase hex: a token for a subject the server makes itself (`audit-serve --profile solo`).
pub fn random_hex(bytes: usize) -> KResult<String> {
    let mut buf = vec![0u8; bytes];
    getrandom::getrandom(&mut buf).map_err(|e| bad("token", format!("no randomness from the system: {e}")))?;
    Ok(crate::hash::to_hex(&buf))
}

/// A key name of `signed-note`: not empty, no whitespace, no control character and no `+`.
fn key_name(name: &str) -> KResult<&str> {
    if name.is_empty() || name.contains('+') || name.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(bad("name", "a key name is not empty and has no whitespace, no control character and no '+'"));
    }
    Ok(name)
}

/// Whether a text holds an ASCII control character other than the line end, which C2SP `signed-note` forbids anywhere in a note
/// (Codex review of 904f1cdb, S4-04).
fn has_control(text: &str) -> bool {
    text.bytes().any(|b| b < 0x20 && b != b'\n')
}

/// Whether `v` is a day `YYYY-MM-DD` of the calendar, from 0001-01-01 on (Codex review of 904f1cdb, S4-01: a day compared as text
/// must be a day first).
pub fn calendar_day(v: &str) -> bool {
    let b = v.as_bytes();
    if !(b.len() == 10 && b[4] == b'-' && b[7] == b'-' && b.iter().enumerate().all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())) {
        return false;
    }
    let number = |r: std::ops::Range<usize>| v[r].parse::<u32>().unwrap_or(0);
    let (year, month, day) = (number(0..4), number(5..7), number(8..10));
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    };
    year >= 1 && (1..=days).contains(&day)
}

/// A signing key with its name. Its text (`PRIVATE+KEY+<name>+<id>+<base64>`) is written to a file and never printed.
pub struct NoteSigner {
    name: String,
    key: SigningKey,
}

impl NoteSigner {
    /// A new key from the system's randomness.
    pub fn generate(name: &str) -> KResult<Self> {
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).map_err(|e| bad("key", format!("no randomness from the system: {e}")))?;
        Ok(Self { name: key_name(name)?.to_string(), key: SigningKey::from_bytes(&seed) })
    }

    /// The text of a signing key file.
    pub fn parse(text: &str) -> KResult<Self> {
        let parts: Vec<&str> = text.trim_end_matches(['\n', '\r']).splitn(5, '+').collect();
        let [priv_, key, name, id, data] = parts[..] else { return Err(bad("signing_key", "expected PRIVATE+KEY+<name>+<id>+<base64>")) };
        let bytes = unbase64(data).filter(|b| priv_ == "PRIVATE" && key == "KEY" && b.len() == 33 && b[0] == ED25519);
        let bytes = bytes.ok_or_else(|| bad("signing_key", "not an Ed25519 signing key of signed-note"))?;
        let signer = Self { name: key_name(name)?.to_string(), key: SigningKey::from_bytes(bytes[1..].try_into().expect("32 bytes")) };
        if parse_key_id(id) != Some(signer.id()) {
            return Err(bad("signing_key", "the key id does not match the key"));
        }
        Ok(signer)
    }

    pub fn text(&self) -> String {
        let mut data = vec![ED25519];
        data.extend_from_slice(self.key.as_bytes());
        format!("PRIVATE+KEY+{}+{:08x}+{}", self.name, self.id(), base64(&data))
    }

    fn id(&self) -> u32 {
        key_id(&self.name, self.key.verifying_key().as_bytes())
    }

    /// The verifier key of this signer, to give to whoever checks.
    pub fn verifier(&self) -> NoteVerifier {
        NoteVerifier { name: self.name.clone(), id: self.id(), key: self.key.verifying_key() }
    }

    /// A signed note: the body (each line ending in a line end), a blank line and this key's signature line.
    pub fn sign(&self, body: &str) -> KResult<String> {
        if body.is_empty() || !body.ends_with('\n') || body.contains("\n\n") || has_control(body) {
            return Err(bad("body", "a note body is non-empty lines without control characters, each ending in a line end"));
        }
        let mut sig = self.id().to_be_bytes().to_vec();
        sig.extend_from_slice(&self.key.sign(body.as_bytes()).to_bytes());
        Ok(format!("{body}\n{SIGNATURE_START}{} {}\n", self.name, base64(&sig)))
    }
}

/// A verifier key of `signed-note`: `<name>+<id>+<base64(0x01, public key)>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteVerifier {
    pub name: String,
    pub id: u32,
    key: VerifyingKey,
}

impl NoteVerifier {
    pub fn parse(text: &str) -> KResult<Self> {
        // a key read from a file may end with its line end; nothing else is taken off (the reference refuses a space before the key)
        let parts: Vec<&str> = text.trim_end_matches(['\n', '\r']).splitn(3, '+').collect();
        let [name, id, data] = parts[..] else { return Err(bad("verifier_key", "expected <name>+<id>+<base64>")) };
        let bytes = unbase64(data).filter(|b| b.len() == 33 && b[0] == ED25519).ok_or_else(|| bad("verifier_key", "not an Ed25519 verifier key"))?;
        let key = VerifyingKey::from_bytes(bytes[1..].try_into().expect("32 bytes")).map_err(|_| bad("verifier_key", "not a valid Ed25519 public key"))?;
        // a key of small order verifies a forged signature of any text, so whoever names it could deny every signature it holds
        if key.is_weak() {
            return Err(bad("verifier_key", "a weak Ed25519 public key (of small order): it would verify forged signatures"));
        }
        let v = Self { name: key_name(name)?.to_string(), id: key_id(name, key.as_bytes()), key };
        if parse_key_id(id) != Some(v.id) {
            return Err(bad("verifier_key", "the key id does not match the key"));
        }
        Ok(v)
    }

    pub fn text(&self) -> String {
        let mut data = vec![ED25519];
        data.extend_from_slice(self.key.as_bytes());
        format!("{}+{:08x}+{}", self.name, self.id, base64(&data))
    }
}

/// A note opened: its body and, for each signature line, the key name and id it names.
#[derive(Debug)]
pub struct OpenedNote {
    pub body: String,
    pub signatures: Vec<(String, u32, Vec<u8>)>,
}

/// The parts of a signed note: the body up to the blank line, then signature lines `— <name> <base64(id, signature)>`. A note is
/// malformed, as the reference implementation of `signed-note` finds it (golang.org/x/mod/sumdb/note, `Open`), when any of its
/// signature lines is: a name that is empty or holds a space or `+`, base64 that does not decode or holds under five bytes, or
/// more than 100 lines. A line of a key the checker does not know counts too, whatever key signed the note.
pub fn open_note(note: &str) -> KResult<OpenedNote> {
    if has_control(note) {
        return Err(bad("checkpoint", "a signed note holds no control character but the line end"));
    }
    let at = note.rfind("\n\n").ok_or_else(|| bad("checkpoint", "a signed note has a blank line before its signatures"))?;
    let (body, rest) = (&note[..=at], &note[at + 2..]);
    if !rest.ends_with('\n') || rest.len() < 2 {
        return Err(bad("checkpoint", "a signed note ends with its signature lines"));
    }
    let lines: Vec<&str> = rest[..rest.len() - 1].split('\n').collect();
    if lines.len() > MAX_SIGNATURES {
        return Err(bad("checkpoint", format!("a signed note has at most {MAX_SIGNATURES} signature lines")));
    }
    let mut signatures = Vec::new();
    for line in lines {
        let line = line.strip_prefix(SIGNATURE_START).ok_or_else(|| bad("checkpoint", "a signature line begins with an em dash and a space"))?;
        let (name, data) = line.split_once(' ').ok_or_else(|| bad("checkpoint", "a signature line names its key and its signature"))?;
        if name.is_empty() || name.contains('+') || name.chars().any(char::is_whitespace) {
            return Err(bad("checkpoint", "a signature line names its key: not empty, no space and no '+'"));
        }
        let bytes = unbase64(data).filter(|b| b.len() > 4).ok_or_else(|| bad("checkpoint", "a signature is base64 of a key id and a signature"))?;
        signatures.push((name.to_string(), u32::from_be_bytes(bytes[..4].try_into().expect("4 bytes")), bytes[4..].to_vec()));
    }
    Ok(OpenedNote { body: body.to_string(), signatures })
}

/// The keys among `known` that signed the note, as the reference implementation of `signed-note` opens a note (`Open`): a line of a
/// key not known is passed over, the first line of a known key decides and its repeats are passed over, and a known key whose
/// signature does not verify refuses the whole note. The check of a signature is strict (`verify_strict`: no weak key, no
/// signature point of small order), where the reference takes a signature made for a weak key.
///
/// The same key known twice (from a trusted keys file and from the checker, say) is one key; two different keys known under one name
/// and id are an ambiguous list, and a note signed under that name and id is refused, as the reference refuses such a list (Codex's
/// review of 30efb85b).
pub fn verified_by<'a>(note: &OpenedNote, known: &[&'a NoteVerifier]) -> KResult<Vec<&'a NoteVerifier>> {
    let mut seen = std::collections::BTreeSet::new();
    let mut signed = Vec::new();
    for (name, id, sig) in &note.signatures {
        let mut matching = known.iter().filter(|k| k.name == *name && k.id == *id);
        let Some(key) = matching.next() else { continue };
        if matching.any(|other| other.key != key.key) {
            return Err(bad("checkpoint", format!("two different known keys are named {name} with the id {id:08x}: the note cannot say which signed")));
        }
        if !seen.insert((name.as_str(), *id)) {
            continue;
        }
        if !Signature::from_slice(sig).is_ok_and(|s| key.key.verify_strict(note.body.as_bytes(), &s).is_ok()) {
            return Err(bad("checkpoint", format!("the signature of the known key {name} does not verify: the note is refused")));
        }
        signed.push(*key);
    }
    Ok(signed)
}

impl NoteVerifier {
    /// Whether this key signed the note's body, by `verified_by` with this key the only one known.
    pub fn signed(&self, note: &OpenedNote) -> bool {
        verified_by(note, &[self]).is_ok_and(|keys| !keys.is_empty())
    }
}

/// The body of a `tlog-checkpoint` for the frames `0..size` of a journal (SPEC_V02_STEP4 section 1, option A): its origin, the
/// number of frames, and the RFC 6962 root over their hashes.
pub fn checkpoint_body(origin: &str, frames: &[Hash]) -> String {
    format!("{origin}\n{}\n{}\n", frames.len(), base64(&super::trees::log_root(frames)))
}

/// The origin of a run's checkpoints.
pub fn origin(run_id: &str) -> String {
    format!("yuce/{run_id}")
}

/// A checkpoint's body read back: origin, size, root.
pub fn parse_checkpoint(body: &str) -> KResult<(String, usize, Hash)> {
    let lines: Vec<&str> = body.strip_suffix('\n').unwrap_or(body).split('\n').collect();
    let [origin, size, root] = lines[..] else { return Err(bad("checkpoint", "a checkpoint body here is three lines: origin, size, root")) };
    let size = size.parse::<usize>().ok().filter(|n| *n > 0 && *size == n.to_string()).ok_or_else(|| bad("checkpoint", "the size is a decimal number"))?;
    let root = unbase64(root).filter(|b| b.len() == 32).ok_or_else(|| bad("checkpoint", "the root is base64 of 32 bytes"))?;
    Ok((origin.to_string(), size, root.try_into().expect("32 bytes")))
}

/// Whether a checkpoint names a prefix of the `/3` journal at `path` that ends with a seal of the kernel: its size is a number of
/// frames of the journal, its root the log root over them, its last frame a seal frame and its origin the journal's run.
pub fn check_against_journal(path: &Path, origin_line: &str, size: usize, root: &Hash) -> KResult<()> {
    check_against_scan(&AuditJournal::read(path)?, origin_line, size, root)
}

/// `check_against_journal` over one read of the journal already made.
pub(crate) fn check_against_scan(scan: &super::persistence::JournalScan, origin_line: &str, size: usize, root: &Hash) -> KResult<()> {
    let refuse = |m: &str| Err(KernelError::new(Code::BadField, m.to_string()).field("checkpoint"));
    if scan.payloads.len() < size {
        return refuse("the checkpoint names more frames than the journal holds");
    }
    if super::trees::log_root(&scan.heads[..size]) != *root {
        return refuse("the checkpoint's root is not the log root of this journal's first frames");
    }
    let last = scan.payloads.get(size - 1);
    if size < 2 || last["actor"] != "kernel" || last["command"]["kind"] != "seal" || last["outcome"]["kind"] != "value" {
        return refuse("the checkpoint's last frame is not a seal of the kernel");
    }
    if origin_line != origin(scan.payloads.get(0)["run_id"].as_str().unwrap_or_default()) {
        return refuse("the checkpoint's origin is not this journal's run");
    }
    Ok(())
}

/// One line of a trusted keys file (SPEC_V02_STEP4 section 4): a verifier key, its role, the days it is valid and the day it was
/// revoked, as `YYYY-MM-DD`.
#[derive(Clone, Debug)]
pub struct TrustedKey {
    pub verifier: NoteVerifier,
    pub role: String,
    pub valid_after: Option<String>,
    pub valid_before: Option<String>,
    pub revoked: Option<String>,
}

fn day(v: &str) -> KResult<String> {
    calendar_day(v).then(|| v.to_string()).ok_or_else(|| bad("trusted_keys", format!("a day is a calendar day YYYY-MM-DD, not {v:?}")))
}

/// The lines of a trusted keys file: `<verifier key> role=<role> [valid-after=..] [valid-before=..] [revoked=..]`; blank lines and
/// lines beginning with `#` are skipped.
pub fn parse_trusted_keys(text: &str) -> KResult<Vec<TrustedKey>> {
    let mut out = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let mut parts = line.split_whitespace();
        let verifier = NoteVerifier::parse(parts.next().unwrap_or_default())?;
        let mut key = TrustedKey { verifier, role: String::new(), valid_after: None, valid_before: None, revoked: None };
        for attr in parts {
            match attr.split_once('=') {
                Some(("role", v)) if !v.is_empty() => key.role = v.to_string(),
                Some(("valid-after", v)) => key.valid_after = Some(day(v)?),
                Some(("valid-before", v)) => key.valid_before = Some(day(v)?),
                Some(("revoked", v)) => key.revoked = Some(day(v)?),
                _ => return Err(bad("trusted_keys", format!("unknown attribute {attr:?}"))),
            }
        }
        if key.role.is_empty() {
            return Err(bad("trusted_keys", "every trusted key names its role"));
        }
        out.push(key);
    }
    Ok(out)
}

/// What a signed checkpoint's signature is worth (SPEC_V02_STEP4 section 5), and whether the check refuses it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureVerdict {
    pub status: &'static str,
    pub key: Option<String>,
    pub refused: bool,
    pub time: &'static str,
}

/// The verdict on a note's signatures: a trusted key that signed it, its dates against the day the checkpoint was anchored when the
/// checker gives one; else an untrusted verifier key the checker gave (`not pinned`); else no signature of a known key.
pub fn signature_verdict(note: &OpenedNote, trusted: &[TrustedKey], untrusted: Option<&NoteVerifier>, anchored_at: Option<&str>) -> SignatureVerdict {
    // the dates compare as text, which holds only for days of the calendar (Codex review of 904f1cdb, S4-01)
    if anchored_at.is_some_and(|a| !calendar_day(a)) {
        return SignatureVerdict { status: "the anchored day is not a calendar day YYYY-MM-DD", key: None, refused: true, time: "not pinned" };
    }
    let time = if anchored_at.is_some() { "anchored" } else { "not pinned" };
    // the keys known to the check are the trusted ones and the one the checker gave; a signature of any of them that does not
    // verify refuses the note, as the reference implementation of signed-note does
    let known: Vec<&NoteVerifier> = trusted.iter().map(|k| &k.verifier).chain(untrusted).collect();
    let Ok(verified) = verified_by(note, &known) else {
        return SignatureVerdict { status: "signature not valid", key: None, refused: true, time };
    };
    let signed = |v: &NoteVerifier| verified.contains(&v);
    if let Some(k) = trusted.iter().find(|k| signed(&k.verifier)) {
        let key = Some(k.verifier.text());
        // the days a key is valid hold for a revoked key too (S4-02): before its first day it signed nothing that counts
        let outside = anchored_at.is_some_and(|a| k.valid_after.as_deref().is_some_and(|v| a < v) || k.valid_before.as_deref().is_some_and(|v| a >= v));
        if outside {
            return SignatureVerdict { status: "key not valid on the anchored day", key, refused: true, time };
        }
        if let Some(revoked) = &k.revoked {
            // a key revoked is refused, unless the checker kept the checkpoint from before the revocation (architect, 08.11)
            let before = anchored_at.is_some_and(|a| a < revoked.as_str());
            return SignatureVerdict {
                status: if before { "signature valid, key pinned, signed before its revocation" } else { "key revoked" },
                key,
                refused: !before,
                time,
            };
        }
        return SignatureVerdict { status: "signature valid, key pinned", key, refused: false, time };
    }
    match untrusted {
        Some(v) if signed(v) => SignatureVerdict { status: "signature valid, key not pinned", key: Some(v.text()), refused: false, time },
        Some(_) => SignatureVerdict { status: "signature not valid", key: None, refused: true, time },
        None => SignatureVerdict { status: "no signature of a known key", key: None, refused: true, time },
    }
}

/// A structured failure with a specification failure code (`SPEC_SEAL_CONSISTENCY_AND_WITNESS_v1`, section 5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpecFailure {
    pub code: &'static str,
    pub detail: String,
}

impl SpecFailure {
    pub fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self { code, detail: detail.into() }
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({"code": self.code, "detail": self.detail})
    }
}

/// Whether `text` contains any ASCII control character other than LF (`0x0A`), including DEL (`0x7F`).
pub(crate) fn has_control_strict(text: &str) -> bool {
    text.bytes().any(|b| (b < 0x20 && b != b'\n') || b == 0x7f)
}

/// A witness / signed-note key name per `SPEC_SEAL_CONSISTENCY_AND_WITNESS_v1`, section 4.1:
/// non-empty, no whitespace (including `U+0085` NEL), no `+`, and no ASCII control character (`0x00..0x1F`, `0x7F`).
/// Other Unicode C1 controls (`U+0080..U+0084`, `U+0086..U+009F`) are permitted per `c2sp.org/signed-note`.
fn witness_key_name(name: &str) -> bool {
    !name.is_empty() && !name.contains('+') && !name.chars().any(char::is_whitespace) && !name.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// Whether the 255-bit little-endian `y` coordinate of a compressed Ed25519 public key satisfies
/// `0 <= y < p = 2^255 - 19` (RFC 8032 section 5.1.3 step 2).
/// `p` in little-endian is `[0xed, 0xff, ..., 0xff, 0x7f]`, so `y >= p` iff
/// `(b[31] & 0x7f) == 0x7f && b[1..31] == [0xff; 30] && b[0] >= 0xed`.
fn is_canonical_ed25519_y(public: &[u8; 32]) -> bool {
    !((public[31] & 0x7f) == 0x7f && public[1..31].iter().all(|&b| b == 0xff) && public[0] >= 0xed)
}

/// The 4-byte key id of a C2SP `tlog-cosignature@v1.1.0` Ed25519 witness key (`0x04`):
/// `SHA-256(name || "\n" || 0x04 || public_key)[0..4]`.
pub fn witness_key_id(name: &str, public: &[u8; 32]) -> u32 {
    let mut data = name.as_bytes().to_vec();
    data.push(b'\n');
    data.push(WITNESS_ED25519);
    data.extend_from_slice(public);
    let h = sha256(&data);
    u32::from_be_bytes([h[0], h[1], h[2], h[3]])
}

/// A trusted C2SP `tlog-cosignature@v1.1.0` Ed25519 witness verifier key (`<name>+<id>+<base64(0x04 || pubkey)>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessVerifier {
    pub name: String,
    pub id: u32,
    key: VerifyingKey,
}

impl WitnessVerifier {
    /// Parse a C2SP witness verifier key `<name>+<8-hex-id>+<base64(0x04 || pubkey)>`.
    /// Splits on the first two `'+'` characters only because canonical Base64 may contain `'+'`.
    pub fn parse(text: &str) -> Result<Self, SpecFailure> {
        let trimmed = text.trim_end_matches(['\n', '\r']);
        let parts: Vec<&str> = trimmed.splitn(3, '+').collect();
        let [name, id_str, b64] = parts[..] else {
            return Err(SpecFailure::new("WITNESS_KEY_INVALID", "expected <name>+<id>+<base64>"));
        };
        if !witness_key_name(name) {
            return Err(SpecFailure::new("WITNESS_KEY_INVALID", "invalid witness key name"));
        }
        let Some(parsed_id) = parse_key_id(id_str) else {
            return Err(SpecFailure::new("WITNESS_KEY_INVALID", "witness key id must be 8 hex digits"));
        };
        let bytes = unbase64(b64)
            .filter(|b| b.len() == 33 && b[0] == WITNESS_ED25519)
            .ok_or_else(|| SpecFailure::new("WITNESS_KEY_INVALID", "expected canonical base64 of 0x04 || 32-byte Ed25519 public key"))?;
        let pub_bytes: [u8; 32] = bytes[1..].try_into().expect("32 bytes");
        let v = Self::from_raw(name, &pub_bytes)?;
        if parsed_id != v.id {
            return Err(SpecFailure::new("WITNESS_KEY_INVALID", "witness key id does not match key"));
        }
        Ok(v)
    }

    /// Construct a validated witness verifier from a trusted triple `(name, ed25519, public_key)`.
    pub fn from_raw(name: &str, public: &[u8; 32]) -> Result<Self, SpecFailure> {
        if !witness_key_name(name) {
            return Err(SpecFailure::new("WITNESS_KEY_INVALID", "invalid witness key name"));
        }
        if !is_canonical_ed25519_y(public) {
            return Err(SpecFailure::new("WITNESS_KEY_INVALID", "non-canonical Ed25519 public key coordinate (y >= 2^255 - 19)"));
        }
        let key = VerifyingKey::from_bytes(public).map_err(|_| SpecFailure::new("WITNESS_KEY_INVALID", "not a valid Ed25519 public key"))?;
        if key.is_weak() {
            return Err(SpecFailure::new("WITNESS_KEY_INVALID", "weak Ed25519 public key (small order)"));
        }
        let id = witness_key_id(name, key.as_bytes());
        Ok(Self { name: name.to_string(), id, key })
    }

    pub fn text(&self) -> String {
        let mut data = vec![WITNESS_ED25519];
        data.extend_from_slice(self.key.as_bytes());
        format!("{}+{:08x}+{}", self.name, self.id, base64(&data))
    }

    pub fn public_bytes(&self) -> &[u8; 32] {
        self.key.as_bytes()
    }
}

/// An Ed25519 witness cosigner (`0x04`) for tests and offline verification checks.
pub struct WitnessSigner {
    name: String,
    key: SigningKey,
}

impl WitnessSigner {
    pub fn from_seed(name: &str, seed: &[u8; 32]) -> KResult<Self> {
        if !witness_key_name(name) {
            return Err(bad("name", "invalid witness key name"));
        }
        Ok(Self { name: name.to_string(), key: SigningKey::from_bytes(seed) })
    }

    pub fn verifier(&self) -> WitnessVerifier {
        let key = self.key.verifying_key();
        let id = witness_key_id(&self.name, key.as_bytes());
        WitnessVerifier { name: self.name.clone(), id, key }
    }

    /// One signature line `— <name> <base64(id4 || be64(timestamp) || sig64)>\n`.
    pub fn cosign_line(&self, checkpoint_body: &str, timestamp: u64) -> KResult<String> {
        if checkpoint_body.is_empty() || !checkpoint_body.ends_with('\n') || checkpoint_body.contains("\n\n") || has_control_strict(checkpoint_body) {
            return Err(bad("body", "invalid checkpoint body for cosignature"));
        }
        let msg = format!("cosignature/v1\ntime {timestamp}\n{checkpoint_body}");
        let sig = self.key.sign(msg.as_bytes()).to_bytes();
        let id = witness_key_id(&self.name, self.key.verifying_key().as_bytes());
        let mut payload = Vec::with_capacity(76);
        payload.extend_from_slice(&id.to_be_bytes());
        payload.extend_from_slice(&timestamp.to_be_bytes());
        payload.extend_from_slice(&sig);
        Ok(format!("{SIGNATURE_START}{} {}\n", self.name, base64(&payload)))
    }

    /// A standalone cosigned note: checkpoint body, blank line, and this witness's cosignature line.
    pub fn cosign(&self, checkpoint_body: &str, timestamp: u64) -> KResult<String> {
        Ok(format!("{checkpoint_body}\n{}", self.cosign_line(checkpoint_body, timestamp)?))
    }
}

/// Parse a witness keys file: one C2SP witness verifier key per non-empty, non-comment (`#`) line.
pub fn parse_witness_keys_file(text: &str) -> Result<Vec<String>, SpecFailure> {
    let mut out = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        WitnessVerifier::parse(line)?;
        out.push(line.to_string());
    }
    Ok(out)
}

/// Strict 3-line YuCe checkpoint body parser (`SPEC_SEAL_CONSISTENCY_AND_WITNESS_v1`, section 2.3).
pub fn parse_checkpoint_strict(body: &str) -> Result<(String, usize, Hash), SpecFailure> {
    if body.starts_with('\u{feff}') {
        return Err(SpecFailure::new("CHECKPOINT_FORM", "checkpoint body starts with a UTF-8 BOM"));
    }
    if has_control_strict(body) {
        return Err(SpecFailure::new("CHECKPOINT_FORM", "checkpoint body contains a control character"));
    }
    let Some(stripped) = body.strip_suffix('\n') else {
        return Err(SpecFailure::new("CHECKPOINT_FORM", "checkpoint body must end with LF"));
    };
    let lines: Vec<&str> = stripped.split('\n').collect();
    let [origin, size_str, root_b64] = lines[..] else {
        return Err(SpecFailure::new("CHECKPOINT_FORM", format!("expected exactly 3 checkpoint lines, got {}", lines.len())));
    };
    if !origin.starts_with("yuce/") || origin.len() <= 5 {
        return Err(SpecFailure::new("CHECKPOINT_FORM", "checkpoint origin must be yuce/<non-empty run_id>"));
    }
    if size_str.is_empty() || !size_str.bytes().all(|b| b.is_ascii_digit()) || size_str.starts_with('0') {
        return Err(SpecFailure::new("CHECKPOINT_FORM", "checkpoint tree size must be a decimal integer without leading zeros"));
    }
    let size = size_str
        .parse::<u64>()
        .ok()
        .filter(|&n| (2..(1u64 << 53)).contains(&n))
        .ok_or_else(|| SpecFailure::new("CHECKPOINT_FORM", "checkpoint tree size must be in [2, 2^53 - 1]"))? as usize;
    if root_b64.len() != 44 {
        return Err(SpecFailure::new("CHECKPOINT_FORM", "checkpoint root must be 44 canonical base64 characters"));
    }
    let root = unbase64(root_b64)
        .filter(|b| b.len() == 32)
        .ok_or_else(|| SpecFailure::new("CHECKPOINT_FORM", "checkpoint root is not canonical base64 of 32 bytes"))?;
    Ok((origin.to_string(), size, root.try_into().expect("32 bytes")))
}

/// Strict C2SP `signed-note` opener (`SPEC_SEAL_CONSISTENCY_AND_WITNESS_v1`, section 4.2).
/// Distinguishes `WITNESS_BASE64_NONCANONICAL` from general `NOTE_FORM`.
pub fn open_note_strict(bytes: &[u8]) -> Result<OpenedNote, SpecFailure> {
    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        return Err(SpecFailure::new("NOTE_FORM", "signed note starts with a UTF-8 BOM"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| SpecFailure::new("NOTE_FORM", "signed note is not valid UTF-8"))?;
    if has_control_strict(text) {
        return Err(SpecFailure::new("NOTE_FORM", "signed note contains a control character"));
    }
    let at = text.rfind("\n\n").ok_or_else(|| SpecFailure::new("NOTE_FORM", "signed note lacks a blank line before signatures"))?;
    let (body, rest) = (&text[..=at], &text[at + 2..]);
    if body.is_empty() || body.contains("\n\n") || !rest.ends_with('\n') || rest.len() < 2 {
        return Err(SpecFailure::new("NOTE_FORM", "malformed signed note body or signature block"));
    }
    let lines: Vec<&str> = rest[..rest.len() - 1].split('\n').collect();
    if lines.is_empty() || lines.len() > MAX_SIGNATURES {
        return Err(SpecFailure::new("NOTE_FORM", format!("signed note must have 1..={MAX_SIGNATURES} signature lines")));
    }
    let mut signatures = Vec::with_capacity(lines.len());
    for line in lines {
        let after = line.strip_prefix(SIGNATURE_START).ok_or_else(|| SpecFailure::new("NOTE_FORM", "signature line must begin with em dash and space"))?;
        let (name, data) = after.split_once(' ').ok_or_else(|| SpecFailure::new("NOTE_FORM", "signature line must name key and base64 signature"))?;
        if !witness_key_name(name) {
            return Err(SpecFailure::new("NOTE_FORM", "invalid signature key name"));
        }
        let decoded = unbase64(data).ok_or_else(|| SpecFailure::new("WITNESS_BASE64_NONCANONICAL", "non-canonical or invalid base64 in signature line"))?;
        if decoded.len() < 5 {
            return Err(SpecFailure::new("NOTE_FORM", "signature payload is shorter than 5 bytes"));
        }
        let id = u32::from_be_bytes(decoded[..4].try_into().expect("4 bytes"));
        signatures.push((name.to_string(), id, decoded[4..].to_vec()));
    }
    Ok(OpenedNote { body: body.to_string(), signatures })
}

/// Optional expected checkpoint fields for witness verification.
#[derive(Clone, Debug, Default)]
pub struct CheckpointExpect {
    pub origin: Option<String>,
    pub size: Option<usize>,
    pub root: Option<Hash>,
}

/// Verify witness cosignature(s) per `SPEC_SEAL_CONSISTENCY_AND_WITNESS_v1`, section 4.3, returning a
/// `yuce-witness-report/1` JSON object (section 6.2), or `Err(usage_message)` when invocation parameters are invalid
/// (empty witness list, `quorum < 1`, or `quorum > distinct_trusted_witnesses` — CLI exit code 2).
pub fn verify_witness_cosignatures(
    note_bytes: &[u8],
    witness_vkeys: &[String],
    quorum: usize,
    expect: &CheckpointExpect,
    now: Option<u64>,
    max_skew: u64,
) -> Result<serde_json::Value, String> {
    let mut not_verified = vec!["withdrawal_cascade", "consistency"];
    let timestamp_bound = if now.is_some() {
        "checked"
    } else {
        not_verified.push("witness_timestamp_not_bounded");
        "not_checked"
    };
    let fail_report = |failure: SpecFailure, origin: Option<&str>, size: Option<usize>, root: Option<&Hash>, verified_so_far: &[serde_json::Value]| {
        serde_json::json!({
            "format": "yuce-witness-report/1",
            "verdict": "FAIL",
            "failure": failure.to_json(),
            "origin": origin,
            "tree_size": size,
            "tree_root": root.map(|h| crate::hash::to_hex(h)),
            "quorum": quorum,
            "verified_witnesses": verified_so_far,
            "timestamp_bound": timestamp_bound,
            "not_verified": not_verified,
        })
    };

    // Step 1.1: Usage checks on witness list length and quorum
    if witness_vkeys.is_empty() {
        return Err("at least one trusted witness key is required".to_string());
    }
    if quorum == 0 || quorum > witness_vkeys.len() {
        return Err(format!("--quorum ({quorum}) must be in 1..={}", witness_vkeys.len()));
    }
    // Step 1.2: Validate EVERY witness key first (WITNESS_KEY_INVALID) before checking collisions
    let mut parsed = Vec::with_capacity(witness_vkeys.len());
    for vk in witness_vkeys {
        match WitnessVerifier::parse(vk) {
            Ok(w) => parsed.push(w),
            Err(e) => return Ok(fail_report(e, None, None, None, &[])),
        }
    }
    // Step 1.3: Check for (name, key_id) collisions among distinct keys (WITNESS_KEY_AMBIGUOUS)
    let mut trusted: std::collections::BTreeMap<(String, u32), WitnessVerifier> = std::collections::BTreeMap::new();
    for w in parsed {
        let k = (w.name.clone(), w.id);
        if let Some(existing) = trusted.get(&k) {
            if existing.key != w.key {
                return Ok(fail_report(
                    SpecFailure::new("WITNESS_KEY_AMBIGUOUS", format!("two different witness keys share ({}, {:08x})", w.name, w.id)),
                    None,
                    None,
                    None,
                    &[],
                ));
            }
        } else {
            trusted.insert(k, w);
        }
    }
    // Step 1.4: Usage check after deduplicating identical witness keys
    if quorum > trusted.len() {
        return Err(format!("--quorum ({quorum}) exceeds distinct trusted witnesses ({})", trusted.len()));
    }

    // Step 2: Open signed-note
    let opened = match open_note_strict(note_bytes) {
        Ok(n) => n,
        Err(e) => return Ok(fail_report(e, None, None, None, &[])),
    };

    // Step 3: Parse checkpoint body
    let (origin, size, root) = match parse_checkpoint_strict(&opened.body) {
        Ok(cp) => cp,
        Err(e) => return Ok(fail_report(e, None, None, None, &[])),
    };

    // Step 4: Check expected fields
    if let Some(want) = &expect.origin {
        if &origin != want {
            return Ok(fail_report(
                SpecFailure::new("CHECKPOINT_ORIGIN_MISMATCH", format!("checkpoint origin {origin:?} != expected {want:?}")),
                Some(&origin),
                Some(size),
                Some(&root),
                &[],
            ));
        }
    }
    if let Some(want) = expect.size {
        if size != want {
            return Ok(fail_report(
                SpecFailure::new("CHECKPOINT_SIZE_MISMATCH", format!("checkpoint tree_size {size} != expected {want}")),
                Some(&origin),
                Some(size),
                Some(&root),
                &[],
            ));
        }
    }
    if let Some(want) = &expect.root {
        if &root != want {
            return Ok(fail_report(
                SpecFailure::new("CHECKPOINT_ROOT_MISMATCH", "checkpoint tree_root differs from expected root"),
                Some(&origin),
                Some(size),
                Some(&root),
                &[],
            ));
        }
    }

    // Step 5: Verify matching witness lines
    let mut seen: std::collections::BTreeSet<(String, u32)> = std::collections::BTreeSet::new();
    let mut verified = Vec::new();
    for (sig_name, sig_id, payload) in &opened.signatures {
        let key_ref = (sig_name.clone(), *sig_id);
        let Some(wit) = trusted.get(&key_ref) else { continue };
        if !seen.insert(key_ref) {
            continue;
        }
        if payload.len() != 72 {
            return Ok(fail_report(
                SpecFailure::new("WITNESS_SIGNATURE_INVALID", format!("expected 72-byte witness payload, got {}", payload.len())),
                Some(&origin),
                Some(size),
                Some(&root),
                &verified,
            ));
        }
        let ts = u64::from_be_bytes(payload[0..8].try_into().expect("8 bytes"));
        let sig_bytes: [u8; 64] = payload[8..72].try_into().expect("64 bytes");
        let r_bytes: [u8; 32] = sig_bytes[0..32].try_into().expect("32 bytes");
        if !is_canonical_ed25519_y(&r_bytes) {
            return Ok(fail_report(
                SpecFailure::new(
                    "WITNESS_SIGNATURE_INVALID",
                    format!("witness signature from {} has non-canonical Ed25519 R coordinate (y >= 2^255 - 19)", wit.name),
                ),
                Some(&origin),
                Some(size),
                Some(&root),
                &verified,
            ));
        }
        let sig = Signature::from_bytes(&sig_bytes);
        let msg = format!("cosignature/v1\ntime {ts}\n{}", opened.body);
        if wit.key.verify_strict(msg.as_bytes(), &sig).is_err() {
            return Ok(fail_report(
                SpecFailure::new("WITNESS_SIGNATURE_INVALID", format!("witness signature from {} failed strict Ed25519 verification", wit.name)),
                Some(&origin),
                Some(size),
                Some(&root),
                &verified,
            ));
        }
        if ts >= (1u64 << 53) {
            return Ok(fail_report(
                SpecFailure::new("WITNESS_TIMESTAMP_FUTURE", format!("witness timestamp {ts} is >= 2^53")),
                Some(&origin),
                Some(size),
                Some(&root),
                &verified,
            ));
        }
        if let Some(now_ts) = now {
            let limit = now_ts.saturating_add(max_skew);
            if ts > limit {
                return Ok(fail_report(
                    SpecFailure::new("WITNESS_TIMESTAMP_FUTURE", format!("witness timestamp {ts} exceeds now + max_skew ({limit})")),
                    Some(&origin),
                    Some(size),
                    Some(&root),
                    &verified,
                ));
            }
        }
        verified.push(serde_json::json!({
            "name": wit.name,
            "key_id": format!("{:08x}", wit.id),
            "timestamp": ts,
        }));
    }

    // Step 6: Quorum
    if verified.len() < quorum {
        return Ok(fail_report(
            SpecFailure::new("WITNESS_SIGNATURE_MISSING", format!("verified {} witness(es), quorum requires {quorum}", verified.len())),
            Some(&origin),
            Some(size),
            Some(&root),
            &verified,
        ));
    }

    Ok(serde_json::json!({
        "format": "yuce-witness-report/1",
        "verdict": "PASS",
        "failure": null,
        "origin": origin,
        "tree_size": size,
        "tree_root": crate::hash::to_hex(&root),
        "quorum": quorum,
        "verified_witnesses": verified,
        "timestamp_bound": timestamp_bound,
        "not_verified": not_verified,
    }))
}

#[cfg(test)]
#[path = "sign_tests.rs"]
mod tests;
