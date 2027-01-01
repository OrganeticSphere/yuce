//! `sbgk` — command line front end of the SBGK-P0 kernel and its measurement harness.
//!
//! Every command prints one JSON document on stdout so that the Python benchmark driver can
//! consume it without scraping.

use sbgk_core::cdc::CdcParams;
use sbgk_core::container::*;
use sbgk_core::hash::{sha256, to_hex};
use sbgk_core::node::*;
use sbgk_core::*;
use serde_json::{json, Value};
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, Write};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

#[path = "audit_consistency.rs"]
mod audit_consistency;
#[path = "audit_cut.rs"]
mod audit_cut;
#[path = "audit_index.rs"]
mod audit_index;
#[path = "audit_mcp.rs"]
mod audit_mcp;
#[path = "audit_prov.rs"]
mod audit_prov;
#[path = "audit_record_read.rs"]
mod audit_record_read;
#[path = "audit_snapshot.rs"]
mod audit_snapshot;
#[path = "audit_stream.rs"]
mod audit_stream;
#[path = "audit_watch.rs"]
mod audit_watch;
#[path = "bridge.rs"]
mod bridge;
mod docs_input;
#[path = "mcp.rs"] // explicit: `src/bin/yuce.rs` loads this file as a module
mod mcp;
#[path = "one_command.rs"]
mod one_command;
mod submission;

// ------------------------------------------------------------------ allocation accounting

struct Counting;
static CUR: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = System.alloc(l);
        if !p.is_null() {
            let c = CUR.fetch_add(l.size(), Ordering::Relaxed) + l.size();
            PEAK.fetch_max(c, Ordering::Relaxed);
        }
        p
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        System.dealloc(p, l);
        CUR.fetch_sub(l.size(), Ordering::Relaxed);
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        let q = System.realloc(p, l, new);
        if !q.is_null() {
            if new >= l.size() {
                let c = CUR.fetch_add(new - l.size(), Ordering::Relaxed) + (new - l.size());
                PEAK.fetch_max(c, Ordering::Relaxed);
            } else {
                CUR.fetch_sub(l.size() - new, Ordering::Relaxed);
            }
        }
        q
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

// ------------------------------------------------------------------ argument parsing

const SWITCHES: &[&str] = &[
    "at-end",
    "timings",
    "oracle",
    "track-roots",
    "continue-on-error",
    "pretty",
    "ids-only",
    "exhaustive",
    "allow-remote",
    "allow-shutdown",
    "own-refs",
    "dynamic-roles",
    "circles",
    "ontology-revisions",
    "ontology-review",
    "unattested-at-end",
    "unit-is-task",
    "reading-only",
    "term-hygiene",
    "ring-rotate",
    "link-both-sides",
    "stale-suspect",
    "withdrawn-anchor",
    "evolution-cards",
    "temporal-summary",
    "summary-companions",
    "concept-functions",
    "self-contained",
    "require-uncited",
    "with-status",
    "rebuild",
    "check",
    "empty-start",
    "exclude-on-failure",
    "include-withdrawn-text",
    "excerpt-all-tools",
    "external-excerpt-bytes",
    "recover-unclean",
    "no-recover-unclean",
];

/// The flags each command reads. `parse_args` takes any `--name value`, so a typo such as `--expct` or `--allow-tool` would
/// otherwise switch a check or a limit off in silence; a flag outside its command's list is refused before the command runs.
/// `known_flags_cover_every_flag_the_code_reads` below keeps this table and the code together.
const CDC_FLAGS: &[&str] = &["cdc-mode", "cdc-min", "cdc-avg", "cdc-max"];
const SESSION_FLAGS: &[&str] = &["base", "docs", "ontology"];
const AUDIT_SERVE_FLAGS: &[&str] = &[
    "agent-attempts",
    "agent-timeout-ms",
    "allow-remote",
    "answer-timeout-ms",
    "auto-rereads",
    "backpressure-per-task",
    "backpressure-records",
    "backpressure-stall-ms",
    "base-ontology",
    "build-backlog",
    "build-scope",
    "builder-max-candidates",
    "builder-max-links",
    "builder-max-neighbors",
    "builder-max-ops",
    "builder-max-records",
    "builder-requests",
    "candidate-match",
    "change-summary-documents",
    "circles",
    "circles-refiner",
    "concept-functions",
    "corpus-description",
    "docs",
    "dynamic-roles",
    "empty-start",
    "evolution-cards",
    "evolution-document-order",
    "evolution-pairing",
    "evolution-pairs-per-card",
    "evolution-pairs-per-concept",
    "evolution-pairs-per-function",
    "exclude-on-failure",
    "gap-pass",
    "gap-profile",
    "gap-units",
    "known-concepts",
    "link-both-sides",
    "listen",
    "manifest",
    "max-connections",
    "max-lines",
    "max-message-bytes",
    "ontology-catchall-mappings",
    "ontology-catchall-reports",
    "ontology-review",
    "ontology-revisions",
    "ontology-unmapped-circles",
    "own-refs",
    "profile",
    "questions",
    "reading-only",
    "refine-budget-ms",
    "repo",
    "ring-rotate",
    "rules",
    "run-id",
    "section-bytes",
    "select",
    "settings",
    "scribe-pubkey",
    "tape-dir",
    "external-excerpt-bytes",
    "signing-key",
    "stale-suspect",
    "subjects",
    "summary-companions",
    "summary-records",
    "temporal-summary",
    "term-hygiene",
    "term-max-words",
    "ttl-ms",
    "unattested-at-end",
    "unit-is-task",
    "version-lineage",
    "wal",
    "wave-sections",
    "withdrawn-anchor",
    "zones",
];

/// How many arguments without a flag name a command takes. A flag written with one dash, or with a dash a document turned into a
/// long one, parses as such an argument: it must not be dropped in silence any more than a mistyped flag.
fn positional_args(cmd: &str) -> usize {
    match cmd {
        "diff" => 2,
        "update-doc" | "root" | "view" | "dump-nodes" | "dump-claims" | "node-table" | "timetravel" | "timetravel-all" | "cone" | "verify" | "tamper"
        | "audit-read" | "audit-stream" | "audit-cut" => 1,
        _ => 0,
    }
}

fn known_flags(cmd: &str) -> Option<Vec<&'static str>> {
    let own: &[&str] = match cmd {
        "apply" => &["continue-on-error", "oracle", "out", "pretty", "stream", "timings", "track-roots"],
        "serve" => &["ack", "targets", "wal-path"],
        "mcp-serve" => &["allow-remote", "listen", "max-connections", "max-message-bytes", "targets", "token", "wal-path"],
        "mcp-bridge" => &[
            "agent-id",
            "allow-shutdown",
            "allow-tools",
            "connect",
            "connect-timeout-ms",
            "tier",
            "token",
            "gate-cmd",
            "gate-tools",
            "gate-timeout-ms",
            "anchor-every",
            "excerpt-tools",
            "excerpt-all-tools",
            "recover-unclean",
            "no-recover-unclean",
            "tape-dir",
            "run-id",
            "scribe-token",
            "scribe-key",
            "audit-connect",
        ],
        "tape-scrub" => &["tape-dir", "tape", "seq", "payload-sha256", "wal", "require-uncited"],
        "mcp" => &["about", "ask", "docs", "max-result-chars", "owner-tools", "questions", "run-id", "select", "wal"],
        "audit-snapshot" => audit_snapshot::FLAGS,
        "bundle" => &["wal", "tape-dir", "out"],
        "audit-serve" => AUDIT_SERVE_FLAGS,
        "audit-verify" => &["anchored-at", "at-end", "checkpoint", "expect", "key", "trusted-keys", "wal"],
        "keygen" => &["name", "out"],
        "audit-sign" => &["out", "signing-key", "wal"],
        "audit-proof" => &["recipient", "signing-key", "proof-mode", "checkpoint", "out", "record", "seal", "self-contained", "tape-dir", "wal", "with-status"],
        "audit-proof-verify" => &["recipient", "record", "anchored-at", "expect-seal", "key", "proof", "trusted-keys"],
        "audit-consistency" => &["from-seal", "out", "to-seal", "wal"],
        "audit-consistency-verify" => &["first-checkpoint", "proof", "second-checkpoint", "wal"],
        "audit-checkpoint" => &["out", "seal", "signing-key", "wal"],
        "audit-witness-verify" => {
            &["checkpoint", "expect-origin", "expect-root", "expect-size", "max-skew", "now", "quorum", "seal", "wal", "witness-key", "witness-keys"]
        }
        "audit-index" => &["check", "db", "rebuild", "wal"],
        "audit-prov" => &["out", "upto", "wal"],
        "audit-cut" => &["at", "bundle", "out", "previous-cut", "records", "seal", "wal"],
        "audit-observation" => &["bundle", "cut", "docs", "out", "seal", "wal"],
        "audit-watch" | "watch" => &["docs", "every-ms", "listen", "note", "wal"],
        "audit-read" => &[
            "actor",
            "submission-id",
            "doc-id",
            "end",
            "epoch",
            "expect-run-id",
            "expect-wal-head",
            "from",
            "include-withdrawn-text",
            "key",
            "limit",
            "pretty",
            "record",
            "required",
            "since",
            "start",
            "to",
            "unit-status",
            "wal",
        ],
        "audit-stream" => &[
            "actor",
            "submission-id",
            "base-ontology",
            "doc-id",
            "exact-quote",
            "file",
            "lines",
            "manifest",
            "pretty",
            "quote-at",
            "raw-context",
            "reason-source-id",
            "record",
            "records",
            "rules",
            "run-id",
            "sources",
            "steps",
            "sync",
            "tape-dir",
            "tape-proof",
            "task",
            "wal",
        ],
        "update-doc" => &["doc-id", "file", "out", "pretty"],
        "root" | "dump-claims" | "verify" => &["pretty"],
        "dump-nodes" => &["ids-only", "pretty"],
        "node-table" => &["out", "pretty"],
        "diff" => &["reps", "pretty"],
        "timetravel" => &["offset", "reps", "seq", "pretty"],
        "timetravel-all" => &["roots", "pretty"],
        "cone" => &["entity", "full-out", "out", "reps", "pretty"],
        "tamper" => &["exhaustive", "region", "seed", "trials", "pretty"],
        "emit-batch-directives" => &["k", "round", "seats", "state", "targets", "pretty"],
        "emit-directive" => &["k", "round", "seat", "seats", "state", "targets", "pretty"],
        "frontier" => &["state", "targets", "pretty"],
        "view" => &[],
        _ => return None,
    };
    let session: &[&[&str]] = if matches!(cmd, "apply" | "serve" | "mcp-serve") { &[SESSION_FLAGS, CDC_FLAGS] } else { &[] };
    Some(own.iter().chain(session.iter().flat_map(|s| s.iter())).copied().collect())
}

#[derive(Clone)]
struct Args {
    pos: Vec<String>,
    kv: HashMap<String, String>,
    sw: HashSet<String>,
    /// Value flags repeated on the command line (in encounter order), so strict commands can fail closed instead of silently overwriting.
    duplicates: Vec<String>,
    /// Every --target value, in order, for audit-snapshot.
    targets: Vec<String>,
    /// The flags a settings file gave (`--settings`): those that start a run are not given again to a run resumed from the same file.
    from_settings: HashSet<String>,
}

fn try_parse_args(raw: Vec<String>) -> Result<Args, String> {
    let mut a = Args { pos: Vec::new(), kv: HashMap::new(), sw: HashSet::new(), duplicates: Vec::new(), targets: Vec::new(), from_settings: HashSet::new() };
    let mut i = 0;
    while i < raw.len() {
        if let Some(rest) = raw[i].strip_prefix("--") {
            if let Some((name, val)) = rest.split_once('=') {
                if name.is_empty() {
                    return Err(format!("empty flag name in '--{rest}'"));
                }
                if SWITCHES.contains(&name) {
                    return Err(format!("--{name} is a switch and takes no value (got --{name}={val})"));
                }
                a.insert_value(name, val.to_owned());
            } else if SWITCHES.contains(&rest) {
                a.sw.insert(rest.to_string());
            } else {
                i += 1;
                let v = raw.get(i).cloned().ok_or_else(|| format!("--{rest} needs a value"))?;
                // a switch this build does not know would take the next flag as its value and drop both in silence
                if v.starts_with("--") {
                    return Err(format!("--{rest} needs a value, not the flag {v}: is --{rest} a switch this build does not know?"));
                }
                a.insert_value(rest, v);
            }
        } else {
            a.pos.push(raw[i].clone());
        }
        i += 1;
    }
    Ok(a)
}

fn parse_args(raw: Vec<String>) -> Args {
    try_parse_args(raw).unwrap_or_else(|msg| fail(&msg))
}

impl Args {
    fn insert_value(&mut self, key: &str, value: String) {
        if key == "target" {
            self.targets.push(value.clone());
        }
        if self.kv.insert(key.to_owned(), value).is_some() {
            self.duplicates.push(key.to_owned());
        }
    }

    fn get(&self, k: &str) -> Option<&str> {
        self.kv.get(k).map(|s| s.as_str())
    }

    fn req(&self, k: &str) -> String {
        self.get(k).unwrap_or_else(|| fail(&format!("missing --{k}"))).to_string()
    }

    fn num<T: std::str::FromStr>(&self, k: &str, default: T) -> T {
        match self.get(k) {
            None => default,
            Some(s) => s.parse().unwrap_or_else(|_| fail(&format!("--{k}: bad number '{s}'"))),
        }
    }

    fn pos(&self, i: usize, what: &str) -> String {
        self.pos.get(i).cloned().unwrap_or_else(|| fail(&format!("missing {what}")))
    }

    fn sw(&self, k: &str) -> bool {
        self.sw.contains(k)
    }
}

/// The format of a settings file (SPEC_V02_STEP6_7 section 7).
const SETTINGS_FORMAT: &str = "yuce-settings/1";

/// The flags of `audit-serve` that name a file or a folder: in a settings file, a relative one is taken from the file's folder.
const SETTINGS_PATHS: &[&str] = &[
    "base-ontology",
    "change-summary-documents",
    "docs",
    "evolution-document-order",
    "gap-profile",
    "manifest",
    "questions",
    "repo",
    "select",
    "signing-key",
    "subjects",
    "version-lineage",
    "wal",
    "zones",
];

/// `audit-serve --settings <file>` (SPEC_V02_STEP6_7 section 7): one JSON object `{"format": "yuce-settings/1", <flag>: <value>,
/// ...}` in place of the flags of `audit-serve`. A value is text or a whole number, a switch `true`; a relative path is taken from
/// the file's folder; a flag of the file given again on the command line is refused, so the run has one source. The settings of the
/// run, and so `settings_hash` in its genesis, are what the flags make of them: the same as from the same flags given by hand.
fn with_settings(mut a: Args) -> Args {
    let Some(path) = a.kv.remove("settings") else { return a };
    let v: Value = serde_json::from_slice(&read(&path)).unwrap_or_else(|e| fail(&format!("--settings {path}: not JSON: {e}")));
    let object = v.as_object().unwrap_or_else(|| fail(&format!("--settings {path}: a JSON object of the flags of audit-serve")));
    if object.get("format").and_then(Value::as_str) != Some(SETTINGS_FORMAT) {
        fail(&format!("--settings {path}: \"format\" must be \"{SETTINGS_FORMAT}\""));
    }
    let known = known_flags("audit-serve").expect("audit-serve has flags");
    let folder = Path::new(&path).parent().map(Path::to_path_buf).unwrap_or_default();
    for (flag, value) in object.iter().filter(|(k, _)| k.as_str() != "format") {
        if flag == "settings" || !known.contains(&flag.as_str()) {
            fail(&format!("--settings {path}: audit-serve has no flag --{flag}"));
        }
        if a.kv.contains_key(flag) || a.sw.contains(flag) {
            fail(&format!("--settings {path}: --{flag} is in the file and on the command line: give it once"));
        }
        if SWITCHES.contains(&flag.as_str()) {
            if *value != Value::Bool(true) {
                fail(&format!("--settings {path}: the switch \"{flag}\" is true, or left out"));
            }
            a.sw.insert(flag.clone());
            a.from_settings.insert(flag.clone());
            continue;
        }
        let text = match value {
            Value::String(s) if !s.is_empty() => s.clone(),
            Value::Number(n) if n.is_u64() => n.to_string(),
            _ => fail(&format!("--settings {path}: \"{flag}\" is text or a whole number")),
        };
        let text = if SETTINGS_PATHS.contains(&flag.as_str()) && Path::new(&text).is_relative() { folder.join(&text).display().to_string() } else { text };
        a.kv.insert(flag.clone(), text);
        a.from_settings.insert(flag.clone());
    }
    a
}

fn fail(msg: &str) -> ! {
    audit_mcp::drop_new_journal();
    eprintln!("{}", json!({"status": "fatal", "message": msg}));
    std::process::exit(2);
}

fn read(path: &str) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|e| fail(&format!("cannot read {path}: {e}")))
}

fn read_text(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| fail(&format!("cannot read {path}: {e}")))
}

fn write(path: &str, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap_or_else(|e| fail(&format!("cannot write {path}: {e}")))
}

fn cdc_from(a: &Args) -> CdcParams {
    let d = CdcParams::default();
    let mode = match a.get("cdc-mode") {
        None => d.mode,
        Some(m) => sbgk_core::cdc::CdcMode::parse(m).unwrap_or_else(|| fail("--cdc-mode must be fastcdc or localmax")),
    };
    CdcParams { mode, min: a.num("cdc-min", d.min), avg: a.num("cdc-avg", d.avg), max: a.num("cdc-max", d.max) }
}

fn load_session(a: &Args) -> Session {
    if let Some(base) = a.get("base") {
        return open_session(&read(base)).unwrap_or_else(|e| fail(&format!("base container rejected: {e}")));
    }
    let onto = Ontology::from_json_str(&read_text(&a.req("ontology"))).unwrap_or_else(|e| fail(&e.to_string()));
    let mut s = Session::new(onto, cdc_from(a));
    if let Some(dir) = a.get("docs") {
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .unwrap_or_else(|e| fail(&format!("cannot list {dir}: {e}")))
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        files.sort();
        for p in files {
            let id = p.file_stem().and_then(|x| x.to_str()).unwrap_or("doc").to_string();
            if id.len() > sbgk_core::session::MAX_STR {
                fail(&format!("document name too long: {id}"));
            }
            let bytes = std::fs::read(&p).unwrap_or_else(|e| fail(&format!("cannot read {}: {e}", p.display())));
            s.put_document(&id, &bytes);
        }
    }
    s
}

fn pct(sorted: &[u64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx] as f64
}

fn stats_us(mut v: Vec<u64>) -> Value {
    if v.is_empty() {
        return json!({"n": 0});
    }
    v.sort_unstable();
    let mean = v.iter().sum::<u64>() as f64 / v.len() as f64;
    json!({"n": v.len(), "mean": mean / 1e3, "p50": pct(&v, 0.5) / 1e3, "p99": pct(&v, 0.99) / 1e3, "max": *v.last().unwrap() as f64 / 1e3, "min": v[0] as f64 / 1e3})
}

fn session_summary(s: &mut Session) -> Value {
    let (sup, uns, conf) = s.engine.status_counts();
    let k = s.engine.kind_counts();
    json!({
        "state_root": to_hex(&s.engine.root()),
        "nodes": s.engine.node_count(),
        "kinds": {"evidence": k[1], "claims": k[2], "assertions": k[3], "derivations": k[4]},
        "multi_segment_evidence": s.engine.multi_segment_evidence(),
        "claims": {"supported": sup, "unsupported": uns, "conflicting": conf},
        "wal_bytes": s.wal.len(),
        "last_seq": s.last_seq,
    })
}

// ------------------------------------------------------------------ commands

fn cmd_apply(a: &Args) -> Value {
    let mut s = load_session(a);
    s.track_roots = a.sw("track-roots");
    let text = read_text(&a.req("stream"));
    let timings = a.sw("timings");
    let oracle = a.sw("oracle");
    let cont = a.sw("continue-on-error");
    let mut lat: Vec<u64> = Vec::new();
    let mut ops: Vec<Value> = Vec::new();
    let mut errors: Vec<Value> = Vec::new();
    let mut accepted = 0usize;
    let mut lines = 0usize;
    let mut oracle_ok = true;
    let mut overall_peak = 0usize;
    let t_all = Instant::now();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        lines += 1;
        let base = CUR.load(Ordering::Relaxed);
        PEAK.store(base, Ordering::Relaxed);
        let t0 = Instant::now();
        let r = s.apply_line(line);
        let ns = t0.elapsed().as_nanos() as u64;
        let peak = PEAK.load(Ordering::Relaxed);
        overall_peak = overall_peak.max(peak);
        match r {
            Ok(ap) => {
                accepted += 1;
                lat.push(ns);
                if timings {
                    let mut o = json!({"seq": ap.seq, "op": ap.op, "ns": ns, "peak_delta_bytes": peak.saturating_sub(base)});
                    if let Some(d) = &ap.dred {
                        o["dred"] =
                            json!({"over_deleted": d.over_deleted, "rederived": d.rederived, "net_removed": d.net_removed, "full_recompute": d.full_recompute});
                    }
                    ops.push(o);
                }
                if oracle && ap.op == "revoke_evidence" {
                    oracle_ok &= s.engine.oracle_check();
                }
            }
            Err(e) => {
                let mut j = e.to_json();
                j["line_index"] = json!(lines);
                errors.push(j);
                if !cont {
                    break;
                }
            }
        }
    }
    let total_ns = t_all.elapsed().as_nanos() as u64;
    if oracle {
        oracle_ok &= s.engine.oracle_check();
    }
    let mut rep = session_summary(&mut s);
    rep["lines"] = json!(lines);
    rep["accepted"] = json!(accepted);
    rep["error"] = errors.first().cloned().unwrap_or(Value::Null);
    rep["errors"] = json!(errors);
    rep["latency_us"] = stats_us(lat);
    rep["total_ms"] = json!(total_ns as f64 / 1e6);
    rep["peak_alloc_bytes"] = json!(overall_peak);
    if oracle {
        rep["oracle_ok"] = json!(oracle_ok);
    }
    if timings {
        rep["ops"] = json!(ops);
    }
    if s.track_roots {
        rep["roots"] = json!(s.seq_roots.iter().map(|(q, e, r)| json!({"seq": q, "wal_end": e, "root": to_hex(r)})).collect::<Vec<_>>());
    }
    if let Some(out) = a.get("out") {
        let bytes = build_container(&mut s);
        rep["container_bytes"] = json!(bytes.len());
        write(out, &bytes);
    }
    rep
}

/// `{"op":"directives","targets":{...},"seats":K,"k":4,"round":r}` on the live session (resident compiler): the same batch as
/// `emit-batch-directives` on a snapshot of this state, without building, reopening or verifying a container. The targets
/// may also be given as a file (`"targets_file": path`).
fn serve_directives(s: &Session, cache: &mut sbgk_core::DirectiveCache, v: &Value) -> Value {
    let t = Instant::now();
    let targets = match (v.get("targets"), v.get("targets_file").and_then(|x| x.as_str())) {
        (Some(t), _) => sbgk_core::Targets::from_json(t),
        (None, Some(path)) => std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {path}: {e}"))
            .and_then(|text| serde_json::from_str::<Value>(&text).map_err(|e| format!("targets: {e}")))
            .and_then(|t| sbgk_core::Targets::from_json(&t)),
        (None, None) => Err("missing 'targets' (or 'targets_file')".to_string()),
    };
    let targets = match targets {
        Ok(t) => t,
        Err(e) => return json!({"status": "error", "code": "BAD_TARGETS", "message": e}),
    };
    let num = |k: &str, d: u64| v.get(k).and_then(|x| x.as_u64()).unwrap_or(d);
    let mut rep = sbgk_core::emit_batch_frames_live(s, cache, &targets, num("seats", 1) as usize, num("k", 4) as usize, num("round", 1));
    rep["total_us"] = json!(t.elapsed().as_nanos() as f64 / 1e3);
    rep["resident"] = json!(true);
    rep["cache"] = cache.stats_json();
    rep["status"] = json!("directives");
    rep
}

/// Resident kernel process: JSONL events in, one JSON answer per line out. Control ops: `snapshot`, `state`, `finish`,
/// `directives` (a synchronous round, EXP-9) and the swarm ops of `SwarmSession::handle` (`set_targets`, `acquire_directive`,
/// `submit_directive`, `renew_lease`, `release_lease`, `put_document` / `post_erratum`, `query_cone`, `swarm_status`,
/// `emit_batch`, `apply_events`). Swarm ops number their events themselves; plain event lines carry their own `seq`.
/// `--wal-path` keeps a persistent session log (`sbgk_core::journal`, resumed when it holds records); `acquire_directive`
/// with `max_wait_ms` sleeps until the earliest lease expiry instead of answering `WAIT_IN_FLIGHT` (a single-stream server has
/// no other caller that could free work meanwhile).
fn cmd_serve(a: &Args) {
    let fresh = || {
        let mut sw = sbgk_core::SwarmSession::new(load_session(a));
        if a.get("targets").is_some() {
            sw.set_targets(read_targets(a));
        }
        Ok(sw)
    };
    let mut sw = match a.get("wal-path") {
        None => fresh().unwrap_or_else(|e: String| fail(&e)),
        Some(p) => {
            let (sw, rep) = sbgk_core::journal::open(std::path::Path::new(p), fresh).unwrap_or_else(|e| fail(&format!("session log: {e}")));
            eprintln!("{}", json!({"status": "wal", "wal": rep}));
            sw
        }
    };
    let terse = a.get("ack").unwrap_or("terse") != "full";
    let stdin = std::io::stdin();
    let mut out = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<Value>(line) {
            if v.get("op").and_then(|x| x.as_str()) == Some("snapshot") {
                let mut rep = session_summary(&mut sw.session);
                rep["status"] = json!("snapshot");
                if let Err(e) = write_snapshot(&mut sw.session, &v, &mut rep) {
                    rep = e;
                }
                let _ = writeln!(out, "{rep}");
                let _ = out.flush();
                continue;
            }
            if v.get("op").and_then(|x| x.as_str()) == Some("directives") {
                let rep = serve_directives(&sw.session, &mut sw.cache, &v);
                let _ = writeln!(out, "{rep}");
                let _ = out.flush();
                continue;
            }
            if v.get("op").and_then(|x| x.as_str()) == Some("state") {
                let mut rep = session_summary(&mut sw.session);
                rep["status"] = json!("state");
                let _ = writeln!(out, "{rep}");
                let _ = out.flush();
                continue;
            }
            if v.get("op").and_then(|x| x.as_str()) == Some("finish") {
                let mut rep = session_summary(&mut sw.session);
                rep["status"] = json!("finished");
                // a container that cannot be written is reported and the session stays open (retry with another path)
                let failed = write_snapshot(&mut sw.session, &v, &mut rep).err();
                let _ = writeln!(out, "{}", failed.as_ref().unwrap_or(&rep));
                let _ = out.flush();
                if failed.is_none() {
                    return;
                }
                continue;
            }
            if v.get("op").and_then(|x| x.as_str()) == Some("acquire_directive") {
                let rep = serve_acquire(&mut sw, &v);
                let _ = writeln!(out, "{rep}");
                let _ = out.flush();
                continue;
            }
            if let Some(rep) = v.get("op").and_then(|x| x.as_str()).and_then(|op| sw.handle(op, &v)) {
                if rep["code"] == "WAL_WRITE_FAILED" {
                    fail(&format!("session log: {}", rep["message"]));
                }
                let _ = writeln!(out, "{rep}");
                let _ = out.flush();
                continue;
            }
        }
        let resp = match sw.session.apply_line(line) {
            Ok(ap) if terse => json!({"ok": ap.seq}),
            Ok(ap) => ap.to_json(),
            Err(e) => e.to_json(),
        };
        if let Err(e) = sw.sync_wal() {
            fail(&format!("session log: {e}"));
        }
        let _ = writeln!(out, "{resp}");
        let _ = out.flush();
    }
}

/// Write the container to `v.out` when given (`container_bytes` in `rep`); a write error becomes an error answer.
fn write_snapshot(s: &mut Session, v: &Value, rep: &mut Value) -> Result<(), Value> {
    let Some(path) = v.get("out").and_then(|x| x.as_str()) else { return Ok(()) };
    let bytes = build_container(s);
    rep["container_bytes"] = json!(bytes.len());
    std::fs::write(path, &bytes).map_err(|e| json!({"status": "error", "code": "SNAPSHOT_WRITE_FAILED", "message": format!("cannot write {path}: {e}")}))
}

/// `acquire_directive` of `sbgk serve`, waiting up to `max_wait_ms` (cap 30 s) for a lease to expire while the answer is
/// `WAIT_IN_FLIGHT` (only on the server clock: with a virtual `now_ms` nothing expires while the server sleeps).
fn serve_acquire(sw: &mut sbgk_core::SwarmSession, v: &Value) -> Value {
    let max_wait = v.get("max_wait_ms").and_then(|x| x.as_u64()).unwrap_or(0).min(mcp::MAX_WAIT_CAP_MS);
    let t0 = Instant::now();
    loop {
        let mut rep = sw.handle("acquire_directive", v).expect("acquire_directive is a swarm op");
        if rep["code"] == "WAL_WRITE_FAILED" {
            fail(&format!("session log: {}", rep["message"]));
        }
        let waited = t0.elapsed().as_millis() as u64;
        let next = sw.next_expiry_ms().filter(|_| v.get("now_ms").is_none()).map(|e| e.saturating_sub(sw.now(None)).max(1));
        match next {
            Some(ms) if rep["status"] == "WAIT_IN_FLIGHT" && waited < max_wait => {
                std::thread::sleep(std::time::Duration::from_millis(ms.min(max_wait - waited)));
            }
            _ => {
                if max_wait > 0 {
                    rep["waited_ms"] = json!(t0.elapsed().as_secs_f64() * 1e3);
                }
                return rep;
            }
        }
    }
}

fn cmd_update_doc(a: &Args) -> Value {
    let mut s = open_session(&read(&a.pos(0, "container"))).unwrap_or_else(|e| fail(&e.to_string()));
    let before = to_hex(&s.engine.root());
    let doc_id = a.req("doc-id");
    if doc_id.len() > sbgk_core::session::MAX_STR {
        fail("--doc-id is too long");
    }
    if s.arena.doc(&doc_id).is_none() {
        fail(&format!("--doc-id {doc_id}: the container has no such document, and update-doc only replaces one"));
    }
    let bytes = read(&a.req("file"));
    let t0 = Instant::now();
    let rep = s.put_document(&doc_id, &bytes);
    let ns = t0.elapsed().as_nanos() as u64;
    let oracle_ok = s.engine.oracle_check();
    let container = build_container(&mut s);
    if let Some(out) = a.get("out") {
        write(out, &container);
    }
    json!({
        "doc_id": doc_id, "saved_to": a.get("out"), "chunks_before": rep.chunks_before, "chunks_total": rep.chunks_total, "chunks_new": rep.chunks_new, "chunks_reused": rep.chunks_reused,
        "evidence_total_for_doc": rep.evidence_total, "evidence_stale": rep.evidence_stale,
        "rebound_ok": rep.rebound_ok, "rebind_failed": rep.rebind_failed,
        "claims_touched": rep.claims_touched, "claims_net_removed": rep.claims_net_removed,
        "claims_supported_before": rep.claims_supported_before, "claims_supported_after": rep.claims_supported_after,
        "oracle_ok": oracle_ok, "elapsed_us": ns as f64 / 1e3,
        "root_before": before, "root_after": to_hex(&s.engine.root()), "container_bytes": container.len(),
    })
}

fn cmd_root(a: &Args) -> Value {
    let b = read(&a.pos(0, "container"));
    let v = ContainerView::parse(&b).unwrap_or_else(|e| fail(&e.to_string()));
    json!({"root": to_hex(&v.root), "nodes": v.node_count(), "bytes": b.len()})
}

fn cmd_dump_nodes(a: &Args) -> Value {
    let b = read(&a.pos(0, "container"));
    let v = ContainerView::parse(&b).unwrap_or_else(|e| fail(&e.to_string()));
    let recs = v.records().unwrap_or_else(|e| fail(&e.to_string()));
    if a.sw("ids-only") {
        return json!(recs.iter().map(|r| to_hex(&r.id)).collect::<Vec<_>>());
    }
    json!(recs
        .iter()
        .map(|r| json!({"id": to_hex(&r.id), "kind": kind_name(r.kind), "status": status_name(r.kind, r.status), "rank": r.rank}))
        .collect::<Vec<_>>())
}

fn cmd_dump_claims(a: &Args) -> Value {
    let b = read(&a.pos(0, "container"));
    let v = ContainerView::parse(&b).unwrap_or_else(|e| fail(&e.to_string()));
    let recs = v.records().unwrap_or_else(|e| fail(&e.to_string()));
    json!(recs
        .iter()
        .filter(|r| r.kind == KIND_CLAIM)
        .filter_map(|r| Claim::decode(r.payload).ok().map(|c| json!({
            "s": c.s, "p": c.p, "o": c.o, "pol": c.pol.as_str(), "ctx": c.ctx, "t": [c.t_from, c.t_to],
            "status": status_name(KIND_CLAIM, r.status), "rank": r.rank,
        })))
        .collect::<Vec<_>>())
}

fn cmd_node_table(a: &Args) -> Value {
    let b = read(&a.pos(0, "container"));
    let v = ContainerView::parse(&b).unwrap_or_else(|e| fail(&e.to_string()));
    if let Some(p) = a.get("out") {
        write(p, v.table);
    }
    json!({"table_bytes": v.table.len(), "table_sha256": to_hex(&sha256(v.table)), "index_bytes": v.index.len(), "index_sha256": to_hex(&sha256(v.index)), "root": to_hex(&v.root)})
}

fn timed<R>(reps: usize, mut f: impl FnMut() -> R) -> (R, Vec<u64>) {
    let mut times = Vec::with_capacity(reps);
    let mut last = f();
    for _ in 0..reps {
        let t = Instant::now();
        last = std::hint::black_box(f());
        times.push(t.elapsed().as_nanos() as u64);
    }
    (last, times)
}

fn cmd_diff(a: &Args) -> Value {
    let (ba, bb) = (read(&a.pos(0, "container A")), read(&a.pos(1, "container B")));
    let reps = a.num("reps", 500usize);
    let (d, times) = timed(reps, || merkle_diff(&ba, &bb).unwrap_or_else(|e| fail(&e.to_string())));
    let entries: Vec<Value> = d
        .entries
        .iter()
        .map(|e| match &e.change {
            DiffKind::OnlyInA => json!({"id": to_hex(&e.id), "kind": kind_name(e.kind), "change": "only_in_a"}),
            DiffKind::OnlyInB => json!({"id": to_hex(&e.id), "kind": kind_name(e.kind), "change": "only_in_b"}),
            DiffKind::StatusChanged { a, b } => json!({"id": to_hex(&e.id), "kind": kind_name(e.kind), "change": "status", "a": a, "b": b}),
        })
        .collect();
    json!({
        "equal": d.root_a == d.root_b, "buckets_differing": d.buckets_differing, "leaves_scanned": d.leaves_scanned,
        "entries": entries, "timing_us": stats_us(times),
    })
}

fn wal_offset_for_seq(buf: &[u8], seq: u64) -> usize {
    let v = ContainerView::parse(buf).unwrap_or_else(|e| fail(&e.to_string()));
    let frames = sbgk_core::wal::parse_frames(v.wal).unwrap_or_else(|e| fail(&e.to_string()));
    for f in &frames {
        if f.seq == seq && matches!(f.op, 1..=4) {
            return f.end;
        }
    }
    fail(&format!("no agent frame with seq {seq}"))
}

fn cmd_timetravel(a: &Args) -> Value {
    let b = read(&a.pos(0, "container"));
    let offset = match a.get("offset") {
        Some(o) => o.parse().unwrap_or_else(|_| fail("bad --offset")),
        None => wal_offset_for_seq(&b, a.num("seq", 0u64)),
    };
    let reps = a.num("reps", 50usize);
    let (mut eng, times) = timed(reps, || reconstruct_container_at(&b, offset).unwrap_or_else(|e| fail(&e.to_string())));
    let v = ContainerView::parse(&b).unwrap();
    let (_, full_times) = timed(reps, || reconstruct_container_at(&b, v.wal.len()).unwrap());
    let (sup, uns, conf) = eng.status_counts();
    json!({
        "wal_offset": offset, "wal_total": v.wal.len(), "root": to_hex(&eng.root()), "nodes": eng.node_count(),
        "claims": {"supported": sup, "unsupported": uns, "conflicting": conf},
        "reconstruct_us": stats_us(times), "full_replay_us": stats_us(full_times),
    })
}

fn cmd_timetravel_all(a: &Args) -> Value {
    let b = read(&a.pos(0, "container"));
    let report: Value = serde_json::from_str(&read_text(&a.req("roots"))).unwrap_or_else(|e| fail(&format!("bad roots file: {e}")));
    let roots = report.get("roots").and_then(|r| r.as_array()).cloned().unwrap_or_else(|| fail("no 'roots' array"));
    let mut mismatches = 0usize;
    let mut times = Vec::new();
    let mut bytes_read = Vec::new();
    for r in &roots {
        let off = r["wal_end"].as_u64().unwrap() as usize;
        let want = r["root"].as_str().unwrap();
        let t = Instant::now();
        let mut eng = reconstruct_container_at(&b, off).unwrap_or_else(|e| fail(&e.to_string()));
        let got = to_hex(&eng.root());
        times.push(t.elapsed().as_nanos() as u64);
        bytes_read.push(off as u64);
        if got != want {
            mismatches += 1;
        }
    }
    let v = ContainerView::parse(&b).unwrap();
    let (_, full) = timed(20, || reconstruct_container_at(&b, v.wal.len()).unwrap());
    json!({
        "checked": roots.len(), "mismatches": mismatches, "reconstruct_us": stats_us(times),
        "full_replay_us": stats_us(full), "wal_total": v.wal.len(),
    })
}

fn cmd_cone(a: &Args) -> Value {
    let b = read(&a.pos(0, "container"));
    let entity = a.req("entity");
    let reps = a.num("reps", 30usize);
    // with --full-out the benchmarks ask for the whole projection and the entity only names a start
    if a.get("full-out").is_none() {
        match sbgk_core::cone::entity_known(&b, &entity) {
            Ok(true) => {}
            Ok(false) => fail(&format!("no claim of this container names the entity '{entity}'")),
            Err(e) => fail(&format!("cannot read the container: {e}")),
        }
    }
    let (cone, t_cone) = timed(reps, || project_minimal_cone(&b, &entity));
    let (full_all, t_full) = timed(reps.clamp(3, 10), || project_full(&b, false));
    let (full_act, t_act) = timed(reps.clamp(3, 10), || project_full(&b, true));
    if let Some(p) = a.get("out") {
        write(p, cone.as_bytes());
    }
    if let Some(p) = a.get("full-out") {
        write(p, full_all.as_bytes());
    }
    let cv: Value = serde_json::from_str(&cone).unwrap_or(Value::Null);
    let n = |k: &str| cv.get(k).and_then(|x| x.as_array()).map_or(0, |x| x.len());
    json!({
        "entity": entity,
        "cone_bytes": cone.len(), "full_all_bytes": full_all.len(), "full_active_bytes": full_act.len(),
        "cone_claims": n("claims"), "cone_steps": n("steps"), "cone_evidence": n("evidence"), "cone_targets": n("targets"),
        "cone_us": stats_us(t_cone), "full_all_us": stats_us(t_full), "full_active_us": stats_us(t_act),
        "container_bytes": b.len(),
    })
}

fn read_targets(a: &Args) -> sbgk_core::Targets {
    let text = read_text(&a.req("targets"));
    let v: Value = serde_json::from_str(&text).unwrap_or_else(|e| fail(&format!("targets: {e}")));
    sbgk_core::Targets::from_json(&v).unwrap_or_else(|e| fail(&format!("targets: {e}")))
}

/// Frontier analysis + seat partition + one directive frame per seat (Addendum v0.2).
fn cmd_emit_batch(a: &Args) -> Value {
    let bytes = read(&a.req("state"));
    let targets = read_targets(a);
    let t = Instant::now();
    let mut v = sbgk_core::emit_batch_frames(&bytes, &targets, a.num("seats", 1usize), a.num("k", 4usize), a.num("round", 1u64))
        .unwrap_or_else(|e| fail(&format!("emit: {e}")));
    v["total_us"] = json!(t.elapsed().as_nanos() as f64 / 1e3);
    v
}

/// The directive of one seat (the same partition as `emit-batch-directives`, so seats never collide).
fn cmd_emit_directive(a: &Args) -> Value {
    let seat: usize = a.num("seat", 0usize);
    let v = cmd_emit_batch(a);
    let frame = v["frames"].get(seat).cloned().unwrap_or_else(|| fail("--seat is not below --seats"));
    json!({"round": v["round"], "seats": v["seats"], "complete": v["complete"], "analysis_us": v["analysis_us"], "total_us": v["total_us"], "frame": frame})
}

fn cmd_frontier(a: &Args) -> Value {
    let bytes = read(&a.req("state"));
    sbgk_core::frontier_json(&bytes, &read_targets(a)).unwrap_or_else(|e| fail(&format!("frontier: {e}")))
}

fn cmd_verify(a: &Args) -> Value {
    let b = read(&a.pos(0, "container"));
    let t = Instant::now();
    match verify_container(&b) {
        Ok(r) => {
            json!({"ok": true, "nodes": r.nodes, "frames": r.frames, "chunks": r.chunks, "anchors_checked": r.anchors_checked, "elapsed_us": t.elapsed().as_nanos() as f64 / 1e3})
        }
        Err(e) => json!({"ok": false, "kind": e.kind, "detail": e.detail}),
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

/// Flip single random bits and count how many are caught by full verification.
fn cmd_tamper(a: &Args) -> Value {
    let b = read(&a.pos(0, "container"));
    let trials: usize = a.num("trials", 1000);
    let region = a.get("region").unwrap_or("all").to_string();
    let mut rng = Rng(a.num("seed", 1u64));
    verify_container(&b).unwrap_or_else(|e| fail(&format!("container must verify before tampering: {e}")));
    let secs = section_ranges(&b).unwrap();
    let frames = wal_frame_ranges(&b).unwrap();
    let chunks: Vec<(usize, usize)> = arena_layout(&b).unwrap().into_iter().filter(|x| x.1 == 0).map(|x| (x.2, x.3)).collect();
    let mut detected = 0usize;
    let mut kinds: HashMap<String, usize> = HashMap::new();
    let mut undetected: Vec<Value> = Vec::new();
    let mut chain_only_detected = 0usize;
    let wal_start = secs[3].1;
    let t = Instant::now();
    let exhaustive = a.sw("exhaustive");
    let (lo, hi) = match region.as_str() {
        "all" => (0, b.len()),
        r => secs.iter().find(|s| s.0 == r).map(|s| (s.1, s.2)).unwrap_or((0, 0)),
    };
    let total = if exhaustive { (hi - lo) * 8 } else { trials };
    for n in 0..total {
        let (pos, label) = if exhaustive {
            let p = lo + n / 8;
            (p, secs.iter().find(|s| p >= s.1 && p < s.2).map(|s| s.0).unwrap_or("?"))
        } else {
            match region.as_str() {
                "wal" => {
                    let f = frames[rng.below(frames.len())];
                    (f.0 + rng.below(f.1 - f.0), "wal")
                }
                "chunk" => {
                    let c = chunks[rng.below(chunks.len())];
                    (c.0 + rng.below(c.1.max(1)), "chunk")
                }
                "all" => {
                    let p = rng.below(b.len());
                    (p, secs.iter().find(|s| p >= s.1 && p < s.2).map(|s| s.0).unwrap_or("?"))
                }
                other => {
                    let s = secs.iter().find(|s| s.0 == other).unwrap_or_else(|| fail("unknown --region"));
                    (s.1 + rng.below(s.2 - s.1), s.0)
                }
            }
        };
        let bit = if exhaustive { n % 8 } else { rng.below(8) };
        let mut m = b.clone();
        m[pos] ^= 1 << bit;
        match verify_container(&m) {
            Err(e) => {
                detected += 1;
                *kinds.entry(format!("{label}:{}", e.kind)).or_default() += 1;
            }
            Ok(_) => undetected.push(json!({"pos": pos, "bit": bit, "region": label})),
        }
        if label == "wal" && pos >= wal_start {
            let wal = &m[wal_start..secs[3].2];
            if sbgk_core::wal::verify_chain(wal).is_err() {
                chain_only_detected += 1;
            }
        }
    }
    json!({
        "region": region, "exhaustive": exhaustive, "trials": total, "detected": detected, "undetected": undetected.len(),
        "undetected_samples": undetected.into_iter().take(5).collect::<Vec<_>>(),
        "detected_by_hash_chain_alone": chain_only_detected, "by_channel": kinds,
        "container_bytes": b.len(), "ms_total": t.elapsed().as_nanos() as f64 / 1e6,
    })
}

const HELP: &str = "usage: sbgk (or yuce) <command> [arguments]

A deterministic evidence control kernel for AI agent teams.

Audit server for a team of agents:
  mcp           one agent on its own folder, as one MCP server over stdio for a client's configuration: --docs <folder>
                --ask <question> [--about <term,term>] (or --questions <file>); the journal in <folder>/.yuce/run.wal, resumed
                when started again; the agent's tools and the owner's reading tools (--owner-tools all|none); a long answer
                comes in parts (--max-result-chars, default 16000) that audit_more gives
  audit-serve   the shared audit server (newline-delimited JSON-RPC over TCP): --manifest --repo --select --run-id, or
                --docs <folder> [--select <list>] --run-id for your own UTF-8 text files, and --wal --subjects --questions
                --listen; the measured v0.1 profile for a team of three or more, --profile solo for one agent, --profile custom
                to take every flag as given.
                Started again on an existing --wal without --manifest or --docs, it resumes that run.
                --empty-start starts a run without a document: the owner puts each source while it goes on
                (audit_put_document). It needs --reading-only: a run that makes its summaries in the journal would be asked for
                them before any source came. --rules r2r-audit-rules/3 starts a run under the rules of 0.2, for the tools of 0.2
                and --rules r2r-audit-rules/4 under the rules of 0.3.0 to 0.3.2 (a claim on a claim, context checkpoints and the
                reads by key); default: r2r-audit-rules/5, which adds the occurrence a quote names (quote_at) and a claim on
                alternatives (basis_rule: any).
                The owner's audit_revoke and audit_withdraw_text take the reason of a withdrawal, reason_source_id (a document
                of the journal), in a journal of the rules 4 or 5: recommended, not required.
                --unit-is-task (off by default) is for a plan, where each unit is a task to do: an answer that leaves a unit
                with nothing accepted does not close it. In a reading run it turns an honest empty answer into retries.
                --corpus-description <words> names the documents in the directives (default: the provided source documents).
                --reading-only: a shard that reads and records only; no summary task, done once no work is open, its
                answers made outside the journal
                An agent that gives a task back for a reason of its own that is no timeout says so (audit_release with
                reason, a code such as ALL_ANSWERS_REFUSED): the attempt is counted and the journal keeps that reason.
                --exclude-on-failure (off by default) leaves a reader of a ring out until the next shift after such a
                report, as after a timeout; it is a setting of the server process, not of the journal.
                --scribe-pubkey <vkey[,vkey...]> opts into rules 6, --external-excerpt-bytes keeps excerpt payloads outside the journal
  tape-scrub    --tape-dir <dir> (--seq <n[,n...]> or --payload-sha256 <hex>) [--wal <journal>] [--require-uncited]
  mcp-bridge    joins one MCP client (stdio) to a running audit-serve as one agent: --connect <addr> --agent-id <id>
                --allow-tools <list>; the token comes from SBGK_MCP_TOKEN
                --tape-dir <dir> --run-id <id> [--audit-connect <addr> --scribe-key <file> --excerpt-all-tools]
                SBGK_SCRIBE_TOKEN authenticates the scribe. --gate-cmd <command> [--gate-tools <names>] [--gate-timeout-ms <n>]
  audit-verify  replays a recorded audit journal without a model: --wal <run.wal> [--expect <receipt.json> [--at-end]]; prints the
                audit, engine and session roots, exit 1 if the journal is refused or the receipt names no state of it; `not_checked`
                says what no check covers (without --checkpoint: a journal cut back to an earlier frame boundary verifies too)
  keygen        a signing key for checkpoints: --name <name> --out <file>; writes the key to the file and prints its verifier key
  audit-sign    signs the seals of a recorded 0.2 journal: --wal <run.wal> --signing-key <file> [--out <folder>]; C2SP checkpoints
                (default folder <run.wal>.checkpoints); audit-verify --checkpoint <file> [--trusted-keys <file>] [--key <verifier>]
                [--anchored-at YYYY-MM-DD] checks one with the journal; audit-serve --signing-key <file> signs every new seal
  audit-proof   a quittance of one record and all it rests on, down to its quotes, under the signed checkpoint of a seal:
                --wal <run.wal> --record <id> [--seal <n>] [--checkpoint <file>] [--proof-mode self-contained|inclusion-only] [--self-contained] [--tape-dir <dir>] [--with-status] [--recipient <name> --signing-key <file>] [--out <file>]
  audit-proof-verify  checks a quittance alone, without the journal: --proof <file> [--recipient <name> --record <id>] [--trusted-keys <file>] [--key <verifier>]
                [--expect-seal <seal hash>] [--anchored-at YYYY-MM-DD]; exit 1 if refused
  audit-consistency  builds an RFC 6962 / RFC 9162 consistency proof (yuce-consistency/1) between two seals of a journal:
                --wal <run.wal> --from-seal <n1> --to-seal <n2> [--out <file>]; exit 1 if refused
  audit-consistency-verify  checks a yuce-consistency/1 proof offline without the journal: --proof <file>
                [--first-checkpoint <file>] [--second-checkpoint <file>] [--wal <run.wal>]; exit 1 if refused
  audit-checkpoint  exports one seal of a journal as a C2SP tlog-checkpoint@v1.1.0 (raw 3-line body, or signed-note with --signing-key):
                --wal <run.wal> [--seal <n>] [--signing-key <file>] [--out <file>]; exit 1 if refused
  audit-witness-verify  checks C2SP tlog-cosignature@v1.1.0 (Ed25519) witness signature(s) on a checkpoint note:
                --checkpoint <file> [--witness-key <vkey|file>] [--witness-keys <file>] [--quorum <k>]
                [--expect-origin <origin>] [--expect-size <n>] [--expect-root <hex>] [--wal <run.wal>] [--seal <n>]
                [--now <unix_sec>] [--max-skew <sec>]; exit 1 if refused
  audit-index   the SQLite index beside a journal, rebuilt from it at any time: --wal <run.wal> [--db <file>] (default
                <run.wal>.index.sqlite); adds the rows of new frames to an index of the frames before them; --rebuild builds it
                again; --check compares it with the journal row by row; exit 1 if refused or different
  audit-prov    the journal as W3C PROV-O, one JSON-LD file rebuilt from it at any time: --wal <run.wal> [--out <file>] (default
                <run.wal>.prov.jsonld) [--upto <n>] (the first n frames); who wrote each record, on which bytes of which document
                version it stands, what it rests on, when it stood and stopped standing; exit 1 if the journal is refused
  audit-watch   (also: watch) YuCe Live, the page of a journal while a server writes it, on this computer: --wal <run.wal>
                [--listen 127.0.0.1:7117] [--docs <folder>] [--note <text>]; reads the journal alone, from its start once and then
                only the frames written since, each checked as audit-verify checks it; prints the address and runs until stopped
  bundle        --wal <run.wal> --tape-dir <dir> --out <new directory> (local verified copy, never seals the input)
  audit-snapshot --wal <run.wal> [--target <id>]... [--expect-run-id <id>] [--expect-wal-head <64 lower hex>]
                [--expect-tape-roots <id>=<root>[,<id>=<root>...]] [--tape-dir <local payload store>]
                 [--max-records <n>] [--max-bytes <n>]  one verified journal snapshot, full or targeted. Withdrawn observations stay masked.
                 Before acting, recheck the run and head with --expect-run-id and --expect-wal-head.
  audit-read    the reading tools over a recorded journal, checked first as audit-verify checks it: audit-read <tool> --wal <run.wal>;
                submission-status <run.wal> --actor <actor> --submission-id <id> reads the original result and the current head;
                tools: status, dependents (--record <id> or --doc-id <id> [--start --end]), active-claims [--doc-id], diff --from <n>
                [--to <n>], record --record <id> [--expect-run-id <id>] [--expect-wal-head <hex>] [--include-withdrawn-text] (withdrawn observe text is redacted by default; the journal is not erased), fallen [--since <n>] (what fell, and on what it stood), withdrawn-anchor (standing claims naming a hash, version, number, code or path only withdrawn text held), coverage [--doc-id]
                [--unit-status <status>] (what each list item, paragraph and table row came to, and the packs of the gap pass);
                --limit; a point <n> is a number of frames, as a seal's log_size; exit 1 if the journal is refused;
                and of a journal of 0.3: key --key <key> (the value a key has now: the key of a claim is its subject, its value
                its object), keys [--required <file of keys>] (every key, the value conflicts and the required keys no claim
                says), checkpoint [--epoch <n>] (a context checkpoint as it reads now: only its records that are still active)
  audit-stream  a journal that takes its sources as they come, one step at a time or in a single batch without a server:
                audit-stream <step> --wal <run.wal> [--actor <id>] [--tape-dir <dir>]; steps: start --run-id <id> (a genesis without a document),
                put --doc-id <id> --file <file> (a source, or a new version of one), submit --task <id> --lines <file> [--submission-id <id>]
                (records over the sources the lines quote), checkpoint [--records <file>] [--sources <a,b>] [--raw-context <doc>]
                [--manifest <file>] (a context checkpoint of records active now; without --records every claim active now),
                withdraw --reason-source-id <doc> with --record <id> or --doc-id <id> --exact-quote <text> (or --file)
                [--quote-at <byte offset>], seal, close, batch --steps <jsonl|-> [--rules <ver>] [--sync step|batch] (executes a
                JSONL sequence of steps under one WAL open/lock; --sync batch defers sync_data and flushes buffered ACKs in
                batches every 4096 responses and at EOF, always after syncing the corresponding WAL frames to disk);
                exit 1 if a step is refused. withdraw requires --reason-source-id, a document of the journal put before it
                (rules 4); --quote-at (rules 5) withdraws only the occurrence of the text that starts there, and the other
                occurrences stay.
  audit-cut     a cut of several journals, each at one of its seals, with the exports between them: audit-cut <step>;
                export --wal <run.wal> --out <file> [--seal <n>] [--records <file>] writes an export of a journal at a seal
                (its last by default): the claims that stand there, or those the file names, each with the quotes and the
                claims it rests on, for another party to quote byte for byte; manifest --bundle <folder> [--at <name>=<n>,...]
                [--previous-cut <hash>] [--out <file>] writes the manifest of a bundle (default <folder>/cut.json): a journal is
                a subfolder <name>/run.wal, an export a file <name>.txt, and the deliveries are found in the journals; exit 1
                if refused. Whether the bundle passes is checked from outside, by yuce-verify
  audit-observation  the observation report of one journal up to a seal, or of the cut of a bundle: --wal <run.wal> [--seal <n>]
                [--docs <folder>] (the documents of its genesis record, each known by its bytes: without them no report),
                or --bundle <folder> [--cut <file>], and [--out <file>]; for every claim three separate axes (does it stand on
                its evidence, is it contradicted by a standing claim, has a standing later claim replaced it), what it rests
                on within its journal and across, the questions about it, the conflicting values of exact keys and the counts
                of refused and of late answers; canonical JSON that anyone recomputes from the same files; no single score.
                A cut that fails the bundle check gets no report, and the refusal names the level. In both commands a
                journal whose seal is not named is taken at its last seal and must be whole, as audit-verify reads it (a torn
                tail or a refused frame after that seal ends the command: name the seal); --out names no file of the input

Engine and container:
  apply         apply a JSONL stream: --ontology <file> --docs <dir> --stream <file> --out <container>
  verify        check a container (header, chunks, node table, hash chain, quote anchors): verify <container>;
                exit 1 if a check fails
  cone          the support cone of one entity: cone <container> --entity <id> [--out <file>]
  diff          what differs between two containers: diff <a> <b>
  timetravel    the state after a step: timetravel <container> --seq <n>
  root          the state root of a container: root <container>
  view          the full projection of a container: view <container>
  update-doc    replace one document: update-doc <container> --doc-id <id> --file <file> [--out <container>];
                without --out it reports the change and saves nothing

Measurement commands used by the benchmark runners:
  serve, mcp-serve, timetravel-all, dump-nodes, dump-claims, node-table, tamper, emit-directive,
  emit-batch-directives, frontier

Each command prints one JSON document on stdout. A usage or I/O error is one JSON line on stderr with exit code 2, an unknown
flag included; verify, audit-verify and audit-snapshot exit 1 when the check itself fails, and apply when a step is refused, with their report
on stdout (apply still writes the container of the steps it accepted).
  sbgk --help      this text
  sbgk --version   the version
More: README.md, examples/ and crates/sbgk-core/src/audit/README.md in the repository.";

/// The name this binary was called by: a release ships one binary under both names.
fn program() -> &'static str {
    let called = std::env::args().next().unwrap_or_default();
    let stem = std::path::Path::new(&called).file_stem().and_then(|s| s.to_str()).unwrap_or_default().to_ascii_lowercase();
    if stem == "yuce" {
        "yuce"
    } else {
        "sbgk"
    }
}

/// The order of a summary's claims the audit server of this process uses (`src/lib.rs`); `sbgk` and `yuce` set none.
#[allow(dead_code)]
pub fn set_summary_order(order: std::sync::Arc<dyn sbgk_core::audit::directives::SummaryOrder>) {
    let _ = audit_mcp::SUMMARY_ORDER.set(order);
}

fn print_command_help(cmd: &str) -> bool {
    let Some(mut flags) = known_flags(cmd) else { return false };
    println!("usage: {} {cmd} [arguments]", program());
    let mut lines = HELP.lines().skip_while(|line| !line.starts_with("  ") || line.starts_with("   ") || line.split_whitespace().next() != Some(cmd));
    if let Some(first) = lines.next() {
        println!("{first}");
        for line in lines.take_while(|line| line.starts_with("   ")) {
            println!("{line}");
        }
    }
    flags.sort_unstable();
    flags.dedup();
    if !flags.is_empty() {
        println!("Options:");
        for chunk in flags.chunks(5) {
            println!("  --{}", chunk.join("  --"));
        }
    }
    true
}

pub fn main() {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    if raw.is_empty() {
        eprintln!("{HELP}");
        std::process::exit(2);
    }
    // `--help` anywhere, also after a command, before the flags are parsed: the parser would read it as a flag with a value
    if raw.iter().any(|r| r == "--help" || r == "-h") || raw[0] == "help" {
        let requested = if raw[0] == "help" { raw.get(1) } else { raw.first() };
        if !requested.is_some_and(|cmd| print_command_help(cmd)) {
            println!("{HELP}");
        }
        return;
    }
    if raw[0] == "--version" || raw[0] == "-V" {
        println!("{} {}", program(), env!("CARGO_PKG_VERSION"));
        return;
    }
    let cmd = raw[0].clone();
    if cmd == "audit-snapshot" {
        return audit_snapshot::cmd_audit_snapshot(raw[1..].to_vec());
    }
    let a = parse_args(raw[1..].to_vec());
    if let Some(known) = known_flags(&cmd) {
        let mut given: Vec<&str> = a.kv.keys().chain(a.sw.iter()).map(String::as_str).collect();
        given.sort_unstable();
        if let Some(unknown) = given.into_iter().find(|f| !known.contains(f)) {
            fail(&format!("unknown flag --{unknown} for {cmd}: sbgk --help lists the commands"));
        }
        let takes = if cmd == "audit-read" && a.pos.first().is_some_and(|s| s == "submission-status") { 2 } else { positional_args(&cmd) };
        let stray = a.pos.iter().find(|p| p.starts_with(['-', '\u{2013}', '\u{2014}'])).or(a.pos.get(takes));
        if let Some(stray) = stray {
            fail(&format!("unexpected argument {stray} for {cmd}: sbgk --help lists the commands"));
        }
    }
    let a = with_settings(a);
    let out = match cmd.as_str() {
        "apply" => cmd_apply(&a),
        "serve" => {
            cmd_serve(&a);
            return;
        }
        "mcp-serve" => {
            mcp::cmd_mcp_serve(&a);
            return;
        }
        "bundle" => {
            if !a.duplicates.is_empty() || !a.sw.is_empty() {
                fail("bundle expects exactly one --wal, --tape-dir and --out");
            }
            let path = |k: &str| std::path::Path::new(a.get(k).filter(|v| !v.is_empty()).unwrap_or_else(|| fail(&format!("give --{k}"))));
            match sbgk_core::audit::bundle::export(path("wal"), path("tape-dir"), path("out")) {
                Ok(manifest) => manifest,
                Err(error) => {
                    println!("{}", json!({"status":"error","code":error.code(),"error":{"code":error.code()}}));
                    std::process::exit(error.exit_code())
                }
            }
        }
        "tape-scrub" => {
            let dir = match (a.get("tape-dir"), a.get("tape")) {
                (Some(s), None) | (None, Some(s)) => std::path::Path::new(s),
                _ => fail("give one --tape-dir"),
            };
            let seqs = match (a.get("seq"), a.get("payload-sha256")) {
                (Some(list), None) => {
                    list.split(',').map(|s| s.parse::<u64>().unwrap_or_else(|_| fail("--seq expects comma-separated sequence numbers"))).collect::<Vec<_>>()
                }
                (None, Some(hash)) => {
                    let h = sbgk_core::hash::from_hex(hash).unwrap_or_else(|| fail("expected a payload SHA-256"));
                    sbgk_core::audit::tape::read_tape_events(&dir.join("tape.jsonl"))
                        .unwrap_or_else(|e| fail(&e.message))
                        .iter()
                        .filter(|e| e.payload_sha256 == h)
                        .map(|e| e.tape_seq)
                        .collect()
                }
                _ => fail("give either --seq or --payload-sha256"),
            };
            let report =
                sbgk_core::audit::tape::scrub_with_report(dir, &seqs, a.get("wal").map(std::path::Path::new), a.sw("require-uncited")).unwrap_or_else(|err| {
                    println!("{}", serde_json::json!({"status":"SCRUB_REFUSED","error":err.to_json()}));
                    std::process::exit(1)
                });
            println!("{report}");
            if report["code"] == "SCRUB_CITED_EVENT_BLOCKED" {
                std::process::exit(1);
            }
            return;
        }
        "mcp-bridge" => {
            std::process::exit(bridge::cmd_mcp_bridge(&a));
        }
        "mcp" => {
            one_command::cmd_mcp(&a);
            return;
        }
        "audit-serve" => {
            audit_mcp::cmd_audit_serve(&a);
            return;
        }
        "audit-verify" => {
            audit_mcp::cmd_audit_verify(&a);
            return;
        }
        "audit-read" => {
            audit_mcp::cmd_audit_read(&a);
            return;
        }
        "keygen" => {
            audit_mcp::cmd_keygen(&a);
            return;
        }
        "audit-sign" => {
            audit_mcp::cmd_audit_sign(&a);
            return;
        }
        "audit-proof" => {
            audit_mcp::cmd_audit_proof(&a);
            return;
        }
        "audit-proof-verify" => {
            audit_mcp::cmd_audit_proof_verify(&a);
            return;
        }
        "audit-consistency" => {
            audit_consistency::cmd_audit_consistency(&a);
            return;
        }
        "audit-consistency-verify" => {
            audit_consistency::cmd_audit_consistency_verify(&a);
            return;
        }
        "audit-checkpoint" => {
            audit_consistency::cmd_audit_checkpoint(&a);
            return;
        }
        "audit-witness-verify" => {
            audit_consistency::cmd_audit_witness_verify(&a);
            return;
        }
        "audit-index" => {
            audit_index::cmd_audit_index(&a);
            return;
        }
        "audit-prov" => {
            audit_prov::cmd_audit_prov(&a);
            return;
        }
        "audit-stream" => {
            audit_stream::cmd_audit_stream(&a);
            return;
        }
        "audit-cut" => {
            audit_cut::cmd_audit_cut(&a);
            return;
        }
        "audit-observation" => {
            audit_cut::cmd_audit_observation(&a);
            return;
        }
        "audit-watch" | "watch" => {
            audit_watch::cmd_audit_watch(&a);
            return;
        }
        "update-doc" => cmd_update_doc(&a),
        "root" => cmd_root(&a),
        "dump-nodes" => cmd_dump_nodes(&a),
        "dump-claims" => cmd_dump_claims(&a),
        "node-table" => cmd_node_table(&a),
        "diff" => cmd_diff(&a),
        "timetravel" => cmd_timetravel(&a),
        "timetravel-all" => cmd_timetravel_all(&a),
        "cone" => cmd_cone(&a),
        "verify" => cmd_verify(&a),
        "tamper" => cmd_tamper(&a),
        "emit-batch-directives" => cmd_emit_batch(&a),
        "emit-directive" => cmd_emit_directive(&a),
        "frontier" => cmd_frontier(&a),
        "view" => {
            let b = read(&a.pos(0, "container"));
            println!("{}", project_full(&b, true));
            return;
        }
        other => fail(&format!("unknown command '{other}': sbgk --help lists the commands")),
    };
    if a.sw("pretty") {
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
    } else {
        println!("{out}");
    }
    // a failed check exits 1, as audit-verify does, so a script or a CI step that reads the exit code cannot take a
    // tampered container for a sound one (it printed "ok": false and exited 0 before)
    if cmd == "verify" && out.get("ok") == Some(&Value::Bool(false)) {
        std::process::exit(1);
    }
    // a refused step exits 1 too: `apply && verify` must not take a refused run for a sound one, as the container of the steps
    // accepted before it is still written and verifies
    if cmd == "apply" && out.get("errors").and_then(Value::as_array).is_some_and(|e| !e.is_empty()) {
        std::process::exit(1);
    }
}

#[cfg(test)]
mod flag_tests {
    use super::*;

    /// every flag read by a literal get, req, num or sw call in the code of the commands (the tests below them are left out)
    fn flags_read(src: &str) -> Vec<String> {
        let src = src.split("#[cfg(test)]").next().unwrap();
        let mut out = Vec::new();
        for call in ["a.get(\"", "a.req(\"", "a.num(\"", "a.sw(\""] {
            for (at, _) in src.match_indices(call) {
                let before = src[..at].chars().next_back().unwrap_or(' ');
                if before.is_alphanumeric() || before == '_' || before == '.' {
                    continue;
                }
                let rest = &src[at + call.len()..];
                let name = &rest[..rest.find('"').unwrap()];
                // a flag is spelled with hyphens; a name with an underscore is a JSON field of a variable also called `a`
                if !name.contains('_') {
                    out.push(name.to_string());
                }
            }
        }
        out
    }

    #[test]
    fn known_flags_cover_every_flag_the_code_reads() {
        let commands = [
            "apply",
            "serve",
            "mcp-serve",
            "mcp-bridge",
            "tape-scrub",
            "bundle",
            "mcp",
            "audit-serve",
            "audit-verify",
            "audit-snapshot",
            "audit-read",
            "keygen",
            "audit-sign",
            "audit-proof",
            "audit-proof-verify",
            "audit-consistency",
            "audit-consistency-verify",
            "audit-checkpoint",
            "audit-witness-verify",
            "audit-index",
            "audit-prov",
            "audit-stream",
            "audit-cut",
            "audit-observation",
            "audit-watch",
            "watch",
            "update-doc",
            "root",
            "dump-claims",
            "verify",
            "dump-nodes",
            "node-table",
            "diff",
            "timetravel",
            "timetravel-all",
            "cone",
            "tamper",
            "emit-batch-directives",
            "emit-directive",
            "frontier",
            "view",
        ];
        let all: Vec<&str> = commands.iter().flat_map(|c| known_flags(c).unwrap()).collect();
        let sources = [
            include_str!("main.rs"),
            include_str!("audit_mcp.rs"),
            include_str!("audit_consistency.rs"),
            include_str!("audit_index.rs"),
            include_str!("audit_prov.rs"),
            include_str!("audit_record_read.rs"),
            include_str!("audit_snapshot.rs"),
            include_str!("audit_stream.rs"),
            include_str!("audit_cut.rs"),
            include_str!("audit_watch.rs"),
            include_str!("bridge.rs"),
            include_str!("mcp.rs"),
            include_str!("one_command.rs"),
        ];
        for flag in sources.iter().flat_map(|s| flags_read(s)) {
            assert!(all.contains(&flag.as_str()), "--{flag} is read by the code but no command lists it");
        }
        // the switches and the flags read through a list rather than a literal call
        for flag in SWITCHES.iter().chain(["candidate-match", "known-concepts", "evolution-pairs-per-concept"].iter()) {
            assert!(all.contains(flag), "--{flag} is known to the parser but no command lists it");
        }
    }

    /// The body of `fn name` in a source: from its line to the first line that closes it.
    fn body<'a>(src: &'a str, name: &str) -> &'a str {
        let start = src.find(&format!("fn {name}(")).unwrap_or_else(|| panic!("no fn {name}"));
        let rest = &src[start..];
        &rest[..rest.find("\n}\n").unwrap_or(rest.len())]
    }

    /// Per command, not only over all of them: a flag taken off one command's list must fail here though another command lists it.
    #[test]
    fn each_command_lists_the_flags_of_its_own_function() {
        let main = include_str!("main.rs");
        let audit = include_str!("audit_mcp.rs");
        let consistency_src = include_str!("audit_consistency.rs");
        let index = include_str!("audit_index.rs");
        let prov = include_str!("audit_prov.rs");
        let stream = include_str!("audit_stream.rs");
        let cut = include_str!("audit_cut.rs");
        let watch = include_str!("audit_watch.rs");
        let one = include_str!("one_command.rs");
        for (command, src, function) in [
            ("mcp", one, "cmd_mcp"),
            ("audit-serve", audit, "graph_quality_args"),
            ("audit-serve", audit, "create_run"),
            ("audit-serve", audit, "with_profile"),
            ("apply", main, "cmd_apply"),
            ("update-doc", main, "cmd_update_doc"),
            ("root", main, "cmd_root"),
            ("dump-nodes", main, "cmd_dump_nodes"),
            ("dump-claims", main, "cmd_dump_claims"),
            ("node-table", main, "cmd_node_table"),
            ("diff", main, "cmd_diff"),
            ("timetravel", main, "cmd_timetravel"),
            ("timetravel-all", main, "cmd_timetravel_all"),
            ("cone", main, "cmd_cone"),
            ("verify", main, "cmd_verify"),
            ("tamper", main, "cmd_tamper"),
            ("emit-directive", main, "cmd_emit_directive"),
            ("emit-batch-directives", main, "cmd_emit_batch"),
            ("frontier", main, "cmd_frontier"),
            ("audit-snapshot", include_str!("audit_snapshot.rs"), "cli_args"),
            ("audit-verify", audit, "cmd_audit_verify"),
            ("audit-read", audit, "cmd_audit_read"),
            ("keygen", audit, "cmd_keygen"),
            ("audit-sign", audit, "cmd_audit_sign"),
            ("audit-proof", audit, "cmd_audit_proof"),
            ("audit-proof-verify", audit, "cmd_audit_proof_verify"),
            ("audit-consistency", consistency_src, "cmd_audit_consistency"),
            ("audit-consistency-verify", consistency_src, "cmd_audit_consistency_verify"),
            ("audit-checkpoint", consistency_src, "cmd_audit_checkpoint"),
            ("audit-witness-verify", consistency_src, "cmd_audit_witness_verify"),
            ("audit-index", index, "cmd_audit_index"),
            ("audit-prov", prov, "cmd_audit_prov"),
            ("audit-stream", stream, "cmd_audit_stream"),
            ("audit-stream", stream, "prepare_step"),
            ("audit-stream", stream, "cmd_audit_stream_batch"),
            ("audit-stream", stream, "finish"),
            ("audit-cut", cut, "export_step"),
            ("audit-cut", cut, "manifest_step"),
            ("audit-observation", cut, "cmd_audit_observation"),
            ("audit-watch", watch, "cmd_audit_watch"),
            ("watch", watch, "cmd_audit_watch"),
            ("audit-serve", audit, "start_audit_server"),
        ] {
            let known = known_flags(command).unwrap();
            for flag in flags_read(body(src, function)) {
                assert!(known.contains(&flag.as_str()), "{command} reads --{flag} but does not list it");
            }
        }
    }

    #[test]
    fn an_unknown_command_has_no_list() {
        assert!(known_flags("no-such-command").is_none());
    }

    #[test]
    fn long_flags_accept_space_and_equals_forms_identically() {
        let spaced =
            try_parse_args(vec!["--docs".into(), "./docs".into(), "--ask".into(), "What is the policy?".into(), "--pretty".into(), "pos0".into()]).unwrap();
        let equals = try_parse_args(vec!["--docs=./docs".into(), "--ask=What is the policy?".into(), "--pretty".into(), "pos0".into()]).unwrap();
        let mixed = try_parse_args(vec!["--docs=./docs".into(), "--ask".into(), "What is the policy?".into(), "--pretty".into(), "pos0".into()]).unwrap();
        for parsed in [&equals, &mixed] {
            assert_eq!(parsed.kv, spaced.kv);
            assert_eq!(parsed.sw, spaced.sw);
            assert_eq!(parsed.pos, spaced.pos);
        }
    }

    #[test]
    fn equals_flag_splits_on_first_equals_and_allows_empty_value() {
        let a = try_parse_args(vec!["--ask=a=b".into(), "--docs=c=d=e".into()]).unwrap();
        assert_eq!(a.get("ask"), Some("a=b"));
        assert_eq!(a.get("docs"), Some("c=d=e"));

        let empty_eq = try_parse_args(vec!["--ask=".into()]).unwrap();
        let empty_sp = try_parse_args(vec!["--ask".into(), "".into()]).unwrap();
        assert_eq!(empty_eq.get("ask"), Some(""));
        assert_eq!(empty_eq.kv, empty_sp.kv);
    }

    #[test]
    fn switch_with_equals_and_empty_flag_name_are_refused() {
        for bad in ["--pretty=true", "--pretty=false", "--pretty=", "--check=1", "--exclude-on-failure=true"] {
            let err = try_parse_args(vec![bad.into()]).err().unwrap_or_else(|| panic!("{bad} must be refused"));
            assert!(err.contains("takes no value"), "{bad}: {err}");
        }
        let empty_name = try_parse_args(vec!["--=val".into()]).err().expect("--=val must be refused");
        assert!(empty_name.contains("empty flag name"), "{empty_name}");
    }

    #[test]
    fn repeated_value_flags_are_recorded_as_duplicates() {
        let a = try_parse_args(vec!["--rules".into(), "r2r-audit-rules/6".into(), "--rules=r2r-audit-rules/5".into(), "--wal".into(), "a.wal".into()]).unwrap();
        assert_eq!(a.duplicates, vec!["rules".to_string()]);
    }
}
