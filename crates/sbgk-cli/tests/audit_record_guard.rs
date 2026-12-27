//! Integration tests for guarded single-slice `audit-read record` (CLI)
//! and `audit_record` (MCP), default redaction, historical `r2r-audit-genesis/1` `[withheld]`
//! overlap masking (including adjacent, nested, and partial-overlap revocations), role
//! enforcement, strict guard precedence, error-message sanitization, and torn-tail refusals.

use sbgk_core::audit::onto::AuditOntology;
use sbgk_core::audit::state::{AuditState, GenesisSpec};
use sbgk_core::audit::Scope;
use sbgk_core::hash::to_hex;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_sbgk");
const YUCE: &str = env!("CARGO_BIN_EXE_yuce");
const W1: &str = "synthetic-swarm-token-0001";
const GB: &str = "synthetic-builder-token-0001";
const OWN: &str = "synthetic-owner-token-0001";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static UNIQUE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let nonce = format!(
            "{}-{}",
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
            UNIQUE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let dir = std::env::temp_dir().join(format!("sbgk_record_guard_{tag}_{}_{nonce}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn p(&self, name: &str) -> String {
        self.0.join(name).display().to_string()
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn write(&self, name: &str, content: &str) -> String {
        let p = self.0.join(name);
        std::fs::write(&p, content).unwrap();
        p.display().to_string()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run_cli(bin: &str, args: &[&str]) -> (Option<i32>, Value, String) {
    let out = Command::new(bin).args(args).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    let parsed = serde_json::from_str(&stdout).unwrap_or_else(|_| json!({"raw_stdout": stdout}));
    (out.status.code(), parsed, stderr)
}

fn assert_pure_error(v: &Value, expected_code: &str) {
    let obj = v.as_object().unwrap_or_else(|| panic!("expected JSON object error: {v}"));
    assert_eq!(obj.len(), 2, "fail-closed error envelope must have only status and error: {v}");
    assert_eq!(v["status"], json!("error"), "{v}");
    let err = v["error"].as_object().unwrap_or_else(|| panic!("missing error object: {v}"));
    assert_eq!(err.len(), 2, "error object must have only code and message: {v}");
    assert_eq!(v["error"]["code"], json!(expected_code), "{v}");
    assert!(v["error"]["message"].as_str().is_some_and(|m| !m.is_empty()), "{v}");
}

fn assert_no_substrings(v: &Value, forbidden: &[&str]) {
    let serialized = serde_json::to_string(v).unwrap();
    for needle in forbidden {
        assert!(!needle.is_empty());
        assert!(!serialized.contains(needle), "unexpected substring {needle:?} leaked in {serialized}");
    }
}

fn assert_no_10byte_leak(v: &Value, secret: &str) {
    assert!(secret.len() >= 10);
    let serialized = serde_json::to_string(v).unwrap();
    for i in 0..=(secret.len() - 10) {
        let sub = &secret[i..i + 10];
        assert!(!serialized.contains(sub), "leaked 10-byte secret substring {sub:?} in {serialized}");
    }
}

fn flip_first_hex(head: &str) -> String {
    match head.strip_prefix('0') {
        Some(rest) => format!("1{rest}"),
        None => format!("0{}", &head[1..]),
    }
}

struct LiveServer {
    child: Child,
    port: u16,
}

impl LiveServer {
    fn start(args: &[&str]) -> Self {
        let mut child = Command::new(BIN)
            .args(["audit-serve", "--profile", "custom", "--listen", "127.0.0.1:0"])
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
        if line.is_empty() {
            let mut err = String::new();
            child.stderr.take().unwrap().read_to_string(&mut err).unwrap();
            panic!("audit-serve exited before listening: {err}");
        }
        let hello: Value = serde_json::from_str(&line).unwrap_or_else(|e| panic!("server hello {line:?}: {e}"));
        assert_eq!(hello["status"], "listening", "{hello}");
        let port = hello["port"].as_u64().unwrap() as u16;
        Self { child, port }
    }
}

impl Drop for LiveServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct McpClient {
    w: TcpStream,
    r: BufReader<TcpStream>,
    id: u64,
}

impl McpClient {
    fn connect(port: u16, token: &str) -> Self {
        let w = TcpStream::connect(("127.0.0.1", port)).unwrap();
        w.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        w.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        let r = BufReader::new(w.try_clone().unwrap());
        let mut c = Self { w, r, id: 0 };
        let init = c.rpc("initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}, "auth_token": token}));
        assert_eq!(init["result"]["serverInfo"]["name"], "sbgk-audit", "{init}");
        c
    }

    fn rpc(&mut self, method: &str, params: Value) -> Value {
        self.id += 1;
        writeln!(self.w, "{}", json!({"jsonrpc": "2.0", "id": self.id, "method": method, "params": params})).unwrap();
        self.w.flush().unwrap();
        let mut line = String::new();
        assert!(self.r.read_line(&mut line).unwrap() > 0, "server closed connection");
        serde_json::from_str(&line).unwrap()
    }

    fn call_raw(&mut self, tool: &str, args: Value) -> Value {
        self.rpc("tools/call", json!({"name": tool, "arguments": args}))
    }

    fn call(&mut self, tool: &str, args: Value) -> Value {
        let r = self.call_raw(tool, args);
        if r.get("error").is_some() {
            return r["error"].clone();
        }
        r["result"]["structuredContent"].clone()
    }
}

fn write_server_files(dir: &TempDir) -> (String, String) {
    let subjects = dir.write(
        "subjects.json",
        &json!({"subjects": [
            {"token": W1, "role": "swarm", "id": "w1"},
            {"token": GB, "role": "builder", "id": "gb"},
            {"token": OWN, "role": "owner", "id": "own"}
        ]})
        .to_string(),
    );
    let questions = dir.write("questions.json", &json!([{"id": "RQ1", "text": "What is established?", "about": ["dose"]}]).to_string());
    (subjects, questions)
}

#[test]
fn rules_3_4_5_default_redaction_explicit_raw_and_cli_mcp_parity() {
    for rules_ver in ["r2r-audit-rules/3", "r2r-audit-rules/4", "r2r-audit-rules/5"] {
        let dir = TempDir::new(&rules_ver.replace('/', "_"));
        let wal = dir.path("run.wal");
        let wal_str = dir.p("run.wal");

        let secret_quote = "CONFIDENTIAL_TRIAL_SPAN_ALPHA_918273.";
        let standing_quote = "Independent standing observation BETA_445566.";
        let doc_a = format!("Header.\n{secret_quote}\nMiddle.\n{standing_quote}\n");
        let doc_notice = "Retraction notice for confidential span.\n";

        let mut state = AuditState::prepare_from_docs(
            &AuditOntology::base(),
            &format!("run-{rules_ver}"),
            vec![("doc_a".into(), doc_a.as_bytes().to_vec()), ("notice".into(), doc_notice.as_bytes().to_vec())],
        )
        .unwrap();
        state.set_rules_version(rules_ver).unwrap();
        state.start_journal(&wal, &GenesisSpec::default()).unwrap();

        let scope = Scope { docs: vec!["doc_a".into(), "notice".into()], topic: None, ranges: Vec::new() };
        // Deliberately echo the withdrawn quote inside both `terms` and `local_id` to verify zero depth leaks!
        let rep = state.submit_records_id(
            "sub-1",
            "w1",
            "t1",
            &scope,
            &[
                json!({
                    "kind": "observe",
                    "local_id": format!("loc_{secret_quote}"),
                    "doc_id": "doc_a",
                    "exact_quote": secret_quote,
                    "terms": [secret_quote, "TRIAL_SPAN_ALPHA_918273"]
                }),
                json!({
                    "kind": "observe",
                    "local_id": "o_keep",
                    "doc_id": "doc_a",
                    "exact_quote": standing_quote,
                    "terms": ["standing"]
                }),
                json!({
                    "kind": "claim",
                    "local_id": "c_dep",
                    "text": "Claim resting on withdrawn span.",
                    "subject": "dose",
                    "stance": "reported",
                    "based_on": [format!("loc_{secret_quote}")]
                }),
            ],
        );
        assert!(rep.error.is_none(), "{rules_ver}: {:?}", rep.error);
        let (o_gone, o_keep) = (rep.accepted[0], rep.accepted[1]);

        if rules_ver == "r2r-audit-rules/3" {
            state.revoke_observation("own", &o_gone).unwrap();
        } else {
            state.revoke_observation_for("own", &o_gone, "notice").unwrap();
        }

        let expected_run_id = state.run_id().to_string();
        let expected_head = to_hex(&state.wal_head().unwrap());
        let expected_entries = state.entries().unwrap();
        drop(state);

        let wal_bytes_before = std::fs::read(&wal).unwrap();

        // 1. CLI default (redacted) on ungrounded observe.
        let (code, cli_redacted, stderr) = run_cli(
            YUCE,
            &["audit-read", "record", "--wal", &wal_str, "--record", &o_gone.short(), "--expect-run-id", &expected_run_id, "--expect-wal-head", &expected_head],
        );
        assert_eq!(code, Some(0), "{rules_ver}: {cli_redacted} {stderr}");
        assert_eq!(cli_redacted["status"], "RECORD");
        assert_eq!(cli_redacted["run_id"], expected_run_id);
        assert_eq!(cli_redacted["wal_head"], expected_head);
        assert_eq!(cli_redacted["entry_count"], expected_entries);
        assert_eq!(cli_redacted["grounded"], false);
        assert_eq!(cli_redacted["quote_redacted"], true);
        assert!(cli_redacted.get("quote").is_none(), "hidden observe must omit quote: {cli_redacted}");
        assert_eq!(cli_redacted["dependents_direct"], 1, "structural dependents_direct preserved: {cli_redacted}");
        assert_eq!(cli_redacted["projection"]["grounded"], false);
        assert_eq!(cli_redacted["quote_binding"]["cause"], "withdrawn");
        if rules_ver != "r2r-audit-rules/3" {
            assert_eq!(cli_redacted["quote_binding"]["reason_source_id"], "notice");
        }
        let body_obj = cli_redacted["body"].as_object().unwrap();
        assert_eq!(body_obj.get("kind").and_then(Value::as_str), Some("observe"));
        assert_eq!(body_obj.get("doc_id").and_then(Value::as_str), Some("doc_a"));
        assert!(body_obj.get("exact_quote").is_none() && body_obj.get("terms").is_none() && body_obj.get("local_id").is_none(), "{cli_redacted}");
        assert_no_10byte_leak(&cli_redacted, secret_quote);

        // 2. CLI explicit `--include-withdrawn-text` restores legacy raw text while preserving slice metadata.
        let (code, cli_raw, stderr) = run_cli(BIN, &["audit-read", "record", "--wal", &wal_str, "--record", &to_hex(&o_gone.0), "--include-withdrawn-text"]);
        assert_eq!(code, Some(0), "{rules_ver}: {cli_raw} {stderr}");
        assert_eq!(cli_raw["grounded"], false);
        assert_eq!(cli_raw["quote_redacted"], false);
        assert_eq!(cli_raw["quote"], secret_quote);
        assert_eq!(cli_raw["body"]["exact_quote"], secret_quote);
        assert_eq!(cli_raw["run_id"], expected_run_id);
        assert_eq!(cli_raw["wal_head"], expected_head);
        assert_eq!(cli_raw["entry_count"], expected_entries);

        // 3. Standing independent observe stays unmasked and preserves its terms and local_id.
        let (code, cli_standing, _) = run_cli(BIN, &["audit-read", "record", "--wal", &wal_str, "--record", &to_hex(&o_keep.0)]);
        assert_eq!(code, Some(0));
        assert_eq!(
            (cli_standing["grounded"].as_bool(), cli_standing["quote_redacted"].as_bool(), cli_standing["quote"].as_str()),
            (Some(true), Some(false), Some(standing_quote))
        );
        assert_eq!(cli_standing["terms"], json!(["standing"]));
        assert_eq!(cli_standing["body"]["terms"], json!(["standing"]));
        assert!(cli_standing.get("withheld").is_none());

        // 4. WAL bytes untouched after CLI reads.
        assert_eq!(std::fs::read(&wal).unwrap(), wal_bytes_before, "CLI reads must not modify WAL bytes");

        // 5. Start a live `audit-serve` under the same `rules_ver` and verify MCP role checks,
        //    default redaction, explicit raw owner access, and byte-for-byte CLI parity.
        let docs_dir = dir.path("docs");
        std::fs::create_dir_all(&docs_dir).unwrap();
        std::fs::write(docs_dir.join("doc_a.md"), &doc_a).unwrap();
        std::fs::write(docs_dir.join("notice.md"), doc_notice).unwrap();
        let live_wal = dir.p("live.wal");
        let (subjects, questions) = write_server_files(&dir);
        let live_run_id = format!("live-{rules_ver}");
        let server = LiveServer::start(&[
            "--wal",
            &live_wal,
            "--docs",
            &docs_dir.display().to_string(),
            "--run-id",
            &live_run_id,
            "--rules",
            rules_ver,
            "--subjects",
            &subjects,
            "--questions",
            &questions,
        ]);
        let mut w1 = McpClient::connect(server.port, W1);
        let mut gb = McpClient::connect(server.port, GB);
        let mut own = McpClient::connect(server.port, OWN);

        let (live_obs_id, live_claim_id) = loop {
            let t = w1.call("audit_acquire", json!({"max_wait_ms": 0}));
            assert_eq!(t["kind"], "EXTEND", "{t}");
            let doc_key = t["key"].as_str().unwrap().strip_prefix("doc:").unwrap().split('#').next().unwrap().to_string();
            let pfx = t["local_id_prefix"].as_str().unwrap();
            if t["prompt"].as_str().unwrap().contains(secret_quote) {
                let sub = w1.call(
                    "audit_submit",
                    json!({
                        "task_id": t["task_id"],
                        "lines": [
                            {
                                "kind": "observe",
                                "local_id": format!("{pfx}o1"),
                                "doc_id": doc_key,
                                "exact_quote": secret_quote,
                                "terms": [secret_quote]
                            },
                            {
                                "kind": "claim",
                                "local_id": format!("{pfx}c1"),
                                "text": "Claim resting on withdrawn span.",
                                "subject": "dose",
                                "stance": "reported",
                                "based_on": [format!("{pfx}o1")]
                            }
                        ]
                    }),
                );
                assert_eq!(sub["status"], "COMMITTED", "{sub}");
                break (sub["accepted"][0].as_str().unwrap().to_string(), sub["accepted"][1].as_str().unwrap().to_string());
            } else {
                assert_eq!(w1.call("audit_submit", json!({"task_id": t["task_id"], "lines": []}))["status"], "COMMITTED");
            }
        };
        let rev = own.call("audit_revoke", json!({"record": live_obs_id}));
        assert_eq!(rev["status"], "REVOKED", "{rev}");

        // Non-Owner roles receive JSON-RPC -32003 (FORBIDDEN) for both default and redact_withdrawn=false.
        for client in [&mut w1, &mut gb] {
            let r1 = client.call("audit_record", json!({"record": live_obs_id}));
            assert_eq!(r1["code"], -32003, "non-owner must be FORBIDDEN: {r1}");
            let r2 = client.call("audit_record", json!({"record": live_obs_id, "redact_withdrawn": false}));
            assert_eq!(r2["code"], -32003, "non-owner with redact_withdrawn=false must be FORBIDDEN: {r2}");
        }

        let live_wal_before_reads = std::fs::read(&live_wal).unwrap();
        let status = own.call("audit_status", json!({"telemetry": true}));
        let live_head = status["wal_head"].as_str().unwrap().to_string();
        let mcp_redacted = own.call("audit_record", json!({"record": live_obs_id, "expect_run_id": live_run_id, "expect_wal_head": live_head}));
        assert_eq!((mcp_redacted["grounded"].as_bool(), mcp_redacted["quote_redacted"].as_bool()), (Some(false), Some(true)), "{mcp_redacted}");
        assert!(mcp_redacted.get("quote").is_none());
        assert_no_10byte_leak(&mcp_redacted, secret_quote);

        let mcp_raw =
            own.call("audit_record", json!({"record": live_obs_id, "expect_run_id": live_run_id, "expect_wal_head": live_head, "redact_withdrawn": false}));
        assert_eq!((mcp_raw["quote_redacted"].as_bool(), mcp_raw["quote"].as_str()), (Some(false), Some(secret_quote)), "{mcp_raw}");

        let mcp_claim = own.call("audit_record", json!({"record": live_claim_id}));
        assert_eq!(std::fs::read(&live_wal).unwrap(), live_wal_before_reads, "MCP audit_record must not write WAL bytes");
        drop((w1, gb, own, server));

        let (c1, cli_after_redacted, _) = run_cli(BIN, &["audit-read", "record", "--wal", &live_wal, "--record", &live_obs_id]);
        let (c2, cli_after_raw, _) = run_cli(BIN, &["audit-read", "record", "--wal", &live_wal, "--record", &live_obs_id, "--include-withdrawn-text"]);
        let (c3, cli_after_claim, _) = run_cli(BIN, &["audit-read", "record", "--wal", &live_wal, "--record", &live_claim_id]);
        assert_eq!((c1, c2, c3), (Some(0), Some(0), Some(0)));
        assert_eq!(cli_after_redacted, mcp_redacted, "{rules_ver}: CLI and MCP redacted observe must match identically");
        assert_eq!(cli_after_raw, mcp_raw, "{rules_ver}: CLI and MCP raw observe must match identically");
        assert_eq!(cli_after_claim, mcp_claim, "{rules_ver}: CLI and MCP claim must match identically");
    }
}

#[test]
fn rules_5_occurrence_withdrawal_and_version_replaced_redaction() {
    let dir = TempDir::new("rules5_occ_and_ver");
    let wal = dir.path("run.wal");
    let wal_str = dir.p("run.wal");

    let rep_quote = "REPEAT_SPAN_DOSE_5MG_TOKEN.";
    let doc_a = format!("Trial 1: {rep_quote}\nTrial 2: {rep_quote}\n");
    let first_at = doc_a.find(rep_quote).unwrap();
    let second_at = doc_a.rfind(rep_quote).unwrap();
    assert_ne!(first_at, second_at);
    let doc_v = "Version one text VERSION_OLD_SPAN_998877.\n";
    let notice = "Notice retracting first occurrence.\n";

    let mut state = AuditState::prepare_from_docs(
        &AuditOntology::base(),
        "run-rules5-occ",
        vec![("a".into(), doc_a.as_bytes().to_vec()), ("v".into(), doc_v.as_bytes().to_vec()), ("notice".into(), notice.as_bytes().to_vec())],
    )
    .unwrap();
    state.set_rules_version("r2r-audit-rules/5").unwrap();
    state.start_journal(&wal, &GenesisSpec::default()).unwrap();

    let scope = Scope { docs: vec!["a".into(), "v".into(), "notice".into()], topic: None, ranges: Vec::new() };
    let rep = state.submit_records_id(
        "sub-occ",
        "w1",
        "t1",
        &scope,
        &[
            json!({"kind": "observe", "local_id": "o1", "doc_id": "a", "exact_quote": rep_quote, "quote_at": first_at, "terms": [rep_quote]}),
            json!({"kind": "observe", "local_id": "o2", "doc_id": "a", "exact_quote": rep_quote, "quote_at": second_at, "terms": ["trial2"]}),
            json!({"kind": "observe", "local_id": "ov", "doc_id": "v", "exact_quote": "VERSION_OLD_SPAN_998877.", "terms": ["VERSION_OLD_SPAN_998877."]}),
        ],
    );
    assert!(rep.error.is_none(), "{:?}", rep.error);
    let (o1, o2, ov) = (rep.accepted[0], rep.accepted[1], rep.accepted[2]);

    state.withdraw_text_at_for("own", "a", rep_quote, first_at, "notice").unwrap();
    state.put_document("own", "v", b"Version two completely new text.\n").unwrap();
    drop(state);

    // 1. Withdrawn occurrence 1 is redacted; structural `quote_at` is preserved in closed body.
    let (c1, r1, _) = run_cli(BIN, &["audit-read", "record", "--wal", &wal_str, "--record", &to_hex(&o1.0)]);
    assert_eq!(c1, Some(0));
    assert_eq!((r1["grounded"].as_bool(), r1["quote_redacted"].as_bool()), (Some(false), Some(true)));
    assert!(r1.get("quote").is_none());
    assert_eq!(r1["body"]["quote_at"], json!(first_at));
    assert_eq!(r1["quote_binding"]["cause"], "withdrawn");
    assert_eq!(r1["quote_binding"]["reason_source_id"], "notice");
    assert_no_10byte_leak(&r1, rep_quote);

    // 2. Independent occurrence 2 in the SAME document stands unmasked with its terms/local_id intact.
    let (c2, r2, _) = run_cli(BIN, &["audit-read", "record", "--wal", &wal_str, "--record", &to_hex(&o2.0)]);
    assert_eq!(c2, Some(0));
    assert_eq!((r2["grounded"].as_bool(), r2["quote_redacted"].as_bool(), r2["quote"].as_str()), (Some(true), Some(false), Some(rep_quote)));
    assert_eq!(r2["body"]["exact_quote"], rep_quote);
    assert_eq!(r2["terms"], json!(["trial2"]));
    assert_eq!(r2["body"]["terms"], json!(["trial2"]));
    assert!(r2.get("withheld").is_none());

    // 3. `version_replaced` observe is also redacted by default, and raw with `--include-withdrawn-text`.
    let (cv, rv, _) = run_cli(BIN, &["audit-read", "record", "--wal", &wal_str, "--record", &to_hex(&ov.0)]);
    assert_eq!(cv, Some(0));
    assert_eq!((rv["grounded"].as_bool(), rv["quote_redacted"].as_bool()), (Some(false), Some(true)));
    assert!(rv.get("quote").is_none());
    assert_eq!(rv["quote_binding"]["cause"], "version_replaced");
    assert_no_10byte_leak(&rv, "VERSION_OLD_SPAN_998877.");

    let (cv_raw, rv_raw, _) = run_cli(BIN, &["audit-read", "record", "--wal", &wal_str, "--record", &to_hex(&ov.0), "--include-withdrawn-text"]);
    assert_eq!(cv_raw, Some(0));
    assert_eq!((rv_raw["quote_redacted"].as_bool(), rv_raw["quote"].as_str()), (Some(false), Some("VERSION_OLD_SPAN_998877.")));
}

#[test]
fn historical_genesis1_masks_overlapping_standing_quote_and_body_only_on_same_doc_and_version() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../sbgk-core/tests/data/unattested_3592a94.wal");
    assert!(fixture.exists(), "shipped historical r2r-audit-genesis/1 WAL must exist at {}", fixture.display());

    let dir = TempDir::new("genesis1_mask");
    let wal = dir.path("g1.wal");
    let wal_str = dir.p("g1.wal");
    std::fs::copy(&fixture, &wal).unwrap();

    let narrow_tok = "G1_REVOKED_INNER_7392AB.";
    let wide_quote = format!("Prefix {narrow_tok} Omega.");
    let disjoint_quote = "Disjoint same doc G1_OTHER_991122.";
    let doc_g1_v1 = format!("{wide_quote}\n{disjoint_quote}\n");
    let doc_other = format!("Other document copy: {narrow_tok}\n");

    let mut state = AuditState::open(&wal).unwrap();
    assert!(!state.is_v3(), "fixture must be historical sbgk-session-log/2 (genesis/1)");
    state.put_document("owner", "doc_g1", doc_g1_v1.as_bytes()).unwrap();
    state.put_document("owner", "doc_other", doc_other.as_bytes()).unwrap();

    let scope = Scope { docs: vec!["doc_g1".into(), "doc_other".into()], topic: None, ranges: Vec::new() };
    let rep = state.submit_records_id(
        "sub-g1",
        "w1",
        "t_g1",
        &scope,
        &[
            json!({"kind": "observe", "local_id": "o_narrow", "doc_id": "doc_g1", "exact_quote": narrow_tok, "terms": [narrow_tok]}),
            json!({"kind": "observe", "local_id": "o_wide", "doc_id": "doc_g1", "exact_quote": wide_quote, "terms": [narrow_tok, "Omega"]}),
            json!({"kind": "observe", "local_id": "o_disjoint", "doc_id": "doc_g1", "exact_quote": disjoint_quote, "terms": ["Disjoint"]}),
            json!({"kind": "observe", "local_id": "o_other", "doc_id": "doc_other", "exact_quote": narrow_tok, "terms": ["other"]}),
        ],
    );
    assert!(rep.error.is_none(), "{:?}", rep.error);
    let (o_narrow, o_wide, o_disjoint, o_other) = (rep.accepted[0], rep.accepted[1], rep.accepted[2], rep.accepted[3]);

    assert_eq!(state.revoke_observation("owner", &o_narrow).unwrap(), 0);
    assert!(!state.is_grounded(&o_narrow));
    assert!(state.is_grounded(&o_wide));
    drop(state);

    // 1. Revoked narrow observe is fully redacted.
    let (c, r_narrow, _) = run_cli(BIN, &["audit-read", "record", "--wal", &wal_str, "--record", &to_hex(&o_narrow.0)]);
    assert_eq!(c, Some(0));
    assert_eq!((r_narrow["grounded"].as_bool(), r_narrow["quote_redacted"].as_bool()), (Some(false), Some(true)));
    assert!(r_narrow.get("quote").is_none());
    assert_eq!(r_narrow["quote_binding"]["cause"], "revoked");
    assert_no_10byte_leak(&r_narrow, narrow_tok);

    // 2. Standing wider observe overlapping same (doc, version) masks [withheld] in BOTH quote AND closed body,
    //    and omits arbitrary `terms` and `local_id`.
    let (c, r_wide, _) = run_cli(BIN, &["audit-read", "record", "--wal", &wal_str, "--record", &to_hex(&o_wide.0)]);
    assert_eq!(c, Some(0));
    assert_eq!((r_wide["grounded"].as_bool(), r_wide["quote_redacted"].as_bool()), (Some(true), Some(false)));
    assert_eq!(r_wide["quote"], "Prefix [withheld] Omega.");
    assert_eq!(r_wide["body"]["exact_quote"], "Prefix [withheld] Omega.");
    assert_eq!(r_wide["terms"], json!([]));
    assert!(r_wide["body"].get("terms").is_none() && r_wide["body"].get("local_id").is_none(), "{r_wide}");
    assert_eq!(r_wide["withheld"], json!([[7, 7 + narrow_tok.len()]]));
    assert_no_10byte_leak(&r_wide, narrow_tok);

    // 3. Explicit `--include-withdrawn-text` restores unmasked legacy reading (including terms and local_id).
    let (c, r_wide_raw, _) = run_cli(BIN, &["audit-read", "record", "--wal", &wal_str, "--record", &to_hex(&o_wide.0), "--include-withdrawn-text"]);
    assert_eq!(c, Some(0));
    assert_eq!(r_wide_raw["quote"], wide_quote);
    assert_eq!(r_wide_raw["body"]["exact_quote"], wide_quote);
    assert_eq!(r_wide_raw["terms"], json!([narrow_tok, "Omega"]));
    assert_eq!(r_wide_raw["body"]["terms"], json!([narrow_tok, "Omega"]));
    assert!(r_wide_raw.get("withheld").is_none());

    // 4. Disjoint same-doc observe and other-doc exact copy remain completely unmasked with terms/local_id intact.
    let (c, r_disjoint, _) = run_cli(BIN, &["audit-read", "record", "--wal", &wal_str, "--record", &to_hex(&o_disjoint.0)]);
    assert_eq!(c, Some(0));
    assert_eq!(r_disjoint["quote"], disjoint_quote);
    assert_eq!(r_disjoint["terms"], json!(["Disjoint"]));
    assert_eq!(r_disjoint["body"]["terms"], json!(["Disjoint"]));
    assert!(r_disjoint.get("withheld").is_none());

    let (c, r_other, _) = run_cli(BIN, &["audit-read", "record", "--wal", &wal_str, "--record", &to_hex(&o_other.0)]);
    assert_eq!(c, Some(0));
    assert_eq!(r_other["quote"], narrow_tok);
    assert_eq!(r_other["terms"], json!(["other"]));
    assert_eq!(r_other["body"]["terms"], json!(["other"]));
    assert!(r_other.get("withheld").is_none());

    // 5. Version isolation: a new version of doc_g1 containing narrow_tok at the same byte offset is NOT masked by v1!
    let mut state = AuditState::open(&wal).unwrap();
    let doc_g1_v2 = format!("Prefix {narrow_tok} Version2.\n");
    state.put_document("owner", "doc_g1", doc_g1_v2.as_bytes()).unwrap();
    let rep_v2 = state.submit_records_id(
        "sub-g1-v2",
        "w1",
        "t_g1_v2",
        &Scope { docs: vec!["doc_g1".into()], topic: None, ranges: Vec::new() },
        &[json!({"kind": "observe", "local_id": "o_v2", "doc_id": "doc_g1", "exact_quote": narrow_tok, "terms": ["v2_term"]})],
    );
    assert!(rep_v2.error.is_none(), "{:?}", rep_v2.error);
    let o_v2 = rep_v2.accepted[0];
    drop(state);

    let (c, r_v2, _) = run_cli(BIN, &["audit-read", "record", "--wal", &wal_str, "--record", &to_hex(&o_v2.0)]);
    assert_eq!(c, Some(0));
    assert_eq!((r_v2["grounded"].as_bool(), r_v2["quote"].as_str()), (Some(true), Some(narrow_tok)));
    assert_eq!(r_v2["terms"], json!(["v2_term"]));
    assert_eq!(r_v2["body"]["terms"], json!(["v2_term"]));
    assert!(r_v2.get("withheld").is_none(), "revoked v1 span must not mask v2 observe: {r_v2}");
}

/// Adjacent, nested, and partial-overlap revocations under
/// `r2r-audit-genesis/1` must NEVER leak component strings via `terms`, `body.terms`, or `local_id`,
/// while ordinary standing observes keep their fields and explicit raw access restores everything.
#[test]
fn genesis1_adjacent_nested_and_partial_overlap_never_leak_via_terms_or_local_id() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../sbgk-core/tests/data/unattested_3592a94.wal");
    assert!(fixture.exists(), "shipped historical r2r-audit-genesis/1 WAL must exist");

    let dir = TempDir::new("genesis1_adjacent");
    let wal = dir.path("g1_adj.wal");
    let wal_str = dir.p("g1_adj.wal");
    std::fs::copy(&fixture, &wal).unwrap();

    let mut state = AuditState::open(&wal).unwrap();
    // 1. Adjacent: "start PIECE_ONEPIECE_TWO end"
    state.put_document("owner", "doc_adj", b"start PIECE_ONEPIECE_TWO end\nCLEAN_STANDING_SPAN\n").unwrap();
    // 2. Nested: "alpha NEST_OUTER_NEST_INNER omega"
    state.put_document("owner", "doc_nest", b"alpha NEST_OUTER_NEST_INNER omega\n").unwrap();
    // 3. Partial intersection: "start PART_ONEPART_TWO end" (revoke "start PART_ONE" + "PART_TWO"; standing "ONEPART_TWO end")
    state.put_document("owner", "doc_part", b"start PART_ONEPART_TWO end\n").unwrap();

    let scope = Scope { docs: vec!["doc_adj".into(), "doc_nest".into(), "doc_part".into()], topic: None, ranges: Vec::new() };
    let rep = state.submit_records_id(
        "sub-overlap",
        "w1",
        "t_adj",
        &scope,
        &[
            // Adjacent
            json!({"kind": "observe", "local_id": "adj_1", "doc_id": "doc_adj", "exact_quote": "PIECE_ONE", "terms": ["PIECE_ONE"]}),
            json!({"kind": "observe", "local_id": "adj_2", "doc_id": "doc_adj", "exact_quote": "PIECE_TWO", "terms": ["PIECE_TWO"]}),
            json!({
                "kind": "observe",
                "local_id": "loc_PIECE_ONE_PIECE_TWO",
                "doc_id": "doc_adj",
                "exact_quote": "start PIECE_ONEPIECE_TWO end",
                "terms": ["PIECE_ONE", "PIECE_TWO"]
            }),
            // Ordinary standing control in same document
            json!({
                "kind": "observe",
                "local_id": "clean_local_id",
                "doc_id": "doc_adj",
                "exact_quote": "CLEAN_STANDING_SPAN",
                "terms": ["clean_term"]
            }),
            // Nested
            json!({"kind": "observe", "local_id": "nest_1", "doc_id": "doc_nest", "exact_quote": "NEST_OUTER_NEST_INNER", "terms": []}),
            json!({"kind": "observe", "local_id": "nest_2", "doc_id": "doc_nest", "exact_quote": "NEST_INNER", "terms": []}),
            json!({
                "kind": "observe",
                "local_id": "loc_NEST_INNER",
                "doc_id": "doc_nest",
                "exact_quote": "alpha NEST_OUTER_NEST_INNER omega",
                "terms": ["NEST_OUTER_", "NEST_INNER", "NEST_OUTER_NEST_INNER"]
            }),
            // Partial overlap
            json!({"kind": "observe", "local_id": "part_1", "doc_id": "doc_part", "exact_quote": "start PART_ONE", "terms": []}),
            json!({"kind": "observe", "local_id": "part_2", "doc_id": "doc_part", "exact_quote": "PART_TWO", "terms": []}),
            json!({
                "kind": "observe",
                "local_id": "loc_ONE_PART_TWO",
                "doc_id": "doc_part",
                "exact_quote": "ONEPART_TWO end",
                "terms": ["PART_ONE", "ONE", "PART_TWO"]
            }),
        ],
    );
    assert!(rep.error.is_none(), "{:?}", rep.error);
    let ids = rep.accepted;
    let (adj_1, adj_2, adj_wide, clean_ctl) = (ids[0], ids[1], ids[2], ids[3]);
    let (nest_1, nest_2, nest_wide) = (ids[4], ids[5], ids[6]);
    let (part_1, part_2, part_wide) = (ids[7], ids[8], ids[9]);

    for revoked in [adj_1, adj_2, nest_1, nest_2, part_1, part_2] {
        assert_eq!(state.revoke_observation("owner", &revoked).unwrap(), 0);
    }
    for standing in [adj_wide, clean_ctl, nest_wide, part_wide] {
        assert!(state.is_grounded(&standing), "genesis/1 keeps wide/disjoint observes standing");
    }
    drop(state);

    // Case 1: Adjacent revocations -> zero PIECE_ONE / PIECE_TWO anywhere in full JSON.
    let (c, r_adj, _) = run_cli(BIN, &["audit-read", "record", "--wal", &wal_str, "--record", &to_hex(&adj_wide.0)]);
    assert_eq!(c, Some(0));
    assert_eq!(r_adj["quote"], "start [withheld] end");
    assert_eq!(r_adj["body"]["exact_quote"], "start [withheld] end");
    assert_eq!(r_adj["terms"], json!([]));
    assert!(r_adj["body"].get("terms").is_none() && r_adj["body"].get("local_id").is_none(), "{r_adj}");
    assert_no_substrings(&r_adj, &["PIECE_ONE", "PIECE_TWO", "loc_"]);

    // Case 2: Nested revocations -> zero NEST_OUTER / NEST_INNER anywhere in full JSON.
    let (c, r_nest, _) = run_cli(BIN, &["audit-read", "record", "--wal", &wal_str, "--record", &to_hex(&nest_wide.0)]);
    assert_eq!(c, Some(0));
    assert_eq!(r_nest["quote"], "alpha [withheld] omega");
    assert_eq!(r_nest["body"]["exact_quote"], "alpha [withheld] omega");
    assert_eq!(r_nest["terms"], json!([]));
    assert!(r_nest["body"].get("terms").is_none() && r_nest["body"].get("local_id").is_none(), "{r_nest}");
    assert_no_substrings(&r_nest, &["NEST_OUTER", "NEST_INNER", "loc_"]);

    // Case 3: Partial intersection -> zero PART_ONE / PART_TWO / ONEPART anywhere in full JSON.
    let (c, r_part, _) = run_cli(BIN, &["audit-read", "record", "--wal", &wal_str, "--record", &to_hex(&part_wide.0)]);
    assert_eq!(c, Some(0));
    assert_eq!(r_part["quote"], "[withheld] end");
    assert_eq!(r_part["body"]["exact_quote"], "[withheld] end");
    assert_eq!(r_part["terms"], json!([]));
    assert!(r_part["body"].get("terms").is_none() && r_part["body"].get("local_id").is_none(), "{r_part}");
    assert_no_substrings(&r_part, &["PART_ONE", "PART_TWO", "ONEPART", "loc_"]);

    // Control 1: Ordinary standing observe in the same genesis/1 journal preserves terms and local_id.
    let (c, r_clean, _) = run_cli(BIN, &["audit-read", "record", "--wal", &wal_str, "--record", &to_hex(&clean_ctl.0)]);
    assert_eq!(c, Some(0));
    assert_eq!(r_clean["quote"], "CLEAN_STANDING_SPAN");
    assert_eq!(r_clean["terms"], json!(["clean_term"]));
    assert_eq!(r_clean["body"]["terms"], json!(["clean_term"]));
    assert!(r_clean.get("withheld").is_none());

    // Control 2: Explicit `--include-withdrawn-text` restores full raw view on adjacent record.
    let (c, r_adj_raw, _) = run_cli(BIN, &["audit-read", "record", "--wal", &wal_str, "--record", &to_hex(&adj_wide.0), "--include-withdrawn-text"]);
    assert_eq!(c, Some(0));
    assert_eq!(r_adj_raw["quote"], "start PIECE_ONEPIECE_TWO end");
    assert_eq!(r_adj_raw["terms"], json!(["PIECE_ONE", "PIECE_TWO"]));
    assert_eq!(r_adj_raw["body"]["terms"], json!(["PIECE_ONE", "PIECE_TWO"]));
    assert!(r_adj_raw.get("withheld").is_none());
}

#[test]
fn strict_guard_ordering_sanitized_errors_and_torn_wal_tail() {
    let dir = TempDir::new("strict_guards");
    let wal = dir.path("sentinel_wal_filename.wal");
    let wal_str = wal.display().to_string();

    let real_run_id = "run-strict-secret-id-9911";
    let mut state = AuditState::prepare_from_docs(&AuditOntology::base(), real_run_id, vec![("d".into(), b"Alpha text here.\n".to_vec())]).unwrap();
    state.start_journal(&wal, &GenesisSpec::default()).unwrap();
    let rep = state.submit_records_id(
        "sub-1",
        "w1",
        "t1",
        &Scope { docs: vec!["d".into()], topic: None, ranges: Vec::new() },
        &[json!({"kind": "observe", "local_id": "o1", "doc_id": "d", "exact_quote": "Alpha text here."})],
    );
    assert!(rep.error.is_none(), "{:?}", rep.error);
    let o1 = rep.accepted[0];
    let true_head = to_hex(&state.wal_head().unwrap());
    let wrong_head = flip_first_hex(&true_head);
    let unknown_id = "f".repeat(64);
    drop(state);

    let bad_tok_sentinel = "SENTINEL_BAD_RECORD_TOKEN_XYZ";
    let bad_run_sentinel = "SENTINEL_EXPECTED_RUN_XYZ";

    // --- CLI checks (including error-message sanitization) ---
    let (c, out, _) = run_cli(BIN, &["audit-read", "record", "--wal", &wal_str, "--record", bad_tok_sentinel, "--expect-wal-head", "NOT_LOWER_HEX"]);
    assert_eq!(c, Some(1));
    assert_pure_error(&out, "BAD_ARGUMENT");
    assert_no_substrings(&out, &[bad_tok_sentinel, "NOT_LOWER_HEX", "sentinel_wal_filename", real_run_id, &true_head]);

    let (c, out, _) = run_cli(BIN, &["audit-read", "record", "--wal", &wal_str]);
    assert_eq!(c, Some(1));
    assert_pure_error(&out, "BAD_ARGUMENT");
    assert_no_substrings(&out, &["sentinel_wal_filename"]);

    let (c, out, _) = run_cli(BIN, &["audit-read", "record", "--record", &to_hex(&o1.0)]);
    assert_eq!(c, Some(1));
    assert_pure_error(&out, "BAD_ARGUMENT");

    let (c, out, _) = run_cli(BIN, &["audit-read", "record", "--wal", &wal_str, "--record", &to_hex(&o1.0), "--limit", "5"]);
    assert_eq!(c, Some(1));
    assert_pure_error(&out, "BAD_ARGUMENT");
    assert_no_substrings(&out, &["--limit", "sentinel_wal_filename"]);

    // Misplaced record-only flags on non-record `audit-read` subcommands fail (exit 2).
    let (c, _, stderr) = run_cli(BIN, &["audit-read", "status", "--wal", &wal_str, "--include-withdrawn-text"]);
    assert_eq!(c, Some(2), "{stderr}");
    let (c, _, stderr) = run_cli(BIN, &["audit-read", "status", "--wal", &wal_str, "--expect-run-id", real_run_id]);
    assert_eq!(c, Some(2), "{stderr}");

    // RUN_ID_MISMATCH fires BEFORE HEAD_MISMATCH and BEFORE BAD_TARGET_IDENTIFIER, and leaks neither run_id nor sentinels!
    let (c, out, _) = run_cli(
        BIN,
        &["audit-read", "record", "--wal", &wal_str, "--record", bad_tok_sentinel, "--expect-run-id", bad_run_sentinel, "--expect-wal-head", &wrong_head],
    );
    assert_eq!(c, Some(1));
    assert_pure_error(&out, "RUN_ID_MISMATCH");
    assert_no_substrings(&out, &[real_run_id, bad_run_sentinel, &true_head, &wrong_head, bad_tok_sentinel, "sentinel_wal_filename"]);

    // HEAD_MISMATCH fires BEFORE BAD_TARGET_IDENTIFIER, and leaks neither actual wal_head nor expected head!
    let (c, out, _) = run_cli(
        BIN,
        &["audit-read", "record", "--wal", &wal_str, "--record", bad_tok_sentinel, "--expect-run-id", real_run_id, "--expect-wal-head", &wrong_head],
    );
    assert_eq!(c, Some(1));
    assert_pure_error(&out, "HEAD_MISMATCH");
    assert_no_substrings(&out, &[&true_head, &wrong_head, real_run_id, bad_tok_sentinel, "sentinel_wal_filename"]);

    // Target resolution errors after matching expectations — never echo raw record token!
    let (c, out, _) = run_cli(
        BIN,
        &["audit-read", "record", "--wal", &wal_str, "--record", bad_tok_sentinel, "--expect-run-id", real_run_id, "--expect-wal-head", &true_head],
    );
    assert_eq!(c, Some(1));
    assert_pure_error(&out, "BAD_TARGET_IDENTIFIER");
    assert_no_substrings(&out, &[bad_tok_sentinel, real_run_id, &true_head]);

    let (c, out, _) =
        run_cli(BIN, &["audit-read", "record", "--wal", &wal_str, "--record", &unknown_id, "--expect-run-id", real_run_id, "--expect-wal-head", &true_head]);
    assert_eq!(c, Some(1));
    assert_pure_error(&out, "UNKNOWN_TARGET_RECORD");
    assert_no_substrings(&out, &[&unknown_id, real_run_id, &true_head]);

    // --- MCP checks on live `audit-serve` ---
    let docs_dir = dir.path("docs");
    std::fs::create_dir_all(&docs_dir).unwrap();
    std::fs::write(docs_dir.join("d.md"), "Alpha text here.\n").unwrap();
    let live_wal = dir.p("live_strict.wal");
    let (subjects, questions) = write_server_files(&dir);
    let server = LiveServer::start(&[
        "--wal",
        &live_wal,
        "--docs",
        &docs_dir.display().to_string(),
        "--run-id",
        real_run_id,
        "--subjects",
        &subjects,
        "--questions",
        &questions,
    ]);
    let mut own = McpClient::connect(server.port, OWN);
    let live_head = own.call("audit_status", json!({"telemetry": true}))["wal_head"].as_str().unwrap().to_string();
    let live_wrong_head = flip_first_hex(&live_head);

    // Unknown arguments and wrong types -> BAD_ARGUMENT before RUN_ID_MISMATCH, with zero echo!
    let unknown_key_sentinel = "sentinel_unknown_key_991";
    for bad_args in [
        json!({"record": to_hex(&o1.0), unknown_key_sentinel: true}),
        json!({"record": 123, "expect_run_id": bad_run_sentinel}),
        json!({"record": to_hex(&o1.0), "expect_run_id": 42}),
        json!({"record": to_hex(&o1.0), "expect_wal_head": "ABCDEF".repeat(10)}),
        json!({"record": to_hex(&o1.0), "expect_wal_head": 99}),
        json!({"record": to_hex(&o1.0), "redact_withdrawn": "false"}),
        json!({"record": to_hex(&o1.0), "redact_withdrawn": null}),
        json!({}),
    ] {
        let reply = own.call_raw("audit_record", bad_args.clone());
        assert_eq!(reply["result"]["isError"], json!(true), "{bad_args}: {reply}");
        let sc = &reply["result"]["structuredContent"];
        assert_pure_error(sc, "BAD_ARGUMENT");
        assert_no_substrings(sc, &[unknown_key_sentinel, bad_run_sentinel, "ABCDEF", real_run_id, &live_head]);
    }

    // Expectation mismatch before target lookup — zero actual run_id, wal_head, or raw token echo!
    let err_run = own.call("audit_record", json!({"record": bad_tok_sentinel, "expect_run_id": bad_run_sentinel, "expect_wal_head": live_wrong_head}));
    assert_pure_error(&err_run, "RUN_ID_MISMATCH");
    assert_no_substrings(&err_run, &[real_run_id, bad_run_sentinel, &live_head, &live_wrong_head, bad_tok_sentinel]);

    let err_head = own.call("audit_record", json!({"record": bad_tok_sentinel, "expect_run_id": real_run_id, "expect_wal_head": live_wrong_head}));
    assert_pure_error(&err_head, "HEAD_MISMATCH");
    assert_no_substrings(&err_head, &[&live_head, &live_wrong_head, real_run_id, bad_tok_sentinel]);

    let err_tok = own.call("audit_record", json!({"record": bad_tok_sentinel, "expect_run_id": real_run_id, "expect_wal_head": live_head}));
    assert_pure_error(&err_tok, "BAD_TARGET_IDENTIFIER");
    assert_no_substrings(&err_tok, &[bad_tok_sentinel, real_run_id, &live_head]);

    let err_unk = own.call("audit_record", json!({"record": unknown_id, "expect_run_id": real_run_id, "expect_wal_head": live_head}));
    assert_pure_error(&err_unk, "UNKNOWN_TARGET_RECORD");
    assert_no_substrings(&err_unk, &[&unknown_id, real_run_id, &live_head]);
    drop((own, server));

    // --- Torn WAL tail & corrupt WAL checks (zero path or replay-message leak) ---
    let torn_wal = dir.path("sentinel_torn_name.wal");
    let mut torn_bytes = std::fs::read(&wal).unwrap();
    torn_bytes.extend_from_slice(b"{\"partial_frame\":\"SENTINEL_TORN_PAYLOAD\"");
    std::fs::write(&torn_wal, torn_bytes).unwrap();
    let (c, out, _) = run_cli(BIN, &["audit-read", "record", "--wal", &torn_wal.display().to_string(), "--record", &to_hex(&o1.0)]);
    assert_eq!(c, Some(1));
    assert_pure_error(&out, "TORN_WAL_TAIL");
    assert_no_substrings(&out, &["sentinel_torn_name", "SENTINEL_TORN_PAYLOAD", real_run_id, &true_head]);

    let corrupt_wal = dir.path("sentinel_corrupt_name.wal");
    std::fs::write(&corrupt_wal, b"SENTINEL_CORRUPT_PAYLOAD_LINE\n").unwrap();
    let (c, out, _) = run_cli(BIN, &["audit-read", "record", "--wal", &corrupt_wal.display().to_string(), "--record", &to_hex(&o1.0)]);
    assert_eq!(c, Some(1));
    assert_pure_error(&out, "WAL_VERIFICATION_FAILED");
    assert_no_substrings(&out, &["sentinel_corrupt_name", "SENTINEL_CORRUPT_PAYLOAD"]);
}
