//! Event tape acceptance tests (L1-L3, Role::Relay, and fail-closed GateVerdict)
//! executed against the live `yuce` binary, live TCP `audit-serve`, live `mcp-bridge`, and `yuce-verify.mjs`.

use sbgk_core::audit::sign::NoteSigner;
use sbgk_core::audit::trees;
use sbgk_core::hash::{from_hex, sha256, to_hex};
use sbgk_core::jcs::to_jcs;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const YUCE: &str = env!("CARGO_BIN_EXE_yuce");
const SWARM_TOKEN: &str = "synthetic-swarm-token-0001";
const SCRIBE_TOKEN: &str = "synthetic-scribe-token-0002";
const RELAY_TOKEN: &str = "synthetic-relay-token-0003";
const OWNER_TOKEN: &str = "synthetic-owner-token-0004";

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let ts = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("yuce_c1_{tag}_{}_{}_{}", std::process::id(), ts, n));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn verifier_mjs() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../verifier/yuce-verify/dist/yuce-verify.mjs")
}

fn run_yuce(args: &[&str]) -> (i32, Value, String) {
    let out = Command::new(YUCE).args(args).output().expect("start yuce");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let parsed = serde_json::from_str::<Value>(stdout.trim()).unwrap_or_else(|_| json!({"raw_stdout": stdout}));
    (code, parsed, stderr)
}

fn run_yuce_verify(args: &[&str]) -> (i32, Value, String) {
    let mjs = verifier_mjs();
    let out = Command::new("node").arg(&mjs).args(args).output().expect("start node yuce-verify.mjs");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let parsed = serde_json::from_str::<Value>(stdout.trim()).unwrap_or_else(|_| json!({"raw_stdout": stdout}));
    (code, parsed, stderr)
}

fn generate_key(dir: &Path, name: &str) -> (PathBuf, String, NoteSigner) {
    let key_path = dir.join(format!("{name}.key"));
    let (code, res, err) = run_yuce(&["keygen", "--name", name, "--out", key_path.to_str().unwrap()]);
    assert_eq!(code, 0, "keygen failed: {res} {err}");
    let vkey = res["verifier_key"].as_str().expect("verifier_key").to_string();
    let signer = NoteSigner::parse(&std::fs::read_to_string(&key_path).unwrap()).expect("parse NoteSigner");
    (key_path, vkey, signer)
}

fn sign_tape_head(signer: &NoteSigner, anchor: &Value) -> String {
    signer.sign(&format!("YUCE-TAPE-HEAD/1\n{}\n", to_jcs(anchor))).expect("sign tape head note")
}

struct LiveAuditServer {
    child: Child,
    addr: String,
}

impl LiveAuditServer {
    fn start(dir: &Path, wal: &Path, scribe_vkey: &str, journal_key: Option<&Path>, external_bytes: bool) -> Self {
        Self::configured(dir, wal, scribe_vkey, journal_key, external_bytes, false)
    }

    fn configured(dir: &Path, wal: &Path, scribe_vkey: &str, journal_key: Option<&Path>, external_bytes: bool, builder: bool) -> Self {
        let subjects_path = dir.join("test_subjects.json");
        let mut subjects = vec![
            json!({"id":"agent-w1","role":"swarm","token":SWARM_TOKEN}),
            json!({"id":"agent-w2","role":"swarm","token":"synthetic-swarm-token-0005"}),
            json!({"id":"agent-w3","role":"swarm","token":"synthetic-swarm-token-0007"}),
            json!({"id":"scribe-1","role":"scribe","token":SCRIBE_TOKEN}),
            json!({"id":"peer-relay","role":"relay","token":RELAY_TOKEN}),
            json!({"id":"run-owner","role":"owner","token":OWNER_TOKEN}),
        ];
        if builder {
            subjects.push(json!({"id":"builder-1","role":"builder","token":"synthetic-builder-token-0006"}));
        }
        std::fs::write(&subjects_path, serde_json::to_vec(&json!({"subjects":subjects})).unwrap()).unwrap();
        let questions_path = dir.join("questions.json");
        std::fs::write(
            &questions_path,
            serde_json::to_vec(&json!([
                {"id": "RQ1", "text": "What policy limit or action is recorded?", "about": ["Refund", "order", "limit", "USD"]}
            ]))
            .unwrap(),
        )
        .unwrap();
        let mut cmd = Command::new(YUCE);
        cmd.args([
            "audit-serve",
            "--listen",
            "127.0.0.1:0",
            "--wal",
            wal.to_str().unwrap(),
            "--run-id",
            "c1-live-run",
            "--subjects",
            subjects_path.to_str().unwrap(),
            "--questions",
            questions_path.to_str().unwrap(),
            "--profile",
            "custom",
            "--build-scope",
            if builder { "full" } else { "none" },
            "--scribe-pubkey",
            scribe_vkey,
        ]);
        if builder {
            let docs = dir.join("docs");
            std::fs::create_dir_all(&docs).unwrap();
            std::fs::write(docs.join("policy.txt"), "Refund limit for orders.").unwrap();
            cmd.arg("--docs").arg(docs);
        } else {
            cmd.args(["--empty-start", "--reading-only"]);
        }
        if let Some(k) = journal_key {
            cmd.args(["--signing-key", k.to_str().unwrap()]);
        }
        if external_bytes {
            cmd.args(["--external-excerpt-bytes", "--tape-dir"]).arg(dir.join("tape"));
        }
        let mut child = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().expect("spawn audit-serve");
        let mut first = String::new();
        BufReader::new(child.stdout.take().unwrap()).read_line(&mut first).unwrap();
        if first.trim().is_empty() {
            let mut err = String::new();
            if let Some(mut se) = child.stderr.take() {
                use std::io::Read;
                let _ = se.read_to_string(&mut err);
            }
            let _ = child.kill();
            let _ = child.wait();
            panic!("audit-serve failed to start: {err}");
        }
        let hello: Value = serde_json::from_str(&first).unwrap_or_else(|e| panic!("bad audit-serve hello {first:?}: {e}"));
        let port = hello["port"].as_u64().expect("audit-serve port");
        Self { child, addr: format!("127.0.0.1:{port}") }
    }
}

impl Drop for LiveAuditServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct RpcClient {
    w: TcpStream,
    r: BufReader<TcpStream>,
    next_id: u64,
}

impl RpcClient {
    fn connect(addr: &str, token: &str) -> Self {
        let stream = TcpStream::connect(addr).expect("connect to audit-serve");
        stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let rd = stream.try_clone().unwrap();
        let mut c = Self { w: stream, r: BufReader::new(rd), next_id: 0 };
        let init = c.rpc("initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}, "auth_token": token}));
        assert!(init.get("error").is_none(), "initialize refused: {init}");
        c
    }

    fn rpc(&mut self, method: &str, params: Value) -> Value {
        self.next_id += 1;
        writeln!(self.w, "{}", json!({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params})).unwrap();
        self.w.flush().unwrap();
        let mut line = String::new();
        self.r.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("invalid JSON-RPC response {line:?}: {e}"))
    }

    fn call_raw(&mut self, tool: &str, args: Value) -> Value {
        self.rpc("tools/call", json!({"name": tool, "arguments": args}))
    }

    fn call(&mut self, tool: &str, args: Value) -> Value {
        let rep = self.call_raw(tool, args);
        assert!(rep.get("error").is_none(), "tool {tool} returned JSON-RPC error: {rep}");
        rep["result"]["structuredContent"].clone()
    }
}

/// Minimal real TCP upstream MCP tool server to test mcp-bridge scribe interception and fail-closed gating.
struct UpstreamToolServer {
    addr: String,
    calls: Arc<Mutex<Vec<String>>>,
}

impl UpstreamToolServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        let calls = Arc::new(Mutex::new(Vec::new()));
        let calls_bg = Arc::clone(&calls);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let calls_conn = Arc::clone(&calls_bg);
                std::thread::spawn(move || {
                    let rd = stream.try_clone().unwrap();
                    let mut w = stream;
                    for line in BufReader::new(rd).lines().map_while(Result::ok) {
                        if line.trim().is_empty() {
                            continue;
                        }
                        let msg: Value = match serde_json::from_str(&line) {
                            Ok(v) => v,
                            Err(_) => continue,
                        };
                        let id = msg.get("id").cloned();
                        let method = msg["method"].as_str().unwrap_or("");
                        let resp = match method {
                            "initialize" => {
                                json!({"jsonrpc": "2.0", "id": id, "result": {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "upstream-tools", "version": "1.0"}}})
                            }
                            "tools/list" => json!({"jsonrpc": "2.0", "id": id, "result": {"tools": [
                                {"name": "lookup_policy", "description": "Read policy text", "inputSchema": {"type": "object"}},
                                {"name": "read_secret", "description": "Read card secret", "inputSchema": {"type": "object"}},
                                {"name": "send_wire", "description": "Irreversible wire transfer", "inputSchema": {"type": "object"}}
                            ]}}),
                            "tools/call" => {
                                let name = msg["params"]["name"].as_str().unwrap_or("").to_string();
                                calls_conn.lock().unwrap().push(name.clone());
                                if name == "without_reply" {
                                    continue;
                                }
                                let payload = msg["params"]["arguments"]["reply"].as_str().unwrap_or("ok");
                                json!({"jsonrpc": "2.0", "id": id, "result": {"content": [{"type": "text", "text": payload}], "structuredContent": {"status": "OK", "tool": name, "text": payload}}})
                            }
                            _ => {
                                if id.is_none() {
                                    continue;
                                }
                                json!({"jsonrpc": "2.0", "id": id, "result": {}})
                            }
                        };
                        if writeln!(w, "{resp}").and_then(|_| w.flush()).is_err() {
                            break;
                        }
                    }
                });
            }
        });
        Self { addr, calls }
    }
}

struct BridgeProc {
    child: Child,
    w: Option<ChildStdin>,
    r: BufReader<ChildStdout>,
    id: u64,
}

impl BridgeProc {
    fn start(args: &[&str]) -> Self {
        Self::start_with_token(args, None)
    }

    fn start_with_token(args: &[&str], token: Option<&str>) -> Self {
        let mut cmd = Command::new(YUCE);
        cmd.env_remove("SBGK_MCP_TOKEN");
        if let Some(t) = token {
            cmd.env("SBGK_MCP_TOKEN", t);
        }
        let mut child =
            cmd.arg("mcp-bridge").args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn().expect("spawn mcp-bridge");
        let w = child.stdin.take();
        let r = BufReader::new(child.stdout.take().unwrap());
        Self { child, w, r, id: 0 }
    }

    fn rpc(&mut self, method: &str, params: Value) -> Value {
        self.id += 1;
        let w = self.w.as_mut().unwrap();
        writeln!(w, "{}", json!({"jsonrpc": "2.0", "id": self.id, "method": method, "params": params})).unwrap();
        w.flush().unwrap();
        let mut line = String::new();
        self.r.read_line(&mut line).unwrap();
        assert!(!line.trim().is_empty(), "mcp-bridge exited or returned empty line on {method}");
        serde_json::from_str(&line).unwrap()
    }

    fn finish(mut self) {
        drop(self.w.take());
        let status = self.child.wait().unwrap();
        assert!(status.success(), "mcp-bridge exited with {status}");
    }
}

impl Drop for BridgeProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// Retain a canonical WAL chain and correct request hashes. This ensures
// malicious heads and documents reach the independent L2/L3 checks.
fn rewrite_prefix(wal: &Path, dst: &Path, kind: &str, change: impl FnOnce(&mut Value)) {
    rewrite_nth(wal, dst, kind, 1, change);
}

fn rewrite_nth(wal: &Path, dst: &Path, kind: &str, mut nth: usize, change: impl FnOnce(&mut Value)) {
    let mut lines = String::new();
    for line in std::fs::read_to_string(wal).unwrap().lines() {
        let mut frame: Value = serde_json::from_str(line).unwrap();
        if frame["body"]["command"]["kind"] == kind && (kind != "put_document" || frame["body"]["command"]["tape_proof"].is_object()) {
            nth -= 1;
        }
        if nth == 0 {
            let b = &mut frame["body"];
            change(&mut b["command"]);
            b["request_hash"] = json!(to_hex(&sha256(to_jcs(&json!(["r2r-audit-request/1", b["actor"], b["command"]])).as_bytes())));
            frame["header"]["body_hash"] = json!(to_hex(&sha256(format!("R2R-FRAME-BODY/2\0{}", to_jcs(&frame["body"])).as_bytes())));
            frame["hash"] = json!(to_hex(&sha256(format!("R2R-FRAME-HDR/2\0{}", to_jcs(&frame["header"])).as_bytes())));
            lines.push_str(&to_jcs(&frame));
            lines.push('\n');
            std::fs::write(dst, lines).unwrap();
            return;
        }
        lines.push_str(line);
        lines.push('\n');
    }
    panic!("no frame of kind {kind}");
}

#[test]
fn st02_agent_cannot_forge_scribe_head_or_bypass_tape_proof() {
    let dir = temp_dir("st02");
    let wal = dir.join("run.wal");
    let tape_dir = dir.join("tape");
    let (scribe_key_path, scribe_vkey, _scribe_signer) = generate_key(&dir, "scribe-1");
    let (journal_key_path, journal_vkey, _) = generate_key(&dir, "journal-1");

    let srv = LiveAuditServer::configured(&dir, &wal, &scribe_vkey, Some(&journal_key_path), false, true);
    let upstream = UpstreamToolServer::start();

    // 1. Agent (Role::Swarm) cannot call scribe or document-ingestion tools (-32003 FORBIDDEN).
    let mut agent = RpcClient::connect(&srv.addr, SWARM_TOKEN);
    for forbidden in ["audit_append_tape_head", "audit_put_tape_excerpt", "audit_put_document", "audit_record_gate_verdict"] {
        let rep = agent.call_raw(forbidden, json!({}));
        assert_eq!(rep["error"]["code"].as_i64(), Some(-32003), "agent must be forbidden from {forbidden}: {rep}");
    }

    let mut builder = RpcClient::connect(&srv.addr, "synthetic-builder-token-0006");
    let before = std::fs::read(&wal).unwrap();
    for tool in ["audit_append_tape_head", "audit_put_document", "audit_put_tape_excerpt", "audit_record_gate_verdict"] {
        assert_eq!(builder.call_raw(tool, json!({}))["error"]["code"], -32003);
    }
    assert_eq!(before, std::fs::read(&wal).unwrap());

    // 2. Relay (Role::Relay) cannot append tape_head and cannot put a `tape:*` document without tape_proof.
    let mut relay = RpcClient::connect(&srv.addr, RELAY_TOKEN);
    assert_eq!(relay.call_raw("audit_append_tape_head", json!({}))["error"]["code"].as_i64(), Some(-32003));
    let bypass = relay.call("audit_put_document", json!({"doc_id": "tape:c1-live-run:1-2", "text": "forged excerpt"}));
    assert_eq!(bypass["status"], "error", "tape:* put_document without tape_proof must fail: {bypass}");

    // 3. Even Role::Scribe with a rogue unpinned Ed25519 key is refused by the kernel.
    let mut scribe_rpc = RpcClient::connect(&srv.addr, SCRIBE_TOKEN);
    let (_, rogue_vkey, rogue_signer) = generate_key(&dir, "rogue-scribe");
    let fake_event = sha256(b"fake-event");
    let fake_root = to_hex(&trees::log_root(&[fake_event]));
    let genesis = scribe_rpc.call("audit_status", json!({"telemetry":true}))["genesis_hash"].clone();
    let rogue_anchor = json!({
        "consistency_from_prev": [],
        "format": "yuce-tape-head/1",
        "genesis_hash": genesis,
        "prev_tape_root": "0".repeat(64),
        "prev_tape_size": 0,
        "run_id": "c1-live-run",
        "scribe_id": "scribe-1",
        "scribe_pubkey": rogue_vkey,
        "tape_root": fake_root,
         "tape_id":"c1-live-run","channel_counts":{"mcp.tools":0,"msg.in":0,"msg.out":0,"gate":0},"open_requests":[],
        "tape_size": 1
    });
    let rogue_sig = sign_tape_head(&rogue_signer, &rogue_anchor);
    let refused = scribe_rpc.call("audit_append_tape_head", json!({"anchor": rogue_anchor, "scribe_sig": rogue_sig}));
    assert_eq!(refused["status"], "error", "unpinned scribe key must be refused: {refused}");

    // 4. Legitimate external scribe process (`mcp-bridge`) records tape + blobs, anchors signed tape_head, and commits excerpt with tape_proof.
    let mut bridge = BridgeProc::start(&[
        "--connect",
        &upstream.addr,
        "--audit-connect",
        &srv.addr,
        "--agent-id",
        "agent-w1",
        "--tape-dir",
        tape_dir.to_str().unwrap(),
        "--run-id",
        "c1-live-run",
        "--scribe-key",
        scribe_key_path.to_str().unwrap(),
        "--scribe-token",
        SCRIBE_TOKEN,
        "--excerpt-all-tools",
    ]);
    let init = bridge.rpc("initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}}));
    assert!(init.get("error").is_none(), "{init}");
    let tool_res = bridge.rpc("tools/call", json!({"name": "lookup_policy", "arguments": {"reply": "Refund limit for order #101 is 200 USD."}}));
    assert_eq!(tool_res["result"]["structuredContent"]["status"], "OK", "{tool_res}");
    bridge.finish();

    let sealed = scribe_rpc.call("audit_seal", json!({}));
    assert_eq!(sealed["status"], "SEALED", "{sealed}");
    let seal_frame = sealed["log_size"].as_u64().unwrap();
    let checkpoint = PathBuf::from(format!("{}.checkpoints", wal.display())).join(format!("seal-{seal_frame}.txt"));
    assert!(checkpoint.is_file(), "signed C2SP checkpoint missing at {}", checkpoint.display());

    // 5. Independent verifier L1-L3 confirms tape, signed tape_head under C2SP checkpoint, and excerpt Merkle proof.
    let (v_code, report, v_err) = run_yuce_verify(&[
        "tape",
        tape_dir.to_str().unwrap(),
        "--wal",
        wal.to_str().unwrap(),
        "--expect-checkpoint",
        checkpoint.to_str().unwrap(),
        "--key",
        &journal_vkey,
        "--json",
    ]);
    assert_eq!(v_code, 0, "yuce-verify tape failed: {report} {v_err}");
    assert_eq!(report["verdict"], "PASS", "{report}");
    assert_eq!(report["levels"]["L1"]["result"], "PASS", "{report}");
    assert_eq!(report["levels"]["L2"]["result"], "PASS", "{report}");
    assert_eq!(report["levels"]["L3"]["result"], "PASS", "{report}");
    let ex = &report["levels"]["L3"]["excerpts"][0];
    assert_eq!(ex["bundle_bytes"], "retained_inline_in_wal");
    assert_eq!(ex["support_status"], "uncited");
    let forged = dir.join("forged.wal");
    let verify_forged = || run_yuce_verify(&["tape", tape_dir.to_str().unwrap(), "--wal", forged.to_str().unwrap(), "--json"]);
    rewrite_prefix(&wal, &forged, "tape_head", |cmd| cmd["anchor"]["scribe_id"] = json!("changed"));
    let (code, rep, _) = verify_forged();
    assert_eq!(code, 1, "{rep}");
    assert_eq!(rep["first_failure"]["level"], "L2", "{rep}");
    assert_eq!(rep["first_failure"]["code"], "TAPE_HEAD_SIGNATURE", "{rep}");
    rewrite_prefix(&wal, &forged, "put_document", |cmd| cmd["tape_proof"]["events"][0]["audit_path"][0] = json!("0".repeat(64)));
    let (code, rep, _) = verify_forged();
    assert_eq!(code, 1, "{rep}");
    assert_eq!(rep["first_failure"]["level"], "L3", "{rep}");
    assert_eq!(rep["first_failure"]["code"], "TAPE_INCLUSION", "{rep}");
    rewrite_prefix(&wal, &forged, "put_document", |cmd| cmd["text"] = json!(format!("{}!", cmd["text"].as_str().unwrap())));
    let (code, rep, _) = verify_forged();
    assert_eq!(code, 1, "{rep}");
    assert_eq!(rep["first_failure"]["code"], "TAPE_EXCERPT_MISMATCH", "{rep}");
    let (code, rep, _) = run_yuce_verify(&[
        "tape",
        tape_dir.to_str().unwrap(),
        "--wal",
        wal.to_str().unwrap(),
        "--expect-checkpoint",
        checkpoint.to_str().unwrap(),
        "--key",
        &rogue_vkey,
        "--json",
    ]);
    assert_eq!(code, 1, "{rep}");
    assert_eq!(rep["first_failure"]["level"], "L2", "{rep}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn owner_snapshot_via_real_bridge_preserves_the_declared_arguments() {
    let dir = temp_dir("owner_bridge");
    let wal = dir.join("owner.wal");
    let (_, public, _) = generate_key(&dir, "scribe-1");
    let srv = LiveAuditServer::start(&dir, &wal, &public, None, true);
    let mut client =
        BridgeProc::start_with_token(&["--connect", &srv.addr, "--agent-id", "owner", "--allow-tools", "audit_snapshot,audit_record"], Some(OWNER_TOKEN));
    client.rpc("initialize", json!({"protocolVersion":"2025-06-18","capabilities":{}}));
    let mut direct = RpcClient::connect(&srv.addr, OWNER_TOKEN);
    for (tool, args) in [("audit_snapshot", json!({})), ("audit_record", json!({"record":"a".repeat(64)}))] {
        let res = client.rpc("tools/call", json!({"name":tool,"arguments":args}));
        let expected = direct.call_raw(tool, args);
        assert_eq!(res.get("result"), expected.get("result"), "{res} vs {expected}");
        assert_eq!(res.get("error"), expected.get("error"), "{res} vs {expected}");
        assert!(!res.to_string().contains("BAD_ARGUMENT"), "{res}");
        if tool == "audit_snapshot" {
            assert_eq!(res["result"]["structuredContent"]["verified"], true, "{res}");
        }
    }
    client.finish();
    drop(direct);
    drop(srv);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn relay_retry_recovers_external_offsets_without_reopening_admission() {
    let dir = temp_dir("relay_retry");
    let wal = dir.join("run.wal");
    let tape = dir.join("tape");
    let (key, pubkey, _) = generate_key(&dir, "scribe-1");
    let srv = LiveAuditServer::start(&dir, &wal, &pubkey, None, true);
    let upstream = UpstreamToolServer::start();
    let mut bridge = BridgeProc::start(&[
        "--connect",
        &upstream.addr,
        "--audit-connect",
        &srv.addr,
        "--agent-id",
        "agent-w1",
        "--tape-dir",
        tape.to_str().unwrap(),
        "--run-id",
        "c1-live-run",
        "--scribe-key",
        key.to_str().unwrap(),
        "--scribe-token",
        SCRIBE_TOKEN,
        "--excerpt-all-tools",
    ]);
    bridge.rpc("initialize", json!({"protocolVersion":"2025-06-18","capabilities":{}}));
    bridge.rpc("tools/call", json!({"name":"lookup_policy","arguments":{"reply":"Refund policy."}}));
    bridge.finish();
    let events = sbgk_core::audit::tape::read_tape_events(&tape.join("tape.jsonl")).unwrap();
    let (doc, raw, _) = sbgk_core::audit::tape::build_excerpt_and_proof(&tape, &events, 5, &[3, 4]).unwrap();
    let text = String::from_utf8(raw).unwrap();
    let unique = r#""status":"OK""#;
    assert_eq!(text.matches(unique).count(), 1);
    let at = text.rfind("Refund policy.").unwrap();
    let request = json!({"submission_id":"retry","task":"check","lines":[
        {"kind":"observe","local_id":"first","doc_id":doc,"exact_quote":unique},
        {"kind":"observe","local_id":"second","doc_id":doc,"exact_quote":"Refund policy.","quote_at":at}
    ]});
    let mut relay = RpcClient::connect(&srv.addr, RELAY_TOKEN);
    let mut expected = relay.call("audit_submit", request.clone());
    assert_eq!(expected["status"], "COMMITTED", "{expected}");
    assert_eq!(expected["accepted_count"], 2);
    assert_eq!(expected["replayed"], false);
    expected["replayed"] = json!(true);
    let frozen = std::fs::read(&wal).unwrap();
    assert_eq!(relay.call("audit_submit", request.clone()), expected);
    drop(relay);
    drop(srv);
    let (rc, report, err) = run_yuce(&["tape-scrub", "--tape-dir", tape.to_str().unwrap(), "--seq", "3"]);
    assert_eq!(rc, 0, "{report} {err}");
    for attach in [true, false] {
        let reopened = LiveAuditServer::start(&dir, &wal, &pubkey, None, attach);
        let mut peer = RpcClient::connect(&reopened.addr, RELAY_TOKEN);
        assert_eq!(peer.call("audit_submit", request.clone()), expected);
        for (field, value) in [("quote_at", json!(at + 1)), ("local_id", json!("other")), ("exact_quote", json!("Refund"))] {
            let mut changed = request.clone();
            changed["lines"][1][field] = value;
            assert_eq!(peer.call("audit_submit", changed)["code"], "IDEMPOTENCY_KEY_CONFLICT");
        }
        let mut changed = request.clone();
        changed["lines"][0]["quote_at"] = Value::Null;
        assert_eq!(peer.call("audit_submit", changed)["code"], "IDEMPOTENCY_KEY_CONFLICT");
        let mut new = request.clone();
        new["submission_id"] = json!("new");
        new["lines"][0]["quote_at"] = json!(text.find(unique).unwrap());
        assert_eq!(peer.call("audit_submit", new)["status"], "REPAIR_REQUIRED");
        assert_eq!(std::fs::read(&wal).unwrap(), frozen);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn st03_external_excerpt_scrub_erases_secret_while_preserving_standing_wal_and_two_axis_report() {
    let dir = temp_dir("st03");
    let wal = dir.join("run.wal");
    let tape_dir = dir.join("tape");
    let empty_docs = dir.join("empty_docs");
    std::fs::create_dir_all(&empty_docs).unwrap();
    let (scribe_key_path, scribe_vkey, _) = generate_key(&dir, "scribe-1");
    let (journal_key_path, journal_vkey, _) = generate_key(&dir, "journal-1");

    let srv = LiveAuditServer::start(&dir, &wal, &scribe_vkey, Some(&journal_key_path), true);
    let upstream = UpstreamToolServer::start();

    let secret_marker = "TOP_SECRET_CARD_PAN_4532_9988_7766_5544";
    let policy_quote = "Refund limit for tier-1 order #77 is 150 USD.";
    let long_reply = format!("{} {policy_quote}", "long event ".repeat(1200));

    let mut bridge = BridgeProc::start(&[
        "--connect",
        &upstream.addr,
        "--audit-connect",
        &srv.addr,
        "--agent-id",
        "agent-w1",
        "--tape-dir",
        tape_dir.to_str().unwrap(),
        "--run-id",
        "c1-live-run",
        "--scribe-key",
        scribe_key_path.to_str().unwrap(),
        "--scribe-token",
        SCRIBE_TOKEN,
        "--excerpt-all-tools",
    ]);
    bridge.rpc("initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}}));
    bridge.rpc("tools/call", json!({"name": "lookup_policy", "arguments": {"reply": long_reply}}));
    bridge.rpc("tools/call", json!({"name": "read_secret", "arguments": {"reply": secret_marker}}));
    bridge.rpc("tools/call", json!({"name": "lookup_policy", "arguments": {"reply": "Retired clause"}}));
    bridge.finish();

    // Agent acquires the first event-unit task (`1 excerpt = 1 whole reading unit`) and binds an observation + claim.
    let mut swarm = RpcClient::connect(&srv.addr, SWARM_TOKEN);
    let acq = swarm.call("audit_acquire", json!({"max_wait_ms": 500}));
    assert_eq!(acq["status"], "DIRECTIVE", "expected event reading directive: {acq}");
    let task_id = acq["task_id"].as_str().unwrap().to_string();
    let prompt = acq["prompt"].as_str().unwrap();
    assert!(prompt.contains(policy_quote), "directive prompt must show whole excerpt: {prompt}");
    let doc_id = acq["scope"]["docs"][0].as_str().unwrap().to_string();
    assert!(doc_id.starts_with("tape:"), "expected tape:* doc_id, got {doc_id}");

    // The upstream echoes the same bytes in request and response. Name the
    // response occurrence explicitly, just as a rules-5 reader must.
    let events = sbgk_core::audit::tape::read_tape_events(&tape_dir.join("tape.jsonl")).unwrap();
    let (expected_doc, raw, _) = sbgk_core::audit::tape::build_excerpt_and_proof(&tape_dir, &events, 5, &[3, 4]).unwrap();
    assert_eq!(doc_id, expected_doc);
    let text = String::from_utf8(raw).unwrap();
    assert!(prompt.contains(&text), "an excerpt is one complete task");
    let at = text.rfind(policy_quote).unwrap();
    assert_eq!(acq["kind"], "EXTEND");
    let mut other = RpcClient::connect(&srv.addr, "synthetic-swarm-token-0005");
    let second = other.call("audit_acquire", json!({}));
    assert_eq!(second["kind"], "EXTEND");
    assert_eq!(second["scope"]["docs"], json!(["tape:c1-live-run:5-6"]));
    assert_ne!(second["task_id"], task_id);
    assert!(second["prompt"].as_str().unwrap().contains(secret_marker));
    let mut last = RpcClient::connect(&srv.addr, "synthetic-swarm-token-0007");
    let third = last.call("audit_acquire", json!({}));
    assert_eq!(third["scope"]["docs"], json!(["tape:c1-live-run:7-8"]));
    assert_eq!(third["kind"], "EXTEND");
    assert_ne!(swarm.call("audit_acquire", json!({}))["status"], "DIRECTIVE");
    let mut relay = RpcClient::connect(&srv.addr, RELAY_TOKEN);
    let sub = relay.call(
        "audit_submit",
        json!({
            "task": "event-bind-1",
            "lines": [
                {"kind": "observe", "local_id": "o1", "doc_id": doc_id, "exact_quote": policy_quote, "quote_at": at},
                {"kind": "claim", "local_id": "c1", "text": "Order #77 refund limit is 150 USD", "subject": "order.77.refund_limit", "predicate": "equals", "object": "150 USD", "stance": "confirmed", "based_on": ["o1"]}
            ]
        }),
    );
    assert_eq!(sub["status"], "COMMITTED", "direct relay submit over external excerpt failed: {sub}");
    let claim_id = sub["accepted"][1].as_str().unwrap().to_string();
    let _ = swarm.call("audit_release", json!({"task_id": task_id}));
    let _ = other.call("audit_release", json!({"task_id":second["task_id"]}));
    let _ = last.call("audit_release", json!({"task_id":third["task_id"]}));

    let (retired, raw, _) = sbgk_core::audit::tape::build_excerpt_and_proof(&tape_dir, &events, 9, &[7, 8]).unwrap();
    let at_old = String::from_utf8(raw).unwrap().rfind("Retired clause").unwrap();
    let observed = relay.call(
        "audit_submit",
        json!({"task":"old","lines":[{"kind":"observe","local_id":"old1",
        "doc_id":retired,"exact_quote":"Retired clause","quote_at":at_old}]}),
    );
    assert_eq!(observed["status"], "COMMITTED", "{observed}");
    let wd = relay.call("audit_withdraw_text", json!({"doc_id":retired,"exact_quote":"Retired clause","reason_source_id":doc_id}));
    assert_eq!(wd["status"], "REVOKED", "{wd}");
    let sealed = relay.call("audit_seal", json!({}));
    assert_eq!(sealed["status"], "SEALED", "{sealed}");
    let cp = PathBuf::from(format!("{}.checkpoints", wal.display())).join(format!("seal-{}.txt", sealed["log_size"]));
    let tape_arg = format!("c1-live-run={}", tape_dir.join("tape.jsonl").display());
    let (code, journal, err) = run_yuce_verify(&[
        "journal",
        wal.to_str().unwrap(),
        "--docs",
        empty_docs.to_str().unwrap(),
        "--tape",
        &tape_arg,
        "--checkpoint",
        cp.to_str().unwrap(),
        "--witness-key",
        &journal_vkey,
        "--json",
    ]);
    assert_eq!(code, 0, "{journal} {err}");
    assert_eq!(journal["checkpoint_verified"], true);
    assert_eq!(journal["excerpts"][0]["bundle_bytes"], "present_verified");
    assert_eq!(journal["excerpts"][2]["support_status"], "withdrawn");
    let mut inspector = RpcClient::connect(&srv.addr, OWNER_TOKEN);
    let frozen = std::fs::read(&wal).unwrap();
    let present = inspector.call("audit_snapshot", json!({}));
    let qid = sub["accepted"][0].as_str().unwrap();
    let old_id = observed["accepted"][0].as_str().unwrap();
    assert_eq!(present["cone_prov"]["records"][qid]["bundle_bytes"], "present_verified");
    assert_eq!(present["cone_prov"]["records"][old_id]["quote_redacted"], true);
    let binding = &present["tape_bindings"][0];
    assert_eq!(binding["head_size"], 9);
    assert_eq!(binding["covering_seal_seq"], sealed["log_size"]);
    let checked = inspector.call("audit_verify", json!({"checkpoint":sealed["log_size"],"key":journal_vkey}));
    assert_eq!(checked["tape_check"], "PREFIX_VERIFIED", "{checked}");
    assert_eq!(checked["checkpoint"]["signature_valid"], true);
    let guard = format!("c1-live-run={}", binding["head_root"].as_str().unwrap());
    let snap = || run_yuce(&["audit-snapshot", "--wal", wal.to_str().unwrap(), "--tape-dir", tape_dir.to_str().unwrap(), "--expect-tape-roots", &guard]).1;
    assert_eq!(snap(), present);
    let limit = serde_json::to_vec(&present).unwrap().len() - 1;
    let refusal = inspector.call("audit_snapshot", json!({"max_bytes":limit}));
    assert_eq!(refusal["error"]["code"], "SNAPSHOT_LIMIT_EXCEEDED");
    let refused = inspector.call("audit_snapshot", json!({"expect_tape_roots":{"c1-live-run":binding["head_root"],"unbound":"1".repeat(64)}}));
    assert_eq!(refused["error"]["code"], "HEAD_MISMATCH");
    assert_eq!(refused.as_object().unwrap().len(), 2);
    assert_eq!(std::fs::read(&wal).unwrap(), frozen);
    // Locate every blob file in tape_dir/blobs containing `secret_marker` and scrub them via `yuce tape-scrub`.
    let tape_lines = std::fs::read_to_string(tape_dir.join("tape.jsonl")).expect("read tape.jsonl");
    let mut scrubbed_any = false;
    for line in tape_lines.lines() {
        let ev: Value = serde_json::from_str(line).unwrap();
        let seq = ev["body"]["tape_seq"].as_u64().unwrap();
        let blob = tape_dir.join("blobs").join(format!("{:04}", seq / 1000)).join(format!("{seq}.blob"));
        if blob.is_file() && String::from_utf8_lossy(&std::fs::read(&blob).unwrap()).contains(secret_marker) {
            let (code, res, err) = run_yuce(&["tape-scrub", "--tape-dir", tape_dir.to_str().unwrap(), "--seq", &seq.to_string()]);
            assert_eq!(code, 0, "tape-scrub failed: {res} {err}");
            assert!(!blob.exists(), "blob {seq} must be unlinked");
            scrubbed_any = true;
        }
    }
    assert!(scrubbed_any, "secret marker must have been present in at least one tape blob before scrub");

    // Physical byte check: ZERO occurrences of `secret_marker` anywhere in `dir` (tape.jsonl, blobs, run.wal, checkpoints).
    fn scan_no_secret(folder: &Path, needle: &[u8]) {
        for entry in std::fs::read_dir(folder).unwrap().flatten() {
            let p = entry.path();
            if p.is_dir() {
                scan_no_secret(&p, needle);
            } else if p.is_file() {
                let data = std::fs::read(&p).unwrap();
                assert!(!data.windows(needle.len()).any(|w| w == needle), "secret leaked into {}", p.display());
            }
        }
    }
    scan_no_secret(&dir, secret_marker.as_bytes());
    // Also remove the exact response containing a standing observation.
    let (code, result, _) = run_yuce(&["tape-scrub", "--tape-dir", tape_dir.to_str().unwrap(), "--seq", "4,8"]);
    assert_eq!(code, 0, "{result}");

    let absent = snap();
    assert_eq!(absent, inspector.call("audit_snapshot", json!({})));
    assert_eq!(absent["tape_bindings"], present["tape_bindings"]);
    for id in [qid, old_id] {
        let row = &absent["cone_prov"]["records"][id];
        assert_eq!(row["bundle_bytes"], "absent_from_bundle");
        assert_eq!(row["quote_redacted"], true);
        assert!(row.get("quote").is_none());
    }
    assert_eq!(absent["cone_prov"]["records"][qid]["grounded"], true);
    assert_eq!(absent["cone_prov"]["records"][old_id]["grounded"], false);
    let out = dir.join("standalone");
    let export = || run_yuce(&["bundle", "--wal", wal.to_str().unwrap(), "--tape-dir", tape_dir.to_str().unwrap(), "--out", out.to_str().unwrap()]);
    let (rc, manifest, _) = export();
    assert_eq!(rc, 0, "{manifest}");
    assert_eq!(manifest["bundle_bytes"], "absent_from_bundle");
    assert_eq!(std::fs::read(out.join("run.wal")).unwrap(), frozen);
    assert_eq!(export().0, 2);
    assert_eq!(std::fs::read(&wal).unwrap(), frozen);
    assert_eq!(std::fs::read(out.join("run.wal")).unwrap(), frozen);
    assert!(!out.join("run.wal.checkpoints/signing.key").exists());

    let live = relay
        .call("audit_submit", json!({"task":"new-live","lines":[{"kind":"observe","local_id":"x","doc_id":doc_id,"exact_quote":policy_quote,"quote_at":at}]}));
    assert_eq!(live["status"], "REPAIR_REQUIRED", "{live}");
    drop(srv);
    // 1. Live kernel replay (`audit-verify` and `audit-read record`) still passes and keeps the claim grounded!
    let (av_code, av_res, av_err) = run_yuce(&["audit-verify", "--wal", wal.to_str().unwrap()]);
    assert_eq!(av_code, 0, "audit-verify failed after scrub: {av_res} {av_err}");
    let (ar_code, ar_res, _) = run_yuce(&["audit-read", "record", "--wal", wal.to_str().unwrap(), "--record", &claim_id]);
    assert_eq!(ar_code, 0, "{ar_res}");
    assert_eq!(ar_res["grounded"], json!(true), "claim must remain grounded after unrelated PII scrub: {ar_res}");

    // 2. Independent verifier `journal` (J0-J4a) and `tape` (L1-L3) both PASS and separate support_status from bundle_bytes!
    let (jv_code, jv_rep, jv_err) =
        run_yuce_verify(&["journal", wal.to_str().unwrap(), "--docs", empty_docs.to_str().unwrap(), "--tape-dir", tape_dir.to_str().unwrap(), "--json"]);
    assert_eq!(jv_code, 0, "yuce-verify journal failed after scrub: {jv_rep} {jv_err}");
    assert_eq!(jv_rep["verdict"], "PASS", "{jv_rep}");
    assert_eq!(jv_rep["levels"]["J3"]["result"], "PASS", "{jv_rep}");
    assert_eq!(jv_rep["levels"]["J4a"]["result"], "PASS", "{jv_rep}");

    let (tv_code, tv_rep, tv_err) = run_yuce_verify(&["tape", tape_dir.to_str().unwrap(), "--wal", wal.to_str().unwrap(), "--json"]);
    assert_eq!(tv_code, 0, "yuce-verify tape failed after scrub: {tv_rep} {tv_err}");
    assert_eq!(tv_rep["verdict"], "PASS", "{tv_rep}");
    assert!(!tv_rep["levels"]["L1"]["scrubbed_blobs"].as_array().unwrap().is_empty(), "{tv_rep}");
    assert!(tv_rep["not_verified"].as_array().unwrap().contains(&json!("host_storage_erasure")), "{tv_rep}");
    let excerpts = tv_rep["levels"]["L3"]["excerpts"].as_array().expect("L3 excerpts array");
    assert!(excerpts.iter().any(|e| e["support_status"] == "standing" && e["bundle_bytes"] == "absent_from_bundle"), "expected standing excerpt: {excerpts:?}");
    assert!(
        excerpts.iter().any(|e| e["support_status"] == "uncited" && e["bundle_bytes"] == "absent_from_bundle"),
        "expected absent_from_bundle excerpt: {excerpts:?}"
    );

    assert!(excerpts.iter().any(|e| e["support_status"] == "withdrawn" && e["bundle_bytes"] == "absent_from_bundle"), "{excerpts:?}");
    // Even a plausible pinned span must not create a fresh binding after scrub.
    let new_lines = dir.join("new.json");
    std::fs::write(
        &new_lines,
        serde_json::to_vec(&json!([{"kind":"observe","local_id":"x","doc_id":doc_id,"exact_quote":policy_quote,"quote_at":at}])).unwrap(),
    )
    .unwrap();
    let before = std::fs::read(&wal).unwrap();
    let (_, refused, _) =
        run_yuce(&["audit-stream", "submit", "--wal", wal.to_str().unwrap(), "--task", "after-scrub", "--lines", new_lines.to_str().unwrap()]);
    assert_eq!(refused["status"], "REPAIR_REQUIRED", "{refused}");
    assert_eq!(refused["accepted"], json!([]));
    assert_eq!(std::fs::read(&wal).unwrap(), before);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn st04_tampered_excerpt_and_bypass_attempts_fail_kernel_and_l3() {
    let dir = temp_dir("st04");
    let wal = dir.join("run.wal");
    let tape_dir = dir.join("tape");
    let (scribe_key_path, scribe_vkey, _) = generate_key(&dir, "scribe-1");

    let srv = LiveAuditServer::start(&dir, &wal, &scribe_vkey, None, false);
    let upstream = UpstreamToolServer::start();

    let mut bridge = BridgeProc::start(&[
        "--connect",
        &upstream.addr,
        "--audit-connect",
        &srv.addr,
        "--agent-id",
        "agent-w1",
        "--tape-dir",
        tape_dir.to_str().unwrap(),
        "--run-id",
        "c1-live-run",
        "--scribe-key",
        scribe_key_path.to_str().unwrap(),
        "--scribe-token",
        SCRIBE_TOKEN,
        "--excerpt-all-tools",
    ]);
    bridge.rpc("initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}}));
    bridge.rpc("tools/call", json!({"name": "lookup_policy", "arguments": {"reply": "Approved cap is 100 USD."}}));
    bridge.finish();

    // 1. Owner cannot bypass tape_proof via `audit_put_document` when body starts with `yuce-excerpt/1`.
    let mut owner = RpcClient::connect(&srv.addr, OWNER_TOKEN);
    let spoof = owner.call("audit_put_document", json!({"doc_id": "spoofed_note", "text": "yuce-excerpt/1 run=c1-live-run tape_size=1 tape_root=00\nforged"}));
    assert_eq!(spoof["status"], "error", "yuce-excerpt/1 header without tape_proof must be refused: {spoof}");
    drop(srv);

    // 2. CLI `audit-stream put` without `--tape-proof` for `tape:*` doc_id is refused too.
    let fake_file = dir.join("fake.txt");
    std::fs::write(&fake_file, b"forged").unwrap();
    let (cli_code, cli_res, _) =
        run_yuce(&["audit-stream", "put", "--wal", wal.to_str().unwrap(), "--doc-id", "tape:c1-live-run:99-99", "--file", fake_file.to_str().unwrap()]);
    assert_ne!(cli_code, 0, "CLI audit-stream put of tape:* without proof must fail: {cli_res}");

    // 3. Corrupting 1 byte in a surviving `.blob` on disk causes `yuce-verify tape` (L1) to FAIL.
    let blob0 = tape_dir.join("blobs").join("0000").join("1.blob");
    let mut orig = std::fs::read(&blob0).unwrap();
    orig[0] ^= 0x01;
    std::fs::write(&blob0, &orig).unwrap();
    let (l1_code, l1_rep, _) = run_yuce_verify(&["tape", tape_dir.to_str().unwrap(), "--wal", wal.to_str().unwrap(), "--json"]);
    assert_ne!(l1_code, 0, "corrupted blob must fail L1: {l1_rep}");
    assert_eq!(l1_rep["verdict"], "FAIL", "{l1_rep}");
    assert_eq!(l1_rep["levels"]["L1"]["result"], "FAIL", "{l1_rep}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn st09_non_monotonic_or_forked_tape_head_is_rejected_by_kernel_and_l2() {
    let dir = temp_dir("st09");
    let wal = dir.join("run.wal");
    let (_scribe_key_path, scribe_vkey, scribe_signer) = generate_key(&dir, "scribe-1");

    let srv = LiveAuditServer::start(&dir, &wal, &scribe_vkey, None, false);
    let mut scribe = RpcClient::connect(&srv.addr, SCRIBE_TOKEN);

    let genesis = scribe.call("audit_status", json!({"telemetry":true}))["genesis_hash"].clone();
    let e0 = sha256(b"ev0");
    let e1 = sha256(b"ev1");
    let root2 = to_hex(&trees::log_root(&[e0, e1]));
    let head1 = json!({
        "consistency_from_prev": [],
        "format": "yuce-tape-head/1",
        "genesis_hash": genesis,
        "prev_tape_root": "0".repeat(64),
        "prev_tape_size": 0,
        "run_id": "c1-live-run",
        "scribe_id": "scribe-1",
        "scribe_pubkey": scribe_vkey,
        "tape_root": root2,
         "tape_id":"c1-live-run","channel_counts":{"mcp.tools":1,"msg.in":0,"msg.out":0,"gate":0},"open_requests":[],
        "tape_size": 2
    });
    let mut foreign = head1.clone();
    foreign["genesis_hash"] = json!("a".repeat(64));
    let foreign_sig = sign_tape_head(&scribe_signer, &foreign);
    assert_eq!(scribe.call("audit_append_tape_head", json!({"anchor":foreign,"scribe_sig":foreign_sig}))["status"], "error");
    let sig1 = sign_tape_head(&scribe_signer, &head1);
    let args = json!({"anchor": head1, "scribe_sig": sig1, "submission_id": "first-anchor"});
    let ok1 = scribe.call("audit_append_tape_head", args.clone());
    assert_eq!(ok1["status"], "TAPE_HEAD_ANCHORED", "{ok1}");
    let frozen = std::fs::read(&wal).unwrap();
    assert_eq!(scribe.call("audit_append_tape_head", args)["replayed"], true);
    let conflict = scribe.call("audit_append_tape_head", json!({"anchor": foreign, "scribe_sig": foreign_sig, "submission_id": "first-anchor"}));
    assert_eq!(conflict["code"], "IDEMPOTENCY_KEY_CONFLICT");
    assert_eq!(std::fs::read(&wal).unwrap(), frozen);

    // 1. Regression (`tape_size = 1 < 2`) signed by the valid pinned scribe key MUST be refused!
    let root1 = to_hex(&trees::log_root(&[e0]));
    let regressed = json!({
        "consistency_from_prev": [],
        "format": "yuce-tape-head/1",
        "genesis_hash": genesis,
        "prev_tape_root": root2,
        "prev_tape_size": 2,
        "run_id": "c1-live-run",
        "scribe_id": "scribe-1",
        "scribe_pubkey": scribe_vkey,
        "tape_root": root1,
         "tape_id":"c1-live-run","channel_counts":{"mcp.tools":0,"msg.in":0,"msg.out":0,"gate":0},"open_requests":[],
        "tape_size": 1
    });
    let sig_reg = sign_tape_head(&scribe_signer, &regressed);
    let r_reg = scribe.call("audit_append_tape_head", json!({"anchor": regressed, "scribe_sig": sig_reg}));
    assert_eq!(r_reg["status"], "error", "regressed tape_size must be refused: {r_reg}");

    // 2. Forked history (`e0_forked` instead of `e0`, `tape_size = 3`) signed by the valid pinned scribe key MUST fail RFC 6962 consistency!
    let e0_fork = sha256(b"ev0-rewritten");
    let e2 = sha256(b"ev2");
    let forked_root3 = to_hex(&trees::log_root(&[e0_fork, e1, e2]));
    let bogus_proof: Vec<String> = trees::log_consistency_proof(&[e0_fork, e1, e2], 2, 3).iter().map(|h| to_hex(h)).collect();
    let forked = json!({
        "consistency_from_prev": bogus_proof,
        "format": "yuce-tape-head/1",
        "genesis_hash": genesis,
        "prev_tape_root": root2,
        "prev_tape_size": 2,
        "run_id": "c1-live-run",
        "scribe_id": "scribe-1",
        "scribe_pubkey": scribe_vkey,
        "tape_root": forked_root3,
         "tape_id":"c1-live-run","channel_counts":{"mcp.tools":2,"msg.in":0,"msg.out":0,"gate":0},"open_requests":[],
        "tape_size": 3
    });
    let sig_fork = sign_tape_head(&scribe_signer, &forked);
    let r_fork = scribe.call("audit_append_tape_head", json!({"anchor": forked, "scribe_sig": sig_fork}));
    assert_eq!(r_fork["status"], "error", "forked tape history must fail RFC 6962 consistency check: {r_fork}");

    // 3. Valid append-only extension (`[e0, e1, e2]`) with real RFC 6962 consistency proof succeeds!
    let honest_root3 = to_hex(&trees::log_root(&[e0, e1, e2]));
    let honest_proof: Vec<String> = trees::log_consistency_proof(&[e0, e1, e2], 2, 3).iter().map(|h| to_hex(h)).collect();
    let honest = json!({
        "consistency_from_prev": honest_proof,
        "format": "yuce-tape-head/1",
        "genesis_hash": genesis,
        "prev_tape_root": root2,
        "prev_tape_size": 2,
        "run_id": "c1-live-run",
        "scribe_id": "scribe-1",
        "scribe_pubkey": scribe_vkey,
        "tape_root": honest_root3,
         "tape_id":"c1-live-run","channel_counts":{"mcp.tools":2,"msg.in":0,"msg.out":0,"gate":0},"open_requests":[],
        "tape_size": 3
    });
    let sig_honest = sign_tape_head(&scribe_signer, &honest);
    let r_ok = scribe.call("audit_append_tape_head", json!({"anchor": honest, "scribe_sig": sig_honest}));
    assert_eq!(r_ok["status"], "TAPE_HEAD_ANCHORED", "{r_ok}");
    // Signed by the genuine scribe, rehashed, but inconsistent with the first prefix.
    let bad = dir.join("fork.wal");
    rewrite_nth(&wal, &bad, "tape_head", 2, |cmd| {
        cmd["anchor"] = forked;
        cmd["scribe_sig"] = json!(sig_fork);
    });
    let (code, r, _) = run_yuce_verify(&["journal", bad.to_str().unwrap(), "--json"]);
    assert_eq!(code, 1, "{r}");
    assert_eq!(r["first_failure"]["code"], "TAPE_CONSISTENCY", "{r}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn swarm_named_gap_replays_only_after_durable_end() {
    let dir = temp_dir("swarm-receipt");
    let wal = dir.join("run.wal");
    let (_, vkey, _) = generate_key(&dir, "scribe-1");
    let srv = LiveAuditServer::configured(&dir, &wal, &vkey, None, false, true);
    let mut worker = RpcClient::connect(&srv.addr, SWARM_TOKEN);
    let mut other = RpcClient::connect(&srv.addr, "synthetic-swarm-token-0005");
    let task = worker.call("audit_acquire", json!({}));
    assert_eq!(task["kind"], "EXTEND", "{task}");
    let doc = task["key"].as_str().unwrap()[4..].split('#').next().unwrap();
    let prefix = task["local_id_prefix"].as_str().unwrap();
    let rows: Vec<_> = ["Refund", "Missing", "orders."]
        .iter()
        .enumerate()
        .map(|(i, q)| {
            json!({
                "kind":"observe","local_id":format!("{prefix}o{i}"),"doc_id":doc,"exact_quote":q,"terms":["limit"]
            })
        })
        .collect();
    let mut request = json!({"submission_id":"group-1","task_id":task["task_id"],"lines":rows});
    let before = std::fs::read(&wal).unwrap();
    assert_eq!(other.call("audit_submit", request.clone())["code"], "TASK_NOT_OWNED");
    assert_eq!(std::fs::read(&wal).unwrap(), before);
    let first = worker.call("audit_submit", request.clone());
    assert_eq!(first["status"], "REPAIR_REQUIRED", "{first}");
    assert_eq!(first["accepted_line_indices"], json!([0, 2]));
    assert_eq!(first["request_hash"], first["batch_request_hash"]);
    assert_eq!(first["request_hash"].as_str().unwrap().len(), 64);
    assert_eq!(first["failed_index"], 1);
    assert_eq!(first["accepted_prefix_len"], Value::Null);
    assert_eq!(first["prefix_contiguous"], false);
    assert_eq!(first["replayed"], false);
    let bytes = std::fs::read(&wal).unwrap();
    let replay = worker.call("audit_submit", request.clone());
    assert_eq!(replay["replayed"], true);
    for k in ["accepted_ids", "accepted_line_indices", "not_stored", "repair_scope", "committed_wal_head"] {
        assert_eq!(first[k], replay[k], "{k}");
    }
    request["lines"][1]["exact_quote"] = json!("limit");
    assert_eq!(worker.call("audit_submit", request)["code"], "IDEMPOTENCY_KEY_CONFLICT");
    assert_eq!(other.call("audit_submission_status", json!({"submission_id":"group-1"}))["status"], "NOT_FOUND");
    assert_eq!(std::fs::read(&wal).unwrap(), bytes);
    drop(srv);
    let frames: Vec<_> = bytes.split_inclusive(|b| *b == b'\n').collect();
    let begin = first["begin_seq"].as_u64().unwrap() as usize;
    let end = first["end_seq"].as_u64().unwrap() as usize;
    assert_eq!(end, begin + 3);
    for n in begin..=end + 1 {
        let cut = dir.join(format!("cut-{n}.wal"));
        let prefix = frames[..n].concat();
        std::fs::write(&cut, &prefix).unwrap();
        let path = cut.to_str().unwrap();
        let (rc, receipt, err) = run_yuce(&["audit-read", "submission-status", path, "--actor", "agent-w1", "--submission-id", "group-1"]);
        assert_eq!(rc, 0, "{err}");
        assert_eq!(
            receipt["status"],
            if n == begin {
                "NOT_FOUND"
            } else if n <= end {
                "INCOMPLETE"
            } else {
                "PARTIAL"
            },
            "{receipt}"
        );
        if n > begin && n <= end {
            assert_eq!(receipt["failed_index"], Value::Null);
            assert_eq!(receipt["repair_scope"], Value::Null);
            assert_eq!(receipt["resubmit"], false);
            assert_eq!(receipt["prefix_contiguous"], false);
        }
        if verifier_mjs().is_file() {
            let (rc, report, stderr) = run_yuce_verify(&["journal", path, "--json"]);
            assert_eq!(rc, 0, "{report} {stderr}");
        }
        assert_eq!(std::fs::read(&cut).unwrap(), prefix);
    }
}

#[test]
fn explicit_receipts_preserve_original_impact_and_actor_scope() {
    let dir = temp_dir("receipts");
    let wal = dir.join("run.wal");
    let (_, vkey, _) = generate_key(&dir, "scribe-1");
    let srv = LiveAuditServer::start(&dir, &wal, &vkey, None, false);
    let mut own = RpcClient::connect(&srv.addr, OWNER_TOKEN);
    let mut peer = RpcClient::connect(&srv.addr, RELAY_TOKEN);
    let put = json!({"submission_id":"shared","doc_id":"d","text":"The limit is ten."});
    let original = own.call("audit_put_document", put.clone());
    assert_eq!(original["status"], "PUT", "{original}");
    assert_eq!(original["prefix_contiguous"], false);
    assert_eq!(original["accepted_prefix_len"], Value::Null);
    let request = json!({"submission_id":"shared","task":"relay-sync","lines":[
        {"kind":"observe","local_id":"o","doc_id":"d","exact_quote":"The limit is ten."},
        {"kind":"claim","local_id":"c","text":"The limit is ten.","subject":"limit","predicate":"is","object":"ten","stance":"confirmed","based_on":["o"]}
    ]});
    let bytes = std::fs::read(&wal).unwrap();
    assert_eq!(own.call_raw("audit_submit", request.clone())["error"]["code"], -32003);
    assert_eq!(peer.call("audit_submission_status", json!({"submission_id":"shared"}))["status"], "NOT_FOUND");
    assert_eq!(std::fs::read(&wal).unwrap(), bytes);
    let ack = peer.call("audit_submit", request.clone());
    assert_eq!(ack["status"], "COMMITTED", "{ack}");
    assert_eq!(ack["accepted_count"], 2);
    assert_eq!(ack["accepted_prefix_len"], 2);
    assert_eq!(ack["prefix_contiguous"], true);
    let revoke = json!({"submission_id":"withdraw","doc_id":"d","exact_quote":"The limit is ten."});
    let first = own.call("audit_withdraw_text", revoke.clone());
    assert_eq!((first["fell"].as_u64(), first["quotes_gone"].as_u64()), (Some(1), Some(1)), "{first}");
    assert_eq!(own.call("audit_put_document", json!({"doc_id":"second","text":"Later."}))["status"], "PUT");
    let frozen = std::fs::read(&wal).unwrap();
    let replay = own.call("audit_withdraw_text", revoke);
    for k in ["since", "report", "fell", "quotes_gone", "committed_wal_head", "frame_seq", "request_hash"] {
        assert_eq!(replay[k], first[k], "{k}");
    }
    assert_ne!(replay["wal_head"], first["wal_head"]);
    assert_eq!(replay["replayed"], true);
    assert_eq!(own.call("audit_put_document", put)["documents"], original["documents"]);
    assert_eq!(peer.call("audit_submit", request)["accepted_ids"], ack["accepted_ids"]);
    assert_eq!(std::fs::read(&wal).unwrap(), frozen);
    drop((peer, own, srv));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn relay_role_and_fail_closed_gate_verdict_contract() {
    let dir = temp_dir("relay_gate");
    let wal = dir.join("run.wal");
    let tape_dir = dir.join("tape");
    let (scribe_key_path, scribe_vkey, _) = generate_key(&dir, "scribe-1");
    let (journal_key_path, journal_vkey, _) = generate_key(&dir, "journal-1");

    let srv = LiveAuditServer::start(&dir, &wal, &scribe_vkey, Some(&journal_key_path), false);
    let upstream = UpstreamToolServer::start();

    // 1. Role::Relay can put documents, submit observe + claim + `supersedes` relation directly without a swarm lease
    //    (even under `--build-scope none`), withdraw text, seal, and export observation + proof, while having NO scribe/close rights.
    let mut relay = RpcClient::connect(&srv.addr, RELAY_TOKEN);
    for forbidden in ["audit_append_tape_head", "audit_put_tape_excerpt", "audit_close"] {
        assert_eq!(relay.call_raw(forbidden, json!({}))["error"]["code"].as_i64(), Some(-32003), "{forbidden}");
    }
    assert!(relay.rpc("shutdown", json!({})).get("error").is_some(), "relay must not shut down shared audit-serve");

    let put = relay.call("audit_put_document", json!({"doc_id": "policy_v1", "text": "Clause 1: limit is 100 USD.\nClause 2: limit updated to 50 USD.\n"}));
    assert_eq!(put["status"], "PUT", "{put}");
    let sub = relay.call(
        "audit_submit",
        json!({
            "task": "relay-sync-1",
            "lines": [
                {"kind": "observe", "local_id": "o1", "doc_id": "policy_v1", "exact_quote": "Clause 1: limit is 100 USD."},
                {"kind": "claim", "local_id": "c1", "text": "Limit is 100 USD", "subject": "policy.limit", "predicate": "is", "object": "100 USD", "stance": "confirmed", "based_on": ["o1"]},
                {"kind": "observe", "local_id": "o2", "doc_id": "policy_v1", "exact_quote": "Clause 2: limit updated to 50 USD."},
                {"kind": "claim", "local_id": "c2", "text": "Limit is 50 USD", "subject": "policy.limit", "predicate": "is", "object": "50 USD", "stance": "confirmed", "based_on": ["o2"]},
                {"kind": "relation", "local_id": "r1", "from": "c2", "rel": "supersedes", "to": "c1", "based_on": ["o2"]}
            ]
        }),
    );
    assert_eq!(sub["status"], "COMMITTED", "relay direct submit with supersedes failed: {sub}");
    let c1_id = sub["accepted"][1].as_str().unwrap().to_string();
    let c2_id = sub["accepted"][3].as_str().unwrap().to_string();

    let sealed = relay.call("audit_seal", json!({}));
    assert_eq!(sealed["status"], "SEALED", "{sealed}");
    let seal_frame = sealed["log_size"].as_u64().unwrap();

    let obs = relay.call("audit_observation", json!({"seal": seal_frame}));
    assert_eq!(obs["status"], "OBSERVATION_READY", "{obs}");
    assert!(from_hex(obs["report_hash"].as_str().unwrap_or("")).is_some(), "{obs}");

    let proof = relay.call("audit_proof", json!({"record": c2_id, "seal": seal_frame, "self_contained": true, "with_status": true}));
    assert_eq!(proof["status"], "PROOF_READY", "{proof}");
    let proof_file = dir.join("c2.proof.json");
    std::fs::write(&proof_file, format!("{}\n", to_jcs(&proof["proof"]))).unwrap();
    let (pv_code, pv_res, _) = run_yuce(&["audit-proof-verify", "--proof", proof_file.to_str().unwrap(), "--key", &journal_vkey]);
    assert_eq!(pv_code, 0, "proof from audit_proof RPC failed verify: {pv_res}");
    assert_eq!(pv_res["status"], "PROOF_VALID", "{pv_res}");

    let wd = relay.call("audit_withdraw_text", json!({"doc_id": "policy_v1", "exact_quote": "Clause 1: limit is 100 USD.", "reason_source_id": "policy_v1"}));
    assert_eq!(wd["status"], "REVOKED", "{wd}");
    let mut owner = RpcClient::connect(&srv.addr, OWNER_TOKEN);
    let withdrawn = owner.call("audit_record", json!({"record": c1_id}));
    assert_eq!(withdrawn["grounded"], json!(false), "{withdrawn}");

    // 2. Fail-closed gate on `mcp-bridge`: unavailable `--gate-cmd` MUST return BLOCK + `GATE_UNAVAILABLE` and NEVER call upstream `send_wire`!
    let mut bridge_down = BridgeProc::start(&[
        "--connect",
        &upstream.addr,
        "--audit-connect",
        &srv.addr,
        "--agent-id",
        "agent-w1",
        "--tape-dir",
        tape_dir.to_str().unwrap(),
        "--run-id",
        "c1-live-run",
        "--scribe-key",
        scribe_key_path.to_str().unwrap(),
        "--scribe-token",
        SCRIBE_TOKEN,
        "--gate-tools",
        "send_wire",
        "--gate-cmd",
        "nonexistent_gate_binary_c1_fail_closed",
    ]);
    bridge_down.rpc("initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}}));
    let blocked = bridge_down.rpc("tools/call", json!({"name": "send_wire", "arguments": {"amount": 500}}));
    assert_eq!(blocked["result"]["structuredContent"]["verdict"]["decision"], "BLOCK", "{blocked}");
    assert_eq!(blocked["result"]["structuredContent"]["verdict"]["reason_code"], "GATE_UNAVAILABLE", "{blocked}");
    assert!(!upstream.calls.lock().unwrap().contains(&"send_wire".to_string()), "upstream send_wire must NOT be executed when gate fails closed");
    bridge_down.finish();

    // 3. Valid `GateVerdict` with `ALLOW`, agreed `REASON_CODES` ("OK"), and `source_seals` passes and forwards to upstream.
    let allow_script = dir.join("gate_allow.py");
    std::fs::write(
        &allow_script,
        format!(
            "import json, sys\n_ = sys.stdin.read()\nprint(json.dumps({{'decision':'ALLOW','stage':'cross_log_pre','reason_code':'OK','source_seals':[{{'source_journal':'peer-a','source_seal_frame':6,'claim_id':'{c2_id}','state':'ACTIVE'}}]}}))\n"
        ),
    )
    .unwrap();
    let gate_cmd = format!("python -I {}", allow_script.display());
    // Reconnect to the same anchored prefix. A second tape cannot replace it.
    let mut bridge_ok = BridgeProc::start(&[
        "--connect",
        &upstream.addr,
        "--audit-connect",
        &srv.addr,
        "--agent-id",
        "agent-w1",
        "--tape-dir",
        tape_dir.to_str().unwrap(),
        "--run-id",
        "c1-live-run",
        "--scribe-key",
        scribe_key_path.to_str().unwrap(),
        "--scribe-token",
        SCRIBE_TOKEN,
        "--gate-tools",
        "send_wire",
        "--gate-cmd",
        &gate_cmd,
    ]);
    bridge_ok.rpc("initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}}));
    let allowed = bridge_ok.rpc("tools/call", json!({"name": "send_wire", "arguments": {"reply": "wire_sent"}}));
    assert_eq!(allowed["result"]["structuredContent"]["status"], "OK", "{allowed}");
    assert!(upstream.calls.lock().unwrap().contains(&"send_wire".to_string()), "upstream send_wire must execute on ALLOW");
    bridge_ok.finish();
    let (code, unsealed, _) = run_yuce_verify(&["tape", tape_dir.to_str().unwrap(), "--wal", wal.to_str().unwrap(), "--json"]);
    assert_ne!(code, 0, "{unsealed}");
    assert_eq!(unsealed["first_failure"]["code"], "TAPE_HEAD_UNSEALED");
    assert_eq!(relay.call("audit_seal", json!({}))["status"], "SEALED");
    let (code, report, err) = run_yuce_verify(&["tape", tape_dir.to_str().unwrap(), "--wal", wal.to_str().unwrap(), "--json"]);
    assert_eq!(code, 0, "{report} {err}");
    let journal = std::fs::read_to_string(&wal).unwrap();
    assert!(journal.contains("GATE_UNAVAILABLE") && journal.contains("peer-a"));
    assert_eq!(upstream.calls.lock().unwrap().iter().filter(|t| t.as_str() == "send_wire").count(), 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn upstream_eof_and_timeout_preserve_request_order_and_report_failure() {
    for reason in ["upstream_eof", "upstream_timeout"] {
        let tape = temp_dir(reason).join("tape");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut bridge = BridgeProc::start(&["--connect", &listener.local_addr().unwrap().to_string(), "--tape-dir", tape.to_str().unwrap()]);
        let until = std::time::Instant::now() + Duration::from_secs(10);
        let mut peer = loop {
            match listener.accept() {
                Ok((stream, _)) => break BufReader::new(stream),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && std::time::Instant::now() < until => {
                    assert!(bridge.child.try_wait().unwrap().is_none());
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("accept: {e}"),
            }
        };
        // Winsock inherits the listener's nonblocking mode on accept.
        peer.get_ref().set_nonblocking(false).unwrap();
        peer.get_ref().set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        for id in [12, 3] {
            writeln!(bridge.w.as_mut().unwrap(), "{}", json!({"jsonrpc":"2.0","id":id,"method":"ping","params":{}})).unwrap();
            let mut line = String::new();
            peer.read_line(&mut line).unwrap();
            assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["id"], id);
        }
        if reason == "upstream_timeout" {
            drop(bridge.w.take());
        } else {
            peer.get_ref().shutdown(std::net::Shutdown::Write).unwrap();
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        let status = loop {
            if let Some(status) = bridge.child.try_wait().unwrap() {
                break status;
            }
            assert!(std::time::Instant::now() < deadline, "bridge did not drain on {reason}");
            std::thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(status.code(), Some(74), "{reason}");
        let lines = std::fs::read_to_string(tape.join("tape.jsonl")).unwrap();
        let events = lines.lines().map(|s| serde_json::from_str::<Value>(s).unwrap()["body"].clone()).collect::<Vec<_>>();
        assert_eq!(events.len(), 5);
        for (i, id) in [12, 3].into_iter().enumerate() {
            assert_eq!(events[i + 3]["kind"], "no_response");
            assert_eq!(events[i + 3]["corr_id"], events[i + 1]["corr_id"]);
            assert_eq!(events[i + 3]["meta"]["jsonrpc_id"], id);
            assert_eq!(events[i + 3]["meta"]["reason"], reason);
        }
    }
}

#[test]
fn st04_client_eof_with_delivered_reply_is_clean() {
    let dir = temp_dir("final-reply");
    let upstream = UpstreamToolServer::start();
    let mut bridge = BridgeProc::start(&["--connect", &upstream.addr, "--tape-dir", dir.to_str().unwrap()]);
    writeln!(bridge.w.as_mut().unwrap(), "{}", json!({"jsonrpc":"2.0","id":7,"method":"ping","params":{}})).unwrap();
    drop(bridge.w.take());
    let mut line = String::new();
    bridge.r.read_line(&mut line).unwrap();
    assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["id"], 7);
    bridge.finish();
    let lines = std::fs::read_to_string(dir.join("tape.jsonl")).unwrap();
    let events = lines.lines().map(|s| serde_json::from_str::<Value>(s).unwrap()["body"].clone()).collect::<Vec<_>>();
    assert_eq!(events.len(), 3);
    assert_eq!(events[2]["kind"], "response");
    assert_eq!(events[1]["corr_id"], events[2]["corr_id"]);
}

#[test]
fn st04_no_response_is_a_proved_pair_on_eof() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_addr = listener.local_addr().unwrap().to_string();
    let peer = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut rd = BufReader::new(socket);
        let mut line = String::new();
        assert!(rd.read_line(&mut line).unwrap() > 0);
        let req: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(req["params"]["name"], "without_reply");
        assert_eq!(req["id"], 7);
        assert_eq!(rd.read_line(&mut line).unwrap(), 0);
        rd.get_ref().shutdown(std::net::Shutdown::Write).unwrap();
    });
    assert_missing_reply(&upstream_addr, "upstream_eof", "upstream_eof");
    peer.join().unwrap();
}

#[test]
fn st04_no_response_is_a_proved_pair_on_reset() {
    // Abort only after reading the request and client FIN. An implicit close
    // can deliver either EOF or a reset on Windows. Use the same local
    // Python runtime as the gate tests to request a reset explicitly.
    let script = r#"
import json, os, socket, struct
with socket.socket() as listener:
    listener.settimeout(20)
    listener.bind(('127.0.0.1', 0))
    listener.listen(1)
    print('127.0.0.1:%d' % listener.getsockname()[1], flush=True)
    peer, _ = listener.accept()
    with peer:
        peer.settimeout(10)
        with peer.makefile('rb') as stream:
            msg = json.loads(stream.readline())
            assert msg['id'] == 7 and msg['params']['name'] == 'without_reply'
            assert stream.read(1) == b''
        linger = struct.pack('HH' if os.name == 'nt' else 'ii', 1, 0)
        peer.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger)
"#;
    let mut peer = Command::new("python").args(["-I", "-c", script]).stdout(Stdio::piped()).spawn().unwrap();
    let mut addr = String::new();
    assert!(BufReader::new(peer.stdout.take().unwrap()).read_line(&mut addr).unwrap() > 0);
    assert!(addr.starts_with("127.0.0.1:"));
    assert_missing_reply(addr.trim(), "transport_error", "upstream_io_error");
    assert!(peer.wait().unwrap().success());
}

fn assert_missing_reply(upstream_addr: &str, reason: &str, detail: &str) {
    let dir = temp_dir("noresponse");
    let wal = dir.join("run.wal");
    let tape = dir.join("tape");
    let (key, vkey, _) = generate_key(&dir, "scribe-1");
    let server = LiveAuditServer::start(&dir, &wal, &vkey, None, false);
    let mut bridge = BridgeProc::start(&[
        "--connect",
        upstream_addr,
        "--audit-connect",
        &server.addr,
        "--tape-dir",
        tape.to_str().unwrap(),
        "--scribe-key",
        key.to_str().unwrap(),
        "--scribe-token",
        SCRIBE_TOKEN,
        "--run-id",
        "c1-live-run",
        "--excerpt-all-tools",
    ]);
    let msg = json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"without_reply","arguments":{}}});
    writeln!(bridge.w.as_mut().unwrap(), "{msg}").unwrap();
    drop(bridge.w.take());
    assert_eq!(bridge.child.wait().unwrap().code(), Some(74));
    let mut scribe = RpcClient::connect(&server.addr, SCRIBE_TOKEN);
    assert_eq!(scribe.call("audit_seal", json!({}))["status"], "SEALED");
    let (code, report, err) = run_yuce_verify(&["tape", tape.to_str().unwrap(), "--wal", wal.to_str().unwrap(), "--json"]);
    assert_eq!(code, 0, "{report} {err}");
    assert_eq!(report["levels"]["L3"]["excerpts"][0]["doc_id"], "tape:c1-live-run:1-2");
    let path = tape.join("tape.jsonl");
    let lines = std::fs::read_to_string(&path).unwrap();
    assert!(lines.contains("no_response"));
    let last: Value = serde_json::from_str(lines.lines().last().unwrap()).unwrap();
    assert_eq!(last["body"]["meta"]["reason"], reason);
    assert_eq!(last["body"]["meta"]["detail"], detail);
    assert_eq!(last["body"]["kind"], "no_response");
    assert_eq!(last["body"]["meta"]["jsonrpc_id"], 7);
    assert_eq!(lines.lines().count(), 3);
    let req: Value = serde_json::from_str(lines.lines().nth(1).unwrap()).unwrap();
    assert_eq!(req["body"]["kind"], "request");
    assert_eq!(req["body"]["corr_id"], last["body"]["corr_id"]);
    std::fs::write(&path, format!("{}\n", lines.lines().take(2).collect::<Vec<_>>().join("\n"))).unwrap();
    let (code, r, _) = run_yuce_verify(&["tape", tape.to_str().unwrap(), "--json"]);
    assert_ne!(code, 0);
    assert_eq!(r["first_failure"]["code"], "TAPE_DANGLING_REQUEST");
    drop(server);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gate_timeout_bad_schema_and_ambiguous_messages_never_forward() {
    let dir = temp_dir("gate-invalid");
    let upstream = UpstreamToolServer::start();
    let script = dir.join("hook.py");
    let cmd = format!("python -I \"{}\"", script.display());
    for source in [
        "import time; time.sleep(2)",
        r#"print('{"decision":"ALLOW","stage":"bad-stage","reason_code":"OK"}')"#,
        r#"print('{"decision":"BLOCK","decision":"ALLOW","stage":"check","reason_code":"OK"}')"#,
        r#"print('{"decision":"ALLOW","stage":"check","reason_code":"OTHER"}')"#,
    ] {
        std::fs::write(&script, source).unwrap();
        let mut bridge = BridgeProc::start(&["--connect", &upstream.addr, "--gate-tools", "send_wire", "--gate-cmd", &cmd, "--gate-timeout-ms", "350"]);
        let rep = bridge.rpc("tools/call", json!({"name":"send_wire","arguments":{"text":"data".repeat(40000)}}));
        assert_eq!(rep["result"]["structuredContent"]["verdict"]["reason_code"], "GATE_UNAVAILABLE", "{rep}");
        bridge.finish();
    }
    let mut bridge = BridgeProc::start(&["--connect", &upstream.addr, "--gate-tools", "send_wire"]);
    let rep = bridge.rpc("tools/call", json!({"name":"send_wire","arguments":{}}));
    assert_eq!(rep["result"]["structuredContent"]["verdict"]["decision"], "BLOCK");
    bridge.finish();
    assert!(upstream.calls.lock().unwrap().is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn shared_payload_scrub_distinguishes_positions_and_hashes() {
    use sbgk_core::audit::tape::{blob_path, TapeStore};
    let dir = temp_dir("duplicate");
    let mut tape = TapeStore::open_or_create(&dir, "dups").unwrap();
    tape.bind(&"0".repeat(64), None).unwrap();
    for _ in 0..3 {
        tape.append("caller", "client_to_server", "message", None, Value::Null, b"identical").unwrap();
    }
    drop(tape);
    let scrub = |selector, value| run_yuce(&["tape-scrub", "--tape", dir.to_str().unwrap(), selector, value]);
    assert_eq!(scrub("--seq", "2").0, 0);
    assert!(!blob_path(&dir, 2).exists());
    assert!(blob_path(&dir, 1).exists() && blob_path(&dir, 3).exists());
    assert_eq!(scrub("--payload-sha256", &to_hex(&sha256(b"identical"))).0, 0);
    assert!(blob_path(&dir, 0).exists());
    assert!(!blob_path(&dir, 1).exists() && !blob_path(&dir, 3).exists());
    let (code, r, _) = run_yuce_verify(&["tape", dir.to_str().unwrap(), "--json"]);
    assert_eq!(code, 0, "{r}");
    assert_eq!(r["levels"]["L1"]["absent_blob_events"], json!([1, 2, 3]));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gate_contract_has_exactly_nine_codes_and_a_bounded_open_stage() {
    use sbgk_core::audit::tape::{GateVerdict, REASON_CODES};
    assert_eq!(
        REASON_CODES,
        [
            "OK",
            "GATE_UNAVAILABLE",
            "GROUND_WITHDRAWN",
            "GROUND_STALE",
            "SOURCE_SUPERSEDED",
            "SOURCE_CONTRADICTED",
            "CONDITION_CONTRADICTION",
            "CONDITION_UNDETERMINED",
            "CONDITION_CITED_CLAUSE_NOT_MET"
        ]
    );
    for reason in REASON_CODES {
        let decision = if reason == "OK" { "ALLOW" } else { "BLOCK" };
        let mut value = json!({"decision":decision,"stage":"a_01".repeat(16),"reason_code":reason});
        assert!(GateVerdict::from_value(&value).is_ok());
        for stage in ["", "A", "no-dash", "a b", &"a".repeat(65)] {
            value["stage"] = json!(stage);
            assert!(GateVerdict::from_value(&value).is_err());
        }
    }
}

// A real signed external excerpt. The unique quote lies well beyond the first chunk.
fn external_pair(dir: &Path) -> (LiveAuditServer, RpcClient, String, String) {
    use sbgk_core::audit::tape::{build_excerpt_and_proof, build_tape_head, TapeStore};
    let (key, journal_key, _) = generate_key(dir, "journal");
    let (_, vkey, signer) = generate_key(dir, "scribe");
    let server = LiveAuditServer::start(dir, &dir.join("run.wal"), &vkey, Some(&key), true);
    let mut scribe = RpcClient::connect(&server.addr, SCRIBE_TOKEN);
    let status = scribe.call("audit_status", json!({"telemetry":true}));
    let genesis = status["genesis_hash"].as_str().unwrap();
    let path = dir.join("tape");
    let mut tape = TapeStore::open_or_create(&path, "c1-live-run").unwrap();
    tape.bind(genesis, Some(&vkey)).unwrap();
    tape.append("agent", "client_to_server", "request", Some("lookup"), json!(1), b"repeated token").unwrap();
    let reply = format!("repeated token {} Refund limit is 45 USD.", "padding ".repeat(1800));
    tape.append("agent", "server_to_client", "response", Some("lookup"), json!(1), reply.as_bytes()).unwrap();
    let (head, sig) = build_tape_head("c1-live-run", "scribe-1", &signer, genesis, &tape, 0, &[0; 32]).unwrap();
    let r = scribe.call("audit_append_tape_head", json!({"anchor":head,"scribe_sig":sig}));
    assert_eq!(r["status"], "TAPE_HEAD_ANCHORED", "{r}");
    let (doc, raw, proof) = build_excerpt_and_proof(&path, tape.events(), 3, &[1, 2]).unwrap();
    let r = scribe.call("audit_put_tape_excerpt", json!({"doc_id":doc,"text":String::from_utf8(raw).unwrap(),"tape_proof":proof}));
    assert_eq!(r["status"], "PUT", "{r}");
    let relay = RpcClient::connect(&server.addr, RELAY_TOKEN);
    (server, relay, doc, journal_key)
}

#[test]
fn external_proofs_read_the_sealed_pair_from_disk_and_refuse_after_scrub() {
    let dir = temp_dir("proof");
    let (_server, mut relay, doc, key) = external_pair(&dir);
    let wal = dir.join("run.wal");
    let tape = dir.join("tape");
    let reply=relay.call("audit_submit",json!({"task":"claim","lines":[
        {"kind":"observe","local_id":"o","doc_id":doc,"exact_quote":"Refund limit is 45 USD."},
        {"kind":"claim","local_id":"c","text":"The refund limit is 45 USD","subject":"refund","predicate":"limit","object":"45 USD","stance":"confirmed","based_on":["o"]}
    ]}));
    assert_eq!(reply["status"], "COMMITTED", "{reply}");
    let target = reply["accepted"][1].as_str().unwrap();
    let seal = relay.call("audit_seal", json!({}))["log_size"].as_u64().unwrap();
    #[cfg(windows)]
    {
        // A canonical WAL can have a verbatim path. The checkpoint and output
        // must be found without passing either path explicitly.
        let verbatim = std::fs::canonicalize(&wal).unwrap();
        let (rc, res, err) =
            run_yuce(&["audit-proof", "--wal", verbatim.to_str().unwrap(), "--record", target, "--with-status", "--proof-mode", "inclusion-only"]);
        assert_eq!(rc, 0, "{res} {err}");
        let proof = res["file"].as_str().unwrap();
        assert!(Path::new(proof).is_file());
        let (rc, res, err) = run_yuce(&["audit-proof-verify", "--proof", proof, "--key", &key]);
        assert_eq!(rc, 0, "{res} {err}");
    }
    let args = json!({"record":target,"seal":seal,"self_contained":true,"with_status":true});
    let out = dir.join("proof.json");
    let cli = |extra: &[&str]| {
        let mut cmd = vec!["audit-proof", "--wal", wal.to_str().unwrap(), "--record", target, "--with-status", "--out", out.to_str().unwrap()];
        cmd.extend_from_slice(extra);
        run_yuce(&cmd)
    };
    let full = ["--self-contained", "--tape-dir", tape.to_str().unwrap()];
    let refused = |(rc, rep, err): (i32, Value, String)| {
        assert_eq!(rc, 1, "{rep} {err}");
        assert_eq!(rep["status"], "PROOF_REFUSED", "{rep}");
        assert_eq!(rep["error"]["field"], "self_contained", "{rep}");
        assert!(!out.exists());
    };
    refused(cli(&["--self-contained"]));
    let (code, r, err) = cli(&full);
    assert_eq!(code, 0, "{r} {err}");
    let rpc = relay.call("audit_proof", args.clone());
    assert_eq!(rpc["status"], "PROOF_READY", "{rpc}");
    assert_eq!(rpc["proof"]["mode"], "self-contained");
    assert!(rpc["proof"]["status"].is_array());
    assert_eq!(rpc["proof"], serde_json::from_slice::<Value>(&std::fs::read(&out).unwrap()).unwrap());
    let (code, r, err) = run_yuce(&["audit-proof-verify", "--proof", out.to_str().unwrap(), "--key", &key]);
    assert_eq!(code, 0, "{r} {err}");
    let saved = dir.join("saved.json");
    std::fs::rename(&out, &saved).unwrap();
    let check_saved = || run_yuce_verify(&["proof", saved.to_str().unwrap(), "--key", &key, "--json"]);
    assert_eq!(check_saved().0, 0);
    let blob = tape.join("blobs/0000/2.blob");
    let original = std::fs::read(&blob).unwrap();
    std::fs::write(&blob, vec![b'x'; original.len()]).unwrap();
    refused(cli(&full));
    std::fs::write(&blob, original).unwrap();
    assert_eq!(run_yuce(&["tape-scrub", "--tape-dir", tape.to_str().unwrap(), "--seq", "2"]).0, 0);
    refused(cli(&full));
    let (rc, valid, err) = check_saved();
    assert_eq!(rc, 0, "{valid} {err}");
    assert_eq!(valid["quotes_checked_against_documents"], 1);
    assert_eq!(valid["bundle_bytes"], "present_verified");
    // Both checkers must validate the saved documents, beyond checking the seal.
    let mut corrupt = rpc["proof"].clone();
    let saved_doc = corrupt["documents"].as_object_mut().unwrap().values_mut().next().unwrap();
    *saved_doc["pieces"].as_object_mut().unwrap().values_mut().next().unwrap() = json!("YmFk");
    std::fs::write(&saved, corrupt.to_string()).unwrap();
    assert!(sbgk_core::audit::proof::check(&corrupt).is_err());
    assert_eq!(check_saved().0, 1);
    let failure = relay.call("audit_proof", args);
    assert_eq!(failure["code"], "PROOF_BYTES_SCRUBBED", "{failure}");
    assert_eq!(failure["doc_id"], doc);
    assert_eq!(failure["missing_tape_seqs"], json!([2]));
    assert_eq!(failure["error"]["field"], "self_contained");
    // A refused export must not poison the server or change its default.
    assert_eq!(relay.call("audit_proof", json!({"record":target,"seal":seal}))["code"], "PROOF_BYTES_SCRUBBED");
    assert_eq!(relay.call("audit_proof", json!({"record":target,"proof_mode":"unknown"}))["code"], "BAD_ARGUMENT");
    assert_eq!(relay.call("audit_proof", json!({"record":target,"seal":seal+100}))["code"], "PROOF_TARGET_UNSEALED");
    let narrow = relay.call("audit_proof", json!({"record":target,"seal":seal,"proof_mode":"inclusion-only"}));
    assert_eq!(narrow["code"], "PROOF_SCOPE_REQUIRED");
    assert!(narrow.get("proof").is_none());
    let incl = relay.call("audit_proof", json!({"record":target,"seal":seal,"proof_mode":"inclusion-only","with_status":true}));
    assert_eq!(incl["status"], "PROOF_READY", "{incl}");
    assert_eq!(incl["proof"]["bytes_mode"], "absent_scrubbed");
    assert_eq!(incl["proof"]["support_status"], "standing");
    assert_eq!(cli(&["--proof-mode", "inclusion-only"]).0, 0);
    let data = std::fs::read_to_string(&out).unwrap();
    for token in ["Refund limit", "45 USD", "repeated token", "padding ", "exact_quote"] {
        assert!(!data.contains(token));
    }
    let receipt: Value = serde_json::from_str(&data).unwrap();
    assert_eq!(receipt, incl["proof"]);
    let verify = || run_yuce_verify(&["proof", out.to_str().unwrap(), "--key", &key, "--json"]);
    let (rc, v, err) = verify();
    assert_eq!(rc, 0, "{v} {err}");
    assert_eq!(v["verdict"], "PROOF_VALID");
    assert_eq!(v["quote_span_verified"], false);
    for marker in ["host_storage_erasure", "redacted_quote_span_binding"] {
        assert!(v["not_verified"].as_array().unwrap().contains(&json!(marker)));
    }
    for (ptr, value) in [
        ("/status/0/2", json!(false)),
        ("/records/0/index", json!(17)),
        ("/support_status", json!("withdrawn")),
        ("/inclusion/quotes/0/span", json!([1, 0])),
        ("/records/0/leaf_hash", json!("00".repeat(32))),
        ("/inclusion/tape_frames", json!({})),
        ("/seal/path", json!([])),
        ("/inclusion/dependencies", json!([])),
    ] {
        let mut bad = receipt.clone();
        *bad.pointer_mut(ptr).unwrap() = value;
        assert!(sbgk_core::audit::proof::check(&bad).is_err(), "{ptr}");
        std::fs::write(&out, bad.to_string()).unwrap();
        assert_eq!(verify().0, 1, "{ptr}");
    }
    drop(_server);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn inclusion_distinguishes_withdrawal_from_scrub_and_preserves_history() {
    let dir = temp_dir("withdraw_proof");
    let (server, mut relay, doc, key) = external_pair(&dir);
    let q = "Refund limit is 45 USD.";
    let reply = relay.call("audit_submit", json!({"task":"quote","lines":[{"kind":"observe","local_id":"o","doc_id":doc,"exact_quote":q}]}));
    assert_eq!(reply["status"], "COMMITTED", "{reply}");
    let id = &reply["accepted"][0];
    let before = relay.call("audit_seal", json!({}))["log_size"].clone();
    assert_eq!(relay.call("audit_proof", json!({"record":id}))["proof"]["mode"], "self-contained");
    let wd = relay.call("audit_withdraw_text", json!({"doc_id":doc,"exact_quote":q}));
    assert_ne!(wd["status"], "error", "{wd}");
    let after = relay.call("audit_seal", json!({}))["log_size"].clone();
    for (seal, status) in [(before, "standing"), (after, "withdrawn")] {
        let refusal = relay.call("audit_proof", json!({"record":id,"seal":seal,"proof_mode":"self-contained"}));
        assert_eq!(refusal["code"], "PROOF_QUOTE_WITHDRAWN", "{refusal}");
        let result = relay.call("audit_proof", json!({"record":id,"seal":seal,"proof_mode":"inclusion-only"}));
        assert_eq!(result["status"], "PROOF_READY", "{result}");
        let path = dir.join(format!("{status}.json"));
        assert!(!result.to_string().contains(q));
        std::fs::write(&path, result["proof"].to_string()).unwrap();
        let (rc, v, e) = run_yuce_verify(&["proof", path.to_str().unwrap(), "--key", &key, "--json"]);
        assert_eq!(rc, 0, "{v} {e}");
        assert_eq!(v["support_status"], status);
    }
    drop(server);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn external_submit_reports_missing_and_ambiguous_quotes_without_writing() {
    let dir = temp_dir("quote");
    let (server, mut relay, doc, _) = external_pair(&dir);
    let wal = dir.join("run.wal");
    let before = std::fs::read(&wal).unwrap();
    for (quote, code) in [("absent text", "QUOTE_NOT_FOUND_IN_BYTES"), ("repeated token", "AMBIGUOUS_QUOTE_SPAN")] {
        let r = relay.call("audit_submit", json!({"task":"quote","lines":[{"kind":"observe","doc_id":doc,"exact_quote":quote,"local_id":"o"}]}));
        assert_eq!(r["error"]["code"], code, "{r}");
        assert_eq!(r["error"]["field"], "exact_quote");
        if code == "AMBIGUOUS_QUOTE_SPAN" {
            assert_eq!(r["error"]["expected_by_kernel"]["candidate_spans"].as_array().unwrap().len(), 2);
        }
    }
    assert_eq!(before, std::fs::read(wal).unwrap());
    drop(server);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn external_withdraw_text_cannot_copy_scrubbed_bytes_from_memory() {
    let dir = temp_dir("withdraw");
    let (server, mut relay, doc, _) = external_pair(&dir);
    let wal = dir.join("run.wal");
    let before = std::fs::read(&wal).unwrap();
    assert_eq!(run_yuce(&["tape-scrub", "--tape-dir", dir.join("tape").to_str().unwrap(), "--seq", "2"]).0, 0);
    let r = relay.call("audit_withdraw_text", json!({"doc_id":doc,"exact_quote":"Refund limit is 45 USD."}));
    assert_eq!(r["status"], "error", "{r}");
    assert_eq!(r["error"]["field"], "doc_id", "{r}");
    assert_eq!(before, std::fs::read(wal).unwrap());
    drop(server);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn open_request_across_signed_heads_uses_correlation_instead_of_host_time() {
    use sbgk_core::audit::tape::{build_tape_head, compute_event_hash, TapeStore};
    let dir = temp_dir("long_request");
    let wal = dir.join("run.wal");
    let path = dir.join("tape");
    let (_, vkey, signer) = generate_key(&dir, "scribe");
    let server = LiveAuditServer::start(&dir, &wal, &vkey, None, false);
    let mut scribe = RpcClient::connect(&server.addr, SCRIBE_TOKEN);
    let status = scribe.call("audit_status", json!({"telemetry":true}));
    let genesis = status["genesis_hash"].as_str().unwrap();
    let mut tape = TapeStore::open_or_create(&path, "c1-live-run").unwrap();
    tape.bind(genesis, Some(&vkey)).unwrap();
    tape.append("agent", "client_to_server", "request", Some("lookup"), json!(5), b"request").unwrap();
    tape.append("agent", "client_to_server", "message", None, Value::Null, b"notification").unwrap();
    tape.append("agent", "server_to_client", "response", Some("lookup"), json!(5), b"response").unwrap();
    drop(tape);
    // Simulate 305 seconds without sleeping. Recompute the hash chain before signing either prefix.
    let file = path.join("tape.jsonl");
    let lines = std::fs::read_to_string(&file).unwrap();
    let mut prefix = String::new();
    let mut prev = [0; 32];
    let (mut n, mut root) = (0, [0; 32]);
    for (i, line) in lines.lines().enumerate() {
        let mut row: Value = serde_json::from_str(line).unwrap();
        row["body"]["host_ts_ms"] = json!([0, 1000, 305000, 306000][i]);
        row["body"]["prev_hash"] = json!(to_hex(&prev));
        prev = compute_event_hash(&row["body"]);
        row["event_hash"] = json!(to_hex(&prev));
        prefix.push_str(&to_jcs(&row));
        prefix.push('\n');
        if i < 2 {
            continue;
        }
        std::fs::write(&file, &prefix).unwrap();
        let tape = TapeStore::open_or_create(&path, "c1-live-run").unwrap();
        let (head, sig) = build_tape_head("c1-live-run", "scribe-1", &signer, genesis, &tape, n, &root).unwrap();
        assert_eq!(head["open_requests"], if i == 2 { json!(["mcp.tools:0"]) } else { json!([]) });
        root = from_hex(head["tape_root"].as_str().unwrap()).unwrap();
        n = tape.len();
        let r = scribe.call("audit_append_tape_head", json!({"anchor":head,"scribe_sig":sig}));
        assert_eq!(r["status"], "TAPE_HEAD_ANCHORED", "{r}");
    }
    assert_eq!(scribe.call("audit_seal", json!({}))["status"], "SEALED");
    drop(server);
    let (rc, r, err) = run_yuce(&["audit-verify", "--wal", wal.to_str().unwrap()]);
    assert_eq!(rc, 0, "{r} {err}");
    let (rc, r, err) = run_yuce_verify(&["journal", wal.to_str().unwrap(), "--tape-dir", path.to_str().unwrap(), "--json"]);
    assert_eq!(rc, 0, "{r} {err}");
    assert_eq!(r["verdict"], "PASS");
    let _ = std::fs::remove_dir_all(dir);
}
