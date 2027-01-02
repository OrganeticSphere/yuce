//! `sbgk mcp-bridge`: a stdio MCP server that forwards every message to ONE shared `sbgk mcp-serve --listen` (or upstream MCP tool server) over TCP,
//! and optionally acts as an isolated external scribe (`--tape-dir`, `--scribe-key`, `--scribe-token`) and synchronous fail-closed gate (`--gate-cmd`).
//!
//! MCP clients (Claude Code, Codex CLI, ...) start their servers as child processes speaking JSON-RPC over stdio; a stdio
//! `mcp-serve` per client would give every agent its own session. Each client starts this bridge instead, and all bridges
//! talk to the same resident swarm server, so the agents share one session, one lease registry and one graph.
//!
//! When `--tape-dir` is configured, the bridge runs as an external scribe outside the agent's process:
//! * appends every request, response, notification and gate verdict to `<tape-dir>/tape.jsonl` (`yuce-tape/1`) and `<tape-dir>/blobs/<shard>/<seq>.blob`;
//! * holds `--scribe-key` and `--scribe-token` (`SBGK_SCRIBE_TOKEN`) in its own process memory, never exposing them to the stdio client;
//! * anchors signed `yuce-tape-head/1` frames (with RFC 6962 `consistency_from_prev`) and commits structural `(request, response)` `yuce-excerpt/1`
//!   excerpts with `yuce-tape-proof/1` to `audit-serve` over a dedicated `Role::Scribe` TCP control channel;
//! * before forwarding any tool listed in `--gate-tools`, runs `--gate-cmd` synchronously and enforces fail-closed blocking (`BLOCK`, `GATE_UNAVAILABLE`)
//!   whenever the gate fails, times out, returns invalid JSON/codes, or when the verdict cannot be recorded.

use super::{fail, Args};
use sbgk_core::audit::records::unique_json_keys;
use sbgk_core::audit::sign::NoteSigner;
use sbgk_core::audit::tape::{build_excerpt_and_proof, build_tape_head, GateVerdict, TapeStore};
use sbgk_core::hash::{Hash, ZERO_HASH};
use sbgk_core::jcs::to_jcs;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
#[path = "bridge/drain.rs"]
mod drain;
use drain::{Drain, Event};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const TOKEN_ENV: &str = "SBGK_MCP_TOKEN";
pub const SCRIBE_TOKEN_ENV: &str = "SBGK_SCRIBE_TOKEN";

struct Opts {
    token: Option<String>,
    agent_id: Option<String>,
    /// `--tier`: forced into every `sbgk_acquire_directive` call.
    tier: Option<String>,
    allow_shutdown: bool,
    /// `--allow-tools`: the only tools this bridge exposes (None: all of them).
    allow_tools: Option<Vec<String>>,
    /// `--gate-tools`: tools intercepted by the synchronous fail-closed gate before forwarding upstream.
    gate_tools: Vec<String>,
    gate_cmd: Option<String>,
    gate_timeout: Duration,
    excerpt_tools: Vec<String>,
    excerpt_all_tools: bool,
    run_id: String,
}

impl Opts {
    fn tool_allowed(&self, name: &str) -> bool {
        self.allow_tools.as_ref().is_none_or(|a| a.iter().any(|t| t == name))
    }

    fn is_gated_tool(&self, name: &str) -> bool {
        (self.gate_cmd.is_some() || !self.gate_tools.is_empty()) && (self.gate_tools.is_empty() || self.gate_tools.iter().any(|t| t == name))
    }

    fn should_excerpt_tool(&self, name: &str) -> bool {
        self.excerpt_all_tools || self.excerpt_tools.iter().any(|t| t == name)
    }
}

struct AuditControlClient {
    w: TcpStream,
    r: BufReader<TcpStream>,
    next_id: u64,
}

impl AuditControlClient {
    fn connect(addr: &str, token: &str, timeout: Duration) -> Result<Self, String> {
        let stream = try_connect(addr, timeout)?;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
        stream.set_write_timeout(Some(Duration::from_secs(15))).map_err(|e| e.to_string())?;
        let rd = stream.try_clone().map_err(|e| format!("scribe socket clone: {e}"))?;
        let mut client = Self { w: stream, r: BufReader::new(rd), next_id: 0 };
        let init = client.rpc("initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}, "auth_token": token}))?;
        if let Some(err) = init.get("error") {
            return Err(format!("audit-serve refused scribe initialize: {err}"));
        }
        Ok(client)
    }

    fn rpc(&mut self, method: &str, params: Value) -> Result<Value, String> {
        self.next_id += 1;
        let req = json!({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params});
        writeln!(self.w, "{req}").and_then(|()| self.w.flush()).map_err(|e| format!("scribe write to audit-serve failed: {e}"))?;
        let mut line = String::new();
        let n = self.r.read_line(&mut line).map_err(|e| format!("scribe read from audit-serve failed: {e}"))?;
        if n == 0 {
            return Err("audit-serve closed the scribe connection".into());
        }
        let reply: Value = serde_json::from_str(&line).map_err(|e| format!("audit-serve returned invalid JSON: {e}"))?;
        if reply["id"] != self.next_id || !unique_json_keys(&line) {
            return Err("ambiguous or mismatched audit reply".into());
        }
        Ok(reply)
    }

    fn call_tool(&mut self, name: &str, args: Value) -> Result<Value, String> {
        let rep = self.rpc("tools/call", json!({"name": name, "arguments": args}))?;
        if let Some(err) = rep.get("error") {
            return Err(format!("{name} JSON-RPC error: {err}"));
        }
        let sc = rep.pointer("/result/structuredContent").cloned().unwrap_or(Value::Null);
        let expected = match name {
            "audit_append_tape_head" => "TAPE_HEAD_ANCHORED",
            "audit_record_gate_verdict" => "VERDICT_RECORDED",
            "audit_put_tape_excerpt" => "PUT",
            "audit_status" => "STATUS",
            _ => return Err("unknown scribe control request".into()),
        };
        if sc["status"] != expected || rep["result"]["isError"] == true {
            return Err(format!("{name} refused: {sc}"));
        }
        Ok(sc)
    }
}

#[derive(Clone)]
struct PendingReq {
    req_seq: usize,
    method: String,
    excerpt_trigger: bool,
}

struct ScribeRuntime {
    tape: TapeStore,
    actor_id: String,
    signer: Option<NoteSigner>,
    audit: Option<AuditControlClient>,
    genesis_hash: String,
    anchored_size: usize,
    anchored_root: Hash,
    pending: BTreeMap<String, PendingReq>,
    anchor_every: usize,
}

impl ScribeRuntime {
    fn anchor_if_needed(&mut self, force: bool) -> Result<(), String> {
        let cur_len = self.tape.len();
        if cur_len <= self.anchored_size {
            return Ok(());
        }
        if !force && (self.anchor_every == 0 || cur_len < self.anchored_size + self.anchor_every) {
            return Ok(());
        }
        let (Some(signer), Some(audit)) = (self.signer.as_ref(), self.audit.as_mut()) else {
            return Ok(());
        };
        let run_id = self.tape.events()[0].run_id.clone();
        let (anchor, sig) =
            build_tape_head(&run_id, "scribe", signer, &self.genesis_hash, &self.tape, self.anchored_size, &self.anchored_root).map_err(|e| e.message)?;
        let res = audit.call_tool("audit_append_tape_head", json!({"anchor": anchor, "scribe_sig": sig}))?;
        let root_hex = res["tape_root"].as_str().unwrap_or("");
        self.anchored_root = sbgk_core::hash::from_hex(root_hex).ok_or_else(|| "invalid tape_root from audit-serve".to_string())?;
        self.anchored_size = cur_len;
        Ok(())
    }

    fn record_inbound(&mut self, raw_line: &str, o: &Opts) -> Result<Option<(Value, String, Value)>, String> {
        let parsed = serde_json::from_str::<Value>(raw_line).ok();
        let id_val = parsed.as_ref().and_then(|v| v.get("id")).cloned().unwrap_or(Value::Null);
        let has_id = parsed.as_ref().is_some_and(|v| v.get("id").is_some() && !v["id"].is_null());
        let raw_method = parsed.as_ref().and_then(|v| v.get("method")).and_then(Value::as_str).unwrap_or("");
        let tool_name = if raw_method == "tools/call" {
            parsed.as_ref().and_then(|v| v.pointer("/params/name")).and_then(Value::as_str).unwrap_or("").to_string()
        } else {
            String::new()
        };
        let method_label = if !tool_name.is_empty() {
            Some(format!("tools/call:{tool_name}"))
        } else if !raw_method.is_empty() {
            Some(raw_method.to_string())
        } else {
            None
        };
        if has_id && self.pending.contains_key(&to_jcs(&id_val)) {
            return Err("duplicate outstanding JSON-RPC request id".into());
        }
        let kind = if has_id { "request" } else { "message" };
        let ev =
            self.tape.append(&self.actor_id, "client_to_server", kind, method_label.as_deref(), id_val.clone(), raw_line.as_bytes()).map_err(|e| e.message)?;
        if has_id {
            let key = to_jcs(&id_val);
            self.pending.insert(
                key,
                PendingReq {
                    req_seq: ev.tape_seq as usize,
                    method: method_label.clone().unwrap_or_default(),
                    excerpt_trigger: !tool_name.is_empty() && o.should_excerpt_tool(&tool_name),
                },
            );
        }
        self.anchor_if_needed(false)?;
        if !tool_name.is_empty() && o.is_gated_tool(&tool_name) {
            let args_val = parsed.as_ref().and_then(|v| v.pointer("/params/arguments")).cloned().unwrap_or_else(|| json!({}));
            return Ok(Some((id_val, tool_name, args_val)));
        }
        Ok(None)
    }

    fn record_outbound(&mut self, raw_line: &str) -> Result<(), String> {
        let parsed = serde_json::from_str::<Value>(raw_line).ok();
        let id_val = parsed.as_ref().and_then(|v| v.get("id")).cloned().unwrap_or(Value::Null);
        let has_id = parsed.as_ref().is_some_and(|v| v.get("id").is_some() && !v["id"].is_null());
        let matched = if has_id { self.pending.remove(&to_jcs(&id_val)) } else { None };
        let kind = if matched.is_some() { "response" } else { "message" };
        let method_ref = matched.as_ref().map(|p| p.method.as_str()).filter(|s| !s.is_empty());
        let ev = self.tape.append(&self.actor_id, "server_to_client", kind, method_ref, id_val, raw_line.as_bytes()).map_err(|e| e.message)?;

        if let Some(p) = matched.filter(|p| p.excerpt_trigger) {
            self.commit_excerpt(&p, ev.tape_seq as usize)?;
        } else {
            self.anchor_if_needed(false)?;
        }
        Ok(())
    }

    fn commit_excerpt(&mut self, p: &PendingReq, response_seq: usize) -> Result<(), String> {
        self.anchor_if_needed(true)?;
        if let Some(audit) = self.audit.as_mut() {
            let (doc_id, bytes, proof) =
                build_excerpt_and_proof(self.tape.dir(), self.tape.events(), self.anchored_size, &[p.req_seq, response_seq]).map_err(|e| e.message)?;
            let text = String::from_utf8(bytes).map_err(|_| "excerpt is not UTF-8".to_string())?;
            audit.call_tool("audit_put_tape_excerpt", json!({"doc_id": doc_id, "text": text, "tape_proof": proof}))?;
        }
        Ok(())
    }

    fn record_gate_verdict(&mut self, tool_name: &str, id: &Value, verdict: &mut GateVerdict) {
        let decision_id = self.pending.get(&to_jcs(id)).map(|p| p.req_seq);

        let payload = to_jcs(&json!({"decision_id":decision_id,"tool": tool_name, "verdict": verdict.to_value()}));
        if let Err(e) = self.tape.append(&self.actor_id, "scribe_internal", "gate_verdict", Some(&format!("gate:{tool_name}")), id.clone(), payload.as_bytes())
        {
            *verdict = GateVerdict::unavailable("local_t8", format!("tape append of gate verdict failed: {}", e.message));
            return;
        }
        if let Some(audit) = self.audit.as_mut() {
            if let Err(e) = audit.call_tool("audit_record_gate_verdict", json!({"decision_id":decision_id,"tool": tool_name, "verdict": verdict.to_value()})) {
                *verdict = GateVerdict::unavailable("local_t8", format!("recording gate verdict in journal failed: {e}"));
            }
        }
    }
}

fn split_command_line(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in cmd.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_ascii_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn run_external_gate(cmd_str: &str, request: &Value, timeout: Duration) -> GateVerdict {
    let parts = split_command_line(cmd_str);
    let Some((prog, args)) = parts.split_first() else {
        return GateVerdict::unavailable("local_t8", "empty --gate-cmd");
    };
    let mut child = match Command::new(prog)
        .args(args)
        .env_remove(SCRIBE_TOKEN_ENV)
        .env_remove(TOKEN_ENV)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return GateVerdict::unavailable("local_t8", format!("cannot spawn gate command '{prog}': {e}")),
    };
    // Pipe I/O is part of the deadline, including a gate that never reads
    // stdin or writes more than a pipe buffer before exiting.
    let start = Instant::now();
    let mut sin = child.stdin.take().expect("piped stdin");
    let sout = child.stdout.take().expect("piped stdout");
    let payload = request.to_string();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(writeln!(sin, "{payload}"));
    });
    let (out_tx, out_rx) = std::sync::mpsc::channel();
    const MAX_OUTPUT: u64 = 65536;
    std::thread::spawn(move || {
        let mut output = String::new();
        let read = sout.take(MAX_OUTPUT + 1).read_to_string(&mut output);
        let _ = out_tx.send(read.map(|_| output));
    });
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if start.elapsed() >= timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return GateVerdict::unavailable("local_t8", "gate command timed out");
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return GateVerdict::unavailable("local_t8", format!("gate wait failed: {e}"));
            }
        }
    };
    let left = || timeout.saturating_sub(start.elapsed());
    if !matches!(rx.recv_timeout(left()), Ok(Ok(()))) {
        return GateVerdict::unavailable("local_t8", "gate input failed");
    }
    let Ok(Ok(stdout)) = out_rx.recv_timeout(left()) else {
        return GateVerdict::unavailable("local_t8", "gate output failed");
    };
    if start.elapsed() >= timeout {
        return GateVerdict::unavailable("local_t8", "gate command timed out");
    }
    if stdout.len() > MAX_OUTPUT as usize || !unique_json_keys(&stdout) {
        return GateVerdict::unavailable("local_t8", "ambiguous or oversized gate output");
    }
    if !status.success() {
        return GateVerdict::unavailable("local_t8", format!("gate command exited with {status}"));
    }
    let parsed: Value = match serde_json::from_str(stdout.trim()) {
        Ok(v) => v,
        Err(e) => return GateVerdict::unavailable("local_t8", format!("gate output is not valid JSON: {e}")),
    };
    match GateVerdict::from_value(&parsed) {
        Ok(v) => v,
        Err(e) => GateVerdict::unavailable("local_t8", format!("invalid GateVerdict schema: {}", e.message)),
    }
}

/// A `tools/list` answer of the server with the tools outside `--allow-tools` removed; any other line unchanged.
fn filter_tools_list(line: &str, o: &Opts) -> String {
    if o.allow_tools.is_none() {
        return line.to_string();
    }
    let Ok(mut msg) = serde_json::from_str::<Value>(line) else { return line.to_string() };
    let Some(tools) = msg.pointer_mut("/result/tools").and_then(|t| t.as_array_mut()) else { return line.to_string() };
    tools.retain(|t| t["name"].as_str().is_some_and(|n| o.tool_allowed(n)));
    msg.to_string()
}

/// What the bridge does with one message from the client.
enum Route {
    Forward(String),
    /// The bridge answers itself.
    Answer(Value),
    /// A notification the bridge swallows.
    Drop,
}

// Only these lease tools declare an agent_id argument. Audit tools authenticate
// the actor with the session token. Other tools keep their original arguments.
fn takes_agent(name: &str) -> bool {
    matches!(name, "sbgk_acquire_directive" | "sbgk_submit_directive" | "sbgk_renew_lease" | "sbgk_release_lease")
}

fn route(line: &str, o: &Opts) -> Route {
    let Ok(mut msg) = serde_json::from_str::<Value>(line) else {
        return Route::Forward(line.to_string()); // the server answers the parse error
    };
    let Some(obj) = msg.as_object_mut() else { return Route::Forward(line.to_string()) };
    let method = obj.get("method").and_then(|m| m.as_str()).unwrap_or("").to_string();
    if method == "shutdown" && !o.allow_shutdown {
        return match obj.get("id") {
            Some(id) => Route::Answer(json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601,
                "message": "shutdown is disabled by the bridge: the server is shared by the swarm"}})),
            None => Route::Drop,
        };
    }
    if method == "tools/call" {
        let name = obj.get("params").and_then(|p| p.get("name")).and_then(|n| n.as_str()).unwrap_or("");
        if !o.tool_allowed(name) {
            return match obj.get("id") {
                Some(id) => Route::Answer(json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32602,
                    "message": format!("tool '{name}' is not allowed for this worker (bridge --allow-tools)")}})),
                None => Route::Drop,
            };
        }
    }
    let call_agent = o
        .agent_id
        .as_ref()
        .filter(|_| method == "tools/call" && obj.get("params").and_then(|p| p.get("name")).and_then(Value::as_str).is_some_and(takes_agent));
    let is_acquire = method == "tools/call" && obj.get("params").and_then(|p| p.get("name")).and_then(|n| n.as_str()) == Some("sbgk_acquire_directive");
    let call_tier = o.tier.as_ref().filter(|_| is_acquire);
    if o.token.is_none() && call_agent.is_none() && call_tier.is_none() {
        return Route::Forward(line.to_string());
    }
    let params = obj.entry("params").or_insert_with(|| json!({}));
    if let Some(p) = params.as_object_mut() {
        if let Some(t) = &o.token {
            let meta = p.entry("_meta").or_insert_with(|| json!({}));
            if let Some(m) = meta.as_object_mut() {
                m.insert("auth_token".into(), json!(t));
            }
        }
        if call_agent.is_some() || call_tier.is_some() {
            let args = p.entry("arguments").or_insert_with(|| json!({}));
            if let Some(m) = args.as_object_mut() {
                if let Some(agent) = call_agent {
                    m.insert("agent_id".into(), json!(agent));
                }
                if let Some(tier) = call_tier {
                    m.insert("tier".into(), json!(tier));
                }
            }
        }
    }
    let is_submit = method == "tools/call" && msg["params"]["name"] == "audit_submit";
    let lines = if is_submit { super::mcp::raw_submit_lines(line) } else { None };
    Route::Forward(super::mcp::forward_json(&msg, lines))
}

fn emit(text: &str) -> std::io::Result<()> {
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes()).and_then(|_| out.write_all(b"\n")).and_then(|_| out.flush())
}

fn try_connect(addr: &str, timeout: Duration) -> Result<TcpStream, String> {
    let t0 = Instant::now();
    loop {
        match TcpStream::connect(addr) {
            Ok(s) => return Ok(s),
            Err(e) if t0.elapsed() >= timeout => return Err(format!("cannot connect to {addr}: {e}")),
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

/// Connect, retrying while the server is still starting.
fn connect(addr: &str, timeout: Duration) -> TcpStream {
    try_connect(addr, timeout).unwrap_or_else(|msg| fail(&msg))
}

pub fn cmd_mcp_bridge(a: &Args) -> i32 {
    let addr = a.req("connect");
    let timeout = Duration::from_millis(a.num("connect-timeout-ms", 5000));
    let token = a.get("token").map(str::to_string).or_else(|| std::env::var(TOKEN_ENV).ok()).filter(|t| !t.is_empty());
    let allow_tools = a.get("allow-tools").map(|s| s.split(',').map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect());
    let gate_tools: Vec<String> =
        a.get("gate-tools").map(|s| s.split(',').map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect()).unwrap_or_default();
    let gate_cmd = a.get("gate-cmd").map(str::to_string);
    let gate_timeout = Duration::from_millis(a.num("gate-timeout-ms", 10_000));
    let excerpt_tools: Vec<String> =
        a.get("excerpt-tools").map(|s| s.split(',').map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect()).unwrap_or_default();
    let excerpt_all_tools = a.sw("excerpt-all-tools");
    let anchor_every: usize = a.num("anchor-every", 0);
    let run_id = a.get("run-id").unwrap_or("c1-run").to_string();
    let tier = a.get("tier").map(str::to_string);
    if let Some(t) = tier.as_deref() {
        if sbgk_core::swarm::WorkerTier::parse(t).is_none() {
            fail(&format!("--tier '{t}' must be fast_cheap, standard or heavy_reasoner"));
        }
    }
    let agent_id = a.get("agent-id").map(str::to_string);

    if a.sw("recover-unclean") && a.sw("no-recover-unclean") {
        fail("choose only one recovery mode");
    }
    let mut scribe = if let Some(tape_dir) = a.get("tape-dir") {
        let signer = a.get("scribe-key").map(|p| {
            let text = std::fs::read_to_string(p).unwrap_or_else(|e| fail(&format!("cannot read --scribe-key {p}: {e}")));
            NoteSigner::parse(&text).unwrap_or_else(|e| fail(&format!("--scribe-key {p}: {}", e.message)))
        });
        let scribe_token = a.get("scribe-token").map(str::to_string).or_else(|| std::env::var(SCRIBE_TOKEN_ENV).ok()).filter(|t| !t.is_empty());
        let audit_addr = a.get("audit-connect").unwrap_or(&addr);
        let mut audit = scribe_token.map(|tok| AuditControlClient::connect(audit_addr, &tok, timeout).unwrap_or_else(|msg| fail(&msg)));
        let mut genesis_hash = "0".repeat(64);
        let mut anchored_size = 0;
        let mut anchored_root = ZERO_HASH;
        if signer.is_some() != audit.is_some() || (excerpt_all_tools || !excerpt_tools.is_empty()) && audit.is_none() {
            fail("anchoring and excerpts require --scribe-key and a scribe token");
        }
        let vkey = signer.as_ref().map(|s| s.verifier().text());
        let recover = !a.sw("no-recover-unclean");
        let mut tape =
            TapeStore::open_for_bridge(Path::new(tape_dir), &run_id, vkey.as_deref(), recover).unwrap_or_else(|e| fail(&format!("--tape-dir: {}", e.message)));
        if let Some(client) = &mut audit {
            let status = client.call_tool("audit_status", json!({"telemetry":true})).unwrap_or_else(|e| fail(&e));
            if status["run_id"] != run_id {
                fail("tape run differs from the audit journal");
            }
            genesis_hash = status["genesis_hash"].as_str().unwrap_or_else(|| fail("expected a rules 6 journal")).to_string();
            if !status["tape_head"].is_null() {
                let h = &status["tape_head"];
                anchored_size = h["tape_size"].as_u64().unwrap_or(0) as usize;
                if anchored_size == 0 || anchored_size > tape.len() {
                    fail("local tape is missing an anchored prefix");
                }
                anchored_root = sbgk_core::audit::trees::log_root(&tape.event_hashes()[..anchored_size]);
                if h["tape_root"] != sbgk_core::hash::to_hex(&anchored_root) {
                    fail("tape prefix differs from the journal");
                }
            }
        }
        let previous_len = tape.len();
        tape.bind_for_bridge(&genesis_hash, vkey.as_deref(), recover).unwrap_or_else(|e| fail(&e.message));
        let mut writer = ScribeRuntime {
            tape,
            actor_id: agent_id.clone().unwrap_or_else(|| "agent".to_string()),
            signer,
            audit,
            genesis_hash,
            anchored_size,
            anchored_root,
            pending: BTreeMap::new(),
            anchor_every,
        };
        writer.resend_pending().unwrap_or_else(|e| fail(&e));
        if previous_len > 0 && writer.tape.len() > writer.anchored_size {
            writer.anchor_if_needed(true).unwrap_or_else(|e| fail(&e));
        }
        Some(writer)
    } else {
        None
    };

    let o = Arc::new(Opts {
        token,
        agent_id,
        tier,
        allow_shutdown: a.sw("allow-shutdown"),
        allow_tools,
        gate_tools,
        gate_cmd,
        gate_timeout,
        excerpt_tools,
        excerpt_all_tools,
        run_id,
    });

    let stream = connect(&addr, timeout);
    let _ = stream.set_nodelay(true);
    let rd = stream.try_clone().unwrap_or_else(|e| fail(&format!("socket: {e}")));
    drain::install().unwrap_or_else(|e| fail(&e));
    let mut w = stream;
    let reader = drain::inputs(rd);
    let mut deadline: Option<Instant> = None;
    let reason = loop {
        let signal = drain::signal_code();
        if signal != 0 {
            break Drain::Signal(signal);
        }
        let unanswered = scribe.as_ref().is_some_and(|sc| !sc.pending.is_empty());
        if deadline.is_some_and(|d| Instant::now() >= d) {
            // A client FIN starts a grace period for replies already in flight.
            // Its expiry cannot turn missing replies into a clean shutdown.
            if unanswered {
                eprintln!("upstream timed out with unanswered requests");
                break Drain::Timeout;
            }
            break Drain::Eof;
        }
        let line = match reader.recv_timeout(Duration::from_millis(25)) {
            Ok(Event::Input(line)) => line,
            Ok(Event::Output(line)) => {
                let filtered = filter_tools_list(&line, &o);
                if let Some(sc) = scribe.as_mut() {
                    if let Err(e) = sc.record_outbound(&filtered) {
                        eprintln!("scribe outbound: {e}");
                        break Drain::Transport;
                    }
                }
                if emit(&filtered).is_err() {
                    break Drain::Pipe;
                }
                continue;
            }
            Ok(Event::Eof) => {
                deadline = Some(Instant::now() + Duration::from_secs(2));
                let _ = w.shutdown(Shutdown::Write);
                continue;
            }
            Ok(Event::Disconnected) if deadline.is_some() && !unanswered => break Drain::Eof,
            Ok(Event::Disconnected) => {
                eprintln!("upstream closed before bridge completion");
                break Drain::UpstreamEof;
            }
            // A Windows peer may reset in response to our FIN after client EOF.
            // Treat this as a clean close only after all replies were delivered.
            Ok(Event::Failed("upstream", error)) if deadline.is_some() && !unanswered && error.kind() == std::io::ErrorKind::ConnectionReset => {
                break Drain::Eof
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Ok(Event::Failed(source, error)) => {
                eprintln!("bridge {source} read (closing={}): {error}", deadline.is_some());
                break Drain::Transport;
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                eprintln!("bridge readers stopped unexpectedly");
                break Drain::Transport;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        if o.gate_cmd.is_some() || !o.gate_tools.is_empty() {
            // A batch, a duplicate key, or an id-less tool call cannot skip the gate.
            let request = serde_json::from_str::<Value>(&line).unwrap_or(Value::Null);
            if !request.is_object()
                || !unique_json_keys(&line)
                || (request["method"] == "tools/call" && (request["id"].is_null() || request["params"]["name"].as_str().is_none_or(str::is_empty)))
            {
                if emit(&json!({"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"gate requires an unambiguous JSON-RPC request"}}).to_string())
                    .is_err()
                {
                    break Drain::Pipe;
                }
                continue;
            }
        }
        let gated_call = if let Some(sc) = scribe.as_mut() {
            match sc.record_inbound(&line, &o) {
                Ok(g) => g,
                Err(err) => {
                    eprintln!("scribe inbound: {err}");
                    break Drain::Transport;
                }
            }
        } else if let Ok(v) = serde_json::from_str::<Value>(&line) {
            let name = if v["method"] == "tools/call" { v.pointer("/params/name").and_then(Value::as_str).unwrap_or("") } else { "" };
            if !name.is_empty() && o.is_gated_tool(name) && v.get("id").is_some() {
                Some((v["id"].clone(), name.to_string(), v.pointer("/params/arguments").cloned().unwrap_or_else(|| json!({}))))
            } else {
                None
            }
        } else {
            None
        };

        if let Some((req_id, tool_name, tool_args)) = gated_call {
            let mut tool_args = tool_args;
            // Inspect exactly the operator-supplied actor that route will forward.
            if let (Some(agent), Some(args)) = (o.agent_id.as_ref().filter(|_| takes_agent(&tool_name)), tool_args.as_object_mut()) {
                args.insert("agent_id".into(), json!(agent));
            }
            let gate_req = json!({
                "agent_id": o.agent_id,
                "arguments": tool_args,
                "run_id": o.run_id,
                "tool": tool_name,
            });
            let mut verdict = match o.gate_cmd.as_deref() {
                Some(cmd) => run_external_gate(cmd, &gate_req, o.gate_timeout),
                None => GateVerdict::unavailable("local_t8", "no gate command configured"),
            };
            if let Some(sc) = scribe.as_mut() {
                sc.record_gate_verdict(&tool_name, &req_id, &mut verdict);
            }
            if verdict.decision != "ALLOW" {
                let blocked_resp = json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "isError": true,
                        "content": [{"type": "text", "text": format!("BLOCK: {}", verdict.reason_code)}],
                        "structuredContent": {
                            "status": "BLOCKED",
                            "code": verdict.reason_code,
                            "verdict": verdict.to_value(),
                        }
                    }
                });
                let resp_str = blocked_resp.to_string();
                if let Some(sc) = scribe.as_mut() {
                    if let Err(e) = sc.record_outbound(&resp_str) {
                        eprintln!("scribe outbound: {e}");
                        break Drain::Transport;
                    }
                }
                if emit(&resp_str).is_err() {
                    break Drain::Pipe;
                }
                continue;
            }
        }

        match route(&line, &o) {
            Route::Forward(text) => {
                let mut buf = text.into_bytes();
                buf.push(b'\n');
                if w.write_all(&buf).and_then(|_| w.flush()).is_err() {
                    break Drain::Transport;
                }
            }
            Route::Answer(v) => {
                let resp_str = v.to_string();
                if let Some(sc) = scribe.as_mut() {
                    if let Err(e) = sc.record_outbound(&resp_str) {
                        eprintln!("scribe outbound: {e}");
                        break Drain::Transport;
                    }
                }
                if emit(&resp_str).is_err() {
                    break Drain::Pipe;
                }
            }
            Route::Drop => {}
        }
    };
    let _ = w.shutdown(Shutdown::Both);
    if let Some(sc) = scribe.as_mut() {
        if let Err(e) = sc.finish(reason, deadline.is_some()) {
            eprintln!("{}", json!({"status":"error","message":e}));
            return if e == "final anchor pending delivery" { 74 } else { 2 };
        }
    }
    reason.code()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(token: Option<&str>, agent: Option<&str>) -> Opts {
        Opts {
            token: token.map(str::to_string),
            agent_id: agent.map(str::to_string),
            tier: None,
            allow_shutdown: false,
            allow_tools: None,
            gate_tools: Vec::new(),
            gate_cmd: None,
            gate_timeout: Duration::from_secs(5),
            excerpt_tools: Vec::new(),
            excerpt_all_tools: false,
            run_id: "test-run".into(),
        }
    }

    #[test]
    fn allow_tools_hides_and_refuses_the_other_tools() {
        let o = Opts { allow_tools: Some(vec!["sbgk_acquire_directive".into(), "sbgk_submit_directive".into()]), ..opts(Some("t"), Some("w1")) };
        let call = |name: &str| format!(r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"{name}","arguments":{{}}}}}}"#);
        assert!(matches!(route(&call("sbgk_acquire_directive"), &o), Route::Forward(_)));
        for name in ["sbgk_init_session", "sbgk_post_erratum", "sbgk_apply_events", ""] {
            let Route::Answer(v) = route(&call(name), &o) else { panic!("{name} must not reach the server") };
            assert_eq!((v["id"].as_u64(), v["error"]["code"].as_i64()), (Some(4), Some(-32602)), "{name}");
        }
        let listed = r#"{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"sbgk_init_session"},{"name":"sbgk_acquire_directive"},{"name":"sbgk_snapshot"},{"name":"sbgk_submit_directive"}]}}"#;
        let v: Value = serde_json::from_str(&filter_tools_list(listed, &o)).unwrap();
        let names: Vec<&str> = v["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["sbgk_acquire_directive", "sbgk_submit_directive"]);
        let other = r#"{"jsonrpc":"2.0","id":5,"result":{"structuredContent":{"status":"DIRECTIVE"}}}"#;
        assert_eq!(filter_tools_list(other, &o), other);
        assert_eq!(filter_tools_list(listed, &opts(None, None)), listed);
    }

    #[test]
    fn routes_inject_the_token_and_the_operator_agent_id() {
        let o = opts(Some("s3cret"), Some("alpha"));
        let Route::Forward(t) =
            route(r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sbgk_acquire_directive","arguments":{"agent_id":"model-made-up"}}}"#, &o)
        else {
            panic!("forward")
        };
        let v: Value = serde_json::from_str(&t).unwrap();
        assert_eq!(v["params"]["_meta"]["auth_token"], "s3cret");
        assert_eq!(v["params"]["arguments"]["agent_id"], "alpha", "the operator's id wins");
        let Route::Forward(t) = route(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#, &o) else { panic!("forward") };
        let v: Value = serde_json::from_str(&t).unwrap();
        assert_eq!((v["params"]["_meta"]["auth_token"].as_str(), v["params"].get("arguments")), (Some("s3cret"), None));
        let raw = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
        assert!(matches!(route(raw, &opts(None, None)), Route::Forward(t) if t == raw));
        assert!(matches!(route("not json", &o), Route::Forward(t) if t == "not json"));
    }

    #[test]
    fn the_bridge_passes_original_audit_lines_to_the_server() {
        let raw = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"audit_submit","arguments":{"lines":[{"kind":"definition","local_id":"d","scope":{"area":"north","ar\u0065a":"south"}}]}}}"#;
        let Route::Forward(forwarded) = route(raw, &opts(Some("test-token"), Some("agent"))) else { panic!("forward") };
        let original = super::super::mcp::raw_submit_lines(raw).unwrap();
        let carried = super::super::mcp::raw_submit_lines(&forwarded).unwrap();
        assert_eq!(carried.get(), original.get());
        let value: Value = serde_json::from_str(&forwarded).unwrap();
        assert!(value["params"]["arguments"].get("agent_id").is_none());
        assert_eq!(value["params"]["_meta"]["auth_token"], "test-token");
    }
}
