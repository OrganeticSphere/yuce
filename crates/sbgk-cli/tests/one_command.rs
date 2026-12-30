//! `sbgk mcp`: one agent on its own folder as ONE MCP server over stdio. The run is the one `audit-serve --profile solo` starts;
//! the command keeps the two tokens to itself, routes each tool to its subject, closes the owner's writing tools unless asked,
//! resumes from the journal in `<folder>/.yuce/`, and gives a long answer in parts.

use serde_json::{json, Value};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_sbgk");
const POLICY: &str = "# Refund policy\n\nRefunds are accepted within 30 days of purchase.\n\nThe refund window was 14 days before 2026.\n";

struct Folder(PathBuf);

impl Folder {
    fn new(tag: &str) -> Folder {
        static UNIQUE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let nonce = format!(
            "{}-{}",
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
            UNIQUE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let dir = std::env::temp_dir().join(format!("sbgk_one_command_{tag}_{}_{nonce}", std::process::id()));
        std::fs::create_dir_all(dir.join("docs")).unwrap();
        std::fs::write(dir.join("docs/policy.md"), POLICY).unwrap();
        Folder(dir)
    }

    fn docs(&self) -> String {
        self.0.join("docs").display().to_string()
    }

    /// One client session: initialize, tools/list, then the given tool calls; stdin closes after them.
    fn session(&self, flags: &[&str], calls: &[Value]) -> (Vec<Value>, Vec<Value>, Output) {
        let calls: Vec<String> = calls
            .iter()
            .enumerate()
            .map(|(i, call)| {
                let mut call = call.clone();
                call["jsonrpc"] = json!("2.0");
                call["id"] = json!(10 + i);
                call.to_string()
            })
            .collect();
        self.session_text(flags, &calls)
    }

    /// The same session, with the requests after tools/list as the client wrote them.
    fn session_text(&self, flags: &[&str], calls: &[String]) -> (Vec<Value>, Vec<Value>, Output) {
        let mut child =
            Command::new(BIN).arg("mcp").args(flags).current_dir(&self.0).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let mut messages = vec![
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "test", "version": "0"}}})
            .to_string(),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}).to_string(),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).to_string(),
        ];
        messages.extend(calls.iter().cloned());
        let text: String = messages.iter().map(|m| format!("{m}\n")).collect();
        // a command that refuses to start exits without reading its input: the write can find the pipe closed, and what is
        // checked then is the exit and what the command said
        match child.stdin.take().unwrap().write_all(text.as_bytes()) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
            Err(e) => panic!("writing to sbgk mcp: {e}"),
        }
        let out = child.wait_with_output().unwrap();
        let lines = |b: &[u8]| String::from_utf8_lossy(b).lines().filter_map(|l| serde_json::from_str(l).ok()).collect::<Vec<Value>>();
        (lines(&out.stdout), lines(&out.stderr), out)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn call(name: &str, args: Value) -> Value {
    json!({"method": "tools/call", "params": {"name": name, "arguments": args}})
}

fn tool_names(answers: &[Value]) -> Vec<String> {
    answers[1]["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap().to_string()).collect()
}

fn structured(answer: &Value) -> Value {
    answer["result"]["structuredContent"].clone()
}

#[test]
fn one_command_starts_a_run_on_a_folder_and_answers_as_the_agent_and_the_owner() {
    let f = Folder::new("start");
    let (answers, notes, out) = f.session(
        &["--docs", &f.docs(), "--ask", "What is the refund window?"],
        &[call("audit_acquire", json!({"max_wait_ms": 0})), call("audit_status", json!({}))],
    );
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(answers[0]["result"]["serverInfo"]["name"], "yuce");
    assert_eq!(
        tool_names(&answers),
        [
            "audit_acquire",
            "audit_submit",
            "audit_renew",
            "audit_release",
            "audit_status",
            "audit_record",
            "audit_dependents",
            "audit_active_claims",
            "audit_diff",
            "audit_fallen",
            "audit_coverage",
            "audit_withdraw_preview",
            "audit_key",
            "audit_keys",
            "audit_context",
            "audit_snapshot",
            "audit_more"
        ]
    );
    let directive = structured(&answers[2]);
    assert_eq!(directive["status"], "DIRECTIVE");
    assert_eq!(directive["kind"], "EXTEND");
    assert!(structured(&answers[3])["completion"].is_object(), "the owner's status answers");
    // the journal sits in the folder's hidden .yuce, and the folder scan took only the document
    let wal = f.0.join("docs/.yuce/run.wal");
    assert!(wal.metadata().unwrap().len() > 0);
    let docs = notes.iter().find(|n| n["status"] == "docs").unwrap();
    assert_eq!(docs["taken"], json!(["policy.md"]));
    let question = notes.iter().find(|n| n["status"] == "question").unwrap();
    assert_eq!(question["about"], json!(["refund", "window"]));
}

#[test]
fn the_owners_writing_tools_are_closed_unless_the_command_opens_them() {
    let f = Folder::new("owner");
    let withdraw = call("audit_withdraw_text", json!({"doc_id": "policy.md", "exact_quote": "30 days"}));
    let preview = call("audit_withdraw_preview", json!({"doc_id": "policy.md", "exact_quote": "30 days"}));
    let (answers, _, _) = f.session(&["--docs", &f.docs(), "--ask", "What is the refund window?"], &[withdraw.clone(), preview.clone()]);
    assert!(!tool_names(&answers).contains(&"audit_withdraw_text".to_string()));
    assert_eq!(answers[2]["error"]["code"], -32003, "{}", answers[2]);
    // the preview writes nothing, so it is open with the reading tools
    let wal = f.0.join("docs/.yuce/run.wal");
    let bytes = std::fs::read(&wal).unwrap();
    assert_eq!((structured(&answers[3])["status"].clone(), structured(&answers[3])["written"].clone()), (json!("PREVIEW"), json!(false)), "{}", answers[3]);
    let (answers, _, _) = f.session(&["--docs", &f.docs()], std::slice::from_ref(&preview));
    assert_eq!(structured(&answers[2])["status"], "PREVIEW");
    assert_eq!(std::fs::read(&wal).unwrap(), bytes, "a preview writes nothing");
    // a token the client sends chooses nothing: the tool's name decides the subject
    let forged = json!({"method": "tools/call", "params": {"name": "audit_withdraw_text", "auth_token": "x",
                        "arguments": {"doc_id": "policy.md", "exact_quote": "30 days", "auth_token": "y"}}});
    let (answers, _, _) = f.session(&["--docs", &f.docs()], &[forged]);
    assert_eq!(answers[2]["error"]["code"], -32003);
    let status = call("audit_submission_status", json!({"actor_id":"worker", "submission_id":"absent"}));
    let (answers, _, _) = f.session(&["--docs", &f.docs(), "--owner-tools", "all"], &[withdraw, status]);
    let tools = tool_names(&answers);
    assert_eq!(tools.iter().filter(|n| *n == "audit_submission_status").count(), 1);
    assert_eq!(tools.iter().collect::<std::collections::BTreeSet<_>>().len(), tools.len());
    assert_eq!(structured(&answers[3])["status"], "NOT_FOUND", "{}", answers[3]);
    assert!(tool_names(&answers).contains(&"audit_close".to_string()));
    assert_eq!(structured(&answers[2])["status"], "REVOKED", "{}", answers[2]);
    let (answers, _, _) = f.session(&["--docs", &f.docs(), "--owner-tools", "none"], &[]);
    assert_eq!(tool_names(&answers), ["audit_acquire", "audit_submit", "audit_renew", "audit_release", "audit_more"]);
}

#[test]
fn started_again_it_resumes_the_run_of_its_journal() {
    let f = Folder::new("resume");
    let flags = ["--docs", &f.docs(), "--ask", "What is the refund window?"];
    let (_, first, _) = f.session(&flags, &[]);
    let ready = |notes: &[Value]| notes.iter().find(|n| n["status"] == "ready").cloned().unwrap();
    assert_eq!(ready(&first)["audit"]["resumed"], false);
    let (answers, again, out) = f.session(&flags, &[call("audit_acquire", json!({"max_wait_ms": 0}))]);
    assert!(out.status.success());
    assert_eq!(ready(&again)["audit"]["resumed"], true);
    assert_eq!(ready(&again)["audit"]["run_id"], ready(&first)["audit"]["run_id"]);
    let resuming = again.iter().find(|n| n["status"] == "resuming").unwrap();
    assert_eq!(resuming["not_read"], json!(["docs", "ask"]));
    assert_eq!(structured(&answers[2])["status"], "DIRECTIVE");
}

#[test]
fn a_long_answer_comes_in_parts_and_the_parts_rebuild_it() {
    let f = Folder::new("parts");
    let (first, _, _) = f.session(
        &["--docs", &f.docs(), "--ask", "What is the refund window?", "--max-result-chars", "1000"],
        &[call("audit_acquire", json!({"max_wait_ms": 0}))],
    );
    let text = first[2]["result"]["content"][0]["text"].as_str().unwrap().to_string();
    assert!(first[2]["result"].get("structuredContent").is_none(), "a paged answer carries no second, whole copy");
    let (header, _) = text.split_once('\n').unwrap();
    let header: Value = serde_json::from_str(header).unwrap();
    let parts = header["parts"].as_u64().unwrap() as usize;
    assert!(parts >= 2);
    assert_eq!(header["about"]["status"], "DIRECTIVE");
    // the parts live in the process that cut them: ask for them in the same session
    let more: Vec<Value> = (2..=parts).map(|n| call("audit_more", json!({"handle": header["answer_in_parts"], "part": n}))).collect();
    let mut calls = vec![call("audit_acquire", json!({"max_wait_ms": 0}))];
    calls.extend(more);
    let (answers, _, _) = f.session(&["--docs", &f.docs(), "--max-result-chars", "1000"], &calls);
    let first_text = answers[2]["result"]["content"][0]["text"].as_str().unwrap();
    assert!(first_text.chars().count() <= 1000, "the first part, its header included, fits the limit");
    let (header, body) = first_text.split_once('\n').unwrap();
    let header: Value = serde_json::from_str(header).unwrap();
    let mut whole = body.to_string();
    for n in 2..=header["parts"].as_u64().unwrap() as usize {
        let t = answers[1 + n]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(t.chars().count() <= 1000);
        let (h, b) = t.split_once('\n').unwrap();
        assert_eq!(serde_json::from_str::<Value>(h).unwrap()["part"], n);
        whole.push_str(b);
    }
    let directive: Value = serde_json::from_str(&whole).expect("the parts put together are the whole answer");
    assert_eq!(directive["task_id"], header["about"]["task_id"]);
    assert!(directive["prompt"].as_str().unwrap().contains("Refunds are accepted within 30 days of purchase."));
    // a part that does not exist is an error, not a silence
    let (answers, _, _) = f.session(&["--docs", &f.docs()], &[call("audit_more", json!({"handle": "r999", "part": 2}))]);
    assert_eq!(answers[2]["result"]["isError"], true);
}

#[test]
fn a_run_cannot_start_without_its_question() {
    let f = Folder::new("question");
    let (_, _, out) = f.session(&["--docs", &f.docs()], &[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--ask"));
    let (_, _, out) = f.session(&["--docs", &f.docs(), "--ask", "Why so?"], &[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--about"));
    assert!(!f.0.join("docs/.yuce/run.wal").exists(), "a refused start leaves no journal");
}

#[test]
fn the_asked_question_replaces_no_file_beside_the_journal() {
    // Codex's review of e13e2802, OCMCP-01: with --wal, a questions.json beside the journal was overwritten
    let f = Folder::new("sibling");
    let theirs = f.0.join("questions.json");
    let original = b"[{\"id\":\"owner-question\",\"text\":\"Keep this file\",\"about\":[\"refund\"]}]\n";
    std::fs::write(&theirs, original).unwrap();
    let wal = f.0.join("custom.wal").display().to_string();
    let (answers, notes, out) =
        f.session(&["--docs", &f.docs(), "--wal", &wal, "--ask", "What is the refund window?"], &[call("audit_acquire", json!({"max_wait_ms": 0}))]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(std::fs::read(&theirs).unwrap(), original);
    let question = notes.iter().find(|n| n["status"] == "question").unwrap();
    assert_eq!(question["text"], "What is the refund window?");
    assert!(question.get("file").is_none(), "the question goes to the run without a file");
    // the run took the asked question, not the file beside its journal
    assert!(structured(&answers[2])["prompt"].as_str().unwrap().contains("What is the refund window?"));
    // and the default journal folder holds no question file either
    let g = Folder::new("nofile");
    let (_, _, out) = g.session(&["--docs", &g.docs(), "--ask", "What is the refund window?"], &[]);
    assert!(out.status.success());
    assert!(!g.0.join("docs/.yuce/questions.json").exists());
}

#[test]
fn metadata_that_is_not_an_object_is_refused_and_the_session_goes_on() {
    // Codex's review of e13e2802, OCMCP-02: a _meta that was not an object ended the process
    let f = Folder::new("meta");
    let mut calls = Vec::new();
    for meta in [json!([]), json!("text"), json!(42), json!(false)] {
        calls.push(json!({"method": "tools/call", "params": {"name": "audit_status", "arguments": {}, "_meta": meta}}));
    }
    calls.push(json!({"method": "tools/call", "params": {"name": "audit_status", "arguments": {}, "_meta": null}}));
    calls.push(json!({"method": "tools/call", "params": {"name": "audit_status", "arguments": {}, "_meta": {"trace": "kept", "auth_token": "x"}}}));
    calls.push(json!({"method": "ping"}));
    let (answers, _, out) = f.session(&["--docs", &f.docs(), "--ask", "What is the refund window?"], &calls);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    for a in &answers[2..6] {
        assert_eq!(a["error"]["code"], -32602, "{a}");
    }
    assert!(structured(&answers[6])["completion"].is_object(), "a null _meta is no _meta: {}", answers[6]);
    assert!(structured(&answers[7])["completion"].is_object(), "{}", answers[7]);
    assert_eq!(answers[8]["result"], json!({}));
}

#[test]
fn every_part_fits_the_limit_even_with_a_long_document_name() {
    // Codex's review of e13e2802, OCMCP-03: the task's key (it holds the document's name) made the first part 1099 of 1000
    let f = Folder::new("longkey");
    let mut deep = f.0.join("docs");
    for _ in 0..8 {
        deep.push("a".repeat(55));
    }
    std::fs::create_dir_all(&deep).unwrap();
    std::fs::write(deep.join("refund.md"), POLICY).unwrap();
    std::fs::remove_file(f.0.join("docs/policy.md")).unwrap();
    let flags = ["--docs", &f.docs(), "--ask", "What is the refund window?", "--max-result-chars", "1000"];
    let (first, _, out) = f.session(&flags, &[call("audit_acquire", json!({"max_wait_ms": 0}))]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let text = first[2]["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.chars().count() <= 1000, "{} characters", text.chars().count());
    let header: Value = serde_json::from_str(text.split_once('\n').unwrap().0).unwrap();
    let parts = header["parts"].as_u64().unwrap() as usize;
    // the long key did not fit beside half a part and was left out of the header; the task's id and status stay
    assert!(header["about"].get("key").is_none());
    assert_eq!(header["about"]["status"], "DIRECTIVE");
    let mut calls = vec![call("audit_acquire", json!({"max_wait_ms": 0}))];
    calls.extend((2..=parts).map(|n| call("audit_more", json!({"handle": header["answer_in_parts"], "part": n}))));
    let (answers, _, _) = f.session(&["--docs", &f.docs(), "--max-result-chars", "1000"], &calls);
    let header: Value = serde_json::from_str(answers[2]["result"]["content"][0]["text"].as_str().unwrap().split_once('\n').unwrap().0).unwrap();
    assert_eq!(header["parts"].as_u64().unwrap() as usize, parts);
    let mut whole = String::new();
    for a in &answers[2..] {
        let t = a["result"]["content"][0]["text"].as_str().unwrap();
        assert!(t.chars().count() <= 1000, "{} characters", t.chars().count());
        whole.push_str(t.split_once('\n').unwrap().1);
    }
    let directive: Value = serde_json::from_str(&whole).expect("the parts put together are the whole answer");
    assert_eq!(directive["task_id"], header["about"]["task_id"]);
    assert!(directive["key"].as_str().unwrap().contains(&"a".repeat(55)), "the whole answer still holds the key");
}

/// Codex's recheck of PR 88: the command adds its token to a call and hands the audit server the lines as the client wrote
/// them. A scope that names the axis `area` twice (once escaped), beside axes named `kind` and `local_id`, reaches the
/// server's check and is refused; the same line without the repetition goes on to the server's own answer.
#[test]
fn the_lines_of_a_submission_reach_the_audit_server_as_the_client_wrote_them() {
    let f = Folder::new("raw_lines");
    let submit = |id: u32, axis: &str| {
        format!(
            r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"audit_submit","arguments":{{"task_id":"no-such-task","lines":[{{"kind":"definition","local_id":"d","concept":"c","text":"t","based_on":["o"],"scope":{{"kind":"district","local_id":"section1","area":"south","{axis}":"north"}}}}]}}}}}}"#
        )
    };
    let (answers, _, out) = f.session_text(&["--docs", &f.docs(), "--ask", "What is the refund window?"], &[submit(10, r"area"), submit(11, "zone")]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(
        (&answers[2]["id"], &answers[2]["error"]["code"], &answers[2]["error"]["data"]["code"]),
        (&json!(10), &json!(-32602), &json!("SCOPE_INVALID")),
        "{}",
        answers[2]
    );
    assert_eq!(answers[3]["id"], 11);
    assert_ne!(answers[3]["error"]["data"]["code"], "SCOPE_INVALID", "{}", answers[3]);
}

#[test]
fn snapshot_follows_owner_read_visibility_and_keeps_the_mask() {
    for mode in ["none", "read", "all"] {
        let f = Folder::new(&format!("snap_{mode}"));
        let (answers, _, out) = f.session(
            &["--docs", &f.docs(), "--ask", "What is the refund window?", "--owner-tools", mode],
            &[call("audit_snapshot", json!({})), call("audit_snapshot", json!({"redact_withdrawn":false}))],
        );
        assert!(out.status.success(), "{out:?}");
        assert_eq!(tool_names(&answers).iter().filter(|n| *n == "audit_snapshot").count(), usize::from(mode != "none"));
        for tool in ["audit_proof", "audit_verify"] {
            assert_eq!(tool_names(&answers).iter().filter(|n| *n == tool).count(), usize::from(mode == "all"));
        }
        if mode == "none" {
            assert_eq!(answers[2]["error"]["code"], -32003);
        } else {
            let record = answers[1]["result"]["tools"].as_array().unwrap().iter().find(|v| v["name"] == "audit_record").unwrap();
            assert_eq!(record["inputSchema"]["properties"]["redact_withdrawn"]["enum"], json!([true]));
            assert_eq!(structured(&answers[2])["schema"], "audit-snapshot/1");
            assert_eq!(structured(&answers[3])["error"]["code"], "BAD_ARGUMENT");
        }
    }
}

/// `yuce mcp` / `sbgk mcp` auto-proxies the owner token, so it MUST block
/// `audit_record` with `redact_withdrawn: false` BEFORE forwarding (-32003 FORBIDDEN), even under `--owner-tools all`,
/// while still serving redacted default reads with `run_id`, `wal_head`, and `entry_count`.
#[test]
fn yuce_mcp_blocks_redact_withdrawn_false_even_under_owner_tools_all() {
    const YUCE: &str = env!("CARGO_BIN_EXE_yuce");
    const SECRET_QUOTE: &str = "Refunds are accepted within 30 days of purchase.";

    let f = Folder::new("mcp_redact_gate");
    let run_bin = |bin: &str, flags: &[&str], calls: &[Value]| -> (Vec<Value>, Output) {
        let mut child =
            Command::new(bin).arg("mcp").args(flags).current_dir(&f.0).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let mut messages = vec![
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "auto-client", "version": "0"}}})
            .to_string(),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}).to_string(),
        ];
        for (i, c) in calls.iter().enumerate() {
            let mut msg = c.clone();
            msg["jsonrpc"] = json!("2.0");
            msg["id"] = json!(10 + i);
            messages.push(msg.to_string());
        }
        let text: String = messages.iter().map(|m| format!("{m}\n")).collect();
        child.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        let lines = String::from_utf8_lossy(&out.stdout).lines().filter_map(|l| serde_json::from_str(l).ok()).collect::<Vec<Value>>();
        (lines, out)
    };

    // 1. Live interactive `yuce mcp --owner-tools all` session: acquire -> submit -> revoke -> audit_record checks.
    let mut child = Command::new(YUCE)
        .args(["mcp", "--docs", &f.docs(), "--ask", "What is the refund window?", "--owner-tools", "all"])
        .current_dir(&f.0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = std::io::BufReader::new(child.stdout.take().unwrap());
    let mut req_id = 0u64;
    let mut send_recv = |stdin: &mut std::process::ChildStdin, msg: Value| -> Value {
        req_id += 1;
        let mut req = msg;
        req["jsonrpc"] = json!("2.0");
        req["id"] = json!(req_id);
        writeln!(stdin, "{req}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        assert!(std::io::BufRead::read_line(&mut stdout, &mut line).unwrap() > 0, "yuce mcp closed stdout unexpectedly");
        serde_json::from_str(&line).unwrap()
    };

    let init = send_recv(
        &mut stdin,
        json!({
            "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "auto-client", "version": "0"}}
        }),
    );
    assert!(init.get("result").is_some(), "{init}");
    writeln!(stdin, "{}", json!({"jsonrpc": "2.0", "method": "notifications/initialized"})).unwrap();
    stdin.flush().unwrap();

    let acq = send_recv(&mut stdin, call("audit_acquire", json!({"max_wait_ms": 0})));
    let directive = structured(&acq);
    assert_eq!(directive["status"], "DIRECTIVE", "{directive}");
    let prefix = directive["local_id_prefix"].as_str().unwrap();
    let doc = directive["key"].as_str().unwrap().strip_prefix("doc:").unwrap().split('#').next().unwrap();
    let lines = json!([
        {"kind": "observe", "local_id": format!("{prefix}o1"), "doc_id": doc, "exact_quote": SECRET_QUOTE, "terms": [SECRET_QUOTE]},
        {"kind": "claim", "local_id": format!("{prefix}c1"), "text": "Refund window is 30 days.", "subject": "refund", "stance": "reported", "based_on": [format!("{prefix}o1")]},
    ]);

    let sub = send_recv(&mut stdin, call("audit_submit", json!({"task_id": directive["task_id"], "lines": lines})));
    let committed = structured(&sub);
    assert_eq!(committed["status"], "COMMITTED", "{committed}");
    let obs_id = committed["accepted"][0].as_str().unwrap().to_string();

    let rev = send_recv(&mut stdin, call("audit_revoke", json!({"record": obs_id})));
    assert_eq!(structured(&rev)["status"], "REVOKED", "{rev}");

    let rec_default = send_recv(&mut stdin, call("audit_record", json!({"record": obs_id})));
    let rec_true = send_recv(&mut stdin, call("audit_record", json!({"record": obs_id, "redact_withdrawn": true})));
    let blocked_all = send_recv(&mut stdin, call("audit_record", json!({"record": obs_id, "redact_withdrawn": false})));
    let bad_type_reply = send_recv(&mut stdin, call("audit_record", json!({"record": obs_id, "redact_withdrawn": "false"})));
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

    // Default and explicit redact_withdrawn=true succeed with full redaction and slice metadata.
    for reply in [&rec_default, &rec_true] {
        let rec = structured(reply);
        assert_eq!((rec["status"].as_str(), rec["grounded"].as_bool(), rec["quote_redacted"].as_bool()), (Some("RECORD"), Some(false), Some(true)), "{rec}");
        assert!(rec.get("quote").is_none(), "withdrawn observe must omit quote: {rec}");
        assert!(rec["run_id"].is_string() && rec["wal_head"].as_str().is_some_and(|h| h.len() == 64) && rec["entry_count"].as_u64().unwrap_or(0) > 0, "{rec}");
        let serialized = rec.to_string();
        for start in 0..=(SECRET_QUOTE.len() - 10) {
            assert!(!serialized.contains(&SECRET_QUOTE[start..start + 10]), "leaked 10-byte substring via yuce mcp: {rec}");
        }
    }

    // redact_withdrawn=false MUST be blocked before forward with JSON-RPC -32003 even under `--owner-tools all`!
    assert_eq!(blocked_all["error"]["code"], json!(-32003), "yuce mcp --owner-tools all must block redact_withdrawn=false: {blocked_all}");
    assert!(blocked_all.get("result").is_none(), "blocked call must return pure JSON-RPC error: {blocked_all}");

    // Non-boolean redact_withdrawn is rejected as BAD_ARGUMENT (never coerced to false).
    let bad_type = structured(&bad_type_reply);
    assert_eq!((bad_type["status"].as_str(), bad_type["error"]["code"].as_str()), (Some("error"), Some("BAD_ARGUMENT")), "{bad_type}");

    // 2. Also verify under default `--owner-tools read` via both `yuce mcp` and `sbgk mcp`.
    for bin in [YUCE, BIN] {
        let (read_answers, out) = run_bin(
            bin,
            &["--docs", &f.docs()],
            &[call("audit_record", json!({"record": obs_id})), call("audit_record", json!({"record": obs_id, "redact_withdrawn": false}))],
        );
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let rec = structured(&read_answers[1]);
        assert_eq!(rec["quote_redacted"], json!(true), "{rec}");
        assert!(rec.get("quote").is_none(), "{rec}");
        let blocked_read = &read_answers[2];
        assert_eq!(blocked_read["error"]["code"], json!(-32003), "{bin} mcp default mode must block redact_withdrawn=false: {blocked_read}");
        assert!(blocked_read.get("result").is_none(), "{blocked_read}");
    }
}
