"""Offline synthetic dispute. Install langgraph and langgraph-checkpoint-sqlite first."""
from contextlib import contextmanager
from pathlib import Path
import itertools
import json
import os
import secrets
import subprocess as sp
import tempfile
import sys
from typing import TypedDict
from yuce import binary_path, Client

os.environ.update(LANGSMITH_TRACING="false", LANGCHAIN_TRACING_V2="false")


exe = binary_path()

def cli(*args):
    return json.loads(sp.check_output([exe, *args], timeout=10))


# 1. Journal and bridge for a single local test.
@contextmanager
def local(root):
    pub = cli("keygen", "--name", "journal", "--out", root/"journal.key")["verifier_key"]
    scribe = cli("keygen", "--name", "scribe", "--out", root/"scribe.key")["verifier_key"]
    keys = {role: secrets.token_hex(16) for role in ("owner", "relay", "scribe")}
    subjects = [dict(role=r, id=r, token=t) for r, t in keys.items()]
    (root/"roles").write_bytes(json.dumps(dict(subjects=subjects)).encode())
    (root/"questions").write_bytes(b'[{"id":"q","text":"When?","about":["dispatch"]}]')
    args = [exe, "audit-serve", "--listen", "127.0.0.1:0", "--run-id", "quick",
            "--wal", root/"run.wal", "--subjects", root/"roles", "--questions", root/"questions",
            "--profile", "custom", "--empty-start", "--build-scope", "none",
            "--reading-only", "--signing-key", root/"journal.key",
            "--scribe-pubkey", scribe, "--external-excerpt-bytes", "--tape-dir", root/"tape"]
    with sp.Popen(args, stdout=sp.PIPE) as server:
        try:
            address = "127.0.0.1:" + str(json.loads(server.stdout.readline())["port"])
            env = dict(os.environ, SBGK_MCP_TOKEN=keys["relay"], SBGK_SCRIBE_TOKEN=keys["scribe"])
            bridge = [exe, "mcp-bridge", "--connect", address, "--agent-id", "relay",
                      "--tape-dir", root/"tape", "--run-id", "quick", "--audit-connect", address,
                      "--scribe-key", root/"scribe.key", "--excerpt-all-tools"]
            with sp.Popen(bridge, env=env, stdin=sp.PIPE, stdout=sp.PIPE) as pipe:
                try:
                    yield connect(pipe), pub
                finally:
                    pipe.stdin.close()
                    try:
                        pipe.wait(timeout=5)
                    except sp.TimeoutExpired:
                        pipe.kill()
                        pipe.wait(timeout=5)
            # Seal after the bridge has flushed its last event.
            with Client(address, keys["owner"]) as owner:
                owner.seal()
        finally:
            server.terminate()
            server.wait(timeout=10)


# 2. Sequential JSON-RPC. This test bridge emits one reply per request.
def connect(pipe):
    numbers = itertools.count(1)
    def rpc(method, params, notify=False):
        msg = dict(jsonrpc="2.0", method=method, params=params)
        if not notify:
            msg["id"] = next(numbers)
        pipe.stdin.write(json.dumps(msg, ensure_ascii=False).encode("utf8") + b"\n")
        pipe.stdin.flush()
        if not notify:
            reply = json.loads(pipe.stdout.readline())
            if reply["jsonrpc"] != "2.0" or reply["id"] != msg["id"] or "error" in reply:
                raise RuntimeError(method)
            return reply["result"]

    rpc("initialize", dict(protocolVersion="2024-11-05", capabilities={},
                           clientInfo=dict(name="quick", version="1")))
    rpc("notifications/initialized", {}, notify=True)
    tools = {item["name"] for item in rpc("tools/list", {})["tools"]}
    def call(name, **args):
        if name not in tools:
            raise ValueError(name)
        result = rpc("tools/call", dict(name=name, arguments=args))
        if result.get("isError") or result["structuredContent"].get("status") == "error":
            raise RuntimeError(name)
        return result["structuredContent"]
    return call


class State(TypedDict):
    shown: dict
    approved: dict


def phase(mode, pointer):
    """A separate process persists the interrupt, then exits."""
    from langgraph.graph import StateGraph, START, END
    from langgraph.types import Command, interrupt
    from langgraph.checkpoint.sqlite import SqliteSaver
    config = {"configurable": {"thread_id": "example"}}
    with SqliteSaver.from_conn_string("review.sqlite") as saver:
        builder = StateGraph(State)
        builder.add_node("review", lambda state: {"approved": interrupt(state["shown"])})
        builder.add_edge(START, "review")
        builder.add_edge("review", END)
        graph = builder.compile(checkpointer=saver)
        if mode == "pause":
            return graph.invoke({"shown": pointer}, config)["__interrupt__"][0].value
        if mode != "resume" or graph.get_state(config).next != ("review",):
            raise ValueError("expected one pending review")
        return graph.invoke(Command(resume=pointer), config)["approved"]


def checked(row):
    if type(row) is not dict or set(row) != {"text", "reason"}:
        raise ValueError("expected text and reason")
    for text in row.values():
        if (type(text) is not str or not text.strip() or len(text.encode()) > 1024
                or any(ord(ch) < 32 for ch in text)):
            raise ValueError("expected a short single-line string")
    if row["text"] == row["reason"]:
        raise ValueError("use a distinct withdrawal notice")
    return row["text"], row["reason"]


def run(root, row):
    text, reason = checked(row)  # No process or journal before validation.
    if not exe or sp.check_output([exe, "--version"]).strip() != b"yuce 0.3.6":
        raise RuntimeError("set YUCE_BIN to the 0.3.6 executable")
    def worker(mode, pointer):
        return json.loads(sp.check_output([sys.executable, "-B", Path(__file__).resolve(), mode],
                                            input=json.dumps(pointer).encode(), cwd=root, timeout=90))
    with local(root) as (call, pub):
        call("audit_put_document", doc_id="rule", text=text)
        call("audit_put_document", doc_id="notice", text=reason)
        rows = [dict(kind="observe", local_id="q", doc_id="rule", exact_quote=text),
                dict(kind="claim", local_id="c", text=text, subject="dispatch",
                     object="policy", stance="reported", based_on=["q"])]
        basis, target = call("audit_submit", task="review", lines=rows)["accepted"]
        first = call("audit_seal")
        shown = worker("pause", {"record": target, "text": text})
        notice = call("audit_withdraw_text", doc_id="rule", exact_quote=text, reason_source_id="notice")
        if worker("resume", shown) != {"record": target, "text": text}:
            raise ValueError("wrong approval")
        fallen, = call("audit_fallen", since=notice["since"], limit=20)["rows"]
        if fallen["id"] != target or fallen["fallen_by"] != [basis]:
            raise ValueError("wrong dependency")
        last = call("audit_seal")
    wal = root/"run.wal"
    history = []
    for i, seal in enumerate([first, last]):
        note = root/f"review-{i}.note"
        args = ["--record", target, "--recipient", "reviewer"]
        cli("audit-proof", "--wal", wal, "--seal", str(seal["log_size"]), *args,
            "--proof-mode", "inclusion-only", "--signing-key", root/"journal.key", "--out", note)
        status = cli("audit-proof-verify", "--proof", note, "--key", pub,
                     "--expect-seal", seal["seal_hash"], *args)
        if status["action_allowed"] or basis.encode() in note.read_bytes():
            raise ValueError("unexpected disclosure or permission")
        history.append(status["target_at_seal"])
    if history != ["standing", "withdrawn"]:
        raise ValueError("unexpected history")
    return {"approved": shown, "issuer_history": history, "current_authorization": "unknown",
            "action_allowed": False}


if __name__ == "__main__":
    if len(sys.argv) > 1:
        print(json.dumps(phase(sys.argv[1], json.load(sys.stdin))))
    else:
        with tempfile.TemporaryDirectory() as folder:
            print(json.dumps(run(Path(folder), {"text": "Dispatch by 16:00.", "reason": "Order cancelled."})))
