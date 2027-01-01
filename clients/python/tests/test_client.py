"""The client against a real `sbgk audit-serve`, and against a small socket for what a real server does not do on demand.

The real server needs the binary: `cargo build --release`, or SBGK_BIN with its path. Without it those tests are skipped, unless CI is set.
"""
import json
import os
import pathlib
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

import yuce  # noqa: E402
from yuce import client as C  # noqa: E402

REPO = HERE.parents[2]
CORPUS = REPO / "benchmarks" / "corpora" / "mcp-spec-2026-07-28"
PAGE = "docs/specification/2024-11-05/basic/lifecycle.mdx"
QUOTE = "The initialization phase **MUST** be the first interaction between client and server."
OTHER_QUOTE = "The server **MUST** respond with its own capabilities and information:"
TEAM = ("reader-1", "reader-2", "reader-3")


def binary() -> pathlib.Path | None:
    if os.environ.get("SBGK_BIN"):
        return pathlib.Path(os.environ["SBGK_BIN"])
    target = pathlib.Path(os.environ.get("CARGO_TARGET_DIR") or REPO / "target")
    for name in ("sbgk.exe", "sbgk"):
        if (target / "release" / name).is_file():
            return target / "release" / name
    return None


@unittest.skipIf(binary() is None and not os.environ.get("CI"), "no sbgk binary")
class SignedReceipts(unittest.TestCase):
    def start_run(self, rules):
        work = pathlib.Path(tempfile.mkdtemp(prefix="yuce_receipt_"))
        self.work = work
        self.addCleanup(shutil.rmtree, work)
        key = work / "signer.key"
        subprocess.run([str(binary()), "keygen", "--name", "local", "--out", str(key)], stdout=subprocess.DEVNULL, check=True)
        roles = ("owner", "relay", "swarm")
        tokens = {r: f"{r}-only-local-test-token" for r in roles}
        subjects = [{"id": r, "role": r, "token": tokens[r]} for r in roles]
        (work / "subjects.json").write_text(json.dumps({"subjects": subjects}), encoding="utf-8")
        (work / "questions.json").write_text(json.dumps([{"id": "q1", "text": "Policy?", "about": ["policy"]}]), encoding="utf-8")
        proc = subprocess.Popen(
            [str(binary()), "audit-serve", "--listen", "127.0.0.1:0", "--wal", str(work / "run.wal"),
             "--subjects", str(work / "subjects.json"), "--questions", str(work / "questions.json"), "--empty-start",
             "--profile", "custom", "--build-scope", "none", "--reading-only", "--run-id", "signed-example",
             "--rules", f"r2r-audit-rules/{rules}", "--signing-key", str(key)],
            stdout=subprocess.PIPE, text=True, encoding="utf-8")
        self.addCleanup(proc.stdout.close)
        self.addCleanup(proc.wait)
        self.addCleanup(proc.kill)
        addr = f"127.0.0.1:{json.loads(proc.stdout.readline())['port']}"
        clients = []
        for r in roles:
            client = yuce.Client(addr, tokens[r])
            self.addCleanup(client.close)
            clients.append(client)
        return clients

    def test_owner_snapshot_root_guard_and_read_only_checkpoint_verification(self):
        owner, relay, swarm = self.start_run(6)
        self.assertEqual(owner.snapshot()["tape_bindings"], [])
        for role in (relay, swarm):
            self.assertNotIn("audit_verify", {t["name"] for t in role.tools()})
        owner.call("audit_put_document", doc_id="d", text="policy clause")
        ref = relay.call("audit_submit", task="policy", lines=[
            {"kind": "observe", "local_id": "q", "doc_id": "d", "exact_quote": "policy clause"}])["accepted"][0]
        seal = owner.seal()["log_size"]
        view = owner.snapshot()
        self.assertEqual(view["cone_prov"]["records"][ref]["bundle_bytes"], "retained_inline_in_wal")
        stale = owner.snapshot(expect_tape_roots={"signed-example": "1" * 64})
        self.assertEqual(stale["error"]["code"], "HEAD_MISMATCH")
        self.assertEqual(set(stale), {"error", "status"})
        self.assertNotIn("policy clause", json.dumps(stale))
        result = owner.call("audit_verify", checkpoint=seal)
        self.assertEqual(result["wal_head"], view["wal_head"])
        self.assertTrue(result["checkpoint"]["signature_valid"])
        self.assertEqual(result["tape_check"], "NO_BINDING")
        self.assertEqual(owner.call("audit_verify", checkpoint=seal + 1)["code"], "CHECKPOINT_INVALID")
        self.assertEqual(owner.call("audit_verify", checkpoint=seal, key="invalid")["status"], "error")
        receipt = owner.call("audit_proof", record=ref, proof_mode="self-contained", with_status=True)
        self.assertEqual(receipt["status"], "PROOF_READY")
        self.assertEqual(owner.snapshot(), view)

    def test_minimal_policy_before_write_and_after_revoke(self):
        import runpy
        record = runpy.run_path(str(HERE.parent / "examples" / "minimal_policy.py"))["record_policy"]
        owner, relay, _ = self.start_run(6)
        wal = self.work / "run.wal"
        before = wal.read_bytes()
        marker = "private-example-marker"
        valid = dict(days=14, channel="mail")
        for value in (None, [], {}, dict(valid, note=marker), dict(valid, days=True),
                      dict(valid, days=14.0), dict(valid, days=99), dict(valid, channel=marker)):
            with self.subTest(value=value), self.assertRaises(ValueError):
                record(owner, relay, value)
            self.assertEqual(wal.read_bytes(), before)
        refs = record(owner, relay, valid)
        self.assertEqual(owner.revoke(refs["window"])["status"], "REVOKED")
        self.assertFalse(owner.record(refs["window"])["grounded"])
        self.assertTrue(owner.record(refs["channel"])["grounded"])
        seal = owner.seal()["log_size"]
        self.assertEqual(owner.call("audit_verify", checkpoint=seal)["status"], "VERIFIED")
        self.assertIn(b"Returns within 14 days.", wal.read_bytes())
        for path in self.work.rglob("*"):
            if path.is_file():
                self.assertNotIn(marker.encode(), path.read_bytes())

    def test_status_is_scoped_to_the_named_worker(self):
        owner, relay, swarm = self.start_run(6)
        self.assertEqual(sum(t["name"] == "audit_submission_status" for t in swarm.tools()), 1)
        owner.call("audit_put_document", doc_id="d", text="policy clause")
        answer = dict(task="policy", lines=[{"kind": "observe", "local_id": "q", "doc_id": "d", "exact_quote": "policy clause"}],
                      submission_id="s1")
        issued = relay.call("audit_submit", **answer)
        head = owner.snapshot()["wal_head"]
        self.assertTrue(relay.call("audit_submit", **answer)["replayed"])
        self.assertEqual(owner.snapshot()["wal_head"], head)
        status = relay.call("audit_submission_status", submission_id="s1")
        self.assertEqual(status["accepted_ids"], issued["accepted"])
        self.assertEqual(swarm.call("audit_submission_status", submission_id="s1")["status"], "NOT_FOUND")
        self.assertEqual(swarm.call("audit_submission_status", actor_id="relay", submission_id="s1")["code"], "FORBIDDEN")

    def test_old_workers_cannot_request_a_submission_receipt(self):
        for rules in range(3, 6):
            with self.subTest(rules=rules):
                _, _, swarm = self.start_run(rules)
                self.assertNotIn("audit_submission_status", {tool["name"] for tool in swarm.tools()})
                with self.assertRaises(yuce.RpcError) as denied:
                    swarm.call("audit_submission_status", submission_id="missing")
                self.assertEqual(denied.exception.code, yuce.FORBIDDEN)
                self.doCleanups()

    def test_old_seal_retains_status_without_reissuing_text(self):
        for rules in range(3, 7):
            with self.subTest(rules=rules):
                owner, relay, _ = self.start_run(rules)
                text = "withdraw this sentence"
                owner.call("audit_put_document", doc_id="d", text=text)
                answer = relay.call("audit_submit", task="policy", lines=[
                    {"kind": "observe", "local_id": "q", "doc_id": "d", "exact_quote": text}])
                target = answer["accepted"][0]
                old = owner.seal()["log_size"]
                self.assertIn(text, json.dumps(relay.call("audit_proof", record=target, seal=old, proof_mode="self-contained")))
                owner.withdraw_text("d", text)
                new = owner.seal()["log_size"]
                for seal, status in [(old, "standing"), (new, "withdrawn")]:
                    refused = relay.call("audit_proof", record=target, seal=seal, proof_mode="self-contained")
                    self.assertEqual(refused.get("code"), "PROOF_QUOTE_WITHDRAWN")
                    proof = relay.call("audit_proof", record=target, seal=seal, proof_mode="inclusion-only")["proof"]
                    self.assertEqual(proof["support_status"], status)
                    self.assertNotIn(text, json.dumps([proof, refused]))
                    self.assertEqual(len(proof["inclusion"]["quotes"]), 1)
                    self.assertEqual(proof["inclusion"]["tape_frames"], {})
                relay.ping()
                self.doCleanups()


class Version(unittest.TestCase):
    def test_the_package_has_the_version_of_the_workspace(self):
        workspace = re.search(r'^version = "(.+)"', (REPO / "Cargo.toml").read_text(encoding="utf-8"), re.M).group(1)
        project = re.search(r'^version = "(.+)"', (HERE.parent / "pyproject.toml").read_text(encoding="utf-8"), re.M).group(1)
        self.assertEqual((yuce.__version__, project), (workspace, workspace))


class License(unittest.TestCase):
    def test_the_package_carries_the_license_of_the_repository(self):
        self.assertEqual((HERE.parent / "LICENSE").read_text(encoding="utf-8"), (REPO / "LICENSE").read_text(encoding="utf-8"))


class Lines(unittest.TestCase):
    def test_the_lines_have_the_shape_of_the_schema(self):
        schema = json.loads((REPO / "crates/sbgk-core/src/audit/schema.json").read_text(encoding="utf-8"))
        shapes = {shape["properties"]["kind"]["const"]: shape for shape in schema["oneOf"]}
        for line in (yuce.observe("o1", "d", "q", terms=["t"]), yuce.claim("c1", "text", "s", ["o1"], as_of="2026-11-05")):
            shape = shapes[line["kind"]]
            self.assertLessEqual(set(shape["required"]), set(line))
            self.assertLessEqual(set(line), set(shape["properties"]))


class Scripted:
    """A server that answers `initialize`, then writes what `script(request)` gives for each request, as raw bytes."""

    def __init__(self, script):
        self.script, self.listener = script, socket.create_server(("127.0.0.1", 0))
        self.address = f"127.0.0.1:{self.listener.getsockname()[1]}"
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        connection, _ = self.listener.accept()
        with connection, connection.makefile("rb") as requests:
            for line in requests:
                request = json.loads(line)
                if request["method"] == "initialize":
                    answer = {"id": request["id"], "result": {"subject": {"role": "swarm", "id": "r"}}}
                    connection.sendall((json.dumps(answer) + "\n").encode())
                else:
                    connection.sendall(self.script(request))

    def close(self):
        self.listener.close()


class Wire(unittest.TestCase):
    def agent(self, script, **options):
        server = Scripted(script)
        self.addCleanup(server.close)
        agent = yuce.Client(server.address, "token", **options)
        self.addCleanup(agent.close)
        return agent

    @staticmethod
    def reply(request, **fields):
        return (json.dumps({"id": request["id"], **fields}) + "\n").encode()

    def test_a_late_answer_is_skipped(self):
        def script(request):
            late = json.dumps({"id": request["id"] - 1, "result": {"structuredContent": {"status": "LATE"}}}) + "\n"
            return late.encode() + self.reply(request, result={"structuredContent": {"status": "NOW"}})
        self.assertEqual(self.agent(script).call("audit_status"), {"status": "NOW"})

    def test_an_answer_in_two_pieces_and_a_long_one_are_read(self):
        text = "x" * 200_000
        self.assertEqual(self.agent(lambda r: self.reply(r, result={"structuredContent": {"text": text}})).call("t")["text"], text)

    def test_an_answer_for_another_call_ends_the_connection(self):
        agent = self.agent(lambda r: (json.dumps({"id": r["id"] + 5, "result": {}}) + "\n").encode())
        with self.assertRaises(yuce.ConnectionClosed):
            agent.ping()
        with self.assertRaises(yuce.ConnectionClosed):
            agent.ping()

    def test_what_is_not_json_ends_the_connection(self):
        with self.assertRaises(yuce.ConnectionClosed):
            self.agent(lambda r: b"not json\n").ping()

    def test_an_error_without_an_id_is_an_error(self):
        with self.assertRaises(yuce.RpcError) as caught:
            self.agent(lambda r: b'{"id":null,"error":{"code":-32700,"message":"parse error"}}\n').ping()
        self.assertEqual(caught.exception.code, -32700)

    def test_a_server_that_stays_silent_is_a_timeout_and_the_late_answer_does_not_leak(self):
        calls = []

        def script(request):
            calls.append(request)
            if len(calls) == 1:
                return b""
            first = json.dumps({"id": calls[0]["id"], "result": {"structuredContent": {"status": "OLD"}}}) + "\n"
            return first.encode() + self.reply(request, result={"structuredContent": {"status": "NEW"}})
        agent = self.agent(script, timeout_s=0.3)
        with self.assertRaises(TimeoutError):
            agent.call("audit_status")
        self.assertEqual(agent.call("audit_status"), {"status": "NEW"})

    def test_too_long_an_answer_ends_the_connection(self):
        original, C.MAX_RESPONSE_BYTES = C.MAX_RESPONSE_BYTES, 1000
        self.addCleanup(setattr, C, "MAX_RESPONSE_BYTES", original)
        with self.assertRaises(yuce.ConnectionClosed):
            self.agent(lambda r: b"x" * 5000).ping()

    def test_a_closed_client_says_so_and_closes_twice(self):
        agent = self.agent(lambda r: self.reply(r, result={}))
        agent.close()
        agent.close()
        with self.assertRaises(yuce.ConnectionClosed):
            agent.ping()

    def test_the_reason_of_a_withdrawal_is_sent_only_when_it_is_given(self):
        sent = []

        def script(request):
            sent.append((request["params"]["name"], request["params"]["arguments"]))
            return self.reply(request, result={"structuredContent": {"status": "REVOKED"}})
        agent = self.agent(script)
        agent.revoke("@r")
        agent.revoke("@r", reason_source_id="notice")
        agent.withdraw_text("d", "text")
        agent.withdraw_text("d", "text", reason_source_id="notice")
        agent.release("t1")
        agent.release("t1", reason="ALL_ANSWERS_REFUSED")
        self.assertEqual(sent[4:], [("audit_release", {"task_id": "t1", "timed_out": False}),
                                    ("audit_release", {"task_id": "t1", "timed_out": False, "reason": "ALL_ANSWERS_REFUSED"})])
        del sent[4:]
        self.assertEqual(sent, [("audit_revoke", {"record": "@r"}),
                                ("audit_revoke", {"record": "@r", "reason_source_id": "notice"}),
                                ("audit_withdraw_text", {"doc_id": "d", "exact_quote": "text"}),
                                ("audit_withdraw_text", {"doc_id": "d", "exact_quote": "text", "reason_source_id": "notice"})])

    def test_snapshot_tape_root_guard_is_forwarded_intact(self):
        sent = []

        def script(request):
            sent.append(request["params"]["arguments"])
            return self.reply(request, result={"structuredContent": {"status": "error", "error": {"code": "HEAD_MISMATCH"}}})

        agent = self.agent(script)
        roots = {"run": "a" * 64}
        self.assertEqual(agent.snapshot(expect_tape_roots=roots)["error"]["code"], "HEAD_MISMATCH")
        agent.snapshot(expect_tape_roots={})
        self.assertEqual(sent, [{"expect_tape_roots": roots}, {"expect_tape_roots": {}}])

    def test_snapshot_wire_distinguishes_omitted_empty_and_zero(self):
        sent = []

        def script(request):
            sent.append((request["params"]["name"], request["params"]["arguments"]))
            return self.reply(request, result={"structuredContent": {"status": "error"}})

        agent = self.agent(script)
        agent.snapshot()
        agent.snapshot([], max_bytes=0, max_records=0)
        agent.record("id")
        agent.record("id", redact_withdrawn=False)
        with self.assertRaises(TypeError):
            agent.snapshot("id")
        with self.assertRaises(TypeError):
            agent.record("id", redact_withdrawn=0)
        self.assertEqual(sent, [("audit_snapshot", {}), ("audit_snapshot", {"targets": [], "max_bytes": 0, "max_records": 0}),
                                ("audit_record", {"record": "id"}), ("audit_record", {"record": "id", "redact_withdrawn": False})])

    def test_bad_arguments_are_refused_before_any_call(self):
        agent = self.agent(lambda r: self.reply(r, result={}))
        with self.assertRaises(ValueError):
            agent.acquire(max_wait_ms=C.MAX_WAIT_MS + 1)
        with self.assertRaises(ValueError):
            yuce.Client("no-port", "token")
        with self.assertRaises(ValueError):
            yuce.Client("127.0.0.1:1", "token", timeout_s=0)


@unittest.skipIf(binary() is None and not os.environ.get("CI"), "no sbgk binary")
class RealServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work = pathlib.Path(tempfile.mkdtemp(prefix="yuce_client_"))
        cls.addClassCleanup(shutil.rmtree, cls.work, ignore_errors=True)
        cls.tokens = {who: f"{who}-local-test-token" for who in (*TEAM, "owner")}
        subjects = [{"id": who, "role": "owner" if who == "owner" else "swarm", "token": token} for who, token in cls.tokens.items()]
        (cls.work / "subjects.json").write_text(json.dumps({"subjects": subjects}), encoding="utf-8")
        (cls.work / "questions.json").write_text(json.dumps([{"id": "q1", "text": "How does a connection start?", "about": ["initialization"]}]),
                                                 encoding="utf-8")
        (cls.work / "select.txt").write_text(PAGE + "\n", encoding="utf-8")
        cls.process = subprocess.Popen(
            [str(binary()), "audit-serve", "--listen", "127.0.0.1:0", "--wal", str(cls.work / "run.wal"), "--subjects", str(cls.work / "subjects.json"),
             "--questions", str(cls.work / "questions.json"), "--manifest", str(CORPUS / "manifest.json"), "--repo", str(CORPUS),
             "--select", str(cls.work / "select.txt"), "--run-id", "client-test"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding="utf-8")
        cls.addClassCleanup(cls.process.wait)
        cls.addClassCleanup(cls.process.kill)
        cls.address = f"127.0.0.1:{json.loads(cls.process.stdout.readline())['port']}"

    def connect(self, who):
        agent = yuce.Client(self.address, self.tokens[who])
        self.addCleanup(agent.close)
        return agent

    def test_a_reader_quotes_and_the_owner_withdraws_the_quote(self):
        team = {who: self.connect(who) for who in TEAM}
        owner = self.connect("owner")
        task = next(t for t in (team[who].acquire() for who in TEAM) if t.get("kind") == "EXTEND")
        self.assertEqual(task["status"], "DIRECTIVE")
        p = task["local_id_prefix"]
        reader = team[next(who for who in TEAM if who[-1] == p[1])]
        doc = task["key"].split(":", 1)[1].split("#", 1)[0]

        wrong = reader.submit(task["task_id"], [yuce.observe(p + "o1", doc, QUOTE.replace("first", "forst"))])
        self.assertEqual((wrong["status"], wrong["error"]["code"]), ("REPAIR_REQUIRED", "QUOTE_NOT_FOUND_IN_BYTES"))
        self.assertEqual(owner.status()["records"], 0)

        lines = [yuce.observe(p + "o1", doc, QUOTE, terms=["initialization"]),
                 yuce.claim(p + "c1", "Initialization comes first.", "initialization", [p + "o1"])]
        done = reader.submit(task["task_id"], lines)
        self.assertEqual(done["status"], "COMMITTED")
        quote, claim = done["accepted_locals"][p + "o1"], done["accepted_locals"][p + "c1"]
        self.assertTrue(owner.record(claim)["grounded"])

        sealed = owner.seal()
        self.assertEqual(sealed["status"], "SEALED")
        self.assertEqual((owner.seal()["status"], owner.seal()["log_size"]), ("ALREADY_SEALED", sealed["log_size"]))
        preview = owner.preview_withdrawal(quote)
        self.assertEqual((preview["status"], preview["written"], preview["fell"], preview["quotes_gone"]), ("PREVIEW", False, 1, 1))
        self.assertTrue(owner.record(claim)["grounded"], "a preview writes nothing")
        before = owner.snapshot(iter([claim]))
        self.assertEqual((before["schema"], before["run_id"]), ("audit-snapshot/1", "client-test"))
        self.assertTrue(before["verified"] and before["complete"])
        self.assertIn(owner.record(quote)["id"], before["cone_prov"]["records"])
        single = owner.snapshot([quote], max_records=1)
        self.assertEqual(list(single["cone_prov"]["records"]), [owner.record(quote)["id"]])
        self.assertIn(owner.record(claim)["id"], single["active_claims"])
        guard = {"expect_run_id": before["run_id"], "expect_wal_head": before["wal_head"]}
        self.assertEqual(owner.snapshot([claim], **guard), before)
        self.assertTrue(owner.record(claim, **guard)["grounded"])
        revoked = owner.revoke(quote)
        self.assertEqual((revoked["since"], revoked["fell"]), (preview["since"], preview["fell"]))
        self.assertEqual((revoked["also_revoked"], revoked["fell"], revoked["quotes_gone"]), (0, 1, 1))
        self.assertFalse(owner.record(claim)["grounded"])
        claim_id, quote_id = owner.record(claim)["id"], owner.record(quote)["id"]
        for result, reason in [(owner.snapshot([claim], **guard), "HEAD_MISMATCH"), (owner.record(claim, **guard), "HEAD_MISMATCH"),
                               (owner.record(claim, expect_run_id="another"), "RUN_ID_MISMATCH"),
                               (owner.snapshot(expect_run_id="another"), "RUN_ID_MISMATCH"),
                               (owner.snapshot(max_records=0), "SNAPSHOT_LIMIT_EXCEEDED"),
                               (owner.snapshot(max_bytes=0), "SNAPSHOT_LIMIT_EXCEEDED")]:
            self.assertEqual(set(result), {"status", "error"})
            self.assertEqual((result["status"], result["error"]["code"]), ("error", reason))
        after = owner.snapshot([claim_id])
        self.assertNotEqual(after["wal_head"], before["wal_head"])
        self.assertNotIn("quote", after["cone_prov"]["records"][quote_id])
        self.assertNotIn("quote", owner.record(quote))
        self.assertIn(QUOTE, json.dumps(owner.record(quote, redact_withdrawn=False)))
        report = owner.fallen(revoked["since"])
        self.assertEqual([(r["id"], r["gone"][0]["id"]) for r in report["rows"]], [(claim_id, quote_id)])
        self.assertNotIn(QUOTE, json.dumps(report))
        self.assertEqual(owner.diff(revoked["since"])["fell"]["count"], 2)
        self.assertEqual([d["id"] for d in owner.dependents(quote)["dependents"]], [claim_id])
        self.assertEqual(owner.active_claims(doc)["claims"], 0)
        self.assertEqual(owner.call("audit_status")["records"], owner.status()["records"])
        again = owner.withdraw_text(doc, QUOTE)
        self.assertEqual((again["status"], again["error"]["code"]), ("error", "ALREADY_REVOKED"))
        # the reason of a withdrawal is a document of the journal: another name is refused, and nothing is withdrawn
        unknown = owner.withdraw_text(doc, OTHER_QUOTE, reason_source_id="no-such-document")
        self.assertEqual((unknown["status"], unknown["error"]["field"]), ("error", "reason_source_id"))
        named = owner.withdraw_text(doc, OTHER_QUOTE, reason_source_id=doc)
        self.assertEqual((named["status"], named["also_revoked"]), ("REVOKED", 0))

    def test_who_the_server_says_this_is(self):
        agent = self.connect("reader-1")
        self.assertEqual(agent.subject, {"role": "swarm", "id": "reader-1"})
        self.assertEqual(agent.server["name"], "sbgk-audit")
        self.assertTrue(agent.instructions)
        agent.ping()

    def test_the_role_decides_the_tools(self):
        reader, owner = self.connect("reader-2"), self.connect("owner")
        self.assertEqual({t["name"] for t in reader.tools()}, {"audit_acquire", "audit_submit", "audit_renew", "audit_release"})
        self.assertIn("audit_revoke", {t["name"] for t in owner.tools()})
        self.assertIn("audit_snapshot", {t["name"] for t in owner.tools()})
        with self.assertRaises(yuce.RpcError) as denied:
            reader.snapshot()
        self.assertEqual(denied.exception.code, yuce.FORBIDDEN)
        with self.assertRaises(yuce.RpcError) as caught:
            reader.status()
        self.assertEqual(caught.exception.code, yuce.FORBIDDEN)

    def test_a_token_the_server_does_not_know_is_refused(self):
        with self.assertRaises(yuce.RpcError) as caught:
            yuce.Client(self.address, "a-token-nobody-has-here")
        self.assertEqual(caught.exception.code, yuce.UNAUTHORIZED)

    def test_every_method_names_a_tool_of_the_server(self):
        source = (HERE.parent / "src/yuce/client.py").read_text(encoding="utf-8")
        named = set(re.findall(r'self\.call\("(audit_[a-z_]+)"', source))
        served = set(re.findall(r'"(audit_[a-z_]+)"', (REPO / "crates/sbgk-cli/src/audit_mcp.rs").read_text(encoding="utf-8")))
        self.assertEqual(named - served, set())
        self.assertEqual({t for t in served if t in {"audit_" + n for n in ("acquire", "submit", "renew", "release", "next_card", "submit_ops",
                                                                            "builder_failure", "status", "links", "link_status", "concept_status",
                                                                            "record", "snapshot", "revoke", "withdraw_text", "seal", "terminal_receipt", "close",
                                                                            "dependents", "active_claims", "diff", "fallen", "withdraw_preview")}} - named, set())


if __name__ == "__main__":
    unittest.main()
