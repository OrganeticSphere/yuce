"""The report script of the skill in skills/exact-quote-evidence-journal, on journals written by the binary of this tree: it must
keep reading what the kernel writes. Needs the kernel binary; without it the test is skipped, unless CI is set: CI builds it.
No provider is called."""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from sbgk_bench import common as C  # noqa: E402

SCRIPT = C.ROOT / "skills" / "exact-quote-evidence-journal" / "scripts" / "evidence_report.py"
WINDOW, CARDS = "Return window: 30 days.", "Gift cards are not refundable."
LINES = [
    {"kind": "observe", "local_id": "q1", "doc_id": "policy.txt", "exact_quote": WINDOW},
    {"kind": "observe", "local_id": "q2", "doc_id": "policy.txt", "exact_quote": CARDS},
    {"kind": "claim", "local_id": "c1", "text": "The window is 30 days.", "subject": "window", "object": "30 days",
     "stance": "reported", "based_on": ["q1"]},
    {"kind": "claim", "local_id": "c2", "text": "Gift cards are not refunded.", "subject": "gift cards", "object": "not refunded",
     "stance": "reported", "based_on": ["q2"]},
    {"kind": "claim", "local_id": "c3", "text": "Everything but gift cards can be returned for 30 days.", "subject": "returns",
     "object": "30 days, no gift cards", "stance": "reported", "based_on": ["c1", "c2"]},
    {"kind": "question", "local_id": "g1", "text": "Does the window apply to sale items?", "about": ["sale items"],
     "needed": "the sale terms"},
]


@unittest.skipIf(not C.BIN.exists() and not os.environ.get("CI"), "the kernel binary is not built")
class EvidenceReport(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = pathlib.Path(tmp.name)
        self.stream("start", "--run-id", "t")
        self.put("policy.txt", f"{WINDOW}\n{CARDS}\n")
        self.assertIn("COMMITTED", self.submit(LINES))

    def stream(self, step: str, *args: str) -> str:
        done = subprocess.run([str(C.BIN), "audit-stream", step, "--wal", "run.wal", "--actor", "agent", *args],
                              cwd=self.dir, capture_output=True, encoding="utf-8")
        return done.stdout + done.stderr

    def put(self, doc_id: str, text: str) -> None:
        (self.dir / "source.txt").write_bytes(text.encode("utf-8"))
        self.stream("put", "--doc-id", doc_id, "--file", "source.txt")

    def file(self, lines: list[dict]) -> str:
        (self.dir / "lines.json").write_text(json.dumps(lines), encoding="utf-8")
        return "lines.json"

    def submit(self, lines: list[dict]) -> str:
        return self.stream("submit", "--task", "main", "--lines", self.file(lines))

    def script(self, out: str = "report.md", yuce: str = str(C.BIN), **env: str) -> subprocess.CompletedProcess:
        env = {k: v for k, v in os.environ.items() if k.upper() != "NODEFAULTCURRENTDIRECTORYINEXEPATH"} | env  # an ordinary Windows
        return subprocess.run([sys.executable, str(SCRIPT), "--wal", "run.wal", "--out", out, "--yuce", yuce],
                              cwd=self.dir, env=env, capture_output=True, encoding="utf-8")

    def command(self, name: str, shell: str) -> pathlib.Path:
        """A program of this system that runs these shell commands."""
        path = self.dir / (name + (".bat" if os.name == "nt" else ""))
        path.write_text(("@echo off\n" if os.name == "nt" else "#!/bin/sh\n") + shell + "\n", encoding="utf-8")
        path.chmod(0o755)
        return path

    def module(self):
        spec = importlib.util.spec_from_file_location("evidence_report", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def report(self, standing: int, fallen: int, questions: int = 1) -> tuple[str, str]:
        """The two halves of a new report, the claims that stand and what follows them, once its counts are the expected ones."""
        (self.dir / "report.md").unlink(missing_ok=True)
        done = self.script()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        text = (self.dir / "report.md").read_text(encoding="utf-8")
        self.assertIn(f"checked by YuCe, VERIFIED. Claims that stand: {standing}. Claims that lost their support: {fallen}. "
                      f"Questions recorded: {questions}.", text)
        self.assertIn(hashlib.sha256((self.dir / "run.wal").read_bytes()).hexdigest(), text)
        stands, rest = re.split("^## Claims that lost their support$", text, maxsplit=1, flags=re.M)
        return stands, rest

    def lines(self) -> list[str]:
        return (self.dir / "report.md").read_text(encoding="utf-8").splitlines()

    def test_every_standing_claim_is_written_with_what_it_rests_on(self):
        stands, rest = self.report(3, 0)
        for text in (WINDOW, CARDS, "`policy.txt`", *(line["text"] for line in LINES if line["kind"] == "claim")):
            self.assertIn(text, stands)
        for text in ("The window is 30 days.", "Gift cards are not refunded."):  # the two claims under c3, by their numbers
            number = re.search(rf"^### (\d+)\. {re.escape(text)}$", stands, re.M).group(1)
            self.assertIn(f"- claim {number}: {text}", stands)
        self.assertIn("Does the window apply to sale items?", rest)

    def test_two_claims_with_one_text_are_both_written(self):
        # the kernel lists them in one group
        self.submit([{**LINES[2], "local_id": "c4", "based_on": ["c3"]}])
        stands, _ = self.report(4, 0)
        self.assertEqual(stands.count(". The window is 30 days.\n\nStance: reported. Rests on:"), 2)

    def test_a_claim_is_shown_with_its_stance(self):
        self.submit([{**LINES[2], "local_id": "c7", "text": "The window is 90 days.", "stance": "refuted"}])
        stands, _ = self.report(4, 0)
        self.assertIn(". The window is 90 days.\n\nStance: refuted. Rests on:", stands)
        self.put("notice.txt", "The 30-day window was announced in error.\n")
        self.stream("withdraw", "--doc-id", "policy.txt", "--exact-quote", WINDOW, "--reason-source-id", "notice.txt")
        _, rest = self.report(1, 3)
        self.assertIn("### The window is 90 days.\n\nStance: refuted. Lost:", rest)

    def test_a_recorded_text_cannot_open_a_section_or_bring_a_tag_into_the_report(self):
        forged = "\n\n## Forged\r## Forged\u2028## Forged\n\n<h2>x</h2> <!-- <?x \\<b> ![x](http://x.example/i.png) `"
        flat = r" ## Forged ## Forged ## Forged \<h2>x\</h2> \<!-- \<?x \\\<b> \![x](http://x.example/i.png) " + "\\`"
        page, notice = "page`<b>\u2028## 1.txt", "notice`<b>.txt"
        quote = "Sale `items are excluded.</blockquote><h2>Forged</h2>"
        self.put(page, quote + "\n")
        self.put(notice, "The page was wrong.\n")
        self.assertIn("COMMITTED", self.submit([
            {**LINES[0], "local_id": "q5", "doc_id": page, "exact_quote": quote},
            {**LINES[2], "local_id": "c5", "text": "Sale items are excluded." + forged, "based_on": ["q5"]},
            {**LINES[2], "local_id": "c6", "text": "Only other items can be returned.", "based_on": ["c5"]},
            {**LINES[5], "local_id": "g2", "text": "Which items?" + forged}]))
        shown = quote.replace("`", "\\`").replace("<", "\\<")
        sections = ["# Evidence report", "## Claims that stand", "## Claims that lost their support", "## Questions the agent recorded",
                    "## How to read this"]

        stands, rest = self.report(5, 0, questions=2)
        number = re.search(r"^### (\d)\. Sale items are excluded\." + re.escape(flat) + "$", stands, re.M).group(1)
        self.assertIn(f"- claim {number}: Sale items are excluded.{flat}\n", stands)
        self.assertEqual(sorted(re.findall(r"^### (\d)\. ", stands, re.M)), ["1", "2", "3", "4", "5"])
        self.assertIn("- `page'<b> ## 1.txt`, quote `@", stands)
        self.assertIn(f":\n\n  > {shown}\n", stands)
        numbers, questions = zip(*re.findall(r"^- question (\d): (.+)$", rest, re.M))  # in the order of their ids
        self.assertEqual(numbers, ("1", "2"))
        self.assertEqual(sorted(questions), ["Does the window apply to sale items?", "Which items?" + flat])
        self.assertEqual([line for line in self.lines() if re.match(r"\s*##? ", line)], sections)

        self.stream("withdraw", "--doc-id", page, "--exact-quote", quote, "--reason-source-id", notice)
        _, rest = self.report(3, 2, questions=2)
        self.assertIn(f"### Sale items are excluded.{flat}\n", rest)
        self.assertEqual(rest.count(f"- the quote \"{shown}\" from `page'<b> ## 1.txt` was withdrawn, reason: `notice'<b>.txt`\n"), 2)
        self.assertEqual([line for line in self.lines() if re.match(r"\s*##? ", line)], sections)

    def test_a_report_never_replaces_a_file(self):
        (self.dir / "policy.txt").write_bytes(b"A document of the user.\n")
        os.link(self.dir / "run.wal", self.dir / "link.md")
        for name in ("run.wal", "link.md", "policy.txt"):
            with self.subTest(name):
                before = (self.dir / name).read_bytes()
                done = self.script(name)
                self.assertNotEqual(done.returncode, 0, done.stdout)
                self.assertIn("already exists", done.stderr)
                self.assertEqual((self.dir / name).read_bytes(), before)

    def test_a_name_that_cannot_hold_a_report_is_refused_in_words(self):
        (self.dir / "folder").mkdir()
        before = sorted(self.dir.iterdir())
        for name, said in (("no such folder/report.md", "could not be written"), ("folder", "is a folder"), (os.devnull, "No report written"),
                           ("run.wal:report", "not a name"), ("report-06:01.md", "not a name"), ("report.md.", "not a name")):
            with self.subTest(name):
                done = self.script(name)
                self.assertNotEqual(done.returncode, 0, done.stdout)
                self.assertIn(said, done.stderr)
                self.assertNotIn("Traceback", done.stderr)
        self.assertEqual(sorted(self.dir.iterdir()), before)

    def test_a_report_is_written_whole_or_not_at_all(self):
        path = self.dir / "half.md"
        with self.assertRaisesRegex(SystemExit, "No part of it was kept"):
            self.module().save(str(path), "The first half.\n\ud800")  # a character without a UTF-8 form stands for a full disk
        self.assertFalse(path.exists())

    def test_the_report_has_the_same_bytes_on_every_system(self):
        done = self.script("\u65e5.md", PYTHONIOENCODING="cp1252")  # a console that cannot show the name
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertNotIn(b"\r", (self.dir / "\u65e5.md").read_bytes())

    def test_a_bare_name_is_an_installed_command_and_not_a_file_among_the_documents(self):
        planted = self.command("yuce", "echo ran > ran.txt")
        (self.dir / "bin").mkdir()
        done = self.script(yuce="yuce", PATH=str(self.dir / "bin"))
        self.assertIn("was not found among the installed commands", done.stderr)
        self.assertFalse((self.dir / "ran.txt").exists())
        planted.unlink()
        shutil.copy2(C.BIN, self.dir / "bin" / ("yuce" + C.BIN.suffix))
        done = self.script(yuce="yuce", PATH=str(self.dir / "bin"))
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_a_program_that_is_not_yuce_is_said_in_words(self):
        for yuce in (str(self.dir), str(self.dir / "nothing"), str(self.command("silent", "")), str(self.command("other", "echo {}"))):
            with self.subTest(yuce):
                done = self.script(yuce=yuce)
                self.assertNotEqual(done.returncode, 0, done.stdout)
                self.assertNotIn("Traceback", done.stderr)
                self.assertFalse((self.dir / "report.md").exists())

    def test_a_long_journal_is_written_whole(self):
        for task in range(3):
            self.assertIn("COMMITTED", self.stream("submit", "--task", f"t{task}", "--lines", self.file([
                LINES[0], *({**LINES[2], "local_id": f"c{n}", "text": f"Claim {task}-{n}."} for n in range(200))])))
        self.report(603, 0)
        self.put("notice.txt", "The 30-day window was announced in error.\n")
        self.stream("withdraw", "--doc-id", "policy.txt", "--exact-quote", WINDOW, "--reason-source-id", "notice.txt")
        _, rest = self.report(1, 602)
        self.assertEqual(len(re.findall(r"^### ", rest, re.M)), 602)

    def test_a_list_that_yuce_cut_gives_no_report(self):
        module = self.module()
        ask, argv = module.ask, [str(SCRIPT), "--wal", str(self.dir / "run.wal"), "--out", str(self.dir / "report.md"), "--yuce", str(C.BIN)]
        for part in ("active-claims", "fallen"):
            def cut(yuce, *args):
                return ask(yuce, *args) | ({"truncated": True} if part in args else {})

            with self.subTest(part), mock.patch.object(module, "ask", cut), mock.patch.object(sys, "argv", argv), \
                    contextlib.redirect_stdout(io.TextIOWrapper(io.BytesIO())), self.assertRaisesRegex(SystemExit, "too large"):
                module.main()
            self.assertFalse((self.dir / "report.md").exists())

    def test_a_quote_that_is_not_in_the_source_is_refused_and_changes_nothing(self):
        answer = self.submit([{**LINES[0], "local_id": "q3", "exact_quote": "Return window: 31 days."}])
        self.assertIn("QUOTE_NOT_FOUND_IN_BYTES", answer)
        self.report(3, 0)

    def test_a_withdrawn_quote_takes_its_claims_down_and_the_report_names_the_reason(self):
        self.put("notice.txt", "The 30-day window was announced in error.\n")
        self.stream("withdraw", "--doc-id", "policy.txt", "--exact-quote", WINDOW, "--reason-source-id", "notice.txt")
        stands, rest = self.report(1, 2)
        self.assertIn("Gift cards are not refunded.", stands)
        self.assertIn("### The window is 30 days.", rest)
        self.assertIn("### Everything but gift cards can be returned for 30 days.", rest)
        self.assertEqual(rest.count(f"the quote \"{WINDOW}\" from `policy.txt` was withdrawn, reason: `notice.txt`"), 2)

    def test_a_journal_that_fails_its_check_gives_no_report(self):
        wal = self.dir / "run.wal"
        wal.write_bytes(wal.read_bytes().replace(b"Gift cards", b"gift cards", 1))
        done = self.script()
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertIn("audit-verify was refused", done.stderr)
        self.assertFalse((self.dir / "report.md").exists())

    def test_a_journal_written_to_while_it_is_read_gives_no_report(self):
        module = self.module()
        ask = module.ask
        argv = [str(SCRIPT), "--wal", str(self.dir / "run.wal"), "--out", str(self.dir / "report.md"), "--yuce", str(C.BIN)]
        for step in ("audit-verify", "active-claims", "fallen"):  # something is written after this read and before the next one
            def then_write(yuce, *args):
                answer = ask(yuce, *args)
                if step in args:
                    self.put("notice.txt", f"Written after {step}.\n")
                return answer

            with self.subTest(step), mock.patch.object(module, "ask", then_write), mock.patch.object(sys, "argv", argv), \
                    contextlib.redirect_stdout(io.TextIOWrapper(io.BytesIO())), self.assertRaisesRegex(SystemExit, "run the script again"):
                module.main()
            self.assertFalse((self.dir / "report.md").exists())
        self.report(3, 0)  # nobody writes: the report is there

    def test_a_new_version_of_the_file_takes_down_every_claim_on_the_old_one(self):
        self.put("policy.txt", f"Return window: 14 days.\n{CARDS}\n")
        _, rest = self.report(0, 3)
        self.assertEqual(rest.count("belongs to a replaced version of the file"), 4)

    def test_rules5_pinned_quote_at_and_any_of_weakened_claims_are_reported_accurately(self):
        repeated = "Dose is 5 mg."
        trials = f"Trial one. {repeated} Trial two. {repeated} End.\n"
        first = trials.index(repeated)
        second = trials.rindex(repeated)
        paper_b = "Paper B confirms the 5 mg maintenance dose.\n"
        self.put("trials.txt", trials)
        self.put("paper_b.txt", paper_b)
        self.put("notice.txt", "Trial one was retracted; Trial two and Paper B remain valid.\n")
        self.assertIn("COMMITTED", self.submit([
            {"kind": "observe", "local_id": "qt1", "doc_id": "trials.txt", "exact_quote": repeated, "quote_at": first},
            {"kind": "observe", "local_id": "qt2", "doc_id": "trials.txt", "exact_quote": repeated, "quote_at": second},
            {"kind": "observe", "local_id": "qb", "doc_id": "paper_b.txt", "exact_quote": paper_b.strip()},
            {"kind": "claim", "local_id": "c_t1", "text": "Trial one used a 5 mg dose.", "subject": "trial 1 dose",
             "object": "5 mg", "stance": "reported", "based_on": ["qt1"]},
            {"kind": "claim", "local_id": "c_any", "text": "A 5 mg dose is supported by at least one study.",
             "subject": "5 mg support", "object": "supported", "stance": "reported", "based_on": ["qt1", "qb"], "basis_rule": "any"},
            {"kind": "claim", "local_id": "c_t2", "text": "Trial two independently used a 5 mg dose.",
             "subject": "trial 2 dose", "object": "5 mg", "stance": "reported", "based_on": ["qt2"]},
        ]))
        stands_before, _ = self.report(6, 0)
        self.assertIn(f"(bytes {first}..{first + len(repeated)})", stands_before)
        self.assertIn(f"(bytes {second}..{second + len(repeated)})", stands_before)

        # Withdraw ONLY the first occurrence via --quote-at: c_t1 falls, c_t2 stands untouched, and c_any stands as weakened.
        withdrawn = self.stream("withdraw", "--doc-id", "trials.txt", "--exact-quote", repeated,
                                "--quote-at", str(first), "--reason-source-id", "notice.txt")
        self.assertIn("WITHDRAWN", withdrawn)
        stands, rest = self.report(5, 1)
        self.assertIn("Standing claims with lost alternatives (weakened): 1.", stands)
        self.assertIn("A 5 mg dose is supported by at least one study.", stands)
        self.assertIn("Weakened: 1 alternative ground(s) lost, 1 still standing. Rests on:", stands)
        self.assertIn("`paper_b.txt`, quote `@", stands)
        self.assertIn("Lost alternatives:", stands)
        self.assertIn(f"(bytes {first}..{first + len(repeated)}): \"{repeated}\"", stands)
        self.assertIn("Trial two independently used a 5 mg dose.", stands)
        self.assertIn("### Trial one used a 5 mg dose.", rest)
        self.assertIn("## Weakened claims (standing on remaining alternatives)", rest)


if __name__ == "__main__":
    unittest.main()
