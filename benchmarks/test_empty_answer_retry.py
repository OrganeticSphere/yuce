"""FBL_b1_luna_K2 (GPT-6 Luna on Carbon's build, 03.12.2026): 8 of 176 calls came back blank (4 output tokens, no error); two fell
on a task's last repair, the answer counted as unrepaired and PARSE_FAILURE stopped the run. Architect 04.12.2026, fix 1: a blank
answer of a kernel-side task call is asked again once with the same prompt, without spending a repair, and every blank answer and
its retry are in the call journal and the run's counters; a blank retry is read as before. In-process fakes only."""
from __future__ import annotations

import pathlib
import sys
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import run_pilot_ac as R  # noqa: E402,F401
from sbgk_bench import pilot_ac as P  # noqa: E402

BAD = "<think>reasoning</think>"  # a format refusal of the runner's own check: one repair spent


class TaskLoop(unittest.TestCase):
    def run_worker(self, answers: list[str], kind: str = "EXTEND", submits: list[dict] | None = None, renew: str = "RENEWED"):
        stop, sent, prompts = threading.Event(), [], []
        submits = list(submits or [])

        class Wire:
            def __init__(self):
                self.given = False

            def call(self, tool, **kw):
                if tool == "audit_acquire":
                    if self.given:
                        stop.set()
                        return {"status": "WAIT"}
                    self.given = True
                    return {"status": "DIRECTIVE", "kind": kind, "task_id": "T1", "key": "k1", "prompt": "task", "max_lines": 8,
                            "local_id_prefix": "t1_"}
                sent.append((tool, kw))
                if tool == "audit_submit":
                    return submits.pop(0) if submits else {"status": "COMMITTED", "accepted_locals": {}}
                if tool == "audit_renew":
                    return {"status": renew}
                return {"status": "RELEASED"}

            def close(self):
                pass

        texts = iter(answers)

        def call_model(model, prompt, **kw):
            prompts.append((kw["call_id"], prompt))
            return P.Call(**kw, prompt_chars=len(prompt), text=next(texts), usage={"output": 4}, model="fake")

        log = P.Log()
        with mock.patch.object(P, "call_model", side_effect=call_model):
            P.c_worker(SimpleNamespace(connect=lambda a: Wire()), "w1", SimpleNamespace(), log, [1], stop)
        calls = log.result()["calls"]
        return log, sent, prompts, calls

    def task_event(self, log):
        return [e for e in log.events if e.get("task") and "repairs" in e][-1]

    def test_a_blank_last_repair_is_asked_again_and_the_run_goes_on(self):
        log, sent, prompts, calls = self.run_worker([BAD, BAD, "", "[]"])
        self.assertIsNone(log.stopped, "the retry answered: no PARSE_FAILURE")
        self.assertEqual([c["call_id"] for c in calls], ["C1-T1-0", "C1-T1-1", "C1-T1-2", "C1-T1-2-e1"])
        self.assertEqual(prompts[3][1], prompts[2][1], "the retry sends the same prompt as the blank call")
        self.assertTrue(calls[2]["empty_answer"])
        self.assertEqual(calls[3]["empty_retry_of"], "C1-T1-2")
        self.assertNotIn("empty_answer", calls[3])
        self.assertEqual(self.task_event(log)["repairs"], 2, "the retry spent no repair")
        self.assertEqual(self.task_event(log)["outcome"], "COMMITTED")
        self.assertEqual(sent, [("audit_submit", {"task_id": "T1", "lines": []})])
        blanks = [e for e in log.events if e.get("outcome") == "EMPTY_ANSWER"]
        self.assertEqual([(e["call_id"], e["retried"], e["output_tokens"]) for e in blanks], [("C1-T1-2", True, 4)])

    def test_a_blank_retry_is_read_as_before(self):
        log, _, _, calls = self.run_worker([BAD, BAD, "", ""])
        self.assertTrue(log.stopped.startswith("PARSE_FAILURE"), log.stopped)
        self.assertEqual([c["call_id"] for c in calls], ["C1-T1-0", "C1-T1-1", "C1-T1-2", "C1-T1-2-e1"])
        self.assertTrue(calls[3]["empty_answer"])
        blanks = [e for e in log.events if e.get("outcome") == "EMPTY_ANSWER"]
        self.assertEqual([(e["call_id"], e["retried"]) for e in blanks], [("C1-T1-2", True), ("C1-T1-2-e1", False)])

    def test_a_blank_first_answer_is_retried_before_any_repair(self):
        log, _, _, calls = self.run_worker(["", "[]"])
        self.assertIsNone(log.stopped)
        self.assertEqual([c["call_id"] for c in calls], ["C1-T1-0", "C1-T1-0-e1"])
        self.assertEqual(self.task_event(log)["repairs"], 0)

    def test_an_explicit_empty_answer_is_not_blank(self):
        log, _, _, calls = self.run_worker(["[]"])
        self.assertIsNone(log.stopped)
        self.assertEqual([c["call_id"] for c in calls], ["C1-T1-0"])
        self.assertFalse(any(e.get("outcome") == "EMPTY_ANSWER" for e in log.events))

    def test_the_run_counters_count_blank_answers_and_retries(self):
        log, _, _, calls = self.run_worker([BAD, "", "", "[]"])
        # BAD -> repair 1 blank -> its retry blank (read as a format refusal) -> repair 2 answers
        self.assertIsNone(log.stopped)
        self.assertEqual([c["call_id"] for c in calls], ["C1-T1-0", "C1-T1-1", "C1-T1-1-e1", "C1-T1-2"])
        m = P.measures({"calls": [], "events": []}, {"calls": calls, "events": log.events})
        self.assertEqual(m["empty_answers"]["C"], {"blank": 2, "retries": 1, "blank_retries": 1})
        self.assertEqual(m["empty_answers"]["A"], {"blank": 0, "retries": 0, "blank_retries": 0})
        self.assertEqual(m["empty_answer_retries"], P.EMPTY_ANSWER_RETRIES)

    def test_a_blank_relate_turn_is_asked_again_with_the_turn_prompt(self):
        relate = {"status": "RELATE", "prompt": "TASK RELATE turn", "accepted_locals": {}}
        log, sent, prompts, calls = self.run_worker(["[]", "", "[]"], submits=[relate])
        self.assertIsNone(log.stopped)
        self.assertEqual([c["call_id"] for c in calls], ["C1-T1-0", "C1-T1-r0", "C1-T1-r0-e1"])
        self.assertTrue(prompts[1][1].startswith("TASK RELATE turn"))
        self.assertEqual(prompts[2][1], prompts[1][1], "the retry sends the turn's prompt again")
        self.assertEqual(calls[2]["empty_retry_of"], "C1-T1-r0")
        self.assertEqual([t for t, _ in sent], ["audit_submit", "audit_submit"])

    def test_in_circles_the_lease_is_renewed_before_a_retry(self):
        with mock.patch.object(P, "CIRCLES", True):
            log, sent, _, calls = self.run_worker(["", "[]"])
        self.assertIsNone(log.stopped)
        self.assertEqual([t for t, _ in sent], ["audit_renew", "audit_submit"])
        self.assertEqual([c["call_id"] for c in calls], ["C1-T1-0", "C1-T1-0-e1"])

    def test_in_circles_a_lost_lease_keeps_the_blank_answer(self):
        with mock.patch.object(P, "CIRCLES", True):
            log, sent, _, calls = self.run_worker(["", "", "", ""], renew="STALE_TASK")
        self.assertEqual([c["call_id"] for c in calls], ["C1-T1-0"], "no retry and no repair on a stale task")
        outcomes = [e.get("outcome") for e in log.events]
        self.assertIn("TASK_LEASE_LOST", outcomes)
        self.assertIn("EMPTY_ANSWER_RETRY_NOT_STARTED", outcomes)

    def test_no_retry_when_the_setting_is_zero(self):
        with mock.patch.object(P, "EMPTY_ANSWER_RETRIES", 0):
            log, _, _, calls = self.run_worker([BAD, BAD, ""])
        self.assertTrue(log.stopped.startswith("PARSE_FAILURE"))
        self.assertEqual(len(calls), 3)
        self.assertEqual([e["retried"] for e in log.events if e.get("outcome") == "EMPTY_ANSWER"], [False])


class OtherArms(unittest.TestCase):
    def test_an_arm_a_blank_answer_is_marked_and_not_retried(self):
        log = P.Log()
        with mock.patch.object(P, "call_model", side_effect=lambda m, p, **kw: P.Call(**kw, prompt_chars=1, text=" \n", model="fake")):
            c = log.invoke(SimpleNamespace(), "x", call_id="A1-w1", arm="A", role="WORKER", phase=1)
        self.assertEqual(c.text, " \n")
        calls = log.result()["calls"]
        self.assertEqual(len(calls), 1)
        self.assertTrue(calls[0]["empty_answer"])

    def test_a_failed_call_is_not_blank(self):
        self.assertFalse(P.blank_answer(P.Call(call_id="x", arm="C", role="EXTEND", phase=1, prompt_chars=1, ok=False, error="boom")))
        self.assertFalse(P.blank_answer(None))


if __name__ == "__main__":
    unittest.main()
