"""The dedicated builder takes a card it could not close again, at most BUILDER_CARD_RETAKES times, then stops the run with an
error. Row A of Benchmark 2 stage 2.1 (04.12.2026): the model cut one pair id short in its answer and in both repairs, [] could
not close the card, and the builder left its loop without a word; the phase would have waited six hours for its deadline
(architect 04.12.2026: take the card again at most twice, record each re-take, then a visible stop). No model is called."""
import dataclasses
import json
import pathlib
import sys
import threading
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from sbgk_bench import pilot_ac as P  # noqa: E402

CARD = {"card_id": "P0-0-169f1115ef0e62a3", "kind": "EVOLUTION_LINK_CARD", "records": [{"id": "r1", "author": "w1"}],
        "neighbors": [], "candidates": {}, "prompt": "Answer every pair of the card."}
UNKNOWN_PAIR = {"status": "REPAIR_REQUIRED", "failed_index": 0, "accepted": 0, "refused": [], "results": [],
                "error": {"code": "BAD_FIELD", "field": "pair", "message": "unknown pair"}}
STILL_OPEN = {"status": "REPAIR_REQUIRED", "failed_index": 0, "accepted": 0, "refused": [], "results": [],
              "error": {"code": "BAD_FIELD", "field": "pair", "message": "a pair of the card has no answer"}}
SHORT_ID = json.dumps({"op": "none", "pair": "E38ddcba80cb5cf5", "reason": "different subjects"})


class Kernel:
    """audit_next_card gives the same card back while it is open (as the kernel does); `closes_on_take` is the take, counted
    from 1, whose answer closes it."""

    def __init__(self, closes_on_take: int | None = None):
        self.closes_on_take, self.takes, self.done = closes_on_take, 0, False

    def connect(self, agent):
        return self

    def close(self):
        pass

    def call(self, tool, **kw):
        if tool == "audit_next_card":
            if self.done:
                return {"status": "DONE"}
            self.takes += 1
            return {"status": "CARD", **CARD}
        if tool == "audit_submit_ops":
            if self.takes == self.closes_on_take and kw["ops"]:
                self.done = True
                return {"status": "CARD_DONE", "results": [{"status": "ok"}]}
            return STILL_OPEN if kw["ops"] == [] else UNKNOWN_PAIR
        raise AssertionError(f"unexpected kernel tool {tool}")


def run(kernel: Kernel, *, model_ok: bool = True) -> tuple[P.Log, threading.Event, list[str]]:
    calls = []

    def fake(model, prompt, **kw):
        calls.append(kw["call_id"])
        if not model_ok:
            return P.Call(**kw, prompt_chars=len(prompt), model=model.name, ok=False, text="", error="HTTP 500")
        return P.Call(**kw, prompt_chars=len(prompt), model=model.name, ok=True, text=SHORT_ID)

    log, stop = P.Log(), threading.Event()
    with mock.patch.object(P, "RUN_HOOK", P.RunHook()), mock.patch.object(P, "CIRCLES", False), \
            mock.patch.object(P, "WHOLE_READER", False), mock.patch.object(P, "PAIRS_ONLY", False), \
            mock.patch.object(P, "AGENT_ATTEMPTS", None), mock.patch.object(P, "CIRCLES_REFINER", None), \
            mock.patch.object(P, "call_model", side_effect=fake):
        P.c_builder(kernel, P.AgyModel("flash-low"), log, [1], stop)
    return log, stop, calls


def retakes(log: P.Log) -> list[dict]:
    return [e for e in log.events if e.get("outcome") == "CARD_RETAKEN"]


class BuilderCardRetake(unittest.TestCase):
    def test_a_card_that_stays_open_is_taken_twice_more_then_the_run_stops_with_an_error(self):
        kernel = Kernel()
        log, stop, calls = run(kernel)
        self.assertEqual(kernel.takes, 1 + P.BUILDER_CARD_RETAKES)
        self.assertTrue(stop.is_set())
        self.assertTrue(str(log.stopped).startswith("BUILDER_CARD_NOT_CLOSED: P0-0-169f1115ef0e62a3"), log.stopped)
        self.assertEqual([e["retake"] for e in retakes(log)], [1, 2])
        self.assertTrue(all(e["kind"] == "BUILDER" and e["limit"] == 2 for e in retakes(log)))
        # three takes of one answer and two repairs each, every call with an id of its own
        self.assertEqual(len(calls), 3 * (1 + P.REPAIRS))
        self.assertEqual(len(set(calls)), len(calls))
        self.assertEqual(sum("-t1-" in c for c in calls), 1 + P.REPAIRS)
        self.assertEqual(sum("-t2-" in c for c in calls), 1 + P.REPAIRS)
        errors = [e for e in log.events if e.get("outcome") == "ERROR"]
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0]["retakes"], 2)

    def test_a_card_closed_on_its_re_take_lets_the_builder_go_on(self):
        kernel = Kernel(closes_on_take=2)
        log, stop, calls = run(kernel)
        self.assertEqual(kernel.takes, 2)
        self.assertTrue(log.active())
        self.assertFalse(stop.is_set())
        self.assertEqual([e["retake"] for e in retakes(log)], [1])
        last = [e for e in log.events if e.get("card") == CARD["card_id"] and "repairs" in e][-1]
        self.assertEqual(last["outcome"], "CARD_DONE")
        # the re-take's card event says which take it was, and a card closed only on its re-take is no first-try card
        self.assertEqual(last["retake"], 1)
        self.assertFalse(last["first_try"])

    def test_the_evolution_link_analysis_counts_a_line_repeated_on_a_re_take_once(self):
        import tempfile
        sys.path.insert(0, str(pathlib.Path(__file__).parent))
        import analysis_step0_evolution_links as A
        line = json.dumps({"op": "add_link", "rel": "supersedes", "from": "a", "to": "b"})
        with tempfile.TemporaryDirectory() as tmp:
            run = pathlib.Path(tmp)
            (run / "calls.jsonl").write_text("".join(json.dumps({"call_id": cid, "role": "BUILDER", "text": line}) + "\n"
                                                     for cid in (f"B1-{CARD['card_id']}-0", f"B1-{CARD['card_id']}-t1-0")),
                                             encoding="utf-8")
            self.assertEqual(sum(A.written(run).values()), 1)

    def test_a_card_closed_at_once_is_not_taken_again_and_keeps_its_call_ids(self):
        kernel = Kernel(closes_on_take=1)
        log, stop, calls = run(kernel)
        self.assertEqual(kernel.takes, 1)
        self.assertEqual(retakes(log), [])
        self.assertEqual(calls, [f"B1-{CARD['card_id']}-0"])

    def test_a_stop_build_card_recorded_is_not_a_re_take(self):
        kernel = Kernel()
        log, stop, calls = run(kernel, model_ok=False)
        self.assertEqual(kernel.takes, 1)
        self.assertEqual(retakes(log), [])
        self.assertTrue(str(log.stopped).startswith("MODEL_ERROR"), log.stopped)

    def test_the_run_counts_its_re_takes(self):
        kernel = Kernel(closes_on_take=2)
        log, _stop, _calls = run(kernel)
        builder = P.measures({"events": [], "calls": []}, {"events": log.events, "calls": [dataclasses.asdict(c) for c in log.calls]})["builder"]
        self.assertEqual(builder["retaken"], 1)


if __name__ == "__main__":
    unittest.main()
