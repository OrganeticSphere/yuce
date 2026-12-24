"""Regression tests for the public snapshot checks."""
import hashlib
import json
import pathlib
import tempfile
import unittest

import check_snapshot as gate


class SnapshotChecks(unittest.TestCase):
    def test_upstream_examples_are_bound_to_path_bytes_and_value(self):
        root = pathlib.Path(__file__).resolve().parents[1]
        matches = 0
        for version, (_, values) in gate.A2A_EXAMPLES.items():
            name = f"benchmarks/corpora/a2a-spec-v1.0.1/{version}/docs/specification.md"
            data = (root / name).read_bytes()
            self.assertEqual(gate.pinned_examples(name, data), values)
            self.assertFalse(gate.pinned_examples("other.md", data))
            self.assertFalse(gate.pinned_examples(name, data + b" "))
            for match in gate.SECRET_FIELD.finditer(data.decode("utf-8")):
                if not gate.placeholder(match[2]):
                    self.assertIn(match[2], values)
                    matches += 1
        self.assertEqual(matches, 4)

    def test_verifier_sources_and_bundles_are_scanned(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for name in ("source.ts", "bundle.mjs"):
                (root / name).write_text(json.dumps({"token": "cursor-" + "token", "other": "held_word"}), encoding="utf-8")
            problems, _, scanned = gate.check(root, "0.3.2", ["held_word"])
            self.assertEqual(scanned, 2)
            for name in ("source.ts", "bundle.mjs"):
                self.assertEqual(sum(p.startswith(name + ":") for p in problems), 2)

    def test_word_boundaries_and_compound_separators(self):
        pat = gate.compile_words(["alpha-mod"])
        assert pat is not None
        for hit in ("alpha-mod", "alpha_mod", "AlphaMod", "alpha-mod-cli", "alpha-mod_repo", "my-alpha-mod", "my_alpha_mod"):
            with self.subTest(hit=hit):
                self.assertIsNotNone(pat.search(hit))
        for skip in ("alpha-modproof", "alpha-modv", "alpha-mods", "xalpha-mod"):
            with self.subTest(skip=skip):
                self.assertIsNone(pat.search(skip))

        single = gate.compile_words(["alpha"])
        assert single is not None
        for hit in ("alpha", "alpha_new_module", "closed.ALPHA_FLAG", "r2r.alpha_manifest.v1"):
            with self.subTest(hit=hit):
                self.assertIsNotNone(single.search(hit))
        for skip in ("alphabet", "prealpha"):
            with self.subTest(skip=skip):
                self.assertIsNone(single.search(skip))

        caps = gate.compile_words(["ALPHA_KEY"])
        assert caps is not None
        for hit in ("ALPHA_KEY", "ALPHA-KEY", "ALPHAKEY", "prefix_ALPHA_KEY"):
            with self.subTest(hit=hit):
                self.assertIsNotNone(caps.search(hit))
        for skip in ("alpha_key", "AlphaKey", "ALPHA_KEYS"):
            with self.subTest(skip=skip):
                self.assertIsNone(caps.search(skip))

    def test_historical_word_exceptions_are_pinned_by_path_literal_and_ceiling(self):
        root = pathlib.Path(__file__).resolve().parents[1]
        self.assertEqual(len(gate.HISTORICAL_WORD_EXCEPTIONS), 2)
        dotted_kind, dotted_digest, dotted_max, dotted_files = gate.HISTORICAL_WORD_EXCEPTIONS[0]
        ident_kind, ident_digest, ident_max, ident_files = gate.HISTORICAL_WORD_EXCEPTIONS[1]
        self.assertEqual((dotted_kind, dotted_max, sum(dotted_files.values())), ("dotted", 22, 22))
        self.assertEqual((ident_kind, ident_max, ident_files), ("ident", 1, {"benchmarks/run_pilot_ac.py": 1}))

        # Verify every pinned baseline path exists in this repository and holds exactly its capped count.
        dotted_total = 0
        for rel, cap in dotted_files.items():
            text = (root / rel).read_text(encoding="utf-8")
            hits = sum(
                1
                for line in text.splitlines()
                for part in line.replace('"', " ").replace("'", " ").replace("`", " ").replace("(", " ").replace(")", " ").replace(",", " ").split()
                if hashlib.sha256(part.encode("utf-8")).hexdigest() == dotted_digest
            )
            self.assertEqual(hits, cap, rel)
            dotted_total += hits
        self.assertEqual(dotted_total, 22)

        pilot_text = (root / "benchmarks/run_pilot_ac.py").read_text(encoding="utf-8")
        ident_hits = sum(
            1
            for line in pilot_text.splitlines()
            for part in line.replace(".", " ").replace(",", " ").replace("(", " ").replace(")", " ").split()
            if hashlib.sha256(part.encode("utf-8")).hexdigest() == ident_digest
        )
        self.assertEqual(ident_hits, 1)

        # Synthetic neutral-word exceptions verify path pinning, ceilings, near-misses, and same-line co-occurrences.
        synth_manifest = "r2r.alpha_corpus_metadata_manifest.v1"
        synth_const = "ALPHA_WITHDRAWAL"
        synth_exceptions = (
            ("dotted", hashlib.sha256(synth_manifest.encode("utf-8")).hexdigest(), 2, {"a.json": 1, "b.py": 1}),
            ("ident", hashlib.sha256(synth_const.encode("utf-8")).hexdigest(), 1, {"b.py": 1}),
        )

        def run_synth(files: dict[str, str]) -> list[str]:
            with tempfile.TemporaryDirectory() as tmp:
                base = pathlib.Path(tmp)
                for rel, body in files.items():
                    p = base / rel
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_text(body, encoding="utf-8")
                problems, _, _ = gate.check(base, "0.3.3", ["alpha"], historical_exceptions=synth_exceptions)
                return [p for p in problems if "a word of what stays out of a snapshot" in p]

        # Exact allowed paths and counts pass.
        self.assertEqual(
            run_synth({"a.json": f'{{"schema": "{synth_manifest}"}}\n', "b.py": f'FMT = "{synth_manifest}"\nx = closed.{synth_const}\n'}),
            [],
        )
        # Exceeding per-file ceiling fails (even when another allowed file has 0 occurrences).
        self.assertEqual(
            run_synth({"a.json": f'"{synth_manifest}"\n"{synth_manifest}"\n'}),
            ["a.json:2: a word of what stays out of a snapshot"],
        )
        # Exceeding constant ceiling (2nd occurrence in same file) fails.
        self.assertEqual(
            run_synth({"b.py": f"x = closed.{synth_const}\ny = closed.{synth_const}\n"}),
            ["b.py:2: a word of what stays out of a snapshot"],
        )
        # Moving either literal to another file fails.
        self.assertEqual(
            run_synth({"other.json": f'"{synth_manifest}"\n'}),
            ["other.json:1: a word of what stays out of a snapshot"],
        )
        self.assertEqual(
            run_synth({"other.py": f"x = closed.{synth_const}\n"}),
            ["other.py:1: a word of what stays out of a snapshot"],
        )
        # Near-miss spellings and case variants fail even in allowed paths.
        for bad in (
            "alpha_withdrawal",
            "ALPHA_WITHDRAWALS",
            "MY_ALPHA_WITHDRAWAL",
            "r2r.alpha_corpus_metadata_manifest.v2",
            "r2r.alpha_corpus_metadata_manifest.v1_extra",
            "alpha_other",
        ):
            with self.subTest(bad=bad):
                self.assertEqual(run_synth({"b.py": f"{bad}\n"}), ["b.py:1: a word of what stays out of a snapshot"])
        # Another forbidden word on the same line as an allowed historical literal still fails.
        self.assertEqual(
            run_synth({"b.py": f'FMT = "{synth_manifest}"  # alpha_new_module\n'}),
            ["b.py:1: a word of what stays out of a snapshot"],
        )


if __name__ == "__main__":
    unittest.main()
