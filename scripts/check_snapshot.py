"""Check an unpacked public snapshot before it is published: what a reader must find in it, and what must not be in it.

usage: python scripts/check_snapshot.py <snapshot dir> [--version 0.1.0]
Checks: the license files, NOTICE and third-party list are present; the workspace version (Cargo.toml, parsed) and this
repository's packages in Cargo.lock are the release version; no file holds Cyrillic text, a personal home path
(C:\\Users\\<name>, /home/<name>, /Users/<name>), a token / key / password / secret field whose value is not one of the known
placeholders, a private key block, or a word of what stays out of a snapshot; no runtime subjects file (agent tokens) is shipped;
no file of the internal experiment history is shipped. It prints each problem (path and line, never the matched value) and exits
1 when there is one, 0 otherwise. It is one control next to a secret scanner (gitleaks), not a replacement for it. Standard library
only."""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import sys
import tomllib

REQUIRED = ["LICENSE", "NOTICE", "THIRD_PARTY_LICENSES.md", "README.md", "CHANGELOG.md", "Cargo.toml", "Cargo.lock",
            "benchmarks/corpora/mcp-spec-2026-07-28/LICENSE", "benchmarks/corpora/mcp-spec-2026-07-28/LICENSE-MIT"]
ABSENT = ["results", "docs/internal", "benchmarks/sbgk_bench/closed", "SBGK_EXPERIMENT_REPORT*.md", "BYTEANCHOR_CONTINUITY.md",
          "scripts/package_runs.py", "benchmarks/sbgk_bench/exp11a_native.py", "benchmarks/sbgk_bench/exp12_tiered.py"]
OWN_PACKAGES = ("sbgk-cli", "sbgk-core")
HOME = re.compile(r"[A-Za-z]:[\\/]+Users[\\/]+(?!<|\{|\*|Public\b|Default\b|runneradmin\b)[A-Za-z0-9._-]+|/home/(?!runner\b|<)[a-z0-9._-]+/|/Users/(?!<|runner\b)[A-Za-z0-9._-]+/")
SECRET_FIELD = re.compile(r"""["']?(api[_-]?key|secret|password|passwd|auth[_-]?token|access[_-]?token|token)["']?\s*[:=]\s*["']([^"'\s]{12,})["']""", re.I)
# a value is a placeholder only when the whole value has one of these shapes; a known word inside a longer value is not enough
PLACEHOLDERS = [re.compile(p) for p in (
    r"replace-with-a-secret-\d+",                  # README examples
    r"synthetic-[a-z]+-token-[0-9a-z]+",          # kernel tests
    r"not-a-subject-token",                       # kernel tests
    r"<[^<>]+>", r"\$\{?[A-Z_][A-Z0-9_]*\}?",      # shell and template placeholders
)]
PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
CYRILLIC = re.compile(r"[\u0400-\u04FF]")
# the words that must not reach a snapshot are kept in a file outside it, given with --words (one word per line)
TEXT = {".ts", ".mjs", ".rs", ".py", ".md", ".toml", ".json", ".jsonl", ".yml", ".yaml", ".txt", ".html", ".mdx", ".lock", ".cfg", ".ini", ".sh",
        ".ps1", ".hbs", ".gitattributes", ".gitignore", ""}


# Literal examples in the upstream A2A specification. Only those exact
# values in the pinned files qualify. All other checks still run on each line.
A2A_EXAMPLES = {
    "v1.0.1": ("627ccfe6ffb1be2c56811c3dcc18780deb419f41cdc98248095c939b2d9dc9cb",
               {"base64-encoded-next-cursor-token", "cursor-token"}),
    "v0.3.0": ("ce35a9f331ef3e679bc7834c98149d42129ab0b87d552bcb7446faa941d81329",
               {"secure-client-token-for-task-aaa"}),
    "v0.2.5": ("e7a6d6c9cc2557de71bc23d5b76ccb9ac4e01ea84bcabba84f5265917d550495",
               {"secure-client-token-for-task-aaa"}),
}


def pinned_examples(rel: str, data: bytes) -> set[str]:
    for version, (digest, examples) in A2A_EXAMPLES.items():
        if rel == f"benchmarks/corpora/a2a-spec-v1.0.1/{version}/docs/specification.md" and hashlib.sha256(data).hexdigest() == digest:
            return examples
    return set()


def placeholder(value: str) -> bool:
    return any(p.fullmatch(value) for p in PLACEHOLDERS)


# Historical 0.3.2 public-format exceptions pinned by exact token SHA-256,
# relative path, per-file cap, and total cap. Any move, extra occurrence, case
# variant, or near-miss fails the check. Closed terms stay outside the repo
# in the external --words file.
HISTORICAL_WORD_EXCEPTIONS = (
    (
        "dotted",
        "9cff1d13ad7f1334ca2960abab5cd8cfa3bcd0a1b46b122cd3a7e209978d3b18",
        22,
        {
            "benchmarks/corpora/a2a-spec-v1.0.1/manifest.json": 1,
            "benchmarks/corpora/bacteria-under-flow/manifest.json": 1,
            "benchmarks/corpora/json-rfc-4627-7159/manifest.json": 1,
            "benchmarks/corpora/mcp-spec-2026-07-28/README.md": 1,
            "benchmarks/corpora/mcp-spec-2026-07-28/manifest.json": 1,
            "benchmarks/run_pilot_ac.py": 3,
            "benchmarks/sbgk_bench/failover_selftest.py": 1,
            "benchmarks/sbgk_bench/versions_selftest.py": 1,
            "benchmarks/test_build_scope.py": 1,
            "benchmarks/test_narrow_unattested.py": 1,
            "crates/sbgk-cli/tests/audit_serve.rs": 1,
            "crates/sbgk-cli/tests/review_audit_mcp_2dc5bde.rs": 1,
            "crates/sbgk-cli/tests/review_audit_startup_2dc5bde.rs": 1,
            "crates/sbgk-cli/tests/review_codex_950f3b7_refine_terminal.rs": 1,
            "crates/sbgk-core/src/audit/sources.rs": 1,
            "crates/sbgk-core/tests/audit_sources_and_scope.rs": 2,
            "crates/sbgk-core/tests/graph_quality.rs": 2,
            "examples/live-journal/demo.py": 1,
        },
    ),
    (
        "ident",
        "e93ed6d88c6af326f7e0c1297205fecdecef1d10987e3cbfeb366bc36eca39bd",
        1,
        {
            "benchmarks/run_pilot_ac.py": 1,
        },
    ),
)

_TOKEN_CHARS = {
    "dotted": frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-"),
    "ident": frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"),
}


def compile_words(words: list[str] | None) -> re.Pattern[str] | None:
    """Compile external --words with ASCII alphanumeric token boundaries (?<![A-Za-z0-9])...(?![A-Za-z0-9]).

    Underscores separate tokens at boundaries; internal '-' and '_' inside a compound word
    match '-', '_', or empty (camel/concatenated form). All-caps words remain case-sensitive;
    all other words match case-insensitively.
    """
    if not words:
        return None
    parts: list[str] = []
    for w in words:
        lead = len(w) - len(w.lstrip("-_"))
        trail = len(w) - len(w.rstrip("-_"))
        if lead + trail >= len(w):
            core = re.escape(w)
        else:
            end = len(w) - trail if trail else len(w)
            mid = w[lead:end]
            core = (
                re.escape(w[:lead])
                + "[-_]?".join(re.escape(p) for p in re.split(r"[-_]+", mid))
                + (re.escape(w[end:]) if trail else "")
            )
        parts.append(core if w.isupper() else f"(?i:{core})")
    return re.compile(r"(?<![A-Za-z0-9])(?:" + "|".join(parts) + r")(?![A-Za-z0-9])")


def _enclosing_token(line: str, start: int, end: int, kind: str) -> tuple[int, int, str]:
    chars = _TOKEN_CHARS[kind]
    a, b = start, end
    while a > 0 and line[a - 1] in chars:
        a -= 1
    while b < len(line) and line[b] in chars:
        b += 1
    return a, b, line[a:b]


def _allowed_historical_match(
    rel: str,
    lineno: int,
    line: str,
    start: int,
    end: int,
    exceptions: tuple[tuple[str, str, int, dict[str, int]], ...],
    totals: dict[int, int],
    per_file: dict[tuple[int, str], int],
    counted_spans: set[tuple[int, str, int, int, int]],
) -> bool:
    for idx, (kind, digest, total_max, file_caps) in enumerate(exceptions):
        file_max = file_caps.get(rel)
        if file_max is None:
            continue
        tok_start, tok_end, token = _enclosing_token(line, start, end, kind)
        if hashlib.sha256(token.encode("utf-8")).hexdigest() != digest:
            continue
        span_key = (idx, rel, lineno, tok_start, tok_end)
        if span_key in counted_spans:
            return True
        if per_file.get((idx, rel), 0) >= file_max or totals.get(idx, 0) >= total_max:
            return False
        counted_spans.add(span_key)
        per_file[(idx, rel)] = per_file.get((idx, rel), 0) + 1
        totals[idx] = totals.get(idx, 0) + 1
        return True
    return False


def check(
    root: pathlib.Path,
    version: str,
    words: list[str] | None = None,
    historical_exceptions: tuple[tuple[str, str, int, dict[str, int]], ...] = HISTORICAL_WORD_EXCEPTIONS,
) -> tuple[list[str], int, int]:
    problems: list[str] = []
    held = compile_words(words)
    exc_totals: dict[int, int] = {}
    exc_per_file: dict[tuple[int, str], int] = {}
    exc_spans: set[tuple[int, str, int, int, int]] = set()
    for rel in REQUIRED:
        if not (root / rel).is_file():
            problems.append(f"missing {rel}")
    for pattern in ABSENT:
        for hit in sorted(root.glob(pattern)):
            problems.append(f"shipped {hit.relative_to(root).as_posix()} (internal or private)")
    try:
        cargo = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8-sig"))
        if cargo.get("workspace", {}).get("package", {}).get("version") != version:
            problems.append(f"Cargo.toml: workspace.package.version is not {version}")
        lock = tomllib.loads((root / "Cargo.lock").read_text(encoding="utf-8"))
        for pkg in lock.get("package", []):
            if pkg["name"] in OWN_PACKAGES and pkg["version"] != version:
                problems.append(f"Cargo.lock: {pkg['name']} is {pkg['version']}, not {version}")
    except (OSError, tomllib.TOMLDecodeError) as e:
        problems.append(f"Cargo.toml / Cargo.lock unreadable: {type(e).__name__}")
    files = sorted(p for p in root.rglob("*") if p.is_file() and ".git" not in p.relative_to(root).parts)
    scanned = 0
    for p in files:
        rel = p.relative_to(root).as_posix()
        if p.name == "subjects.json":
            problems.append(f"{rel}: a runtime subjects file (agent tokens) is shipped")
        if p.suffix.lower() not in TEXT and p.name not in ("LICENSE", "NOTICE", "LICENSE-MIT"):
            continue
        try:
            data = p.read_bytes()
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            continue
        examples = pinned_examples(rel, data)
        scanned += 1
        for n, line in enumerate(text.splitlines(), 1):
            if CYRILLIC.search(line):
                problems.append(f"{rel}:{n}: Cyrillic text")
            if HOME.search(line):
                problems.append(f"{rel}:{n}: a personal home path")
            if PRIVATE_KEY.search(line):
                problems.append(f"{rel}:{n}: a private key block")
            if held:
                for m in held.finditer(line):
                    if not _allowed_historical_match(rel, n, line, m.start(), m.end(), historical_exceptions, exc_totals, exc_per_file, exc_spans):
                        problems.append(f"{rel}:{n}: a word of what stays out of a snapshot")
                        break
            for m in SECRET_FIELD.finditer(line):
                if not placeholder(m.group(2)) and m.group(2) not in examples:
                    problems.append(f"{rel}:{n}: a '{m.group(1)}' field with a value that is not a known placeholder")
    return problems, len(files), scanned


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("snapshot", type=pathlib.Path)
    ap.add_argument("--version", default="0.2.0")
    ap.add_argument("--words", type=pathlib.Path, help="a file of words no snapshot file may hold, one per line, in any case; a word in capitals in exactly that case")
    a = ap.parse_args()
    root = a.snapshot.resolve()
    words = [w.strip() for w in a.words.read_text(encoding="utf-8").splitlines() if w.strip()] if a.words else None
    problems, files, scanned = check(root, a.version, words)
    for p in problems:
        print("  " + p)
    print(json.dumps({"snapshot": str(root), "files": files, "text_files_scanned": scanned, "problems": len(problems)}))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
