"""Write a Markdown report from a YuCe evidence journal.

Everything in the report is read back from the journal through the yuce program, not from what the agent remembers. Line breaks in claims,
questions and names are shown as spaces, and HTML tags and images are shown as plain text, so that no recorded text can pass for a part
of the report. Standard library only. No network. The journal is only read.

  python evidence_report.py --wal evidence/run.wal --out evidence/report.md [--yuce path/to/yuce] [--title "..."]
"""
import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

LIMIT = "5000"  # the most that yuce lists in one answer
WHY = {"withdrawn": "was withdrawn", "version_replaced": "belongs to a replaced version of the file"}


def ask(yuce, status, *args):
    """Run one yuce command and return its JSON answer, which has this status; stop with a clear message otherwise."""
    try:
        done = subprocess.run([yuce, *args], capture_output=True, check=False)
    except OSError as error:
        sys.exit(f"The program {yuce!r} could not be run: {error}. Give the path of yuce with --yuce.")
    text = (done.stdout or done.stderr).decode("utf-8", "replace").strip()
    if done.returncode != 0:
        sys.exit(f"yuce {args[0]} was refused, no report written:\n{text}")
    try:
        answer = json.loads(text)
        if answer["status"] == status:
            return answer
    except (ValueError, KeyError, TypeError):
        pass
    sys.exit(f"{yuce!r} did not answer {args[0]} as yuce 0.3.3 or later does, no report written:\n{text[:500]}")


def program(given):
    """The path of yuce. A bare name is an installed command, never a program that lies among the documents."""
    found = shutil.which(given)
    if Path(given).name == given and (not found or Path(found).absolute().parent == Path.cwd()):  # Windows looks in the current folder first
        sys.exit(f"The program {given!r} was not found among the installed commands. Give its path with --yuce.")
    return found or str(Path(given).resolve())  # Windows does not find a relative path otherwise


def all_records(yuce, wal):
    """Every record of the journal by its id, the document each quote was taken from, and the last entry of the journal, from one export."""
    with tempfile.TemporaryDirectory() as folder:
        export = Path(folder) / "journal.jsonld"
        head = ask(yuce, "EXPORTED", "audit-prov", "--wal", wal, "--out", str(export))["wal_head"]
        graph = json.loads(export.read_text(encoding="utf-8"))["@graph"]
    nodes = {node["@id"]: node for node in graph}
    records, quotes = {}, {}
    for node in graph:
        if "yuce:recordId" in node:
            records[node["yuce:recordId"]] = {
                "kind": node["yuce:kind"],
                "stance": node.get("yuce:stance") or "not recorded",
                "text": node.get("prov:value") or "",
                "based_on": [ground.rsplit(":", 1)[1] for ground in node.get("prov:wasDerivedFrom", []) if ":record:" in ground],
                "start": node.get("yuce:start"),
                "end": node.get("yuce:end"),
            }
            if "prov:wasQuotedFrom" in node:
                version = nodes[node["prov:wasQuotedFrom"]]
                quotes[node["yuce:recordId"]] = nodes[version["prov:specializationOf"]]["yuce:docId"]
    return records, quotes, head


def plain(text):
    """HTML tags, images and backticks become plain text; a backslash already in front of them is kept as a character."""
    return re.sub(r"(\\*)(<(?=[A-Za-z/!?])|!\[|`)", lambda m: 2 * m[1] + "\\" + m[2], text)


def line(text):
    """A recorded text on one line: it cannot open a section of its own."""
    return plain(" ".join(text.split()))


def name(text):
    """A name between backticks, on one line."""
    return "`" + " ".join(text.split()).replace("`", "'") + "`"


def short(record_id):
    return "@" + record_id[:16]


def span_note(ground, repeated):
    """Byte range of a pinned/repeated quote when the same words were quoted at more than one place in the same file."""
    if repeated and ground.get("start") is not None and ground.get("end") is not None:
        return f" (bytes {ground['start']}..{ground['end']})"
    return ""


def grounds(claim, records, quotes, numbers, repeated, lost=()):
    """The lines that say what a standing claim currently rests on."""
    lines = []
    for ground_id in claim["based_on"]:
        if ground_id in lost:
            continue
        ground = records[ground_id]
        if ground["kind"] == "observe":
            quote = "\n".join("  > " + part for part in plain(ground["text"]).splitlines())
            where = span_note(ground, (quotes[ground_id], ground["text"]) in repeated)
            lines.append(f"- {name(quotes[ground_id])}, quote `{short(ground_id)}`{where}:\n\n{quote}\n")
        else:
            lines.append(f"- claim {numbers.get(ground_id, '(fell)')}: {line(ground['text'])}")
    return lines


def lost_alternatives(claim, records, quotes, lost):
    """The alternative grounds a standing `basis_rule: \"any\"` claim lost."""
    lines = []
    for ground_id in claim["based_on"]:
        if ground_id not in lost:
            continue
        ground = records[ground_id]
        if ground["kind"] == "observe":
            where = span_note(ground, True)
            lines.append(f"- quote `{short(ground_id)}` from {name(quotes[ground_id])}{where}: \"{line(ground['text'])}\"")
        else:
            lines.append(f"- claim `{short(ground_id)}` (lost support): {line(ground['text'])}")
    return lines


def causes(row, records):
    lines = []
    for gone in row["gone"]:
        quote = line(records[gone["id"]]["text"])
        reason = f", reason: {name(gone['reason_source_id'])}" if gone.get("reason_source_id") else ""
        lines.append(f"- the quote \"{quote}\" from {name(gone['doc_id'])} {WHY.get(gone['cause'], gone['cause'])}{reason}")
    return lines


def save(path, text):
    """Write the report as a new file, whole or not at all. It never replaces the journal, a link to it or a document of the user."""
    if Path(path).is_dir():
        sys.exit(f"{path!r} is a folder. No report written: give the report a file name.")
    if re.search(r'[<>:"|?*]|[. ]$', Path(path).name):  # on Windows such a name ends up as another file, or as a hidden part of one
        sys.exit(f"{path!r} is not a name that every system can keep. No report written: use letters, digits, '-' and '_'.")
    try:
        file = open(path, "x", encoding="utf-8", newline="\n")
    except FileExistsError:
        sys.exit(f"{path!r} already exists, and a report never replaces a file. No report written: give it a new name.")
    except (OSError, ValueError) as error:
        sys.exit(f"The report could not be written to {path!r}: {error}. Does the folder exist?")
    try:
        with file:
            file.write(text)
    except (OSError, ValueError) as error:
        Path(path).unlink(missing_ok=True)
        sys.exit(f"The report could not be written to {path!r}: {error}. No part of it was kept.")
    if not Path(path).is_file():  # NUL on Windows takes everything and keeps nothing
        sys.exit(f"{path!r} is not a file. No report written.")


def main():
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--wal", required=True, help="the journal file")
    parser.add_argument("--out", required=True, help="the Markdown file to write; it must not exist yet")
    parser.add_argument("--yuce", default="yuce", help="the yuce program")
    parser.add_argument("--title", default="Evidence report")
    args = parser.parse_args()
    yuce = program(args.yuce)

    check = ask(yuce, "VERIFIED", "audit-verify", "--wal", args.wal)
    active = ask(yuce, "ACTIVE_CLAIMS", "audit-read", "active-claims", "--wal", args.wal, "--limit", LIMIT)
    fallen = ask(yuce, "FALLEN", "audit-read", "fallen", "--wal", args.wal, "--limit", LIMIT)
    if active.get("truncated") or fallen.get("truncated"):
        sys.exit(f"The journal is too large for this report: more than {LIMIT} claims stand or fell. No report written.")
    records, quotes, head = all_records(yuce, args.wal)
    # entries are only added, so the same last entry before and after means that every answer above is about one journal
    if head != check["wal_head"]:
        sys.exit("The journal was written to while it was being read. No report written: run the script again.")

    standing = [record_id for group in active["groups"] for record_id in group["ids"]]
    rows = [row for row in fallen["rows"] if row["kind"] == "claim"]
    weakened_rows = [w for w in fallen.get("weakened", []) if w.get("kind") == "claim" and w["id"] in records]
    weakened = {w["id"]: (set(w.get("lost_grounds", [])), w.get("grounds_standing", 0)) for w in weakened_rows}
    questions = [line(record["text"]) for record in records.values() if record["kind"] == "question"]
    numbers = {record_id: n for n, record_id in enumerate(standing, 1)}
    quote_places = {}
    for record_id, record in records.items():
        if record["kind"] == "observe" and record_id in quotes:
            key = (quotes[record_id], record["text"])
            quote_places.setdefault(key, set()).add((record.get("start"), record.get("end")))
    repeated = {key for key, spans in quote_places.items() if len(spans) > 1}

    weakened_summary = f" Standing claims with lost alternatives (weakened): {len(weakened_rows)}." if weakened_rows else ""
    out = [f"# {line(args.title)}", "",
           f"Journal {name(check['run_id'])}: checked by YuCe, {check['status']}. Claims that stand: {len(standing)}. "
           f"Claims that lost their support: {len(rows)}. Questions recorded: {len(questions)}.{weakened_summary}", "",
           "## Claims that stand", ""]
    for record_id in standing:
        claim = records[record_id]
        lost, kept = weakened.get(record_id, (set(), 0))
        note = f" Weakened: {len(lost)} alternative ground(s) lost, {kept} still standing." if lost else ""
        out += [f"### {numbers[record_id]}. {line(claim['text'])}", "", f"Stance: {line(claim['stance'])}.{note} Rests on:", "",
                *grounds(claim, records, quotes, numbers, repeated, lost), ""]
        if lost:
            out += ["Lost alternatives:", "", *lost_alternatives(claim, records, quotes, lost), ""]
    out += [] if standing else ["None.", ""]
    out += ["## Claims that lost their support", ""]
    for row in rows:
        claim = records[row["id"]]
        out += [f"### {line(claim['text'])}", "", f"Stance: {line(claim['stance'])}. Lost:", "", *causes(row, records), ""]
    out += [] if rows else ["None.", ""]
    if weakened_rows:
        out += ["## Weakened claims (standing on remaining alternatives)", ""]
        for w in weakened_rows:
            claim = records[w["id"]]
            lost, kept = weakened[w["id"]]
            label = f"claim {numbers[w['id']]}" if w["id"] in numbers else f"claim `{short(w['id'])}`"
            out += [f"### {label}: {line(claim['text'])}", "",
                    f"Stance: {line(claim['stance'])}. Grounds still standing: {kept}. Lost alternatives:", "",
                    *lost_alternatives(claim, records, quotes, lost), ""]
    out += ["## Questions the agent recorded", "", *([f"- question {n}: {text}" for n, text in enumerate(questions, 1)] or ["None."]), "",
            "## How to read this", "",
            "YuCe checked that every quote occurs word for word in the source text it was given, and which claims depend on it. It did not",
            "check that a source is true or that a quote means what the claim says. A claim that lost its support is not proven wrong: it needs",
            "a new source. A backslash in front of `<`, `![` or a backtick was added by this report and is not part of the recorded text.",
            "Line breaks and repeated spaces in claims, questions, names and lost quotes are shown as one space. The journal holds the exact",
            "characters.", "",
            f"Journal fingerprint (SHA-256): `{check['wal_sha256']}`, {check['entries']} entries.", ""]
    save(args.out, "\n".join(out))
    weakened_stdout = f", weakened: {len(weakened_rows)}" if weakened_rows else ""
    print(f"{args.out}: claims that stand: {len(standing)}{weakened_stdout}, claims that lost their support: {len(rows)}, "
          f"questions: {len(questions)}, journal {check['status']}")


if __name__ == "__main__":
    main()
