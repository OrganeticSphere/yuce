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

LIMIT = "100000"
WHY = {"withdrawn": "was withdrawn", "version_replaced": "belongs to a replaced version of the file"}


def ask(yuce, *args):
    """Run one yuce command and return its JSON answer; stop with a clear message if it refuses."""
    try:
        done = subprocess.run([yuce, *args], capture_output=True, check=False)
    except FileNotFoundError:
        sys.exit(f"The program {yuce!r} was not found. Give its path with --yuce.")
    text = (done.stdout or done.stderr).decode("utf-8", "replace").strip()
    if done.returncode != 0:
        sys.exit(f"yuce {args[0]} was refused, no report written:\n{text}")
    return json.loads(text)


def all_records(yuce, wal):
    """Every record of the journal by its id, the document each quote was taken from, and the last entry of the journal, from one export."""
    with tempfile.TemporaryDirectory() as folder:
        export = Path(folder) / "journal.jsonld"
        head = ask(yuce, "audit-prov", "--wal", wal, "--out", str(export))["wal_head"]
        graph = json.loads(export.read_text(encoding="utf-8"))["@graph"]
    nodes = {node["@id"]: node for node in graph}
    records, quotes = {}, {}
    for node in graph:
        if "yuce:recordId" in node:
            records[node["yuce:recordId"]] = {
                "kind": node["yuce:kind"],
                "text": node.get("prov:value") or "",
                "based_on": [ground.rsplit(":", 1)[1] for ground in node.get("prov:wasDerivedFrom", []) if ":record:" in ground],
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


def grounds(claim, records, quotes, numbers):
    """The lines that say what a claim rests on."""
    lines = []
    for ground_id in claim["based_on"]:
        ground = records[ground_id]
        if ground["kind"] == "observe":
            quote = "\n".join("  > " + part for part in plain(ground["text"]).splitlines())
            lines.append(f"- {name(quotes[ground_id])}, quote `{short(ground_id)}`:\n\n{quote}\n")
        else:
            lines.append(f"- claim {numbers.get(ground_id, '(fell)')}: {line(ground['text'])}")
    return lines


def causes(row, records):
    lines = []
    for gone in row["gone"]:
        quote = line(records[gone["id"]]["text"])
        reason = f", reason: {name(gone['reason_source_id'])}" if gone.get("reason_source_id") else ""
        lines.append(f"- the quote \"{quote}\" from {name(gone['doc_id'])} {WHY.get(gone['cause'], gone['cause'])}{reason}")
    return lines


def main():
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--wal", required=True, help="the journal file")
    parser.add_argument("--out", required=True, help="the Markdown file to write")
    parser.add_argument("--yuce", default="yuce", help="the yuce program")
    parser.add_argument("--title", default="Evidence report")
    args = parser.parse_args()
    # a relative path to the program is resolved here: Windows does not find it otherwise
    yuce = shutil.which(args.yuce) or str(Path(args.yuce).resolve())

    check = ask(yuce, "audit-verify", "--wal", args.wal)
    active = ask(yuce, "audit-read", "active-claims", "--wal", args.wal, "--limit", LIMIT)
    fallen = ask(yuce, "audit-read", "fallen", "--wal", args.wal, "--limit", LIMIT)
    if active.get("truncated") or fallen.get("truncated"):
        sys.exit("The journal is too large for this report: yuce cut the list of claims. No report written.")
    records, quotes, head = all_records(yuce, args.wal)
    # entries are only added, so the same last entry before and after means that every answer above is about one journal
    if head != check["wal_head"]:
        sys.exit("The journal was written to while it was being read. No report written: run the script again.")

    standing = [record_id for group in active["groups"] for record_id in group["ids"]]
    rows = [row for row in fallen["rows"] if row["kind"] == "claim"]
    questions = [line(record["text"]) for record in records.values() if record["kind"] == "question"]
    numbers = {record_id: n for n, record_id in enumerate(standing, 1)}

    out = [f"# {line(args.title)}", "",
           f"Journal {name(check['run_id'])}: checked by YuCe, {check['status']}. Claims that stand: {len(standing)}. "
           f"Claims that lost their support: {len(rows)}. Questions recorded: {len(questions)}.", "",
           "## Claims that stand", ""]
    for record_id in standing:
        claim = records[record_id]
        out += [f"### {numbers[record_id]}. {line(claim['text'])}", "", "Rests on:", "", *grounds(claim, records, quotes, numbers), ""]
    out += [] if standing else ["None.", ""]
    out += ["## Claims that lost their support", ""]
    for row in rows:
        out += [f"### {line(records[row['id']]['text'])}", "", *causes(row, records), ""]
    out += [] if rows else ["None.", ""]
    out += ["## Questions the agent recorded", "", *([f"- question {n}: {text}" for n, text in enumerate(questions, 1)] or ["None."]), "",
            "## How to read this", "",
            "YuCe checked that every quote occurs word for word in the source text it was given, and which claims depend on it. It did not",
            "check that a source is true or that a quote means what the claim says. A claim that lost its support is not proven wrong: it needs",
            "a new source. A backslash in front of `<`, `![` or a backtick was added by this report and is not part of the recorded text.", "",
            f"Journal fingerprint (SHA-256): `{check['wal_sha256']}`, {check['entries']} entries.", ""]
    try:
        with open(args.out, "w", encoding="utf-8", newline="\n") as file:
            file.write("\n".join(out))
    except OSError as error:
        sys.exit(f"The report could not be written to {args.out!r}: {error.strerror}. Does the folder exist?")
    print(f"{args.out}: claims that stand: {len(standing)}, claims that lost their support: {len(rows)}, "
          f"questions: {len(questions)}, journal {check['status']}")


if __name__ == "__main__":
    main()
