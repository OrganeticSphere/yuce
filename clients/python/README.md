<!-- mcp-name: io.github.OrganeticSphere/yuce -->

# yuce

Verifiable audit server (`yuce` / `yuce mcp`) and thin Python client (`import yuce`) of YuCe.
Standard library only on the Python side, Python 3.10 or newer.

Prebuilt platform wheels bundle the native `yuce` executable for Windows x86_64, Linux x86_64 (glibc 2.35+), and macOS (arm64 and x86_64).

## Install

```bash
pip install organetic-yuce
```

You import the client as `yuce`, and run the server as `yuce` (or `organetic-yuce`, which is an alias for `uvx organetic-yuce`).
Do not run `pip install yuce`: that name on PyPI belongs to an unrelated project.

## Run the MCP server

```bash
yuce --version
yuce mcp --docs ./docs --ask "What is the refund policy?"
```

Or without installing globally via `uvx`:

```bash
uvx organetic-yuce mcp --docs ./docs --ask "What is the refund policy?"
```

**Connecting from an MCP catalog or registry:** configure `--docs` (the folder of documents to audit) and `--ask` (a question with at least one content word of 4+ letters; for very short or CJK questions, also pass `--about term1,term2`). Both `--flag value` and `--flag=value` forms are accepted. Starting `yuce mcp` without `--docs` and `--ask` exits with code 2 before the MCP handshake. When restarting against a folder that already contains `<docs>/.yuce/run.wal`, `yuce mcp` resumes that journal and keeps the original question recorded in it (ignoring any changed `--ask` with a `resuming` notice on `stderr`); delete or rename `.yuce/run.wal`, or pass a new `--wal`, to start a different question.

For multi-agent runs (`yuce audit-serve`), see the [main README](https://github.com/OrganeticSphere/yuce#an-audit-server-on-the-open-corpus).

## A reader

```python
import yuce

with yuce.Client("127.0.0.1:8787", token="replace-with-a-secret-1") as agent:
    task = agent.acquire(max_wait_ms=10_000)
    if task["status"] == "DIRECTIVE":
        p = task["local_id_prefix"]
        reply = agent.submit(task["task_id"], [
            yuce.observe(p + "o1", "the document id", "a quote, byte for byte", terms=["a term"]),
            yuce.claim(p + "c1", "What the quote says.", "a subject", [p + "o1"]),
        ])
        print(reply["status"])
```

`task["prompt"]` is the directive to give a model: it holds the section to read and the form of the lines to send back.
[examples/reader.py](https://github.com/OrganeticSphere/yuce/blob/main/clients/python/examples/reader.py) is the whole loop with your model in one function.

## The owner

```python
with yuce.Client("127.0.0.1:8787", token="replace-with-a-secret-4") as owner:
    print(owner.status())
    owner.revoke(quote_id)                     # the source no longer holds
    print(owner.record(claim_id)["grounded"])  # False: the claim rested on that quote
```

## Pin an event tape (0.3.6)

For a rules 6 journal with a recorded tape head, pass `expect_tape_roots={tape_id: root_hex}`
to `Client.snapshot` alongside the expected run ID and WAL head. Use values from a trusted checkpoint.
Check for an error before consuming the snapshot. A recorded request does not establish delivery or use.

## Check one version of the evidence (0.3.4)

On an authenticated owner connection to `audit-serve`, use the full ID of an accepted claim for `claim_id`.

```python
def read_current_claim(owner, claim_id):
    view = owner.snapshot([claim_id], max_records=1000, max_bytes=1000000)
    if view.get("status") == "error":
        raise RuntimeError(view["error"]["code"])
    row = owner.record(claim_id, expect_run_id=view["run_id"], expect_wal_head=view["wal_head"])
    if row.get("status") == "error":
        raise RuntimeError(row["error"]["code"])
    return row["grounded"]
```

`snapshot()` reads the whole journal when you omit targets. A targeted read includes supporting records. Pass a list even
for a single ID. `max_records` bounds the size of `cone_prov.records` by count. The three status lists still cover the
whole journal. `max_bytes` bounds the complete serialized snapshot. Neither setting limits the work of reading the journal. Choose a result size below the client's 16 MiB reply
limit to leave space for the MCP envelope. A size refusal carries no partial data.

Both `snapshot` and `record` accept `expect_run_id` and `expect_wal_head`. On a mismatch, discard the proposed action
and reassess the fresh evidence. The journal can still change after a successful check. Keep the external action idempotent.
`record` hides a withdrawn observation's quote by default. An authenticated owner can explicitly request the original
text with `redact_withdrawn=False` on that call. The snapshot has no such option.

## What comes back

A tool's answer is a dict, and a refusal of the kernel is an answer: `submit` gives `REPAIR_REQUIRED` with the reason, and you send only the
lines after the accepted ones. An exception means the call itself failed:

| Exception | Meaning |
|---|---|
| `yuce.RpcError` | the server refused the call: `code` is `yuce.UNAUTHORIZED` (the token), `yuce.FORBIDDEN` (the role's tools) or a JSON-RPC code |
| `TimeoutError` | no answer within `timeout_s`, 60 s by default. The call may still have reached the server |
| `yuce.ConnectionClosed` | the connection ended. Open a new `Client` |

Use one `Client` per agent and one thread at a time. Use `agent.call("audit_status")` to call a tool by name. The method
`agent.tools()` lists what this agent's role may call. The role comes from the token, and the server decides it: `agent.subject` shows it.

The connection is plain TCP, as the server has no TLS: the token travels unencrypted, so keep the server on loopback or inside a network
you trust.

### Limit what reaches the journal

[Minimal policy input](examples/minimal_policy.py) validates two public fields before the first write.
Only publish values you have permission to retain. Keep the original intake and any private notes
outside the client, recorder and logs. The generated sentences document the selected fields only.
Store independent facts separately so that revoking one observation can leave its sibling standing.
Revocation changes support. Previously recorded text, earlier copies and exported proofs may remain
readable. Removing external tape content cannot erase a quote copied into another command.

With a built binary, set `SBGK_BIN` and run the example test from the repository root.

```sh
python -m unittest discover -s clients/python/tests -k minimal_policy
```

The test uses local owner and relay sessions. Invalid input must leave every journal byte unchanged.
The server calls after validation commit separately. On a lost submission response, check
`audit_submission_status` with the same actor and submission ID before deciding how to proceed.

## Local dispute example

Run `python examples/disputed_decision.py` with LangGraph 1.2.15 and its SQLite checkpoint adapter 3.1.2.
Use `yuce.binary_path()` to spawn the actual binary on Windows. Close the bridge input, wait for
exit, seal with the owner, then stop and wait for the server before reopening the journal.
`yuce.wire_quote(raw_reply_bytes, visible_string)` returns the original JSON-escaped spelling
for one unambiguous MCP text result. It rejects duplicate fields and multiple matches.
