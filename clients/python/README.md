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

## What comes back

A tool's answer is a dict, and a refusal of the kernel is an answer: `submit` gives `REPAIR_REQUIRED` with the reason, and you send only the
lines after the accepted ones. An exception means the call itself failed:

| Exception | Meaning |
|---|---|
| `yuce.RpcError` | the server refused the call: `code` is `yuce.UNAUTHORIZED` (the token), `yuce.FORBIDDEN` (the role's tools) or a JSON-RPC code |
| `TimeoutError` | no answer within `timeout_s`, 60 s by default. The call may still have reached the server |
| `yuce.ConnectionClosed` | the connection ended. Open a new `Client` |

Use one `Client` per agent and one thread at a time. Every tool has its method; `agent.call("audit_status")` calls one by name, and
`agent.tools()` lists what this agent's role may call. The role comes from the token, and the server decides it: `agent.subject` shows it.

The connection is plain TCP, as the server has no TLS: the token travels unencrypted, so keep the server on loopback or inside a network
you trust.
