# Amendment 8 to the independent journal verifier, version 3

This amendment specifies `r2r-audit-rules/6` and `SPEC_INDEPENDENT_VERIFIER/11`. It extends amendments 1–7 for a journal with a signed event tape. Journals under rules 3–5 keep their prior interpretation and verifier identifier. A new journal still defaults to rules 5.

## Opting in

`audit-serve --scribe-pubkey <vkey>` pins a comma-separated list of C2SP Ed25519 verifier keys. `--external-excerpt-bytes` selects external storage. Either option selects rules 6. The 15 fields of `r2r-audit-genesis/3` are unchanged. `operator_meta.scribe_pubkeys` is an array of verifier key strings. `operator_meta.external_excerpt_bytes` is a boolean. The settings are fixed at genesis. A tape head or a proved excerpt is an audit command in the ordinary WAL.

Use separate credentials for each actor. The `scribe` can append signed heads, submit proved excerpts, log gate verdicts and seal. A `relay` can read, put documents, submit records without a lease, withdraw support, seal, and request observations and proofs. Under `--build-scope none` its only relation is `supersedes`. A relay cannot append a head, close the journal or shut down the server. Possession of an RPC credential alone does not sign a head. Place private keys and the tape outside the agent's filesystem access. Local credentials do not protect against another process running under the same account.

An example bridge invocation, with the scribe credential supplied through `SBGK_SCRIBE_TOKEN`, follows. The agent's upstream credential is separate (`SBGK_MCP_TOKEN`).

```sh
yuce mcp-bridge --connect 127.0.0.1:9000 --audit-connect 127.0.0.1:9001 \
  --agent-id reader --run-id demo --tape-dir tape --scribe-key scribe.key \
  --excerpt-all-tools --anchor-every 64
```

The bridge signs before committing an excerpt and anchors any remaining tail at orderly shutdown. The journal operator calls `audit_seal` after the last excerpt. A C2SP checkpoint also needs the journal signing key.

## L1. Tape events

`tape.jsonl` holds LF-terminated JCS objects `{body,event_hash}`. The hash is SHA-256 over ASCII `YUCE-TAPE-EVENT/1`, a single zero byte and JCS of the body. Its lowercase hex encoding links to `prev_hash` in the next event. The initial previous hash is 64 zeroes. The RFC 6962 log contains the raw 32-byte event hashes as leaves, in order.

The body has exactly `format` (`yuce-tape/1`), `tape_id` (the run id), `tape_seq`, `chan`, `chan_seq`, `kind`, `corr_id`, `host_ts_ms`, `prev_hash`, `meta`, `payload_len` and `payload_sha256`. Counters start at zero and advance without gaps. Sequence determines order. The host timestamp is not a trusted clock.

* Event zero is `genesis` on `_tape`. Its metadata binds the run, journal genesis frame hash, scribe verifier key and key id, and declares `mcp.tools`, `msg.in`, `msg.out` and `gate`.
* A request on `mcp.tools` opens `mcp.tools:<chan_seq>`. One `response` or empty `no_response` closes it with matching actor, JSON-RPC id and method. A message does not open a request. A bridge shutdown with requests outstanding records their missing replies. A complete tape with a dangling request fails.
* A payload is stored separately at `blobs/<shard>/<seq>.blob`. The shard is floor(seq / 1000) padded to a minimum of four decimal digits. Verify every supplied file's size and SHA-256. List missing files in `absent_blob_events`. A missing file alone preserves the chain verdict.

For compatibility the standalone L1 command can also check the initial flat event fixtures. They cannot bind a rules-6 journal or be mixed with framed events.

## L2. Heads, consistency and seals

A `tape_head` command contains `anchor` and `scribe_sig`. The signed note body consists of `YUCE-TAPE-HEAD/1`, LF, JCS of the anchor and LF. Check the strict Ed25519 signature against the named key pinned in the journal genesis. Bind the run id and `genesis_hash` to frame zero.

The `yuce-tape-head/1` anchor contains `format`, `tape_id`, `run_id`, `genesis_hash`, `scribe_id`, `scribe_pubkey`, `tape_size`, `tape_root`, `prev_tape_size`, `prev_tape_root`, `consistency_from_prev`, `channel_counts` and `open_requests`. Start at size zero, a zero hash and an empty proof. Require an RFC 6962 consistency proof for each growth from a nonempty prefix. Repeating the same size requires an unchanged root and empty proof. A regression fails. Compare the counters, sorted open correlations and root with each supplied tape prefix. Counts sum to size minus one. At most 64 requests may be open at an intermediate head. The last bound prefix must include the whole supplied tape.

The existing `checkpoints` section holds `tape:head` and `tape:head:<size>`. It remains one of the 13 sections of `r2r-state-root/2`. Application checkpoint commands cannot replace these entries.

A seal at zero-based frame k commits to log size k. The signed checkpoint covers k+1 frames. Require the last tape operation strictly before the covering seal. When given the checkpoint and journal verifier key, verify the note, origin, size and log root through that seal. Without this independent input `checkpoint_verified` is false and `external_checkpoint` is listed as unchecked. A self-consistent local prefix cannot establish freshness.

## L3. Paired excerpts

Each `tape:<run>:<request_seq>-<terminal_seq>` document is one immutable EXTEND task. `put_document.tape_proof` is `{format:"yuce-tape-proof/1",tape_id,head_size,head_root,events}`. Each of its two entries contains `body` and `audit_path`. Check both inclusion paths against a previously accepted head, their order, their correlation and the canonical UTF-8 rendering below. Repeat the event block once for each event, including one LF after each exact payload.

```text
yuce-excerpt/1 tape=<id> head_size=<size> head_root=<root>

Event <seq> [<chan>#<chan_seq>] kind=<kind> corr=<corr_id> ts=<host_ts_ms> sha256=<payload_sha256> len=<payload_len>
Payload:
<raw bytes>
```

Inline mode stores `text`. External mode stores `size_bytes`, `raw_sha256`, `document_version`, `chunks` and `chunk_starts`. Reconstruct and verify the rendering and content-defined chunks whenever both blobs are available. For missing bytes verify the signed event commitments, inclusion, descriptor bounds, version and recorded pinned observations. An accepted quote remains in the WAL. A missing payload cannot be checked against its digest and is reported as unchecked. Missing bytes never authorize new quotes. For an external text withdrawal the recorded `tape_offsets` list or explicit `quote_at` lets the cascade replay the affected spans.

Use `audit-serve --external-excerpt-bytes --tape-dir tape` with the same local tape directory to recheck blobs on live admission and restore available excerpts on restart. With separate stores, stop the server for offline scrubbing and reopen the journal before accepting fresh work. `tape-scrub --tape tape --seq 4` unlinks one position. `--payload-sha256 <hex>` selects every matching position. Close the writer before scrubbing. The operation does not remove quoted text from journal records, other copies, backups or inline excerpts.

Use `tape-scrub --tape tape --seq 4 --wal run.wal --require-uncited` for a guarded operation. A missing explicit path, a mismatched journal or an unavailable exclusive lock refuses the operation. When no path is supplied, search the parent and grandparent of the tape directory for `run.wal`, in that order. With no discovered journal, only unguarded scrubbing is available and citation status is unknown. A cited position in the selected set blocks the entire guarded request with `SCRUB_CITED_EVENT_BLOCKED` (exit 1) before any unlink. Either half of the pair is required to reconstruct an excerpt. A filesystem error during unlink can leave a partial result. Inspect `scrubbed_seqs`, `cited_by_records`, `wal_checked`, `wal_live` and `inline_quote_retained_in_wal`. A live, unguarded scan describes only its observed prefix.

## External excerpt receipts

For rules 6 the default is `--proof-mode self-contained`. Supply `--tape-dir tape` for external bytes. The `audit_proof` RPC accepts `proof_mode` and uses only the server's configured directory. The older positive CLI switch and the RPC boolean remain supported. Conflicting options are rejected. Earlier rules retain their default inclusion behavior for unaffected records. After a later text withdrawal, a new export at an earlier seal must not disclose the withdrawn observation. Self-contained export is refused under rules 3 through 6. Implicit legacy inclusion switches to hidden leaves for such a historical record. The reported status is the status at the selected seal. The exporter reads the cited pair at proof time and checks the payload hashes, rendering and chunks. A missing payload gives `PROOF_BYTES_SCRUBBED` with the document id and missing positions. Absence alone cannot establish why a file is missing. A withdrawal gives `PROOF_QUOTE_WITHDRAWN`. Selecting a record beyond the seal gives `PROOF_TARGET_UNSEALED`. Invalid state, including corrupt payloads, gives `PROOF_INVALID_STATE`. A receipt already issued is a historical artifact. Scrubbing does not invalidate or retract it. Where applicable, use `audit_revoke` by record id to withdraw support without copying cached text into a new frame.

Use `audit-proof --wal run.wal --record <id> --proof-mode inclusion-only --out inclusion.json` followed by `yuce-verify proof inclusion.json --key <verifier-key> --json` for an external excerpt. Supply the operator's public verifier key text independently. The standalone verifier accepts opaque receipts (including ordinary documents) and existing self-contained receipts. For self-contained receipts, it also checks the signed leaf values, dependency closure, evidence nodes, document versions and quoted slices in their supplied chunks. Without the optional signed status rows it returns `support_status=not_checked`. Use the Rust command `audit-proof-verify` for historical plaintext inclusion receipts.

Explicit inclusion-only never exports plaintext record values. The opaque inclusion variant uses `yuce-proof/1`, mode `inclusion`. It carries the signed checkpoint, the seal frame and its path. It includes status rows and dependency pairs for the whole seal. `inclusion.index` contains one pair per frame before the seal, consisting of the body hash and ordered record leaf hashes. Rebuild each records root, chained header and log root. Match each selected leaf and frame path and its ordinal in the committed status rows. Require the exact dependency closure from the target. The size is linear in frames, records and links. Projection identifiers, author metadata on supplied tape frames, lengths and digests may themselves be sensitive.

`inclusion.tape_frames` contains the accepted head frames and the cited external document frames with their event paths. Check their body hashes, the head signatures with the sealed public keys, consistency, and the pair of correlated events. `inclusion.quotes` reports identifiers, byte intervals and quote digests as locators. Require exactly one locator per observation in the dependency closure, even for several observations from the same document. Ordinary documents do not assert a tape binding. With no cited tape documents, the frame map is empty and `bytes_mode` is `absent_from_bundle`. The hidden leaf and missing payload do not allow independent verification of the link between those locators and the text. A valid receipt reports `support_status` at the selected seal, `bundle_bytes=absent_from_bundle`, `quote_span_verified=false`, and both `host_storage_erasure` and `redacted_quote_span_binding` in `not_verified`. The exporter's `bytes_mode=absent_scrubbed` describes locally observed absence. No claim about physical erasure follows from it.

Report `support_status` (`uncited`, `standing` or `withdrawn`) independently of `bundle_bytes` (`present_verified`, `retained_inline_in_wal` or `absent_from_bundle`). Absence in this bundle makes no claim of physical erasure. Use `--docs` to check J3 and J4a, including projections at seals.

```sh
node verifier/yuce-verify/dist/yuce-verify.mjs tape tape --json
node verifier/yuce-verify/dist/yuce-verify.mjs tape tape --wal run.wal \
  --expect-checkpoint seal-12.txt --key "$JOURNAL_VKEY" --json
node verifier/yuce-verify/dist/yuce-verify.mjs journal run.wal --docs docs \
  --tape demo=tape/tape.jsonl --checkpoint seal-12.txt --witness-key "$JOURNAL_VKEY" --json
```

## Named Swarm submissions

A new audit server using rules 6 advertises `operator_meta.swarm_receipts = 1` in its genesis. The extension applies only to Swarm record answers with an explicit `submission_id`. Build cards keep operation slots. Earlier journals, unnamed answers and other roles keep their existing paths. An old rules-6 journal without this capability cannot accept named Swarm answers. Only when this capability is set can the Swarm role list and invoke `audit_submission_status` for its own submissions. The original four Swarm tools remain available otherwise. The combined proxy lists each tool once, with the owner route available for status on older runs under `--owner-tools all`.

The server checks the agent and its live task lease before a new attempt. A lookup by authenticated actor and logical id precedes the lease check for retries. The logical `request_hash` (also `batch_request_hash`) is the lowercase SHA-256 of the UTF-8 JCS encoding of `["yuce-swarm-submit/1",actor,task_id,lines]`. Physical frames retain their original per-command hashes. A changed request for a used key returns `IDEMPOTENCY_KEY_CONFLICT` without writing. A matching request returns the durable result with `replayed: true`. Live correction hints may be omitted on replay.

Two empty kernel batch checkpoints delimit an attempt. Their ids and keys are `swarm-receipt/1:begin:<identity>` and `swarm-receipt/1:end:<identity>`, where identity is the SHA-256 hex of the UTF-8 JCS pair [actor, logical id]. The begin context binds actor, id, task and digest. Its slots contain one SHA-256 hex of the JCS local id per line, or null. No original refused text is needed. The end binds the same four fields to the begin sequence, the task frames, accepted record ids, line positions, task outcome and repair metadata. Sequence numbers start at genesis zero. Automatic seals are outside the frame list.

J2 checks the pair, derives accepted ids from the scoped submit frames, and matches local ids to unambiguous input slots. The task completion or repair checkpoint determines the outcome. The minimum refused or excluded index and the recorded repair policy must agree with the end. An inconsistent end gives `SWARM_RECEIPT_INVALID`. These checks establish agreement among the stored fields. They cannot reconstruct the complete original input from redacted refusal data.

Use `audit_submission_status` or `yuce audit-read submission-status <wal> --actor <actor> --submission-id <id>`. Without a begin, an unused key returns `NOT_FOUND`. Without a verified end the result is `INCOMPLETE`, including after a durable task outcome. Inspect the affected records. The server never automatically resends the batch. A new attempt has its own id. Final statuses are `COMMITTED`, `PARTIAL` and `REFUSED`. The submit reply uses `REPAIR_REQUIRED` for the latter two. When lines 0 and 2 survive and line 1 fails, the accepted count is two, the positions are [0,2], and `accepted_prefix_len` is null. If positions are ambiguous they too are null. Only use a prefix when `prefix_contiguous` is true.

## Gate command

`mcp-bridge --gate-cmd <command>` applies to every tool unless restricted by `--gate-tools <names>`. The command receives one JSON object containing `agent_id`, `run_id`, `tool` and `arguments` on stdin. Return one JSON verdict on stdout and exit successfully within `--gate-timeout-ms` (default 10000). Output is limited to 65536 bytes. An unavailable gate, invalid response, timeout, or failure to record a configured verdict blocks forwarding. The gate command runs as a separate local process. Its policy and the authenticity of remote sources remain the operator's responsibility.

`stage` matches `[a-z0-9_]{1,64}`. `ALLOW` requires `OK`. `BLOCK` requires one of `GATE_UNAVAILABLE`, `GROUND_WITHDRAWN`, `GROUND_STALE`, `SOURCE_SUPERSEDED`, `SOURCE_CONTRADICTED`, `CONDITION_CONTRADICTION`, `CONDITION_UNDETERMINED` or `CONDITION_CITED_CLAUSE_NOT_MET`. An optional `diff` is an object or null. When relying on cross-journal receipts supply `source_seals` with `source_journal`, positive `source_seal_frame`, `claim_id` and `state` (`ACTIVE`, `SUPERSEDED` or `WITHDRAWN`). A recorded verdict attests what the gate returned. It does not independently validate the gate's reasoning.
