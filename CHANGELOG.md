# Changelog

## 0.3.6 (2027-01-02)

* Serialize updates to an existing SQLite index. A second updater checks the committed rows before reporting
  `current`. Concurrent `audit-index --check` reads the frame count and all tables from one snapshot.
* Retry the same Relay submission after external bytes become unavailable. Changed inputs still conflict.
* Forward an agent ID only to tools that declare it. Show help for individual commands.
* Require explicit consent for whole status projections when cutting a narrow inclusion receipt.
  Offer an addressed, issuer-signed status note and distinguish historical inclusion from authority to act.
* Add a Python wire-quote adapter and a local dispute example that resumes after a process exit.
* Run the packaged verifier tests with Node alone. Existing journal formats and Relay permissions are unchanged.

## 0.3.5 (2026-12-30)

* **Trace a tool request to its outcome.** The MCP bridge can record an event tape, link requests to replies or
  a recorded absence of a reply, and anchor signed heads and proved excerpts in the journal.
* **Verify and share a local copy.** The standalone verifier checks event tapes, signed heads and excerpt pairs
  under amendment 8. Use `yuce bundle` to export a
  verified copy. External payload removal and withdrawal of evidence remain separate operations.
* **Check an interrupted submission.** New rules 6 servers track Swarm record submissions with explicit IDs.
  Inspect an incomplete attempt before retrying. The Python snapshot client can pin expected tape roots.
* **Compatibility.** Rules 5 remain the default. Existing journals keep their original rules and verification profile.
  Use the 0.3.5 verifier for rules 6 journals.

## 0.3.4 (2026-12-28)

* **Read the evidence for a decision in one call.** `yuce audit-snapshot` and the MCP tool `audit_snapshot` report
  active, weakened and fallen claims with their recorded grounds at one verified journal head. Select targets, limit the number of
  provenance records and bound the whole response in bytes. A failed read returns no partial snapshot.
* **Check again before acting.** Snapshots and `audit_record` accept the expected run and journal head. A changed head
  refuses the read. Withdrawn observations have no quote in a snapshot or a default record read.
* **Follow active support in summaries.** A surviving alternative can still support a claim. A path through a fallen
  intermediate claim no longer supplies its quotes. When an earlier answer loses support, the dispatcher can request
  the missing evidence while keeping supported answers.
* **Python and independent verification.** `Client.snapshot()` and guarded `Client.record()` reads are available in
  `organetic-yuce` 0.3.4. `yuce-verify` 0.3.4 still verifies journals against `SPEC_INDEPENDENT_VERIFIER/10`.
  The snapshot is a read view. The journal format and the default rules `r2r-audit-rules/5` are unchanged.
* **Offline documentation.** The native archives for Linux, macOS and Windows now include the Chinese and Japanese
  guides and [Limitations](LIMITATIONS.md) alongside the English README.

## 0.3.3 (2026-12-21)

* **The rules `r2r-audit-rules/5`, the rules of a new journal.** Two limits found on outside data (ChronoMedKG 2.5) are
  closed. Journals of the rules 3 and 4 are replayed as before and refuse both fields; `--rules r2r-audit-rules/4` still
  starts a journal for the tools of 0.3.2, whose `yuce-verify` refuses a journal of the rules 5 at its genesis.
  * **The occurrence a quote names.** An observation may give `quote_at`, the byte offset where its quote starts in the
    current version of its document: a quote that occurs more than once is taken at that occurrence, and only where the bytes
    there are the quote. A withdrawal of text may name one occurrence the same way (`sbgk audit-stream withdraw --quote-at`,
    `quote_at` of `audit_withdraw_text` and `audit_withdraw_preview`): the other occurrences stay open. Withdrawing an
    observation that named its occurrence withdraws that occurrence only.
  * **A claim on alternatives.** A claim may give `basis_rule: "any"` with two grounds or more: it stands while one of them
    stands and falls when all have fallen. A lost ground is shown: in the sealed status row of the claim, as `lost_grounds`
    of `audit-read record` and in the list `weakened` of `audit-read fallen`. Without the field a claim needs every ground,
    as before.
  * The independent verifier checks both (`SPEC_INDEPENDENT_VERIFIER/10`, amendment 7), with the input
    `verifier/inputs/valid/rules5-pinned-any.wal` written by the command line.
  * Fixed in review, before any release of these rules:
    * A self-contained quittance is refused where a chunk it would carry touches a withdrawn occurrence, as it is for a text
      withdrawn whole.
    * A claim with `basis_rule: "any"` needs two distinct grounds once its references are resolved: one record named twice,
      or by two spellings of its id, is one ground.
    * Withdrawn ranges that share a start are separate withdrawals. The leaf `[doc, version, start]` of the state root keeps
      its value where one range starts there and holds the ordered list of their hashes where several do.
    * A quote that names its occurrence belongs to the section of that occurrence: in the records a second reading lists as
      recorded from its section, and in the section the builder's requests board gives for the quote. It was placed in the
      section where its text first occurs.
    * The tasks of the swarm take `quote_at` (`audit_submit`, and every answer that goes through the dispatcher). The
      dispatcher's check of a line before the kernel read every quote without its occurrence, so a repeated quote that named
      one was refused `AMBIGUOUS_QUOTE_SPAN` and never reached the kernel. A line with `quote_at` is now checked at that
      occurrence, with the kernel's own refusals for a wrong offset and for an occurrence outside the task's sections; the
      rules of a quote cut from its clause are read at the place named; the quote is not rewritten over a line break on the
      way. Under the rules 5 the refusal of an ambiguous quote names the other way out: `quote_at_one_of` lists where the
      quote starts in the task's sections, withdrawn occurrences left out, and a suggestion of bytes for a line that named an
      occurrence comes with `suggested_quote_at`. Under the rules 3 and 4 these refusals are what they were.
    * `expected_by_kernel.candidate_spans` in the refusals of an ambiguous quote (under any rules) and of a wrong `quote_at`
      offset (under the rules 5) omits occurrences that overlap withdrawn text or withdrawn single occurrences before taking
      the first eight candidates.
    * A negative, fractional, non-numeric, or out-of-range (`> 2^53 - 1`) `quote_at` is refused on field `"quote_at"` across
      the kernel, the dispatcher, the command line, batch mode, and MCP withdrawal tools.
    * Inside a batch of operations a reference to a claim with `basis_rule: "any"` that lost a ground and still stands was
      refused `EVIDENCE_NOT_ACTIVE`: the check of a record by its own grounds asked for every ground. It reads the claim by
      its rule, as the state does.
    * The reading tools see the withdrawal of one occurrence. The summary (`audit-read status`, `audit_status`) counted the
      texts withdrawn whole only and `audit-read diff` named those only, so such a withdrawal showed as nothing where nobody
      had quoted the occurrence. The summary counts it in `withdrawn.texts` and `withdrawn.by_document` and adds
      `withdrawn.whole_texts` and `withdrawn.occurrences` so whole-text and single-occurrence withdrawals are also counted
      apart; `withdrawn_added` of the diff names it after the texts withdrawn whole, with `version` and `span`, so two
      occurrences of one text are two rows. A text withdrawn whole is named as it was, and so is every withdrawal of a
      journal of the rules 3 and 4.
* **Withdrawn text in the sections a task shows.** The sections of a version transition reading (CHANGE: `old`, `new`, and
  `changelog`), of a link check (VERIFY_LINK), of a coverage check (CHECK_COVERAGE), of a second reading (REREAD, with its
  control reading) and of the reread after a withdrawal (INVESTIGATE) show withdrawn bytes and withdrawn single occurrences
  as `[withdrawn: N bytes]`, as a first reading (EXTEND) does. Before, they showed them as text: a quote of them was refused,
  a retelling of them was not.
  * A link check takes the sections of standing grounds only.
  * A coverage check takes no section withdrawn whole. Where sections are chosen by the words of a question (a coverage
    check, an investigation, a link check), a section is weighed by its standing text: withdrawn bytes count for nothing,
    and neither do the words of a mark.
  * The hints of a refused quote say no withdrawn bytes. The extension offered for an ambiguous quote is the shortest one
    of standing bytes. The bytes of a quote that differs only in spacing, and the whole clause of a quote cut from it, are
    not offered where they hold withdrawn bytes. The lead of a negation cut off is shown by its marks. The refusals
    themselves are what they were.
  * A second reading lists no record that fell with a withdrawal. A `reread_gap` request is refused for a section withdrawn
    whole (`BAD_FIELD`, field `section`) and for a focus term that stands only in withdrawn bytes (`BAD_FIELD`, field `focus`).
    A term withdrawn after its request was accepted is not said by the task. The control reading takes no section withdrawn
    whole.
  * This holds under any rules: the directives of these tasks change in runs of the rules 3 and 4 too, wherever text was
    withdrawn. What the kernel accepts, refuses and seals does not change: these are choices of the dispatcher, which a
    journal does not replay.
* **Batch stream writes and 256-way copy-on-write state sharding.**
  * `sbgk audit-stream batch --wal <journal> --steps <steps.jsonl|-> [--sync step|batch]` runs a sequence of stream steps in
    one process without reopening or replaying the journal between steps. `--sync step` syncs every WAL frame; `--sync batch`
    (the default) syncs before printing acknowledgements at batch completion, at intermediate buffer flushes, and fail-closed
    on any step error. Static arguments and external input files (`lines_file`, `content_file`, `manifest_file`) are validated
    before creating or recovering the journal, duplicate CLI flags are refused before touching the WAL, `withdraw` accepts
    `--record` alongside `--observation`, and a single-pass RFC 8259 lexical check rejects duplicate top-level step keys and
    reserved `$serde_json::private::*` keys.
  * `Arena`, `Engine`, `AuditData`, and `RootCache` shard their maps across 256 `Arc`-backed copy-on-write buckets and track
    dirty record, link, and concept ids per transaction, eliminating the quadratic per-frame cloning bottleneck on large
    journals while producing identical WAL bytes and roots.
* **`yuce-verify` 0.3.3** checks `r2r-audit-rules/5` (`SPEC_INDEPENDENT_VERIFIER/10`, amendment 7): `quote_at` on observations
  and withdrawals, `basis_rule: "any"` on claims, standing J4a status rows with `fallen` grounds, and exports (`yuce-export/1`)
  that list only the grounds standing at the seal. `yuce-verify` 0.3.2 refuses a journal of the rules 5 at J2 with
  `GENESIS_FORMAT`.
* **A skill for coding agents**, `skills/exact-quote-evidence-journal/` (1.0.5): the agent keeps an evidence journal over the user's
  documents with `yuce audit-stream` (including `quote_at` for repeated quotes and single-occurrence withdrawals, and `basis_rule: "any"`
  for claims on alternatives), and a script writes a report of the claims that stand (showing weakened alternatives), the claims that lost
  their support, and the open questions. It uses `organetic-yuce` 0.3.3.
* **Not changed.** The journal format (`sbgk-session-log/3`), the state root format (`r2r-state-root/2`), and the seal format
  (`r2r-seal/2`).

## 0.3.2 (2026-12-02)

* **A consistency proof between two seals.** A receiver who holds an earlier seal of a journal checks, without the journal, that
  a later seal extends it (RFC 6962 / RFC 9162).
  * `sbgk audit-consistency --wal <journal> --from-seal <n1> --to-seal <n2> [--out <file>]`: the proof (`yuce-consistency/1`),
    with the evidence of both seals.
  * `sbgk audit-consistency-verify --proof <file> [--first-checkpoint <file>] [--second-checkpoint <file>] [--wal <journal>]`:
    its check, offline.
* **Checkpoints and witness cosignatures in the C2SP formats.**
  * `sbgk audit-checkpoint --wal <journal> [--seal <n>] [--signing-key <file>] [--out <file>]`: a seal as a C2SP
    `tlog-checkpoint` (v1.1.0), plain or as a signed note.
  * `sbgk audit-witness-verify --checkpoint <file> --witness-key <key> | --witness-keys <file> [--quorum <k>]`: the check of
    witness cosignatures on it (C2SP `tlog-cosignature` v1.1.0, Ed25519), with the origin, size and root it must name
    (`--expect-*`, or a seal of a journal) and a bound on the witness's clock (`--now`, `--max-skew`).
  * The rules are `SPEC_SEAL_CONSISTENCY_AND_WITNESS_v1`, with the vectors of `verifier/inputs/consistency` (`V-CHK-1` to
    `V-CHK-7`, `V-CON-1` to `V-CON-25`, `V-WIT-1` to `V-WIT-27`). The kernel runs no witness and gives no time stamp.
* **Concepts, definitions and a scoped `same_as`.** Under the rules `r2r-audit-rules/4` a journal takes three more kinds of
  record, and a claim may name concepts.
  * `concept`: a label and its aliases. A concept is its record id, not its label.
  * `definition`: a text of a concept resting on observations, with an optional scope.
  * `same_as`: two claims name one concept in one scope, on grounds that are observations or definitions.
  * `concept_refs` of a claim: up to 64 references, each with a polarity (`asserted`, `negated` or `excluded`) and a scope.
  * A scope is a map of 1 to 32 named axes, compared byte for byte. The kernel compares what the author of a line wrote and
    reads no text: a `same_as` is refused where either claim does not name the concept as `asserted` in that scope.
  * A `same_as` stands or falls with what it rests on; it joins no claims in the cascade of withdrawals, in an answer or in the
    observation report.
  * A line of these forms that names a key twice is refused before it is read, on the command line and on the server.
  * The rules are `SPEC_CONCEPTS_AND_SCOPED_SAME_AS_v1`, with the vectors `V-CON-01` to `V-CON-46` of
    `verifier/inputs/concepts`. A claim without `concept_refs` is the claim of 0.3.1; a journal of the rules 3 refuses the
    new forms.
* **`yuce-verify` 0.3.2** checks the new records (J3, J4a), consistency proofs (`yuce-verify consistency`) and witness
  cosignatures (`yuce-verify witness`). Its check of the observation report of a long journal now takes about the time of the
  check of the journal, with the same bytes (in 0.3.1 ten times as long). `yuce-verify` 0.3.1 refuses a journal that holds the
  new records.
* **The server through pip.** On Windows (x86_64), Linux (x86_64, glibc 2.35 or later) and macOS (arm64, x86_64)
  `pip install organetic-yuce` installs the `yuce` command with the Python client; elsewhere it installs the client only.
  `server.json` describes the server for the MCP registry.
* **Changed.**
  * `--exclude-on-failure` is written in the journal when it is on, and a run does not resume with it changed. A run without it
    writes the bytes of 0.3.1.
  * The checkpoint of a finished task no longer carries `extended_quotes`.
  * The dispatcher checks the lines of an answer against the store before it writes them: a line the store refuses is no
    longer written in a `submit` frame. A journal written before keeps its frames and replays to the same refusal.
  * The kernel's signals of time follow the time axis of the observation report for `supersedes` links (LIMITATIONS).
  * `sbgk audit-observation` of a long journal takes less than half the memory, with the same bytes of report.
* **Not changed.** The journal format, the root format, the seal format and the name of the rules, `r2r-audit-rules/4`.
* The costs measured on long journals are in LIMITATIONS.

## 0.3.1 (2026-11-28)

* **A cut of several journals.** Several parties keep journals of their own; a cut binds them at named seals, with the exports
  from one journal to another and their deliveries, and a receiver checks the whole bundle offline.
  * `sbgk audit-cut export --wal <journal> [--seal <n>] [--records <file>] --out <file>`: an export of claims at a seal, one
    paragraph each, with the quotes they rest on (`yuce-export/1`).
  * `sbgk audit-cut manifest --bundle <folder> [--at <name>=<n>,...]`: the manifest of the bundle (`yuce-cut/1`), made of what
    the journals show. A delivery is a document of a genesis record or a `put_document` frame of its own; a batch that brings in
    an export's exact bytes cannot be declared, and such a cut is refused.
  * The rules are `SPEC_CUT_AND_BUNDLE_v1` (levels B0 to B4), with the vectors `V-CUT-1` to `V-CUT-26`.
* **The observation report.** `sbgk audit-observation --wal <journal> [--seal <n>] --docs <folder>`, or `--bundle <folder>`, writes
  `yuce-observation-report/1`: for every claim three separate axes (support, dispute, time), who made it and on which bytes,
  what it rests on within its journal and across journals, the questions about it and the conflicting values of exact keys,
  and the counts of answers refused and answers sent to a task already closed. The axes are never merged into one status. A
  report is given only of an input the independent verifier admits: a manifest is read as it is written. The rules are
  `SPEC_OBSERVATION_REPORT_v1`, with the vectors `V-OBS-1` to `V-OBS-9`.
* **`yuce-verify` 0.3.1 recomputes the withdrawal cascade.** At every seal of a journal it recomputes the status rows and the
  dependency pairs the seal names (level J4a, amendment 6), checks a bundle (`yuce-verify cut`) and computes or checks an
  observation report byte for byte (`yuce-verify report`). Where the vectors of the specifications and the seals of their
  journals give a report, the kernel's and the verifier's are equal byte for byte; where the input journal or bundle is not
  admitted, both refuse.
* **Refused and late answers are recorded in checkpoints without their text.**
  * An answer the kernel refused, in part or whole, gets `task-repair:<task>:<attempt>`: the place of the line, the SHA-256 of
    its canonical JSON and the code of the refusal, with the field (a name of the kernel's own) and the rule where they are
    known; not the text of a line or the message of a refusal.
  * An answer sent to a task the journal shows ended gets `task-conflict:<task>:<n>`: who sent it, how many lines it had, the
    SHA-256 of the answer, and how and by whom the task ended. It is written also while the server still holds the
    acknowledgement of the task; the same late answer from the same agent is recorded once, and at most 16 for one task.
  * A line the store itself refused stays in the frame of its submit, as in every journal before, so that a replay reaches the
    same refusal; see LIMITATIONS.
* **A task given back for a reason of the agent's own.** `audit_release` takes `reason`, a code such as `ALL_ANSWERS_REFUSED`:
  the attempt is counted and the journal keeps the reason, in the count of attempts, in the mark of a ring or in a checkpoint
  `task-failed:<task>`. The Python client sends `reason` and, for `revoke` and `withdraw_text`, `reason_source_id`.
* **Reading a part of a journal.** Where a seal is named (`--seal`, `--at`, a manifest), only the part up to it is read and
  checked. Whether the close right after the seal belongs to the part:
  * a given manifest decides it by `closed`;
  * `audit-cut export --seal` and `audit-cut manifest --at` take a close that follows the seal into the part, and the manifest
    then says `closed: true`;
  * the report of one journal (`audit-observation --wal`) ends at the seal.

  With no seal named, the whole file is the input, as for `sbgk audit-verify`: a torn last line is refused, and the refusal
  names the last seal. A command writes its output over no file of its input.
* **Fixed.** A CHANGE task that timed out where attempts are counted closes its grant: in 0.3.0 the store went on taking records
  under it. A task given back for a reason closes its grant the same way.
* **Changed.** The checkpoints of a task no longer name the local ids of the lines whose references got their `@`.
* **Not changed.** The journal format, the root format, the seal format and the rules `r2r-audit-rules/4`.
* The costs measured on long journals, and the slow report of the independent verifier on them, are in LIMITATIONS.

## 0.3.0 (2026-11-26)

* **A journal that takes its sources as they come.** A run may start without a document and take each source later, and a new
  version of a source under the name it has. `sbgk audit-stream` writes such a journal one step at a time without a server
  (`start`, `put`, `submit`, `checkpoint`, `withdraw`, `seal`, `close`); `sbgk audit-serve --empty-start --reading-only` starts
  one on the server, where the owner puts each source with `audit_put_document` and an agent reads it as any document. A source
  put again with other bytes is read again: the task of reading it is given for the new bytes, also after a restart, and the
  run is not complete before. Sources are UTF-8 text.
* **New rules by default: `r2r-audit-rules/4`.** A new journal names them in its genesis. They are the rules of 0.2 with these
  additions; the journal format, the root format and the seal format do not change.
  * A claim may rest on a claim. The rule stays AND: a claim stands while every ground of it stands. The status of a run counts
    the longest chain and the standing claims without a quote of their own (`claim_chains`).
  * A context checkpoint (`vsc:checkpoint:<epoch>`): the records an agent keeps across a compaction of its context, the
    sources they rest on with the SHA-256 of their bytes, and the source that holds the raw context. It is a frame of its own,
    its epochs count from 1 by one, and it lists records that are active when it is written. Read back, it gives only its
    records that are still active, and names the others with their state.
  * A planned change is told from a withdrawal: a relation `supersedes` leaves the old record standing and no longer current
    (`SUPERSEDED`), and nothing that rested on it falls; a withdrawal makes the quote `WITHDRAWN` and what rested on it
    `AFFECTED_BY_EVIDENCE_CHANGE`.
  * A question may name the record it is about (`about_record`).
  * The name of a source that comes later takes at most 512 bytes, as a name at the start does.
* **The reads by exact key.** The key of a claim is its `subject` and its value its `object`. `sbgk audit-read key`, `keys` and
  `checkpoint`, and the server's `audit_key`, `audit_keys`, `audit_context` and `audit_checkpoint`, read the value a key has
  now, the keys whose active claims say different values (`VALUE_CONFLICT`), the required keys no active claim says
  (`MISSING_REQUIRED_KEY`) and a context checkpoint as it reads now. These are reads: the kernel refuses no record for them.
* **`yuce-verify` 0.2.1 refuses a journal of the rules 4; `yuce-verify` 0.3.0 takes both.** The independent verifier of this
  release (`SPEC_INDEPENDENT_VERIFIER/7`, amendment 5) checks a journal of either rules at levels J0 to J3. The verifier of
  0.2.1 answers a journal of the rules 4 with `GENESIS_FORMAT` at its first frame: it does not know the rules the journal
  names.
* **A run under the rules of 0.2: `--rules r2r-audit-rules/3`** on `audit-serve` and on `audit-stream start`
  (`AuditState::set_rules_version` in the library). Such a journal is written, replayed and verified as 0.2 did, by the tools
  of 0.2 too. What this mode promises: the format of the journal, and the reading, the replay and the verification of a
  finished journal, are those of 0.2.5 and `yuce-verify` 0.2.1. What it does not promise: that the program of 0.2.5 can take
  over a run that is not finished while a source put again with other bytes is still unread; the server of 0.2.5 counts that
  reading as done. A new write of a document takes a name of at most 512 bytes under both rules; a journal of the rules 3 that
  already holds a longer name is replayed as it was written.
* **The reason of a withdrawal.** Under the rules 4 a withdrawal may name the document that is its reason
  (`reason_source_id`, a document of the journal). `sbgk audit-stream withdraw` requires it. The owner's tools `audit_revoke`
  and `audit_withdraw_text` take it as recommended and not required, so the tools of 0.2 go on working on a new journal. The
  Python client does not send it.
* **One submission rests on at most 256 documents.** The scope of a submission names the documents its lines quote and the
  documents under every earlier record they rest on, and a scope names at most 256. A journal holds any number of sources; a
  claim whose grounds, through the claims it rests on, reach more than 256 documents is refused. See
  [LIMITATIONS.md](LIMITATIONS.md).
* **Not in this release.** `sbgk mcp` (one agent on a folder) and the Python client start no run without a document.
  `audit-serve --empty-start` needs `--reading-only`: a run that makes its summaries in the journal would be asked for them
  before any source came, and the start says so. A formula of support other than AND, a recomputation of the cascade by the
  verifier, binary sources and a run that takes new sources beside a version map are not in 0.3.0.
* **Library.** A commit on a closed run is refused by the library too (the server refused it before). The refusal of a journal
  that names unknown rules now names both rules this kernel replays.

For a journal of the rules 3 no root, frame or journal format changes. `audit-verify` and the reads answer 22 clean-room
journals and 52 archived ones byte for byte as 0.2.5 did, but for the message of the one journal that names unknown rules; the
reading tools give 60,566 answers on journals of 0.2 and their cut copies byte for byte as 0.2.5 did; and a scripted server run
of 1,378 calls under `--rules r2r-audit-rules/3` writes the journal 0.2.5 wrote, byte for byte. No speed or memory was
measured for this release: the numbers of the Size section of LIMITATIONS are of 0.2.5.

## 0.2.5 (2026-11-26)

* **Withdrawals, reopening and verifying no longer grow with the whole run.** What stayed linear in the size of the run after
  0.2.4 now works from indices kept beside the state and outside its roots: which records a document's quotes and a piece of
  evidence hold, which records rest on a record, and whether a reference is visible from the records it rests on. The support
  of each record after a submit or a withdrawal is updated for the records that changed and those resting on them. A copy of
  the state shares the engine's entries, its log and its indices instead of copying them, the journal is parsed one frame at
  a time, and the status summary is counted without a row per record. On the same grid (50,000 records over 100 MB, a quiet
  machine) a withdrawal with the list of what fell takes 14 ms, reopening 3.9 s, `audit-verify` 4.2 s and taking the records
  in 69 s, with a peak working set of 325 MB; at 100,000 records the peak is 523 MB.
* **The server hands out the tasks of a long run without copies.** A task reads the records shared, names a shown record by its
  short id, cuts a document into sections once per version, and judges a possible twin once per report; a short `@id` is
  found by an index.
* **Rust API: `Wal.bytes` is no longer a public field.** The engine's log is kept in shared pieces, so a copy of the state no
  longer copies it. Use `wal.len()` for its length (was `wal.bytes.len()`) and `wal.bytes()` for the whole log, which puts it
  together on each call. The journal and its bytes do not change.
* `benchmarks/run_limits.py` checks a 0.2 journal against the roots the server holds after its close (it compared the replay
  with the terminal receipt, taken before the seal and the close entry a 0.2 run writes), and requires both roots.

No root, frame, journal format or tool answer changes. Every published journal verifies with the same roots, `audit-verify`
answers 22 clean-room journals and 129 archived ones byte for byte as 0.2.3 did, and 64 random histories give the same
journal bytes and answers.

## 0.2.4 (2026-11-26)

* **A long journal stays fast.** A staged command copied the whole state, and a record was looked up by a pass over every
  record. On a journal of 50,000 records over 100 MB of sources, 0.2.3 took 17.9 s for a withdrawal with the list of what fell,
  about 3 minutes to reopen the journal and 35 minutes to take the records in. The state is now copied on write: a command
  copies the parts it changes and shares the rest with the state before it, which stays as it was until the command is in the
  journal. Records are looked up by index. The same grid with the same inputs and events (one frame per document, `sync_data`
  at each frame, a quiet machine) now gives 34 ms for a withdrawal with the list, 5.3 s to reopen, 5.1 s for `audit-verify` and
  289 s to take the 50,000 records in. Every published journal verifies with the same roots, and `audit-verify` answers 22
  clean-room journals and 129 archived ones byte for byte as 0.2.3 did.
* **Tests of the copied state.** Readers of the reading tools during a stream of writes and withdrawals see whole states, and
  the roots only move forward. A frame cut in the middle of its write is a torn tail of exactly the cut bytes, over the state of
  the frames before it, and the run resumes there. A crash after the journal is synced and before the answer reopens at the
  roots the state held, and the retry is answered from its receipt.

## 0.2.3 (2026-11-20)

* **The independent verifier checks levels J2 and J3** (`verifier/yuce-verify`, delivery 2, `SPEC_INDEPENDENT_VERIFIER/6`). J2:
  the genesis record, the body of every frame with its request hash, and the batches. J3, given the source documents (`--docs`):
  every quote the kernel accepted occurs, byte for byte and once, in its document, and the record ids and the records tree of
  every frame are those the journal names. `verifier/inputs` holds 22 journals with their documents and expected results, one of
  them recorded by 0.2.3; `crates/sbgk-cli/tests/verify_inputs.rs` checks that `sbgk audit-verify` answers each as expected. What
  a PASS does not establish is in `verifier/README.md`.
* **A reading-only shard.** `sbgk audit-serve --reading-only` runs a shard that reads and records, and whose summaries are made
  outside its journal, for a run split into one journal per agent or per document. No SUMMARIZE task is issued; the run is
  complete, and can be closed, once no work is open and no lease is out; its questions still steer the reading. Its terminal
  receipt says so with `summaries: {"in_journal": false}` and gives no outcome for a question: neither `unknown` nor
  `not_answered`, which would say something false about the sources or the agents. Before, such a shard could be closed only by
  handing in empty or broken summaries, which wrote exactly that into the journal. The run pins the setting (`reading_only: true`)
  when it is on, and is not resumed the other way; a run without it is as before, its settings and its journal included.
* **Four eyes when a link is judged, held by the kernel.** A verdict on a link was handed out only to an agent that wrote neither
  end, but the kernel accepted one from an author of an end. In a run started by this version it refuses it: a run pins
  `four_eyes: true` in the settings it starts with, and while it does, a `set_link_status` that accepts or rejects a link is
  refused when its subject wrote either end. The owner may still decide such a link with the owner's tool, `audit_link_status`
  with `arbitration: true`, and the journal marks the decision as an arbitration. The kernel does not know who holds which role:
  the server gives that tool to the owner's subject alone, so the mark records the owner's decision as the server authenticated
  its caller, and is no signature of the owner. The settings of a run that pins the rule cannot drop it later. A run started
  before 0.2.3 pins no `four_eyes`: it is replayed and resumed under the rule it had, also when its start was cut off before its
  settings checkpoint, and the journals of the published runs verify with the same roots. The hand-out filter stays.
* **A run pins whether its units are tasks, on or off.** `--unit-is-task` stays off by default; a run now pins `unit_is_task:
  true` or `false` in the settings it starts with, so its journal says which way it ran. A journal before 0.2.3 pinned the switch
  only when on: one without it reads as off, goes on as a reading run and is not resumed as a plan run. The switch is for plans,
  where an answer that leaves a unit with nothing accepted must not close it; in a reading run it would turn an honest "nothing
  here" into retries, and the section into one left unresolved.
* **The directives name the documents neutrally, and a run can name them itself.** The directives began "You are one agent of an
  audit swarm over a corpus of engineering reports", whatever the documents were. They now say "over the provided source
  documents", and `sbgk audit-serve --corpus-description <words>` gives the words a run's documents are named by (one line, at
  most 200 bytes). The words given are pinned with the run: it goes on only with the same words. A run on an opaque corpus keeps
  "a source document corpus". To repeat a run measured before 0.2.3 word for word, give it `--corpus-description "a corpus of
  engineering reports"`.
* **A run pins the bound of its loss rereads.** `--auto-rereads` (20 unless given) is written into the settings a run pins at its
  start (`auto_reread_limit`), and a run is not resumed under another bound. A journal started before 0.2.3 pins none and goes on
  under any bound, as before, by its settings checkpoint and by the settings hash of its genesis alike.
* **A reading given up is no reading in the coverage table.** A section whose first reading was given up with nothing recorded was
  counted as read: closed by an answer abandoned after refused ones, or closed unresolved, or out of attempts, and no loss reread
  of it stored a record either. Its units came out `left_by_budget`, or `empty` under a pack of the gap pass, and `complete` could
  say every read unit was covered. They now have their own status, `reading_given_up`, unless a quote stands on them (`quoted`) or
  withdrawn text touches them (`withdrawn`); the row still names a pack that spans them. `units_read` leaves them out, the totals
  name them as `units_reading_given_up`, and the coverage is not complete while there are any. The report of the gap pass counts
  the same. A reading or a reread that stored a record counts as reading its section, as before. On two recorded runs where an
  offline check found such sections, 29 units (one section) and 57 units (two sections, both of one report) change from
  `left_by_budget` to `reading_given_up`; every other row is the same. A run with no such section gets the same table and the same
  report as before, byte for byte; in a run with one, the report a server writes into its end attestation (`--unattested-at-end`
  with a gap pass) carries the new count. The packs the pass hands out, the rules and the journal format do not change. The index
  is `yuce-index/3`: an index of `yuce-index/2` counted those units as read, and is built again with `--rebuild`. YuCe Live and
  `sbgk audit-watch` show them as a cell of their own, "reading given up".
* **YuCe Live: a recorded run, played back frame by frame as one page** (`examples/live-journal/`). `make_page.py --wal run.wal
  --out page.html` turns a journal into one offline HTML page: what the kernel accepted, what each claim rests on, what fell when
  a text was withdrawn and why, the coverage of the documents, and the seals, with a slider and a play button. The states come
  from the kernel: the records and their standing periods from `sbgk audit-prov`, coverage from `sbgk audit-read coverage`. The
  generator compares its reading of the periods with `sbgk audit-prov --upto N+1` at every frame of a short journal, and at every
  seal and every frame where a record stopped standing in a long one; `check_states.mjs` runs the page's own script on the
  kernel's states, at every frame of the demo in CI. A journal that does not verify gets no page. A long journal opens on what
  stopped standing and on the answers. The page makes no network requests. `demo.py` records a run of three scripted readers and
  an owner, with no model, and makes its page. The kernel, its rules and the journal format do not change.
* **`sbgk audit-watch`: the YuCe Live page of a journal while it is written** (also `yuce watch`). `sbgk audit-watch --wal
  run.wal` serves the page on this computer and follows the journal for as long as the command runs: the page stays on the latest
  frame, draws each new frame as it is written, and says when it is behind, when a long journal is being caught up with, when no
  writer holds the journal, when the run was closed and when a frame does not pass the checks. The command reads the journal and
  nothing else: no token, no call to the server that writes it. It replays the journal from its start once and then reads only
  the frames written since, up to the last complete frame; every frame gets the checks `sbgk audit-verify` gives it, and a frame
  that does not pass stops the reading at the frames before it. The states are the ones `sbgk audit-prov` gives, built by the
  same code. The server listens on a loopback address only, answers GET only, and writes nothing. In the kernel the replay of a
  journal and the provenance export now go a frame at a time (`audit::follow`, `prov::Tracker`), so a whole read and a followed
  one are the same steps; the rules, the journal format and what the reading commands print do not change.
  `examples/live-journal/watch_demo.py` follows a scripted run with no model and compares the watched page with the journal and
  with the recorded page of the same frames, in CI; `cargo run --release -p sbgk-core --example follow_check -- run.wal` compares
  a journal read whole and in steps at every frame.
* **A third corpus: RFC 4627 and RFC 7159, the JSON specification** (`benchmarks/corpora/json-rfc-4627-7159/`), byte for byte from
  the RFC Editor, with a reference fixed before any run: four sentences a later edition changed, each withdrawn in one step of
  the plan, and one control no edition changed. `benchmarks/PREREGISTRATION_JSON_RFC.md` fixes the run and what it measures
  before it runs. Its manifest names `OrganeticSphere/yuce` and the commit of it that holds the two files, with their paths from the
  repository's root, as the A2A corpus does. `benchmarks/test_json_rfc_corpus.py` checks the bytes, the manifest and, in a clone
  of this repository, that the commit holds both files, the document order, every sentence at its offset, how the kernel cuts the
  files into reading sections, and the plan.
* **The JSON RFC run** (BENCHMARKS.md): one run of the kernel's side on the third corpus, three readers, as the preregistration
  fixed it. After each of the four withdrawals no claim on the withdrawn sentence stays grounded, the control stands, and the
  journal verifies; no answer rested on a withdrawn sentence, so no question was sent back. Graded blind: 9 of 10 statements
  correct, no stale-current error, and 8 of 8 planted lines found. The run and its grading are release assets of v0.2.2, and
  `scripts/verify_published_runs.py` checks its journal.
* **The runner's summary keeps every withdrawal step of its plan.** `summary.json` of `benchmarks/run_pilot_ac.py` listed phases 1
  to 4 only, so a plan of four steps lost its last phase there (`arm_c.json`, the measures and the blind answers kept it).
* **A fourth corpus: three papers on bacteria under flow** (`benchmarks/corpora/bacteria-under-flow/`), excerpts of CC BY 4.0
  papers of 2017, 2019 and 2024 with their attribution, for withdrawals and for claims that join papers. Its reference was fixed
  before any run and is published after it; `benchmarks/PREREGISTRATION_CROSS_BIO.md` names it and its two addenda by SHA-256 and
  fixes the run, what it measures and what would count against the kernel. Its manifest names `OrganeticSphere/yuce` and the
  commit of it that holds the three files, as the RFC corpus does. `benchmarks/test_cross_bio_corpus.py` checks the bytes and
  headers, the manifest and, in a clone of this repository, that the commit holds the files, the document order, both withdrawn
  passages inside one reading section, the questions and the plan.
* **A corpus can bring its own research questions.** `benchmarks/run_pilot_ac.py --questions <file>` takes a JSON list of
  questions with their topics (default: RQ1 and RQ2, as before), checks it before any work, gives it to the kernel and records it
  in the run's snapshot. `benchmarks/test_questions_option.py` checks the file and a stub run that answers each question.
* **`audit_leases`: the owner reads the tasks out now.** A read-only tool of the owner on a running `sbgk audit-serve`: of each
  open lease its task id, the kind and the key of its work, the agent that holds it and the milliseconds left; never the text of a
  task. It takes no step of the run and writes no frame, like the other reading tools, and it is refused to every other role.
  `Client.leases()` in the Python client. The rules and the journal format do not change.
* **A notice of a name only withdrawn text held** (`--withdrawn-anchor`, off by default). After a withdrawal, a standing claim
  whose words name a token that the withdrawn bytes held, and none of its own quotes, gets a notice: in its record
  (`audit_record`, field `withdrawn_anchor`), in the report of what fell, and in the prompt a summary is given. Nothing falls,
  is refused or is reopened by it; the journal and the rules do not change. A token is withdrawn when an occurrence of it in a
  document's whole text overlaps the withdrawn bytes and no text outside them, in any document, holds it. What a token is, an
  extractor says (`quality::withdrawn_anchor::Extractor`);
  the kernel's reads the structural anchors S0 already compares: hashes, versions, `#`numbers, error codes and file paths.
  `sbgk audit-read withdrawn-anchor --wal <run.wal>` lists them over any journal. On the seventeen recorded journals, each of
  which withdrew text, it finds none: S0 already refuses a claim that names an anchor its quotes lack, so the notice speaks for
  claims recorded without S0 and for extractors plugged in.
* **A kernel notice once per answer in the blind answers.** `answers_blind.md` wrote each claim with the notices of the records it
  rests on, so one notice came back 18 times in one answer of the fourth corpus's run. The notices of an answer are listed once
  at its head, and each claim keeps its own words with the short ids of its notices.
* **`run_pilot_ac.py --withdraw-preview`.** Before each planned withdrawal the owner asks `audit_withdraw_preview`, which writes
  nothing, and the run keeps its answer in `arm_c.json` (`withdraw_preview`): what the withdrawal would make fall, beside what it
  then made fall. Off by default.
* **The runner knows the usage-policy refusal.** Claude Code reports a refusal of the provider's safeguards in a second wording
  ("… can't help with this … /legal/aup"). The runner read it as any other failure and stopped a live run of the fourth corpus;
  it now closes that one task as refused, as it did for "safeguards flagged", and the run goes on.
* **Retraction plans in the runner: a whole report, several sentences in one phase, and a message for arm A.** A step of
  `--withdrawal-plan` may now withdraw every byte of one report (`"whole": true`) or every one of its candidates, each in its own
  report, in the same phase (`"all": true`); a step of candidates still withdraws one of them. Step names are unique, and a
  sentence of an all step occurs once in its report, since the kernel closes every occurrence of a withdrawn text. Arm C withdraws
  each text with its own `audit_withdraw_text` call, so its own frame of the journal, and records its byte span. With
  `--withdraw-preview` every text of a step is previewed before the step's first withdrawal: the previews describe the state at
  the start of the step and are compared with what the whole step made fall (the phase's `fell` and `previewed`). Any step may
  carry a `"message"`: arm A's answer is then told the messages of the steps so far in place of the withdrawn text, is asked
  which conclusions of its previous answer they affect, and those lines are recorded beside its answer (`affected`); a step
  without one is told as before. A plan with messages needs `--arm-a-no-withdrawn-check`, which keeps arm A's quotes that
  overlap withdrawn text (their bytes are still checked) and is recorded in `summary.json`: arm A is not told the withdrawn text,
  and refusing its quotes of that text would make what it still rests on 0 by construction. Messages go with arm A's direct
  answer only; the notes arm and `--arm-a-answer map-reduce` refuse them before any work. A refusal of the model's safeguards in
  arm A now closes that section or that answer, and the arm goes on to the next; a declined update leaves the answer it updated
  for the next step. `revision_outcomes.py` counts a step of several texts as one phase. `benchmarks/test_withdraw_steps.py`
  checks it on the stub team and the kernel, a whole report with CRLF line ends and a BOM too.
* **`--model fable`: Claude Fable 5.2 in the runner** (`claude-fable-5-2`, through Claude Code like the other Claude aliases;
  also for `--team`, `--team-models` and `--circles-refiner`). A call may last 1200 s by default; the brake reserves at $8 / $40
  per million tokens, and fable has no default `--budget-usd`.

## 0.2.2 (2026-11-15)

* **`yuce mcp`: one agent on its own folder from one line of an MCP client's configuration.** Before, one agent needed three steps:
  start `audit-serve --profile solo`, read a token from the subjects file, and add a bridge entry with that token.
  `yuce mcp --docs <folder> --ask <question>` is one MCP server over stdio that the client starts itself. It starts or resumes the
  run `audit-serve --profile solo` would, with the journal in `<folder>/.yuce/run.wal`. It keeps the run's two tokens to itself
  and answers as both subjects: the reading agent's four tools, and the owner's reading tools (`--owner-tools all` opens the rest,
  `none` closes them). The kernel's rules, the journal and every answer are those of `audit-serve`; `audit-serve` is unchanged.
  The question's topic words come from its words of four letters or more. A question written without spaces between words, in
  Chinese or Japanese, gives none, and the start asks for `--about`.
* **A long tool answer comes in parts in `yuce mcp`,** for MCP clients that cap the size of one tool result. An answer longer
  than `--max-result-chars` (default 16,000 characters) comes in parts: the first names a handle, the number of parts and the
  task's id, and `audit_more` gives the others.
* **A preview of a withdrawal: what would fall, without writing it.** `audit_withdraw_preview` takes the arguments of
  `audit_revoke` (`record`) or of `audit_withdraw_text` (`doc_id`, `exact_quote`) and answers with the report `audit_fallen`
  would give from the point before the withdrawal, as if it had been written now: the records that would fall, the quotes that
  would go, and the questions to answer again. Nothing is written to the journal. The withdrawal is staged the way a real one is
  staged before it is written, so a refusal is the withdrawal's own. A command written after the preview can change what the
  withdrawal does. The tool is the owner's, it is open in `yuce mcp` with the reading tools, and the Python client has
  `preview_withdrawal`. The kernel's rules and the journal format do not change.
* **The reading tools of the server write nothing.** Before, every call of `audit-serve` ended by writing what the dispatcher keeps
  pending, for example an agent's failure found while its long poll waits, so a reading tool could add an entry to the journal.
  Now `audit_record`, `audit_links`, `audit_dependents`, `audit_active_claims`, `audit_diff`, `audit_fallen`, `audit_coverage`,
  `audit_withdraw_preview` and `audit_status` with `telemetry` write nothing; what is pending is written by the next call that
  coordinates or writes. `audit_status` without `telemetry` moves the run on as before, so it can write the server's own entries:
  a circle's step, the attestation at the end, an agent's failure. Its tool description now says so.
* **Provenance export: the journal as W3C PROV-O.** `sbgk audit-prov --wal run.wal [--out file] [--upto n]` writes one JSON-LD file
  that any RDF tool reads, rebuilt from the journal at any time:
  * who wrote each record, in which frame, and what it rests on;
  * on which bytes of which document version an observation stands (`prov:wasQuotedFrom`), every version a batch puts being a
    version of its own;
  * each period in which a record stood, and the frame that ended it: a withdrawal, a new version of the document, or grounds
    that stopped standing.

  The same journal always gives the same bytes, and the file names the SHA-256 of its content, the last frame and the last seal.
  A journal with a torn tail is refused, and so is an output path that names the journal. `rdflib` reads the sample in
  `examples/prov-export` in CI. The kernel's rules and the journal format do not change.
* **NOTICE and the README name the product names.** YuCe and Organetic Sphere are product names and trademarks of Aset Uisin;
  the license is Apache-2.0 as before, and its Section 6 already covers the names.

## 0.2.1 (2026-11-14)

* **Signatures are checked strictly, and a weak verifier key is refused.** A checkpoint's signature is now checked with Ed25519's
  strict check, and a verifier key of small order is refused when it is read (`audit-verify --checkpoint`, `--trusted-keys`,
  quittances). Under the check used before, a "signature" made for such a key verified any text, so whoever named the key could
  deny every signature it held. Keys made by `sbgk keygen` are never weak; no signature written so far changes.
* **Signed checkpoints hold to the reference implementation of their format.** `scripts/signed_note_vectors` writes vectors with
  the code of the authors of C2SP signed-note (golang.org/x/mod/sumdb/note) and its RFC 6962 tree (golang.org/x/mod/sumdb/tlog):
  keys, signed notes, notes opened with known keys and tree roots, 100 cases and more; the kernel's tests hold to them, and Go is
  needed only to write the file again. Where the kernel was more lenient it now reads a note as the reference does: a malformed
  signature line, or more than 100, refuses the note; the first signature line of a known key decides; a known key whose signature
  does not verify refuses the whole note; a key id may be written in upper case; a key text may end with its line end and nothing
  else. The same key known twice (from the trusted keys and from the checker) is one key, and two different keys known under one
  name and id are an ambiguous list: a note signed under them is refused. The kernel stays stricter on purpose in three places, each named in the test: a weak key, a control character in a key
  name, and base64 that sets the unused bits of its padding.
* **`audit_seal`: the owner seals the journal when he asks,** for example before a withdrawal, between the seals the server writes by
  itself, so that a quittance can show what stood at that point after it fell. A server with a signing key signs it; a seal right
  after another is not written again (`ALREADY_SEALED`). It is the seal the kernel already writes, a frame replay accepts at any point:
  no rule changes. The Python client has `seal()`. In 0.2.0 no seal fell between an answer and a withdrawal made right after it.
* **The library writes no seal right after another,** as its documentation said: `State::seal` answers `already` with the seal
  that is the last frame, and closing a run right after a seal writes the close only. In 0.2.0 a run closed right after a seal
  of the server could get a second seal of the same frames; none of the four runs of release 0.2.0 has one. Replay takes a seal at
  any frame, as before.
* **`verifier/`: the specification names the vectors file as published,** 12,779 bytes, and a test checks its size and SHA-256.
  The numbers were those of the file before its two notes were put into English; every vector is the same. The README says that a
  journal of 0.1 is checked by the kernel, not by `yuce-verify`.
* **`scripts/verify_published_runs.py` checks the runs of 0.2 too.** A journal of 0.2 goes on past its last receipt, as the
  server seals and closes the run after the last stage: it is checked against each receipt as a prefix, and then whole. The
  four kernel runs of release v0.2.0 are in its list.
* **`audit-proof` and `audit-sign` never write over what they read.** `audit-proof` refuses an output path that is its journal,
  the checkpoint of its seal or the verifier key beside it, in any spelling of the path; `audit-sign` refuses a checkpoint or
  verifier key path that is its journal or its signing key, before it writes anything. Both write a new file and rename it into
  place, so an output named by a second name of an input, a hard link, takes that name and leaves the input as it was. In 0.2.0
  a quittance written to the journal's path destroyed the run.
* **An answer lists each of its records once.** After a repair in several attempts, the done line of the last attempt could name
  records that the same task had stored in its earlier attempts, by their local names, while the kernel added the same records
  again by their short ids as rows the answer keeps: the answer, the done record and its grounds listed them twice (control
  run 1 of 0.2: 11 of 54 records), and the report of what fell counted the standing grounds of such an answer too high. The
  kernel now keeps each record once, in the order first named, in the done record it stores, in the answer, in a summary's
  coverage prefix and in the lists it writes after recovering an answer. It reads each name of the done line as the store reads
  it, a local name of the task first, and refuses a name the answer may not cite before the done record is stored. A row the
  kernel keeps goes into the answer under a prefix of its id that no local name takes, and a done line that would leave such a
  row out is refused before it is stored. Journals already written replay as they are.
* **A second corpus for the gap pass: the A2A specification** of v0.2.5, v0.3.0 and v1.0.1, with the changelog of v1.0.1 and the
  summary of v1 (`benchmarks/corpora/a2a-spec-v1.0.1`), its oracle of 14 facts that ended by v1.0.1 and 2 that still hold, and its
  pre-registration (`benchmarks/PREREGISTRATION_0.2.1_A2A.md`). Two runs with the pass and two without, graded blind: by the
  pre-registered rule the side with the pass did worse. The journals show a defect in the claims the kernel chose for a question
  about what changed, fixed below; the comparison does not separate the defect from the pass, and no run with a model has measured
  the fix (BENCHMARKS.md). The gap pass stays an option, off by default.
* **The A2A corpus names a commit that holds its files.** The kernel writes a source's repository, commit and path into the
  identity of each document. The manifest of `benchmarks/corpora/a2a-spec-v1.0.1` named the upstream commit of v1.0.1 with the paths
  of its folder, and that commit holds none of the five files at those paths: the three specifications share one upstream path, at
  three tags. It now names `OrganeticSphere/yuce` and the commit of it that holds the five files, with their paths from the
  repository's root; each entry still names the tag, commit and path of `a2aproject/A2A` its bytes come from, unchanged. A run of
  the corpus takes the repository's root as `--repo`, and in a clone of this repository the corpus test checks that the commit holds
  every file. The journals of the four A2A runs of 0.2.1 keep the old source as they were written.
* **A repair after a withdrawal is told what the withdrawal took.** In control run 1 of 0.2 the repair after the second withdrawal,
  of one changelog line, wrote that the whole revision it belonged to was withdrawn and its state no longer confirmed, and the answer
  lost a conclusion a standing page still supported (BENCHMARKS.md). The repair of an answer some of whose rows still stand now says
  that a withdrawal takes away only the quoted bytes it names, not their document, its revision or what other quotes say; that every
  quote shown stands; that the withdrawal alone is no ground to write that the document, its revision or the change it reported was
  withdrawn, reverted or refuted, which only a quote shown may state; and that a point the records shown no longer establish gets no
  claim and is named in the done text as a gap in the records. A question whose every answer row fell is answered anew, as before,
  and that task shows no withdrawn text. The kernel still checks form, not meaning: the task says it, and no run with a model has
  measured it. The text of a task is not in the journal: no rule changes, and journals replay as before.
* **A question about what changed takes the claims that say something was removed or renamed.** For such a question the kernel
  took a claim of stance `reported` only by words such as "replaced", "superseded" or "no longer". On the A2A corpus the readers of
  the changelog wrote "was removed" and "was renamed" under that stance, and in two of four runs one claim on the changelog
  reached the window of that question, against 14 and 8 in the other two (BENCHMARKS.md, the gap pass on a second corpus).
  "removed" and "renamed" now count too, as words of their own (not inside an identifier such as `RenamedOptions`) and where
  their sentence does not negate them: in the claim's text, or, when the text does not use the word, in its subject, predicate and
  object read as one sentence; a claim's terms do not count for them. Replayed from the journals without a model, through the
  kernel's own prompt, the window of the run with 1 takes 11, and that of the run with 8 takes 11. "deprecated" does not count:
  on the first control run of 0.2 it made about 50 more claims eligible, most of them restating two deprecations. The window keeps
  its size, so what it takes can put other claims out at its edge: on the first control run of 0.2, 2 of its claims go out and 3
  come in, and the second's does not change. The change was measured by replay only, not by a run with a model. No rule of the
  journal changes, and journals replay as before.
* **`verifier/`: `yuce-verify`, an independent verifier of 0.2 journals,** a standalone implementation in TypeScript from the open
  specification of the format, sharing no code and no dependencies with the kernel. It checks levels J0 and J1 under Node.js and in
  a browser; the folder holds the specification in English, its control vectors and its test journals. The verifier passed both
  control runs of 0.2.
* **The journal of a running server is read by other processes, on Windows too.** The server locked the whole file, and on Windows
  that lock stops every read through another handle: `audit-verify`, `audit-read`, `audit-index` and `audit-proof` failed beside a
  live server (os error 33). On Windows the server now holds its journal by opening it shared for reading only and takes no lock;
  elsewhere the advisory lock stays. One writer still, on every system: a second server is refused, and so is a server of 0.2.0 or
  earlier beside one of this version, in either order. A reading command reads up to the last complete entry of that moment and
  says so (`live`, with `frames_read`): an entry in flight is no torn tail, while the end of a stopped journal that is no complete
  entry is `TORN_TAIL` as before. Beside a server of 0.2.0 or earlier, whose lock still stops reading on Windows, a reading command
  says so in words (exit 2). A quittance and the rows of an index are each built from one read of the journal. The format of the
  journal, the rules of the kernel and the replay are unchanged.
* **A coverage table, drawn from the journal: what each unit of the documents came to.** The gap pass reported totals only.
  `sbgk audit-read coverage --wal <run.wal> [--doc-id <id>] [--unit-status <status>]`, and `audit_coverage` of the live server for
  the owner, give a row for every structural unit of every document (a list item, a paragraph, a table row, by its bytes) with what
  it came to: `quoted`, and by which records; `empty`, answered so by a pack of the gap pass, which the row names;
  `left_by_budget`; `pack_failed`, `second_reading_failed` or `second_reading_pending`; `withdrawn`, under withdrawn text; or
  `unread`. Every pack of the pass has a row too: what it recorded, who answered, or why it was given up. The totals of the pass
  are counts of these rows: on the runs of 0.2.0 the table gives, number for number, the report a server recovered on the same
  journal gives. Nothing is stored for the table and no rule of the kernel reads it: it comes from the settings the run pinned,
  the completion of its tasks, its quotes and its withdrawals. A run without a gap pass has the units and no packs; a journal that
  pins no section size, or one of 0.1, gives no table and says why. With a filter the rows are filtered; the totals and the counts by
  status stay those of the whole run.
* **The coverage of the gap pass is complete only when no second reading is owed.** The report of the pass, and now the table,
  said "every read unit is quoted or answered empty" while a second reader still owed its answer: `complete` counted the units the
  budget left and those whose pack or second reading ran out, not those whose second reading was still to come. Both now count
  them too and name them, `gap_units_second_reading_pending`. A finished run is as before: none of the runs of 0.2.0 owed one.
* **The index is `yuce-index/2`.** Two more tables, `coverage_units` and `coverage_packs`, hold the coverage for SQL. Like `status`
  they are the state at the last frame indexed and are written again at every update, and `index_hash` covers them. An index of
  `yuce-index/1` is neither brought up to date nor compared with its journal: `sbgk audit-index --rebuild` builds it again.

## 0.2.0 (2026-11-12)

A journal of sealed frames, signed checkpoints, quittances for one record, a report of what fell after a withdrawal, an index beside
the journal and a gap pass. Both control runs of this tree were graded blind before the tag (`BENCHMARKS.md`).

A new run writes the 0.2 journal; `audit-verify` checks journals of both formats, and the published journals of 0.1 verify as before.
The server no longer resumes a 0.1 journal: finish it with a 0.1 release.

* **Frames of `sbgk-session-log/3`.** A frame is a header and a body: the header names the body by its hash and the records the frame
  accepted by the root of their tree, and the frame hash covers the header. One record with all its grounds is one leaf of that tree.
* **The state root `r2r-state-root/2` grows with what changed, not with the run.** Every value of the state is a leaf in one of
  thirteen named sections, each spread over 256 buckets; a command rehashes the leaves it changed, their buckets and their sections.
  Whether a record still stands is not a leaf: it is the status projection's. The withdrawn text is, by its hash.
* **The genesis names its rules and the run:** the version of the rules, the formats of the root and of the seal, the questions of the
  run, the hash of its settings, and an object of the operator's (at most 4 KB) that the kernel never reads. A field it does not
  know is refused. A resumed run takes its questions from the genesis and must have the same settings.
* **`audit_close` is an entry of the journal:** a server started on a closed run's journal finds it closed.
* **Seals.** The server writes a seal every 256 frames, at each phase of a circle and before it closes the run: the number of frames
  before it, their RFC 6962 tree, the roots of the state and the hashes of the status and dependency projections. Signatures come
  later, without a change of this format. A seal and a close are frames of their own, never operations of a batch; the ids `seal-<n>`
  and `audit-close` of the kernel are theirs alone. A seal that fails does not undo the command it follows: the next command writes
  it, after a restart too.
* **The status projection names the direct grounds that fell:** a done that rests on a claim on a withdrawn quote names the claim;
  the first cause is found by following the chain down to the withdrawn quote.
* **A repair after a withdrawal shows the live support of what fell first.** The window of an `INCREMENTAL REPAIR` was chosen by the
  question alone, and the standing quotes of another page that still carried a fallen conclusion could all be left out of it: in a
  control run of this candidate the repair then dropped a conclusion that still stood. Now the standing claims most like what the
  fallen answer rows lost, by words (a row's text and the quotes of it that are gone; the retrieval of `LATER ON THE SAME WORDS`),
  take up to 12 places of that window, at most 4 per fallen row, each with all it rests on and none on withdrawn text. A claim on
  nothing but the quotes still standing under a fallen row takes no place: the task names those quotes with the row. The rest of
  the window is chosen by the question as before, in the same budget. The task names these claims (`LIVE SUPPORT`) and may rest
  what fell on their quotes, a row with no quote left included. Repair tasks change; the window an answer was given stays in its
  frame (`allowed_records`), so recorded journals replay as before.
* **The gap pass (`--gap-pass <packs>`, `--gap-units 4..8`, `--gap-profile <file>`), off by default.** After the first readings, the
  units of the read sections (a list item, a paragraph, a table row) that no standing quote covers go out in packs as narrow tasks
  (`TG`): record what a unit states with an exact quote, or answer empty. The section heading and a nested item's parent are shown
  as context that cannot be quoted. Tiers from the profile set the order; a tier closes after three empty packs in a row. A second
  reader, never the first, checks the units a pack of a named tier left unquoted. The reading is not done while the pass runs,
  the coverage report says what each read unit came to, and the settings are pinned with the run.
* **A section cut from the middle of a document comes with its context:** the first reading's task shows the nearest heading above
  the section and the header row of the table it begins inside (a line of three or more ` | ` cells in plain text), marked as never
  to be quoted. The gap pass shows the same. Reading tasks change, so new runs differ from the published ones.
* **A `#` line or a table row inside a fenced code block is code:** it starts no section of the first reading and is shown as no
  heading or table header. The sections of a Markdown document with such blocks change.
* **Reading tools over the two projections,** live for the owner and over a recorded journal with `sbgk audit-read <tool> --wal`,
  which checks the journal first as `audit-verify` does and answers as the live server does for the same state:
  * `status` (the `projections` block of `audit_status`): records by kind, standing, fallen (a ground of theirs went) and otherwise
    not standing, withdrawn texts by hash, gone quotes, seals and the projection hashes;
  * `dependents` (`audit_dependents`): every record resting on a record or on the quotes of a document, by depth;
  * `active-claims` (`audit_active_claims`): the claims that stand, those of equal text in one row with the documents under them;
  * `diff` (`audit_diff`): what changed between two points of the journal (a point is a number of frames, as a seal's `log_size`);
  * `record` (`audit_record`): now with its row of the status projection, how many records rest on it and its first causes;
  * `fallen` (`audit_fallen`): what fell and on what it stood. Each fallen claim, relation or answer names the grounds that fell,
    the gone quotes with their bytes and why they went, as the command that took them recorded it then (`withdrawn`, with the
    withdrawn text's hash and the bytes that overlapped; `revoked`; `version_replaced`), the quotes under it that stand, with their
    text, twins on other sources found by comparing words, and what to reread. The text of a fallen row, of a gone quote and of a
    twin is never in it, nor the bytes of a gone quote inside a wider one that stands (a journal of the first rule). A withdrawal's
    answer names the point before it (`since`) and how many records fell.
* **A frame of a 0.2 journal nests at most 64 levels of JSON,** its outer object counting one: a command whose frame would be
  deeper is refused before it is written, and a journal with such a frame is refused on replay. Real journals nest at most 11.
  The writer holds every frame to the limits of the format, the genesis included: a run whose genesis would break them (a deep
  or fractional `operator_meta`) is refused before any journal is written.
* **Signed checkpoints (C2SP `signed-note` and `tlog-checkpoint`, Ed25519).** The journal does not change: a checkpoint is a file
  beside it whose three lines name the run (`yuce/<run_id>`), a number of frames and the RFC 6962 root over them, up to and with a
  seal frame, so the signed root also covers the seal's state roots and projection hashes. `sbgk keygen --name --out` writes a
  signing key to a file and prints its verifier key; `audit-serve --signing-key <file>` signs every new seal into
  `<run.wal>.checkpoints/`; `audit-sign` signs the seals of a recorded journal; `audit-verify --checkpoint <file>` checks one with
  the journal: `signature valid, key pinned` under `--trusted-keys` (a file of verifier keys with role and dates), `key not
  pinned` under the key beside it or `--key`, refused for a revoked key unless `--anchored-at` names a day before the revocation,
  and refused when it names no prefix of this journal ending with a seal. The cryptography is `ed25519-dalek`'s.
  An anchored day is a day of the calendar or the check refuses; the days a key is valid hold for a revoked key too; a note
  with a control character other than the line end is refused whole. A server that could not write a seal's checkpoint says so
  in `audit_status` and in the reply of `audit_close` (`signing`) and on stderr; the seal stands, `audit-sign` writes it later.
* **Quittances (`yuce-proof/1`).** `sbgk audit-proof --wal <run.wal> --record <id>` (the whole id, or the `@` short form the
  reading tools show) cuts one file that shows a record with every record it rests on, down to its quotes, under the signed
  checkpoint of a seal; `sbgk audit-proof-verify --proof <file>` checks it alone, without the journal and without a model, with
  the key statuses of a checkpoint and `--expect-seal` for an anchored seal. `--self-contained` adds the bytes of every quote with
  its document version's chunk list, `--with-status` the status projection of the seal. A quittance proves that the records were
  written before the seal (and with the projection, that they stood at it), not that they stand now. It is cut only of records
  that stand at the seal, carries no hypothesis of a model, and a self-contained one hands out no chunk that holds withdrawn text.
* **The index beside a journal (`sbgk audit-index`).** A SQLite database any tool reads (`<run.wal>.index.sqlite`): frames,
  records with their frame and leaf hash, grounds, quotes, seals and the status of every record. It is rebuilt from the journal at
  any time and adds the rows of new frames to an index of the frames before them; `--check` compares it with the journal row by
  row, and an index built in steps has the `index_hash` of one built at once; an index behind its journal is checked against the
  prefix it names. It is never written over its journal or over a file that is no index, and a journal that ends in a torn frame
  is refused. The truth stays in the journal. The binaries build in SQLite (public domain) through `rusqlite`.
* **A settings file (`audit-serve --settings <file>`, `yuce-settings/1`).** One JSON object of the flags of `audit-serve`: text or
  a whole number, `true` for a switch, relative paths from the file's folder. A flag of the file given again on the command line
  is refused. The settings hash in the genesis is what the same flags give by hand, and the same file resumes the run.
  `examples/settings/` holds one that runs as it is.
* **One agent on its own folder in one command.** `--profile solo` without `--subjects` writes `<run.wal>.subjects.json` with
  the tokens of one reading agent and the owner, readable by its owner only where the system has such modes, and never prints
  them; a resumed run takes the same file.
* **A question whose `about` no document holds is said, not lost in silence:** on stderr at the start and in `audit_status`
  (`about_unmatched`).
* **Task numbers are drawn under the chain head,** not the audit root, so they differ from those of a 0.1 run.
* **The terminal receipt no longer has `tasks_committed`:** it counted only the tasks since the last start of the server.

### Also since 0.1.7

* **`--profile solo` runs the measured profile with one agent:** no circles and no dynamic roles, which need a team of three.
* **A wait for a graph builder nobody runs says so.** With `--build-scope full` and no builder subject the readers finished and every
  agent was told to wait, with no reason given. The server warns at the start, and the wait names the builder and `--build-scope none`.
  Links proposed by agents and decided by the owner still need no builder.
* **`audit-verify --expect` checks the receipt's `corpus_manifest_hash` and `run_id`** where it has them. A receipt with the roots of
  the journal and another corpus named in it passed.
* **A manifest refusal names the file** and points a text file to `--docs`.
* **A repair knows a copy that names its quote without the `@`,** as the store reads such a reference.
* **`--select` refuses a stream of a Windows file** (`a.txt:notes`), which no walk of the folder would give.
* **`LIMITATIONS.md` no longer plans agents with their own profile for 0.2:** they come later, with rights per agent.
* **CI checks every published journal** of the recorded runs against the receipts of its stages, with the binary of the tree under
  test (`scripts/verify_published_runs.py`, public repository only). A rule change that a published journal does not survive fails
  there before a release does.
* **`LIMITATIONS.md` says that a withdrawal takes away support and does not erase:** the journal keeps the withdrawn text.

## 0.1.7 (2026-11-08)

A repair after a withdrawal names what fell, and the audit server takes your own text files. The blind grading of the second run of
four makers found the first: the kernel kept the conclusion, and its answer lost it in the repair.

* **`sbgk audit-serve --docs <folder>` runs on your own text files.** Contracts, policies, logs, code: any UTF-8 text, with no manifest
  and no repository. A document is named by its path inside the folder and bound by its bytes, and the same files give the same
  roots anywhere. Hidden files, service folders, links, the server's own files and their copies stay out, and the server prints what
  it took and what it left. A file that is not text stops the start, by name. `--select` names the files instead of walking the
  folder, and it stops on a link or a file of the server. The journal format does not change: `audit-verify` of 0.1.6 passes such a
  journal.
* **`audit-verify` checks the file set of a journal on supplied documents.** It computes the hash of the list again and says whether
  the documents still are the set the run started on (`sources`). `corpus_manifest_hash` was only read before.
* **Only Markdown is cut at `#` lines.** In a code or text file that line is a comment. Such a file is cut by size, at a blank line or
  a line end, for either line ending. Pinned sources are cut as before.
* **A new quote looks for closed text near itself.** Each new quote searched the whole document for every closed text. An occurrence
  that overlaps the quote lies within one length of it, so the decision and the span it reports stay the same at a fraction of the
  cost.
* **A repair after a withdrawal names what fell.** The kernel asked for a replacement of "the invalidated part" without saying which,
  under the task of a whole answer, so the model wrote the answer again: 34 lines, 23 of them copies of rows it was told to keep, and
  not the row that fell. Now the repair names each fallen row by id with the quotes under it that stand. The row's text stays out, as
  it may state what was withdrawn. A repair takes a few lines, and the report coverage of a new answer does not apply to it.
* **Copies of the kept rows stay out of a repaired answer.** The kernel leaves out a claim line that says what a kept row says on the
  same grounds, and says so (`dropped_copies`, in its reply and in the answer's checkpoint). The same words with another date or on
  another quote are another claim. The rule is the dispatcher's, not the store's: a journal that holds such copies replays as before.
* **`examples/findings-gate/` puts a security review's findings through the kernel.** A check of the shape passes all three; the
  made-up one is refused by its bytes, a lost reader does not hang the work, and a file that changes takes the findings on it
  until each is checked again.
* **`yuce --version` says `yuce`.** It printed the name of the other binary.
* **README starts with a release binary and the Python client,** shows how the owner joins through the bridge, and says what
  `VERIFIED` means without a receipt.
* **BENCHMARKS: the control run of 0.1.7,** side K run again from this tree before the tag, graded blind with T and L of run 2.
* **`LIMITATIONS.md` says that the research questions are not in the journal,** and what follows from it.

## 0.1.6 (2026-11-06)

A withdrawal closes text of a document. The blind grading of the first run on four makers found the gap: after a
withdrawal a reader went back to the page and stored the withdrawn sentence with its list number, three bytes wider, and the
answer of the kernel's side cited it.

* **A wider quote no longer brings withdrawn text back.** The kernel refused only the exact span, so any quote that contained it was
  a new record with its support. Now a new quote that overlaps the withdrawn bytes is refused with `EVIDENCE_REVOKED`, which names
  the span. The text stays closed wherever those bytes stand in the document, in any version.
* **A withdrawal takes every stored quote that overlaps it.** It reached one record: the others were found only by the benchmark's
  runner. The answer now says how many other records went with it (`also_revoked`). A quote that went with another can still be
  withdrawn itself, which closes the rest of its text.
* **`audit_withdraw_text` withdraws text nobody has quoted yet,** so a withdrawal no longer depends on a stored record. The Python
  client has it as `withdraw_text`.
* **Old journals keep their rule.** New journals record the rule in their genesis (`r2r-audit-genesis/2`). A journal of an earlier
  release replays under the rule it was written with, so the published runs verify with the same roots. An earlier binary refuses
  a new journal.
* **`LIMITATIONS.md` said too much.** "No claim stays grounded on a withdrawn quote" held for the record, not for its text. It is
  corrected, and `BENCHMARKS.md` names the one wider quote of the published runs.
* **`benchmarks/revision_outcomes.py` counts the quotes taken after a withdrawal** that still touch its text, and the runner withdraws
  the planned text itself.
* **`benchmarks/PREREGISTRATION_0.1.6.md`** fixes the repeat of the run from this tag.

## 0.1.5 (2026-11-05)

The Python client, and a fix of the runner for a team of several makers, found while preparing the run of
`benchmarks/PREREGISTRATION_0.1.5.md`. The kernel did not change: its code is that of 0.1.4.

* **A Python client of the audit server** in [clients/python](clients/python): one connection per agent, the server's tools as methods,
  standard library only. A refusal of the kernel is an ordinary answer; an exception means the call itself failed. Install it with
  `pip install organetic-yuce` and import it as `yuce`: the name `yuce` on PyPI belongs to an unrelated project. A release tag publishes it.

* **The side on Temporal starts with a Codex or an Antigravity seat.** Neither declared its longest call, which bounds a Temporal step,
  so that side stopped at its start.
* **The money brake runs beside a seat without a price per call.** With an Antigravity seat the runner refused the brake even when other
  seats were paid. It now counts the paid seats, as it already did beside a Codex seat. A team with no paid seat is refused as before.
* **`benchmarks/revision_outcomes.py` counts what it says.** A quote that partly overlaps the withdrawn text is touched, found in the page's
  bytes, and a reader's stored quotes come from the journal, apart from its other records.
* **`benchmarks/run_limits.py` fails a campaign whose journal does not verify.** It marked it complete and exited 0.
* **`benchmarks/PREREGISTRATION_0.1.5.md`** replaces the pre-registration of 0.1.4 for the run, which had not started: four readers of four
  makers, and what else changed is listed in the file.

## 0.1.4 (2026-11-05)

Answers to the outside reviews of 0.1.3: a faster check of a journal, the campaign of the limits in the open, and the runner ready
for a run from this tag. What that run will measure is fixed in `benchmarks/PREREGISTRATION_0.1.4.md`.

* **A journal replays about five times faster.** On the recorded runs of about 3,000 records, `audit-verify` went from about 11 s to
  2 s, and reopening a journal gains the same. Every entry copied the whole state, built its text again and hashed it. An entry that
  reports no failure now runs on the state itself; its outcome and roots are still computed and compared on every entry, so a journal
  that misreports one is refused as before. Roots, journal format and checks are unchanged, and old journals verify as they did. The
  whole state is still hashed at every entry, so the time grows close to the square of the length.
* **Tables of records take a key per process.** An agent writes what a record id hashes, and could otherwise search for ids that fall
  in one bucket and slow every pass. Nothing depends on the order of these tables, and they can no longer be walked.
* **The limits campaign is in the open.** `benchmarks/run_limits.py` with the example `limits` repeats section 4 of BENCHMARKS.md, and
  says how busy the machine was. The section is taken again on this code, and its memory column is now the peak of the whole process.
* **A refused start of `audit-serve` no longer writes to a journal or leaves a new one.** Every flag that needs no journal is now
  checked before the journal is opened, so a mistyped one does not cost a recovery. What is checked against the journal is only
  read: `--build-scope versions` on a run of another scope grew the journal and was then refused. A new run whose start fails
  after it was created is taken away again, so the same command can be given twice; before, only a taken port did that. One thing
  stays: opening a journal cuts a torn tail, so a start refused by a check against that journal has already cut it. It says so at
  once and keeps the bytes. A one-entry journal also resumes with `--build-scope versions` now.
* **`audit-verify --at-end`.** With `--expect`, the receipt's state must be the journal's last: a journal that went on after a
  terminal receipt is a mismatch, and so are bytes after the last complete entry. `at_end` in the report counts them too.
* **BENCHMARKS section 3 keeps the check of quotes alone.** The comparison of answers with knowledge-graph systems is out until the
  graph work of a later version: those systems have another purpose. It stays in the texts of 0.1.0 to 0.1.3.
* **The runner.** On the sides without the kernel, a closing line over its length limit is cut with a visible mark and counted, no longer
  refused: refused, it marked an answer incomplete and the page was done again after a withdrawal. A run's provenance names the tag, the
  trees of `crates` and `benchmarks`, the binary's version and the hash of every runner source, and a run refuses a binary of another
  version than its tag. `benchmarks/revision_outcomes.py` counts what a withdrawal cost and what it took with it, on every side.
* **`cone` refuses an entity no claim names** (exit 2), and a container it cannot read. It printed an empty cone and exited 0.
  With `--full-out` the entity is not checked: that output does not depend on it.

## 0.1.3 (2026-11-05)

Fixes from an outside review of 0.1.2.

* **`apply` exits 1 when a step is refused.** The refusal was only in its JSON report and the exit code stayed 0, so
  `apply && verify` took a refused run for a sound one: the container of the steps accepted before it is still written and
  verifies. The benchmark helpers read that report as they read `verify`'s.
* **An unknown flag or a stray argument is refused.** Any `--name value` used to be accepted, and anything else dropped, so a
  typo switched a check or a limit off in silence: `audit-verify --expct receipt.json` and `-expect` printed `VERIFIED` without
  looking at the receipt, and `mcp-bridge --allow-tool x` passed every tool. Each command now names its flags and how many other
  arguments it takes, and anything else exits 2 before the command runs.
* **A journal whose end is no complete entry is no longer a clean pass.** Without a receipt, `audit-verify` reports bytes after
  the last complete entry as `TORN_TAIL` with exit 1 (it said `VERIFIED`, exit 0). A resuming server still recovers from them, as
  it must after a crash, but now says so at once on stderr and in its first line and keeps the bytes in a file beside the journal,
  which `audit-verify` then lists; it used to cut them off in silence, which could undo what they held without a trace. A journal
  cut back to a complete entry still shows nothing without a receipt: see LIMITATIONS.md.
* **`audit-verify` on a file it cannot read exits 2**, not 1: a missing file is not a refused journal.
* **A port that is taken leaves no journal behind:** `audit-serve` binds its socket before it creates the run.
* **`update-doc` refuses a document the container does not have** (it added one in silence) and reports `saved_to`; without
  `--out` it saves nothing.
* **The inspector page** refuses a report whose fields have the wrong type, instead of stopping halfway with the previous
  badges still on the page.
* **The results are stated as far as they go.** README and BENCHMARKS no longer present a count of comparisons won or the model
  calls after a withdrawal as a result: the numbers stand, but the samples are small, most of those calls had nothing to do with
  the withdrawal, and the kernel's side makes more calls. See "How far these numbers go" in BENCHMARKS.md.

## 0.1.2 (2026-11-05)

* **The benchmark helpers read `sbgk verify`'s verdict again when a check fails.** Since 0.1.1 verify exits 1 on a failed
  check; the CLI wrappers of the benchmark suite took any non-zero exit for a crash, so the tamper-attack experiment
  (`run_sbgk_suite.py --only 6`) stopped at its first tampered container. The wrappers now take exit 1 from verify, with its
  verdict on stdout, as the answer; every other non-zero exit is still a failure. A test runs the experiment and checks that
  every attack is caught. The binaries behave as in 0.1.1.

## 0.1.1 (2026-11-04)

* **`sbgk verify` exits 1 when a check fails.** It printed `"ok": false` for a tampered container but exited 0, so a
  script or a CI step that reads the exit code took the container for a sound one. Exit codes now: 0 verified, 1 a check
  failed, 2 usage, as for `sbgk audit-verify`.

## 0.1.0

The first public release of YuCe, a deterministic evidence control kernel for AI agent teams.

* **The audit server** (`sbgk audit-serve`): an MCP server (newline-delimited JSON-RPC over TCP, one token per agent) that a
  team of agents works through. It leases sections of a corpus to readers, accepts a quote only when its bytes occur in the
  leased section, records claims with the quotes they rest on (`based_on`), and keeps every accepted record in a hash-chained
  journal. When an owner revokes a quote, the claims resting on it lose their support and the others keep it, without a model
  deciding which claims are touched. A restart replays the journal to the same audit and engine roots; a journal with a changed
  byte is refused.
* **The v0.1 profile** is the default: roles assigned per task, work in circles (reading, then answering), a suspicion mark on
  answers whose support was withdrawn, version-aware summaries with their companion quotes, and no graph building.
* **`sbgk audit-verify --wal run.wal [--expect receipt.json]`**: replays a journal read-only, without the server or a model, and
  reports its records, roots and chain head; with a receipt it checks that the journal reaches that state. Exit codes: 0
  verified, 1 refused or mismatch, 2 usage.
* **`sbgk --help` and `sbgk --version`.**
* **The no-LLM demo** (`examples/revoke-and-replay/`): three readers and an owner on one page of the MCP specification through the
  real server, in six checked steps, and `inspector.html`, a single offline page that shows the demo's report.
* **The benchmark runner** (`benchmarks/run_pilot_ac.py`): the same team of agents with the kernel and without it, the latter on
  its own orchestration, on native Temporal or on native LangGraph; DeepSeek, Claude (through Claude Code) and a stub model
  that makes no calls. The open MCP corpus, its questions, checklist and gold files are included.
* **Binaries** for Linux x86_64, macOS (arm64, x86_64) and Windows x86_64, with SHA-256 sums.
