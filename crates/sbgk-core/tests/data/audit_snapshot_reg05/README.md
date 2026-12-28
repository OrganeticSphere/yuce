# Portable `REG-05` Snapshot Contract Fixtures

Authorship: Organetic Sphere.

This directory contains self-contained, 100% synthetic `r2r-audit-rules/5` journals and a two-slice contract oracle for `audit-snapshot/1` (`REG-01`..`REG-05`) regression tests in `crates/sbgk-core/src/audit/snapshot_tests.rs`:

- `s_pre.wal`: sealed `sbgk-session-log/3` (`r2r-audit-rules/5`) journal before withdrawal (`entry_count = 8`, 6 standing claims, 2 standing `supersedes` relations).
- `s_post.wal`: exact sealed continuation of `s_pre.wal` after withdrawing a single quote occurrence in `doc_primary` with reason `doc_retraction` (`entry_count = 10`, 4 standing claims including weakened `any` claim `claim_any_w` and cross-document coincidence `claim_other_doc`, 3 fallen records including `rel_v3_v2` with `fallen_by = [claim_v3, obs_target_1]`, redacted `obs_target_1`, and standing coincidence `obs_other_doc` in `doc_coincidence`).
- `two_slices_portable_oracle_v1.json`: portable contract oracle pinning document hashes, WAL digests, `wal_head` values, `audit_root` digests, expected slice outputs, and the ambiguous prefix collision fixture.

All texts in these fixtures are synthetic engineering strings authored by Organetic Sphere. They contain no personal data, no external filesystem paths, and no proprietary materials.

## Execution Modes

### 1. Default Portable CI Mode (No Environment Variables, No External Directories)

```sh
cargo test --offline --locked -p sbgk-core --lib
```

In default mode, `cargo test` runs all `audit::snapshot::tests` (`reg01`..`reg05c`) with zero skipped or ignored tests and zero external directory dependencies:

- `reg05_active_quote_seam_dead_intermediate_branch_and_portable_wal_parity` verifies the `ActiveQuoteResolver` dead-intermediate-branch seam, SHA-256 immutability of the three in-tree fixture files, `audit::read::fallen` parity (`rel_v3_v2.fallen_by == [claim_v3, obs_target_1]`), and exact `S_pre` / `S_post` snapshot parity against `two_slices_portable_oracle_v1.json`.
- `reg05b_portable_two_slice_contract_verifier_and_negative_controls` executes the pure-Rust two-slice contract verifier across 6 positive contract cases (`S_pre` full, `S_post` full, `S_post` targeted 2-hop `supersedes`, `HEAD_MISMATCH`, `RUN_ID_MISMATCH`, `SNAPSHOT_LIMIT_EXCEEDED`) and 9 negative controls proving that single-cause drops on `rel_v3_v2.fallen_by`, 10-byte withdrawn substring leaks, over-redacted standing coincidence quotes, omitted transitive `supersedes` edges, leaked error payload fields, torn mixed-slice states, and `active_claims`/`fallen` overlaps are all rejected.
- `reg05c_strict_internal_oracle_mode_and_missing_data_guard` verifies that the strict external oracle resolver fails closed with `INCOMPLETE_ACCEPTANCE` when requested artifacts are absent and never falls back to the portable dataset.

### 2. Opt-In Strict Internal Acceptance Mode (External `v2` Oracle, 10/10 Outcomes)

Provide both external paths and a Python interpreter on PATH. Set YUCE_034_STRICT_INTERNAL_ORACLE=1 to explicitly require this check.
Providing either path also requests strict mode, even if the flag is set to 0. Missing or empty paths fail the check.
Each external oracle JSON needs its matching .sha256 file in the same directory. The test never searches sibling checkouts.

```sh
YUCE_034_STRICT_INTERNAL_ORACLE=1 \
  YUCE_034_V3_ORACLE_ROOT=/path/to/external/v3_oracle_root \
  YUCE_034_ORACLE_V2_PATH=/path/to/external/two_slices_oracle_v2.json \
  cargo test --offline --locked -p sbgk-core --lib -- audit::snapshot::tests
```

When strict internal mode is explicitly requested:

- The test suite **never** substitutes the portable in-tree dataset.
- It checks pinned SHA-256 digests of the external `v2` oracle (`52200b86...`), frozen `v1` oracle (`49fced63...`), unmodified `verify_snapshot_contract.py` (`c18c7162...`), and locked anchor journals (`s_pre.wal` `55094a89...`, `s_post.wal` `090f7745...`).
- It runs all 10/10 external Python verifier outcomes (6 `v2` `PASS`, 2 `v2` single-cause `FALLEN_DETAIL_MISMATCH` negative controls, and 2 preserved `v1` `FALLEN_DETAIL_MISMATCH` refusals) and cross-checks 10/10 verdict parity with the in-tree Rust contract verifier.
- If any requested external file, digest, or Python verifier dependency is missing or mismatched, `cargo test` fails closed with `INCOMPLETE_ACCEPTANCE` and exit code `101`.
