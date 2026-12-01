# Specification of seal consistency proofs and witness cosignatures (`yuce-consistency/1`, C2SP), draft 4

OrganeticSphere, 29 November 2026.

**Status: draft 4** (v0.3.2 item P2, incorporating clean-room delivery 4 clarifications `SPEC-DEFECT-29..35` of 29 November 2026). Draft 2 embedded the seal frame evidence (`header`, `body`, and RFC 6962 inclusion `path`) for both seals inside `yuce-consistency/1`, matching `yuce-proof/1`, so `seal_hash`, `seal_frame`, and `P.log_root` are cryptographically verified offline without reading the journal. Draft 3 clarified canonical Ed25519 key decompression (`y < p` and curve membership per RFC 8032 section 5.1.3), ASCII-only control characters in witness names, usage-error classification for `quorum > trusted_witnesses`, and exact step-6 and step-1 check ordering. Draft 4 fixes the key in `V-WIT-19` to test `y >= p` (adding `V-WIT-24` for wrong key length), defines exact report fields on failure (sections 6.1 and 6.2), clarifies `U+0085` (NEL) is forbidden as Unicode whitespace (`V-WIT-25`), pins `yuce-verify` CLI flag value rules (section 7.2) and `V-CHK-*` consumption (section 8.1), pins line-by-line checking of signature lines (`V-WIT-26`), requires rejecting non-canonical signature `R` with `y >= p` (`V-WIT-27`), and expands `verifier/inputs/consistency/vectors.json` to 59 vectors covering all 22 failure codes. Written for an implementer who reads this document, specification version 3 with amendments 1–6, and the vectors (`verifier/inputs/consistency/vectors.json`), without reading the kernel code.

**Pinned standards (28 November 2026):**
- RFC 6962, section 2.1.2 (Merkle Consistency Proofs) and RFC 9162, section 2.1.4 (Merkle Consistency Proofs, including section 2.1.4.2 verification algorithm);
- `c2sp.org/signed-note`;
- `c2sp.org/tlog-checkpoint@v1.1.0`;
- `c2sp.org/tlog-cosignature@v1.1.0` (Ed25519 cosignature v1; ML-DSA-44 is an open question in section 9).

**What this specification defines.**
1. **Seal consistency proof (`yuce-consistency/1`)**: a compact RFC 6962 / RFC 9162 proof that a later seal of a YuCe journal extends an earlier seal of the same journal in append-only order, carrying each seal frame's header, body, and tree inclusion path so both `seal_hash` values and the extension are verified offline **without reading the journal**.
2. **Exact mapping from a YuCe seal to a C2SP `tlog-checkpoint@v1.1.0`**: how the journal's `run_id`, seal frame index `P.log_size`, and log tree root map to the three-line checkpoint body already produced by `sbgk audit-sign`.
3. **Witness cosignature verification (`c2sp.org/tlog-cosignature@v1.1.0`, Ed25519)**: how an independent verifier checks that one or more trusted third-party witnesses cosigned a checkpoint at a given timestamp.
4. **CLI commands and flags** for `sbgk` and `yuce-verify`, in the style of `audit-proof` / `audit-proof-verify`.
5. **Test vectors** (positive and negative) in `verifier/inputs/consistency/vectors.json`.

**What does not change.**
- The journal frame format (`sbgk-session-log/3`), the seal format (`r2r-seal/2`), the audit rules (`r2r-audit-rules/4`), the bytes of already recorded journals, and the format of existing signed checkpoints (`sbgk audit-sign`, `sbgk audit-proof`) do **not** change.

**What this specification does not prove and does not include.**
- A consistency proof alone, without a trusted earlier checkpoint (or a trusted witness cosignature), does not prevent a writer from rewriting the whole journal with both seals replaced. The receiver's security rests on holding an earlier checkpoint or a witness cosignature outside the writer's control.
- Neither a consistency proof nor a witness cosignature recomputes the withdrawal cascade (level J4a) or judges the meaning of records.
- **Out of scope (closed / `yuce-pro`):** operating a witness service, RFC 3161 timestamping authorities, and HSM key custody.

---

## 1. Notation and common rules

- Notation follows specification version 3 (`SPEC_INDEPENDENT_VERIFIER_v3.md`), sections 1 and 2:
  - `‖` — byte concatenation;
  - `H(d, x1, …)` = `SHA-256(ASCII(d) ‖ 0x00 ‖ x1 ‖ …)`;
  - `JCS(v)` — canonical JSON per RFC 8785 in UTF-8;
  - a **hash** in JSON is a string of exactly 64 lowercase ASCII hex digits `[0-9a-f]{64}`;
  - every JSON integer is in `[0, 2^53 - 1]` (no sign, no fraction, no exponent).
- **JSON input parsing** (as in `SPEC_CUT_AND_BUNDLE_v1.md`, section 3): valid UTF-8, no UTF-8 BOM, one RFC 8259 JSON object, no duplicate keys at any depth, no lone surrogate escapes, and integers in `[0, 2^53 - 1]`. Writers (`sbgk`) emit `JCS(value) ‖ "\n"`. Verifiers accept any valid layout obeying these rules.
- **Canonical Base64 (RFC 4648, sections 3.5 and 4):** standard alphabet `A-Za-z0-9+/` with `=` padding to a multiple of 4 characters, no whitespace, no URL-safe `-` or `_`, padding `=` only in the final 4-character quantum (at most two `=`), and **all unused trailing pad bits MUST be zero**. Equivalently, a string `s` is valid canonical Base64 if and only if decoding `s` to bytes `b` succeeds and re-encoding `b` with standard padded Base64 yields `s` byte for byte.
- **RFC 6962 log tree (`MTH`)** over raw 32-byte frame hashes `D = [h_0, h_1, …, h_{n-1}]` (specification version 3, section 6.6):
  - `MTH([]) = SHA-256("")` (`e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`);
  - `MTH([h_0]) = SHA-256(0x00 ‖ h_0)`;
  - for `n >= 2`, let `k = split(n)` be the largest power of two strictly less than `n` (`k = 2^floor(log2(n - 1))`, so `k < n <= 2k`):
    `MTH(D[0..n]) = SHA-256(0x01 ‖ MTH(D[0..k]) ‖ MTH(D[k..n]))`.
  - Raw 32-byte hashes are hashed directly, never hex strings. There is no domain string and no zero byte after `0x00` / `0x01`.
- **Inclusion path verification (`verify_log_path`):** RFC 9162 section 2.1.3.2 over `leaf = SHA-256(0x00 ‖ frame_hash)` at `index` in a tree of `size` leaves (`0 <= index < size`), hashing internal nodes with `SHA-256(0x01 ‖ left ‖ right)` and rejecting wrong path lengths.
- **Prefix root fold (`log_prefix_root`):** for the inclusion path `[p_0, p_1, …, p_{t-1}]` of the last leaf `index = size - 1` of a tree with `size >= 2` (so `t >= 1`), folding left-to-right with `acc = p_0; for i = 1..t-1: acc = SHA-256(0x01 ‖ p_i ‖ acc)` yields `MTH(D[0 .. size - 1])`.

---

## 2. Seal as a C2SP `tlog-checkpoint@v1.1.0`

### 2.1. Compatibility check against existing YuCe checkpoints

`sbgk audit-sign` (from release 0.2 onward) already signs each seal of an `sbgk-session-log/3` journal as a C2SP `signed-note` whose note body is:

```
yuce/<run_id>\n
<tree_size>\n
<base64(tree_root)>\n
```

Comparing this body against `c2sp.org/tlog-checkpoint@v1.1.0`:

| C2SP `tlog-checkpoint@v1.1.0` requirement | YuCe checkpoint (`audit-sign`) | Match status |
|---|---|---|
| Line 1: non-empty UTF-8 origin string, no LF, no ASCII control chars (`signed-note`) | `yuce/<run_id>` | **Matches MUST.** Note on SHOULD: `tlog-checkpoint@v1.1.0` recommends a schema-less URL prefix with a domain (no trailing slash). YuCe keeps `yuce/<run_id>` so all existing 0.2–0.3.1 signed checkpoints and quittances remain valid without format change. |
| Line 2: decimal tree size (ASCII digits `0-9`, no leading zeros except `"0"`, non-negative integer) | `<seal_frame + 1>` (always `>= 2`) | **Matches MUST.** |
| Line 3: standard padded Base64 of the 32-byte RFC 6962 tree hash (44 chars) | `base64(MTH(heads[0 .. seal_frame + 1]))` | **Matches MUST** (and enforces RFC 4648 section 3.5 canonical padding). |
| Extension lines (0 or more non-empty lines after line 3) | None emitted (strictly 3 lines) | **Strict subset of `tlog-checkpoint@v1.1.0`.** Every YuCe checkpoint is a valid `tlog-checkpoint@v1.1.0`. On input, YuCe checkpoint verifiers reject extension lines (`CHECKPOINT_FORM`) to stay identical to existing `sign.rs::parse_checkpoint` and keep the surface minimal. |
| Transport wrapper: `c2sp.org/signed-note` with at least one log signature | Blank line `\n\n` followed by `— <name> <base64(key_id ‖ sig)>` (Ed25519 `0x01`) | **Matches MUST.** |

### 2.2. Exact mapping from journal seal `P` to checkpoint fields

In a YuCe journal (`sbgk-session-log/3`), frame `0` is the genesis frame and a seal frame at position `s` (`s >= 1`) carries a seal object `P = body.command.seal` (`format = "r2r-seal/2"`). **Crucially, `P` seals the `s` frames before it (`0 .. s - 1`), whereas the C2SP checkpoint covers the `s + 1` frames up to and including the seal frame `s` (`0 .. s`):**

| Journal / Seal `P` field (at frame `s >= 1`) | C2SP checkpoint field | Exact relation |
|---|---|---|
| `genesis.body.run_id` (equals `P.run_id`) | Line 1: `origin` | `"yuce/" ‖ run_id`. `run_id` MUST be non-empty and contain no LF (`0x0A`), no ASCII control character (`0x00..0x1F` or `0x7F`). Otherwise checkpoint creation is refused. |
| `P.log_size` (`= s`, frame index of the seal) | Line 2: `tree_size` | `tree_size = P.log_size + 1 = s + 1` (`>= 2`). |
| `P.log_root` (`= MTH(heads[0 .. s])`) | Line 3: `tree_root` | `tree_root = MTH(heads[0 .. s + 1])`, encoded as 44-char canonical Base64. `tree_root` binds the seal frame `s` itself (`heads[s]`) as leaf `s` of the `s + 1`-leaf tree; folding the RFC 6962 inclusion path of leaf `s` recovers `P.log_root` (`log_prefix_root`, section 1). |
| `seal_hash` (normative formula: `hex(H("R2R-SEAL/2", JCS(P)))`) | *(not in checkpoint body)* | Carried in `yuce-consistency/1` alongside `seal: {header, body, path}` and verified offline by recomputing `hex(H("R2R-SEAL/2", JCS(body.command.seal)))`, checking equality with both `body.outcome.result.seal_hash` and the declared `seal_hash`. |

**Why `tree_size = P.log_size + 1` (and not `P.log_size`):**
1. It matches the checkpoints already produced by `sbgk audit-sign` and embedded in `yuce-proof/1` quittances (`proof.rs`, `sign.rs`).
2. It commits to the seal frame `s` itself — including `P.seal_hash`, `P.projections` (status and dependencies), `P.wal_head`, and `P.log_root` — so proving consistency from `s1 + 1` to `s2 + 1` together with each seal's inclusion path proves that seal `s1` (with its exact `seal_hash`) remains at index `s1` in the extended journal ending at seal `s2`.
3. A standard C2SP witness needs no YuCe-specific parsing: it sees a plain `tlog-checkpoint@v1.1.0` with size `s + 1` and RFC 6962 root `MTH(heads[0 .. s + 1])`.

### 2.3. Checkpoint body validation rules

When parsing a checkpoint body `body` (either standalone or extracted from a `signed-note` before `\n\n`):
1. `body` MUST be valid UTF-8, have no UTF-8 BOM, contain no byte `< 0x20` other than `0x0A` (`\n`), and contain no `0x7F` (DEL).
2. `body` MUST end with a single `0x0A` (`\n`) and split (after stripping that trailing `\n`) into **exact three lines**: `[origin, size_str, root_b64]`.
3. `origin` MUST start with `"yuce/"` and have byte length `> 5` (non-empty `run_id`).
4. `size_str` MUST match `^[1-9][0-9]*$` (decimal ASCII digits, no leading zeros), parse to an integer `tree_size` with `2 <= tree_size < 2^53`.
5. `root_b64` MUST be valid canonical Base64 (section 1) of length 44 decoding to exactly 32 bytes (`tree_root`).

Any violation fails with **`CHECKPOINT_FORM`**.

---

## 3. Seal consistency proof (`yuce-consistency/1`)

### 3.1. JSON format

A consistency proof file is one JSON object (section 1) with **exact keys**:

```json
{
  "format": "yuce-consistency/1",
  "origin": "yuce/<run_id>",
  "first": {
    "seal_frame": 2,
    "seal_hash": "<64 lowercase hex>",
    "tree_size": 3,
    "tree_root": "<64 lowercase hex>",
    "seal": {
      "header": {
        "body_hash": "<64 lowercase hex>",
        "format": "sbgk-session-log/3",
        "previous": "<64 lowercase hex>",
        "records_root": "<64 lowercase hex>",
        "seq": 2,
        "wal_op": "audit"
      },
      "body": {
        "actor": "kernel",
        "audit_root": "<64 lowercase hex>",
        "command": {"kind": "seal", "seal": { "...8 keys of r2r-seal/2..." }},
        "engine_root": "<64 lowercase hex>",
        "outcome": {"kind": "value", "result": {"seal": { "...same P..." }, "seal_hash": "<64 lowercase hex>"}},
        "request_hash": "<64 lowercase hex>",
        "submission_id": "seal-2"
      },
      "path": ["<64 lowercase hex>"]
    }
  },
  "second": {
    "seal_frame": 6,
    "seal_hash": "<64 lowercase hex>",
    "tree_size": 7,
    "tree_root": "<64 lowercase hex>",
    "seal": {
      "header": { "...6 keys..." },
      "body": { "...7 keys..." },
      "path": ["<64 lowercase hex>"]
    }
  },
  "proof": [
    "<64 lowercase hex>"
  ]
}
```

Field constraints:
- `format`: exact string `"yuce-consistency/1"`.
- `origin`: string starting with `"yuce/"`, length `> 5`, no `\n`, no ASCII control character (`0x00..0x1F`, `0x7F`).
- `first`, `second`: each an object with **exact keys** `seal`, `seal_frame`, `seal_hash`, `tree_root`, `tree_size`:
  - `seal_frame`: integer in `[1, 2^53 - 2]`;
  - `tree_size`: integer equal to `seal_frame + 1` (so `2 <= tree_size < 2^53`);
  - `seal_hash`: 64 lowercase hex digits;
  - `tree_root`: 64 lowercase hex digits;
  - `seal`: object with **exact keys** `body`, `header`, `path` (identical in structure to `seal` in `yuce-proof/1`):
    - `header`: object with **exact keys** `body_hash`, `format`, `previous`, `records_root`, `seq`, `wal_op` (specification version 3, J0-9), with `body_hash`, `previous`, `records_root` as 64 lowercase hex strings, `format` and `wal_op` as strings, `seq` as an integer in `[0, 2^53 - 1]`;
    - `body`: object with **exact keys** `actor`, `audit_root`, `command`, `engine_root`, `outcome`, `request_hash`, `submission_id`;
    - `path`: JSON array of 64 lowercase hex digit strings (inclusion path of frame `seal_frame` in the tree of `tree_size` frames).
- `proof`: JSON array of zero or more 64 lowercase hex digit strings.

The identity hash of a proof object (when referenced) is `hex(H("YUCE-CONSISTENCY/1", JCS(proof_obj)))`.

### 3.2. Proof construction algorithm (Prover, RFC 6962 section 2.1.2 / RFC 9162 section 2.1.4.1)

**Inputs:** a valid `sbgk-session-log/3` journal with `N` complete frames (`heads[0..N]`), earlier seal frame `s1`, later seal frame `s2`.

**Pre-conditions checked in order:**
1. The journal passes frame verification (J0–J1, or `audit-verify`) with no torn tail.
2. `s1 <= s2`; otherwise **`CONSISTENCY_ORDER`**.
3. `s1 < N` and `s2 < N` (equivalently `s1 + 1 <= N` and `s2 + 1 <= N`); otherwise **`CONSISTENCY_SIZE_EXCEEDS_JOURNAL`**.
4. Frame `s1` and frame `s2` MUST both be valid kernel seal frames (`s >= 1`, `actor = "kernel"`, `command.kind = "seal"`, `outcome.kind = "value"`); otherwise **`CONSISTENCY_NOT_A_SEAL`**.
5. `genesis.body.run_id` MUST satisfy section 2.2 (non-empty, no control characters or `\n`).

**Endpoint seal evidence construction** for each `s` in `{s1, s2}`:
- `header`: the `/3` header object of frame `s`;
- `body`: the body object of frame `s`;
- `path`: `log_path(heads[0 .. s + 1], s)` encoded as 64 lowercase hex strings;
- `seal_hash`: `hex(H("R2R-SEAL/2", JCS(body.command.seal)))`;
- `tree_size`: `s + 1`;
- `tree_root`: `hex(MTH(heads[0 .. s + 1]))`.

**Consistency proof array construction** for `m = s1 + 1`, `n = s2 + 1` (`2 <= m <= n <= N`), over `D = heads[0..n]`:

Define `SUBPROOF(m, D[a..b], complete)`:
- Let `len = b - a` (always `1 <= m <= len`).
- If `m == len`:
  - if `complete == true`: return `[]`;
  - if `complete == false`: return `[MTH(D[a..b])]`.
- Otherwise (`m < len`):
  - Let `k = split(len)` (largest power of two strictly less than `len`).
  - If `m <= k`:
    return `SUBPROOF(m, D[a..a+k], complete) ‖ [MTH(D[a+k..b])]`.
  - If `m > k`:
    return `SUBPROOF(m - k, D[a+k..b], false) ‖ [MTH(D[a..a+k])]`.

Compute `proof = SUBPROOF(m, D[0..n], true)`. Each element is encoded as 64 lowercase hex digits.

**Edge cases:**
- **Same seal (`s1 == s2`, so `m == n`):** `SUBPROOF(n, D[0..n], true)` returns `[]`. `first` and `second` are identical objects.
- **First seal of a journal at frame `s1 = 1` (`m = 2`, a power of two):** `m = 2` is a power of two, so `SUBPROOF` omits `MTH(D[0..2])` from `proof` because the verifier already holds `first.tree_root`.
- **First seal at a non-power-of-two tree size (e.g. `s1 = 2`, `m = 3`):** `proof[0]` is a subtree root of `D[0..m]` that the verifier combines into both `first.tree_root` and `second.tree_root`.

### 3.3. Proof verification algorithm (Verifier, RFC 9162 section 2.1.4.2 + seal binding)

**Inputs:**
- `proof_bytes` (required): bytes of a `yuce-consistency/1` file;
- `first_checkpoint` (optional): bytes of a C2SP checkpoint (`signed-note` or raw 3-line body) for the earlier seal;
- `second_checkpoint` (optional): bytes of a C2SP checkpoint (`signed-note` or raw 3-line body) for the later seal;
- `wal` (optional): journal file, when the caller also wishes to bind the proof to a local journal.

**Checks run in this exact order; the first failure stops verification and is reported:**

1. **Form (`CONSISTENCY_FORM`):**
   Parse `proof_bytes` per section 1 and verify all keys, types, ranges, hex strings, `tree_size == seal_frame + 1`, and the structural form of `first.seal` and `second.seal` per section 3.1. Otherwise fail with **`CONSISTENCY_FORM`**.

2. **Order (`CONSISTENCY_ORDER`):**
   Verify `first.tree_size <= second.tree_size`. Otherwise fail with **`CONSISTENCY_ORDER`**.

3. **Endpoint seal verification (for `first`, then `second` — offline, without the journal):**
   For endpoint `E` with `s = E.seal_frame`, `size = E.tree_size (= s + 1)`, `root = unhex(E.tree_root)`, `declared_seal_hash = E.seal_hash`, `H = E.seal.header`, `B = E.seal.body`, `SP = E.seal.path`:
   1. **Header frame match:** verify `H.format == "sbgk-session-log/3"`, `H.seq == s`, and `H.wal_op == "audit"` (since `s >= 1`). Otherwise fail with **`CONSISTENCY_SEAL_INVALID`**.
   2. **Body hash integrity:** compute `hex(H("R2R-FRAME-BODY/2", JCS(B)))` and verify it equals `H.body_hash`. Otherwise fail with **`CONSISTENCY_SEAL_INVALID`**.
   3. **Kernel seal frame check:** verify `B.actor == "kernel"`, `B.command` is an object with exact keys `["kind", "seal"]`, `B.command.kind == "seal"`, and `B.submission_id == "seal-" ‖ decimal(s)`. Otherwise fail with **`CONSISTENCY_NOT_A_SEAL`**.
   4. **Seal object `P = B.command.seal`:** verify `P` is an object with exact 8 keys (`audit_root`, `engine_root`, `format`, `log_root`, `log_size`, `projections`, `run_id`, `wal_head`); `P.projections` is an object with exact 2 keys (`dependencies`, `status`); `P.audit_root`, `P.engine_root`, `P.log_root`, `P.wal_head`, `P.projections.dependencies`, `P.projections.status` are 64 lowercase hex strings; `P.format == "r2r-seal/2"`; `P.log_size == s`; `P.wal_head == H.previous`; `P.run_id` is a string. Otherwise fail with **`CONSISTENCY_SEAL_INVALID`**.
   5. **Origin match:** verify `"yuce/" ‖ P.run_id == proof.origin`. Otherwise fail with **`CONSISTENCY_ORIGIN_MISMATCH`**.
   6. **Normative `seal_hash` rule and `outcome` check:** compute `computed_seal_hash = hex(H("R2R-SEAL/2", JCS(P)))`. Verify `B.outcome` is an object with exact keys `["kind", "result"]`, `B.outcome.kind == "value"`, `B.outcome.result` is an object with exact keys `["seal", "seal_hash"]`, `JCS(B.outcome.result.seal) == JCS(P)`, `B.outcome.result.seal_hash == computed_seal_hash`, AND `computed_seal_hash == declared_seal_hash`. Otherwise fail with **`CONSISTENCY_SEAL_INVALID`**.
   7. **Seal inclusion path and `P.log_root` prefix fold:** compute `seal_frame_hash = H("R2R-FRAME-HDR/2", JCS(H))`. Verify:
      - `verify_log_path(seal_frame_hash, index = s, size = size, path = SP, root = root)` is `true`, AND
      - `log_prefix_root(SP) == Some(unhex(P.log_root))`.
      Otherwise fail with **`CONSISTENCY_SEAL_PATH_MISMATCH`**.

4. **Tree consistency (`CONSISTENCY_PROOF_MISMATCH`):**
   Let `m = first.tree_size`, `n = second.tree_size`, `first_hash = unhex(first.tree_root)`, `second_hash = unhex(second.tree_root)`, `P = [unhex(h) for h in proof]`.
   - **Case `m == n`:**
     MUST have `P.length == 0` AND `first_hash == second_hash`. (Because step 3 already verified each seal against its `tree_root`, equal roots at equal size cryptographically bind the same seal leaf `s` and `seal_hash`.) Otherwise fail with **`CONSISTENCY_PROOF_MISMATCH`**.
   - **Case `m < n` (RFC 9162 section 2.1.4.2):**
     1. If `P.length == 0`, fail with **`CONSISTENCY_PROOF_MISMATCH`**.
     2. Set `fn = m - 1`, `sn = n - 1` (exact non-negative integers).
     3. While `(fn & 1) == 1`: set `fn = floor(fn / 2)`, `sn = floor(sn / 2)`.
     4. If `fn == 0` (meaning `m` is a power of two):
        set `fr = first_hash`, `sr = first_hash`, `idx = 0`.
        Else:
        set `fr = P[0]`, `sr = P[0]`, `idx = 1`.
     5. For `i = idx` to `P.length - 1`:
        - Let `c = P[i]`.
        - If `sn == 0`: fail with **`CONSISTENCY_PROOF_MISMATCH`** (trailing proof elements).
        - If `(fn & 1) == 1` OR `fn == sn`:
          - `fr = SHA-256(0x01 ‖ c ‖ fr)`
          - `sr = SHA-256(0x01 ‖ c ‖ sr)`
          - While `(fn & 1) == 0` AND `fn != 0`:
            `fn = floor(fn / 2)`, `sn = floor(sn / 2)`.
        - Else:
          - `sr = SHA-256(0x01 ‖ sr ‖ c)`.
        - Set `fn = floor(fn / 2)`, `sn = floor(sn / 2)`.
     6. After the loop, verify `sn == 0` AND `fr == first_hash` AND `sr == second_hash`. Otherwise fail with **`CONSISTENCY_PROOF_MISMATCH`**.

5. **External checkpoint binding (if `first_checkpoint` and/or `second_checkpoint` is given):**
   For each supplied checkpoint (checking `first_checkpoint` first, then `second_checkpoint`):
   - Extract the checkpoint body: if the bytes contain `"\n\n"`, parse as a `signed-note` (section 4.2; errors give `NOTE_FORM` or `WITNESS_BASE64_NONCANONICAL`) and take its body; otherwise treat the bytes directly as a raw checkpoint body.
   - Parse the checkpoint body per section 2.3 (errors give **`CHECKPOINT_FORM`**) to obtain `(cp_origin, cp_size, cp_root)`.
   - Verify `cp_origin == proof.origin`; otherwise fail with **`CONSISTENCY_ORIGIN_MISMATCH`**.
   - For `first_checkpoint`: verify `cp_size == first.tree_size` AND `cp_root == first_hash`; otherwise fail with **`CONSISTENCY_CHECKPOINT_MISMATCH`**.
   - For `second_checkpoint`: verify `cp_size == second.tree_size` AND `cp_root == second_hash`; otherwise fail with **`CONSISTENCY_CHECKPOINT_MISMATCH`**.
   - *(Note: signatures on these checkpoints are checked separately by section 4 / `audit-witness-verify` or `audit-verify`, and the report lists `"signatures"` in `not_verified`.)*

6. **Optional journal binding (only if `wal` is given):**
   Checks run in this exact order (each bullet completes for both endpoints before the next bullet starts):
   1. Verify the journal passes J0–J1 (otherwise fail with **`CONSISTENCY_JOURNAL_FAILED`**).
   2. Verify `proof.origin == "yuce/" ‖ genesis.body.run_id`; otherwise fail with **`CONSISTENCY_ORIGIN_MISMATCH`**.
   3. Let `N` be the number of frames in the journal. Verify `first.tree_size <= N` and `second.tree_size <= N`; otherwise fail with **`CONSISTENCY_SIZE_EXCEEDS_JOURNAL`**.
   4. Verify frames `first.seal_frame` and `second.seal_frame` are **both** valid kernel seal frames (`outcome.kind = "value"`); otherwise fail with **`CONSISTENCY_NOT_A_SEAL`**.
   5. Verify for both `first` and `second` that `seal_hash`, `tree_root == MTH(heads[0 .. tree_size])`, `seal.header`, and `seal.body` equal the journal's frames; otherwise fail with **`CONSISTENCY_JOURNAL_MISMATCH`**.

---

## 4. Witness cosignature (`c2sp.org/tlog-cosignature@v1.1.0`, Ed25519)

### 4.1. Trusted witness key triple and C2SP verifier key encoding

A trusted witness is identified by the triple **`(name, algorithm, public_key)`**:
- `name`: valid `signed-note` key name — non-empty UTF-8 string containing no Unicode whitespace (`White_Space` / `char::is_whitespace`, which includes `U+0085` NEXT LINE), no **ASCII** control character (`0x00..0x1F`, `0x7F`), and no `'+'`. Other Unicode C1 control characters (`U+0080..U+0084`, `U+0086..U+009F`) are **not** forbidden, matching `c2sp.org/signed-note` so notes carrying unknown signers with such names are not falsely rejected (vectors `V-WIT-21` and `V-WIT-25`).
- `algorithm`: `"ed25519"` (algorithm type byte **`0x04`** in C2SP `tlog-cosignature@v1.1.0` for timestamped Ed25519 cosignature v1; distinct from `0x01`, which is a plain `signed-note` operator signature).
- `public_key`: 32-byte Ed25519 public key (RFC 8032).

**Key validation (`WITNESS_KEY_INVALID`):**
- **Canonical coordinate `y < p` (RFC 8032, section 5.1.3, step 2):** interpreting the 255 low bits of `public_key` as a little-endian unsigned integer `y` (ignoring the top sign bit `x_0 = public_key[31] >> 7`), `y` MUST satisfy `0 <= y < p = 2^255 - 19`. Non-canonical encodings with `y >= p` (e.g. `y = 3 + p`, vector `V-WIT-19`) MUST be rejected even when `y mod p` is a valid curve point.
- **Curve decompression (RFC 8032, section 5.1.3, step 3):** the 32 bytes MUST decompress to a point `(x, y)` on `-x^2 + y^2 = 1 + d * x^2 * y^2 (mod p)`, and if `x == 0` then `x_0` MUST be `0` (negative zero `y = 1, x_0 = 1` or `y = p - 1, x_0 = 1` is rejected). Off-curve points (e.g. `y = 2`, vector `V-WIT-20`) MUST be rejected.
- **Weak (small-order) keys MUST be rejected** (the 8 points of order dividing 8, including the identity point `[0x01, 0x00, ..., 0x00]`, vector `V-WIT-17`), matching `sign.rs::NoteVerifier::parse`.
- **Implementer warning for Node.js (`node:crypto`) and Rust (`ed25519-dalek`):**
  - In Node.js, `crypto.createPublicKey` does **not** check `y < p` and does **not** verify that the point lies on the Ed25519 curve (it accepts arbitrary 32-byte inputs such as `y = 2`). An independent verifier in JS/TS MUST implement RFC 8032 section 5.1.3 decompression explicitly (for example using `BigInt`) in addition to the 8-point torsion check.
  - In Rust `ed25519-dalek` v2.x, `VerifyingKey::from_bytes` checks the curve equation and `is_weak()` checks small-order points, but `from_bytes` reduces `y mod p` without rejecting `y >= p`; callers MUST check `y < p` explicitly before calling `from_bytes`.

**4-byte key identifier (`key_id`):**
```
key_id = SHA-256( UTF8(name) ‖ 0x0A ‖ 0x04 ‖ public_key )[0..4]
```
Written as 8 hex digits in verifier keys (writers emit lowercase; parsers accept ASCII hex in either case, as in `c2sp.org/signed-note`).

**Standard C2SP witness verifier key string (`vkey`):**
```
<name>+<8-hex-key_id>+<base64(0x04 ‖ public_key)>
```
- Parsers MUST split on the **first two** `'+'` characters only (equivalent to `splitn(3, '+')`), because `<base64(...)>` itself may contain `'+'` characters.
- The `<base64(...)>` part MUST be 44 characters of canonical Base64 (section 1) decoding to 33 bytes with byte `0` equal to `0x04` (wrong decoded length fails with `WITNESS_KEY_INVALID`, vector `V-WIT-24`).
- The parsed `key_id` MUST equal `SHA-256(UTF8(name) ‖ 0x0A ‖ 0x04 ‖ public_key)[0..4]`.
- Any violation fails with **`WITNESS_KEY_INVALID`**.

**Ambiguous witness list (`WITNESS_KEY_AMBIGUOUS`):**
- Duplicate identical triples `(name, "ed25519", public_key)` collapse to one entry.
- Two entries with the same `(name, key_id)` but different `public_key` MUST be refused with **`WITNESS_KEY_AMBIGUOUS`** (matching `c2sp.org/signed-note` and `sign.rs::verified_by`).

### 4.2. Signed-note framing and cosignature payload

A cosigned checkpoint is a C2SP `signed-note` text:

```
yuce/<run_id>
<tree_size>
<base64(tree_root)>

— <operator_name> <base64(op_key_id_4 ‖ op_sig_64)>
— <witness_name> <base64(wit_key_id_4 ‖ be64(timestamp) ‖ wit_sig_64)>
```

- The note MAY carry operator signature line(s) (`0x01`), one or more witness cosignature lines (`0x04`), and signature lines from unknown keys, in any order after the blank line `\n\n`.
- **Opening the `signed-note` (checked before looking up keys):**
  1. Valid UTF-8, no UTF-8 BOM, no byte `< 0x20` other than `0x0A` (`\n`), no `0x7F` (DEL). Otherwise **`NOTE_FORM`**.
  2. Contains `\n\n` (split at the last occurrence into `body` = bytes up to and including the first `\n`, and `sig_block` = bytes after `\n\n`). `body` MUST be non-empty and MUST NOT contain `\n\n`. `sig_block` MUST be non-empty and end with `\n`. Split `sig_block` (without trailing `\n`) on `\n` into `lines`. MUST have `1 <= lines.length <= 100`. Otherwise **`NOTE_FORM`**.
  3. Lines in `lines` (including lines from unknown keys) MUST be checked **line by line in order** (all four conditions below on line 1 before moving to line 2; vector `V-WIT-26`):
     - start with `"\u{2014} "` (UTF-8 bytes `0xE2 0x80 0x94 0x20`: em dash + ASCII space); otherwise **`NOTE_FORM`**;
     - split after that prefix on the first ASCII space `' '` into `(sig_name, sig_b64)`; `sig_name` MUST be a valid `signed-note` key name (non-empty, no Unicode whitespace including `U+0085`, no `+`, no ASCII control characters); otherwise **`NOTE_FORM`**;
     - `sig_b64` MUST be valid **canonical Base64** (section 1); otherwise **`WITNESS_BASE64_NONCANONICAL`**;
     - the decoded bytes MUST have length `>= 5` (4-byte `sig_id` + at least 1 signature byte); otherwise **`NOTE_FORM`**.

- **What the witness signs (`cosignature/v1`):**
  For a 64-bit unsigned Unix timestamp `timestamp` (seconds since 1970-01-01T00:00:00Z, encoded in `sig_payload[0..8]` as big-endian `uint64`) and the exact checkpoint body `body` (ending in `\n`):
  ```
  signed_message = "cosignature/v1\n" ‖ "time " ‖ decimal(timestamp) ‖ "\n" ‖ body
  ```
  where `decimal(timestamp)` is the base-10 ASCII encoding of `timestamp` with no leading zeros (except `"0"` for zero).
  - The decoded bytes of a `0x04` witness signature line are exactly **76 bytes** (104 canonical Base64 characters ending in `==`):
    - bytes `0..4`: `key_id` (4 bytes, big-endian);
    - bytes `4..12`: `timestamp` (8 bytes, big-endian unsigned integer);
    - bytes `12..76`: `sig_64` (64-byte Ed25519 signature over `signed_message`).

### 4.3. Witness verification algorithm and failure order

**Inputs:**
- `note_bytes` (required): bytes of the `signed-note`;
- `witnesses` (required, non-empty): list of trusted witness triples `(name, algorithm, public_key)`;
- `quorum` (optional, default `1`): integer `1 <= quorum <= distinct_trusted_witnesses`. Passing an empty witness list, `quorum < 1`, or `quorum` greater than the number of distinct trusted witnesses is a **usage error (exit code 2)**, not a verification failure of the note;
- `expect` (optional): any subset of `{origin, size, root}` (or derived from `--wal` + `--seal`);
- `now` (optional): reference Unix timestamp in seconds (`0 <= now < 2^53`);
- `max_skew` (optional, default `0`): allowed clock skew in seconds (`0 <= max_skew < 2^53`, ignored when `now` is absent).

**Checks run in this exact order:**

1. **Trusted witness list validation:**
   1. If `witnesses` is empty, `quorum < 1`, or `quorum > witnesses.length`: usage error (exit code 2).
   2. Validate **every** key in `witnesses` per section 4.1 (`WITNESS_KEY_INVALID`) before checking for collisions (vector `V-WIT-23`).
   3. Check for `(name, key_id)` collisions among distinct keys (`WITNESS_KEY_AMBIGUOUS`, vector `V-WIT-22`) while collapsing identical duplicates.
   4. If after deduplication `quorum > distinct_trusted_witnesses`: usage error (exit code 2).
2. **Open `signed-note` (section 4.2):** errors give **`NOTE_FORM`** or **`WITNESS_BASE64_NONCANONICAL`**.
3. **Parse checkpoint body (section 2.3):** obtain `(origin, size, root)`. Errors give **`CHECKPOINT_FORM`**.
4. **Expected checkpoint fields (if supplied):**
   - if `expect.origin` is given and `origin != expect.origin` → **`CHECKPOINT_ORIGIN_MISMATCH`**;
   - if `expect.size` is given and `size != expect.size` → **`CHECKPOINT_SIZE_MISMATCH`**;
   - if `expect.root` is given and `root != expect.root` → **`CHECKPOINT_ROOT_MISMATCH`**.
5. **Verify matching witness signature lines:**
   Maintain `seen = {}` and `verified = []`. For each signature line `(sig_name, sig_id, payload)` in `lines`:
   - Look up `(sig_name, sig_id)` in the trusted witnesses map. If not found, skip this line (unknown key or operator `0x01` signature).
   - If `(sig_name, sig_id)` is already in `seen`, skip this repeated line (per `c2sp.org/signed-note`: the first line for a known key decides).
   - Insert `(sig_name, sig_id)` into `seen`.
   - Check `payload.length == 72` (8-byte timestamp + 64-byte Ed25519 signature); otherwise fail immediately with **`WITNESS_SIGNATURE_INVALID`**.
   - Decode `timestamp = be64(payload[0..8])` and `sig_64 = payload[8..72]`.
   - Build `signed_message = "cosignature/v1\ntime " ‖ decimal(timestamp) ‖ "\n" ‖ body`.
   - Perform **strict** Ed25519 verification (`verify_strict`: rejecting non-canonical `R` with `y >= p = 2^255 - 19`, off-curve or negative-zero `R`, small-order `R`, non-canonical `S >= L`, and weak keys; vector `V-WIT-27`) of `sig_64` over `signed_message` with `witness.public_key`. If verification fails, fail the entire note immediately with **`WITNESS_SIGNATURE_INVALID`** (even if other valid witness signatures exist, matching `c2sp.org/signed-note`).
   - Check timestamp bounds:
     - If `timestamp >= 2^53`: fail with **`WITNESS_TIMESTAMP_FUTURE`** (cannot be represented as an exact JSON integer under SPEC v3 section 2 and is > 285 million years in the future).
     - If `now` is given and `timestamp > now + max_skew`: fail with **`WITNESS_TIMESTAMP_FUTURE`**.
   - Record `{name: sig_name, key_id: hex4(sig_id), timestamp}` in `verified`.
6. **Quorum check:**
   - If `verified.length < quorum`: fail with **`WITNESS_SIGNATURE_MISSING`**.
   - Otherwise return `PASS` with `verified` (in order of appearance), `origin`, `size`, `root` (hex), and `timestamp_bound`: `"checked"` when `now` was given, or `"not_checked"` (with `"witness_timestamp_not_bounded"` in `not_verified`) when `now` was omitted.

### 4.4. Security note on witness name binding

In `c2sp.org/tlog-cosignature@v1.1.0`, the witness `name` is **not** inside `signed_message`; it is bound through `key_id = SHA-256(name ‖ "\n" ‖ 0x04 ‖ public_key)[0..4]` and the signature line prefix `— <name> `. Therefore:
- A verifier MUST always match **both** `sig_name == witness.name` AND `sig_id == witness.key_id`, where `witness.key_id` is recomputed from the trusted `(name, 0x04, public_key)`.
- A signature made with the same raw Ed25519 private key under a different witness name has a different `sig_name` and different `sig_id`, so it is refused with `WITNESS_SIGNATURE_MISSING`.
- A signature made with a different Ed25519 private key under the trusted witness name either carries the other key's `sig_id` (`WITNESS_SIGNATURE_MISSING`) or spoofs the trusted `sig_id` and fails Ed25519 verification (`WITNESS_SIGNATURE_INVALID`).

---

## 5. Complete failure code table

| Area | Code | Trigger |
|---|---|---|
| Checkpoint | `CHECKPOINT_FORM` | Malformed 3-line checkpoint body: invalid UTF-8/BOM/control chars, not 3 lines (including extension lines), bad origin prefix, size `< 2` or leading zeros or `>= 2^53`, non-canonical/wrong-length Base64 root |
| Checkpoint | `CHECKPOINT_ORIGIN_MISMATCH` | Checkpoint `origin` differs from expected origin |
| Checkpoint | `CHECKPOINT_SIZE_MISMATCH` | Checkpoint `size` differs from expected size |
| Checkpoint | `CHECKPOINT_ROOT_MISMATCH` | Checkpoint `root` differs from expected root |
| Consistency | `CONSISTENCY_FORM` | Malformed `yuce-consistency/1` JSON: bad UTF-8/BOM/JSON/duplicate keys, wrong keys or types, `tree_size != seal_frame + 1`, `seal_frame < 1`, non-lowercase hex |
| Consistency | `CONSISTENCY_ORDER` | `first.tree_size > second.tree_size` (or `from_seal > to_seal` at prover) |
| Consistency | `CONSISTENCY_SEAL_INVALID` | Seal frame header/body mismatch (`format`, `seq`, `wal_op`, `body_hash`), invalid `r2r-seal/2` object (`log_size`, `wal_head`, keys), invalid `outcome`, or `H("R2R-SEAL/2", JCS(P))` disagrees with `outcome.result.seal_hash` or declared `seal_hash` |
| Consistency | `CONSISTENCY_SEAL_PATH_MISMATCH` | Seal frame inclusion path `seal.path` does not lead `H("R2R-FRAME-HDR/2", JCS(header))` at index `seal_frame` of `tree_size` leaves to `tree_root`, or `log_prefix_root(seal.path)` disagrees with `P.log_root` |
| Consistency | `CONSISTENCY_PROOF_MISMATCH` | RFC 9162 section 2.1.4.2 verification fails (wrong hash, missing/extra proof element, non-empty proof when `first == second`, differing `tree_root` when `first == second`) |
| Consistency | `CONSISTENCY_ORIGIN_MISMATCH` | Seal `P.run_id`, supplied checkpoint, or journal has a different `origin` than the proof |
| Consistency | `CONSISTENCY_CHECKPOINT_MISMATCH` | Supplied `first_checkpoint` or `second_checkpoint` disagrees on `tree_size` or `tree_root` |
| Consistency | `CONSISTENCY_SIZE_EXCEEDS_JOURNAL` | `first.tree_size` or `second.tree_size` exceeds the frame count `N` of the journal |
| Consistency | `CONSISTENCY_NOT_A_SEAL` | Endpoint `seal.body` (offline) or referenced frame in the journal is not a valid kernel seal frame (`actor = "kernel"`, `command.kind = "seal"`, `submission_id = "seal-<n>"`) |
| Consistency | `CONSISTENCY_JOURNAL_FAILED` | Supplied journal fails J0–J1 verification |
| Consistency | `CONSISTENCY_JOURNAL_MISMATCH` | Journal seal's `header`, `body`, `seal_hash`, or computed `MTH(heads[0..tree_size])` disagrees with the proof |
| Witness | `WITNESS_KEY_INVALID` | Malformed witness key triple or C2SP `vkey`, algorithm byte `!= 0x04`, mismatched `key_id`, non-canonical `y >= p`, off-curve point, invalid negative zero, or weak (small-order) Ed25519 public key (note: `quorum < 1` or `quorum > distinct_trusted_witnesses` is a usage error, exit code 2, not `WITNESS_KEY_INVALID`) |
| Witness | `WITNESS_KEY_AMBIGUOUS` | Two distinct witness keys share `(name, key_id)` |
| Witness | `NOTE_FORM` | Malformed `signed-note` envelope: invalid UTF-8/BOM/control chars, missing `\n\n`, empty body/sig block, `> 100` signature lines, missing `— ` prefix, bad key name, decoded signature `< 5` bytes |
| Witness | `WITNESS_BASE64_NONCANONICAL` | Any signature line in the `signed-note` has invalid or non-canonical Base64 (missing padding, invalid alphabet, or non-zero unused pad bits per RFC 4648 section 3.5) |
| Witness | `WITNESS_SIGNATURE_INVALID` | A matching trusted witness line has payload length `!= 72`, non-canonical `R` (`y >= p`), small-order `R`, non-canonical `S >= L`, or fails strict Ed25519 verification |
| Witness | `WITNESS_TIMESTAMP_FUTURE` | Verified witness timestamp is `>= 2^53` or exceeds `now + max_skew` |
| Witness | `WITNESS_SIGNATURE_MISSING` | Fewer than `quorum` trusted witnesses signed the note (including wrong key with its own `key_id`, or wrong witness name) |

---

## 6. Verification reports and exit codes

Exit codes follow specification version 3, section 8.4: `0` = PASS, `1` = verification FAIL (or prover refusal), `2` = usage error or I/O error.

### 6.1. Consistency verification report (`yuce-consistency-report/1`)

```json
{
  "format": "yuce-consistency-report/1",
  "verdict": "PASS",
  "failure": null,
  "origin": "yuce/reference-small",
  "first": {"seal_frame": 2, "tree_size": 3, "tree_root": "<hex>", "seal_hash": "<hex>"},
  "second": {"seal_frame": 6, "tree_size": 7, "tree_root": "<hex>", "seal_hash": "<hex>"},
  "proof_len": 4,
  "checked_against": {"first_checkpoint": true, "second_checkpoint": true, "wal": false},
  "not_verified": ["withdrawal_cascade", "signatures"]
}
```

`checked_against` records which optional external inputs (`first_checkpoint`, `second_checkpoint`, `wal`) were supplied by the caller, including on failure (not whether each check succeeded). On failure: `"verdict": "FAIL"`, `"failure": {"code": "<CODE>", "detail": "<english>"}`. On `CONSISTENCY_FORM`, `origin`, `first`, `second`, and `proof_len` are `null`; on failures after step 1 they hold the parsed values from the proof.

### 6.2. Witness verification report (`yuce-witness-report/1`)

```json
{
  "format": "yuce-witness-report/1",
  "verdict": "PASS",
  "failure": null,
  "origin": "yuce/reference-small",
  "tree_size": 3,
  "tree_root": "<hex>",
  "quorum": 1,
  "verified_witnesses": [{"name": "witness.example/v1", "key_id": "a1b2c3d4", "timestamp": 1795737600}],
  "timestamp_bound": "checked",
  "not_verified": ["withdrawal_cascade", "consistency"]
}
```

When `--now` is omitted: `"timestamp_bound": "not_checked"` and `"witness_timestamp_not_bounded"` is appended to `not_verified`. On failure:
- `"verdict": "FAIL"`, `"failure": {"code": "<CODE>", "detail": "<english>"}`;
- `origin`, `tree_size`, and `tree_root` hold the values parsed from the checkpoint body if step 3 succeeded, otherwise `null`;
- `quorum` holds the supplied quorum;
- `verified_witnesses` holds the witnesses verified prior to the failure (all verified witnesses on `WITNESS_SIGNATURE_MISSING`; the witnesses verified on earlier signature lines on `WITNESS_SIGNATURE_INVALID` or `WITNESS_TIMESTAMP_FUTURE`; `[]` if failure occurred before step 5);
- `timestamp_bound` and `not_verified` are populated identically to `PASS` (determined by whether `--now` was supplied).

---

## 7. CLI interface

### 7.1. `sbgk` commands (in the style of `audit-proof` and `audit-proof-verify`)

1. **`sbgk audit-consistency`** — build a consistency proof (`yuce-consistency/1`) between two seals of a journal:
   ```
   sbgk audit-consistency --wal <run.wal> --from-seal <n1> --to-seal <n2> [--out <file>]
   ```
   - Default `--out`: `<wal>.proofs/consistency-<n1>-<n2>.json`.
   - Writes atomically via temp file + rename (`write_aside`) and refuses before writing if `--out` targets `--wal`.
   - Verifies the proof with the consistency verifier before writing.

2. **`sbgk audit-consistency-verify`** — verify a `yuce-consistency/1` proof offline without the journal (and optionally against checkpoints and/or a journal):
   ```
   sbgk audit-consistency-verify --proof <file> [--first-checkpoint <file>] [--second-checkpoint <file>] [--wal <run.wal>]
   ```

3. **`sbgk audit-checkpoint`** — export one seal as a C2SP `tlog-checkpoint@v1.1.0`:
   ```
   sbgk audit-checkpoint --wal <run.wal> [--seal <n>] [--signing-key <file>] [--out <file>]
   ```
   - Without `--seal`: chooses the journal's last seal (whole journal must pass without torn tail, as in `audit-cut`).
   - With `--signing-key`: emits a signed C2SP `signed-note` checkpoint (Ed25519 `0x01`), byte-identical to `sbgk audit-sign`.
   - Without `--signing-key`: emits the raw 3-line checkpoint body (`origin\n<size>\n<base64_root>\n`).
   - Without `--out`: prints to stdout; with `--out`: writes atomically (`write_aside`), refusing to overwrite `--wal` or `--signing-key`.

4. **`sbgk audit-witness-verify`** — verify witness cosignature(s) (`c2sp.org/tlog-cosignature@v1.1.0`, Ed25519) on a checkpoint note:
   ```
   sbgk audit-witness-verify --checkpoint <file> [--witness-key <vkey>] [--witness-keys <file>]
                             [--quorum <k>] [--expect-origin <origin>] [--expect-size <n>] [--expect-root <hex>]
                             [--wal <run.wal>] [--seal <n>] [--now <unix_sec>] [--max-skew <sec>]
   ```
   - `--witness-key` accepts a single C2SP witness verifier key `<name>+<id>+<base64(0x04 ‖ pubkey)>` (or a file path containing one).
   - `--witness-keys` accepts a text file with one witness `vkey` per line (blank lines and `#` comments skipped).
   - When `--wal` is given (with optional `--seal`, default last seal), `expect-origin`, `expect-size`, and `expect-root` are derived from the journal seal; passing conflicting explicit `--expect-*` flags is a usage error (exit 2).

### 7.2. `yuce-verify` commands (for clean room delivery)

```
yuce-verify consistency <proof.json> [--first-checkpoint <file>] [--second-checkpoint <file>]
                                     [--wal <file>] [--json] [--quiet]
yuce-verify witness <checkpoint.txt> [--witness-key <vkey>]... [--witness-keys <file>]
                                     [--quorum <k>] [--expect-origin <origin>] [--expect-size <n>]
                                     [--expect-root <hex>] [--now <unix_sec>] [--max-skew <sec>]
                                     [--json] [--quiet]
```

Flag value rules for `yuce-verify`:
- `--witness-keys <file>`: text file with one C2SP witness verifier key per line; leading/trailing spaces, tabs, and CR are trimmed, and empty lines or lines starting with `#` are skipped.
- `--witness-key <vkey>` (repeatable): accepts a literal C2SP verifier key string only (never interpreted as a file path, avoiding ambiguity when a key string resembles a filename).
- `--expect-root <hex>`: 64 ASCII hex digits in either case, normalized to lowercase before comparison (matching `--expect-seal` in SPEC v3, section 3); any other value is a usage error (exit code 2).
- `--quorum`, `--expect-size`, `--now`, `--max-skew`: non-negative decimal ASCII integers in `[0, 2^53 - 1]`, otherwise a usage error (exit code 2); `--quorum` must additionally satisfy `1 <= quorum <= distinct_trusted_witnesses` (section 4.3, exit code 2).

---

## 8. Test vectors

Published in `verifier/inputs/consistency/vectors.json` (159,826 bytes, SHA-256 `9812f68c34f8aa1a1856c75ffc45ed566a864b294acb1b069356673d5408921d`; 59 vectors: 7 checkpoint, 25 consistency, 27 witness), covering all 22 failure codes in section 5, checked by an independent reference implementation against the text of this specification and cross-checked against `sbgk-core` and the real journals in `verifier/inputs/`.

### 8.1. Checkpoint vectors (`V-CHK-*`)

No separate `yuce-verify` CLI subcommand is defined for standalone checkpoints: `V-CHK-*` vectors are verified via the checkpoint body parser (section 2.3; `V-CHK-1` and `V-CHK-2` may also be derived from the referenced journals per section 2.2) and through the CLI by passing them as `--first-checkpoint` to `V-CON-1` (where `V-CHK-3..7` fail with `CHECKPOINT_FORM`).

| Vector | Input | Expected |
|---|---|---|
| `V-CHK-1` | `valid/withdrawal-version-close.wal`, first seal at frame 2 (`tree_size = 3`, non-power-of-two), operator `0x01` signature | `PASS`; matches `sign.rs` byte for byte |
| `V-CHK-2` | `j4a/boundary/open-two-seals.wal`, seals at frames 3 (`tree_size = 4`, power of two) and 6 (`tree_size = 7`) | `PASS` |
| `V-CHK-3` | `V-CHK-1` body with a 4th extension line appended | `FAIL`, `CHECKPOINT_FORM` |
| `V-CHK-4` | Checkpoint body with `tree_size = 1` (`< 2`) | `FAIL`, `CHECKPOINT_FORM` |
| `V-CHK-5` | Checkpoint body with `tree_size = "03"` (leading zero) | `FAIL`, `CHECKPOINT_FORM` |
| `V-CHK-6` | `V-CHK-1` body with non-zero unused pad bits in 44-char Base64 root | `FAIL`, `CHECKPOINT_FORM` |
| `V-CHK-7` | Checkpoint body with `origin = "example.com/log"` (missing `yuce/` prefix) | `FAIL`, `CHECKPOINT_FORM` |

### 8.2. Consistency vectors (`V-CON-*`)

| Vector | Input | Expected |
|---|---|---|
| `V-CON-1` | `valid/withdrawal-version-close.wal`, seal `2 → 6` (`tree_size 3 → 7`, 4 proof hashes, first seal of journal, non-power-of-two), with both checkpoints and WAL | `PASS` |
| `V-CON-2` | `j4a/boundary/open-two-seals.wal`, seal `3 → 6` (`tree_size 4 → 7`, 1 proof hash, power-of-two `first`), with both checkpoints and WAL | `PASS` |
| `V-CON-3` | `valid/withdrawal-version-close.wal`, seal `2 → 2` (`tree_size 3 → 3`, same size, `proof = []`) | `PASS` |
| `V-CON-4` | `j4a/set-d/d3-version-back-and-reclose.wal`, seal `5 → 8` (`tree_size 6 → 9`, odd-bit shifts in `fn`) | `PASS` |
| `V-CON-5` | `valid/k017-oracle-v3.wal`, seal `27 → 53` (`tree_size 28 → 54`, non-power-of-two to non-power-of-two) | `PASS` |
| `V-CON-6` | `valid/k017-oracle-v3.wal`, seal `3 → 693` (`tree_size 4 → 694`, deep real tree) | `PASS` |
| `V-CON-7` | Minimal first seal at frame 1 (`seal_frame 1 → 3`, `tree_size 2 → 4`, power-of-two `first = 2`) with valid `/3` seal frames (offline) | `PASS` |
| `V-CON-8` | `V-CON-1` with one bit flipped in `proof[0]` (tampered path) | `FAIL`, `CONSISTENCY_PROOF_MISMATCH` |
| `V-CON-9` | `V-CON-1` with last hash dropped from `proof` (truncated path) | `FAIL`, `CONSISTENCY_PROOF_MISMATCH` |
| `V-CON-10` | `V-CON-1` with one extra hash appended to `proof` (trailing element) | `FAIL`, `CONSISTENCY_PROOF_MISMATCH` |
| `V-CON-11` | `V-CON-3` (`tree_size 3 → 3`) with a non-empty `proof` | `FAIL`, `CONSISTENCY_PROOF_MISMATCH` |
| `V-CON-12` | `V-CON-1` with `first` and `second` swapped (`tree_size 7 → 3`, reversed order) | `FAIL`, `CONSISTENCY_ORDER` |
| `V-CON-13` | Valid offline proof extending `open-two-seals.wal` to frame 7 (`tree_size = 8 > 7`), checked against `j4a/boundary/open-two-seals.wal` | `FAIL`, `CONSISTENCY_SIZE_EXCEEDS_JOURNAL` |
| `V-CON-14` | `V-CON-2` checked with `first_checkpoint` from `open-two-seals.wal` (`yuce/cut-a`) and `second_checkpoint` from `cut/V-CUT-1/b/run.wal` (`yuce/cut-b`, different journals) | `FAIL`, `CONSISTENCY_ORIGIN_MISMATCH` |
| `V-CON-15` | Autonomously valid synthetic proof (`origin = yuce/reference-small`, synthetic seals `1 → 6`, passes offline) checked against `valid/withdrawal-version-close.wal` where frame 1 is `submit` (tests step 6 `CONSISTENCY_NOT_A_SEAL`) | `FAIL`, `CONSISTENCY_NOT_A_SEAL` |
| `V-CON-16` | Autonomously valid synthetic proof (`origin = yuce/reference-small`, synthetic seals `2 → 7`, passes offline) checked against `valid/withdrawal-version-close.wal` where frame 2 differs and frame 7 is `close` (tests step 6 `CONSISTENCY_NOT_A_SEAL` before `CONSISTENCY_JOURNAL_MISMATCH`) | `FAIL`, `CONSISTENCY_NOT_A_SEAL` |
| `V-CON-17` | `V-CON-1` with `second_checkpoint` holding the same `origin` and `size = 7` but a different `tree_root` | `FAIL`, `CONSISTENCY_CHECKPOINT_MISMATCH` |
| `V-CON-18` | `V-CON-1` with `first.tree_size = 4` while `first.seal_frame = 2` (`tree_size != seal_frame + 1`) | `FAIL`, `CONSISTENCY_FORM` |
| `V-CON-19` | Equal `tree_size = 4` and same `origin`, `proof = []`, both seal frames valid, but two distinct histories (`first.tree_root != second.tree_root`) | `FAIL`, `CONSISTENCY_PROOF_MISMATCH` |
| `V-CON-20` | Tampered seal body (offline, R1): `V-CON-1` with `first.seal.body.audit_root` modified (`body_hash` mismatch) | `FAIL`, `CONSISTENCY_SEAL_INVALID` |
| `V-CON-21` | Non-seal frame body (offline, R1): frame 1 (`submit`) of `withdrawal-version-close.wal` with its real `header`, `body`, and `path`, checked without WAL | `FAIL`, `CONSISTENCY_NOT_A_SEAL` |
| `V-CON-22` | Seal inclusion path to wrong root (offline, R1): `V-CON-1` with 1 bit flipped in `second.seal.path[0]` | `FAIL`, `CONSISTENCY_SEAL_PATH_MISMATCH` |
| `V-CON-23` | Valid seal inclusion path and consistency proof, but declared `first.seal_hash` replaced with a foreign hash (offline, R1) | `FAIL`, `CONSISTENCY_SEAL_INVALID` |
| `V-CON-24` | `V-CON-1` (passes offline) checked against corrupt journal `corrupt/tampered-prev-hash.wal` (tests step 6 `CONSISTENCY_JOURNAL_FAILED`) | `FAIL`, `CONSISTENCY_JOURNAL_FAILED` |
| `V-CON-25` | Autonomously valid synthetic proof (`origin = yuce/reference-small`, synthetic seals `2 → 6`, passes offline) checked against `valid/withdrawal-version-close.wal` where frames 2 and 6 are seals of a different history (tests step 6 `CONSISTENCY_JOURNAL_MISMATCH`) | `FAIL`, `CONSISTENCY_JOURNAL_MISMATCH` |

### 8.3. Witness cosignature vectors (`V-WIT-*`)

Deterministic test keys (never used in production):
- `operator-1` (`0x01`): seed `SHA-256("yuce-v032-test-operator-1")`
- `witness-1` (`witness.example/v1`, `0x04`): seed `SHA-256("yuce-v032-test-witness-1")`
- `witness-2` (`witness-two.example/v1`, `0x04`): seed `SHA-256("yuce-v032-test-witness-2")`
- `witness-c1` (`wit\u0080ness.example/v1`, `0x04`): seed `SHA-256("yuce-v032-test-witness-c1")`

| Vector | Input | Expected |
|---|---|---|
| `V-WIT-1` | `V-CHK-1` cosigned by `witness-1` at `t = 1795737600`, checked with `now = 1795737660`, `max_skew = 0`, matching `expect` | `PASS` |
| `V-WIT-2` | `V-CHK-1` signed by `operator-1` (`0x01`), cosigned by `witness-1` (`0x04`) at `t = 1795737600`, plus an unknown signature line; checked with `now = 1795737600` | `PASS` |
| `V-WIT-3` | `V-CHK-1` cosigned by both `witness-1` and `witness-2` at `t = 1795737720`, `quorum = 2`, `now = 1795737600`, `max_skew = 300` | `PASS` |
| `V-WIT-4` | `V-WIT-1` checked without `now` | `PASS`; `timestamp_bound = "not_checked"`, `not_verified` includes `"witness_timestamp_not_bounded"` |
| `V-WIT-5` | Wrong key (honest): cosigned by `witness-2`'s private key under `witness-1`'s name with `witness-2`'s `key_id`, checked against `witness-1` | `FAIL`, `WITNESS_SIGNATURE_MISSING` |
| `V-WIT-6` | Wrong key (spoofed `key_id`): cosigned by `witness-2`'s private key under `witness-1`'s name with `witness-1`'s `key_id` written in the line | `FAIL`, `WITNESS_SIGNATURE_INVALID` |
| `V-WIT-7` | Wrong name: cosigned by `witness-1`'s private key under name `other.example/witness` (with matching `key_id` for that name), checked against `witness-1` | `FAIL`, `WITNESS_SIGNATURE_MISSING` |
| `V-WIT-8` | Wrong size: `V-WIT-1` (`size = 3`) checked with `expect_size = 7` | `FAIL`, `CHECKPOINT_SIZE_MISMATCH` |
| `V-WIT-9` | Wrong hash: `V-WIT-1` checked with a 1-bit-flipped `expect_root` | `FAIL`, `CHECKPOINT_ROOT_MISMATCH` |
| `V-WIT-10` | Wrong origin: `V-WIT-1` (`yuce/reference-small`) checked with `expect_origin = "yuce/cut-a"` | `FAIL`, `CHECKPOINT_ORIGIN_MISMATCH` |
| `V-WIT-11` | Non-canonical Base64 (non-zero pad bits): `V-WIT-1` signature line with unused trailing pad bits set to non-zero before `==` | `FAIL`, `WITNESS_BASE64_NONCANONICAL` |
| `V-WIT-12` | Non-canonical Base64 (missing padding): `V-WIT-1` signature line with trailing `==` stripped | `FAIL`, `WITNESS_BASE64_NONCANONICAL` |
| `V-WIT-13` | Future timestamp: `V-WIT-1` (`t = 1795737600`) checked with `now = 1795737599`, `max_skew = 0` (`t = now + 1`) | `FAIL`, `WITNESS_TIMESTAMP_FUTURE` |
| `V-WIT-14` | Tampered timestamp bytes: `V-WIT-1` with `be64(timestamp)` incremented by 1 without re-signing | `FAIL`, `WITNESS_SIGNATURE_INVALID` |
| `V-WIT-15` | Wrong payload length: 64-byte signature (no 8-byte timestamp) placed under `witness-1`'s `key_id` | `FAIL`, `WITNESS_SIGNATURE_INVALID` |
| `V-WIT-16` | Known witness bad signature poisons note: valid `witness-1` line + corrupted `witness-2` line, checked with trusted `[witness-1, witness-2]` and `quorum = 1` | `FAIL`, `WITNESS_SIGNATURE_INVALID` |
| `V-WIT-17` | Weak Ed25519 public key (identity point `01 00 ... 00`) supplied as witness `vkey` | `FAIL`, `WITNESS_KEY_INVALID` |
| `V-WIT-18` | Note containing an ASCII NUL control character (`\u0000`) | `FAIL`, `NOTE_FORM` |
| `V-WIT-19` | Non-canonical Ed25519 public key (`y = 3 + p >= 2^255 - 19`, valid 33-byte length and matching `key_id = 38f503b3`) supplied as witness `vkey` | `FAIL`, `WITNESS_KEY_INVALID` |
| `V-WIT-20` | Off-curve Ed25519 public key (`y = 2`, no curve point) supplied as witness `vkey` | `FAIL`, `WITNESS_KEY_INVALID` |
| `V-WIT-21` | Valid cosignature by `witness-c1` whose name contains C1 control `U+0080` (`wit\u0080ness.example/v1`, permitted by `signed-note`) | `PASS` |
| `V-WIT-22` | Two distinct valid Ed25519 witness keys sharing `(ambig.example/v1, key_id = 3b36b340)` | `FAIL`, `WITNESS_KEY_AMBIGUOUS` |
| `V-WIT-23` | Witness list `[ambigA, ambigB, "not-a-valid-vkey"]`: validates all keys before checking collisions | `FAIL`, `WITNESS_KEY_INVALID` |
| `V-WIT-24` | Witness verifier key with wrong decoded length (34 bytes / 48 Base64 chars instead of 33 bytes / 44 chars) | `FAIL`, `WITNESS_KEY_INVALID` |
| `V-WIT-25` | Witness name containing `U+0085` (NEL, Unicode `White_Space`, forbidden as whitespace) | `FAIL`, `WITNESS_KEY_INVALID` |
| `V-WIT-26` | Signed note where signature line 1 has non-canonical Base64 (missing `==`) and line 2 lacks the `— ` prefix (proves line-by-line order) | `FAIL`, `WITNESS_BASE64_NONCANONICAL` |
| `V-WIT-27` | Witness signature whose `R` encodes `y = 1 + p >= 2^255 - 19` with matching canonical `S = (H(R ‖ A ‖ M) * a) mod L` | `FAIL`, `WITNESS_SIGNATURE_INVALID` |

---

## 9. Open questions for the architect

1. **Post-quantum witness algorithm (`ML-DSA-44`):** `c2sp.org/tlog-cosignature@v1.1.0` recommends ML-DSA-44 for new deployments. YuCe's operator checkpoints (`audit-sign`, `audit-proof`) and existing `ed25519-dalek` dependency use Ed25519 (`0x01`), and `yuce-verify` targets Node.js built-in `node:crypto` without third-party cryptographic packages. This draft specifies Ed25519 (`0x04`) for v0.3.2 so both `sbgk` and `yuce-verify` stay zero-new-dependency and consistent with operator keys. Question: confirm Ed25519-only for v0.3.2, and decide whether ML-DSA-44 cosignatures belong in a later 0.3.x / 0.4 milestone once Rust and Node standard libraries stabilize ML-DSA support.
2. **Checkpoint origin prefix for public multi-tenant witnesses:** `c2sp.org/tlog-checkpoint@v1.1.0` recommends (SHOULD) a domain-qualified schema-less URL origin (e.g. `example.org/yuce/<run_id>`). Existing YuCe checkpoints (`sign.rs::origin`) use `yuce/<run_id>` (satisfies MUST). This draft keeps `yuce/<run_id>` to preserve 100% compatibility with v0.2–v0.3.1 checkpoints and quittances. Question: confirm keeping `yuce/<run_id>` in v0.3.2 (with an optional domain prefix deferred until a hosted witness service exists in `yuce-pro`).
3. **Checkpoint extension lines:** `sign.rs::parse_checkpoint` currently rejects extension lines (strictly 3 lines). This draft preserves that rule. Question: confirm strict 3-line checkpoints for v0.3.2, or allow arbitrary `tlog-checkpoint@v1.1.0` extension lines on input while still emitting 3 lines.
