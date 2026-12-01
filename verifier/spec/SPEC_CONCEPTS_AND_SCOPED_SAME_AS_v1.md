# Specification of typed concepts, byte-bound definitions, and scoped `same_as` (`r2r-audit-rules/4`, v0.3.2), draft 2

OrganeticSphere, 1 December 2026.

**Status: draft 2** (v0.3.2 item P1). It incorporates the Q1–Q6 decisions and the two clarifications of the Architect of 30 November 2026 (section 10) and the seven findings of the Stage 1 review (`C-PR88-01` … `C-PR88-07`). The kernel of v0.3.2 is written from this draft. Written from the Architect's Option A decision of 30 November 2026 (`r2r-audit-rules/4`, domain-neutral canonical `scope` axis map, formal `polarity` field without NLP heuristics in the kernel or verifier) and the empirical findings of experiment G2 (homonym/scope trap H15 and negation/exclusion traps H17, H19, H21–H23). Written for an implementer who reads this document, specification version 3 with amendments 1–6 (`SPEC_INDEPENDENT_VERIFIER/8`), `SPEC_CUT_AND_BUNDLE_v1.md`, and the vectors (`verifier/inputs/concepts/vectors.json`), without reading the kernel code.

**Identifier.** Specification version 3 with amendments 1–6 and this specification is called `SPEC_INDEPENDENT_VERIFIER/9`. The verifier report MUST name exactly this identifier.

**What this specification defines.**
1. **Three new typed swarm record kinds** under `r2r-audit-rules/4`:
   - `concept` — a content-addressed concept declaration (`ConceptID`), disambiguating homonyms by immutable record ID rather than surface text;
   - `definition` — a byte-bound definition of a declared `concept`, grounded exclusively on verified `observe` records;
   - `same_as` — a scoped equivalence link between two `claim` records with respect to a declared `concept`, a non-empty canonical axis map `scope`, and `polarity`-tagged `grounds`.
2. **Optional `concept_refs` on `claim`** under `r2r-audit-rules/4`: binds a claim to one or more declared `concept` records, each carrying an explicit `polarity` (`"asserted" | "negated" | "excluded"`) and canonical `scope`.
3. **Domain-neutral canonical `scope` rules** and **exact-match equality** across all declared axes (catching scope mismatch, extra axes, missing axes, and empty scopes deterministically).
4. **Formal `polarity` gating**: any `same_as` whose ground OR matching endpoint concept reference has `polarity != "asserted"` is deterministically refused without text parsing.
5. **Canonical leaf `L` (J3) and projection rules (J4a)**, complete failure code table, exact deterministic check order, coexistence with legacy raw `add_link { rel: "same_as" }`, compatibility guarantees (0.3.1 vs 0.3.2), the cross-journal linkage of v0.3.2, and test vectors (`verifier/inputs/concepts/vectors.json`).

**What does not change in v0.3.2 (Architect Option A).**
- The journal frame format (`sbgk-session-log/3`), genesis format (`r2r-audit-genesis/3`), state root format (`r2r-state-root/2`), seal format (`r2r-seal/2`), and audit rules version (`r2r-audit-rules/4`) do **not** change.
- Existing record kinds (`observe`, `claim` without `concept_refs`, `relation`, `hypothesis`, `question`, `done`) do **not** change.
- The deterministic withdrawal cascade (`fallen` of existing claims and answers) and `key_conflicts` in `yuce-observation-report/1` do **not** change in v0.3.2: `concept`, `definition`, and `same_as` records never alter the `grounded` or `established` flags of any `observe`, `claim`, `relation`, `hypothesis`, `question`, or `done` record.
- `yuce-export/1` and `yuce-cut/1` (`B0`–`B4`) do **not** change in v0.3.2 (see section 7).

**Open Core / IP Gate boundary.**
- **Open (this specification):** record schemas, canonical `scope` and `polarity` syntax, deterministic J3/J4a validation rules, leaf/ID/root formulas, and test vectors.
- **Closed (`yuce-pro`, out of scope):** entity extraction, candidate generation, matching/scoring algorithms, domain axis profiles, and graph-traversal recipes.

---

## 1. Design Rationale: New Record `kind` Values vs `relation` with `rel = "same_as"`

This specification introduces `concept`, `definition`, and `same_as` as **three new record `kind` values** alongside the six existing kinds (`observe`, `claim`, `relation`, `hypothesis`, `question`, `done`), rather than reusing `kind: "relation"` with `rel: "same_as"`.

### 1.1. Why `kind: "same_as"` (and not `kind: "relation"`, `rel: "same_as"`)

1. **Flat closed schemas without conditional polymorphism.** Every existing swarm record kind in `schema.json` has a single closed key set (`additionalProperties: false`). Putting scoped `same_as` inside `kind: "relation"` would turn `relation` into a polymorphic object whose required fields (`concept`, `scope`, `grounds` with `polarity` vs flat `based_on`) depend on the value of `rel`. Separate `kind: "same_as"` keeps every record kind a single flat closed schema.
2. **Clean isolation from `links`, `set_link_status`, and J4a `established`.** Under `SPEC_INDEPENDENT_VERIFIER_v3_AMENDMENT6` (P6-6 and P6-7), every accepted `relation` record inserts an entry into `links`, participates in `set_link_status` (`accepted`/`rejected`), computes `effective(link)` via `proof()`, and can serve as `established` support for a `done` answer. Under Architect Option A, v0.3.2 scoped `same_as` MUST NOT alter `done` answers, `links` governance, or the claim cascade. Keeping `same_as` as its own record kind ensures it creates **no** `links` entry and stays isolated (`established = false`) in v0.3.2.
3. **Zero collision with legacy raw `same_as`.** In releases 0.1–0.3.1, `SWARM_RELATIONS` (allowed values of `relation.rel`) contained only the five values `supports`, `contradicts`, `qualifies`, `supersedes`, `depends_on` — it **never** allowed `rel: "same_as"` in a `relation` record. Raw `same_as` existed solely in builder `add_link` commands (using `RELATIONS`). Therefore, `kind: "same_as"` has zero syntactic or semantic conflict with existing `relation` records or legacy `add_link` commands.
4. **Alignment with `concept` and `definition`.** Both `concept` and `definition` already require new record `kind` values; placing `same_as` alongside them yields one uniform three-kind family (`concept`, `definition`, `same_as`).

### 1.2. Coexistence with Legacy Raw `same_as` in `RELATIONS` (`add_link`)

| Construct | Where it appears | Status in v0.3.2 |
|---|---|---|
| Legacy builder command `{"kind": "add_link", "from": ..., "rel": "same_as", "to": ..., "basis": [...]}` (and `set_link_status` targeting its `link_id`) | Live builder commands in 0.3.2 and historical 0.1–0.3.1 journals (`links` state) | **Permitted and preserved unchanged in 0.3.2; marked DEPRECATED for removal under `r2r-audit-rules/5` in v0.3.5.** Live admission in `sbgk` 0.3.2 keeps accepting `add_link { rel: "same_as" }` with unchanged behavior (zero effect on kernel decisions), and both `sbgk` 0.3.2 and `yuce-verify` 0.3.2 replay and verify it identically to 0.3.1 (vector `V-CON-06`). New callers SHOULD emit typed `kind: "same_as"` records instead. |
| `kind: "relation"` with `rel: "same_as"` | Rejected in 0.1–0.3.1 (`SWARM_RELATIONS`) | **Still rejected (`RECORD_FORM`).** Callers MUST use `kind: "same_as"` with `concept`, `scope`, and `polarity`-tagged `grounds` (vector `V-CON-35`). |
| New typed record `kind: "same_as"` | `submit.lines` under `r2r-audit-rules/4` in 0.3.2 | **Accepted and verified** by `sbgk` 0.3.2 and `yuce-verify` 0.3.2 per sections 3–6 below. Creates NO `links` entry. |

---

## 2. Notation, Primitive Types, Canonical `scope`, and `polarity`

Notation follows `SPEC_INDEPENDENT_VERIFIER_v3.md` (sections 1–2) and Amendment 3 (P3-1):
- `‖` — byte concatenation;
- `SHA256(x)` — SHA-256 of bytes `x` (no domain prefix);
- `H(d, x1, …)` = `SHA256(ASCII(d) ‖ 0x00 ‖ x1 ‖ …)`;
- `JCS(v)` — canonical JSON per RFC 8785 in UTF-8;
- `hex(x)` — 32 bytes as 64 lowercase ASCII hex digits `[0-9a-f]{64}`;
- JSON parsing rules: valid UTF-8, no UTF-8 BOM, no duplicate keys at any depth, no lone surrogate escapes, integers in `[0, 2^53 - 1]`.

### 2.1. Primitive String and Reference Types

- **Control characters:** Unicode code points U+0000–U+001F and U+007F–U+009F.
- **White space (Amendment 3, P3-1):** U+0009–U+000D, U+0020, U+0085, U+00A0, U+1680, U+2000–U+200A, U+2028, U+2029, U+202F, U+205F, U+3000.
- **`string` (identifier, enforced by BOTH `sbgk` and `yuce-verify` J3 on `concept`, `definition`, `same_as`, and `claim.concept_refs`):** UTF-8 JSON string of 1..=1024 UTF-8 bytes, no control characters (U+0000–U+001F, U+007F–U+009F), and at least one non-whitespace character. *(For the 6 legacy record kinds, and for the legacy fields of a `claim` that carries `concept_refs`, J3-2 preserves Amendment 4 P4-4/P4-5 verbatim — checking `typeof === "string"` and `exact_quote <= 16384` UTF-8 bytes — so existing valid journals containing e.g. `\n` in `claim.text` such as `cut/V-CUT-12` remain 100% valid.)*
- **`text` (enforced by BOTH `sbgk` and `yuce-verify` J3 on `concept.label`, `concept.aliases[]`, and `definition.text`):** UTF-8 JSON string of 1..=240 Unicode scalar values, 1..=1024 UTF-8 bytes, no control characters (U+0000–U+001F, U+007F–U+009F), and at least one non-whitespace character.
- **Record reference (`ref`):** a `string` resolved against earlier accepted records of the same journal by the exact two-step rule of Amendment 3 (P3-7):
  1. If an earlier accepted record with the same `(actor, directive)` has `local_id == name`, it resolves to that record (including earlier lines of the same `submit` group and earlier frames).
  2. Otherwise, `name` MUST be `"@"` followed by 16 to 64 ASCII hexadecimal digits (any case); after lowercasing, **exactly one** earlier accepted record ID of the run MUST begin with those hex digits.
  3. Otherwise resolution fails with **`UNRESOLVED_REFERENCE`**.
  In canonical `body`, every resolved reference is written as `"@" ‖ hex(id)`.

### 2.2. Formal `polarity` Enum

`polarity` MUST be one of three exact lowercase ASCII JSON strings:

| Value | Meaning | Admissible in `same_as`? |
|---|---|---|
| `"asserted"` | The claim or ground affirmatively asserts or instantiates the referenced concept in the stated scope. | **Yes (required).** |
| `"negated"` | The source or claim mentions the concept in negation (e.g., absence of data, absence of effect, negative control — G2 traps H21–H23). | **No — deterministically refused.** |
| `"excluded"` | The source or claim mentions the concept only to exclude or contrast it with the actual subject (e.g., "compound X, not Y" — G2 traps H17, H19). | **No — deterministically refused.** |

Any non-string value or string outside `{"asserted", "negated", "excluded"}` fails with **`INVALID_POLARITY`**. No natural-language text parsing is ever performed by the kernel or verifier.

### 2.3. Domain-Neutral Canonical `scope` Axis Map

A `scope` value represents the contextual conditions under which a concept is asserted or equated. Neither the kernel nor the independent verifier hardcodes any domain axis names (such as `organ`, `model`, `cell`, `jurisdiction`, or `fiscal_year`); axes are supplied strictly by data.

Validation rules for a JSON value `S` in a `scope` field:
1. If `S` is a JSON object with **0 keys** (`{}`), fail with **`SCOPE_EMPTY`**.
2. Otherwise, `S` MUST satisfy all of the following, or fail with **`SCOPE_INVALID`**:
   - `S` is a JSON object with `1 <= len(S) <= 32` entries (and no duplicate keys per JSON parsing rules).
   - Every key `k` (`axis_key`) is a string matching the ASCII lowercase identifier pattern `^[a-z][a-z0-9_]{0,63}$` (1..=64 bytes, first byte in `a..=z`, remaining bytes in `a..=z`, `0..=9`, or `_`).
   - Every value `v` (`axis_value`) is a JSON string such that:
     - `1 <= utf8_bytes(v) <= 256`;
     - `v` contains no control characters (U+0000–U+001F, U+007F–U+009F);
     - `v` has no leading or trailing white space (per the white space list of section 2.1);
     - the only white space character allowed inside `v` is U+0020 (ASCII space), and `v` contains no consecutive spaces (`"  "`).

**Unicode Normalization, Key Ordering, and `null` Rules for `scope`:**
- **No Unicode normalization (Architect, 30 November 2026):** Neither `sbgk` nor `yuce-verify` applies `NFC`, `NFD`, `NFKC`, or `NFKD` — or any case folding — to axis keys or axis values. Values are compared as the raw UTF-8 bytes of the JSON string after JSON unescaping; visually similar code point sequences with different UTF-8 bytes (e.g., `"é"` vs `"é"`) are distinct values and fail `scope_eq` with **`SAME_AS_SCOPE_MISMATCH`**.
- **Axis key order:** Live `sbgk` `submit` accepts a JSON object `scope` with keys in any order (subject to no duplicate keys) and serializes the frame in RFC 8785 JCS order (UTF-16 code units, identical to ASCII byte order for `^[a-z][a-z0-9_]{0,63}$`). In a `.wal` file, J0-6 already enforces JCS on the entire frame.
- **Duplicate keys on live input:** a JSON parser keeps only the last value of a repeated key, and the frame would show only that value. Live `sbgk` therefore reads the text of a submission before it parses it: a line of the new forms (`concept`, `definition`, `same_as`, or `claim` with `concept_refs`) whose text names a key twice, in a `scope` or in any other object of the line, refuses the whole submission with `SCOPE_INVALID` for a `scope` and `RECORD_FORM` otherwise, and nothing of it is stored. A line of the six legacy forms is read as in 0.3.1.
- **Explicit `null` is never "absent":** Optional keys (`concept.aliases`, `definition.scope`, `claim.concept_refs`) are optional by **key omission only**. Passing `"scope": null` on `definition` fails Step 3 with **`SCOPE_INVALID`**; passing `"aliases": null` on `concept` or `"concept_refs": null` on `claim` fails Step 1 with **`RECORD_FORM`**.

**Exact Scope Equality (`scope_eq(A, B)`):**
Two validated scope maps `A` and `B` are equal **if and only if**:
1. `keys(A) == keys(B)` (identical set of axis keys — no extra axis in either map, no missing axis in either map), AND
2. for every key `k` in `keys(A)`, `A[k] == B[k]` by **exact raw UTF-8 byte equality** (case-sensitive: e.g. `"H9c2" != "h9c2"`; no normalization: see above).

Equivalently, `scope_eq(A, B)` holds if and only if `JCS(A) == JCS(B)`.

---

## 3. Record Shapes under `r2r-audit-rules/4`

All new record kinds (`concept`, `definition`, `same_as`) and the optional `claim.concept_refs` field are permitted **only** in journals whose genesis record declares `rules_version == "r2r-audit-rules/4"`. Under `"r2r-audit-rules/3"`, all of them MUST be rejected as **`RECORD_FORM`**.

### 3.1. `kind: "concept"`

Declares a typed, content-addressed concept handle (`ConceptID = RecordId`). Multiple `concept` records may share the same `label` (e.g., homonyms in different domains); identity is strictly the 64-hex `RecordId`, never `label`.

```json
{
  "kind": "concept",
  "local_id": "cpt1",
  "label": "baicalin",
  "aliases": ["baicalein 7-O-glucuronide"]
}
```

| Field | Required | Type & constraints |
|---|---|---|
| `kind` | Yes | Exact string `"concept"` |
| `local_id` | Yes | `string` (section 2.1) |
| `label` | Yes | `text` (1..=240 chars, 1..=1024 UTF-8 bytes, no control chars, non-whitespace) |
| `aliases` | No | JSON array of `0..=32` `text` strings |

Closed object: no other keys are allowed (`RECORD_FORM`).

- **References:** none.
- **Kernel visibility rule (`sbgk`):** a `concept` record is a document-independent run-level declaration (`based_on == []`, `doc_id == null`). When `allowed_records` is `None` (document-scope mode, `visible_in_scope`), every accepted `concept` record is visible (`true`) across all tasks/actors of the run (vector `V-CON-04`). When `allowed_records` is `Some(issued)` (explicit issued-context mode), the standard capability rule `issued.contains(&concept_id) || own_prefix` applies.
- **Canonical `body`:** the line without `local_id` (all remaining keys preserved verbatim, including any duplicate entries in `aliases`).
- **Leaf `L` fields (section 4):** `doc_id = null`, `quote = null`, `terms = dedup([label, ...aliases])` (appearance order, first occurrence kept), `text = null`, `stance = null`, `based_on = []`, `ends = null`, no `evidence`, no `grounds`.

### 3.2. `kind: "definition"`

Binds a declared `concept` to a textual definition grounded strictly on byte-bound source observations (`observe`).

```json
{
  "kind": "definition",
  "local_id": "def1",
  "concept": "cpt1",
  "text": "Baicalin is a flavonoid glycoside extracted from Scutellaria baicalensis.",
  "scope": {"domain": "pharmacology", "substance": "baicalin"},
  "based_on": ["o1"]
}
```

| Field | Required | Type & constraints |
|---|---|---|
| `kind` | Yes | Exact string `"definition"` |
| `local_id` | Yes | `string` |
| `concept` | Yes | `ref` resolving to an earlier accepted record with `kind == "concept"` (`UNRESOLVED_REFERENCE`, then `INVALID_CONCEPT_REF`) |
| `text` | Yes | `text` (1..=240 chars, 1..=1024 UTF-8 bytes) |
| `scope` | No | Valid canonical scope map (section 2.3; `{}` → `SCOPE_EMPTY`, malformed → `SCOPE_INVALID`) |
| `based_on` | Yes | JSON array of `1..=256` `ref` strings (`> 256` or non-array/non-string → `RECORD_FORM`; empty `[]` → `DEFINITION_UNGROUNDED`); every element MUST resolve to an earlier accepted record with `kind == "observe"` (otherwise `DEFINITION_UNGROUNDED`) |

Closed object: no other keys are allowed (`RECORD_FORM`).

- **Reference resolution order:** `based_on[0..]`, then `concept`.
- **Byte-binding guarantee:** because every element of `based_on` MUST be an accepted `observe` record (which itself passed J3-4..J3-6 exact source-byte verification and carries a content-addressed `evidence` anchor), a `definition` can never exist without verified source-byte support.
- **Kernel admission rule (in addition to J3):** as with `relation` and `hypothesis`, at admission time `sbgk` requires every `observe` in `definition.based_on` to be currently standing (`grounded == true`; otherwise the kernel code `EVIDENCE_NOT_ACTIVE`, which J3 never meets because it reads accepted lines only), and requires both `definition.based_on[]` and `definition.concept` to satisfy the task's visibility rule (with `concept` always visible in document-scope mode per section 3.1).
- **Canonical `body`:** the line without `local_id`, with `body.concept = "@" ‖ hex(concept_id)` and `body.based_on = ["@" ‖ hex(g), ...]`.
- **Leaf `L` fields (section 4):** `doc_id = null`, `quote = null`, `terms = []`, `text = line.text`, `stance = null`, `based_on = [hex(g), ...]`, `ends = null`, no `evidence`, `grounds = [{"id": hex(g), "evidence": <anchor_of_g>}, ...]`. `concept` lives in `body` only (not in `L.based_on` or `L.grounds`, mirroring `question.about_record` in Amendment 5).

### 3.3. Optional `concept_refs` on `kind: "claim"`

Under `r2r-audit-rules/4`, a `claim` line accepts one additional optional key, `concept_refs`:

Allowed keys of `claim` under `r2r-audit-rules/4`:
`kind`, `local_id`, `text`, `subject`, `predicate`, `object`, `stance`, `as_of`, `based_on`, `concept_refs`.

```json
{
  "kind": "claim",
  "local_id": "c1",
  "text": "Baicalin inhibits ferroptosis in hypoxic cardiac microvascular endothelial cells.",
  "subject": "baicalin",
  "predicate": "inhibits",
  "object": "ferroptosis",
  "stance": "reported",
  "based_on": ["o1"],
  "concept_refs": [
    {
      "concept": "cpt1",
      "polarity": "asserted",
      "scope": {"cell": "CMECs", "model": "hypoxia", "organ": "heart"}
    }
  ]
}
```

When `concept_refs` is absent, `claim` is byte-for-byte identical to 0.3.1. When `concept_refs` is present:
- `concept_refs` MUST be a JSON array of `1..=64` objects (empty `[]`, non-array, or `> 64` items → **`RECORD_FORM`**).
- Each element `concept_refs[i]` MUST be a JSON object with **exact keys** `["concept", "polarity", "scope"]` (missing or extra key → **`RECORD_FORM`**):
  - `concept`: `ref` string, resolved to an earlier accepted record with `kind == "concept"` (`UNRESOLVED_REFERENCE`, then `INVALID_CONCEPT_REF`);
  - `polarity`: formal polarity enum (`INVALID_POLARITY`);
  - `scope`: valid canonical scope map (`SCOPE_EMPTY` or `SCOPE_INVALID`).
- **Uniqueness within a claim:** No two entries in `claim.concept_refs` may share the same pair `(hex(concept_id), JCS(scope))`. Otherwise **`DUPLICATE_CONCEPT_REF`**.
  - *Note:* A single contrast claim MAY legitimately hold two entries for the same `concept` under **different** scopes (e.g., `{"organ": "heart", "cell": "CMECs"}` with `polarity: "excluded"` and `{"organ": "brain", "cell": "BMECs", "model": "OGD"}` with `polarity: "asserted"`, vector `V-CON-03`). Uniqueness of `(concept_id, JCS(scope))` ensures every `(claim, concept, scope)` triple maps to at most one unambiguous `polarity`.
- **Reference resolution order:** `based_on[0..]`, then `concept_refs[0].concept`, `concept_refs[1].concept`, ... in array order.
- **Kernel admission rule (in addition to J3):** at admission time `sbgk` checks visibility for every `concept_refs[i].concept` per section 3.1 (always visible when `allowed_records` is `None`; `issued.contains(&id) || own_prefix` when `allowed_records` is `Some(issued)`). Because `concept` has `grounded == false`, `sbgk` MUST NOT require `grounded == true` on `concept_refs[i].concept`.
- **Canonical `body`:** as before, plus `body.concept_refs[i].concept = "@" ‖ hex(concept_id)` for each entry `i`, preserving array order, `polarity`, and `scope`.
- **Leaf `L` fields (section 4):** unchanged from Amendment 5 — `concept_refs` lives in `body` only, and adds nothing to `L.based_on`, `L.grounds`, `L.terms`, `L.ends`, or J4a `dependencies`.

### 3.4. `kind: "same_as"`

Declares that two distinct `claim` records refer to the same `concept` under the exact same canonical `scope`, justified by one or more `asserted` byte-bound grounds.

```json
{
  "kind": "same_as",
  "local_id": "sa1",
  "from": "c1",
  "to": "c2",
  "concept": "cpt1",
  "scope": {"cell": "CMECs", "model": "hypoxia", "organ": "heart"},
  "grounds": [
    {"record": "o1", "polarity": "asserted"},
    {"record": "def1", "polarity": "asserted"}
  ]
}
```

| Field | Required | Type & constraints |
|---|---|---|
| `kind` | Yes | Exact string `"same_as"` |
| `local_id` | Yes | `string` |
| `from` | Yes | `ref` resolving to an earlier accepted record with `kind == "claim"` (`UNRESOLVED_REFERENCE`, then `SAME_AS_ENDPOINT_KIND`) |
| `to` | Yes | `ref` resolving to an earlier accepted record with `kind == "claim"` (`UNRESOLVED_REFERENCE`, then `SAME_AS_ENDPOINT_KIND`), and `to != from` (`SAME_AS_SELF_LINK`) |
| `concept` | Yes | `ref` resolving to an earlier accepted record with `kind == "concept"` (`UNRESOLVED_REFERENCE`, then `INVALID_CONCEPT_REF`) |
| `scope` | Yes | Valid canonical scope map (section 2.3; `{}` → `SCOPE_EMPTY`, malformed → `SCOPE_INVALID`) |
| `grounds` | Yes | JSON array of `1..=256` objects (`> 256` or non-array → `RECORD_FORM`; empty `[]` → `SAME_AS_UNGROUNDED`). Each element MUST be a JSON object with **exact keys** `["record", "polarity"]` (`RECORD_FORM`): `record` is a `ref` resolving to an earlier accepted record with `kind ∈ {"observe", "definition"}` (`UNRESOLVED_REFERENCE`, then `SAME_AS_GROUND_KIND`), and `polarity` is a valid polarity (`INVALID_POLARITY`) that MUST equal `"asserted"` (`SAME_AS_GROUND_POLARITY`). |

Closed object: no other keys are allowed (`RECORD_FORM`).

**Endpoint Concept, Scope, and Polarity Rules (checked for `from`, then `to`):**
For each endpoint claim `E` in `[from, to]`:
1. Let `M` be the list of entries in `E.concept_refs` (empty list if `E` has no `concept_refs`) whose resolved `concept_id == same_as.concept_id`.
2. If `M` is empty, fail with **`SAME_AS_CONCEPT_UNREFERENCED`**.
3. Search `M` for an entry `e` such that `scope_eq(e.scope, same_as.scope)` (section 2.3: exact equality of all axis keys and all axis values). If no such entry exists, fail with **`SAME_AS_SCOPE_MISMATCH`**.
4. By claim uniqueness (section 3.3), `e` is unique. Verify `e.polarity == "asserted"`. If `e.polarity` is `"negated"` or `"excluded"`, fail with **`SAME_AS_ENDPOINT_POLARITY`**.

- **Reference resolution order:** `from`, then `to`, then `concept`, then `grounds[0].record`, `grounds[1].record`, ... in array order.
- **Kernel admission rule (in addition to J3):** at admission time `sbgk` requires `from`, `to`, and every record in `grounds[].record` (each an `observe` or standing `definition`) to be currently standing (`grounded == true`; otherwise the kernel code `EVIDENCE_NOT_ACTIVE`) — NOT `concept`, whose `grounded` is always `false` — and requires `from`, `to`, `concept`, and `grounds[].record` to satisfy the task's visibility rule (with `concept` always visible when `allowed_records` is `None` per section 3.1).
- **Canonical `body`:** the line without `local_id`, with:
  - `body.from = "@" ‖ hex(from_id)`,
  - `body.to = "@" ‖ hex(to_id)`,
  - `body.concept = "@" ‖ hex(concept_id)`,
  - `body.scope` = validated scope map,
  - `body.grounds[k].record = "@" ‖ hex(ground_id)` (preserving `polarity` and order).
- **Leaf `L` fields (section 4):** `doc_id = null`, `quote = null`, `terms = []`, `text = null`, `stance = null`, `based_on = [hex(g.record) for g in grounds]`, `ends = [hex(from_id), "same_as", hex(to_id)]`, no `evidence`, `grounds = [{"id": hex(g), "evidence": <anchor>} if g is observe else {"id": hex(g)} for g in based_on]`.
- **No `links` entry:** accepting a `same_as` record does **NOT** insert a triple into `links` (section 1.1).

---

## 4. Record Identity, Leaf `L`, and J4a Projections

### 4.1. Record ID and Leaf `L` (Level J3)

The record ID formula of Amendment 3 (P3-7) is **unchanged**:
```
ordinal = 1 + number of records accepted earlier with the same (actor, directive)
id      = hex( SHA256( JCS( ["r2r.audit.record.v1", actor, directive, ordinal, body] ) ) )
```

The leaf object `L` of every accepted record keeps the exact key set of Amendment 3 (P3-7), `leaf = H("R2R-REC-LEAF/2", JCS(L))`:

| `kind` | `doc_id` / `quote` | `terms` | `text` | `stance` | `based_on` | `ends` | `evidence` | `grounds` |
|---|---|---|---|---|---|---|---|---|
| `concept` | `null` / `null` | `dedup([label, ...aliases])` | `null` | `null` | `[]` | `null` | omitted | omitted |
| `definition` | `null` / `null` | `[]` | `line.text` | `null` | `[hex(g), ...]` | `null` | omitted | `[{"id": hex(g), "evidence": <anchor>}, ...]` |
| `same_as` | `null` / `null` | `[]` | `null` | `null` | `[hex(g.record), ...]` | `[hex(from), "same_as", hex(to)]` | omitted | `[{"id": hex(g), ...}, ...]` |
| `claim` *(with or without `concept_refs`)* | `null` / `null` | `dedup([subject, object?])` | `line.text` | `line.stance` | `[hex(g), ...]` | `null` | omitted | `[{"id": hex(g), ...}, ...]` |

All other existing kinds (`observe`, `relation`, `hypothesis`, `question`, `done`) are unchanged.

### 4.2. Support Rule and Projections (Level J4a)

Extending Amendment 6 (P6-7 and P6-8), the status row `[hex(id), kind, grounded, established, fallen_by]` and dependency pairs `[hex(record), hex(ground)]` for the three new kinds are computed in record order as follows:

| `kind` | `grounded` | `established` | Direct grounds (for `fallen_by` and `dependencies`) | `structural` | `proof` |
|---|---|---|---|---|---|
| `concept` | `false` | `false` | `[]` (none) | `false` | `false` |
| `definition` | `based_on` is non-empty and every record in `based_on` is grounded | `false` | `based_on` | `based_on` non-empty and `structural` of every ground | `false` |
| `same_as` | `based_on` is non-empty, every record in `based_on` is grounded, and `from` and `to` are grounded | `false` | `based_on`, followed by `from` and `to` | `based_on` non-empty, `structural` of every ground, `structural(from)`, and `structural(to)` | `false` |

**Isolation invariant (Architect Option A):**
- **Kernel admission rules on existing kinds (`sbgk` only; NOT added as J3 checks in `yuce-verify`, preserving the P3-9 / P5-3 boundary):** under `r2r-audit-rules/4`, `sbgk` continues to enforce the existing ground/endpoint restrictions on the 6 legacy kinds:
  - `claim.based_on` accepts only `observe` or `claim`;
  - `relation.based_on` and `hypothesis.based_on` accept only `observe`;
  - `relation.from` and `relation.to` (and builder `add_link` endpoints in live `sbgk`) accept only `observe`, `claim`, `relation`, or `hypothesis` (never `question`, `done`, `concept`, `definition`, or `same_as`);
  - `done.answer_ids` accepts only `established` records (and `concept`, `definition`, `same_as` all have `established = false` and `proof = false`);
  - `question.about_record` under `r2r-audit-rules/4` continues to resolve to any earlier accepted record (including `concept`, `definition`, or `same_as`), while `yuce-observation-report/1` counts `questions_about_claims` strictly where the target has `kind == "claim"`.
- Consequently, withdrawing an observation that supports a `definition` or `same_as` flips `grounded` to `false` on that `definition` or `same_as` (recording the fallen ground in `fallen_by`), but **never** alters `grounded` or `established` on any `claim`, `relation`, `hypothesis`, `done`, or any `yuce-observation-report/1` counter (`affected`, `contested`, `key_conflicts`, `stale`, etc.) (vector `V-CON-05`).

---

## 5. Failure Codes and Exact Deterministic Check Order

### 5.1. Complete Failure Code Table

| Code | Level | Scope | Trigger condition |
|---|---|---|---|
| `RECORD_FORM` | J3 *(existing)* | Any line | Malformed JSON object, unknown `kind`, new kind or `claim.concept_refs` used under `r2r-audit-rules/3`, disallowed or missing key (including explicit `null` on the optional keys `concept.aliases` and `claim.concept_refs`; `null` on `definition.scope` is `SCOPE_INVALID`), wrong field type, length/count out of bounds, empty `claim.concept_refs: []`, or `relation.rel` outside `{"supports", "contradicts", "qualifies", "supersedes", "depends_on"}`. |
| `DUPLICATE_LOCAL_ID` | J3 *(existing, P4-2)* | Any line | `(actor, directive, local_id)` already belongs to an earlier accepted record of the journal. |
| `DEFINITION_UNGROUNDED` | J3 *(new)* | `definition` | `definition.based_on` is empty `[]`, OR any resolved record in `definition.based_on` has `kind != "observe"` (lacks direct byte-bound source evidence). |
| `SAME_AS_UNGROUNDED` | J3 *(new)* | `same_as` | `same_as.grounds` is empty `[]`. |
| `SCOPE_EMPTY` | J3 *(new)* | `definition`, `claim.concept_refs`, `same_as` | A `scope` field is an empty JSON object `{}`. |
| `SCOPE_INVALID` | J3 *(new)* | `definition`, `claim.concept_refs`, `same_as` | A `scope` field is not a JSON object, has `> 32` entries, has an axis key not matching `^[a-z][a-z0-9_]{0,63}$`, or has an axis value violating section 2.3 (length, control chars, leading/trailing/non-space/consecutive whitespace). |
| `INVALID_POLARITY` | J3 *(new)* | `claim.concept_refs`, `same_as.grounds` | A `polarity` field is not one of `"asserted"`, `"negated"`, `"excluded"`. |
| `UNRESOLVED_REFERENCE` | J3 *(existing)* | Any line with refs | Any reference in `based_on`, `from`, `to`, `answer_ids`, `about_record`, `concept`, `claim.concept_refs[].concept`, or `same_as.grounds[].record` does not resolve to a unique earlier accepted record. |
| `INVALID_CONCEPT_REF` | J3 *(new)* | `definition`, `claim.concept_refs`, `same_as` | A resolved `concept` reference points to an earlier accepted record whose `kind != "concept"`. |
| `DUPLICATE_CONCEPT_REF` | J3 *(new)* | `claim` | Two entries in `claim.concept_refs` resolve to the same `(concept_id, JCS(scope))` pair. |
| `SAME_AS_ENDPOINT_KIND` | J3 *(new)* | `same_as` | `same_as.from` or `same_as.to` resolves to a record whose `kind != "claim"`. |
| `SAME_AS_SELF_LINK` | J3 *(new)* | `same_as` | `same_as.from` and `same_as.to` resolve to the same record ID (`from_id == to_id`). |
| `SAME_AS_GROUND_KIND` | J3 *(new)* | `same_as` | Some `same_as.grounds[k].record` resolves to a record whose `kind` is not in `{"observe", "definition"}`. |
| `SAME_AS_GROUND_POLARITY` | J3 *(new)* | `same_as` | Some `same_as.grounds[k].polarity` is `"negated"` or `"excluded"` (`!= "asserted"`). |
| `SAME_AS_CONCEPT_UNREFERENCED` | J3 *(new)* | `same_as` | `same_as.from` or `same_as.to` has no `concept_refs` entry whose resolved concept equals `same_as.concept`. |
| `SAME_AS_SCOPE_MISMATCH` | J3 *(new)* | `same_as` | `same_as.from` or `same_as.to` references `same_as.concept`, but no `concept_refs` entry for that concept satisfies `scope_eq(entry.scope, same_as.scope)` (different value, extra axis, or missing axis). |
| `SAME_AS_ENDPOINT_POLARITY` | J3 *(new)* | `same_as` | The unique `concept_refs` entry matching `(same_as.concept, same_as.scope)` on `same_as.from` or `same_as.to` has `polarity != "asserted"` (`"negated"` or `"excluded"`). |
| `RECORD_ID_MISMATCH` | J3 *(existing)* | Any line | Recomputed record ID from canonical `body` does not equal `accepted[j]`. |
| `RECORDS_ROOT_MISMATCH` | J3 *(existing)* | Frame | Recomputed frame records Merkle root over leaves `L` does not equal `header.records_root`. |

Existing `observe` and document failure codes (`SOURCE_IDENTITY`, `UNKNOWN_DOCUMENT`, `QUOTE_NOT_IN_SOURCE`, `QUOTE_AMBIGUOUS`, `QUOTE_OUTSIDE_SCOPE`, `DOCUMENT_VERSION_MISMATCH`) and J4a codes (`PROJECTION_STATUS_MISMATCH`, `PROJECTION_DEPENDENCIES_MISMATCH`) remain unchanged.

### 5.2. Exact Per-Line Deterministic Check Order (J3)

For each accepted line `lines[j]` (`0 <= j < accepted.length`) of a `submit` group in frame `i >= 1`, checks run in this **exact order**; the first failure stops verification and is reported with `(level: "J3", frame: i, code)`:

1. **Step 1 — Rules gate & closed structural form (`RECORD_FORM`):**
   - Verify `lines[j]` is a JSON object with string `kind` and string `local_id` (for `concept`, `definition`, and `same_as`, `local_id` MUST also satisfy `string` of section 2.1; for the 6 legacy kinds, `typeof local_id === "string"` per Amendment 4 P4-5).
   - Apply `rules_version` gate: under `"r2r-audit-rules/3"`, permit only the 6 legacy kinds without `question.about_record` or `claim.concept_refs`. Under `"r2r-audit-rules/4"`, permit the 9 kinds (`observe`, `claim`, `relation`, `hypothesis`, `question`, `done`, `concept`, `definition`, `same_as`).
   - Verify all keys are in the allowed set for `kind` and all required keys are present (optional keys are optional by **key omission only**; explicit `null` is not allowed — see sections 2.3 and 3).
   - Verify primitive types and length/count bounds for non-scope, non-polarity fields:
     - `concept`: `label` is `text`; if key `aliases` is present, it is a JSON array of `0..=32` `text` items (`aliases: null` → `RECORD_FORM`).
     - `definition`: `concept` is `string`; `text` is `text`; `based_on` is a JSON array of `0..=256` `string` items (`[]` is deferred to Step 2).
     - `claim` (with optional `concept_refs`): legacy claim fields follow Amendment 3 J3-2 (`typeof === "string"` / array of strings); if key `concept_refs` is present, it is a JSON array of `1..=64` objects (`concept_refs: null` or `[]` → `RECORD_FORM`), each with exact keys `["concept", "polarity", "scope"]` where `concept` is `string`.
     - `same_as`: `from`, `to`, `concept` are `string`; `grounds` is a JSON array of `0..=256` objects (`[]` is deferred to Step 2), each with exact keys `["record", "polarity"]` where `record` is `string`.
     - `relation`: existing J3-2 checks plus `rel` MUST be in `{"supports", "contradicts", "qualifies", "supersedes", "depends_on"}` (never `"same_as"`, vector `V-CON-35`; enforced in J3-2 of `SPEC_INDEPENDENT_VERIFIER/9`).
     - Other existing kinds (`observe`, `hypothesis`, `question`, `done`): unchanged from Amendment 4 (P4-4/P4-5) and Amendment 5 (P5-2).
   - Otherwise fail with **`RECORD_FORM`**.

   **Step 1a — Per-task local ID uniqueness (`DUPLICATE_LOCAL_ID`, Amendment 4 P4-2):**
   - If an earlier accepted record with the same `(actor, directive)` already has `local_id == lines[j].local_id`, fail with **`DUPLICATE_LOCAL_ID`** (vector `V-CON-41`). (In `sbgk`, structural Step 1 MUST run before `DuplicateLocalId`, and `DuplicateLocalId` MUST run before Steps 2–5.)

2. **Step 2 — Non-empty grounds gate for `definition` and `same_as`:**
   - If `kind == "definition"` and `based_on.length == 0`: fail with **`DEFINITION_UNGROUNDED`**.
   - If `kind == "same_as"` and `grounds.length == 0`: fail with **`SAME_AS_UNGROUNDED`**.

3. **Step 3 — Syntactic `scope` and `polarity` validation (before reference resolution):**
   - If `kind == "definition"` and `scope` is present: validate `scope` (section 2.3) → **`SCOPE_EMPTY`** or **`SCOPE_INVALID`**.
   - If `kind == "claim"` and `concept_refs` is present: for `k = 0 .. concept_refs.length - 1`:
     1. validate `concept_refs[k].polarity` (section 2.2) → **`INVALID_POLARITY`**;
     2. validate `concept_refs[k].scope` (section 2.3) → **`SCOPE_EMPTY`** or **`SCOPE_INVALID`**.
   - If `kind == "same_as"`:
     1. validate `same_as.scope` (section 2.3) → **`SCOPE_EMPTY`** or **`SCOPE_INVALID`**;
     2. for `k = 0 .. grounds.length - 1`:
        - validate `grounds[k].polarity` (section 2.2) → **`INVALID_POLARITY`**.

4. **Step 4 — Reference resolution (`UNRESOLVED_REFERENCE`):**
   Resolve all record references against earlier accepted records in exact per-kind order:
   - `claim`: `based_on[0..]`, then `concept_refs[0..].concept` (`sbgk` resolves all of them before it judges any ground of a claim with `concept_refs`; a claim without `concept_refs` keeps the order of 0.3.1);
   - `definition`: `based_on[0..]`, then `concept`;
   - `same_as`: `from`, then `to`, then `concept`, then `grounds[0..].record`;
   - `relation`, `hypothesis`, `question`, `done`: unchanged (`based_on`, `from`, `to`, `answer_ids`, `about_record`).
   First failure → **`UNRESOLVED_REFERENCE`**.

5. **Step 5 — Semantic type, uniqueness, polarity, and scope-match checks:**
   - If `kind == "definition"`:
     1. For each resolved ground `g` in `based_on[0..]`: verify `g.kind == "observe"`. Otherwise **`DEFINITION_UNGROUNDED`**.
     2. Verify resolved `concept` has `kind == "concept"`. Otherwise **`INVALID_CONCEPT_REF`**.
   - If `kind == "claim"` and `concept_refs` is present:
     1. For `k = 0 .. concept_refs.length - 1`: verify resolved `concept_refs[k].concept` has `kind == "concept"`. Otherwise **`INVALID_CONCEPT_REF`**.
     2. For `k = 0 .. concept_refs.length - 1`: check that `(hex(concept_id_k), JCS(scope_k))` has not appeared at any earlier index `< k` in `concept_refs`. Otherwise **`DUPLICATE_CONCEPT_REF`**.
   - If `kind == "same_as"`:
     1. Verify resolved `from` has `kind == "claim"`, then resolved `to` has `kind == "claim"`. Otherwise **`SAME_AS_ENDPOINT_KIND`**.
     2. Verify `from_id != to_id`. Otherwise **`SAME_AS_SELF_LINK`**.
     3. Verify resolved `concept` has `kind == "concept"`. Otherwise **`INVALID_CONCEPT_REF`**.
     4. For `k = 0 .. grounds.length - 1`: verify resolved `grounds[k].record` has `kind ∈ {"observe", "definition"}`. Otherwise **`SAME_AS_GROUND_KIND`**.
     5. For `k = 0 .. grounds.length - 1`: verify `grounds[k].polarity == "asserted"`. Otherwise **`SAME_AS_GROUND_POLARITY`**.
     6. For endpoint `E` in `[from, to]` (checked `from` first, then `to`):
        - Let `M = [entry for entry in E.concept_refs if entry.concept_id == same_as.concept_id]`.
        - If `M` is empty: fail with **`SAME_AS_CONCEPT_UNREFERENCED`**.
        - Find `e` in `M` with `scope_eq(e.scope, same_as.scope)`. If none: fail with **`SAME_AS_SCOPE_MISMATCH`**.
        - If `e.polarity != "asserted"`: fail with **`SAME_AS_ENDPOINT_POLARITY`**.

6. **Step 6 — Source-byte checks for `observe` (unchanged J3-4..J3-6):**
   `UNKNOWN_DOCUMENT`, `QUOTE_NOT_IN_SOURCE`, `QUOTE_AMBIGUOUS`, `QUOTE_OUTSIDE_SCOPE`.

7. **Step 7 — Canonical `body` & Record ID check (`RECORD_ID_MISMATCH`):**
   Build canonical `body` (section 3), compute `id` (section 4.1), and verify `id == accepted[j]`. Otherwise **`RECORD_ID_MISMATCH`**.

8. **Step 8 — State update & Frame records root (`RECORDS_ROOT_MISMATCH`):**
   Store the accepted record (including its `kind`, `local_id`, `evidence` if `observe`, resolved `concept_refs` if `claim`, and leaf `L`). After all steps of frame `i`, compute the RFC 6962-like records Merkle root (`R2R-REC-LEAF/2` / `R2R-REC-NODE/2` / `R2R-REC-EMPTY/2`) and verify equality with `header.records_root`. Otherwise **`RECORDS_ROOT_MISMATCH`**.

---

## 6. Compatibility (0.3.1 vs 0.3.2)

This section is normative and MUST be preserved by both `sbgk` 0.3.2 and `yuce-verify` 0.3.2:

1. **Journals without new records or `claim.concept_refs` are byte-for-byte identical to 0.3.1.**
   - Every journal produced without emitting `concept`, `definition`, `same_as`, or `claim.concept_refs` produces identical frame bodies, record IDs, leaves `L`, `records_root`, `state_root`, `P.projections.status`, `P.projections.dependencies`, `seal_hash`, and `yuce-observation-report/1` bytes as release 0.3.1.
   - `yuce-verify` 0.3.1 (`SPEC_INDEPENDENT_VERIFIER/8`) MUST accept every such journal without modification.
2. **Journals containing any new record (`concept`, `definition`, `same_as`) or `claim.concept_refs` are refused by `yuce-verify` 0.3.1 and accepted ONLY by `yuce-verify` 0.3.2.**
   - `yuce-verify` 0.3.1 enforces the closed 6-kind table and closed 9-key `claim` shape of Amendment 5 (`SPEC_INDEPENDENT_VERIFIER/8`). Whenever level J3 runs (`yuce-verify journal --docs ...`, `yuce-verify cut ...`, or `yuce-verify report ...`) on a journal containing any `concept`, `definition`, `same_as` record or a `claim` carrying `concept_refs`, `yuce-verify` 0.3.1 refuses it at level J3 with **`RECORD_FORM`** (without `--docs`, `yuce-verify journal` checks J0–J2 only and reports `J3: NOT_CHECKED`, as for any J3 check per Amendment 3 P3-10).
   - This is the intended and correct behavior of `yuce-verify` 0.3.1: an older verifier MUST NOT silently accept record shapes whose byte-binding, scope, and polarity invariants it does not check. Verification of journals using v0.3.2 concept records requires `yuce-verify` 0.3.2 (`SPEC_INDEPENDENT_VERIFIER/9`).
3. **Replay and verification of old journals do not change.**
   - Every archived 0.2, 0.3.0, and 0.3.1 journal — including both `r2r-audit-rules/3` and `r2r-audit-rules/4` journals, and including journals containing legacy builder `add_link { rel: "same_as" }` and `set_link_status` commands — replays to the exact same `records_root`, `state_root`, `P.projections`, and verdict in `sbgk` 0.3.2 and `yuce-verify` 0.3.2 (vector `V-CON-06`).
   - Under `r2r-audit-rules/3`, all new record kinds and `claim.concept_refs` remain strictly forbidden (`RECORD_FORM`, vector `V-CON-34`).
4. **One class of old journal is judged differently by the kernel: a limit of keeping `r2r-audit-rules/4`.**
   - A replay by `sbgk` compares the outcome of every frame, and the refusal of a refused line is part of it. A journal of 0.3.0 or 0.3.1 under `r2r-audit-rules/4` in which a `submit` carried a line of kind `concept`, `definition` or `same_as`, or a `claim` with the key `concept_refs`, holds the refusal 0.3.1 gave that line. `sbgk` 0.3.2 accepts such a line or refuses it for another reason, so its replay of that journal diverges at that frame and the journal is refused. The genesis record names nothing but the rules version that could tell such a journal from one started by 0.3.2.
   - `yuce-verify` is not affected: J3 reads the accepted lines of a `submit` only.
   - No such line is in the 863 distinct journals of the development's archive (scan of 1 December 2026), the inputs of the verifier among them. The limit is therefore stated, not met.
   - So that every other refused line replays as it was, `sbgk` 0.3.2 words the refusal of an unknown kind and of an unknown field exactly as 0.3.1 did: the list of kinds in the first still names six, and the list of fields of a `claim` in the second still names nine.

---

## 7. Cross-Journal `same_as` (v0.3.2 vs Later Releases)

### 7.1. v0.3.2: Intra-Journal Wire Format + Cross-Journal Linkage via Delivered `yuce-export/1`

In v0.3.2, `same_as` references (`from`, `to`, `concept`, `grounds[].record`) resolve **strictly within a single journal**. Cross-journal equivalence in a multi-journal cut (`yuce-cut/1`) works **without changing `yuce-export/1` or `yuce-cut/1` (`B0`–`B4`)** by reusing the existing 0.3.1 delivered-export pattern:

1. Journal A exports standing claim `cA` in a standard `yuce-export/1` file (`Record <idA>: <text> ...`).
2. Journal B imports that export file as an ordinary source document (recorded as a `delivery` in `yuce-cut/1`).
3. Inside Journal B, an agent:
   - writes an `observe` record `o_exp` quoting the exact `Record <idA>: ...` paragraph from the delivered export document;
   - writes a local proxy `claim` `cA_proxy` with `based_on: ["o_exp"]` and its **own** `concept_refs: [{"concept": "cpt1", "polarity": "asserted", "scope": S}]`, with `polarity` and `scope` written out explicitly (Architect, 30 November 2026): a proxy claim is an ordinary `claim` of Journal B, nothing of Journal A is implied for it, and a proxy claim without `concept_refs` cannot be an endpoint of a `same_as` (`SAME_AS_CONCEPT_UNREFERENCED`);
   - writes a local `same_as` record linking `from: "cA_proxy"` to `to: "cB"` (Journal B's own claim carrying the matching `(cpt1, S, "asserted")` reference) with `grounds: [{"record": "o_exp", "polarity": "asserted"}, {"record": "oB", "polarity": "asserted"}]` (vector `V-CON-07`).
4. **End-to-end withdrawal propagation is already preserved:** if Journal A later withdraws the source behind `cA`, `yuce-cut/1` check `B4` ALREADY flags the delivered export in Journal B; once Journal B revokes `o_exp`, both `cA_proxy` and `same_as` fall deterministically in J4a.
5. **No bypass inside the proxy (Architect, 30 November 2026):** the proxy claim and the `same_as` that names it pass every check of sections 3.3, 3.4 and 5.2 exactly as any other `claim` and `same_as` of Journal B do. A proxy claim whose matching `concept_refs` entry has `polarity != "asserted"` is refused as an endpoint (`SAME_AS_ENDPOINT_POLARITY`), and one whose `scope` is not `scope_eq` to `same_as.scope` is refused (`SAME_AS_SCOPE_MISMATCH`): being a proxy relaxes nothing.
6. **Who carries polarity and scope across journals:** until `yuce-export/2`, the author of the proxy claim is responsible for carrying over the `polarity` and the `scope` that `cA` held in Journal A. Neither the kernel nor the verifier does it for the author, and neither checks that it was done faithfully (item 7).
7. **Honest verification boundary in v0.3.2 (`yuce-export/1` vs `yuce-export/2`):** because `yuce-export/1` exports standing `claim` text and quotes without `claim.concept_refs`, `yuce-verify` 0.3.2 (`B0`–`B4` + `J0`–`J4a`) proves that `o_exp` quotes an authentic standing export paragraph of Journal A, propagates withdrawals via `B4`, and enforces `scope_eq` and `polarity == "asserted"` between `cA_proxy`, `cB`, and `grounds` inside Journal B; it does **not** cross-check that the agent in Journal B transcribed the exact `scope` and `polarity` that `cA` held inside Journal A (just as J3 verifies quote bytes rather than an agent's semantic summary of a quote). In particular a claim that Journal A holds as `negated` or `excluded`, or under another scope, is exported like any standing claim, and nothing in 0.3.2 stops an author in Journal B from writing a proxy for it as `asserted`. Cryptographic cross-journal carriage of `concept_refs` requires `yuce-export/2` (deferred to v0.3.5).

### 7.2. Why Native Foreign-Journal `same_as` Pointers Are Deferred Out of v0.3.2

1. **Single-journal offline verifiability:** if `same_as` could directly name `{"journal": "A", "record": "<idA>"}`, then `yuce-verify journal B.wal --docs ...` could no longer verify `same_as` scope/polarity offline because Journal A's `claim.concept_refs` and `concept` records do not exist inside Journal B.
2. **Scope discipline for v0.3.2:** native foreign-journal `same_as` would require a new export format (`yuce-export/2` carrying `concept`, `definition`, and `concept_refs` in paragraphs) and new cut checks (`B5`) in `yuce-cut/1`. Keeping `same_as` intra-journal in 0.3.2 delivers the full typed format and deterministic H15/negation guards cleanly while deferring `yuce-export/2` to a future release (e.g., v0.3.5 alongside `r2r-audit-rules/5`) if multi-journal usage shows proxy claims have ergonomic friction.

---

## 8. Report Integration (`yuce-verify` 0.3.2)

- `verifier.spec`: `"SPEC_INDEPENDENT_VERIFIER/9"`.
- `levels.J3`: keeps its exact JSON shape `{"result": "PASS", "records": R, "quotes": Q}` (where `R` counts all accepted records of all 9 kinds, and `Q` counts `observe` quotes checked) or `{"result": "FAIL"}` with `first_failure = {"level": "J3", "frame": i, "code": "<CODE>"}`.
- `levels.J4a`: keeps its exact JSON shape; status rows and dependency pairs include `concept`, `definition`, and `same_as` per section 4.2.
- All exit codes (0 pass, 1 fail, 2 usage/read error, 3 incomplete) remain unchanged.

---

## 9. Test Vectors (`verifier/inputs/concepts/vectors.json`)

The canonical test vector suite lives at `verifier/inputs/concepts/vectors.json` (**189,688** bytes, SHA-256 **`dde74c1de3d314e3784f2e5a8787ac2724f2f73ab83303b7211c4eaf6840a694`**; non-`submit` frames use the exact command field names of Amendment 6 P6-3/P6-5/P6-6: `revoke_text.exact_quote` and `set_link_status.link`).

Against draft 1 (40 vectors), the record IDs, roots and projection hashes of `V-CON-01` … `V-CON-40` are unchanged. Three vectors changed otherwise, and six were added (`V-CON-41` … `V-CON-46`):
- `V-CON-05`, frame 2, and `V-CON-06`, frame 3, name their fields as Amendment 6 does;
- `V-CON-36`: the value of the unknown field `confidence` is the string `"high"`, where draft 1 had the number `0.99`. No frame of a `sbgk-session-log/3` journal holds a number that is not an integer (level J0), so the line of draft 1 could stand in no journal: the kernel refuses such a submit whole, before it reads a line.

All 46 vectors are computed three times with the same result: by the program of the author of this specification, by the program of its reviewer (the 40 of draft 1), and by the kernel (`crates/sbgk-core/tests/concepts_vectors.rs`).

Every vector in `vectors.json` is a self-contained mini-journal trace containing:
- `rules_version` (`"r2r-audit-rules/4"` or `"r2r-audit-rules/3"`),
- `documents` (`{doc_id: utf8_text}`),
- `frames` (sequence of `submit`, `add_link`, `set_link_status`, `revoke_text` operations, with precomputed `accepted` IDs and `records_root`),
- `expected` (`verdict`, `code`, `frame`, `line_index`, `legacy_v031_accepts`, and for every passing vector: exact `j3_frame_roots`, `j4a_status_rows`, `j4a_status_hash`, `j4a_dependencies`, `j4a_dependencies_hash`).

### 9.1. Vector Matrix (46 Vectors, 100% Failure Code Coverage)

| Vector ID | Category | Scenario / Trap | Expected |
|---|---|---|---|
| `V-CON-01` | positive | Happy path: `observe` (2 docs), `concept` with `aliases`, byte-bound `definition` with `scope`, two `claim`s with matching `concept_refs` (`asserted`), `same_as` grounded on `observe` + `definition` | `PASS` |
| `V-CON-02` | positive | Domain-neutral non-biomedical profile (`{"fiscal_year": "2026", "jurisdiction": "EU"}`) | `PASS` |
| `V-CON-03` | positive | Multi-scope contrast claim: Claim B has both `(cpt, {cell: CMECs, organ: heart}, excluded)` and `(cpt, {cell: BMECs, model: OGD, organ: brain}, asserted)`; `same_as` on brain scope succeeds | `PASS` |
| `V-CON-04` | positive | Global `definition` without optional `scope`, `concept` without `aliases`, short `@<16-hex>` reference | `PASS` |
| `V-CON-05` | positive | J4a withdrawal isolation: revoking `o3` in `study_b.txt` drops `c2.grounded` (`fallen_by: [o3]`) and `same_as.grounded` (`fallen_by: [o3, c2]`) to `false`, while `def_baicalin` (`grounded: true, established: false`) and Claim A (`c1`, `grounded: true, established: true`) remain standing | `PASS` |
| `V-CON-06` | compatibility | Legacy journal with raw `add_link { rel: "same_as" }` and `set_link_status: accepted`, zero new records (`legacy_v031_accepts: true`) | `PASS` |
| `V-CON-07` | positive | Cross-journal proxy pattern via delivered `yuce-export/1` document (`Record <id>: ...` quoted by `observe`, proxy `claim`, intra-journal `same_as`) | `PASS` |
| `V-CON-08` | negative | **G2 trap H15:** same substance (`baicalin`) & process, Claim A `{cell: CMECs, model: hypoxia, organ: heart}` vs Claim B `{cell: BMECs, model: OGD, organ: brain}` | `SAME_AS_SCOPE_MISMATCH` |
| `V-CON-09` | negative | Extra axis in endpoint `claim.concept_refs` scope (`{cell, model, organ}` vs `{model, organ}`) | `SAME_AS_SCOPE_MISMATCH` |
| `V-CON-10` | negative | Missing axis in endpoint `claim.concept_refs` scope (`{model, organ}` vs `{cell, model, organ}`) | `SAME_AS_SCOPE_MISMATCH` |
| `V-CON-11` | negative | Case mismatch in axis value (`"H9c2"` vs `"h9c2"`, exact byte equality required) | `SAME_AS_SCOPE_MISMATCH` |
| `V-CON-12` | negative | **G2 traps H21–H23:** `same_as.grounds[1]` has `polarity: "negated"` | `SAME_AS_GROUND_POLARITY` |
| `V-CON-13` | negative | **G2 traps H17/H19:** `same_as.grounds[1]` has `polarity: "excluded"` | `SAME_AS_GROUND_POLARITY` |
| `V-CON-14` | negative | **G2 traps H21–H23:** endpoint Claim B has `polarity: "negated"` on matching `(concept, scope)` | `SAME_AS_ENDPOINT_POLARITY` |
| `V-CON-15` | negative | **G2 traps H17/H19 & H15 contrast:** endpoint Claim B has `polarity: "excluded"` on matching `(concept, scope)` | `SAME_AS_ENDPOINT_POLARITY` |
| `V-CON-16` | negative | Empty `scope: {}` on `same_as` | `SCOPE_EMPTY` |
| `V-CON-17` | negative | Empty `scope: {}` on `claim.concept_refs[0]` | `SCOPE_EMPTY` |
| `V-CON-18` | negative | Empty `scope: {}` on `definition` | `SCOPE_EMPTY` |
| `V-CON-19` | negative | Invalid scope axis key (uppercase `"Organ"`) | `SCOPE_INVALID` |
| `V-CON-20` | negative | Invalid scope axis value (leading/trailing whitespace `" heart "`) | `SCOPE_INVALID` |
| `V-CON-21` | negative | Invalid scope type (JSON array `["heart"]` instead of object) | `SCOPE_INVALID` |
| `V-CON-22` | negative | Scope exceeds 32 axes (33 axes) | `SCOPE_INVALID` |
| `V-CON-23` | negative | Invalid `polarity` string (`"uncertain"`) | `INVALID_POLARITY` |
| `V-CON-24` | negative | Reference to non-existent concept (`"missing_cpt"`) | `UNRESOLVED_REFERENCE` |
| `V-CON-25` | negative | `concept` reference points to an `observe` record instead of a `concept` record | `INVALID_CONCEPT_REF` |
| `V-CON-26` | negative | Duplicate `(concept, scope)` entry inside one `claim.concept_refs` | `DUPLICATE_CONCEPT_REF` |
| `V-CON-27` | negative | `definition` without byte-bound support: empty `based_on: []` | `DEFINITION_UNGROUNDED` |
| `V-CON-28` | negative | `definition` without byte-bound support: `based_on` points to a `claim` instead of an `observe` | `DEFINITION_UNGROUNDED` |
| `V-CON-29` | negative | `same_as.from` points to an `observe` instead of a `claim` | `SAME_AS_ENDPOINT_KIND` |
| `V-CON-30` | negative | `same_as` self-link (`from == to`) | `SAME_AS_SELF_LINK` |
| `V-CON-31` | negative | `same_as` with empty `grounds: []` | `SAME_AS_UNGROUNDED` |
| `V-CON-32` | negative | `same_as.grounds[0].record` points to a `claim` instead of `observe` or `definition` | `SAME_AS_GROUND_KIND` |
| `V-CON-33` | negative | `same_as.to` claim has no `concept_refs` referencing `same_as.concept` | `SAME_AS_CONCEPT_UNREFERENCED` |
| `V-CON-34` | negative | New `concept` record used inside an `r2r-audit-rules/3` journal | `RECORD_FORM` |
| `V-CON-35` | negative | Legacy `relation` record attempting `rel: "same_as"` | `RECORD_FORM` |
| `V-CON-36` | negative | Closed shape violation: unknown extra field `"confidence"` on `same_as` | `RECORD_FORM` |
| `V-CON-37` | negative | Tampered `accepted[j]` record ID on a `same_as` line | `RECORD_ID_MISMATCH` |
| `V-CON-38` | negative | Tampered `records_root` on a frame containing `concept`, `definition`, and `same_as` | `RECORDS_ROOT_MISMATCH` |
| `V-CON-39` | negative | Precedence pin (Step 3 before Step 4): invalid `polarity` + unresolved `concept` in `claim.concept_refs` | `INVALID_POLARITY` |
| `V-CON-40` | negative | Precedence pin (Step 5.5 before Step 5.6): `negated` ground + H15 scope mismatch in `same_as` | `SAME_AS_GROUND_POLARITY` |
| `V-CON-41` | negative | Precedence pin (Step 1a before Steps 2 and 3): a `definition` that repeats the `local_id` of an accepted record of its task, with empty `based_on` and empty `scope` | `DUPLICATE_LOCAL_ID` |
| `V-CON-42` | negative | Explicit `null` on an optional key: `concept.aliases: null` | `RECORD_FORM` |
| `V-CON-43` | negative | Explicit `null` on an optional key: `definition.scope: null` | `SCOPE_INVALID` |
| `V-CON-44` | negative | Explicit `null` on an optional key: `claim.concept_refs: null` | `RECORD_FORM` |
| `V-CON-45` | negative | No Unicode normalization: an axis value with U+00E9 on one endpoint and with U+0065 U+0301 on the `same_as` | `SAME_AS_SCOPE_MISMATCH` |
| `V-CON-46` | positive | Legacy fields keep Amendment 4: a `claim` whose `text` holds a line feed, beside `concept`, `concept_refs` and `same_as` | `PASS` |

---

## 10. Resolved Design Decisions (30 November 2026)

The six questions of draft 1 were answered by the development and approved by the Architect on 30 November 2026.

1. **Q1 (`same_as.grounds[].record` allowed kinds):** Confirmed as **`observe | definition` only** (`claim` is excluded so every equivalence ground rests directly on verified source bytes).
2. **Q2 (Live `add_link { rel: "same_as" }` in `sbgk` 0.3.2):** Confirmed **permitted in 0.3.2 with unchanged behavior** (zero effect on kernel decisions) and **marked deprecated** in section 1.2 for removal under `r2r-audit-rules/5` in v0.3.5.
3. **Q3 (Verifier report spec identifier):** Confirmed **`SPEC_INDEPENDENT_VERIFIER/9`**, keeping `levels.J3` (`records`, `quotes`) unchanged.
4. **Q4 (Cross-journal `same_as`):** Confirmed **intra-journal `same_as` + `yuce-export/1` proxy claim pattern** per section 7, without `yuce-export/2` in v0.3.2.
5. **Q5 (`concept.label` non-uniqueness):** Confirmed **non-unique `label` allowed**; concepts are distinguished by `ConceptID` and byte-bound `definition` records to prevent homonym collapse.
6. **Q6 (J4a `established = false` for new kinds):** Confirmed **`established = false` (and `proof = false`)** for `concept`, `definition`, and `same_as` in v0.3.2.

Two clarifications of the Architect of the same day are written into the text:

- **The proxy claim of the cross-journal pattern (to Q4):** it carries its own `concept_refs` with explicit `polarity` and `scope`, is checked like any other claim, and the responsibility for carrying both over from the export of Journal A lies with its author until `yuce-export/2` (section 7.1, items 3 and 5–7).
- **Comparison of `scope` values and Unicode:** `scope_eq` compares raw UTF-8 bytes, case-sensitively, with no Unicode normalization in the kernel or in the verifier (section 2.3).

**Code review of 1 December 2026 (Codex, PR 88):** three sentences on the kernel's admission were written down — duplicate keys on live input (section 2.3), the kernel code of a ground that does not stand (sections 3.2 and 3.4), and the order in which `sbgk` resolves the references of a claim with `concept_refs` (section 5.2, step 4). No rule of J3 or J4a changed, and the vectors are unchanged.
