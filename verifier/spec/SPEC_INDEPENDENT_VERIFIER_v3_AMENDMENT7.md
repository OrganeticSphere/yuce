# Amendment 7 to the specification of the independent journal verifier, version 3: the rules `r2r-audit-rules/5`

OrganeticSphere, 9 December 2026. Written from the kernel code of branch `claude/pinned-quote-any-of`, for two limits found on outside data (ChronoMedKG 2.5, 9 December 2026):

- a quote that occurs more than once in its document could be neither observed nor withdrawn at one occurrence;
- a claim fell when any one of its grounds fell, even when another source still held it.

**Status: draft 1**, for the architect and for Codex's review. It applies together with specification version 3, amendments 1–6 and `SPEC_CONCEPTS_AND_SCOPED_SAME_AS_v1`. Where amendment 7 differs from their text, amendment 7 applies.

**Identifier.** Specification version 3 with amendments 1–7 and `SPEC_CONCEPTS_AND_SCOPED_SAME_AS_v1` is `SPEC_INDEPENDENT_VERIFIER/10`.

**What does not change.**
- The journal format, the root format and the seal format do not change.
- A journal that names the rules 3 or 4 has the outcome it had under amendment 6 at every level.
- A verifier of `SPEC_INDEPENDENT_VERIFIER/9` refuses a journal of the rules 5 at J2 with `GENESIS_FORMAT`: a loud refusal, never a silent wrong verdict.

---

## P7-1. The rules 5

- `rules_version` of a genesis record is one of `r2r-audit-rules/3`, `r2r-audit-rules/4`, `r2r-audit-rules/5`. Any other value is `GENESIS_FORMAT`, as in P5-1.
- The rules 5 are the rules 4 with the additions of P7-2 to P7-4. Everything amendment 5 and the concepts specification say of the rules 4 holds under the rules 5.
- Under the rules 3 and 4, `quote_at` is no key of an `observe` line and `basis_rule` is no key of a `claim` line: a line with one is `RECORD_FORM` (J3-2).

## P7-2. An observation may name its occurrence (`quote_at`)

Under the rules 5 an `observe` line may have the key `quote_at`.

**Form (J3-2).** `quote_at` is a whole number from 0, a safe integer. Otherwise `RECORD_FORM`.

**The quote check (J3-4).** With `quote_at = p` and the quote bytes `q`:
- the bytes of the current version of the document at `[p, p + |q|)` must equal `q`. Otherwise `QUOTE_NOT_IN_SOURCE`;
- the span is `[p, p + |q|)`. The quote need not be unique in the document;
- the scope check, the anchor and the evidence of P3-8 are then exactly as for a unique quote.

Without `quote_at` the check is unchanged: no occurrence is `QUOTE_NOT_IN_SOURCE`, more than one is `QUOTE_AMBIGUOUS`.

**The record id.** `quote_at` is a key of the line. It stays in the body and enters the record id (P3-7) like any other key.

## P7-3. A withdrawal may name one occurrence

J4a keeps one more map: `withdrawn_at[D]`, the occurrences of document `D` withdrawn on their own. The identity of each occurrence is the version and the whole byte range, including its end. Keep its bytes for re-close. Ranges sharing a start are separate withdrawals. Repeating the same range is a repeat even if another range starts there.

The state root's `withdrawn` leaf at `[D, version, start]` holds one SHA-256 of the closed bytes for a single range, or an array of the hashes in byte-text order when several ranges share that start.

**`hits_at(D, s, e)`** — the observations bound to document `D`:
- whose bound version equals the current version of `D`;
- whose anchor id is not in `revoked`;
- whose span `[a, b)` overlaps `[s, e)`: `a < e` and `s < b`.

**`close_at(D, v, s, T, H)`** — add the anchor id of every observation in `H` to `revoked`, with the reason `withdrawn`; add `(v, s, T)` to `withdrawn_at[D]`.

**`revoke_text {doc_id: D, exact_quote: T, quote_at: s}` that ran** (rules 5): with `v` the current version of `D`, `close_at(D, v, s, T, hits_at(D, s, s + |T|))`. The other occurrences of `T` stay open. Without `quote_at`, P6-5 holds unchanged.

**`revoke {record: R}` that ran**, when `R`'s line named `quote_at` and `R` is bound to the current version `v` of its document `D`, with `T` its quote bytes and `[s, e)` its span:
1. if `T` is not in `withdrawn[D]` and `(v, s, T)` is not in `withdrawn_at[D]`: `close_at(D, v, s, T, hits_at(D, s, e))`;
2. add the anchor id of `R` to `revoked` with the reason `revoked`, if it is not there yet.

Any other `revoke` is P6-5, unchanged. An observation that named its occurrence on an earlier version withdraws its whole text, as before.

**The re-close step of `put_document {doc_id: D}`**, after the step of P6-5:
- for each `(v', s, T)` in `withdrawn_at[D]` whose `v'` is not the new current version, and whose `T` is not in `withdrawn[D]`: `close(D, T, hits(D, T))`;
- each `T` once, in the order of its bytes.

The reason: an occurrence of other bytes cannot be told among the occurrences of these. So its text closes whole, and nothing withdrawn comes back.

## P7-4. A claim may rest on alternatives (`basis_rule`)

Under the rules 5 a `claim` line may have the key `basis_rule`.

**Form (J3-2).**
- `basis_rule` is `"all"` or `"any"`. Otherwise `RECORD_FORM`.
- With `"any"`, `based_on` must resolve to at least two distinct records. Otherwise `RECORD_FORM`.
- `"all"` is the rule without the key.

**The support rule (P6-7).** For a claim whose line says `basis_rule: "any"`, read "some record" for "every record" in its own rules:
- `grounded`: `based_on` is not empty, and **some** record in it is grounded;
- `structural`: **some** ground is structural;
- `proof`: **some** ground has `proof`.

Every other kind, and every claim without `"any"`, keeps the rules of P6-7.

**The rows (P6-8) do not change their form.** The row of a claim on alternatives that stands with a fallen ground names that ground in its fifth member, `fallen`. This is the only standing row whose `fallen` is not empty. It is what the kernel's reading tools show as `lost_grounds`, or as `weakened`.

## P7-5. The input

`inputs/valid/rules5-pinned-any.wal` was written by `sbgk audit-stream` (kernel test `a_journal_of_the_rules_5_names_occurrences_and_alternatives`). Its documents come in its own frames. It holds:
- two observations of one repeated quote, each at its occurrence;
- a claim on alternatives over two sources, a claim on both, and a claim on the claim on alternatives;
- a withdrawal of one occurrence, and a withdrawal of one of the two sources;
- a seal before the withdrawals and one after.

A verifier of this amendment passes it at every level, J4a at both seals included.

## P7-6. What J3 still does not check

As under amendment 6, J3 does not check that a new quote leaves withdrawn text alone (the kernel's `EVIDENCE_REVOKED`). This holds for an occurrence withdrawn on its own too.

## P7-7. The builder's `add_link` with `same_as` stays

`SPEC_CONCEPTS_AND_SCOPED_SAME_AS_v1`, section 1.2, marked the builder command `add_link {rel: "same_as"}` deprecated "for removal under `r2r-audit-rules/5` in v0.3.5". The rules 5 of this amendment do not remove it: the graph builder still proposes such links. Under the rules 5 it is permitted, and replayed and verified, exactly as under the rules 4 (vector `V-CON-06`). Its removal goes with a later version of the rules. **For the architect:** this changes the plan that section states, and needs his word.

## P7-8. The paragraph of an export names the grounds that stand

`SPEC_CUT_AND_BUNDLE_v1`, section 2.2: the paragraph of a claim names the claims and the quotes it rests on. From this amendment it names **only those that stand at the seal of the export**.
- For a claim on every ground nothing changes: it stands at a seal only while every ground does. No paragraph of a journal of the rules 3 or 4 changes.
- A claim on alternatives that stands with a withdrawn alternative is exported with the alternatives that hold it. Its withdrawn quote does not leave the journal in another party's export.

Both the kernel (`audit-cut export`) and the cut check (`EXPORT_MISMATCH`) build the paragraph this way. The kernel exports standing claims only. The cut check applies the rule only to a claim that stands at the seal; the paragraph of a claim that does not stand (`EXPORT_NOT_STANDING`) still names every ground, as before.
