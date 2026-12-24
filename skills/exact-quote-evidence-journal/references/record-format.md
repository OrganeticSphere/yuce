# Record format

A file for `yuce audit-stream submit --lines` holds a JSON array, or one JSON object per line, at most 256 of them. UTF-8, no byte order mark.

## observe: an exact quote

| Field | Required | Meaning |
|---|---|---|
| `kind` | yes | `"observe"` |
| `local_id` | yes | your short name for it, used once within a `--task` |
| `doc_id` | yes | the name given in `put` |
| `exact_quote` | yes | the passage, character for character (must occur once in the file unless `quote_at` is given) |
| `quote_at` | no | integer `0` or greater: UTF-8 byte offset where this occurrence starts in the file, when `exact_quote` repeats |

A quote over several lines needs the line breaks of the file: `\n`, or `\r\n` in many files made on Windows. It is often easier to take a
piece that lies on one line.

## claim: a statement

| Field | Required | Meaning |
|---|---|---|
| `kind` | yes | `"claim"` |
| `local_id` | yes | your short name for it |
| `text` | yes | one full sentence, understandable without the source |
| `subject` | yes | what it is about, for example `"return window"` |
| `object` | recommended | what is said about it, for example `"30 days"` |
| `stance` | yes | see below |
| `based_on` | yes | 1 to 256 names of quotes or claims (at least 2 distinct grounds when `basis_rule` is `"any"`) |
| `basis_rule` | no | `"all"` (default: every ground is required) or `"any"` (alternatives: stands while at least one ground stands) |

Stances: `reported` (the source says so; use this one unless another clearly fits), `confirmed`, `refuted`, `qualified`, `superseded`, `open`,
`unknown`. A stance is a label for the reader: it does not change what stands and what falls.

## question: something the sources leave open

```json
{"kind": "question", "local_id": "g1", "text": "Does the return window apply to sale items?",
 "about": ["sale items"], "needed": "the terms for sale items"}
```

## Naming earlier records

- In the same `--task`: by `local_id`, also when the record was sent in an earlier file.
- From another `--task`: by `@` and the id that `accepted` returned for it, for example `"based_on": ["@ebf3763f03090e44"]`. The first 16
  characters of the id are enough, and the `@` is required. `accepted` lists the ids in the order of your lines.

## Reading the journal

Each command checks the journal first and prints one JSON document.

| Command | Answer |
|---|---|
| `yuce audit-read status --wal W` | counts: what stands, what fell |
| `yuce audit-read active-claims --wal W` | the claims that stand |
| `yuce audit-read fallen --wal W` | the claims that lost support (`rows`), why, and standing `any`-of claims that lost an alternative (`weakened`) |
| `yuce audit-read record --wal W --record @ID` | one record with its quote or its grounds |
| `yuce audit-read dependents --wal W --record @ID` | what rests on a record |
| `yuce audit-verify --wal W` | `VERIFIED` or `REFUSED` for the whole journal |

Exit codes: 0 done, 1 refused by the check, 2 wrong command or file.
