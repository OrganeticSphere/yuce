//! Strict, stateless shapes for swarm records. Reference resolution, source dates, quote binding and `done` proof belong
//! to `AuditState`. The schema's `x-maxUtf8Bytes` and `x-calendar` annotations describe checks the kernel also enforces.

use super::{RecordId, RecordKind};
use crate::error::{Code, KResult, KernelError};
use crate::hash::sha256;
use crate::jcs::to_jcs;
use crate::session::{MAX_QUOTE, MAX_REFS, MAX_STR};
use serde_json::{json, Map, Value};

pub(crate) const MAX_TEXT_CHARS: usize = 240;
/// The bounds of the concept records of 0.3.2 (`SPEC_CONCEPTS_AND_SCOPED_SAME_AS_v1`, sections 2.3 and 3).
const MAX_ALIASES: usize = 32;
const MAX_CONCEPT_REFS: usize = 64;
const MAX_SCOPE_AXES: usize = 32;
const MAX_AXIS_KEY_BYTES: usize = 64;
const MAX_AXIS_VALUE_BYTES: usize = 256;
/// The three values of a polarity. Only the first lets a ground or an endpoint carry a `same_as`.
pub(crate) const ASSERTED: &str = "asserted";
const POLARITIES: [&str; 3] = [ASSERTED, "negated", "excluded"];
const STANCES: [&str; 7] = ["reported", "confirmed", "refuted", "qualified", "superseded", "open", "unknown"];
// Identity/duplicate proposals belong to the builder's operations, not a swarm relation record.
const SWARM_RELATIONS: [&str; 5] = ["supports", "contradicts", "qualifies", "supersedes", "depends_on"];
/// Rules 5: how the grounds of a claim hold it. `all` (the rule without the field): every ground stands; `any`: one does.
const BASIS_RULES: [&str; 2] = ["all", "any"];

#[derive(Debug, Clone)]
pub(crate) struct ParsedRecord {
    pub kind: RecordKind,
    pub local_id: String,
    pub body: Value,
    pub terms: Vec<String>,
    pub text: Option<String>,
    pub stance: Option<String>,
    pub based_on: Vec<String>,
    pub ends: Option<(String, String, String)>,
    /// Rules 4: the record a question is about, as its line names it.
    pub about_record: Option<String>,
    /// 0.3.2: the concept a definition or a `same_as` names.
    pub concept: Option<String>,
    /// 0.3.2: the scope of a `same_as`, or of a definition that has one, as the line gives it (not yet checked).
    pub scope: Option<Value>,
    /// 0.3.2: the references of a claim to concepts, in the order of the line.
    pub concept_refs: Vec<ConceptRef>,
    /// 0.3.2: the grounds of a `same_as`, each with its polarity as the line gives it (not yet checked).
    pub grounds: Vec<(String, Value)>,
    /// Rules 5: the byte offset an observation names for the start of its quote in the current version of its document.
    pub quote_at: Option<usize>,
}

/// One entry of `claim.concept_refs` as its line gives it: the name of the concept, and a polarity and a scope that are not
/// yet checked.
#[derive(Debug, Clone)]
pub(crate) struct ConceptRef {
    pub concept: String,
    pub polarity: Value,
    pub scope: Value,
}

fn bad(field: &str, message: impl Into<String>, expected: Value) -> KernelError {
    KernelError::new(Code::BadField, message).field(field).expected(expected)
}

fn required<'a>(m: &'a Map<String, Value>, field: &str) -> KResult<&'a Value> {
    m.get(field).ok_or_else(|| KernelError::new(Code::MissingField, format!("missing '{field}'")).field(field).expected(json!({"required": field})))
}

fn string(v: &Value, field: &str, max_bytes: usize, max_chars: usize) -> KResult<String> {
    let expected = json!({"type": "string", "minLength": 1, "maxLength": max_chars, "x-maxUtf8Bytes": max_bytes});
    let s = v.as_str().ok_or_else(|| bad(field, format!("'{field}' must be a string"), expected.clone()))?;
    if s.is_empty() || s.len() > max_bytes || s.chars().count() > max_chars {
        return Err(bad(field, format!("'{field}' is empty or exceeds its character/UTF-8 byte bound"), expected));
    }
    Ok(s.to_string())
}

/// A control character as the specification of concepts lists them (section 2.1).
fn is_control(c: char) -> bool {
    matches!(c, '\u{0}'..='\u{1f}' | '\u{7f}'..='\u{9f}')
}

/// White space as Amendment 3 (P3-1) of the verifier's specification lists it.
fn is_white_space(c: char) -> bool {
    matches!(
        c,
        '\u{9}'..='\u{d}' | ' ' | '\u{85}' | '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
    )
}

/// The `string` of the concept records (section 2.1), and with `max_chars` of 240 their `text`: 1..=1024 UTF-8 bytes, no
/// control character, and a character that is no white space. The six kinds of 0.3.1 keep `string` above: a journal of theirs
/// holds a line feed in a claim text, and stays what it was (review finding C-PR88-01).
fn concept_string(v: &Value, field: &str, max_chars: usize) -> KResult<String> {
    let s = string(v, field, MAX_STR, max_chars)?;
    if s.chars().any(is_control) || s.chars().all(is_white_space) {
        return Err(bad(
            field,
            format!("'{field}' holds a control character or nothing but white space"),
            json!({"type": "string", "minLength": 1, "maxLength": max_chars, "x-maxUtf8Bytes": MAX_STR, "x-noControlCharacters": true}),
        ));
    }
    Ok(s)
}

fn concept_str(m: &Map<String, Value>, field: &str) -> KResult<String> {
    concept_string(required(m, field)?, field, MAX_STR)
}

fn concept_text(m: &Map<String, Value>, field: &str) -> KResult<String> {
    concept_string(required(m, field)?, field, MAX_TEXT_CHARS)
}

/// An array of objects, each with exactly the keys `keys`: the entries of `claim.concept_refs` and of `same_as.grounds`.
fn objects<'a>(v: &'a Value, field: &str, min: usize, max: usize, keys: &[&str]) -> KResult<Vec<&'a Map<String, Value>>> {
    let expected = json!({"type": "array", "minItems": min, "maxItems": max, "items": {"type": "object", "required": keys, "additionalProperties": false}});
    let a = v.as_array().ok_or_else(|| bad(field, format!("'{field}' must be an array of objects"), expected.clone()))?;
    if a.len() < min || a.len() > max {
        return Err(bad(field, format!("'{field}' must contain {min}..{max} items"), expected));
    }
    a.iter()
        .enumerate()
        .map(|(i, entry)| {
            let entry = entry.as_object().filter(|o| o.len() == keys.len() && keys.iter().all(|k| o.contains_key(*k)));
            entry.ok_or_else(|| bad(&format!("{field}[{i}]"), format!("an entry of '{field}' is an object with exactly the keys {keys:?}"), expected.clone()))
        })
        .collect()
}

/// A scope (section 2.3): an object of 1..=32 axes. A key is `[a-z][a-z0-9_]{0,63}`. A value is a string of 1..=256 UTF-8
/// bytes without a control character, without white space at either end, and with no white space inside but single spaces.
/// Nothing of it is normalized: two values are one value when their bytes are.
fn check_scope(scope: &Value, field: &str) -> KResult<()> {
    let invalid = |why: &str| KernelError::new(Code::ScopeInvalid, format!("'{field}' is no scope: {why}")).field(field);
    let axes = scope.as_object().ok_or_else(|| invalid("a scope is an object of axes"))?;
    if axes.is_empty() {
        return Err(KernelError::new(Code::ScopeEmpty, format!("'{field}' has no axis: a scope names at least one")).field(field));
    }
    if axes.len() > MAX_SCOPE_AXES {
        return Err(invalid("more than 32 axes"));
    }
    for (key, value) in axes {
        let bytes = key.as_bytes();
        let key_ok = !bytes.is_empty()
            && bytes.len() <= MAX_AXIS_KEY_BYTES
            && bytes[0].is_ascii_lowercase()
            && bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_');
        if !key_ok {
            return Err(invalid("the name of an axis is a lowercase letter and then lowercase letters, digits and '_', 64 at most"));
        }
        let value = value.as_str().ok_or_else(|| invalid("the value of an axis is a string"))?;
        let ends = |c: Option<char>| c.is_some_and(is_white_space);
        if value.is_empty()
            || value.len() > MAX_AXIS_VALUE_BYTES
            || value.chars().any(is_control)
            || ends(value.chars().next())
            || ends(value.chars().next_back())
            || value.chars().any(|c| c != ' ' && is_white_space(c))
            || value.contains("  ")
        {
            return Err(invalid(
                "the value of an axis is 1..=256 UTF-8 bytes without a control character, without white space at its ends and with single spaces only",
            ));
        }
    }
    Ok(())
}

fn check_polarity(polarity: &Value, field: &str) -> KResult<()> {
    if polarity.as_str().is_some_and(|p| POLARITIES.contains(&p)) {
        return Ok(());
    }
    Err(KernelError::new(Code::InvalidPolarity, format!("'{field}' is none of {POLARITIES:?}")).field(field).expected(json!({"enum": POLARITIES})))
}

/// Whether two checked scopes are one scope: the same axes with the same values, byte for byte. No case is folded and no
/// Unicode form is normalized (the Architect, 30.11.2026): `"H9c2"` is not `"h9c2"`, and U+00E9 is not U+0065 U+0301.
pub(crate) fn scope_eq(a: &Value, b: &Value) -> bool {
    a.is_object() && a == b
}

/// Steps 2 and 3 of the check order of the specification (section 5.2), which come after the uniqueness of the local id and
/// before any reference is resolved: a definition and a `same_as` have a ground, and every scope and every polarity of the
/// line is well formed. A line of the six kinds of 0.3.1 without `concept_refs` passes untouched.
pub(crate) fn check_grounds_scopes_polarities(p: &ParsedRecord) -> KResult<()> {
    match p.kind {
        RecordKind::Definition => {
            if p.based_on.is_empty() {
                return Err(KernelError::new(Code::DefinitionUngrounded, "a definition rests on at least one quote").field("based_on"));
            }
            p.scope.as_ref().map_or(Ok(()), |scope| check_scope(scope, "scope"))
        }
        RecordKind::Claim => p.concept_refs.iter().enumerate().try_for_each(|(k, entry)| {
            check_polarity(&entry.polarity, &format!("concept_refs[{k}].polarity"))?;
            check_scope(&entry.scope, &format!("concept_refs[{k}].scope"))
        }),
        RecordKind::SameAs => {
            if p.grounds.is_empty() {
                return Err(KernelError::new(Code::SameAsUngrounded, "a same_as has at least one ground").field("grounds"));
            }
            check_scope(p.scope.as_ref().unwrap_or(&Value::Null), "scope")?;
            p.grounds.iter().enumerate().try_for_each(|(k, (_, polarity))| check_polarity(polarity, &format!("grounds[{k}].polarity")))
        }
        _ => Ok(()),
    }
}

fn str_field(m: &Map<String, Value>, field: &str) -> KResult<String> {
    string(required(m, field)?, field, MAX_STR, MAX_STR)
}

fn optional_str(m: &Map<String, Value>, field: &str) -> KResult<Option<String>> {
    m.get(field).map(|v| string(v, field, MAX_STR, MAX_STR)).transpose()
}

fn text_field(m: &Map<String, Value>, field: &str) -> KResult<String> {
    string(required(m, field)?, field, MAX_STR, MAX_TEXT_CHARS)
}

fn strings(m: &Map<String, Value>, field: &str, min: usize, required_field: bool) -> KResult<Vec<String>> {
    let Some(v) = m.get(field) else {
        if required_field {
            required(m, field)?;
        }
        return Ok(Vec::new());
    };
    let expected = json!({"type": "array", "minItems": min, "maxItems": MAX_REFS, "items": {"type": "string"}});
    let a = v.as_array().ok_or_else(|| bad(field, format!("'{field}' must be an array of strings"), expected.clone()))?;
    if a.len() < min || a.len() > MAX_REFS {
        return Err(bad(field, format!("'{field}' must contain {min}..{MAX_REFS} items"), expected));
    }
    a.iter().enumerate().map(|(i, v)| string(v, &format!("{field}[{i}]"), MAX_STR, MAX_STR)).collect()
}

fn enum_field(m: &Map<String, Value>, field: &str, allowed: &[&str]) -> KResult<String> {
    let s = str_field(m, field)?;
    if !allowed.contains(&s.as_str()) {
        return Err(bad(field, format!("'{field}' is not an allowed value"), json!({"enum": allowed})));
    }
    Ok(s)
}

fn check_date(m: &Map<String, Value>) -> KResult<()> {
    let Some(v) = m.get("as_of").filter(|v| !v.is_null()) else { return Ok(()) };
    let n = v.as_u64().filter(|_| v.is_u64() || v.is_i64());
    let valid = n.is_some_and(|n| {
        let year = n / 10_000;
        let month = n / 100 % 100;
        let day = n % 100;
        let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
        let days = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => 0,
        };
        (1..=9999).contains(&year) && day >= 1 && day <= days
    });
    if !valid {
        return Err(bad(
            "as_of",
            "as_of must be null or an integer encoding a valid Gregorian date YYYYMMDD",
            json!({"type": ["integer", "null"], "x-calendar": "YYYYMMDD"}),
        ));
    }
    Ok(())
}

/// Parse six strict record shapes without resolving a reference or changing any state, under the newest rules.
#[cfg(test)]
pub(crate) fn parse(v: &Value) -> KResult<ParsedRecord> {
    parse_under(v, 4)
}

/// `parse` under the rules a journal names (3 or 4): rules 4 give a question the optional `about_record` and, since 0.3.2, the
/// kinds `concept`, `definition` and `same_as` and the optional `concept_refs` of a claim.
///
/// This is step 1 of the check order of the specification of concepts (section 5.2): the closed form of a line. It leaves the
/// scopes, the polarities and the emptiness of the grounds of the new kinds to `check_grounds_scopes_polarities`, which runs
/// after the local id is known to be new.
///
/// What a refusal says of a line that 0.3.1 refused is byte for byte what 0.3.1 said: a replay of a journal compares the
/// outcome of every frame, the refusal of a line with it. So the refusal of an unknown kind still lists the six kinds, and
/// the refusal of an unknown field of a claim still lists its nine fields.
pub(crate) fn parse_under(v: &Value, rules: u8) -> KResult<ParsedRecord> {
    let m = v.as_object().ok_or_else(|| KernelError::new(Code::BadJson, "a record must be a JSON object"))?;
    let k = str_field(m, "kind")?;
    let kind = RecordKind::parse(&k)
        .filter(|kind| rules >= 4 || !kind.is_concept_kind())
        .ok_or_else(|| bad("kind", "unknown record kind", json!({"enum": ["observe", "claim", "relation", "hypothesis", "question", "done"]})))?;
    let allowed: &[&str] = match kind {
        RecordKind::Observe => &["kind", "local_id", "doc_id", "exact_quote", "terms"],
        RecordKind::Claim => &["kind", "local_id", "text", "subject", "predicate", "object", "stance", "as_of", "based_on"],
        RecordKind::Relation => &["kind", "local_id", "from", "rel", "to", "based_on"],
        RecordKind::Hypothesis => &["kind", "local_id", "text", "falsifier", "subject", "stance", "based_on"],
        RecordKind::Question if rules >= 4 => &["kind", "local_id", "text", "about", "needed", "about_record"],
        RecordKind::Question => &["kind", "local_id", "text", "about", "needed"],
        RecordKind::Done => &["kind", "local_id", "rq_id", "directive_id", "answer_ids", "outcome", "text"],
        RecordKind::Concept => &["kind", "local_id", "label", "aliases"],
        RecordKind::Definition => &["kind", "local_id", "concept", "text", "scope", "based_on"],
        RecordKind::SameAs => &["kind", "local_id", "from", "to", "concept", "scope", "grounds"],
    };
    // rules 4, 0.3.2: a claim may name concepts; rules 5: an observation may name the occurrence of its quote, and a claim the
    // rule of its grounds. The fields are not in the list above, which a refusal repeats
    let later_field = |f: &str| match kind {
        RecordKind::Claim => (rules >= 4 && f == "concept_refs") || (rules >= 5 && f == "basis_rule"),
        RecordKind::Observe => rules >= 5 && f == "quote_at",
        _ => false,
    };
    if let Some(field) = m.keys().find(|f| !allowed.contains(&f.as_str()) && !later_field(f)) {
        return Err(bad(field, format!("unknown field '{field}' for {k}"), json!({"allowed_fields": allowed})));
    }
    let local_id = if kind.is_concept_kind() { concept_str(m, "local_id")? } else { str_field(m, "local_id")? };
    let mut terms = Vec::new();
    let mut text = None;
    let mut stance = None;
    let mut based_on = Vec::new();
    let mut ends = None;
    let mut about_record = None;
    let mut concept = None;
    let mut scope = None;
    let mut concept_refs = Vec::new();
    let mut grounds = Vec::new();
    let mut quote_at = None;
    match kind {
        RecordKind::Observe => {
            str_field(m, "doc_id")?;
            string(required(m, "exact_quote")?, "exact_quote", MAX_QUOTE, MAX_QUOTE)?;
            terms = strings(m, "terms", 0, false)?;
            if let Some(at) = m.get("quote_at") {
                quote_at = Some(offset(at, "quote_at")?);
            }
        }
        RecordKind::Claim => {
            text = Some(text_field(m, "text")?);
            terms.push(str_field(m, "subject")?);
            optional_str(m, "predicate")?;
            terms.extend(optional_str(m, "object")?);
            stance = Some(enum_field(m, "stance", &STANCES)?);
            check_date(m)?;
            based_on = strings(m, "based_on", 1, true)?;
            if let Some(rule) = m.get("basis_rule") {
                let any_of = enum_field(m, "basis_rule", &BASIS_RULES)? == "any";
                if any_of && based_on.len() < 2 {
                    return Err(bad("basis_rule", "a claim on alternatives names at least two grounds", json!({"min_based_on": 2, "given": rule})));
                }
            }
            // optional by leaving the key out: `null` is no array, and an empty array names nothing
            if let Some(entries) = m.get("concept_refs") {
                for (i, entry) in objects(entries, "concept_refs", 1, MAX_CONCEPT_REFS, &["concept", "polarity", "scope"])?.into_iter().enumerate() {
                    concept_refs.push(ConceptRef {
                        concept: concept_string(&entry["concept"], &format!("concept_refs[{i}].concept"), MAX_STR)?,
                        polarity: entry["polarity"].clone(),
                        scope: entry["scope"].clone(),
                    });
                }
            }
        }
        RecordKind::Concept => {
            terms.push(concept_text(m, "label")?);
            if let Some(aliases) = m.get("aliases") {
                let expected = json!({"type": "array", "maxItems": MAX_ALIASES, "items": {"type": "string"}});
                let aliases = aliases.as_array().filter(|a| a.len() <= MAX_ALIASES);
                let aliases = aliases.ok_or_else(|| bad("aliases", format!("'aliases' must be an array of at most {MAX_ALIASES} strings"), expected))?;
                for (i, alias) in aliases.iter().enumerate() {
                    terms.push(concept_string(alias, &format!("aliases[{i}]"), MAX_TEXT_CHARS)?);
                }
            }
        }
        RecordKind::Definition => {
            concept = Some(concept_str(m, "concept")?);
            text = Some(concept_text(m, "text")?);
            // an empty array is a well-formed line; that a definition has a ground is step 2
            based_on = strings(m, "based_on", 0, true)?;
            for (i, ground) in based_on.iter().enumerate() {
                concept_string(&json!(ground), &format!("based_on[{i}]"), MAX_STR)?;
            }
            // present, it is a scope whatever it holds: `null` is no scope (step 3), not a key left out
            scope = m.get("scope").cloned();
        }
        RecordKind::SameAs => {
            ends = Some((concept_str(m, "from")?, "same_as".to_string(), concept_str(m, "to")?));
            concept = Some(concept_str(m, "concept")?);
            scope = Some(required(m, "scope")?.clone());
            for (i, entry) in objects(required(m, "grounds")?, "grounds", 0, MAX_REFS, &["record", "polarity"])?.into_iter().enumerate() {
                grounds.push((concept_string(&entry["record"], &format!("grounds[{i}].record"), MAX_STR)?, entry["polarity"].clone()));
            }
        }
        RecordKind::Relation => {
            ends = Some((str_field(m, "from")?, enum_field(m, "rel", &SWARM_RELATIONS)?, str_field(m, "to")?));
            based_on = strings(m, "based_on", 1, true)?;
        }
        RecordKind::Hypothesis => {
            text = Some(text_field(m, "text")?);
            str_field(m, "falsifier")?;
            terms.extend(optional_str(m, "subject")?);
            stance = m.get("stance").map(|_| enum_field(m, "stance", &STANCES)).transpose()?;
            based_on = strings(m, "based_on", 1, true)?;
        }
        RecordKind::Question => {
            text = Some(text_field(m, "text")?);
            terms = strings(m, "about", 1, true)?;
            str_field(m, "needed")?;
            about_record = optional_str(m, "about_record")?;
        }
        RecordKind::Done => {
            str_field(m, "rq_id")?;
            str_field(m, "directive_id")?;
            strings(m, "answer_ids", 0, true)?;
            if m.contains_key("outcome") {
                enum_field(m, "outcome", &["answered", "unknown", "unresolved_conflict"])?;
            }
            text = m.get("text").map(|v| string(v, "text", MAX_STR, MAX_TEXT_CHARS)).transpose()?;
        }
    }
    let mut unique_terms = Vec::new();
    for term in terms {
        if !unique_terms.contains(&term) {
            unique_terms.push(term);
        }
    }
    Ok(ParsedRecord {
        kind,
        local_id,
        body: v.clone(),
        terms: unique_terms,
        text,
        stance,
        based_on,
        ends,
        about_record,
        concept,
        scope,
        concept_refs,
        grounds,
        quote_at,
    })
}

/// Rules 5: a byte offset, a whole number from 0 (`quote_at` of an observation and of a withdrawal of text).
pub(crate) fn offset(v: &Value, field: &str) -> KResult<usize> {
    v.as_u64().filter(|&n| n <= super::persistence::MAX_SAFE_INT).and_then(|n| usize::try_from(n).ok()).ok_or_else(|| {
        bad(field, format!("'{field}' is the byte offset of the start of the quote: a whole number from 0"), json!({"type": "integer", "minimum": 0}))
    })
}

/// Machine-readable shapes. `x-maxUtf8Bytes` and `x-calendar` are kernel checks, not standard JSON Schema assertions.
pub fn schema() -> Value {
    serde_json::from_str(include_str!("schema.json")).expect("the embedded audit record schema is valid JSON")
}

/// Stable record identity after State has resolved references. Local naming is transport-only; provenance includes the
/// per-directive ordinal, not the global stream position. Inserting unrelated directives therefore does not rename a record.
pub fn record_id(content: &Value, author: &str, directive: &str, index: u64) -> RecordId {
    let mut body = content.clone();
    if let Some(m) = body.as_object_mut() {
        m.remove("local_id");
    }
    let envelope = json!(["r2r.audit.record.v1", author, directive, index, body]);
    RecordId(sha256(to_jcs(&envelope).as_bytes()))
}

/// Reserved internal key prefix used by `serde_json` (`$serde_json::private::RawValue`,
/// `$serde_json::private::Number`, etc.) to trigger special deserialization paths.
const SERDE_PRIVATE_KEY_PREFIX: &str = "$serde_json::private::";

fn reserved_serde_key_error() -> KernelError {
    KernelError::new(Code::BadJson, "reserved serde private key is not permitted")
}

/// A step of the path to a value inside a JSON text: the key of an object or the place in an array.
#[derive(Clone, Debug, PartialEq)]
enum Step {
    Key(String),
    Index(usize),
}

/// A walk over a JSON text that finds repeated object keys and reserved serde private keys before a parser merges or unwraps them.
struct RepeatedKeys<'a> {
    text: &'a str,
    at: usize,
    path: Vec<Step>,
    found: Vec<(Vec<Step>, String)>,
    has_reserved_serde_key: bool,
    top_duplicate: Option<String>,
    top_lines_span: Option<(usize, usize)>,
    record_paths: bool,
}

impl<'a> RepeatedKeys<'a> {
    fn new(text: &'a str, record_paths: bool) -> Self {
        Self { text, at: 0, path: Vec::new(), found: Vec::new(), has_reserved_serde_key: false, top_duplicate: None, top_lines_span: None, record_paths }
    }
    fn byte(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }
    fn space(&mut self) {
        while matches!(self.byte(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }
    /// Skip a JSON string value without allocating.
    fn skip_string(&mut self) -> Option<()> {
        if self.byte()? != b'"' {
            return None;
        }
        self.at += 1;
        loop {
            match self.byte()? {
                b'\\' => self.at += 2,
                b'"' => {
                    self.at += 1;
                    return Some(());
                }
                _ => self.at += 1,
            }
        }
    }
    /// A string from its opening quote, as JSON reads it: two keys are one when they unescape to the same text.
    fn string(&mut self) -> Option<String> {
        let start = self.at;
        self.at += 1;
        let mut has_escape = false;
        loop {
            match self.byte()? {
                b'\\' => {
                    has_escape = true;
                    self.at += 2;
                }
                b'"' => {
                    self.at += 1;
                    if !has_escape {
                        return self.text.get(start + 1..self.at - 1).map(str::to_string);
                    }
                    return serde_json::from_str(self.text.get(start..self.at)?).ok();
                }
                _ => self.at += 1,
            }
        }
    }
    fn value(&mut self, depth: usize) -> Option<()> {
        if depth > 256 {
            return None;
        }
        self.space();
        match self.byte()? {
            b'{' => {
                self.at += 1;
                let mut keys = if self.record_paths || depth == 0 { Some(std::collections::BTreeSet::new()) } else { None };
                self.space();
                if self.byte()? == b'}' {
                    self.at += 1;
                    return Some(());
                }
                loop {
                    self.space();
                    if self.byte()? != b'"' {
                        return None;
                    }
                    let key = self.string()?;
                    if key.starts_with(SERDE_PRIVATE_KEY_PREFIX) {
                        self.has_reserved_serde_key = true;
                    }
                    self.space();
                    if self.byte()? != b':' {
                        return None;
                    }
                    self.at += 1;
                    if let Some(seen) = keys.as_mut() {
                        if !seen.insert(key.clone()) {
                            if depth == 0 && self.top_duplicate.is_none() {
                                self.top_duplicate = Some(key.clone());
                            }
                            if self.record_paths {
                                self.found.push((self.path.clone(), key.clone()));
                            }
                        }
                    }
                    let track_lines = depth == 0 && key == "lines";
                    if self.record_paths {
                        self.path.push(Step::Key(key));
                    }
                    self.space();
                    let val_start = self.at;
                    self.value(depth + 1)?;
                    let val_end = self.at;
                    if track_lines {
                        self.top_lines_span = Some((val_start, val_end));
                    }
                    if self.record_paths {
                        self.path.pop();
                    }
                    self.space();
                    match self.byte()? {
                        b',' => self.at += 1,
                        b'}' => {
                            self.at += 1;
                            return Some(());
                        }
                        _ => return None,
                    }
                }
            }
            b'[' => {
                self.at += 1;
                self.space();
                if self.byte()? == b']' {
                    self.at += 1;
                    return Some(());
                }
                for n in 0.. {
                    if self.record_paths {
                        self.path.push(Step::Index(n));
                    }
                    self.value(depth + 1)?;
                    if self.record_paths {
                        self.path.pop();
                    }
                    self.space();
                    match self.byte()? {
                        b',' => self.at += 1,
                        b']' => {
                            self.at += 1;
                            return Some(());
                        }
                        _ => return None,
                    }
                }
                None
            }
            b'"' => self.skip_string(),
            _ => {
                let start = self.at;
                while self.byte().is_some_and(|b| !matches!(b, b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r')) {
                    self.at += 1;
                }
                (self.at > start).then_some(())
            }
        }
    }
}

/// Use only after the JSON parser has accepted the input. An ambiguous request
/// or gate response must not be interpreted differently on the two sides.
pub fn unique_json_keys(text: &str) -> bool {
    let mut walk = RepeatedKeys::new(text, true);
    walk.value(0).is_some() && walk.found.is_empty() && !walk.has_reserved_serde_key
}

/// Reject any JSON document or JSONL stream that contains a reserved `serde_json` private key
/// (`$serde_json::private::*`, including `RawValue`, `Number`, and RFC 8259 `\uXXXX` escapes) at any nesting depth
/// and at any position within an object.
pub fn check_no_reserved_serde_key(text: &str) -> KResult<()> {
    // Only the literal prefix or a `\u` escape can decode to `"$serde_json::private::*"`.
    if !text.contains(SERDE_PRIVATE_KEY_PREFIX) && !text.contains("\\u") {
        return Ok(());
    }
    let mut whole = RepeatedKeys::new(text, false);
    if whole.value(0).is_some() {
        whole.space();
        if whole.at == text.len() {
            return if whole.has_reserved_serde_key { Err(reserved_serde_key_error()) } else { Ok(()) };
        }
    }
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || (!trimmed.contains(SERDE_PRIVATE_KEY_PREFIX) && !trimmed.contains("\\u")) {
            continue;
        }
        let mut walk = RepeatedKeys::new(trimmed, false);
        if walk.value(0).is_some() && walk.has_reserved_serde_key {
            return Err(reserved_serde_key_error());
        }
    }
    Ok(())
}

/// Defense-in-depth check on an already-parsed `serde_json::Value` tree before staging or writing WAL frames:
/// rejects any object key starting with `"$serde_json::private::"` at any depth so JCS key sorting can never
/// promote a secondary field to the first key and make a persisted WAL frame unreadable on reopen/verify.
pub fn check_value_no_reserved_serde_keys(root: &Value) -> KResult<()> {
    let mut stack = vec![root];
    while let Some(v) = stack.pop() {
        match v {
            Value::Object(map) => {
                for (k, child) in map {
                    if k.starts_with(SERDE_PRIVATE_KEY_PREFIX) {
                        return Err(reserved_serde_key_error());
                    }
                    if matches!(child, Value::Object(_) | Value::Array(_)) {
                        stack.push(child);
                    }
                }
            }
            Value::Array(arr) => {
                for child in arr {
                    if matches!(child, Value::Object(_) | Value::Array(_)) {
                        stack.push(child);
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Single-pass lexical inspection of a raw JSON batch step object:
/// 1. Ensures the root value is a single JSON object `{ ... }` with no trailing tokens.
/// 2. Rejects any `"$serde_json::private::*"` key at any depth or position (after full RFC 8259 key unescaping).
/// 3. Rejects duplicate top-level keys (after full RFC 8259 key unescaping, e.g. `"step"` and `"st\u0065p"`).
/// 4. Returns the exact raw JSON slice of the top-level `"lines"` value if present.
pub fn inspect_batch_step_json(text: &str) -> KResult<Option<&str>> {
    let mut walk = RepeatedKeys::new(text, false);
    walk.space();
    if walk.byte() != Some(b'{') {
        return Err(KernelError::new(Code::BadJson, "batch step must be a JSON object"));
    }
    if walk.value(0).is_none() {
        return Err(KernelError::new(Code::BadJson, "batch step is not a valid JSON object"));
    }
    walk.space();
    if walk.at != text.len() {
        return Err(KernelError::new(Code::BadJson, "batch step contains trailing data after JSON object"));
    }
    if walk.has_reserved_serde_key {
        return Err(reserved_serde_key_error());
    }
    if let Some(dup) = walk.top_duplicate {
        return Err(KernelError::new(Code::BadJson, format!("batch step repeats top-level key '{dup}'")).field(&dup));
    }
    Ok(walk.top_lines_span.map(|(a, z)| &text[a..z]))
}

fn path_text(path: &[Step]) -> String {
    let mut out = String::new();
    for step in path {
        match step {
            Step::Key(k) if out.is_empty() => out.push_str(k),
            Step::Key(k) => {
                out.push('.');
                out.push_str(k);
            }
            Step::Index(n) => out.push_str(&format!("[{n}]")),
        }
    }
    out
}

/// Whether the parsed line uses a record form introduced by the specification of concepts.
pub fn is_concept_line(line: &Value) -> bool {
    matches!(line["kind"].as_str(), Some("concept" | "definition" | "same_as")) || (line["kind"] == "claim" && line.get("concept_refs").is_some())
}

/// Check the raw JSON of one submitted line (section 2.3). The caller supplies the actual record boundary, so scope axes
/// named "kind" or "local_id" are treated just like any other axis. Legacy record forms keep their parser's behaviour.
pub fn repeated_key_in_concept_line(text: &str) -> Option<KernelError> {
    // Reject reserved serde_json private keys at any depth before fast-path keyword filtering or serde deserialization.
    if text.contains(SERDE_PRIVATE_KEY_PREFIX) || text.contains("\\u") {
        let mut guard = RepeatedKeys::new(text, false);
        if guard.value(0).is_some() && guard.has_reserved_serde_key {
            return Some(reserved_serde_key_error());
        }
    }
    // The form is recognizable even if its name is escaped. Avoid parsing old lines that cannot name a new form.
    if !["concept", "definition", "same_as", "\\u"].iter().any(|word| text.contains(word)) {
        return None;
    }
    let line: Value = serde_json::from_str(text).ok()?;
    if !is_concept_line(&line) {
        return None;
    }
    let mut walk = RepeatedKeys::new(text, true);
    walk.value(0)?;
    let (path, key) = walk.found.first()?;
    let field = path_text(path);
    Some(if matches!(path.last(), Some(Step::Key(k)) if k == "scope") {
        KernelError::new(Code::ScopeInvalid, format!("'{field}' is no scope: it names the axis '{key}' twice")).field(&field)
    } else {
        let place = if field.is_empty() { "the line".to_string() } else { format!("'{field}'") };
        KernelError::new(Code::BadJson, format!("{place} names the key '{key}' twice: a line of the concept records names each key once"))
            .field(if field.is_empty() { key } else { &field })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn examples() -> Vec<Value> {
        vec![
            json!({"kind":"observe","local_id":"o1","doc_id":"r1","exact_quote":"A source.","terms":["component"]}),
            json!({"kind":"claim","local_id":"c1","text":"It is reported.","subject":"component","stance":"reported","as_of":20260228,"based_on":["o1"]}),
            json!({"kind":"relation","local_id":"r1","from":"c1","rel":"supports","to":"@0123456789abcdef","based_on":["o1"]}),
            json!({"kind":"hypothesis","local_id":"h1","text":"A possible explanation.","falsifier":"An opposite observation.","based_on":["o1"]}),
            json!({"kind":"question","local_id":"q1","text":"What changed?","about":["component"],"needed":"A dated source."}),
            json!({"kind":"done","local_id":"d1","rq_id":"RQ1","directive_id":"T1","answer_ids":["c1"],"outcome":"answered"}),
        ]
    }

    #[test]
    fn all_six_shapes_parse_without_rewriting_source_fields() {
        for v in examples() {
            let parsed = parse(&v).unwrap();
            assert_eq!(parsed.kind.name(), v["kind"].as_str().unwrap());
            assert_eq!(parsed.local_id, v["local_id"].as_str().unwrap());
            assert_eq!(parsed.body, v);
        }
        let h = parse(&examples()[3]).unwrap();
        assert!(h.stance.is_none() && h.terms.is_empty());
        let c = parse(&examples()[1]).unwrap();
        assert_eq!(c.terms, ["component"]);
        assert_eq!(c.stance.as_deref(), Some("reported"));
        assert_eq!(c.text.as_deref(), Some("It is reported."));
        assert_eq!(c.based_on, ["o1"]);
        assert_eq!(parse(&examples()[2]).unwrap().ends.unwrap().1, "supports");
    }

    #[test]
    fn claim_character_limit_counts_unicode_characters_not_utf8_bytes() {
        let mut v = examples()[1].clone();
        v["text"] = json!("🦀".repeat(240));
        assert!(parse(&v).is_ok());
        v["text"] = json!("🦀".repeat(241));
        assert_eq!(parse(&v).unwrap_err().field.as_deref(), Some("text"));
    }

    #[test]
    fn date_is_null_or_an_actual_calendar_integer() {
        let mut v = examples()[1].clone();
        for date in [Value::Null, json!(20000229), json!(20240229), json!(20261231)] {
            v["as_of"] = date;
            assert!(parse(&v).is_ok(), "{v}");
        }
        for date in [
            json!(true),
            json!(20260229),
            json!(19000229),
            json!(20260431),
            json!(20261301),
            json!(20260100),
            json!(-1),
            json!(0),
            json!(100000101u64),
            json!(20260101.0),
            json!("20260101"),
        ] {
            v["as_of"] = date;
            assert_eq!(parse(&v).unwrap_err().field.as_deref(), Some("as_of"), "{v}");
        }
    }

    #[test]
    fn rejects_unknown_missing_and_wrongly_typed_fields() {
        for mut v in examples() {
            v["server_seq"] = json!(1);
            assert_eq!(parse(&v).unwrap_err().field.as_deref(), Some("server_seq"));
            v.as_object_mut().unwrap().remove("server_seq");
            v.as_object_mut().unwrap().remove("local_id");
            assert_eq!(parse(&v).unwrap_err().code, Code::MissingField);
            v["local_id"] = json!("");
            assert!(parse(&v).is_err());
            v["local_id"] = json!(true);
            assert!(parse(&v).is_err());
        }
        assert_eq!(parse(&json!([])).unwrap_err().code, Code::BadJson);
        let mut v = examples()[1].clone();
        v["status"] = v["stance"].clone();
        assert!(parse(&v).is_err(), "the legacy status field is not an acceptance escape hatch");
        v.as_object_mut().unwrap().remove("status");
        v["stance"] = json!("accepted");
        assert!(parse(&v).is_err());
    }

    #[test]
    fn arrays_are_bounded_and_every_element_is_checked() {
        for (mut v, field) in
            [(examples()[0].clone(), "terms"), (examples()[1].clone(), "based_on"), (examples()[4].clone(), "about"), (examples()[5].clone(), "answer_ids")]
        {
            for invalid in [json!(false), json!(["valid", 1]), json!([null]), json!([""]), json!(vec!["x"; MAX_REFS + 1])] {
                v[field] = invalid;
                assert!(parse(&v).is_err(), "{v}");
            }
        }
        let mut v = examples()[1].clone();
        v["based_on"] = json!([]);
        assert!(parse(&v).is_err());
        let mut done = examples()[5].clone();
        done["answer_ids"] = json!([]);
        done["outcome"] = json!("unknown");
        assert!(parse(&done).is_ok(), "State checks whether an unknown completion has the required proof");
    }

    #[test]
    fn strings_obey_utf8_byte_bounds_and_builder_relations_are_not_swarm_records() {
        let mut v = examples()[0].clone();
        v["exact_quote"] = json!("x".repeat(MAX_QUOTE));
        assert!(parse(&v).is_ok());
        v["exact_quote"] = json!("\u{44f}".repeat(MAX_QUOTE / 2 + 1));
        assert!(parse(&v).is_err());
        v["exact_quote"] = json!("A source.");
        v["doc_id"] = json!("\u{44f}".repeat(MAX_STR / 2 + 1));
        assert!(parse(&v).is_err());
        let mut relation = examples()[2].clone();
        for rel in ["same_as", "duplicate_of", "causes"] {
            relation["rel"] = json!(rel);
            assert!(parse(&relation).is_err());
        }
    }

    #[test]
    fn record_identity_ignores_local_renaming_and_json_key_order_but_keeps_provenance() {
        let a: Value = serde_json::from_str(r#"{"kind":"claim","local_id":"a","based_on":["@resolved"],"text":"x"}"#).unwrap();
        let b: Value = serde_json::from_str(r#"{"text":"x","based_on":["@resolved"],"local_id":"b","kind":"claim"}"#).unwrap();
        let id = record_id(&a, "agent", "T1", 2);
        assert_eq!(id, record_id(&b, "agent", "T1", 2));
        assert_ne!(id, record_id(&a, "agent", "T1", 3));
        assert_ne!(id, record_id(&a, "other", "T1", 2));
        assert_ne!(id, record_id(&a, "agent", "T2", 2));
        assert_ne!(record_id(&a, "ab", "c", 2), record_id(&a, "a", "bc", 2), "the envelope frames adjacent provenance fields");
    }

    fn concept_examples() -> Vec<Value> {
        vec![
            json!({"kind":"concept","local_id":"cpt","label":"baicalin","aliases":["baicalein 7-O-glucuronide"]}),
            json!({"kind":"definition","local_id":"def","concept":"cpt","text":"A flavonoid.","scope":{"domain":"pharmacology"},"based_on":["o1"]}),
            json!({"kind":"same_as","local_id":"sa","from":"c1","to":"c2","concept":"cpt","scope":{"organ":"heart"},
                   "grounds":[{"record":"o1","polarity":"asserted"}]}),
        ]
    }

    fn with_refs(refs: Value) -> Value {
        let mut claim = examples()[1].clone();
        claim["concept_refs"] = refs;
        claim
    }

    /// What `check_grounds_scopes_polarities` says of a line that parses: its code, or `None`.
    fn second_check(line: &Value) -> Option<Code> {
        check_grounds_scopes_polarities(&parse(line).unwrap_or_else(|e| panic!("{line}: {e:?}"))).err().map(|e| e.code)
    }

    #[test]
    fn the_concept_shapes_parse_under_rules_4_and_are_no_kinds_under_rules_3() {
        for v in concept_examples() {
            let parsed = parse(&v).unwrap();
            assert_eq!((parsed.kind.name(), parsed.local_id.as_str()), (v["kind"].as_str().unwrap(), v["local_id"].as_str().unwrap()));
            assert_eq!(second_check(&v), None);
            // under rules 3 the kind is unknown, in the words 0.3.1 had for an unknown kind
            let refused = parse_under(&v, 3).unwrap_err();
            let unknown = parse_under(&json!({"kind":"nonsense","local_id":"x"}), 4).unwrap_err();
            assert_eq!(refused.to_json(), unknown.to_json());
            assert_eq!(refused.to_json()["expected_by_kernel"]["enum"], json!(["observe", "claim", "relation", "hypothesis", "question", "done"]));
            assert_eq!((refused.code, refused.message.as_str()), (Code::BadField, "unknown record kind"));
        }
        let concept = parse(&concept_examples()[0]).unwrap();
        assert_eq!(concept.terms, ["baicalin", "baicalein 7-O-glucuronide"], "the label, then the aliases");
        let definition = parse(&concept_examples()[1]).unwrap();
        assert_eq!((definition.concept.as_deref(), definition.text.as_deref(), definition.based_on.len()), (Some("cpt"), Some("A flavonoid."), 1));
        let same = parse(&concept_examples()[2]).unwrap();
        assert_eq!(same.ends, Some(("c1".to_string(), "same_as".to_string(), "c2".to_string())));
        assert_eq!((same.concept.as_deref(), same.grounds.len(), same.based_on.len()), (Some("cpt"), 1, 0));
        // a repeated alias stays in the body and is one term of the record
        let twice = parse(&json!({"kind":"concept","local_id":"c","label":"a","aliases":["b","a","b"]})).unwrap();
        assert_eq!((twice.terms.len(), twice.body["aliases"].as_array().map(Vec::len)), (2, Some(3)));
    }

    #[test]
    fn a_claim_names_concepts_under_rules_4_only_and_an_old_refusal_keeps_its_words() {
        let refs = json!([{"concept":"cpt","polarity":"asserted","scope":{"organ":"heart"}}]);
        let claim = parse(&with_refs(refs.clone())).unwrap();
        assert_eq!((claim.concept_refs.len(), claim.concept_refs[0].concept.as_str()), (1, "cpt"));
        // rules 3: the field is unknown, as every unknown field of a claim is
        assert_eq!(parse_under(&with_refs(refs), 3).unwrap_err().field.as_deref(), Some("concept_refs"));
        // a claim with a field nobody knows is refused under rules 4 in the words of 0.3.1: the list names the nine fields a
        // claim had then. A replay compares the refusal a journal holds with the refusal the kernel gives now
        let mut stray = examples()[1].clone();
        stray["confidence"] = json!("high");
        let refused = parse_under(&stray, 4).unwrap_err();
        assert_eq!(
            refused.to_json()["expected_by_kernel"]["allowed_fields"],
            json!(["kind", "local_id", "text", "subject", "predicate", "object", "stance", "as_of", "based_on"])
        );
        assert_eq!(refused.to_json(), parse_under(&stray, 3).unwrap_err().to_json());
    }

    #[test]
    fn an_optional_field_of_a_concept_record_is_left_out_and_never_null() {
        // step 1: null is no array of aliases and no array of references; an empty array of references names nothing
        let mut concept = concept_examples()[0].clone();
        concept["aliases"] = Value::Null;
        assert_eq!(parse(&concept).unwrap_err().field.as_deref(), Some("aliases"));
        concept["aliases"] = json!([]);
        assert!(parse(&concept).is_ok(), "no alias is a well-formed list of aliases");
        for refs in [Value::Null, json!([]), json!({}), json!("cpt")] {
            assert_eq!(parse(&with_refs(refs.clone())).unwrap_err().field.as_deref(), Some("concept_refs"), "{refs}");
        }
        // step 3: a scope that is there is a scope, and null is none
        let mut definition = concept_examples()[1].clone();
        definition["scope"] = Value::Null;
        assert_eq!(second_check(&definition), Some(Code::ScopeInvalid));
        definition.as_object_mut().unwrap().remove("scope");
        assert_eq!(second_check(&definition), None, "a definition may have no scope");
        // a same_as has one
        let mut same = concept_examples()[2].clone();
        same.as_object_mut().unwrap().remove("scope");
        assert_eq!(parse(&same).unwrap_err().code, Code::MissingField);
    }

    #[test]
    fn the_strings_of_a_concept_record_hold_no_control_character_and_a_legacy_text_may() {
        // a claim of 0.3.1 with a line feed in its text is what it was (a published journal holds one)
        let mut claim = examples()[1].clone();
        claim["text"] = json!("First line.\nSecond line.");
        claim["local_id"] = json!("c\t1");
        assert!(parse(&claim).is_ok());
        for bad in ["a\nb", "\u{7f}", "\u{85}x", "   ", "\u{3000}", ""] {
            for (i, field) in [(0, "local_id"), (0, "label"), (1, "concept"), (1, "text"), (2, "from"), (2, "to"), (2, "concept")] {
                let mut v = concept_examples()[i].clone();
                v[field] = json!(bad);
                assert_eq!(parse(&v).unwrap_err().field.as_deref(), Some(field), "{field} = {bad:?}");
            }
            let mut concept = concept_examples()[0].clone();
            concept["aliases"] = json!(["fine", bad]);
            assert_eq!(parse(&concept).unwrap_err().field.as_deref(), Some("aliases[1]"), "{bad:?}");
            let mut definition = concept_examples()[1].clone();
            definition["based_on"] = json!([bad]);
            assert!(parse(&definition).is_err(), "{bad:?}");
            let mut same = concept_examples()[2].clone();
            same["grounds"] = json!([{"record": bad, "polarity": "asserted"}]);
            assert_eq!(parse(&same).unwrap_err().field.as_deref(), Some("grounds[0].record"), "{bad:?}");
            assert!(parse(&with_refs(json!([{"concept": bad, "polarity": "asserted", "scope": {"a": "b"}}]))).is_err(), "{bad:?}");
        }
        // the bounds: a text of 240 characters, 32 aliases
        let mut concept = concept_examples()[0].clone();
        concept["label"] = json!("x".repeat(240));
        assert!(parse(&concept).is_ok());
        concept["label"] = json!("x".repeat(241));
        assert!(parse(&concept).is_err());
        concept["label"] = json!("x");
        concept["aliases"] = json!(vec!["a"; 32]);
        assert!(parse(&concept).is_ok());
        concept["aliases"] = json!(vec!["a"; 33]);
        assert!(parse(&concept).is_err());
    }

    #[test]
    fn the_entries_of_concept_refs_and_of_grounds_are_closed_and_bounded() {
        let entry = json!({"concept":"cpt","polarity":"asserted","scope":{"organ":"heart"}});
        assert!(parse(&with_refs(json!(vec![entry.clone(); 64]))).is_ok());
        assert!(parse(&with_refs(json!(vec![entry.clone(); 65]))).is_err());
        for broken in [
            json!({"concept":"cpt","polarity":"asserted"}),
            json!({"concept":"cpt","polarity":"asserted","scope":{"a":"b"},"note":"x"}),
            json!("cpt"),
            json!(null),
        ] {
            assert_eq!(parse(&with_refs(json!([broken.clone()]))).unwrap_err().field.as_deref(), Some("concept_refs[0]"), "{broken}");
        }
        let mut same = concept_examples()[2].clone();
        same["grounds"] = json!(vec![json!({"record":"o1","polarity":"asserted"}); MAX_REFS]);
        assert!(parse(&same).is_ok());
        same["grounds"] = json!(vec![json!({"record":"o1","polarity":"asserted"}); MAX_REFS + 1]);
        assert!(parse(&same).is_err());
        for broken in [json!({"record":"o1"}), json!({"record":"o1","polarity":"asserted","weight":1}), json!(["o1", "asserted"])] {
            same["grounds"] = json!([broken.clone()]);
            assert_eq!(parse(&same).unwrap_err().field.as_deref(), Some("grounds[0]"), "{broken}");
        }
        for not_an_array in [Value::Null, json!({}), json!("o1")] {
            same["grounds"] = not_an_array;
            assert_eq!(parse(&same).unwrap_err().field.as_deref(), Some("grounds"));
        }
        // an empty list of grounds is a well-formed line: that a same_as has a ground is the next step
        same["grounds"] = json!([]);
        assert_eq!(second_check(&same), Some(Code::SameAsUngrounded));
        let mut definition = concept_examples()[1].clone();
        definition["based_on"] = json!([]);
        assert_eq!(second_check(&definition), Some(Code::DefinitionUngrounded));
    }

    #[test]
    fn a_scope_is_one_to_32_named_axes_with_plain_values() {
        let check = |scope: Value| check_scope(&scope, "scope").err().map(|e| e.code);
        let axes = |n: usize| json!((0..n).map(|i| (format!("a{i}"), json!("v"))).collect::<Map<String, Value>>());
        let one = |key: String, value: Value| json!([(key, value)].into_iter().collect::<Map<String, Value>>());
        for good in [
            json!({"organ": "heart"}),
            json!({"a": "b", "a_1": "two words", "z9": "H9c2"}),
            one("x".repeat(64), json!("y".repeat(256))),
            json!({"site": "caf\u{e9}"}),
            axes(32),
        ] {
            assert_eq!(check(good.clone()), None, "{good}");
        }
        assert_eq!(check(json!({})), Some(Code::ScopeEmpty));
        for bad in [
            Value::Null,
            json!(["heart"]),
            json!("heart"),
            json!(7),
            axes(33),
            json!({"Organ": "heart"}),
            json!({"1a": "heart"}),
            json!({"_a": "heart"}),
            json!({"": "heart"}),
            json!({"or-gan": "heart"}),
            one("x".repeat(65), json!("heart")),
            json!({"organ": ""}),
            json!({"organ": 7}),
            json!({"organ": null}),
            json!({"organ": ["heart"]}),
            json!({"organ": " heart"}),
            json!({"organ": "heart "}),
            json!({"organ": "left  heart"}),
            json!({"organ": "left\theart"}),
            json!({"organ": "left\u{a0}heart"}),
            json!({"organ": "heart\n"}),
            json!({"organ": "he\u{0}art"}),
            json!({"organ": "y".repeat(257)}),
            json!({"organ": "\u{e9}".repeat(129)}),
        ] {
            assert_eq!(check(bad.clone()), Some(Code::ScopeInvalid), "{bad}");
        }
    }

    #[test]
    fn two_scopes_are_one_by_their_axes_and_the_bytes_of_their_values() {
        let heart = json!({"cell": "CMECs", "model": "hypoxia", "organ": "heart"});
        // the order of the keys of a line is not a part of a scope
        let reordered: Value = serde_json::from_str(r#"{"organ":"heart","cell":"CMECs","model":"hypoxia"}"#).unwrap();
        assert!(scope_eq(&heart, &reordered));
        for other in [
            json!({"cell": "BMECs", "model": "OGD", "organ": "brain"}),
            json!({"model": "hypoxia", "organ": "heart"}),
            json!({"cell": "CMECs", "model": "hypoxia", "organ": "heart", "species": "rat"}),
            json!({"cell": "cmecs", "model": "hypoxia", "organ": "heart"}),
            json!({"cell": "CMECs", "model": "hypoxia", "organ": "Heart"}),
        ] {
            assert!(!scope_eq(&heart, &other) && !scope_eq(&other, &heart), "{other}");
        }
        // no Unicode form is normalized: one letter written two ways is two values
        assert!(!scope_eq(&json!({"site": "caf\u{e9}"}), &json!({"site": "cafe\u{301}"})));
        assert!(scope_eq(&json!({"site": "caf\u{e9}"}), &json!({"site": "caf\u{e9}"})));
        assert!(!scope_eq(&Value::Null, &Value::Null), "what is no scope equals nothing");
    }

    #[test]
    fn a_polarity_is_one_of_three_words_and_the_checks_come_in_the_order_of_the_specification() {
        for good in ["asserted", "negated", "excluded"] {
            assert!(check_polarity(&json!(good), "polarity").is_ok());
        }
        for bad in [json!("Asserted"), json!("uncertain"), json!(""), json!(true), Value::Null, json!(["asserted"])] {
            assert_eq!(check_polarity(&bad, "polarity").unwrap_err().code, Code::InvalidPolarity, "{bad}");
        }
        // a definition: its ground (step 2) before its scope (step 3)
        let mut definition = concept_examples()[1].clone();
        definition["based_on"] = json!([]);
        definition["scope"] = json!({});
        assert_eq!(second_check(&definition), Some(Code::DefinitionUngrounded));
        // a same_as: its grounds, then its scope, then the polarities of its grounds
        let mut same = concept_examples()[2].clone();
        same["scope"] = json!({});
        same["grounds"] = json!([]);
        assert_eq!(second_check(&same), Some(Code::SameAsUngrounded));
        same["grounds"] = json!([{"record": "o1", "polarity": "perhaps"}]);
        assert_eq!(second_check(&same), Some(Code::ScopeEmpty));
        same["scope"] = json!({"organ": "heart"});
        assert_eq!(second_check(&same), Some(Code::InvalidPolarity));
        same["grounds"] = json!([{"record": "o1", "polarity": "negated"}]);
        assert_eq!(second_check(&same), None, "a polarity that is no assertion is a well-formed polarity: the store refuses the line later");
        // a claim: entry by entry, the polarity of an entry before its scope
        let refs = json!([{"concept": "a", "polarity": "asserted", "scope": {"organ": "heart"}}, {"concept": "b", "polarity": "perhaps", "scope": {}}]);
        assert_eq!(second_check(&with_refs(refs)), Some(Code::InvalidPolarity));
        let refs = json!([{"concept": "a", "polarity": "asserted", "scope": {}}, {"concept": "b", "polarity": "perhaps", "scope": {"organ": "heart"}}]);
        assert_eq!(second_check(&with_refs(refs)), Some(Code::ScopeEmpty));
        // a line of the six kinds without references to concepts is not looked at
        for v in examples() {
            assert_eq!(second_check(&v), None);
        }
    }

    #[test]
    fn embedded_schema_has_nine_closed_shapes_and_documents_kernel_constraints() {
        let schema = schema();
        let shapes = schema["oneOf"].as_array().unwrap();
        assert_eq!(shapes.len(), 9);
        for v in examples().into_iter().chain(concept_examples()) {
            let shape = shapes.iter().find(|s| s["properties"]["kind"]["const"] == v["kind"]).unwrap();
            assert_eq!(shape["additionalProperties"], false);
            for required in shape["required"].as_array().unwrap() {
                assert!(v.get(required.as_str().unwrap()).is_some());
            }
            assert!(v.as_object().unwrap().keys().all(|k| shape["properties"].get(k).is_some()));
        }
        assert_eq!(schema["$defs"]["string"]["x-maxUtf8Bytes"], MAX_STR);
        assert_eq!(schema["$defs"]["quote"]["x-maxUtf8Bytes"], MAX_QUOTE);
        assert_eq!(schema["$defs"]["date"]["x-calendar"], "YYYYMMDD");
    }

    #[test]
    fn raw_value_wrappers_and_duplicate_batch_step_keys_are_rejected() {
        // Direct and \u-escaped reserved RawValue wrapper keys rejected at root and nested depth.
        let root_wrap = r#"{"$serde_json::private::RawValue":"{\"step\":\"seal\"}"}"#;
        assert_eq!(inspect_batch_step_json(root_wrap).unwrap_err().code, Code::BadJson);
        assert_eq!(repeated_key_in_concept_line(root_wrap).unwrap().code, Code::BadJson);

        let escaped_wrap = r#"{"\u0024serde_json::private::RawValue":"{\"kind\":\"concept\",\"local_id\":\"c\",\"label\":\"x\"}"}"#;
        assert_eq!(inspect_batch_step_json(escaped_wrap).unwrap_err().code, Code::BadJson);
        assert_eq!(repeated_key_in_concept_line(escaped_wrap).unwrap().code, Code::BadJson);

        let nested_wrap = r#"{"step":"submit","task":"t","lines":[{"\u0024serde_json::private::RawValue":"{}"}]}"#;
        assert_eq!(inspect_batch_step_json(nested_wrap).unwrap_err().code, Code::BadJson);
        assert_eq!(check_no_reserved_serde_key(nested_wrap).unwrap_err().code, Code::BadJson);

        // Secondary-position RawValue and Number keys (which JCS would sort first) are rejected lexically and on parsed Value trees.
        let second_raw = r#"{"x":1,"$serde_json::private::RawValue":"{}"}"#;
        assert_eq!(check_no_reserved_serde_key(second_raw).unwrap_err().code, Code::BadJson);
        let second_raw_val: Value = serde_json::from_str(second_raw).unwrap();
        assert_eq!(check_value_no_reserved_serde_keys(&second_raw_val).unwrap_err().code, Code::BadJson);

        let second_num = r#"{"x":1,"$serde_json::private::Number":"42"}"#;
        assert_eq!(check_no_reserved_serde_key(second_num).unwrap_err().code, Code::BadJson);
        let second_num_val: Value = serde_json::from_str(second_num).unwrap();
        assert_eq!(check_value_no_reserved_serde_keys(&second_num_val).unwrap_err().code, Code::BadJson);

        let escaped_num = r#"{"x":1,"\u0024serde_json::private::Number":"42"}"#;
        assert_eq!(check_no_reserved_serde_key(escaped_num).unwrap_err().code, Code::BadJson);

        // Duplicate top-level keys (literal and \u-escaped) rejected in batch steps.
        let dup_escaped = r#"{"step":"seal","st\u0065p":"close"}"#;
        assert_eq!(inspect_batch_step_json(dup_escaped).unwrap_err().code, Code::BadJson);
        let dup_lines = r#"{"step":"submit","task":"t","lines":[],"lines":[]}"#;
        assert_eq!(inspect_batch_step_json(dup_lines).unwrap_err().code, Code::BadJson);

        // Literal "$serde_json::private::RawValue" inside a string value (not a key) is permitted, and raw `lines` slice is exact.
        let ok_put = r#"{"step":"put","doc_id":"d1","text":"literal $serde_json::private::RawValue text"}"#;
        assert_eq!(inspect_batch_step_json(ok_put).unwrap(), None);
        let ok_submit = r#"{"step":"submit","task":"t","lines": [ {"kind":"observe"} ] }"#;
        assert_eq!(inspect_batch_step_json(ok_submit).unwrap(), Some(r#"[ {"kind":"observe"} ]"#));
    }
}
