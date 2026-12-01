// Typed concepts, definitions and scoped same_as under r2r-audit-rules/4
// (SPEC_CONCEPTS_AND_SCOPED_SAME_AS_v1, draft 2): the primitive types of
// section 2, the record shapes of section 3 that step 1 of section 5.2 checks,
// and the scope and polarity checks of step 3. Level J3 (j3.ts) runs the steps
// in their order; this module holds what they test.

import { WHITESPACE, isIdentifier } from "./j2.ts";
import type { JsonObject, JsonValue } from "./json.ts";
import { hasExactKeys, isObject } from "./json.ts";

/** The three kinds of section 3, allowed only under the rules 4. */
export const CONCEPT_LINE_KEYS: Record<string, readonly string[]> = {
  concept: ["kind", "local_id", "label", "aliases"],
  definition: ["kind", "local_id", "concept", "text", "scope", "based_on"],
  same_as: ["kind", "local_id", "from", "to", "concept", "scope", "grounds"],
};

/** Section 3: the keys each of the three kinds must have (local_id and kind are checked for every line). */
export const CONCEPT_LINE_REQUIRED: Record<string, readonly string[]> = {
  concept: ["label"],
  definition: ["concept", "text", "based_on"],
  same_as: ["from", "to", "concept", "scope", "grounds"],
};

/** Section 1.2 and 5.2, step 1: the values of relation.rel (never "same_as"). */
export const RELATION_RELS: readonly string[] = ["supports", "contradicts", "qualifies", "supersedes", "depends_on"];

/** Section 2.2. */
export const POLARITIES: readonly string[] = ["asserted", "negated", "excluded"];

export const MAX_ALIASES = 32;
export const MAX_GROUNDS = 256;
export const MAX_CONCEPT_REFS = 64;
export const MAX_SCOPE_AXES = 32;

const isControl = (c: number): boolean => c <= 0x1f || (c >= 0x7f && c <= 0x9f);

function utf8Length(s: string): number {
  let n = 0;
  for (const ch of s) {
    const c = ch.codePointAt(0)!;
    n += c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
  }
  return n;
}

/** Section 2.1, `string`: 1 to 1024 bytes of UTF-8, no control character, one character that is not white space. */
export const isConceptString = isIdentifier;

/** Section 2.1, `text`: a `string` of 1 to 240 Unicode scalar values. */
export function isConceptText(v: JsonValue | undefined): v is string {
  if (!isIdentifier(v)) return false;
  let count = 0;
  for (const _ of v) if (++count > 240) return false;
  return count >= 1;
}

/** Section 2.2: one of the three polarity strings. */
export function isPolarity(v: JsonValue | undefined): v is string {
  return typeof v === "string" && POLARITIES.includes(v);
}

const AXIS_KEY = /^[a-z][a-z0-9_]{0,63}$/;

/** Section 2.3: why an axis value is not allowed, or null. */
function axisValueProblem(v: JsonValue | undefined): string | null {
  if (typeof v !== "string") return "an axis value is not a string";
  const n = utf8Length(v);
  if (n < 1 || n > 256) return "an axis value is not 1 to 256 bytes of UTF-8";
  const chars = [...v];
  for (const ch of chars) {
    const c = ch.codePointAt(0)!;
    if (isControl(c)) return "an axis value holds a control character";
    if (WHITESPACE.has(c) && c !== 0x20) return "an axis value holds white space other than U+0020";
  }
  const first = chars[0]!.codePointAt(0)!;
  const last = chars[chars.length - 1]!.codePointAt(0)!;
  if (WHITESPACE.has(first) || WHITESPACE.has(last)) return "an axis value begins or ends with white space";
  if (v.includes("  ")) return "an axis value holds two spaces in a row";
  return null;
}

/** Section 2.3: SCOPE_EMPTY for {}, SCOPE_INVALID for anything else that is not a scope map, or null. */
export function scopeProblem(v: JsonValue | undefined): { code: "SCOPE_EMPTY" | "SCOPE_INVALID"; detail: string } | null {
  if (!isObject(v)) return { code: "SCOPE_INVALID", detail: "the scope is not an object" };
  if (v.size === 0) return { code: "SCOPE_EMPTY", detail: "the scope is an empty object" };
  if (v.size > MAX_SCOPE_AXES) return { code: "SCOPE_INVALID", detail: `the scope has ${v.size} axes, more than ${MAX_SCOPE_AXES}` };
  for (const [k, value] of v) {
    if (!AXIS_KEY.test(k)) return { code: "SCOPE_INVALID", detail: `the axis key ${JSON.stringify(k)} is not [a-z][a-z0-9_]{0,63}` };
    const p = axisValueProblem(value);
    if (p !== null) return { code: "SCOPE_INVALID", detail: `axis ${JSON.stringify(k)}: ${p}` };
  }
  return null;
}

const isArrayOf = (v: JsonValue | undefined, min: number, max: number, item: (x: JsonValue) => boolean): boolean =>
  Array.isArray(v) && v.length >= min && v.length <= max && v.every(item);

/**
 * Section 5.2, step 1, for the three kinds of section 3 (the key set and the
 * required keys are checked by the caller): types and bounds of every field
 * but scope and polarity. Null when the form is right.
 */
export function conceptLineProblem(kind: string, line: JsonObject): string | null {
  if (!isConceptString(line.get("local_id"))) return "local_id is not a string of section 2.1";
  switch (kind) {
    case "concept":
      if (!isConceptText(line.get("label"))) return "label is not a text of section 2.1";
      if (line.has("aliases") && !isArrayOf(line.get("aliases"), 0, MAX_ALIASES, isConceptText)) return `aliases is not an array of 0 to ${MAX_ALIASES} texts`;
      return null;
    case "definition":
      if (!isConceptString(line.get("concept"))) return "concept is not a string of section 2.1";
      if (!isConceptText(line.get("text"))) return "text is not a text of section 2.1";
      if (!isArrayOf(line.get("based_on"), 0, MAX_GROUNDS, isConceptString)) return `based_on is not an array of 0 to ${MAX_GROUNDS} strings`;
      return null;
    case "same_as":
      for (const k of ["from", "to", "concept"]) if (!isConceptString(line.get(k))) return `${k} is not a string of section 2.1`;
      if (!isArrayOf(line.get("grounds"), 0, MAX_GROUNDS, (g) => isObject(g) && hasExactKeys(g, ["polarity", "record"]) && isConceptString(g.get("record")))) {
        return `grounds is not an array of 0 to ${MAX_GROUNDS} objects with exactly the keys record and polarity, record a string`;
      }
      return null;
    default:
      return `kind ${JSON.stringify(kind)} is not one of the kinds of section 3`;
  }
}

/** Section 3.3 and 5.2, step 1: the form of claim.concept_refs, when the key is there. Null when it is right. */
export function conceptRefsProblem(v: JsonValue | undefined): string | null {
  const ok = isArrayOf(v, 1, MAX_CONCEPT_REFS, (e) => isObject(e) && hasExactKeys(e, ["concept", "polarity", "scope"]) && isConceptString(e.get("concept")));
  return ok ? null : `concept_refs is not an array of 1 to ${MAX_CONCEPT_REFS} objects with exactly the keys concept, polarity, scope, concept a string`;
}

/** Section 2.1: terms of a concept, label then aliases, each once, in order of appearance. */
export function conceptTerms(line: JsonObject): string[] {
  const raw = [line.get("label") as string, ...(((line.get("aliases") as string[] | undefined) ?? []) as string[])];
  return raw.filter((t, k) => raw.indexOf(t) === k);
}
