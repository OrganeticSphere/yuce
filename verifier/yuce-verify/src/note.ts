// Checkpoints and signed notes (SPEC_SEAL_CONSISTENCY_AND_WITNESS_v1,
// sections 1, 2.3 and 4.2): canonical Base64, the three-line checkpoint body
// and the opening of a signed-note envelope.

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_INDEX = new Map([...B64].map((c, i) => [c, i]));

/** Standard Base64 with '=' padding (RFC 4648, section 4). */
export function encodeBase64(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const rest = bytes.length - i;
    const n = (bytes[i]! << 16) | ((bytes[i + 1] ?? 0) << 8) | (bytes[i + 2] ?? 0);
    s += B64[(n >> 18) & 63]! + B64[(n >> 12) & 63]!;
    s += rest > 1 ? B64[(n >> 6) & 63]! : "=";
    s += rest > 2 ? B64[n & 63]! : "=";
  }
  return s;
}

/**
 * Section 1: decodes canonical Base64, or returns null. A string is canonical
 * when it decodes and encoding the bytes again gives the same string: the
 * standard alphabet, '=' padding to a multiple of 4, padding only at the end,
 * no whitespace, unused pad bits zero.
 */
export function decodeCanonicalBase64(s: string): Uint8Array | null {
  if (s.length % 4 !== 0) return null;
  const pad = s.endsWith("==") ? 2 : s.endsWith("=") ? 1 : 0;
  const out = new Uint8Array((s.length / 4) * 3 - pad);
  let o = 0;
  for (let i = 0; i < s.length; i += 4) {
    let n = 0;
    for (let k = 0; k < 4; k++) {
      const c = s[i + k]!;
      const last = i + 4 === s.length;
      let v: number | undefined;
      if (c === "=" && last && k >= 4 - pad) v = 0;
      else v = B64_INDEX.get(c);
      if (v === undefined) return null;
      n = (n << 6) | v;
    }
    const bytes = [(n >> 16) & 255, (n >> 8) & 255, n & 255];
    for (let k = 0; k < 3 && o < out.length; k++) out[o++] = bytes[k]!;
  }
  return encodeBase64(out) === s ? out : null;
}

const utf8Decoder = (): TextDecoder => new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/**
 * The byte rule shared by a checkpoint body (2.3, rule 1) and a signed note
 * (4.2, opening step 1): UTF-8, no BOM, no byte below 0x20 but LF, no DEL.
 * Returns the text, or null.
 */
export function noteText(bytes: Uint8Array): string | null {
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) return null;
  for (const b of bytes) if ((b < 0x20 && b !== 0x0a) || b === 0x7f) return null;
  try {
    return utf8Decoder().decode(bytes);
  } catch {
    return null;
  }
}

export interface Checkpoint {
  origin: string;
  size: number;
  root: Uint8Array;
}

/** Section 2.3: the three-line checkpoint body, or null (CHECKPOINT_FORM). */
export function parseCheckpointBody(bytes: Uint8Array): Checkpoint | null {
  const text = noteText(bytes);
  if (text === null || !text.endsWith("\n")) return null;
  const lines = text.slice(0, -1).split("\n");
  if (lines.length !== 3) return null;
  const [origin, sizeText, rootText] = lines as [string, string, string];
  if (!origin.startsWith("yuce/") || utf8Length(origin) <= 5) return null;
  if (!/^[1-9][0-9]*$/.test(sizeText)) return null;
  const size = Number(sizeText);
  if (!Number.isSafeInteger(size) || size < 2) return null;
  if (rootText.length !== 44) return null;
  const root = decodeCanonicalBase64(rootText);
  if (root === null || root.length !== 32) return null;
  return { origin, size, root };
}

/** Section 2.2: the checkpoint body of a seal, "yuce/<run_id>\n<size>\n<base64(root)>\n". */
export function checkpointBodyText(origin: string, size: number, root: Uint8Array): string {
  return `${origin}\n${size}\n${encodeBase64(root)}\n`;
}

function utf8Length(s: string): number {
  return new TextEncoder().encode(s).length;
}

/**
 * Unicode White_Space, the set `char::is_whitespace` refuses in a key name
 * (section 4.1). It includes U+0085, a C1 control.
 */
export const WHITE_SPACE: ReadonlySet<number> = new Set([
  0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20, 0x85, 0xa0, 0x1680,
  0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200a,
  0x2028, 0x2029, 0x202f, 0x205f, 0x3000,
]);

/**
 * Section 4.1: a signed-note key name is non-empty and has no whitespace, no
 * ASCII control character and no '+'. C1 controls other than U+0085 (which is
 * whitespace) are allowed.
 */
export function isKeyName(name: string): boolean {
  if (name.length === 0 || name.includes("+")) return false;
  for (let i = 0; i < name.length; i++) {
    const c = name.charCodeAt(i);
    if (c < 0x20 || c === 0x7f || WHITE_SPACE.has(c)) return false;
  }
  return true;
}

export interface SignatureLine {
  name: string;
  /** The first 4 decoded bytes. */
  id: Uint8Array;
  /** The decoded bytes after the id. */
  payload: Uint8Array;
}

export type OpenedNote =
  | { ok: true; body: Uint8Array; lines: SignatureLine[] }
  | { ok: false; code: "NOTE_FORM" | "WITNESS_BASE64_NONCANONICAL"; detail: string };

const EM_DASH_SPACE = "— ";
export const MAX_SIGNATURE_LINES = 100;

/** Section 4.2, opening a signed note (checked before any key is looked up). */
export function openSignedNote(bytes: Uint8Array): OpenedNote {
  const form = (detail: string): OpenedNote => ({ ok: false, code: "NOTE_FORM", detail });
  // 1. The bytes.
  const text = noteText(bytes);
  if (text === null) return form("the note is not UTF-8 without a BOM, or has a control character other than LF");
  // 2. The body and the signature block, split at the last blank line.
  const at = text.lastIndexOf("\n\n");
  if (at < 0) return form("the note has no blank line");
  const bodyText = text.slice(0, at + 1);
  const block = text.slice(at + 2);
  if (bodyText.length === 0 || bodyText.includes("\n\n")) return form("the body is empty or has a blank line");
  if (block.length === 0 || !block.endsWith("\n")) return form("the signature block is empty or does not end with LF");
  const raw = block.slice(0, -1).split("\n");
  if (raw.length < 1 || raw.length > MAX_SIGNATURE_LINES) return form(`the note has ${raw.length} signature lines, not 1 to ${MAX_SIGNATURE_LINES}`);
  // 3. Every line, in order.
  const lines: SignatureLine[] = [];
  for (let k = 0; k < raw.length; k++) {
    const line = raw[k]!;
    if (!line.startsWith(EM_DASH_SPACE)) return form(`signature line ${k + 1} does not start with an em dash and a space`);
    const rest = line.slice(EM_DASH_SPACE.length);
    const space = rest.indexOf(" ");
    if (space < 0) return form(`signature line ${k + 1} has no space between the name and the signature`);
    const name = rest.slice(0, space);
    if (!isKeyName(name)) return form(`signature line ${k + 1} has no valid key name`);
    const sig = decodeCanonicalBase64(rest.slice(space + 1));
    if (sig === null) return { ok: false, code: "WITNESS_BASE64_NONCANONICAL", detail: `the signature of line ${k + 1} is not canonical Base64` };
    if (sig.length < 5) return form(`the signature of line ${k + 1} decodes to fewer than 5 bytes`);
    lines.push({ name, id: sig.subarray(0, 4), payload: sig.subarray(4) });
  }
  return { ok: true, body: new TextEncoder().encode(bodyText), lines };
}
