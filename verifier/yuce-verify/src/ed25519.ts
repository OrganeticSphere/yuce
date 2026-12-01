// Ed25519 for witness cosignatures (SPEC_SEAL_CONSISTENCY_AND_WITNESS_v1,
// sections 4.1 and 4.3). The signature equation itself is checked by the
// platform: node:crypto under Node.js, crypto.subtle in a browser (the task
// statement v6, section 3.3: the built-in node:crypto only). What the platform
// does not check is checked here with BigInt, as section 4.1 asks:
//   - a public key decompresses by RFC 8032, section 5.1.3 (y < p, a point on
//     the curve, no negative zero) and is not of small order;
//   - a signature's R decompresses the same way and is not of small order, and
//     its S is below the group order L (the "strict" verification of 4.3).

/** The field prime p = 2^255 - 19. */
export const ED25519_P = (1n << 255n) - 19n;
/** The order of the prime subgroup, L = 2^252 + 27742317777372353535851937790883648493. */
export const ED25519_L = (1n << 252n) + 27742317777372353535851937790883648493n;

const P = ED25519_P;
const mod = (a: bigint): bigint => {
  const r = a % P;
  return r < 0n ? r + P : r;
};

function pow(base: bigint, exp: bigint): bigint {
  let result = 1n;
  let b = mod(base);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % P;
    b = (b * b) % P;
    e >>= 1n;
  }
  return result;
}

const inv = (a: bigint): bigint => pow(a, P - 2n);
/** d = -121665 / 121666 (RFC 8032, section 5.1). */
const D = mod(-121665n * inv(121666n));
/** A square root of -1: 2^((p - 1) / 4). */
const SQRT_M1 = pow(2n, (P - 1n) / 4n);

function littleEndian(bytes: Uint8Array): bigint {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(bytes[i]!);
  return n;
}

/** A point in extended coordinates (X : Y : Z : T), x = X/Z, y = Y/Z, xy = T/Z. */
interface Point {
  X: bigint;
  Y: bigint;
  Z: bigint;
  T: bigint;
}

/**
 * RFC 8032, section 5.1.3: decodes 32 bytes to a point, or null. Refuses
 * y >= p (step 2), a y with no x on the curve (step 3) and x = 0 with the sign
 * bit set (step 4).
 */
export function decompress(bytes: Uint8Array): { x: bigint; y: bigint } | null {
  if (bytes.length !== 32) return null;
  const x0 = bytes[31]! >> 7;
  const copy = Uint8Array.from(bytes); // a copy: Buffer.prototype.slice would share the bytes
  copy[31] = copy[31]! & 0x7f;
  const y = littleEndian(copy);
  if (y >= P) return null;
  const y2 = (y * y) % P;
  const u = mod(y2 - 1n);
  const v = mod(D * y2 + 1n);
  const x2 = (u * inv(v)) % P;
  if (x2 === 0n) return x0 === 1 ? null : { x: 0n, y };
  let x = pow(x2, (P + 3n) / 8n);
  if (mod(x * x - x2) !== 0n) x = (x * SQRT_M1) % P;
  if (mod(x * x - x2) !== 0n) return null;
  if (Number(x & 1n) !== x0) x = P - x;
  return { x, y };
}

/** Point doubling on -x^2 + y^2 = 1 + d x^2 y^2 (RFC 8032, section 5.1.4). */
function double(p: Point): Point {
  const A = (p.X * p.X) % P;
  const B = (p.Y * p.Y) % P;
  const C = (2n * p.Z * p.Z) % P;
  const H = (A + B) % P;
  const xy = (p.X + p.Y) % P;
  const E = mod(H - xy * xy);
  const G = mod(A - B);
  const F = mod(C + G);
  return { X: (E * F) % P, Y: (G * H) % P, Z: (F * G) % P, T: (E * H) % P };
}

/** True when 8 * point is the identity: the point's order divides 8. */
function hasSmallOrder(pt: { x: bigint; y: bigint }): boolean {
  let q: Point = { X: pt.x, Y: pt.y, Z: 1n, T: (pt.x * pt.y) % P };
  for (let i = 0; i < 3; i++) q = double(q);
  return mod(q.X) === 0n && mod(q.Y - q.Z) === 0n;
}

/**
 * Section 4.1, the key validation of WITNESS_KEY_INVALID: null when the 32
 * bytes are a usable Ed25519 public key, otherwise why not.
 */
export function publicKeyProblem(key: Uint8Array): string | null {
  if (key.length !== 32) return "an Ed25519 public key is 32 bytes";
  const copy = Uint8Array.from(key);
  copy[31] = copy[31]! & 0x7f;
  if (littleEndian(copy) >= P) return "the y coordinate is not below 2^255 - 19";
  const pt = decompress(key);
  if (pt === null) return "the bytes do not decompress to a point of the curve";
  if (hasSmallOrder(pt)) return "the key is a point of small order (a weak key)";
  return null;
}

/** The platform's Ed25519 verification: the signature equation over a valid key. */
export interface Ed25519Adapter {
  verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): Promise<boolean>;
}

interface NodeKeyObject {
  readonly type: string;
}
interface NodeCryptoEd {
  createPublicKey(key: { key: { kty: string; crv: string; x: string }; format: "jwk" }): NodeKeyObject;
  verify(algorithm: null, data: Uint8Array, key: NodeKeyObject, signature: Uint8Array): boolean;
}

const B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

function base64url(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const n = (bytes[i]! << 16) | ((bytes[i + 1] ?? 0) << 8) | (bytes[i + 2] ?? 0);
    const chars = Math.min(4, Math.ceil(((bytes.length - i) * 8) / 6));
    for (let k = 0; k < chars; k++) s += B64URL[(n >> (18 - 6 * k)) & 63]!;
  }
  return s;
}

/** Ed25519 through node:crypto (OpenSSL). Imported lazily so the bundle also loads in a browser. */
export async function nodeEd25519Adapter(): Promise<Ed25519Adapter> {
  const crypto = (await import("node:crypto")) as unknown as NodeCryptoEd;
  return {
    async verify(publicKey, message, signature) {
      try {
        const key = crypto.createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: base64url(publicKey) }, format: "jwk" });
        return crypto.verify(null, message, key, signature);
      } catch {
        return false;
      }
    },
  };
}

/** Ed25519 through WebCrypto (crypto.subtle). */
export function subtleEd25519Adapter(subtle?: SubtleCrypto): Ed25519Adapter {
  const s = subtle ?? globalThis.crypto.subtle;
  return {
    async verify(publicKey, message, signature) {
      try {
        const key = await s.importKey("raw", publicKey as Uint8Array<ArrayBuffer>, { name: "Ed25519" }, false, ["verify"]);
        return await s.verify({ name: "Ed25519" }, key, signature as Uint8Array<ArrayBuffer>, message as Uint8Array<ArrayBuffer>);
      } catch {
        return false;
      }
    },
  };
}

/** node:crypto under Node.js, crypto.subtle otherwise. */
export async function defaultEd25519Adapter(): Promise<Ed25519Adapter> {
  const g = globalThis as { process?: { versions?: { node?: string } } };
  if (g.process?.versions?.node !== undefined) return nodeEd25519Adapter();
  return subtleEd25519Adapter();
}

/**
 * Section 4.3, step 5: strict verification of a 64-byte signature by a key
 * that passed publicKeyProblem. R must decompress and not be of small order,
 * S must be below L; then the platform checks the equation.
 */
export async function verifyStrict(ed: Ed25519Adapter, publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): Promise<boolean> {
  if (signature.length !== 64 || publicKeyProblem(publicKey) !== null) return false;
  const r = decompress(signature.subarray(0, 32));
  if (r === null || hasSmallOrder(r)) return false;
  if (littleEndian(signature.subarray(32, 64)) >= ED25519_L) return false;
  return ed.verify(publicKey, message, signature);
}
