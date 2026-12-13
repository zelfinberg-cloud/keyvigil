import { base64urlDecodeStrict, base64urlEncode, utf8Encode } from "./crypto/encoding.js";
import { canonicalize } from "./crypto/jcs.js";
import { sha256Bytes } from "./crypto/hash.js";
import type { KeyFacts } from "./types.js";

type Obj = Record<string, unknown>;
const s = (v: unknown): string | null => (typeof v === "string" && v.length > 0 ? v : null);

const REQUIRED: Record<string, string[]> = { RSA: ["e", "kty", "n"], EC: ["crv", "kty", "x", "y"], OKP: ["crv", "kty", "x"], oct: ["k", "kty"] };
const CURVE_BITS: Record<string, number> = { "P-256": 128, "P-384": 192, "P-521": 256, secp256k1: 128, Ed25519: 128, Ed448: 224, X25519: 128, X448: 224 };

function decodeLoose(v: string): Uint8Array {
  return base64urlDecodeStrict(v.replace(/=+$/, ""));
}

/** RFC 7638 thumbprint: SHA-256 over the lexicographically ordered required members, base64url. */
export function jwkThumbprint(jwk: Obj): string {
  const kty = s(jwk.kty);
  const req = kty ? REQUIRED[kty] : undefined;
  if (!kty || !req) throw new Error("Unsupported kty " + String(jwk.kty));
  const members: Obj = {};
  for (const k of req) {
    const v = s(jwk[k]);
    if (!v) throw new Error("JWK missing " + k);
    members[k] = v;
  }
  return base64urlEncode(sha256Bytes(utf8Encode(canonicalize(members))));
}

/** Bit length of an RSA modulus given as base64url. */
export function rsaModulusBits(n: string): number {
  const bytes = decodeLoose(n);
  let i = 0;
  while (i < bytes.length && bytes[i] === 0) i++;
  if (i === bytes.length) return 0;
  const first = bytes[i]!;
  return (bytes.length - i - 1) * 8 + (32 - Math.clz32(first));
}

/** Extracts security-relevant facts from one JWK. Returns null for structurally invalid keys. */
export function keyFacts(raw: unknown): KeyFacts | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const jwk = raw as Obj;
  let thumbprint: string;
  try {
    thumbprint = jwkThumbprint(jwk);
  } catch {
    return null;
  }
  const kty = s(jwk.kty)!;
  let bits: number | null = null;
  try {
    if (kty === "RSA") bits = rsaModulusBits(s(jwk.n)!);
    else if (kty === "EC" || kty === "OKP") bits = CURVE_BITS[s(jwk.crv) ?? ""] ?? null;
    else if (kty === "oct") bits = decodeLoose(s(jwk.k)!).length * 8;
  } catch {
    return null;
  }
  const has_private = ["d", "p", "q", "dp", "dq", "qi"].some((k) => k in jwk);
  return { kid: s(jwk.kid), thumbprint, kty, alg: s(jwk.alg), use: s(jwk.use), crv: s(jwk.crv), bits, has_private, x5c_count: Array.isArray(jwk.x5c) ? jwk.x5c.length : 0 };
}

/** True for keys usable for signature verification (use "sig" or unspecified, and asymmetric). */
export function isSigningKey(k: KeyFacts): boolean {
  return k.use !== "enc" && k.kty !== "oct";
}
