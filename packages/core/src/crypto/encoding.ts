import { KvError } from "./errors.js";

const B64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const B64URL_LOOKUP = new Map<string, number>([...B64URL_ALPHABET].map((c, i) => [c, i]));

export function utf8Encode(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

/** Decodes UTF-8 and rejects invalid byte sequences instead of substituting U+FFFD. */
export function utf8DecodeStrict(bytes: Uint8Array): string {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new KvError("INVALID_UTF8", "Input is not valid UTF-8.");
  }
}

export function base64urlEncode(bytes: Uint8Array): string {
  let out = "";
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8) | bytes[i + 2]!;
    out += B64URL_ALPHABET[(n >> 18) & 63]! + B64URL_ALPHABET[(n >> 12) & 63]! + B64URL_ALPHABET[(n >> 6) & 63]! + B64URL_ALPHABET[n & 63]!;
  }
  const rest = bytes.length - i;
  if (rest === 1) {
    const n = bytes[i]! << 16;
    out += B64URL_ALPHABET[(n >> 18) & 63]! + B64URL_ALPHABET[(n >> 12) & 63]!;
  } else if (rest === 2) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8);
    out += B64URL_ALPHABET[(n >> 18) & 63]! + B64URL_ALPHABET[(n >> 12) & 63]! + B64URL_ALPHABET[(n >> 6) & 63]!;
  }
  return out;
}

/**
 * Strict base64url decoding: unpadded RFC 4648 section 5 alphabet only, canonical trailing bits,
 * and an optional exact expected byte length.
 */
export function base64urlDecodeStrict(text: string, expectedLength?: number): Uint8Array {
  if (typeof text !== "string" || text.length % 4 === 1) {
    throw new KvError("INVALID_BASE64URL", "Malformed base64url value.");
  }
  const out: number[] = [];
  let buffer = 0;
  let bits = 0;
  for (const ch of text) {
    const v = B64URL_LOOKUP.get(ch);
    if (v === undefined) throw new KvError("INVALID_BASE64URL", "Malformed base64url value.");
    buffer = (buffer << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((buffer >> bits) & 0xff);
    }
  }
  if (bits > 0 && (buffer & ((1 << bits) - 1)) !== 0) {
    throw new KvError("INVALID_BASE64URL", "Non-canonical base64url value.");
  }
  const bytes = Uint8Array.from(out);
  if (expectedLength !== undefined && bytes.length !== expectedLength) {
    throw new KvError("INVALID_LENGTH", `Expected ${expectedLength} bytes, received ${bytes.length}.`);
  }
  return bytes;
}

export function bytesToHex(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += b.toString(16).padStart(2, "0");
  return s;
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}
