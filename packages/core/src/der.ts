import { KvError } from "./crypto/errors.js";

/** Minimal, bounds-checked DER reader: just enough ASN.1 for CRLs and OCSP responses (no dependencies). */
export interface Tlv {
  tag: number;
  /** Offset of the tag byte. */
  start: number;
  /** Offset of the first content byte. */
  vStart: number;
  /** Offset one past the last content byte. */
  end: number;
}

const bad = (m: string) => new KvError("INVALID_DER", m);

export function readTlv(buf: Uint8Array, off: number, limit = buf.length): Tlv {
  if (off + 2 > limit) throw bad("Truncated DER.");
  const tag = buf[off]!;
  if ((tag & 0x1f) === 0x1f) throw bad("High tag numbers are not supported.");
  let len = buf[off + 1]!;
  let vStart = off + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4) throw bad("Unsupported DER length encoding.");
    if (vStart + n > limit) throw bad("Truncated DER length.");
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[vStart + i]!;
    vStart += n;
  }
  const end = vStart + len;
  if (end > limit) throw bad("DER element exceeds its container.");
  return { tag, start: off, vStart, end };
}

/** Direct children of a constructed element. */
export function children(buf: Uint8Array, parent: Tlv): Tlv[] {
  const out: Tlv[] = [];
  let off = parent.vStart;
  while (off < parent.end) {
    const t = readTlv(buf, off, parent.end);
    out.push(t);
    off = t.end;
  }
  return out;
}

export const TAG = { INTEGER: 0x02, BIT_STRING: 0x03, OCTET_STRING: 0x04, OID: 0x06, ENUMERATED: 0x0a, UTF8: 0x0c, PRINTABLE: 0x13, IA5: 0x16, UTC_TIME: 0x17, GEN_TIME: 0x18, SEQUENCE: 0x30, SET: 0x31 } as const;

export function content(buf: Uint8Array, t: Tlv): Uint8Array {
  return buf.subarray(t.vStart, t.end);
}

export function expectTag(t: Tlv | undefined, tag: number, what: string): Tlv {
  if (!t || t.tag !== tag) throw bad("Expected " + what + ".");
  return t;
}

export function oidString(buf: Uint8Array, t: Tlv): string {
  const b = content(buf, t);
  if (!b.length) throw bad("Empty OID.");
  const parts: number[] = [];
  let v = 0;
  for (let i = 0; i < b.length; i++) {
    v = v * 128 + (b[i]! & 0x7f);
    if (!(b[i]! & 0x80)) {
      if (!parts.length) parts.push(Math.min(Math.floor(v / 40), 2), v - Math.min(Math.floor(v / 40), 2) * 40);
      else parts.push(v);
      v = 0;
    }
  }
  return parts.join(".");
}

/** Positive INTEGER as uppercase hex without leading zero bytes (certificate serial numbers, CRL numbers). */
export function integerHex(buf: Uint8Array, t: Tlv): string {
  const b = content(buf, t);
  let i = 0;
  while (i < b.length - 1 && b[i] === 0) i++;
  let s = "";
  for (; i < b.length; i++) s += b[i]!.toString(16).padStart(2, "0");
  return s.toUpperCase();
}

/** UTCTime (YYMMDDHHMMSSZ) or GeneralizedTime (YYYYMMDDHHMMSSZ) in UTC, strict, to ISO 8601. */
export function timeIso(buf: Uint8Array, t: Tlv): string {
  const s = new TextDecoder().decode(content(buf, t));
  let m: RegExpExecArray | null;
  let y: number;
  if (t.tag === TAG.UTC_TIME) {
    m = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(s);
    if (!m) throw bad("Invalid UTCTime.");
    const yy = Number(m[1]);
    y = yy >= 50 ? 1900 + yy : 2000 + yy;
  } else if (t.tag === TAG.GEN_TIME) {
    m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(s);
    if (!m) throw bad("Invalid GeneralizedTime.");
    y = Number(m[1]);
  } else throw bad("Expected a time value.");
  const d = new Date(Date.UTC(y, Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6])));
  if (d.getUTCMonth() !== Number(m[2]) - 1 || d.getUTCDate() !== Number(m[3]) || Number(m[4]) > 23 || Number(m[5]) > 59 || Number(m[6]) > 59) throw bad("Out-of-range time value.");
  return d.toISOString().replace(".000Z", "Z");
}

export function isTime(t: Tlv | undefined): t is Tlv {
  return !!t && (t.tag === TAG.UTC_TIME || t.tag === TAG.GEN_TIME);
}

/** Decodes PEM (BEGIN ...) or passes DER through. */
export function pemOrDerToBytes(input: Uint8Array | string): Uint8Array {
  if (typeof input !== "string") return input;
  const m = /-----BEGIN [A-Z0-9 ]+-----([\s\S]*?)-----END [A-Z0-9 ]+-----/.exec(input);
  if (!m) throw bad("Not a PEM document.");
  const b64 = m[1]!.replace(/\s+/g, "");
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64)) throw bad("Invalid PEM base64.");
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
