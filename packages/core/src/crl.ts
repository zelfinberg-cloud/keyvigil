import { KvError } from "./crypto/errors.js";
import { sha256Hex } from "./crypto/hash.js";
import { children, content, expectTag, integerHex, isTime, oidString, pemOrDerToBytes, readTlv, TAG, timeIso, type Tlv } from "./der.js";

export interface RevokedEntry {
  /** Uppercase hex serial number, no leading zero bytes. */
  serial: string;
  revocation_date: string;
  /** CRLReason code when present. */
  reason: number | null;
}

export interface CrlInfo {
  issuer: string;
  this_update: string;
  next_update: string | null;
  crl_number: string | null;
  signature_algorithm: string;
  revoked: RevokedEntry[];
  /** SHA-256 of the DER bytes. */
  sha256: string;
}

export interface OcspInfo {
  /** Status of the response itself (0 = successful). */
  response_status: number;
  cert_status: "good" | "revoked" | "unknown";
  /** Serial of the first SingleResponse (uppercase hex). */
  serial: string;
  produced_at: string;
  this_update: string;
  next_update: string | null;
  revocation_time: string | null;
  sha256: string;
}

const OIDS: Record<string, string> = { "2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O", "2.5.4.11": "OU" };
const bad = (m: string) => new KvError("INVALID_CRL", m);

function nameString(buf: Uint8Array, name: Tlv): string {
  const parts: string[] = [];
  for (const rdn of children(buf, expectTag(name, TAG.SEQUENCE, "issuer name"))) {
    for (const atv of children(buf, expectTag(rdn, TAG.SET, "RDN"))) {
      const [oid, val] = children(buf, expectTag(atv, TAG.SEQUENCE, "AttributeTypeAndValue"));
      if (!oid || !val) throw bad("Malformed name.");
      const o = oidString(buf, oid);
      parts.push((OIDS[o] ?? o) + "=" + new TextDecoder().decode(content(buf, val)));
    }
  }
  return parts.join(", ");
}

export const SIG_ALG_OIDS: Record<string, { name: string; hash: string }> = {
  "1.2.840.113549.1.1.11": { name: "sha256WithRSAEncryption", hash: "sha256" },
  "1.2.840.113549.1.1.12": { name: "sha384WithRSAEncryption", hash: "sha384" },
  "1.2.840.113549.1.1.13": { name: "sha512WithRSAEncryption", hash: "sha512" },
  "1.2.840.10045.4.3.2": { name: "ecdsa-with-SHA256", hash: "sha256" },
  "1.2.840.10045.4.3.3": { name: "ecdsa-with-SHA384", hash: "sha384" },
  "1.2.840.10045.4.3.4": { name: "ecdsa-with-SHA512", hash: "sha512" }
};

/** Splits a CRL into its signed portion (tbsCertList, DER) and signature, for x509.ts. */
export function crlSignedParts(input: Uint8Array | string): { tbs: Uint8Array; signatureAlgorithmOid: string; signature: Uint8Array } {
  const buf = pemOrDerToBytes(input);
  const top = readTlv(buf, 0);
  if (top.end !== buf.length) throw bad("Trailing bytes after CertificateList.");
  const [tbs, alg, sig] = children(buf, expectTag(top, TAG.SEQUENCE, "CertificateList"));
  if (!tbs || !alg || !sig) throw bad("CertificateList needs tbsCertList, algorithm and signature.");
  expectTag(tbs, TAG.SEQUENCE, "tbsCertList");
  const oid = children(buf, expectTag(alg, TAG.SEQUENCE, "signatureAlgorithm"))[0];
  expectTag(sig, TAG.BIT_STRING, "signature");
  return { tbs: buf.subarray(tbs.start, tbs.end), signatureAlgorithmOid: oidString(buf, expectTag(oid, TAG.OID, "algorithm OID")), signature: content(buf, sig).subarray(1) };
}

/** Parses an X.509 CRL (DER or PEM) per RFC 5280. Revoked entries are returned in file order. */
export function parseCrl(input: Uint8Array | string, limits: { maxEntries?: number } = {}): CrlInfo {
  const buf = pemOrDerToBytes(input);
  const top = readTlv(buf, 0);
  if (top.end !== buf.length) throw bad("Trailing bytes after CertificateList.");
  const [tbs, alg] = children(buf, expectTag(top, TAG.SEQUENCE, "CertificateList"));
  if (!tbs || !alg) throw bad("CertificateList is incomplete.");
  const f = children(buf, expectTag(tbs, TAG.SEQUENCE, "tbsCertList"));
  let i = 0;
  if (f[i]?.tag === TAG.INTEGER) i++; // version
  const sigAlg = expectTag(f[i++], TAG.SEQUENCE, "signature algorithm");
  const issuerT = f[i++];
  const issuer = nameString(buf, expectTag(issuerT, TAG.SEQUENCE, "issuer"));
  const thisT = f[i++];
  if (!isTime(thisT)) throw bad("thisUpdate is missing.");
  const this_update = timeIso(buf, thisT);
  let next_update: string | null = null;
  if (isTime(f[i])) next_update = timeIso(buf, f[i++]!);
  const revoked: RevokedEntry[] = [];
  const max = limits.maxEntries ?? 2_000_000;
  if (f[i]?.tag === TAG.SEQUENCE) {
    for (const entry of children(buf, f[i]!)) {
      if (revoked.length >= max) throw bad("CRL exceeds " + max + " entries.");
      const [ser, date, exts] = children(buf, expectTag(entry, TAG.SEQUENCE, "revoked entry"));
      if (!ser || !date) throw bad("Malformed revoked entry.");
      let reason: number | null = null;
      if (exts?.tag === TAG.SEQUENCE) {
        for (const e of children(buf, exts)) {
          const [eo, ...rest] = children(buf, e);
          if (eo && oidString(buf, eo) === "2.5.29.21") {
            const oct = rest[rest.length - 1];
            if (oct) {
              const inner = content(buf, oct);
              const en = readTlv(inner, 0);
              reason = inner[en.vStart] ?? null;
            }
          }
        }
      }
      revoked.push({ serial: integerHex(buf, expectTag(ser, TAG.INTEGER, "serial")), revocation_date: timeIso(buf, date), reason });
    }
    i++;
  }
  let crl_number: string | null = null;
  const extWrap = f[i];
  if (extWrap && extWrap.tag === 0xa0) {
    const seq = children(buf, extWrap)[0];
    if (seq) {
      for (const e of children(buf, seq)) {
        const [eo, ...rest] = children(buf, e);
        if (eo && oidString(buf, eo) === "2.5.29.20") {
          const oct = rest[rest.length - 1];
          if (oct) {
            const inner = content(buf, oct);
            crl_number = integerHex(inner, readTlv(inner, 0));
          }
        }
      }
    }
  }
  const algOid = oidString(buf, children(buf, sigAlg)[0]!);
  return { issuer, this_update, next_update, crl_number, signature_algorithm: SIG_ALG_OIDS[algOid]?.name ?? algOid, revoked, sha256: sha256Hex(buf) };
}

/** Parses a DER OCSPResponse (RFC 6960) and returns the first SingleResponse. Signatures are not checked here. */
export function parseOcspResponse(input: Uint8Array | string): OcspInfo {
  const buf = pemOrDerToBytes(input);
  const top = readTlv(buf, 0);
  if (top.end !== buf.length) throw new KvError("INVALID_OCSP", "Trailing bytes after OCSPResponse.");
  const [status, rb] = children(buf, expectTag(top, TAG.SEQUENCE, "OCSPResponse"));
  const response_status = content(buf, expectTag(status, TAG.ENUMERATED, "responseStatus"))[0] ?? -1;
  if (response_status !== 0 || !rb) throw new KvError("INVALID_OCSP", "OCSP response status is " + response_status + " (not successful).");
  const rbSeq = children(buf, expectTag(rb, 0xa0, "responseBytes"))[0];
  const [, basicOct] = children(buf, expectTag(rbSeq, TAG.SEQUENCE, "ResponseBytes"));
  const basic = content(buf, expectTag(basicOct, TAG.OCTET_STRING, "response"));
  const bTop = readTlv(basic, 0);
  const [tbs] = children(basic, expectTag(bTop, TAG.SEQUENCE, "BasicOCSPResponse"));
  const d = children(basic, expectTag(tbs, TAG.SEQUENCE, "ResponseData"));
  let i = 0;
  if (d[i]?.tag === 0xa0) i++; // version
  i++; // responderID
  const prod = d[i++];
  if (!isTime(prod)) throw new KvError("INVALID_OCSP", "producedAt is missing.");
  const responses = children(basic, expectTag(d[i], TAG.SEQUENCE, "responses"));
  const single = children(basic, expectTag(responses[0], TAG.SEQUENCE, "SingleResponse"));
  const certId = children(basic, expectTag(single[0], TAG.SEQUENCE, "CertID"));
  const serial = integerHex(basic, expectTag(certId[3], TAG.INTEGER, "serialNumber"));
  const st = single[1];
  if (!st) throw new KvError("INVALID_OCSP", "certStatus is missing.");
  let cert_status: OcspInfo["cert_status"] = "unknown";
  let revocation_time: string | null = null;
  if (st.tag === 0x80) cert_status = "good";
  else if (st.tag === 0xa1) {
    cert_status = "revoked";
    const rt = children(basic, st)[0];
    if (isTime(rt)) revocation_time = timeIso(basic, rt);
  }
  const tu = single[2];
  if (!isTime(tu)) throw new KvError("INVALID_OCSP", "thisUpdate is missing.");
  let next_update: string | null = null;
  const nx = single[3];
  if (nx && nx.tag === 0xa0) {
    const t = children(basic, nx)[0];
    if (isTime(t)) next_update = timeIso(basic, t);
  }
  return { response_status, cert_status, serial, produced_at: timeIso(basic, prod), this_update: timeIso(basic, tu), next_update, revocation_time, sha256: sha256Hex(buf) };
}
