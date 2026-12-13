import { base64urlDecodeStrict } from "./crypto/encoding.js";
import { buildRevocationSnapshot, reportCa, verifyRevocationChain, type CaRevocationReport, type RevocationChainVerification, type RevocationSnapshot } from "./revocation.js";
import { REVOCATION_FIXTURES } from "./revocation-fixtures.js";
import { parseOcspResponse } from "./crl.js";
import { demoSigningKey } from "./simulate.js";

export interface SimRevocationCa {
  slug: string;
  name: string;
  snapshots: RevocationSnapshot[];
  /** Report reference time: the last CRL observation (the simulated clock, not wall time). */
  as_of: string;
}

/**
 * Signed, hash-chained revocation history for three FICTIONAL CAs (*-sim.example), built from committed openssl-generated CRLs
 * and OCSP responses. Aurora publishes quickly, Birch every 12 h, Cobalt slowly and misses a refresh. Nothing here is a real measurement.
 */
export function simulateRevocation(privateKey: string = demoSigningKey().privateKey): SimRevocationCa[] {
  return REVOCATION_FIXTURES.map((fx) => {
    const snapshots: RevocationSnapshot[] = [];
    let prev: RevocationSnapshot | null = null;
    for (const o of fx.observations) {
      prev = buildRevocationSnapshot({ ca: fx.name, observedAt: o.observed_at, simulated: true, source: { crl_url: fx.crl_url, ocsp_url: null, error: null, signature_verified: null }, crlDer: base64urlDecodeStrict(o.crl_b64u), prev }, privateKey);
      snapshots.push(prev);
    }
    const as_of = fx.observations[fx.observations.length - 1]!.observed_at;
    const ocspDer = base64urlDecodeStrict(fx.ocsp.der_b64u);
    const info = parseOcspResponse(ocspDer);
    const at = new Date(Date.parse(info.this_update) + fx.ocsp.observe_after_hours * 3_600_000).toISOString();
    prev = buildRevocationSnapshot({ ca: fx.name, observedAt: at, simulated: true, source: { crl_url: null, ocsp_url: fx.ocsp_url, error: null, signature_verified: null }, ocspDer, prev }, privateKey);
    snapshots.push(prev);
    return { slug: fx.slug, name: fx.name, snapshots, as_of };
  });
}

export async function simulateRevocationReports(privateKey?: string): Promise<{ report: CaRevocationReport; chain: RevocationChainVerification; slug: string }[]> {
  const out = [];
  for (const ca of simulateRevocation(privateKey)) {
    const chain = await verifyRevocationChain(ca.snapshots);
    out.push({ slug: ca.slug, chain, report: reportCa(ca.snapshots, ca.as_of, chain.valid) });
  }
  return out;
}
