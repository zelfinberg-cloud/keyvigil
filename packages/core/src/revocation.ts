/**
 * Revocation Reality (preview module): measures how late certificate authorities publish CRLs and OCSP data.
 * v0.1 ships only the pure lag calculation below; collection is on the roadmap.
 */
export interface CrlObservation {
  ca: string;
  crl_url: string;
  this_update: string;
  next_update: string;
  observed_at: string;
}

export interface PublicationLag {
  /** Hours between thisUpdate and the moment the CRL was first observed. */
  publication_lag_hours: number;
  /** True when observed after nextUpdate, i.e. relying parties hold an expired CRL. */
  overdue: boolean;
  /** Hours remaining before nextUpdate (negative when overdue). */
  headroom_hours: number;
}

export function crlPublicationLag(o: Pick<CrlObservation, "this_update" | "next_update" | "observed_at">): PublicationLag {
  const t = Date.parse(o.this_update);
  const n = Date.parse(o.next_update);
  const seen = Date.parse(o.observed_at);
  if ([t, n, seen].some(Number.isNaN)) throw new Error("Invalid timestamp in CRL observation.");
  const h = (ms: number) => Math.round((ms / 3_600_000) * 100) / 100;
  return { publication_lag_hours: h(seen - t), overdue: seen > n, headroom_hours: h(n - seen) };
}

export const REVOCATION_ROADMAP = [
  { milestone: "v0.2", item: "Fetch and parse CRLs (DER) listed in CCADB disclosures; record thisUpdate/nextUpdate and first-seen time." },
  { milestone: "v0.2", item: "OCSP probe for a sample serial per issuing CA; record producedAt and response freshness." },
  { milestone: "v0.3", item: "Signed, hash-chained revocation snapshots using the same keyvigil snapshot format." },
  { milestone: "v0.3", item: "Per-CA publication-lag dashboards and overdue-CRL alerts." }
] as const;
