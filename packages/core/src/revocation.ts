/**
 * Revocation Reality: how fast does certificate revocation actually propagate?
 * Parses recorded CRLs / OCSP responses, derives freshness metrics, and keeps them in a signed, hash-chained history
 * that reuses KeyVigil's snapshot signing (Ed25519 over the RFC 8785 canonical form).
 */
import { canonicalize, type JsonValue } from "./crypto/jcs.js";
import { sha256Canonical } from "./crypto/hash.js";
import { base64urlDecodeStrict, base64urlEncode } from "./crypto/encoding.js";
import { publicKeyFromPrivate, signBytes, verifyBytes } from "./crypto/ed25519.js";
import { keyId, signingInputFor, snapshotSha256, PROBE_VERSION } from "./snapshot.js";
import { parseCrl, parseOcspResponse, type CrlInfo, type OcspInfo, type RevokedEntry } from "./crl.js";

export const REVOCATION_SCHEMA = "keyvigil.revocation.v1";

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

const round2 = (x: number) => Math.round(x * 100) / 100;
const hoursBetween = (a: string, b: string) => round2((Date.parse(b) - Date.parse(a)) / 3_600_000);

export function crlPublicationLag(o: Pick<CrlObservation, "this_update" | "next_update" | "observed_at">): PublicationLag {
  const t = Date.parse(o.this_update);
  const n = Date.parse(o.next_update);
  const seen = Date.parse(o.observed_at);
  if ([t, n, seen].some(Number.isNaN)) throw new Error("Invalid timestamp in CRL observation.");
  const h = (ms: number) => round2(ms / 3_600_000);
  return { publication_lag_hours: h(seen - t), overdue: seen > n, headroom_hours: h(n - seen) };
}

export interface RevocationSource {
  crl_url: string | null;
  ocsp_url: string | null;
  error: string | null;
  /** True when the CRL signature was verified against the supplied issuer certificate at snapshot time; null when not checked. */
  signature_verified: boolean | null;
}

export interface CrlState extends Omit<CrlInfo, "revoked"> {
  revoked_count: number;
  revoked: { serial: string; revocation_date: string }[];
}

/** Freshness of the artifacts in one snapshot, evaluated at observed_at. */
export interface ObservationMetrics {
  /** True when observed_at is after the CRL's nextUpdate (relying parties would hold an expired CRL). */
  crl_stale: boolean | null;
  crl_age_hours: number | null;
  /** Hours until nextUpdate (negative when stale). */
  crl_headroom_hours: number | null;
  /** Hours past nextUpdate, 0 when not stale. */
  crl_stale_hours: number | null;
  ocsp_fresh: boolean | null;
  ocsp_age_hours: number | null;
  ocsp_headroom_hours: number | null;
  ocsp_validity_hours: number | null;
}

export interface RevocationSnapshot {
  schema: typeof REVOCATION_SCHEMA;
  snapshot_id: string;
  ca: string;
  seq: number;
  prev_sha256: string | null;
  observed_at: string;
  simulated: boolean;
  source: RevocationSource;
  /** Raw DER, base64url. Everything below is recomputed from it by the verifier. */
  raw: { crl: string | null; ocsp: string | null };
  crl: CrlState | null;
  ocsp: OcspInfo | null;
  metrics: ObservationMetrics;
  probe: { name: string; version: string };
  signer: { key_id: string; public_key: string };
  signature: { algorithm: "Ed25519"; encoding: "base64url"; value: string };
}

export function computeMetrics(observedAt: string, crl: CrlState | null, ocsp: OcspInfo | null): ObservationMetrics {
  const m: ObservationMetrics = { crl_stale: null, crl_age_hours: null, crl_headroom_hours: null, crl_stale_hours: null, ocsp_fresh: null, ocsp_age_hours: null, ocsp_headroom_hours: null, ocsp_validity_hours: null };
  if (crl) {
    m.crl_age_hours = hoursBetween(crl.this_update, observedAt);
    if (crl.next_update) {
      m.crl_headroom_hours = hoursBetween(observedAt, crl.next_update);
      m.crl_stale = m.crl_headroom_hours < 0;
      m.crl_stale_hours = m.crl_stale ? -m.crl_headroom_hours : 0;
    }
  }
  if (ocsp) {
    m.ocsp_age_hours = hoursBetween(ocsp.this_update, observedAt);
    if (ocsp.next_update) {
      m.ocsp_headroom_hours = hoursBetween(observedAt, ocsp.next_update);
      m.ocsp_validity_hours = hoursBetween(ocsp.this_update, ocsp.next_update);
    }
    m.ocsp_fresh = m.ocsp_age_hours >= 0 && (m.ocsp_headroom_hours === null || m.ocsp_headroom_hours >= 0);
  }
  return m;
}

function toState(info: CrlInfo): CrlState {
  const { revoked, ...rest } = info;
  return { ...rest, revoked_count: revoked.length, revoked: revoked.map((r: RevokedEntry) => ({ serial: r.serial, revocation_date: r.revocation_date })) };
}

export interface BuildRevocationInput {
  ca: string;
  observedAt: string;
  simulated: boolean;
  source: RevocationSource;
  crlDer?: Uint8Array | null;
  ocspDer?: Uint8Array | null;
  prev?: RevocationSnapshot | null;
}

export function buildRevocationSnapshot(input: BuildRevocationInput, privateKey: string): RevocationSnapshot {
  const publicKey = publicKeyFromPrivate(privateKey);
  const crl = input.crlDer ? toState(parseCrl(input.crlDer)) : null;
  const ocsp = input.ocspDer ? parseOcspResponse(input.ocspDer) : null;
  const body = {
    schema: REVOCATION_SCHEMA,
    ca: input.ca,
    seq: input.prev ? input.prev.seq + 1 : 0,
    prev_sha256: input.prev ? snapshotSha256(input.prev) : null,
    observed_at: input.observedAt,
    simulated: input.simulated,
    source: input.source,
    raw: { crl: input.crlDer ? base64urlEncode(input.crlDer) : null, ocsp: input.ocspDer ? base64urlEncode(input.ocspDer) : null },
    crl,
    ocsp,
    metrics: computeMetrics(input.observedAt, crl, ocsp),
    probe: { name: "keyvigil", version: PROBE_VERSION },
    signer: { key_id: keyId(publicKey), public_key: publicKey }
  };
  const snapshot_id = "kvr_" + sha256Canonical(body).slice(0, 24);
  const { schema, ...rest } = body;
  const withId = { schema, snapshot_id, ...rest };
  return { ...withId, signature: { algorithm: "Ed25519", encoding: "base64url", value: signBytes(signingInputFor(REVOCATION_SCHEMA, withId), privateKey) } } as RevocationSnapshot;
}

export interface RevocationVerifyCheck {
  id: "schema" | "signature" | "signer" | "state" | "trust";
  ok: boolean;
  detail: string;
}

export interface RevocationVerification {
  valid: boolean;
  trusted: boolean | null;
  sha256: string | null;
  checks: RevocationVerifyCheck[];
}

/** Offline verification: schema, Ed25519 signature, signer id, and CRL/OCSP/metrics recomputed from the raw DER. */
export async function verifyRevocationSnapshot(input: unknown, options: { trustedKeyIds?: string[] } = {}): Promise<RevocationVerification> {
  const checks: RevocationVerifyCheck[] = [];
  const fail = (id: RevocationVerifyCheck["id"], detail: string): RevocationVerification => {
    checks.push({ id, ok: false, detail });
    return { valid: false, trusted: null, sha256: null, checks };
  };
  if (!input || typeof input !== "object" || Array.isArray(input)) return fail("schema", "Snapshot must be a JSON object.");
  const b = input as Partial<RevocationSnapshot>;
  if (b.schema !== REVOCATION_SCHEMA) return fail("schema", "Expected schema " + REVOCATION_SCHEMA + ".");
  if (typeof b.ca !== "string" || typeof b.seq !== "number" || typeof b.observed_at !== "string" || !b.raw || !b.signer || !b.signature || !b.source) return fail("schema", "Snapshot is missing required sections.");
  checks.push({ id: "schema", ok: true, detail: REVOCATION_SCHEMA });
  let sigOk = false;
  try {
    if (b.signature.algorithm !== "Ed25519" || b.signature.encoding !== "base64url") throw new Error("Unsupported signature algorithm.");
    sigOk = (await verifyBytes(signingInputFor(REVOCATION_SCHEMA, b), b.signature.value, b.signer.public_key)).valid;
    checks.push({ id: "signature", ok: sigOk, detail: sigOk ? "Ed25519 signature matches the RFC 8785 canonical payload." : "SIGNATURE_INVALID: the snapshot was modified after signing or signed by another key." });
  } catch (e) {
    checks.push({ id: "signature", ok: false, detail: "SIGNATURE_INVALID: " + String((e as Error).message) });
  }
  let kidOk = false;
  try {
    kidOk = keyId(b.signer.public_key) === b.signer.key_id;
  } catch {
    kidOk = false;
  }
  checks.push({ id: "signer", ok: kidOk, detail: kidOk ? b.signer.key_id : "Signer key_id does not match the public key." });
  let stateOk = false;
  try {
    const crl = b.raw.crl ? toState(parseCrl(base64urlDecodeStrict(b.raw.crl))) : null;
    const ocsp = b.raw.ocsp ? parseOcspResponse(base64urlDecodeStrict(b.raw.ocsp)) : null;
    const same = canonicalize((crl ?? null) as JsonValue) === canonicalize((b.crl ?? null) as unknown as JsonValue) && canonicalize((ocsp ?? null) as unknown as JsonValue) === canonicalize((b.ocsp ?? null) as unknown as JsonValue) && canonicalize(computeMetrics(b.observed_at, crl, ocsp) as unknown as JsonValue) === canonicalize((b.metrics ?? null) as unknown as JsonValue);
    stateOk = same && (crl !== null || ocsp !== null || Boolean(b.source.error));
  } catch {
    stateOk = false;
  }
  checks.push({ id: "state", ok: stateOk, detail: stateOk ? "CRL, OCSP and freshness metrics recomputed from the raw DER." : "STATE_MISMATCH: derived data does not match the raw DER." });
  let trusted: boolean | null = null;
  if (options.trustedKeyIds) {
    trusted = options.trustedKeyIds.includes(b.signer.key_id);
    checks.push({ id: "trust", ok: trusted, detail: trusted ? "Signer is in the trusted key list." : "Signer is not in the trusted key list." });
  }
  return { valid: sigOk && kidOk && stateOk, trusted, sha256: snapshotSha256(b), checks };
}

export interface RevocationChainVerification {
  valid: boolean;
  length: number;
  ca: string | null;
  anchored: boolean;
  head_sha256: string | null;
  breaks: { seq: number; reason: string }[];
}

export async function verifyRevocationChain(snapshots: unknown[], options: { trustedKeyIds?: string[] } = {}): Promise<RevocationChainVerification> {
  const list = snapshots.filter((s): s is RevocationSnapshot => !!s && typeof s === "object" && (s as RevocationSnapshot).schema === REVOCATION_SCHEMA).sort((a, b) => a.seq - b.seq);
  const breaks: { seq: number; reason: string }[] = [];
  if (list.length !== snapshots.length) breaks.push({ seq: -1, reason: snapshots.length - list.length + " item(s) are not keyvigil revocation snapshots." });
  const ca = list[0]?.ca ?? null;
  for (let i = 0; i < list.length; i++) {
    const s = list[i]!;
    const v = await verifyRevocationSnapshot(s, options);
    if (!v.valid) breaks.push({ seq: s.seq, reason: v.checks.filter((c) => !c.ok).map((c) => c.detail).join(" ") });
    if (options.trustedKeyIds && v.trusted === false) breaks.push({ seq: s.seq, reason: "Untrusted signer " + s.signer.key_id + "." });
    if (s.ca !== ca) breaks.push({ seq: s.seq, reason: "CA differs from the chain CA." });
    if (i > 0) {
      const p = list[i - 1]!;
      if (s.seq !== p.seq + 1) breaks.push({ seq: s.seq, reason: "Gap or duplicate: expected seq " + (p.seq + 1) + "." });
      if (s.prev_sha256 !== snapshotSha256(p)) breaks.push({ seq: s.seq, reason: "CHAIN_BROKEN: prev_sha256 does not match snapshot " + p.seq + "." });
    }
  }
  const first = list[0];
  const anchored = !!first && first.seq === 0 && first.prev_sha256 === null;
  if (first && first.seq === 0 && first.prev_sha256 !== null) breaks.push({ seq: 0, reason: "First snapshot must have prev_sha256 null." });
  const last = list[list.length - 1];
  return { valid: list.length > 0 && breaks.length === 0, length: list.length, ca, anchored, head_sha256: last ? snapshotSha256(last) : null, breaks };
}

export interface SerialLag {
  serial: string;
  revocation_date: string;
  /** observed_at of the first snapshot whose CRL lists the serial. */
  first_seen_at: string;
  /** thisUpdate of that CRL. */
  first_crl_this_update: string;
  /** first_seen_at - revocation_date, in hours. An upper bound: the CRL may have appeared between two of our polls. */
  observed_lag_hours: number;
  /** CRL thisUpdate - revocation_date (the CA's own stated publication delay), hours. */
  stated_lag_hours: number;
  /** In the first CRL we ever saw: already listed when observation began, so no real lag can be measured. Excluded from statistics. */
  baseline: boolean;
}

export interface OverdueRefresh {
  previous_next_update: string;
  new_this_update: string;
  observed_at: string;
  overdue_hours: number;
}

export interface LagStats {
  count: number;
  median_hours: number | null;
  p95_hours: number | null;
  max_hours: number | null;
}

export interface CaRevocationReport {
  ca: string;
  simulated: boolean;
  snapshots: number;
  chain_valid: boolean | null;
  first_observed_at: string;
  last_observed_at: string;
  crl_snapshots: number;
  distinct_crls: number;
  serials: SerialLag[];
  observed_lag: LagStats;
  stated_lag: LagStats;
  stale_observations: number;
  max_stale_hours: number;
  /** nextUpdate of the latest CRL has passed at report time. */
  stale_now: boolean | null;
  stale_now_hours: number | null;
  overdue_refreshes: OverdueRefresh[];
  /** CRLs whose thisUpdate went backwards. */
  regressions: number;
  ocsp: { observed_at: string; cert_status: OcspInfo["cert_status"]; serial: string; this_update: string; next_update: string | null; validity_hours: number | null; age_hours: number | null; fresh: boolean | null; produced_lag_hours: number } | null;
}

function nearestRank(sorted: number[], p: number): number | null {
  if (!sorted.length) return null;
  return sorted[Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1))]!;
}

export function lagStats(values: number[]): LagStats {
  const s = [...values].sort((a, b) => a - b);
  return { count: s.length, median_hours: nearestRank(s, 50), p95_hours: nearestRank(s, 95), max_hours: s.length ? s[s.length - 1]! : null };
}

/** Derives the revocation report for one CA from its snapshot chain. Pure and deterministic given (snapshots, now). */
export function reportCa(snapshots: RevocationSnapshot[], now: string, chainValid: boolean | null = null): CaRevocationReport {
  const list = [...snapshots].sort((a, b) => a.seq - b.seq);
  if (!list.length) throw new Error("reportCa needs at least one snapshot.");
  const withCrl = list.filter((s) => s.crl);
  const firstCrlSeq = withCrl[0]?.seq;
  const seen = new Map<string, SerialLag>();
  const overdue: OverdueRefresh[] = [];
  let regressions = 0;
  let prevCrl: CrlState | null = null;
  const distinct = new Set<string>();
  for (const s of withCrl) {
    const crl = s.crl!;
    distinct.add(crl.sha256);
    for (const r of crl.revoked) {
      if (!seen.has(r.serial)) {
        seen.set(r.serial, {
          serial: r.serial,
          revocation_date: r.revocation_date,
          first_seen_at: s.observed_at,
          first_crl_this_update: crl.this_update,
          observed_lag_hours: hoursBetween(r.revocation_date, s.observed_at),
          stated_lag_hours: hoursBetween(r.revocation_date, crl.this_update),
          baseline: s.seq === firstCrlSeq
        });
      }
    }
    if (prevCrl && crl.sha256 !== prevCrl.sha256) {
      if (Date.parse(crl.this_update) < Date.parse(prevCrl.this_update)) regressions++;
      else if (prevCrl.next_update && Date.parse(crl.this_update) > Date.parse(prevCrl.next_update)) {
        overdue.push({ previous_next_update: prevCrl.next_update, new_this_update: crl.this_update, observed_at: s.observed_at, overdue_hours: hoursBetween(prevCrl.next_update, crl.this_update) });
      }
    }
    prevCrl = crl;
  }
  const serials = [...seen.values()];
  const measured = serials.filter((x) => !x.baseline);
  const latestCrl = withCrl[withCrl.length - 1]?.crl ?? null;
  const staleNowHours = latestCrl?.next_update ? hoursBetween(latestCrl.next_update, now) : null;
  const lastOcspSnap = [...list].reverse().find((s) => s.ocsp);
  const stale = withCrl.filter((s) => s.metrics.crl_stale);
  return {
    ca: list[0]!.ca,
    simulated: list.every((s) => s.simulated),
    snapshots: list.length,
    chain_valid: chainValid,
    first_observed_at: list[0]!.observed_at,
    last_observed_at: list[list.length - 1]!.observed_at,
    crl_snapshots: withCrl.length,
    distinct_crls: distinct.size,
    serials,
    observed_lag: lagStats(measured.map((x) => x.observed_lag_hours)),
    stated_lag: lagStats(measured.map((x) => x.stated_lag_hours)),
    stale_observations: stale.length,
    max_stale_hours: stale.reduce((m, s) => Math.max(m, s.metrics.crl_stale_hours ?? 0), 0),
    stale_now: staleNowHours === null ? null : staleNowHours > 0,
    stale_now_hours: staleNowHours === null ? null : Math.max(0, staleNowHours),
    overdue_refreshes: overdue,
    regressions,
    ocsp: lastOcspSnap?.ocsp
      ? { observed_at: lastOcspSnap.observed_at, cert_status: lastOcspSnap.ocsp.cert_status, serial: lastOcspSnap.ocsp.serial, this_update: lastOcspSnap.ocsp.this_update, next_update: lastOcspSnap.ocsp.next_update, validity_hours: lastOcspSnap.metrics.ocsp_validity_hours, age_hours: lastOcspSnap.metrics.ocsp_age_hours, fresh: lastOcspSnap.metrics.ocsp_fresh, produced_lag_hours: hoursBetween(lastOcspSnap.ocsp.produced_at, lastOcspSnap.ocsp.this_update) }
      : null
  };
}
