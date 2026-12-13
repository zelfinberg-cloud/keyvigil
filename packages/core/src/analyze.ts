import { isSigningKey } from "./jwk.js";
import { ENDPOINT_FIELDS } from "./normalize.js";
import { DEFAULT_POLICY, SEVERITY_RANK, type KeyFacts, type Policy, type Severity, type TrustEvent, type TrustState } from "./types.js";

/** One observation in an issuer's history. state is null when the fetch failed. */
export interface Observation {
  seq: number;
  at: string;
  issuer: string;
  state: TrustState | null;
  error?: string | null;
}

const H = 3_600_000;
const INSECURE_ALGS = new Set(["none", "HS256", "HS384", "HS512"]);
export const keyLabel = (k: Pick<KeyFacts, "kid" | "thumbprint">) => (k.kid ? "kid " + k.kid : "thumbprint " + k.thumbprint.slice(0, 12) + "…");
export const describeKey = (k: KeyFacts) => [k.kty, k.crv, k.bits ? k.bits + "-bit" : null, k.alg].filter(Boolean).join(" ");

export function formatDuration(ms: number): string {
  const h = ms / H;
  if (h < 1) return Math.round(ms / 60000) + " min";
  if (h < 48) return Math.round(h * 10) / 10 + " h";
  return Math.round(h / 24) + " days";
}

function weakness(k: KeyFacts, policy: Policy): { severity: Severity; why: string } | null {
  if (k.kty === "RSA" && k.bits !== null && k.bits < policy.minRsaBits) return { severity: k.bits < 1024 ? "critical" : "high", why: "RSA modulus is " + k.bits + " bits (policy minimum " + policy.minRsaBits + ")." };
  if (k.alg && INSECURE_ALGS.has(k.alg) && k.kty !== "oct") return { severity: "high", why: "Asymmetric key advertises alg " + k.alg + "." };
  if (k.kty === "EC" && k.crv === "secp256k1") return { severity: "low", why: "secp256k1 is not a registered curve for OpenID Connect ID tokens." };
  return null;
}

function issuerMatches(st: TrustState, issuer: string): boolean {
  return st.discovery.issuer === issuer;
}

/** Posture findings for a state, reported only when newly true compared to the previous state. */
function postureEvents(o: Observation, policy: Policy, prev: TrustState | null): TrustEvent[] {
  const st = o.state!;
  const ev: TrustEvent[] = [];
  const prevThumbs = new Set(prev?.keys.map((k) => k.thumbprint) ?? []);
  for (const k of st.keys) {
    if (prevThumbs.has(k.thumbprint)) continue;
    if (k.has_private) ev.push({ type: "private_key_exposed", severity: "critical", at: o.at, seq: o.seq, kid: k.kid, thumbprint: k.thumbprint, title: "Private key material published (" + keyLabel(k) + ")", detail: "The public JWKS contains private JWK members (d, p, q…). Treat the key as compromised and rotate immediately." });
    if (k.kty === "oct") ev.push({ type: "symmetric_key_published", severity: "critical", at: o.at, seq: o.seq, kid: k.kid, thumbprint: k.thumbprint, title: "Symmetric key in public JWKS (" + keyLabel(k) + ")", detail: "An oct (shared-secret) key is published; anyone can forge HMAC-signed tokens." });
    const w = weakness(k, policy);
    if (w) ev.push({ type: "weak_key", severity: w.severity, at: o.at, seq: o.seq, kid: k.kid, thumbprint: k.thumbprint, title: "Weak signing key (" + keyLabel(k) + ")", detail: w.why, after: describeKey(k) });
  }
  const sig = st.keys.filter(isSigningKey);
  const prevSig = prev ? prev.keys.filter(isSigningKey).length : -1;
  if (sig.length === 0 && prevSig !== 0) ev.push({ type: "no_signing_keys", severity: "critical", at: o.at, seq: o.seq, title: "JWKS has no usable signing keys", detail: "Relying parties cannot validate any token signature. Expect a full authentication outage." + (st.invalid_keys ? " " + st.invalid_keys + " malformed key(s) were skipped." : "") });
  if (sig.length === 1 && prevSig !== 1) ev.push({ type: "single_signing_key", severity: "medium", at: o.at, seq: o.seq, kid: sig[0]!.kid, title: "Only one signing key published", detail: "No successor key is pre-published, so the next rotation is likely to be a hard cut-over for clients that cache the JWKS." });
  const insecure = st.discovery.id_token_signing_alg_values_supported.filter((a) => INSECURE_ALGS.has(a));
  const prevAlgs = new Set(prev?.discovery.id_token_signing_alg_values_supported ?? []);
  const newInsecure = insecure.filter((a) => !prevAlgs.has(a));
  if (newInsecure.length) ev.push({ type: "insecure_alg_advertised", severity: newInsecure.includes("none") ? "critical" : "high", at: o.at, seq: o.seq, title: "Insecure ID token algorithm advertised: " + newInsecure.join(", "), detail: "id_token_signing_alg_values_supported now includes " + newInsecure.join(", ") + ". Relying parties that trust this list can be downgraded.", after: insecure });
  if (!issuerMatches(st, o.issuer) && (!prev || issuerMatches(prev, o.issuer))) ev.push({ type: "issuer_mismatch", severity: "high", at: o.at, seq: o.seq, title: "Discovery issuer does not match the configured issuer", detail: "OpenID Connect Discovery 1.0 requires the issuer value to exactly match the URL the document was fetched for. Strict clients will reject tokens.", before: o.issuer, after: st.discovery.issuer });
  return ev;
}

/**
 * Turns a chronological series of observations into key-lifecycle events.
 * Tracks first-seen time per key thumbprint, kid-to-thumbprint bindings, overlap windows and key age.
 */
export function analyzeHistory(observations: Observation[], policyIn: Partial<Policy> = {}): TrustEvent[] {
  const policy = { ...DEFAULT_POLICY, ...policyIn };
  const events: TrustEvent[] = [];
  const firstSeen = new Map<string, number>();
  const kidBinding = new Map<string, string>();
  const staleEmitted = new Set<string>();
  let prev: TrustState | null = null;
  let failing = false;
  const sorted = [...observations].sort((a, b) => a.seq - b.seq);
  for (const o of sorted) {
    const t = Date.parse(o.at);
    if (!o.state) {
      if (!failing) events.push({ type: "fetch_failed", severity: "high", at: o.at, seq: o.seq, title: "Discovery or JWKS fetch failed", detail: o.error ?? "The issuer did not return a valid discovery document and JWKS." });
      failing = true;
      continue;
    }
    if (failing) events.push({ type: "recovered", severity: "info", at: o.at, seq: o.seq, title: "Issuer reachable again", detail: "Discovery and JWKS fetched successfully after a failure." });
    failing = false;
    const st = o.state;
    if (!prev) events.push({ type: "baseline", severity: "info", at: o.at, seq: o.seq, title: "Baseline captured: " + st.keys.length + " key(s)", detail: "First trust-state snapshot for this issuer. Keys: " + (st.keys.map((k) => keyLabel(k) + " (" + describeKey(k) + ")").join(", ") || "none") + "." });
    events.push(...postureEvents(o, policy, prev));
    if (prev) {
      const d0 = prev.discovery;
      const d1 = st.discovery;
      if (d0.issuer !== d1.issuer) events.push({ type: "issuer_changed", severity: "critical", at: o.at, seq: o.seq, title: "Issuer identifier changed", detail: "The iss claim in new tokens will differ from what relying parties expect. Every client pinned to the old value will reject tokens.", before: d0.issuer, after: d1.issuer });
      for (const f of ENDPOINT_FIELDS) {
        if (d0[f] !== d1[f]) events.push({ type: "endpoint_changed", severity: f === "jwks_uri" || f === "token_endpoint" ? "high" : "medium", at: o.at, seq: o.seq, title: f + " changed", detail: "Discovery field " + f + " changed. Clients that cache or pin endpoints may break.", before: d0[f], after: d1[f] });
      }
      const a0 = d0.id_token_signing_alg_values_supported.join(",");
      const a1 = d1.id_token_signing_alg_values_supported.join(",");
      if (a0 !== a1) events.push({ type: "algs_supported_changed", severity: "low", at: o.at, seq: o.seq, title: "Supported ID token algorithms changed", detail: "id_token_signing_alg_values_supported changed from [" + a0 + "] to [" + a1 + "].", before: d0.id_token_signing_alg_values_supported, after: d1.id_token_signing_alg_values_supported });
    }
    const prevByThumb = new Map((prev?.keys ?? []).map((k) => [k.thumbprint, k]));
    const nextByThumb = new Map(st.keys.map((k) => [k.thumbprint, k]));
    const added = st.keys.filter((k) => !prevByThumb.has(k.thumbprint));
    const removed = (prev?.keys ?? []).filter((k) => !nextByThumb.has(k.thumbprint));
    for (const k of added) {
      if (!firstSeen.has(k.thumbprint)) firstSeen.set(k.thumbprint, t);
      if (prev) events.push({ type: "key_added", severity: "info", at: o.at, seq: o.seq, kid: k.kid, thumbprint: k.thumbprint, title: "Key published: " + keyLabel(k), detail: describeKey(k) + " key added to the JWKS." });
      if (k.kid) {
        const bound = kidBinding.get(k.kid);
        if (bound && bound !== k.thumbprint) {
          const old = prevByThumb.get(bound);
          events.push({ type: "kid_reuse", severity: "high", at: o.at, seq: o.seq, kid: k.kid, thumbprint: k.thumbprint, title: "kid reused for different key material: " + k.kid, detail: "The same kid now identifies a different key. Clients that cache keys by kid keep validating with the old material and reject new tokens.", before: bound, after: k.thumbprint });
          if (old && old.kty !== k.kty) events.push({ type: "kty_changed", severity: "high", at: o.at, seq: o.seq, kid: k.kid, title: "Key type changed under kid " + k.kid, detail: "kty changed from " + old.kty + " to " + k.kty + ".", before: old.kty, after: k.kty });
        }
        kidBinding.set(k.kid, k.thumbprint);
      }
    }
    for (const k of st.keys) {
      const p = prevByThumb.get(k.thumbprint);
      if (p && p.alg !== k.alg) events.push({ type: "alg_changed", severity: "medium", at: o.at, seq: o.seq, kid: k.kid, thumbprint: k.thumbprint, title: "Algorithm changed on " + keyLabel(k), detail: "alg changed from " + (p.alg ?? "unset") + " to " + (k.alg ?? "unset") + " for the same key material.", before: p.alg, after: k.alg });
    }
    for (const k of removed) {
      const kFirst = firstSeen.get(k.thumbprint) ?? 0;
      const succ = st.keys
        .filter((n) => isSigningKey(n) && n.kty === k.kty && n.thumbprint !== k.thumbprint && (firstSeen.get(n.thumbprint) ?? t) >= kFirst)
        .sort((a, b) => (firstSeen.get(b.thumbprint) ?? 0) - (firstSeen.get(a.thumbprint) ?? 0))[0];
      if (!succ) {
        events.push({ type: "key_removed", severity: "low", at: o.at, seq: o.seq, kid: k.kid, thumbprint: k.thumbprint, title: "Key retired: " + keyLabel(k), detail: describeKey(k) + " key removed without a newer successor of the same type." });
        continue;
      }
      const overlap = t - (firstSeen.get(succ.thumbprint) ?? t);
      const base = { at: o.at, seq: o.seq, kid: k.kid, thumbprint: k.thumbprint, before: k.kid ?? k.thumbprint, after: succ.kid ?? succ.thumbprint };
      if (overlap <= 0) events.push({ ...base, type: "short_overlap", severity: "critical", title: "Hard cut-over rotation: " + keyLabel(k) + " → " + keyLabel(succ), detail: "The successor key appeared in the same snapshot that removed the old key (zero overlap). Clients with a cached JWKS reject newly signed tokens until they refetch, and tokens signed by the old key fail immediately." });
      else if (overlap < policy.minOverlapHours * H) events.push({ ...base, type: "short_overlap", severity: "high", title: "Overlap window too short: " + formatDuration(overlap), detail: "The retiring key was removed " + formatDuration(overlap) + " after its successor (" + keyLabel(succ) + ") was first published, below the " + policy.minOverlapHours + " h policy. Long-lived JWKS caches risk a rotation outage." });
      else events.push({ ...base, type: "key_rotated", severity: "info", title: "Key rotated: " + keyLabel(k) + " → " + keyLabel(succ), detail: "Clean rotation with " + formatDuration(overlap) + " of overlap." });
    }
    for (const k of st.keys) {
      const first = firstSeen.get(k.thumbprint);
      if (first !== undefined && !staleEmitted.has(k.thumbprint) && t - first >= policy.maxKeyAgeDays * 24 * H) {
        staleEmitted.add(k.thumbprint);
        events.push({ type: "stale_key", severity: "medium", at: o.at, seq: o.seq, kid: k.kid, thumbprint: k.thumbprint, title: "Stale key: " + keyLabel(k) + " unrotated for " + policy.maxKeyAgeDays + "+ days", detail: "Observed continuously since " + new Date(first).toISOString().slice(0, 10) + ". Long-lived signing keys widen the blast radius of a compromise." });
      }
    }
    prev = st;
  }
  return events;
}

export interface Health {
  score: number;
  grade: "A" | "B" | "C" | "D" | "F";
  status: "healthy" | "warning" | "critical";
  open: Record<Severity, number>;
}

const PENALTY: Record<Severity, number> = { critical: 45, high: 22, medium: 9, low: 2, info: 0 };

/** Health from the events of the trailing window (default 30 days before now) plus the latest fetch status. */
export function computeHealth(events: TrustEvent[], now: string, windowDays = 30, lastFetchFailed = false): Health {
  const since = Date.parse(now) - windowDays * 24 * H;
  const open: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  let score = 100;
  for (const e of events) {
    if (Date.parse(e.at) < since || e.type === "recovered" || e.type === "fetch_failed") continue;
    open[e.severity]++;
    score -= PENALTY[e.severity];
  }
  if (lastFetchFailed) {
    score -= 30;
    open.high++;
  }
  score = Math.max(0, Math.min(100, score));
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
  const status = open.critical > 0 || score < 40 ? "critical" : score < 90 ? "warning" : "healthy";
  return { score, grade, status, open };
}

export function atLeast(sev: Severity, min: Severity): boolean {
  return SEVERITY_RANK[sev] >= SEVERITY_RANK[min];
}

/** Events between two specific states (used by the CLI diff command). */
export function diffStates(issuer: string, before: { at: string; state: TrustState | null }, after: { at: string; state: TrustState | null }, policy: Partial<Policy> = {}): TrustEvent[] {
  return analyzeHistory([{ seq: 0, at: before.at, issuer, state: before.state }, { seq: 1, at: after.at, issuer, state: after.state }], policy).filter((e) => e.seq === 1);
}
