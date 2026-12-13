export const fmtDate = (iso: string | null | undefined) => (iso ? new Date(iso).toLocaleDateString("en-US", { year: "numeric", month: "short", day: "numeric", timeZone: "UTC" }) : "—");
export const fmtDateTime = (iso: string | null | undefined) => (iso ? new Date(iso).toLocaleString("en-US", { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false, timeZone: "UTC" }) + " UTC" : "—");
export const shortHash = (h: string | null | undefined, n = 12) => (h ? h.slice(0, n) + "…" : "—");
export const daysBetween = (a: string, b: string) => Math.max(0, Math.round((Date.parse(b) - Date.parse(a)) / 86_400_000));
export const EVENT_LABEL: Record<string, string> = {
  baseline: "Baseline", key_added: "Key added", key_removed: "Key removed", key_rotated: "Rotated", short_overlap: "Short overlap", kid_reuse: "kid reuse",
  alg_changed: "alg changed", kty_changed: "kty changed", weak_key: "Weak key", private_key_exposed: "Private key", symmetric_key_published: "Symmetric key",
  no_signing_keys: "No signing keys", single_signing_key: "Single key", stale_key: "Stale key", issuer_changed: "Issuer changed", issuer_mismatch: "Issuer mismatch",
  endpoint_changed: "Endpoint changed", algs_supported_changed: "Algs changed", insecure_alg_advertised: "Insecure alg", fetch_failed: "Fetch failed", recovered: "Recovered"
};
