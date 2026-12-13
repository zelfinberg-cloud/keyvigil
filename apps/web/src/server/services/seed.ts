import { analyzeSnapshots, demoSigningKey, generateSimHistory, SIM_ISSUERS, simIssuerUrl, snapshotSha256, type AlertRule } from "@keyvigil/core";
import type { Repository } from "../repository";

export const SEED_VERSION = "sim-2026.12.1";

export const DEFAULT_RULES: AlertRule[] = [
  { id: "rule_rotation_risk", name: "Rotation outage risk", issuer: "*", events: ["short_overlap", "kid_reuse", "no_signing_keys", "issuer_changed"], min_severity: "high", webhook_url: "https://hooks.example.com/keyvigil/rotation", enabled: true },
  { id: "rule_key_hygiene", name: "Key hygiene digest", issuer: "*", events: ["weak_key", "stale_key", "insecure_alg_advertised", "private_key_exposed"], min_severity: "medium", webhook_url: "https://hooks.example.com/keyvigil/hygiene", enabled: true }
];

/** Seeds the six SIMULATED identity providers (signed, hash-chained daily histories) once per database. */
export function seedDemo(repo: Repository): void {
  if (repo.getMeta("seed_version") === SEED_VERSION) return;
  const key = demoSigningKey();
  repo.transaction(() => {
    if (repo.getMeta("seed_version") === SEED_VERSION) return;
    for (const def of SIM_ISSUERS) {
      if (repo.getIssuer(def.slug)) continue;
      repo.insertIssuer({ slug: def.slug, issuer_url: simIssuerUrl(def), name: def.name, description: def.scenario, simulated: true, public: true, created_at: "2026-06-01T00:00:00.000Z" });
      const hist = generateSimHistory(def, key.privateKey);
      for (const s of hist) repo.insertSnapshot({ id: s.snapshot_id, issuer_slug: def.slug, seq: s.seq, observed_at: s.observed_at, sha256: snapshotSha256(s), prev_sha256: s.prev_sha256, ok: s.state !== null, key_count: s.state?.keys.length ?? 0, key_id: s.signer.key_id }, JSON.stringify(s));
      repo.replaceEvents(def.slug, analyzeSnapshots(hist));
    }
    if (!repo.listAlertRules().length) DEFAULT_RULES.forEach((r, i) => repo.insertAlertRule(r, "2026-06-01T00:00:0" + i + ".000Z"));
    repo.setMeta("seed_version", SEED_VERSION);
  });
}
