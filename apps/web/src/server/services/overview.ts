import { computeHealth, describeKey, type Health, type KeyFacts, type SnapshotBundle, type TrustEvent } from "@keyvigil/core";
import type { IssuerRow, Repository } from "../repository";

export interface IssuerOverview {
  issuer: IssuerRow;
  latest: SnapshotBundle | null;
  health: Health;
  snapshots: number;
  lastRotation: TrustEvent | null;
  lastRisk: TrustEvent | null;
  keyCount: number;
  observedAt: string | null;
}

const RISK = new Set(["critical", "high", "medium"]);
const ROTATION = new Set(["key_rotated", "short_overlap"]);

export function issuerOverview(repo: Repository, issuer: IssuerRow): IssuerOverview {
  const latest = repo.latestSnapshot(issuer.slug);
  const events = repo.listEvents({ slug: issuer.slug, limit: 5000 });
  const now = latest?.observed_at ?? new Date().toISOString();
  return {
    issuer,
    latest,
    health: computeHealth(events, now, 30, latest ? !latest.state : false),
    snapshots: latest ? latest.seq + 1 : 0,
    lastRotation: events.find((e) => ROTATION.has(e.type)) ?? null,
    lastRisk: events.find((e) => RISK.has(e.severity)) ?? null,
    keyCount: latest?.state?.keys.length ?? 0,
    observedAt: latest?.observed_at ?? null
  };
}

export function fleetOverview(repo: Repository): IssuerOverview[] {
  return repo.listIssuers().map((i) => issuerOverview(repo, i));
}

export interface KeyLifeline {
  thumbprint: string;
  kid: string | null;
  label: string;
  first: string;
  last: string;
  present: boolean;
  firstSeq: number;
  lastSeq: number;
  facts: KeyFacts;
}

/** Presence interval of every key across the snapshot history (for the lifecycle chart and key table). */
export function keyLifelines(history: SnapshotBundle[]): KeyLifeline[] {
  const map = new Map<string, KeyLifeline>();
  const lastSeq = history[history.length - 1]?.seq ?? 0;
  let lastOk = -1;
  for (const s of history) {
    if (!s.state) continue;
    lastOk = s.seq;
    for (const k of s.state.keys) {
      const id = k.thumbprint + "|" + (k.kid ?? "");
      const cur = map.get(id);
      if (cur) {
        cur.last = s.observed_at;
        cur.lastSeq = s.seq;
        cur.facts = k;
      } else map.set(id, { thumbprint: k.thumbprint, kid: k.kid, label: describeKey(k), first: s.observed_at, last: s.observed_at, present: false, firstSeq: s.seq, lastSeq: s.seq, facts: k });
    }
  }
  for (const l of map.values()) l.present = l.lastSeq === lastOk && lastOk >= 0 && lastOk <= lastSeq;
  return [...map.values()].sort((a, b) => a.firstSeq - b.firstSeq || (a.kid ?? "").localeCompare(b.kid ?? ""));
}
