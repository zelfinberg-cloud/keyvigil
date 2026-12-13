import type { DatabaseSync } from "node:sqlite";
import type { AlertRule, SnapshotBundle, TrustEvent } from "@keyvigil/core";

export interface IssuerRow {
  slug: string;
  issuer_url: string;
  name: string;
  description: string;
  simulated: boolean;
  public: boolean;
  created_at: string;
}

export interface SnapshotRow {
  id: string;
  issuer_slug: string;
  seq: number;
  observed_at: string;
  sha256: string;
  prev_sha256: string | null;
  ok: boolean;
  key_count: number;
  key_id: string;
}

export interface SubscriptionRow {
  paddle_subscription_id: string;
  paddle_customer_id: string | null;
  plan: string;
  status: string;
  current_period_end: string | null;
  last_event_occurred_at: string;
  updated_at: string;
}

/** Storage boundary. The bundled adapter is SQLite (node:sqlite); a Postgres adapter can implement the same interface. */
export interface Repository {
  transaction<T>(fn: () => T): T;
  getMeta(key: string): string | null;
  setMeta(key: string, value: string): void;
  listIssuers(): IssuerRow[];
  getIssuer(slug: string): IssuerRow | null;
  getIssuerByUrl(url: string): IssuerRow | null;
  insertIssuer(row: IssuerRow): void;
  insertSnapshot(row: SnapshotRow, body: string): void;
  listSnapshots(slug: string, opts?: { limit?: number; desc?: boolean }): SnapshotRow[];
  getSnapshot(id: string): SnapshotBundle | null;
  getSnapshotBySeq(slug: string, seq: number): SnapshotBundle | null;
  latestSnapshot(slug: string): SnapshotBundle | null;
  allSnapshots(slug: string): SnapshotBundle[];
  replaceEvents(slug: string, events: TrustEvent[]): void;
  listEvents(filter?: { slug?: string; limit?: number; since?: string }): (TrustEvent & { issuer_slug: string })[];
  listAlertRules(): AlertRule[];
  insertAlertRule(rule: AlertRule, createdAt: string): void;
  deleteAlertRule(id: string): boolean;
  listSubscriptions(): SubscriptionRow[];
  getSubscription(id: string): SubscriptionRow | null;
  upsertSubscription(s: SubscriptionRow): void;
  insertWebhookEvent(e: { event_id: string; event_type: string; occurred_at: string; received_at: string }): boolean;
  completeWebhookEvent(id: string, outcome: string): void;
}

type Row = Record<string, unknown>;
const bool = (v: unknown) => v === 1 || v === 1n || v === true;

export class SqliteRepository implements Repository {
  constructor(private readonly db: DatabaseSync) {}

  transaction<T>(fn: () => T): T {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const out = fn();
      this.db.exec("COMMIT");
      return out;
    } catch (e) {
      this.db.exec("ROLLBACK");
      throw e;
    }
  }

  getMeta(key: string) {
    const r = this.db.prepare("SELECT value FROM meta WHERE key = ?").get(key) as Row | undefined;
    return r ? String(r.value) : null;
  }
  setMeta(key: string, value: string) {
    this.db.prepare("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(key, value);
  }

  private issuer(r: Row): IssuerRow {
    return { slug: String(r.slug), issuer_url: String(r.issuer_url), name: String(r.name), description: String(r.description), simulated: bool(r.simulated), public: bool(r.public), created_at: String(r.created_at) };
  }
  listIssuers() {
    return (this.db.prepare("SELECT * FROM issuers ORDER BY simulated, created_at, slug").all() as Row[]).map((r) => this.issuer(r));
  }
  getIssuer(slug: string) {
    const r = this.db.prepare("SELECT * FROM issuers WHERE slug = ?").get(slug) as Row | undefined;
    return r ? this.issuer(r) : null;
  }
  getIssuerByUrl(url: string) {
    const r = this.db.prepare("SELECT * FROM issuers WHERE issuer_url = ?").get(url) as Row | undefined;
    return r ? this.issuer(r) : null;
  }
  insertIssuer(i: IssuerRow) {
    this.db.prepare("INSERT INTO issuers (slug, issuer_url, name, description, simulated, public, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)").run(i.slug, i.issuer_url, i.name, i.description, i.simulated ? 1 : 0, i.public ? 1 : 0, i.created_at);
  }

  insertSnapshot(s: SnapshotRow, body: string) {
    this.db.prepare("INSERT INTO snapshots (id, issuer_slug, seq, observed_at, sha256, prev_sha256, ok, key_count, key_id, body) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)").run(s.id, s.issuer_slug, s.seq, s.observed_at, s.sha256, s.prev_sha256, s.ok ? 1 : 0, s.key_count, s.key_id, body);
  }
  private snap(r: Row): SnapshotRow {
    return { id: String(r.id), issuer_slug: String(r.issuer_slug), seq: Number(r.seq), observed_at: String(r.observed_at), sha256: String(r.sha256), prev_sha256: r.prev_sha256 ? String(r.prev_sha256) : null, ok: bool(r.ok), key_count: Number(r.key_count), key_id: String(r.key_id) };
  }
  listSnapshots(slug: string, opts: { limit?: number; desc?: boolean } = {}) {
    const rows = this.db.prepare("SELECT id, issuer_slug, seq, observed_at, sha256, prev_sha256, ok, key_count, key_id FROM snapshots WHERE issuer_slug = ? ORDER BY seq " + (opts.desc ? "DESC" : "ASC") + " LIMIT ?").all(slug, Math.min(opts.limit ?? 10_000, 10_000)) as Row[];
    return rows.map((r) => this.snap(r));
  }
  private body(r: Row | undefined): SnapshotBundle | null {
    return r ? (JSON.parse(String(r.body)) as SnapshotBundle) : null;
  }
  getSnapshot(id: string) {
    return this.body(this.db.prepare("SELECT body FROM snapshots WHERE id = ?").get(id) as Row | undefined);
  }
  getSnapshotBySeq(slug: string, seq: number) {
    return this.body(this.db.prepare("SELECT body FROM snapshots WHERE issuer_slug = ? AND seq = ?").get(slug, seq) as Row | undefined);
  }
  latestSnapshot(slug: string) {
    return this.body(this.db.prepare("SELECT body FROM snapshots WHERE issuer_slug = ? ORDER BY seq DESC LIMIT 1").get(slug) as Row | undefined);
  }
  allSnapshots(slug: string) {
    return (this.db.prepare("SELECT body FROM snapshots WHERE issuer_slug = ? ORDER BY seq").all(slug) as Row[]).map((r) => JSON.parse(String(r.body)) as SnapshotBundle);
  }

  replaceEvents(slug: string, events: TrustEvent[]) {
    this.db.prepare("DELETE FROM events WHERE issuer_slug = ?").run(slug);
    const ins = this.db.prepare("INSERT INTO events (issuer_slug, seq, at, type, severity, data) VALUES (?, ?, ?, ?, ?, ?)");
    for (const e of events) ins.run(slug, e.seq, e.at, e.type, e.severity, JSON.stringify(e));
  }
  listEvents(filter: { slug?: string; limit?: number; since?: string } = {}) {
    const where: string[] = [];
    const args: (string | number)[] = [];
    if (filter.slug) {
      where.push("issuer_slug = ?");
      args.push(filter.slug);
    }
    if (filter.since) {
      where.push("at >= ?");
      args.push(filter.since);
    }
    args.push(Math.min(filter.limit ?? 1000, 5000));
    const rows = this.db.prepare("SELECT issuer_slug, data FROM events" + (where.length ? " WHERE " + where.join(" AND ") : "") + " ORDER BY seq DESC, id DESC LIMIT ?").all(...args) as Row[];
    return rows.map((r) => ({ ...(JSON.parse(String(r.data)) as TrustEvent), issuer_slug: String(r.issuer_slug) }));
  }

  listAlertRules() {
    return (this.db.prepare("SELECT * FROM alert_rules ORDER BY created_at, id").all() as Row[]).map((r) => ({ id: String(r.id), name: String(r.name), issuer: String(r.issuer), events: JSON.parse(String(r.events)) as AlertRule["events"], min_severity: String(r.min_severity) as AlertRule["min_severity"], webhook_url: String(r.webhook_url), enabled: bool(r.enabled) }));
  }
  insertAlertRule(rule: AlertRule, createdAt: string) {
    this.db.prepare("INSERT INTO alert_rules (id, name, issuer, events, min_severity, webhook_url, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)").run(rule.id, rule.name, rule.issuer, JSON.stringify(rule.events), rule.min_severity, rule.webhook_url, rule.enabled ? 1 : 0, createdAt);
  }
  deleteAlertRule(id: string) {
    return Number(this.db.prepare("DELETE FROM alert_rules WHERE id = ?").run(id).changes) === 1;
  }

  listSubscriptions() {
    return this.db.prepare("SELECT * FROM subscriptions ORDER BY updated_at DESC").all() as unknown as SubscriptionRow[];
  }
  getSubscription(id: string) {
    return (this.db.prepare("SELECT * FROM subscriptions WHERE paddle_subscription_id = ?").get(id) as unknown as SubscriptionRow | undefined) ?? null;
  }
  upsertSubscription(s: SubscriptionRow) {
    this.db.prepare("INSERT INTO subscriptions (paddle_subscription_id, paddle_customer_id, plan, status, current_period_end, last_event_occurred_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(paddle_subscription_id) DO UPDATE SET paddle_customer_id = excluded.paddle_customer_id, plan = excluded.plan, status = excluded.status, current_period_end = excluded.current_period_end, last_event_occurred_at = excluded.last_event_occurred_at, updated_at = excluded.updated_at")
      .run(s.paddle_subscription_id, s.paddle_customer_id, s.plan, s.status, s.current_period_end, s.last_event_occurred_at, s.updated_at);
  }
  insertWebhookEvent(e: { event_id: string; event_type: string; occurred_at: string; received_at: string }) {
    return Number(this.db.prepare("INSERT OR IGNORE INTO webhook_events (event_id, event_type, occurred_at, received_at) VALUES (?, ?, ?, ?)").run(e.event_id, e.event_type, e.occurred_at, e.received_at).changes) === 1;
  }
  completeWebhookEvent(id: string, outcome: string) {
    this.db.prepare("UPDATE webhook_events SET outcome = ? WHERE event_id = ?").run(outcome, id);
  }
}
