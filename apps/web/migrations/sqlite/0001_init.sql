CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE issuers (
  slug TEXT PRIMARY KEY,
  issuer_url TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  simulated INTEGER NOT NULL DEFAULT 0,
  public INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL
);

CREATE TABLE snapshots (
  id TEXT PRIMARY KEY,
  issuer_slug TEXT NOT NULL REFERENCES issuers(slug) ON DELETE CASCADE,
  seq INTEGER NOT NULL,
  observed_at TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  prev_sha256 TEXT,
  ok INTEGER NOT NULL,
  key_count INTEGER NOT NULL,
  key_id TEXT NOT NULL,
  body TEXT NOT NULL,
  UNIQUE (issuer_slug, seq)
);
CREATE INDEX snapshots_issuer_time ON snapshots (issuer_slug, observed_at);

CREATE TABLE events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  issuer_slug TEXT NOT NULL REFERENCES issuers(slug) ON DELETE CASCADE,
  seq INTEGER NOT NULL,
  at TEXT NOT NULL,
  type TEXT NOT NULL,
  severity TEXT NOT NULL,
  data TEXT NOT NULL
);
CREATE INDEX events_issuer ON events (issuer_slug, seq);
CREATE INDEX events_at ON events (at);

CREATE TABLE alert_rules (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  issuer TEXT NOT NULL,
  events TEXT NOT NULL,
  min_severity TEXT NOT NULL,
  webhook_url TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL
);

CREATE TABLE subscriptions (
  paddle_subscription_id TEXT PRIMARY KEY,
  paddle_customer_id TEXT,
  plan TEXT NOT NULL,
  status TEXT NOT NULL,
  current_period_end TEXT,
  last_event_occurred_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE webhook_events (
  event_id TEXT PRIMARY KEY,
  event_type TEXT NOT NULL,
  occurred_at TEXT NOT NULL,
  received_at TEXT NOT NULL,
  outcome TEXT
);
