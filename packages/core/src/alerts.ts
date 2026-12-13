import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, utf8Encode } from "./crypto/encoding.js";
import { sha256Canonical } from "./crypto/hash.js";
import { atLeast } from "./analyze.js";
import type { EventType, Severity, TrustEvent } from "./types.js";

export const ALERT_SCHEMA = "keyvigil.alert.v1";

export interface AlertRule {
  id: string;
  name: string;
  /** Exact issuer URL, or "*" for every monitored issuer. */
  issuer: string;
  /** Event types to match; ["*"] matches all. */
  events: (EventType | "*")[];
  min_severity: Severity;
  webhook_url: string;
  enabled: boolean;
}

export interface AlertPayload {
  schema: typeof ALERT_SCHEMA;
  alert_id: string;
  rule: { id: string; name: string };
  issuer: string;
  event: TrustEvent;
  snapshot: { seq: number; sha256: string | null };
  simulated: boolean;
  generated_at: string;
}

export function ruleMatches(rule: AlertRule, issuer: string, ev: TrustEvent): boolean {
  if (!rule.enabled) return false;
  if (rule.issuer !== "*" && rule.issuer !== issuer) return false;
  if (!rule.events.includes("*") && !rule.events.includes(ev.type)) return false;
  return atLeast(ev.severity, rule.min_severity);
}

/** Deterministic alert payload; alert_id is content-derived so retries are idempotent for receivers. */
export function buildAlertPayload(rule: AlertRule, issuer: string, ev: TrustEvent, snapshotSha: string | null, simulated: boolean, generatedAt: string): AlertPayload {
  const core = { rule: { id: rule.id, name: rule.name }, issuer, event: ev, snapshot: { seq: ev.seq, sha256: snapshotSha } };
  return { schema: ALERT_SCHEMA, alert_id: "kva_" + sha256Canonical(core).slice(0, 24), ...core, simulated, generated_at: generatedAt };
}

/** Webhook signature header value: "t=<unix>,v1=<hex HMAC-SHA256(secret, t + '.' + body)>". */
export function signWebhook(body: string, secret: string, timestamp: number): string {
  return "t=" + timestamp + ",v1=" + bytesToHex(hmac(sha256, utf8Encode(secret), utf8Encode(timestamp + "." + body)));
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

export function verifyWebhookSignature(body: string, header: string | null, secret: string, nowSeconds: number, toleranceSeconds = 300): boolean {
  if (!header || !secret) return false;
  const parts = Object.fromEntries(header.split(",").map((p) => p.trim().split("=") as [string, string]));
  const t = Number(parts.t);
  if (!Number.isInteger(t) || Math.abs(nowSeconds - t) > toleranceSeconds || typeof parts.v1 !== "string") return false;
  return constantTimeEqual(signWebhook(body, secret, t).split(",v1=")[1]!, parts.v1.toLowerCase());
}
