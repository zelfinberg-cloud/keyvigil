import { createHmac } from "node:crypto";
import { parseStrictJson } from "@keyvigil/core";
import { config } from "../config";
import type { Repository } from "../repository";
import { HttpError } from "../security/http";
import { nowIso, timingSafeEqualHex } from "../security/crypto";

export const PLANS = [
  { id: "community", name: "Community", price: 0, blurb: "Open-source probe, CLI and GitHub Action. Self-host the dashboard on SQLite.", features: ["Unlimited issuers on your own runner", "Signed, hash-chained snapshots", "All lifecycle detectors", "Webhook payload format + signatures"] },
  { id: "starter", name: "Starter", price: 49, blurb: "Hosted monitoring for a single product's identity providers.", features: ["10 monitored issuers", "15-minute polling", "Email + webhook alerts", "12-month trust-state archive"] },
  { id: "team", name: "Team", price: 149, blurb: "For platform and security teams running many tenants.", features: ["50 monitored issuers", "5-minute polling", "Alert rules per issuer", "Public archive pages + API"] },
  { id: "scale", name: "Scale", price: 399, blurb: "For SaaS vendors that federate with hundreds of customer IdPs.", features: ["250 monitored issuers", "1-minute polling", "36-month archive + exports", "Priority detector updates"] }
] as const;

export type PaidPlan = "starter" | "team" | "scale";
const PAID: PaidPlan[] = ["starter", "team", "scale"];

/** Paddle-Signature: "ts=<unix>;h1=<hex>" — HMAC-SHA256 over "<ts>:<raw body>", constant-time, with timestamp tolerance. */
export function verifyPaddleSignature(rawBody: string, header: string | null, secret: string, nowSeconds = Math.floor(Date.now() / 1000), toleranceSeconds = config.paddle.webhookToleranceSeconds): boolean {
  if (!header || !secret) return false;
  let ts: string | null = null;
  const h1: string[] = [];
  for (const part of header.split(";")) {
    const i = part.indexOf("=");
    if (i < 0) return false;
    const k = part.slice(0, i).trim();
    const v = part.slice(i + 1).trim();
    if (k === "ts") ts = v;
    else if (k === "h1") h1.push(v.toLowerCase());
  }
  if (!ts || !/^\d{1,12}$/.test(ts) || !h1.length) return false;
  if (Math.abs(nowSeconds - Number(ts)) > toleranceSeconds) return false;
  const expected = createHmac("sha256", secret).update(ts + ":" + rawBody, "utf8").digest("hex");
  let ok = false;
  for (const sig of h1) ok = timingSafeEqualHex(expected, sig) || ok;
  return ok;
}

type Obj = Record<string, unknown>;
const obj = (v: unknown): Obj => (v && typeof v === "object" && !Array.isArray(v) ? (v as Obj) : {});
const str = (v: unknown): string | null => (typeof v === "string" ? v : null);
const ENTITLED = new Set(["active", "trialing", "past_due"]);

export function planForPrice(priceId: string | null): PaidPlan | null {
  if (!priceId) return null;
  const p = config.paddle.prices;
  return PAID.find((plan) => p[plan] && p[plan] === priceId) ?? null;
}

export function hasActiveSubscription(repo: Repository): boolean {
  return repo.listSubscriptions().some((s) => ENTITLED.has(s.status) && s.plan !== "community");
}

export function currentPlan(repo: Repository): string {
  const s = repo.listSubscriptions().find((x) => ENTITLED.has(x.status));
  return s?.plan ?? "community";
}

/** Idempotent (event_id) webhook processing; out-of-order events older than the stored state are ignored. */
export function handlePaddleEvent(repo: Repository, rawBody: string): { duplicate: boolean; status: string } {
  let event: Obj;
  try {
    event = obj(parseStrictJson(rawBody, { maxBytes: 1024 * 1024, maxDepth: 32 }));
  } catch {
    throw new HttpError(400, "MALFORMED_JSON", "Webhook body is not valid JSON.");
  }
  const id = str(event.event_id);
  const type = str(event.event_type);
  const occurredAt = str(event.occurred_at);
  if (!id || !type || !occurredAt || Number.isNaN(Date.parse(occurredAt))) throw new HttpError(400, "INVALID_EVENT", "Missing event_id, event_type or occurred_at.");
  return repo.transaction(() => {
    if (!repo.insertWebhookEvent({ event_id: id, event_type: type, occurred_at: occurredAt, received_at: nowIso() })) return { duplicate: true, status: "processed" };
    let outcome = "ignored";
    if (type.startsWith("subscription.")) {
      const data = obj(event.data);
      const subId = str(data.id);
      if (subId) {
        const existing = repo.getSubscription(subId);
        if (!existing || Date.parse(existing.last_event_occurred_at) <= Date.parse(occurredAt)) {
          const items = Array.isArray(data.items) ? data.items : [];
          const priceId = str(obj(obj(items[0]).price).id);
          repo.upsertSubscription({ paddle_subscription_id: subId, paddle_customer_id: str(data.customer_id) ?? existing?.paddle_customer_id ?? null, plan: planForPrice(priceId) ?? existing?.plan ?? "community", status: str(data.status) ?? existing?.status ?? "unknown", current_period_end: str(obj(data.current_billing_period).ends_at), last_event_occurred_at: occurredAt, updated_at: nowIso() });
          outcome = "processed";
        } else outcome = "stale";
      }
    }
    repo.completeWebhookEvent(id, outcome);
    return { duplicate: false, status: outcome };
  });
}

/** Creates a Paddle checkout. Returns 503 until PADDLE_API_KEY and the plan's price id are configured. */
export async function createCheckout(plan: string): Promise<{ checkout_url: string }> {
  if (!PAID.includes(plan as PaidPlan)) throw new HttpError(422, "INVALID_PLAN", "Plan must be starter, team or scale.");
  const priceId = config.paddle.prices[plan as PaidPlan];
  if (!config.paddle.apiKey || !priceId) throw new HttpError(503, "BILLING_NOT_CONFIGURED", "Billing is not configured on this server. Set PADDLE_API_KEY and PADDLE_PRICE_STARTER / PADDLE_PRICE_TEAM / PADDLE_PRICE_SCALE.");
  const res = await fetch(config.paddle.apiBase + "/transactions", { method: "POST", headers: { Authorization: "Bearer " + config.paddle.apiKey, "Content-Type": "application/json" }, body: JSON.stringify({ items: [{ price_id: priceId, quantity: 1 }] }), signal: AbortSignal.timeout(10_000) });
  if (!res.ok) throw new HttpError(502, "BILLING_PROVIDER_ERROR", "Paddle returned HTTP " + res.status + ".");
  const url = str(obj(obj(obj(await res.json()).data).checkout).url);
  if (!url) throw new HttpError(502, "BILLING_PROVIDER_ERROR", "Paddle did not return a checkout URL.");
  return { checkout_url: url };
}

export const billingConfigured = () => Boolean(config.paddle.apiKey && config.paddle.webhookSecret);
