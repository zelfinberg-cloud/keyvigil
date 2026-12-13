import { buildAlertPayload, EVENT_TYPES, ruleMatches, SEVERITIES, signWebhook, type AlertPayload, type AlertRule, type EventType, type Severity } from "@keyvigil/core";
import type { Repository } from "../repository";
import { HttpError } from "../security/http";
import { newId, nowIso } from "../security/crypto";

export const DEMO_WEBHOOK_SECRET = "whsec_demo_public_do_not_use";

type Obj = Record<string, unknown>;

/** Validates a create-rule request body. Webhook URLs must be https (they are never called in demo mode). */
export function parseRule(body: unknown): AlertRule {
  if (!body || typeof body !== "object" || Array.isArray(body)) throw new HttpError(400, "INVALID_BODY", "Expected a JSON object.");
  const b = body as Obj;
  const name = typeof b.name === "string" ? b.name.trim() : "";
  if (!name || name.length > 80) throw new HttpError(422, "INVALID_NAME", "Name is required (max 80 characters).");
  const issuer = typeof b.issuer === "string" && b.issuer.trim() ? b.issuer.trim() : "*";
  const events = Array.isArray(b.events) && b.events.length ? b.events : ["*"];
  if (!events.every((e) => e === "*" || EVENT_TYPES.includes(e as EventType))) throw new HttpError(422, "INVALID_EVENTS", "Unknown event type.");
  const min = (typeof b.min_severity === "string" ? b.min_severity : "high") as Severity;
  if (!SEVERITIES.includes(min)) throw new HttpError(422, "INVALID_SEVERITY", "min_severity must be one of " + SEVERITIES.join(", ") + ".");
  const url = typeof b.webhook_url === "string" ? b.webhook_url.trim() : "";
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new HttpError(422, "INVALID_WEBHOOK_URL", "webhook_url must be an absolute https URL.");
  }
  if (parsed.protocol !== "https:" || parsed.username || parsed.password || url.length > 500) throw new HttpError(422, "INVALID_WEBHOOK_URL", "webhook_url must be an absolute https URL without credentials.");
  return { id: "rule_" + newId().replace(/-/g, "").slice(0, 16), name, issuer, events: events as AlertRule["events"], min_severity: min, webhook_url: parsed.toString(), enabled: true };
}

export function createRule(repo: Repository, body: unknown): AlertRule {
  const rule = parseRule(body);
  if (repo.listAlertRules().length >= 50) throw new HttpError(409, "TOO_MANY_RULES", "Rule limit reached.");
  repo.insertAlertRule(rule, nowIso());
  return rule;
}

export interface RulePreview {
  rule: AlertRule;
  matches: number;
  sample: AlertPayload | null;
  signatureHeader: string | null;
}

/** Shows what a rule would have fired for the stored history, with a signed sample payload. Nothing is sent. */
export function previewRule(repo: Repository, rule: AlertRule): RulePreview {
  const issuers = new Map(repo.listIssuers().map((i) => [i.slug, i]));
  const hits = repo.listEvents({ limit: 5000 }).filter((e) => ruleMatches(rule, issuers.get(e.issuer_slug)?.issuer_url ?? "", e));
  const top = hits[0];
  if (!top) return { rule, matches: 0, sample: null, signatureHeader: null };
  const iss = issuers.get(top.issuer_slug)!;
  const snap = repo.getSnapshotBySeq(top.issuer_slug, top.seq);
  const { issuer_slug: _s, ...event } = top;
  void _s;
  const sample = buildAlertPayload(rule, iss.issuer_url, event, snap ? snapSha(repo, top.issuer_slug, top.seq) : null, iss.simulated, snap?.observed_at ?? top.at);
  return { rule, matches: hits.length, sample, signatureHeader: signWebhook(JSON.stringify(sample), DEMO_WEBHOOK_SECRET, Math.floor(Date.parse(sample.generated_at) / 1000)) };
}

function snapSha(repo: Repository, slug: string, seq: number): string | null {
  return repo.listSnapshots(slug).find((s) => s.seq === seq)?.sha256 ?? null;
}
