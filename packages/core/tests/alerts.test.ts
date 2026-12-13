import { describe, expect, it } from "vitest";
import { buildAlertPayload, crlPublicationLag, REVOCATION_ROADMAP, ruleMatches, signWebhook, verifyWebhookSignature, type AlertRule, type TrustEvent } from "../src/index.js";

const ev: TrustEvent = { type: "short_overlap", severity: "critical", at: "2026-11-26T06:00:00.000Z", seq: 178, kid: "ct-b2", title: "Hard cut-over", detail: "zero overlap" };
const rule: AlertRule = { id: "r1", name: "Rotation risk", issuer: "*", events: ["short_overlap", "kid_reuse"], min_severity: "high", webhook_url: "https://hooks.example/kv", enabled: true };

describe("alert rules", () => {
  it("match by issuer, type and severity", () => {
    expect(ruleMatches(rule, "https://a.example", ev)).toBe(true);
    expect(ruleMatches({ ...rule, enabled: false }, "https://a.example", ev)).toBe(false);
    expect(ruleMatches({ ...rule, issuer: "https://b.example" }, "https://a.example", ev)).toBe(false);
    expect(ruleMatches({ ...rule, events: ["weak_key"] }, "https://a.example", ev)).toBe(false);
    expect(ruleMatches({ ...rule, events: ["*"] }, "https://a.example", { ...ev, type: "weak_key", severity: "medium" })).toBe(false);
    expect(ruleMatches({ ...rule, events: ["*"], min_severity: "info" }, "https://a.example", { ...ev, type: "key_added", severity: "info" })).toBe(true);
  });
  it("build deterministic payloads", () => {
    const a = buildAlertPayload(rule, "https://a.example", ev, "ab".repeat(32), true, "2026-12-01T00:00:00.000Z");
    const b = buildAlertPayload(rule, "https://a.example", ev, "ab".repeat(32), true, "2026-12-02T00:00:00.000Z");
    expect(a.schema).toBe("keyvigil.alert.v1");
    expect(a.alert_id).toBe(b.alert_id);
    expect(a.snapshot).toEqual({ seq: 178, sha256: "ab".repeat(32) });
  });
  it("sign and verify webhook bodies", () => {
    const body = '{"x":1}';
    const sig = signWebhook(body, "whsec_test", 1_800_000_000);
    expect(sig).toMatch(/^t=1800000000,v1=[0-9a-f]{64}$/);
    expect(verifyWebhookSignature(body, sig, "whsec_test", 1_800_000_100)).toBe(true);
    expect(verifyWebhookSignature(body + " ", sig, "whsec_test", 1_800_000_100)).toBe(false);
    expect(verifyWebhookSignature(body, sig, "other", 1_800_000_100)).toBe(false);
    expect(verifyWebhookSignature(body, sig, "whsec_test", 1_800_001_000)).toBe(false);
    expect(verifyWebhookSignature(body, null, "whsec_test", 1_800_000_000)).toBe(false);
  });
});

describe("revocation preview", () => {
  it("computes CRL publication lag", () => {
    expect(crlPublicationLag({ this_update: "2026-12-01T00:00:00Z", next_update: "2026-12-08T00:00:00Z", observed_at: "2026-12-01T06:30:00Z" })).toEqual({ publication_lag_hours: 6.5, overdue: false, headroom_hours: 161.5 });
    expect(crlPublicationLag({ this_update: "2026-12-01T00:00:00Z", next_update: "2026-12-02T00:00:00Z", observed_at: "2026-12-03T00:00:00Z" }).overdue).toBe(true);
    expect(() => crlPublicationLag({ this_update: "x", next_update: "y", observed_at: "z" })).toThrow();
    expect(REVOCATION_ROADMAP.length).toBeGreaterThan(2);
  });
});
