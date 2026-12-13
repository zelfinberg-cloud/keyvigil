import { createHmac } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import { simIssuer, simulateDocs, verifyChain, verifySnapshot, type FetchLike } from "@keyvigil/core";

const ORIGIN = "http://localhost:3300";
const SECRET = "pdl_ntfset_test_secret_0123456789";
const dir = mkdtempSync(join(tmpdir(), "kv-web-"));

type H = (req: Request, ctx: { params: Promise<Record<string, unknown>> }) => Promise<Response>;
async function call(h: unknown, method: string, path: string, opts: { body?: unknown; raw?: string; headers?: Record<string, string>; params?: Record<string, unknown>; origin?: string | null } = {}) {
  const headers: Record<string, string> = { host: "localhost:3300", ...(opts.origin === null ? {} : { origin: opts.origin ?? ORIGIN }), ...opts.headers };
  let body: string | undefined;
  if (opts.raw !== undefined) body = opts.raw;
  else if (opts.body !== undefined) {
    body = JSON.stringify(opts.body);
    headers["content-type"] ??= "application/json";
  }
  const res = await (h as H)(new Request(ORIGIN + path, { method, headers, body }), { params: Promise.resolve(opts.params ?? {}) });
  const text = await res.text();
  let json: any = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = text;
  }
  return { status: res.status, headers: res.headers, json };
}

let R: Record<string, any>;

beforeAll(async () => {
  process.env.DATABASE_URL = "file:" + join(dir, "test.db");
  for (const k of ["PADDLE_API_KEY", "PADDLE_WEBHOOK_SECRET", "KEYVIGIL_LIVE_POLLING", "KEYVIGIL_ADMIN_TOKEN", "KEYVIGIL_ALLOW_PRIVATE_HOSTS"]) delete process.env[k];
  R = {
    health: await import("../src/app/api/health/route"),
    issuers: await import("../src/app/api/v1/issuers/route"),
    issuer: await import("../src/app/api/v1/issuers/[slug]/route"),
    poll: await import("../src/app/api/v1/issuers/[slug]/poll/route"),
    chain: await import("../src/app/api/v1/issuers/[slug]/chain/route"),
    snapshot: await import("../src/app/api/v1/snapshots/[id]/route"),
    verify: await import("../src/app/api/verify/route"),
    sample: await import("../src/app/api/demo/sample/route"),
    rules: await import("../src/app/api/alert-rules/route"),
    rule: await import("../src/app/api/alert-rules/[id]/route"),
    checkout: await import("../src/app/api/billing/checkout/route"),
    paddle: await import("../src/app/api/webhooks/paddle/route"),
    keys: await import("../src/app/api/well-known/keys/route")
  };
});

describe("read API", () => {
  it("health", async () => {
    expect((await call(R.health.GET, "GET", "/api/health")).json).toMatchObject({ status: "ok", service: "keyvigil" });
  });
  it("lists the six simulated issuers with deterministic health", async () => {
    const r = await call(R.issuers.GET, "GET", "/api/v1/issuers");
    expect(r.status).toBe(200);
    const by = Object.fromEntries(r.json.issuers.map((i: any) => [i.slug, i]));
    expect(Object.keys(by).sort()).toEqual(["adatum", "contoso", "fabrikam", "northwind", "tailspin", "woodgrove"]);
    expect(r.json.issuers.every((i: any) => i.simulated && i.snapshots === 196)).toBe(true);
    expect(by.northwind.health.grade).toBe("A");
    expect(by.contoso.health).toMatchObject({ grade: "D", status: "critical" });
    expect(by.fabrikam.health.grade).toBe("F");
  });
  it("returns issuer detail with key lifelines and events", async () => {
    const r = await call(R.issuer.GET, "GET", "/api/v1/issuers/contoso", { params: { slug: "contoso" } });
    expect(r.json.keys.map((k: any) => k.kid)).toEqual(["ct-a1", "ct-b2", "ct-c3"]);
    expect(r.json.events.some((e: any) => e.type === "short_overlap" && e.severity === "critical")).toBe(true);
    expect((await call(R.issuer.GET, "GET", "/api/v1/issuers/nope", { params: { slug: "nope" } })).status).toBe(404);
  });
  it("exports a verifiable public chain and individual snapshots", async () => {
    const r = await call(R.chain.GET, "GET", "/api/v1/issuers/fabrikam/chain", { params: { slug: "fabrikam" } });
    expect(r.status).toBe(200);
    expect(r.headers.get("content-disposition")).toContain("fabrikam-trust-state-chain.json");
    expect(r.json.verification).toMatchObject({ valid: true, length: 196, anchored: true });
    expect((await verifyChain(r.json.snapshots)).valid).toBe(true);
    const id = r.json.snapshots[10].snapshot_id;
    const s = await call(R.snapshot.GET, "GET", "/api/v1/snapshots/" + id, { params: { id } });
    expect(s.json.simulated).toBe(true);
    expect((await verifySnapshot(s.json)).valid).toBe(true);
    expect((await call(R.snapshot.GET, "GET", "/api/v1/snapshots/x", { params: { id: "x" } })).status).toBe(404);
  });
  it("publishes signing keys", async () => {
    const r = await call(R.keys.GET, "GET", "/.well-known/keyvigil-keys.json");
    expect(r.json.keys.map((k: any) => k.purpose)).toEqual(["live-snapshots", "simulated-demo"]);
  });
});

describe("verify API", () => {
  it("verifies a snapshot and flags the demo signer", async () => {
    const sample = (await call(R.sample.GET, "GET", "/api/demo/sample?issuer=contoso")).json;
    const r = await call(R.verify.POST, "POST", "/api/verify", { body: sample });
    expect(r.json).toMatchObject({ kind: "snapshot", snapshot: { valid: true } });
    expect(r.json.signer_note).toContain("demo signer");
    sample.raw.jwks.keys[0].kid = "evil";
    const bad = await call(R.verify.POST, "POST", "/api/verify", { body: sample });
    expect(bad.json.snapshot.valid).toBe(false);
  });
  it("verifies chains and detects reordering damage", async () => {
    const chain = (await call(R.sample.GET, "GET", "/api/demo/sample?issuer=adatum&kind=chain")).json;
    expect(chain).toHaveLength(8);
    expect((await call(R.verify.POST, "POST", "/api/verify", { body: chain })).json.chain.valid).toBe(true);
    expect((await call(R.verify.POST, "POST", "/api/verify", { body: { snapshots: chain } })).json.chain.valid).toBe(true);
    chain.splice(3, 1);
    const broken = await call(R.verify.POST, "POST", "/api/verify", { body: chain });
    expect(broken.json.chain.valid).toBe(false);
  });
  it("rejects malformed input", async () => {
    expect((await call(R.verify.POST, "POST", "/api/verify", { raw: "{bad", headers: { "content-type": "application/json" } })).status).toBe(400);
    expect((await call(R.verify.POST, "POST", "/api/verify", { raw: "{}", headers: { "content-type": "text/plain" } })).status).toBe(415);
    expect((await call(R.verify.POST, "POST", "/api/verify", { raw: '{"a":1,"a":2}', headers: { "content-type": "application/json" } })).status).toBe(400);
    expect((await call(R.verify.POST, "POST", "/api/verify", { body: { schema: "nope" } })).json.snapshot.valid).toBe(false);
    expect((await call(R.sample.GET, "GET", "/api/demo/sample?issuer=missing")).status).toBe(404);
  });
});

describe("alert rules", () => {
  it("seeds default rules with historical matches and signed payload previews", async () => {
    const r = await call(R.rules.GET, "GET", "/api/alert-rules");
    expect(r.json.rules.map((x: any) => x.rule.id)).toEqual(["rule_rotation_risk", "rule_key_hygiene"]);
    const rot = r.json.rules[0];
    expect(rot.matches).toBeGreaterThan(0);
    expect(rot.sample).toMatchObject({ schema: "keyvigil.alert.v1", simulated: true });
    expect(rot.signatureHeader).toMatch(/^t=\d+,v1=[0-9a-f]{64}$/);
  });
  it("creates, validates and deletes rules with CSRF protection", async () => {
    const body = { name: "Pager", issuer: "*", events: ["kid_reuse"], min_severity: "high", webhook_url: "https://hooks.example.com/x" };
    const c = await call(R.rules.POST, "POST", "/api/alert-rules", { body });
    expect(c.status).toBe(201);
    expect(c.json.matches).toBe(1);
    expect((await call(R.rules.POST, "POST", "/api/alert-rules", { body, origin: "https://evil.example" })).status).toBe(403);
    expect((await call(R.rules.POST, "POST", "/api/alert-rules", { body: { ...body, webhook_url: "http://x.example" } })).status).toBe(422);
    expect((await call(R.rules.POST, "POST", "/api/alert-rules", { body: { ...body, events: ["bogus"] } })).status).toBe(422);
    expect((await call(R.rules.POST, "POST", "/api/alert-rules", { body: { ...body, min_severity: "huge" } })).status).toBe(422);
    expect((await call(R.rules.POST, "POST", "/api/alert-rules", { body: { ...body, name: "" } })).status).toBe(422);
    const id = c.json.rule.id;
    expect((await call(R.rule.DELETE, "DELETE", "/api/alert-rules/" + id, { params: { id } })).status).toBe(200);
    expect((await call(R.rule.DELETE, "DELETE", "/api/alert-rules/" + id, { params: { id } })).status).toBe(404);
  });
});

describe("live polling", () => {
  it("is disabled by default", async () => {
    expect((await call(R.issuers.POST, "POST", "/api/v1/issuers", { body: { issuer_url: "https://login.example.com" } })).status).toBe(403);
    expect((await call(R.poll.POST, "POST", "/api/v1/issuers/contoso/poll", { params: { slug: "contoso" } })).status).toBe(403);
  });
  it("adds and polls a live issuer through an injected fetch, with SSRF guards", async () => {
    process.env.KEYVIGIL_LIVE_POLLING = "true";
    const { addIssuer, pollIssuer } = await import("../src/server/services/live");
    const { getRepository } = await import("../src/server/context");
    const ISS = "https://login.acme-test.example";
    let day = 0;
    const docs = () => simulateDocs(simIssuer("contoso")!, day, ISS) as { discovery: Record<string, unknown>; jwks: unknown };
    const f = (async (url: string) => {
      const d = docs();
      const body = url === ISS + "/.well-known/openid-configuration" ? d.discovery : url === d.discovery.jwks_uri ? d.jwks : null;
      return { status: body ? 200 : 404, ok: !!body, headers: { get: () => null }, text: async () => JSON.stringify(body) };
    }) as unknown as FetchLike;
    const repo = getRepository();
    const row = await addIssuer(repo, { issuer_url: ISS, name: "Acme test" }, f);
    expect(row.simulated).toBe(false);
    day = 178;
    const snap = await pollIssuer(repo, row.slug, f);
    expect(snap.seq).toBe(1);
    expect(snap.simulated).toBe(false);
    expect(repo.listEvents({ slug: row.slug }).some((e) => e.type === "short_overlap")).toBe(true);
    await expect(addIssuer(repo, { issuer_url: ISS }, f)).rejects.toMatchObject({ status: 409 });
    for (const bad of ["https://127.0.0.1", "https://10.1.2.3/x", "https://localhost:8443", "https://[::1]", "https://metadata.internal", "https://192.168.1.1"]) await expect(addIssuer(repo, { issuer_url: bad }, f)).rejects.toMatchObject({ status: 422 });
    await expect(addIssuer(repo, { issuer_url: "http://plain.example" }, f)).rejects.toMatchObject({ status: 422 });
    await expect(pollIssuer(repo, "contoso", f)).rejects.toMatchObject({ status: 409 });
    process.env.KEYVIGIL_ADMIN_TOKEN = "admin-secret";
    expect((await call(R.poll.POST, "POST", "/api/v1/issuers/" + row.slug + "/poll", { params: { slug: row.slug } })).status).toBe(401);
    delete process.env.KEYVIGIL_ADMIN_TOKEN;
    delete process.env.KEYVIGIL_LIVE_POLLING;
  });
});

describe("billing", () => {
  const sign = (body: string, ts = Math.floor(Date.now() / 1000)) => "ts=" + ts + ";h1=" + createHmac("sha256", SECRET).update(ts + ":" + body).digest("hex");
  it("checkout returns 503 until Paddle is configured and validates plans", async () => {
    const r = await call(R.checkout.POST, "POST", "/api/billing/checkout", { body: { plan: "team" } });
    expect(r.status).toBe(503);
    expect(r.json.error.code).toBe("BILLING_NOT_CONFIGURED");
    expect((await call(R.checkout.POST, "POST", "/api/billing/checkout", { body: { plan: "gold" } })).status).toBe(422);
    expect((await call(R.checkout.POST, "POST", "/api/billing/checkout", { body: { plan: "team" }, origin: "https://evil.example" })).status).toBe(403);
  });
  it("Paddle webhook: 503 unconfigured, HMAC + tolerance, idempotent, out-of-order safe", async () => {
    const event = (id: string, at: string, status = "active") => JSON.stringify({ event_id: id, event_type: "subscription.updated", occurred_at: at, data: { id: "sub_1", customer_id: "ctm_1", status, items: [{ price: { id: "pri_team" } }], current_billing_period: { ends_at: "2027-01-01T00:00:00Z" } } });
    const body = event("evt_1", "2026-12-01T00:00:00Z");
    expect((await call(R.paddle.POST, "POST", "/api/webhooks/paddle", { raw: body, headers: { "paddle-signature": sign(body) } })).status).toBe(503);
    process.env.PADDLE_WEBHOOK_SECRET = SECRET;
    process.env.PADDLE_PRICE_TEAM = "pri_team";
    try {
      expect((await call(R.paddle.POST, "POST", "/api/webhooks/paddle", { raw: body, headers: { "paddle-signature": "ts=1;h1=00" } })).status).toBe(401);
      expect((await call(R.paddle.POST, "POST", "/api/webhooks/paddle", { raw: body, headers: { "paddle-signature": sign(body, 1000) } })).status).toBe(401);
      const ok = await call(R.paddle.POST, "POST", "/api/webhooks/paddle", { raw: body, headers: { "paddle-signature": sign(body) } });
      expect(ok.json).toMatchObject({ received: true, duplicate: false, status: "processed" });
      expect((await call(R.paddle.POST, "POST", "/api/webhooks/paddle", { raw: body, headers: { "paddle-signature": sign(body) } })).json.duplicate).toBe(true);
      const stale = event("evt_0", "2026-11-01T00:00:00Z", "canceled");
      expect((await call(R.paddle.POST, "POST", "/api/webhooks/paddle", { raw: stale, headers: { "paddle-signature": sign(stale) } })).json.status).toBe("stale");
      const { currentPlan } = await import("../src/server/services/billing");
      const { getRepository } = await import("../src/server/context");
      expect(currentPlan(getRepository())).toBe("team");
    } finally {
      delete process.env.PADDLE_WEBHOOK_SECRET;
      delete process.env.PADDLE_PRICE_TEAM;
    }
  });
});
