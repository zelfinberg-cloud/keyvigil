import { describe, expect, it } from "vitest";
import { X509Certificate } from "node:crypto";
import { base64urlDecodeStrict } from "../src/crypto/encoding.js";
import { assertPublicHttpsUrl, buildRevocationSnapshot, computeMetrics, crlPublicationLag, demoSigningKey, fetchDer, lagStats, livePollingEnabled, parseCrl, parseOcspResponse, REVOCATION_FIXTURES, reportCa, simulateRevocation, simulateRevocationReports, verifyRevocationChain, verifyRevocationSnapshot, type RevocationSnapshot } from "../src/index.js";
import { verifyCrlSignature } from "../src/x509.js";

const fx = (slug: string) => REVOCATION_FIXTURES.find((f) => f.slug === slug)!;
const crlBytes = (slug: string, i: number) => base64urlDecodeStrict(fx(slug).observations.find((_, k) => k === i)!.crl_b64u);
const key = demoSigningKey();

describe("CRL parsing (openssl-generated fixtures)", () => {
  it("extracts thisUpdate, nextUpdate, number, issuer and revoked serials with dates", () => {
    const c = parseCrl(base64urlDecodeStrict(fx("cobalt").observations[4]!.crl_b64u));
    expect(c.this_update).toBe("2026-12-05T00:00:00Z");
    expect(c.next_update).toBe("2026-12-06T00:00:00Z");
    expect(c.crl_number).toBe("04");
    expect(c.issuer).toBe("O=Cobalt Sim (FICTIONAL), CN=Cobalt Sim Authority CA");
    expect(c.signature_algorithm).toBe("ecdsa-with-SHA384");
    expect(Object.fromEntries(c.revoked.map((r) => [r.serial, r.revocation_date]))).toEqual({
      C1: "2026-11-29T08:00:00Z", C2: "2026-12-01T02:00:00Z", C3: "2026-12-02T06:00:00Z", C4: "2026-12-03T02:00:00Z", C5: "2026-12-03T12:00:00Z"
    });
  });
  it("parses PEM input and the first CRL of each CA", () => {
    for (const ca of REVOCATION_FIXTURES) {
      const c = parseCrl(crlBytes(ca.slug, 0));
      expect(c.revoked.length).toBe(1);
      const pem = "-----BEGIN X509 CRL-----\n" + Buffer.from(crlBytes(ca.slug, 0)).toString("base64") + "\n-----END X509 CRL-----\n";
      expect(parseCrl(pem)).toEqual(c);
    }
  });
  it("rejects truncated, trailing and garbage input", () => {
    const der = crlBytes("aurora", 1);
    expect(() => parseCrl(der.subarray(0, der.length - 5))).toThrow();
    expect(() => parseCrl(new Uint8Array([...der, 0]))).toThrow(/Trailing/);
    expect(() => parseCrl(new Uint8Array([0x30, 0x84, 0xff, 0xff, 0xff, 0xff]))).toThrow();
    expect(() => parseCrl(new Uint8Array([1, 2, 3]))).toThrow();
    expect(() => parseCrl(der, { maxEntries: 1 })).toThrow(/exceeds/);
  });
  it("verifies CRL signatures with Node X509 for EC P-256, RSA-2048 and EC P-384 CAs", () => {
    for (const ca of REVOCATION_FIXTURES) {
      expect(new X509Certificate(ca.ca_cert_pem).subject).toContain("FICTIONAL");
      expect(verifyCrlSignature(crlBytes(ca.slug, 2), ca.ca_cert_pem)).toBe(true);
    }
    expect(verifyCrlSignature(crlBytes("aurora", 2), fx("birch").ca_cert_pem)).toBe(false);
    const tampered = Uint8Array.from(crlBytes("birch", 2));
    tampered[tampered.length - 80] = (tampered[tampered.length - 80] ?? 0) ^ 0xff;
    expect(verifyCrlSignature(tampered, fx("birch").ca_cert_pem)).toBe(false);
  });
});

describe("OCSP fixtures", () => {
  it("parses status, serial and freshness window", () => {
    const o = parseOcspResponse(base64urlDecodeStrict(fx("birch").ocsp.der_b64u));
    expect(o).toMatchObject({ cert_status: "revoked", serial: "B1", revocation_time: "2026-11-29T18:00:00Z", response_status: 0 });
    expect(Date.parse(o.next_update!) - Date.parse(o.this_update)).toBe(4 * 86_400_000);
    const a = parseOcspResponse(base64urlDecodeStrict(fx("aurora").ocsp.der_b64u));
    expect(a.cert_status).toBe("good");
    expect(Date.parse(a.next_update!) - Date.parse(a.this_update)).toBe(4 * 3_600_000);
  });
  it("rejects a CRL passed as OCSP", () => {
    expect(() => parseOcspResponse(crlBytes("aurora", 0))).toThrow();
  });
  it("computes freshness at observation time", () => {
    const o = parseOcspResponse(base64urlDecodeStrict(fx("cobalt").ocsp.der_b64u));
    const at = (h: number) => new Date(Date.parse(o.this_update) + h * 3_600_000).toISOString();
    expect(computeMetrics(at(1), null, o)).toMatchObject({ ocsp_fresh: true, ocsp_validity_hours: 24, ocsp_age_hours: 1, ocsp_headroom_hours: 23 });
    expect(computeMetrics(at(49), null, o)).toMatchObject({ ocsp_fresh: false, ocsp_headroom_hours: -25 });
    expect(computeMetrics(at(-1), null, o).ocsp_fresh).toBe(false);
  });
});

describe("lag metrics", () => {
  const sims = simulateRevocation(key.privateKey);
  const rep = (slug: string) => reportCa(sims.find((s) => s.slug === slug)!.snapshots, sims.find((s) => s.slug === slug)!.as_of);
  it("measures observed and stated publication lag per serial, excluding baseline serials", () => {
    const a = rep("aurora");
    const lag = Object.fromEntries(a.serials.map((s) => [s.serial, [s.observed_lag_hours, s.stated_lag_hours, s.baseline]]));
    expect(lag).toEqual({ A1: [20.08, 20, true], A2: [1.58, 1.5, false], A3: [1.83, 1.75, false], A4: [1.58, 1.5, false] });
    expect(a.observed_lag).toEqual({ count: 3, median_hours: 1.58, p95_hours: 1.83, max_hours: 1.83 });
    const c = rep("cobalt");
    expect(c.observed_lag.max_hours).toBe(46.67);
    expect(c.observed_lag.median_hours).toBe(22.67);
    expect(c.observed_lag.count).toBe(4);
  });
  it("orders the three simulated CAs fast < medium < slow", () => {
    const m = (s: string) => rep(s).observed_lag.median_hours!;
    expect(m("aurora")).toBeLessThan(m("birch"));
    expect(m("birch")).toBeLessThan(m("cobalt"));
  });
  it("flags stale observations and overdue refreshes", () => {
    const c = rep("cobalt");
    expect(c.stale_observations).toBe(1);
    expect(c.max_stale_hours).toBe(8);
    expect(c.overdue_refreshes).toEqual([{ previous_next_update: "2026-12-04T00:00:00Z", new_this_update: "2026-12-05T00:00:00Z", observed_at: "2026-12-05T00:40:00.000Z", overdue_hours: 24 }]);
    expect(c.distinct_crls).toBe(4);
    expect(c.stale_now).toBe(false);
    for (const s of ["aurora", "birch"]) {
      expect(rep(s).stale_observations).toBe(0);
      expect(rep(s).overdue_refreshes).toEqual([]);
    }
  });
  it("marks the latest CRL stale when the report time is past nextUpdate", () => {
    const s = sims.find((x) => x.slug === "aurora")!;
    const later = reportCa(s.snapshots, "2026-12-03T00:00:00Z");
    expect(later.stale_now).toBe(true);
    expect(later.stale_now_hours).toBe(34);
  });
  it("reports OCSP freshness from the recorded response", () => {
    expect(rep("aurora").ocsp).toMatchObject({ cert_status: "good", fresh: true, validity_hours: 4, age_hours: 1 });
    expect(rep("birch").ocsp).toMatchObject({ cert_status: "revoked", fresh: true, validity_hours: 96 });
    expect(rep("cobalt").ocsp).toMatchObject({ fresh: false, age_hours: 49 });
  });
  it("computes nearest-rank percentiles", () => {
    expect(lagStats([])).toEqual({ count: 0, median_hours: null, p95_hours: null, max_hours: null });
    expect(lagStats([4, 1, 3, 2])).toEqual({ count: 4, median_hours: 2, p95_hours: 4, max_hours: 4 });
  });
  it("keeps the legacy single-CRL lag helper", () => {
    expect(crlPublicationLag({ this_update: "2026-12-01T00:00:00Z", next_update: "2026-12-08T00:00:00Z", observed_at: "2026-12-01T06:30:00Z" })).toEqual({ publication_lag_hours: 6.5, overdue: false, headroom_hours: 161.5 });
  });
});

describe("signed, hash-chained revocation history", () => {
  const sims = simulateRevocation(key.privateKey);
  it("is deterministic and every chain verifies", async () => {
    expect(simulateRevocation(key.privateKey)).toEqual(sims);
    for (const ca of sims) {
      const v = await verifyRevocationChain(ca.snapshots);
      expect(v).toMatchObject({ valid: true, anchored: true, length: ca.snapshots.length });
      expect(ca.snapshots[0]!.snapshot_id).toMatch(/^kvr_[0-9a-f]{24}$/);
    }
  });
  it("detects tampering with derived data, raw DER and links", async () => {
    const chain = structuredClone(sims[2]!.snapshots) as RevocationSnapshot[];
    chain[1]!.crl!.revoked.pop();
    let v = await verifyRevocationChain(chain);
    expect(v.valid).toBe(false);
    expect(v.breaks.some((b) => /SIGNATURE_INVALID|STATE_MISMATCH/.test(b.reason))).toBe(true);
    const c2 = structuredClone(sims[0]!.snapshots) as RevocationSnapshot[];
    c2.splice(1, 1);
    v = await verifyRevocationChain(c2);
    expect(v.valid).toBe(false);
    expect(v.breaks.map((b) => b.reason).join(" ")).toMatch(/Gap|CHAIN_BROKEN/);
    const s = structuredClone(sims[0]!.snapshots[1]!) as RevocationSnapshot;
    s.metrics.crl_stale = true;
    expect((await verifyRevocationSnapshot(s)).valid).toBe(false);
  });
  it("re-signed forgeries are still caught by recomputing from raw DER, and trusted keys are enforced", async () => {
    const real = sims[0]!.snapshots[1]!;
    const forged = buildRevocationSnapshot({ ca: real.ca, observedAt: real.observed_at, simulated: true, source: real.source, crlDer: base64urlDecodeStrict(real.raw.crl!), prev: null }, key.privateKey);
    expect((await verifyRevocationSnapshot(forged, { trustedKeyIds: [real.signer.key_id] })).trusted).toBe(true);
    expect((await verifyRevocationSnapshot(forged, { trustedKeyIds: ["kv1_0000000000000000"] })).valid).toBe(true);
    const bad = { ...forged, crl: { ...forged.crl!, revoked_count: 99 } } as RevocationSnapshot;
    expect((await verifyRevocationSnapshot(bad)).valid).toBe(false);
  });
  it("records fetch failures without raw data", async () => {
    const s = buildRevocationSnapshot({ ca: "X", observedAt: "2026-12-01T00:00:00Z", simulated: true, source: { crl_url: "https://x.example/a.crl", ocsp_url: null, error: "HTTP 503", signature_verified: null } }, key.privateKey);
    expect((await verifyRevocationSnapshot(s)).valid).toBe(true);
    const noError = { ...s, source: { ...s.source, error: null } };
    expect((await verifyRevocationSnapshot(noError)).valid).toBe(false);
  });
  it("builds reports with chain status", async () => {
    const r = await simulateRevocationReports(key.privateKey);
    expect(r.map((x) => [x.slug, x.chain.valid, x.report.chain_valid, x.report.simulated])).toEqual([["aurora", true, true, true], ["birch", true, true, true], ["cobalt", true, true, true]]);
  });
});

describe("live fetching guard", () => {
  it("is off unless KEYVIGIL_LIVE_POLLING=true", () => {
    expect(livePollingEnabled({})).toBe(false);
    expect(livePollingEnabled({ KEYVIGIL_LIVE_POLLING: "1" })).toBe(false);
    expect(livePollingEnabled({ KEYVIGIL_LIVE_POLLING: "true" })).toBe(true);
  });
  it("accepts only public https hosts", () => {
    for (const u of ["http://crl.example.com/a.crl", "https://localhost/a", "https://127.0.0.1/a", "https://10.1.2.3/a", "https://192.168.0.5/a", "https://169.254.169.254/a", "https://[::1]/a", "https://intranet/a", "https://svc.internal/a", "https://user:pw@crl.example.com/a", "ftp://x.example/a", "nonsense"]) expect(() => assertPublicHttpsUrl(u), u).toThrow();
    expect(assertPublicHttpsUrl("https://crl.example.com/a.crl").hostname).toBe("crl.example.com");
  });
  it("fetchDer enforces the guard and a size cap without touching the network", async () => {
    await expect(fetchDer("http://crl.example.com/a")).rejects.toThrow(/https/);
    const fake = async () => ({ ok: true, status: 200, arrayBuffer: async () => new ArrayBuffer(10) });
    expect((await fetchDer("https://crl.example.com/a", { fetch: fake })).length).toBe(10);
    await expect(fetchDer("https://crl.example.com/a", { fetch: fake, maxBytes: 5 })).rejects.toThrow(/exceeds/);
    await expect(fetchDer("https://crl.example.com/a", { fetch: async () => ({ ok: false, status: 404, arrayBuffer: async () => new ArrayBuffer(0) }) })).rejects.toThrow(/404/);
  });
});
