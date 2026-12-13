import { describe, expect, it } from "vitest";
import { analyzeHistory, analyzeSnapshots, computeHealth, demoSigningKey, diffStates, FIXTURE_KEYS, generateSimHistory, normalizeState, SIM_ISSUERS, simIssuer, type Observation, type TrustEvent } from "../src/index.js";

const ISS = "https://idp.example";
const disc = (patch: Record<string, unknown> = {}) => ({ issuer: ISS, jwks_uri: ISS + "/keys", token_endpoint: ISS + "/token", id_token_signing_alg_values_supported: ["RS256"], ...patch });
const k = (name: keyof typeof FIXTURE_KEYS, kid: string, extra: Record<string, unknown> = {}) => ({ ...FIXTURE_KEYS[name], kid, use: "sig", alg: "RS256", ...extra });
const day = (n: number, h = 0) => new Date(Date.UTC(2026, 0, 1 + n, h)).toISOString();
function obs(list: { at: string; keys?: unknown[]; d?: Record<string, unknown>; fail?: boolean }[]): Observation[] {
  return list.map((o, seq) => ({ seq, at: o.at, issuer: ISS, state: o.fail ? null : normalizeState(disc(o.d), { keys: o.keys ?? [] }), error: o.fail ? "HTTP 503" : null }));
}
const types = (ev: TrustEvent[]) => ev.map((e) => e.type);
const sim = (slug: string) => analyzeSnapshots(generateSimHistory(simIssuer(slug)!, demoSigningKey().privateKey));

describe("analyzeHistory", () => {
  it("records a baseline and a clean rotation with overlap", () => {
    const ev = analyzeHistory(obs([
      { at: day(0), keys: [k("rsa2048_1", "a"), k("rsa2048_2", "b")] },
      { at: day(10), keys: [k("rsa2048_1", "a"), k("rsa2048_2", "b"), k("rsa2048_3", "c")] },
      { at: day(20), keys: [k("rsa2048_2", "b"), k("rsa2048_3", "c")] }
    ]));
    expect(types(ev)).toEqual(["baseline", "key_added", "key_rotated"]);
    expect(ev[2]!.detail).toContain("10 days");
  });
  it("flags a hard cut-over as critical and a short overlap as high", () => {
    const hard = analyzeHistory(obs([{ at: day(0), keys: [k("rsa2048_1", "a"), k("p256_1", "e", { alg: "ES256" })] }, { at: day(1), keys: [k("rsa2048_2", "b"), k("p256_1", "e", { alg: "ES256" })] }]));
    expect(hard.find((e) => e.type === "short_overlap")!.severity).toBe("critical");
    const short = analyzeHistory(obs([{ at: day(0, 0), keys: [k("rsa2048_1", "a")] }, { at: day(0, 6), keys: [k("rsa2048_1", "a"), k("rsa2048_2", "b")] }, { at: day(0, 18), keys: [k("rsa2048_2", "b")] }]));
    const so = short.find((e) => e.type === "short_overlap")!;
    expect(so.severity).toBe("high");
    expect(so.title).toContain("12 h");
    const relaxed = analyzeHistory(obs([{ at: day(0, 0), keys: [k("rsa2048_1", "a")] }, { at: day(0, 6), keys: [k("rsa2048_1", "a"), k("rsa2048_2", "b")] }, { at: day(0, 18), keys: [k("rsa2048_2", "b")] }]), { minOverlapHours: 6 });
    expect(types(relaxed)).toContain("key_rotated");
  });
  it("detects kid reuse and key type change", () => {
    const ev = analyzeHistory(obs([{ at: day(0), keys: [k("rsa2048_1", "same"), k("rsa2048_2", "other")] }, { at: day(1), keys: [k("p256_1", "same", { alg: "ES256" }), k("rsa2048_2", "other")] }]));
    expect(types(ev)).toEqual(expect.arrayContaining(["kid_reuse", "kty_changed"]));
  });
  it("detects alg changes on the same key material", () => {
    const ev = analyzeHistory(obs([{ at: day(0), keys: [k("rsa2048_1", "a"), k("rsa2048_2", "b")] }, { at: day(1), keys: [k("rsa2048_1", "a", { alg: "PS256" }), k("rsa2048_2", "b")] }]));
    expect(ev.find((e) => e.type === "alg_changed")).toMatchObject({ before: "RS256", after: "PS256", severity: "medium" });
  });
  it("detects weak, private and symmetric keys", () => {
    const { d: _d, ...rest } = { d: 1, ...FIXTURE_KEYS.p256_2 };
    void _d;
    const ev = analyzeHistory(obs([{ at: day(0), keys: [k("rsa1024_1", "w"), { ...rest, d: "AAAA", kid: "p" }, { kty: "oct", k: "c2VjcmV0c2VjcmV0", kid: "s" }] }]));
    expect(types(ev)).toEqual(expect.arrayContaining(["weak_key", "private_key_exposed", "symmetric_key_published"]));
    expect(ev.find((e) => e.type === "weak_key")!.severity).toBe("high");
    expect(analyzeHistory(obs([{ at: day(0), keys: [k("rsa1024_1", "w"), k("rsa2048_1", "x")] }]), { minRsaBits: 1024 }).some((e) => e.type === "weak_key")).toBe(false);
  });
  it("detects missing signing keys, single key posture and stale keys", () => {
    const ev = analyzeHistory(obs([{ at: day(0), keys: [k("rsa2048_1", "a")] }, { at: day(200), keys: [k("rsa2048_1", "a")] }, { at: day(201), keys: [] }]));
    expect(types(ev)).toEqual(["baseline", "single_signing_key", "stale_key", "no_signing_keys", "key_removed"]);
    expect(analyzeHistory(obs([{ at: day(0), keys: [k("rsa2048_1", "a")] }, { at: day(200), keys: [k("rsa2048_1", "a")] }]), { maxKeyAgeDays: 365 }).some((e) => e.type === "stale_key")).toBe(false);
  });
  it("detects issuer and endpoint drift and insecure algorithms", () => {
    const keys = [k("rsa2048_1", "a"), k("rsa2048_2", "b")];
    const ev = analyzeHistory(obs([{ at: day(0), keys }, { at: day(1), keys, d: { issuer: ISS + "/", jwks_uri: ISS + "/v2/keys", id_token_signing_alg_values_supported: ["RS256", "none"] } }]));
    expect(types(ev)).toEqual(expect.arrayContaining(["issuer_changed", "issuer_mismatch", "endpoint_changed", "algs_supported_changed", "insecure_alg_advertised"]));
    expect(ev.find((e) => e.type === "insecure_alg_advertised")!.severity).toBe("critical");
    expect(ev.find((e) => e.type === "endpoint_changed")!.severity).toBe("high");
  });
  it("reports fetch failures once and the recovery", () => {
    const keys = [k("rsa2048_1", "a"), k("rsa2048_2", "b")];
    const ev = analyzeHistory(obs([{ at: day(0), keys }, { at: day(1), fail: true }, { at: day(2), fail: true }, { at: day(3), keys }]));
    expect(types(ev)).toEqual(["baseline", "fetch_failed", "recovered"]);
  });
  it("diffStates reports only changes between two states", () => {
    const a = normalizeState(disc(), { keys: [k("rsa2048_1", "a")] });
    const b = normalizeState(disc(), { keys: [k("rsa2048_2", "b")] });
    const ev = diffStates(ISS, { at: day(0), state: a }, { at: day(1), state: b });
    expect(types(ev)).toEqual(["key_added", "short_overlap"]);
    expect(diffStates(ISS, { at: day(0), state: a }, { at: day(1), state: a })).toEqual([]);
  });
});

describe("simulated scenarios", () => {
  it("northwind rotates cleanly and stays healthy", () => {
    const ev = sim("northwind");
    expect(ev.filter((e) => e.type === "key_rotated")).toHaveLength(2);
    expect(ev.some((e) => e.severity !== "info")).toBe(false);
  });
  it("contoso has a short overlap and a hard cut-over", () => {
    const so = sim("contoso").filter((e) => e.type === "short_overlap");
    expect(so.map((e) => e.severity)).toEqual(["high", "critical"]);
  });
  it("fabrikam has a weak key, stale keys and kid reuse", () => {
    expect(types(sim("fabrikam"))).toEqual(expect.arrayContaining(["weak_key", "stale_key", "kid_reuse"]));
  });
  it("tailspin advertises HS256, switches alg and moves jwks_uri", () => {
    expect(types(sim("tailspin"))).toEqual(expect.arrayContaining(["insecure_alg_advertised", "alg_changed", "endpoint_changed"]));
  });
  it("adatum has an outage and a stale single key", () => {
    expect(types(sim("adatum"))).toEqual(expect.arrayContaining(["fetch_failed", "recovered", "stale_key", "single_signing_key"]));
  });
  it("woodgrove changes its issuer", () => {
    expect(types(sim("woodgrove"))).toEqual(expect.arrayContaining(["issuer_changed", "issuer_mismatch"]));
  });
  it("every simulated issuer is labelled with a reserved .example host", () => {
    for (const s of SIM_ISSUERS) expect(s.host.endsWith("-sim.example")).toBe(true);
  });
});

describe("computeHealth", () => {
  const ev = (severity: TrustEvent["severity"], at: string, type: TrustEvent["type"] = "weak_key"): TrustEvent => ({ type, severity, at, seq: 0, title: "", detail: "" });
  it("grades from recent events only", () => {
    expect(computeHealth([], day(40)).grade).toBe("A");
    expect(computeHealth([ev("critical", day(39))], day(40))).toMatchObject({ grade: "D", status: "critical", score: 55 });
    expect(computeHealth([ev("critical", day(1))], day(40)).grade).toBe("A");
    expect(computeHealth([ev("high", day(39))], day(40))).toMatchObject({ grade: "B", status: "warning", score: 78 });
    expect(computeHealth([ev("high", day(39), "fetch_failed")], day(40)).score).toBe(100);
    expect(computeHealth([], day(40), 30, true)).toMatchObject({ score: 70, status: "warning" });
  });
});
