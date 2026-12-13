import { describe, expect, it } from "vitest";
import { buildSnapshot, demoSigningKey, generateKeyPair, generateSimHistory, keyId, simIssuer, snapshotSha256, verifyChain, verifySnapshot, FIXTURE_KEYS, type SnapshotBundle } from "../src/index.js";

const key = demoSigningKey();
const make = (prev: SnapshotBundle | null = null, jwks: unknown = { keys: [FIXTURE_KEYS.p256_1] }) => buildSnapshot({ issuer: "https://a.example", observedAt: "2026-12-01T00:00:00.000Z", simulated: true, source: { discovery_url: "https://a.example/.well-known/openid-configuration", jwks_uri: "https://a.example/keys", discovery_status: 200, jwks_status: 200, error: null }, discovery: { issuer: "https://a.example", jwks_uri: "https://a.example/keys" }, jwks: jwks as never, prev }, key.privateKey);

describe("snapshots", () => {
  it("are deterministic, signed and verifiable", async () => {
    const a = make();
    expect(make()).toEqual(a);
    expect(a.snapshot_id).toMatch(/^kvs_[0-9a-f]{24}$/);
    expect(a.signer.key_id).toBe(keyId(key.publicKey));
    const v = await verifySnapshot(a);
    expect(v.valid).toBe(true);
    expect(v.checks.map((c) => c.id)).toEqual(["schema", "signature", "signer", "state"]);
    expect(v.sha256).toBe(snapshotSha256(a));
  });
  it("detect tampering with raw documents", async () => {
    const a = structuredClone(make()) as SnapshotBundle;
    (a.raw.jwks as { keys: unknown[] }).keys.push(FIXTURE_KEYS.p256_2);
    const v = await verifySnapshot(a);
    expect(v.valid).toBe(false);
    expect(v.checks.find((c) => c.id === "signature")!.ok).toBe(false);
    expect(v.checks.find((c) => c.id === "state")!.ok).toBe(false);
  });
  it("detect a forged state even when re-signed", async () => {
    const forger = generateKeyPair();
    const a = make();
    const forged = buildSnapshot({ issuer: a.issuer, observedAt: a.observed_at, simulated: true, source: a.source, discovery: a.raw.discovery, jwks: a.raw.jwks }, forger.privateKey);
    forged.state!.keys = [];
    const v = await verifySnapshot(forged, { trustedKeyIds: [keyId(key.publicKey)] });
    expect(v.valid).toBe(false);
    expect(v.trusted).toBe(false);
  });
  it("reject non-snapshots", async () => {
    expect((await verifySnapshot(null)).valid).toBe(false);
    expect((await verifySnapshot({ schema: "other" })).checks[0]!.detail).toContain("keyvigil.snapshot.v1");
    expect((await verifySnapshot({ schema: "keyvigil.snapshot.v1" })).valid).toBe(false);
  });
  it("record failed observations with a null state", async () => {
    const f = buildSnapshot({ issuer: "https://a.example", observedAt: "2026-12-01T00:00:00.000Z", simulated: false, source: { discovery_url: "x", jwks_uri: null, discovery_status: 503, jwks_status: null, error: "HTTP 503" }, discovery: null, jwks: null }, key.privateKey);
    expect(f.state).toBeNull();
    expect((await verifySnapshot(f)).valid).toBe(true);
  });
});

describe("hash chains", () => {
  const chain = generateSimHistory(simIssuer("contoso")!, key.privateKey, { days: 6 });
  it("verify a complete anchored chain", async () => {
    const v = await verifyChain(chain);
    expect(v).toMatchObject({ valid: true, length: 6, anchored: true, first_seq: 0 });
    expect(v.head_sha256).toBe(snapshotSha256(chain[5]!));
    expect(chain[1]!.prev_sha256).toBe(snapshotSha256(chain[0]!));
  });
  it("accept any order and partial (unanchored) tails", async () => {
    expect((await verifyChain([...chain].reverse())).valid).toBe(true);
    expect(await verifyChain(chain.slice(3))).toMatchObject({ valid: true, anchored: false });
  });
  it("detect gaps, deleted history and spliced snapshots", async () => {
    const gap = await verifyChain([chain[0], chain[1], chain[3]]);
    expect(gap.valid).toBe(false);
    expect(gap.breaks.map((b) => b.reason).join(" ")).toContain("expected seq 2");
    const other = generateSimHistory(simIssuer("northwind")!, key.privateKey, { days: 3 });
    const spliced = await verifyChain([chain[0], chain[1], other[2]]);
    expect(spliced.valid).toBe(false);
    expect(spliced.breaks.map((b) => b.reason).join(" ")).toMatch(/CHAIN_BROKEN|Issuer differs/);
    expect((await verifyChain([])).valid).toBe(false);
    expect((await verifyChain([chain[0], { foo: 1 }])).valid).toBe(false);
  });
  it("enforce trusted signers", async () => {
    expect((await verifyChain(chain, { trustedKeyIds: ["kv1_0000000000000000"] })).valid).toBe(false);
    expect((await verifyChain(chain, { trustedKeyIds: [chain[0]!.signer.key_id] })).valid).toBe(true);
  });
});
