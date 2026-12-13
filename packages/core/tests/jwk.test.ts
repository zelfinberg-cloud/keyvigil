import { createHash, generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import { FIXTURE_KEYS, jwkThumbprint, keyFacts, normalizeState, rsaModulusBits, isSigningKey } from "../src/index.js";

describe("JWK facts", () => {
  it("computes RFC 7638 thumbprints identical to a manual construction", () => {
    const k = FIXTURE_KEYS.rsa2048_1 as Record<string, string>;
    const manual = createHash("sha256").update('{"e":"' + k.e + '","kty":"RSA","n":"' + k.n + '"}').digest("base64url");
    expect(jwkThumbprint({ ...k, kid: "x", alg: "RS256" })).toBe(manual);
    const ec = FIXTURE_KEYS.p256_1 as Record<string, string>;
    expect(jwkThumbprint(ec)).toBe(createHash("sha256").update('{"crv":"P-256","kty":"EC","x":"' + ec.x + '","y":"' + ec.y + '"}').digest("base64url"));
    const ed = FIXTURE_KEYS.ed25519_1 as Record<string, string>;
    expect(jwkThumbprint(ed)).toBe(createHash("sha256").update('{"crv":"Ed25519","kty":"OKP","x":"' + ed.x + '"}').digest("base64url"));
  });
  it("measures RSA modulus length", () => {
    expect(rsaModulusBits((FIXTURE_KEYS.rsa2048_1 as Record<string, string>).n!)).toBe(2048);
    expect(rsaModulusBits((FIXTURE_KEYS.rsa1024_1 as Record<string, string>).n!)).toBe(1024);
    expect(rsaModulusBits((FIXTURE_KEYS.rsa3072_1 as Record<string, string>).n!)).toBe(3072);
    expect(rsaModulusBits("AAAB")).toBe(1);
  });
  it("extracts facts for every key type", () => {
    expect(keyFacts({ ...FIXTURE_KEYS.p256_1, kid: "a", alg: "ES256" })).toMatchObject({ kty: "EC", crv: "P-256", bits: 128, kid: "a", alg: "ES256", has_private: false });
    expect(keyFacts(FIXTURE_KEYS.ed25519_1)).toMatchObject({ kty: "OKP", crv: "Ed25519", bits: 128 });
    expect(keyFacts({ kty: "oct", k: "c2VjcmV0c2VjcmV0" })).toMatchObject({ kty: "oct", bits: 96 });
  });
  it("detects private members", () => {
    const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const jwk = privateKey.export({ format: "jwk" });
    expect(keyFacts(jwk)!.has_private).toBe(true);
  });
  it("rejects malformed keys", () => {
    for (const bad of [null, 1, "x", [], {}, { kty: "RSA", n: "abc" }, { kty: "EC", crv: "P-256", x: "a" }, { kty: "XYZ" }, { kty: "RSA", n: "!!!", e: "AQAB" }]) expect(keyFacts(bad)).toBeNull();
  });
  it("treats enc and oct keys as non-signing", () => {
    expect(isSigningKey({ ...keyFacts(FIXTURE_KEYS.p256_1)!, use: "enc" })).toBe(false);
    expect(isSigningKey(keyFacts({ kty: "oct", k: "c2VjcmV0" })!)).toBe(false);
    expect(isSigningKey(keyFacts(FIXTURE_KEYS.p256_1)!)).toBe(true);
  });
});

describe("normalizeState", () => {
  const disc = { issuer: "https://a.example", jwks_uri: "https://a.example/keys", id_token_signing_alg_values_supported: ["RS256", "ES256", "RS256", 7] };
  it("is deterministic regardless of key order and dedupes keys", () => {
    const a = normalizeState(disc, { keys: [FIXTURE_KEYS.rsa2048_1, FIXTURE_KEYS.p256_1, FIXTURE_KEYS.p256_1] });
    const b = normalizeState(disc, { keys: [FIXTURE_KEYS.p256_1, FIXTURE_KEYS.rsa2048_1] });
    expect(a.keys).toEqual(b.keys);
    expect(a.keys).toHaveLength(2);
    expect(a.discovery.id_token_signing_alg_values_supported).toEqual(["ES256", "RS256"]);
  });
  it("counts invalid keys and tolerates junk documents", () => {
    expect(normalizeState(disc, { keys: [FIXTURE_KEYS.p256_1, { kty: "bogus" }, 5] }).invalid_keys).toBe(2);
    const s = normalizeState("nope", null);
    expect(s.keys).toEqual([]);
    expect(s.discovery.issuer).toBeNull();
    expect(s.jwks_sha256).toMatch(/^[0-9a-f]{64}$/);
  });
});
