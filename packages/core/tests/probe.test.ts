import { describe, expect, it } from "vitest";
import { discoveryUrlFor, normalizeIssuer, probeIssuer, simIssuer, simulateDocs, type FetchLike } from "../src/index.js";

function fakeFetch(routes: Record<string, { status?: number; body: string }>): FetchLike & { calls: string[] } {
  const calls: string[] = [];
  const f = (async (url: string) => {
    calls.push(url);
    const r = routes[url];
    const status = r ? (r.status ?? 200) : 404;
    return { status, ok: status >= 200 && status < 300, headers: { get: () => "application/json" }, text: async () => (r ? r.body : "not found") };
  }) as unknown as FetchLike & { calls: string[] };
  f.calls = calls;
  return f;
}

const def = simIssuer("contoso")!;
const docs = simulateDocs(def, 0, "https://contoso-sim.example/oauth2/default") as { discovery: Record<string, unknown>; jwks: unknown };

describe("normalizeIssuer", () => {
  it("accepts https issuers and strips a trailing slash", () => {
    expect(normalizeIssuer("https://a.example/")).toBe("https://a.example");
    expect(normalizeIssuer("https://a.example/tenant/v2.0")).toBe("https://a.example/tenant/v2.0");
    expect(discoveryUrlFor("https://a.example/t")).toBe("https://a.example/t/.well-known/openid-configuration");
  });
  it("rejects unsafe issuers", () => {
    for (const bad of ["http://a.example", "ftp://a.example", "not a url", "https://u:p@a.example", "https://a.example/?x=1", "https://a.example/#f"]) expect(() => normalizeIssuer(bad)).toThrow();
    expect(normalizeIssuer("http://127.0.0.1:3390/x", true)).toBe("http://127.0.0.1:3390/x");
  });
});

describe("probeIssuer", () => {
  const iss = "https://contoso-sim.example/oauth2/default";
  it("fetches discovery then the JWKS", async () => {
    const f = fakeFetch({ [iss + "/.well-known/openid-configuration"]: { body: JSON.stringify(docs.discovery) }, [String(docs.discovery.jwks_uri)]: { body: JSON.stringify(docs.jwks) } });
    const r = await probeIssuer(iss, { fetch: f });
    expect(r.source).toMatchObject({ discovery_status: 200, jwks_status: 200, error: null, jwks_uri: iss + "/v1/keys" });
    expect(f.calls).toHaveLength(2);
  });
  it("captures HTTP and parse errors instead of throwing", async () => {
    expect((await probeIssuer(iss, { fetch: fakeFetch({}) })).source).toMatchObject({ discovery_status: 404, error: expect.stringContaining("HTTP 404") });
    expect((await probeIssuer(iss, { fetch: fakeFetch({ [iss + "/.well-known/openid-configuration"]: { body: "{bad" } }) })).source.error).toContain("Invalid JSON");
    expect((await probeIssuer(iss, { fetch: fakeFetch({ [iss + "/.well-known/openid-configuration"]: { body: JSON.stringify({ issuer: iss }) } }) })).source.error).toContain("jwks_uri missing");
    const dup = await probeIssuer(iss, { fetch: fakeFetch({ [iss + "/.well-known/openid-configuration"]: { body: '{"a":1,"a":2}' } }) });
    expect(dup.source.error).toContain("Invalid JSON");
  });
  it("refuses a plain-http jwks_uri and oversized bodies", async () => {
    const r = await probeIssuer(iss, { fetch: fakeFetch({ [iss + "/.well-known/openid-configuration"]: { body: JSON.stringify({ issuer: iss, jwks_uri: "http://evil.example/keys" }) } }) });
    expect(r.source.error).toContain("not an allowed https URL");
    const big = await probeIssuer(iss, { maxBytes: 100, fetch: fakeFetch({ [iss + "/.well-known/openid-configuration"]: { body: JSON.stringify(docs.discovery) } }) });
    expect(big.source.error).toContain("exceeds 100 bytes");
  });
  it("reports JWKS failures", async () => {
    const r = await probeIssuer(iss, { fetch: fakeFetch({ [iss + "/.well-known/openid-configuration"]: { body: JSON.stringify(docs.discovery) }, [String(docs.discovery.jwks_uri)]: { status: 500, body: "" } }) });
    expect(r.source).toMatchObject({ jwks_status: 500, error: expect.stringContaining("jwks: HTTP 500") });
    expect(r.discovery).not.toBeNull();
  });
});
