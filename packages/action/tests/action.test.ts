import { mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { simIssuer, simulateDocs, verifyChain, type FetchLike, type SnapshotBundle } from "@keyvigil/core";
import { inputFrom, runAction } from "../src/run.js";

const ISS = "https://contoso-sim.example/oauth2/default";
function simFetch(day: () => number): FetchLike {
  return (async (url: string) => {
    const docs = simulateDocs(simIssuer("contoso")!, day(), ISS);
    let body: unknown = null;
    if (!("error" in docs)) {
      if (url === ISS + "/.well-known/openid-configuration") body = docs.discovery;
      else if (url === (docs.discovery as Record<string, string>).jwks_uri) body = docs.jwks;
    }
    const status = body ? 200 : 404;
    return { status, ok: status === 200, headers: { get: () => "application/json" }, text: async () => JSON.stringify(body) };
  }) as unknown as FetchLike;
}

describe("KeyVigil action", () => {
  it("reads inputs like the Actions runner", () => {
    expect(inputFrom({ "INPUT_HISTORY-DIR": " x " })("history-dir")).toBe("x");
  });
  it("builds a chain across runs and fails on a hard cut-over", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kv-action-"));
    const out = join(dir, "out.txt");
    const summary = join(dir, "summary.md");
    let day = 0;
    const inputs: Record<string, string> = { issuers: ISS, "history-dir": join(dir, "hist"), "fail-on": "high" };
    const run = (d: number, at: string) => {
      day = d;
      return runAction({ get: (n) => inputs[n] ?? "", env: { GITHUB_OUTPUT: out, GITHUB_STEP_SUMMARY: summary }, fetch: simFetch(() => day), now: () => new Date(at) });
    };
    expect((await run(0, "2026-06-01T06:00:00Z")).exitCode).toBe(0);
    expect((await run(1, "2026-06-02T06:00:00Z")).exitCode).toBe(0);
    const r = await run(178, "2026-11-26T06:00:00Z");
    expect(r.exitCode).toBe(1);
    expect(r.events.map((e) => e.event.type)).toContain("short_overlap");
    expect(r.summaryMarkdown).toContain("Hard cut-over");
    expect(readFileSync(out, "utf8")).toContain("worst-severity<<__KV__\ncritical");
    const sub = join(dir, "hist", readdirSync(join(dir, "hist")).find((f) => f.startsWith("contoso"))!);
    const chain = readdirSync(sub).map((f) => JSON.parse(readFileSync(join(sub, f), "utf8")) as SnapshotBundle);
    expect((await verifyChain(chain)).valid).toBe(true);
    inputs["fail-on"] = "none";
    expect((await run(178, "2026-11-27T06:00:00Z")).exitCode).toBe(0);
  });
  it("records failed fetches without crashing", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kv-action-"));
    const f = (async () => ({ status: 500, ok: false, headers: { get: () => null }, text: async () => "" })) as unknown as FetchLike;
    const r = await runAction({ get: (n) => ({ issuers: "https://down.example", "history-dir": dir } as Record<string, string>)[n] ?? "", env: {}, fetch: f, now: () => new Date("2026-12-01T00:00:00Z") });
    expect(r.events.map((e) => e.event.type)).toEqual(["fetch_failed"]);
    expect(r.exitCode).toBe(1);
    expect(r.summaryMarkdown).toContain("fetch failed");
  });
  it("validates inputs", async () => {
    await expect(runAction({ get: () => "", env: {} })).rejects.toThrow("issuers");
    await expect(runAction({ get: (n) => (n === "issuers" ? "http://x.example" : ""), env: {} })).rejects.toThrow("https");
    await expect(runAction({ get: (n) => (n === "issuers" ? "https://x.example" : n === "fail-on" ? "huge" : ""), env: {} })).rejects.toThrow("fail-on");
    writeFileSync(join(mkdtempSync(join(tmpdir(), "kv-")), "x"), "");
  });
});
