import { spawnSync } from "node:child_process";
import { createServer } from "node:http";
import { existsSync, mkdtempSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { verifyWebhookSignature } from "@keyvigil/core";
import { historyDirFor, main, type Io } from "../src/index.js";
import { startMockServer, type MockServer } from "../src/mock.js";

function io(cwd: string, now = "2026-12-13T08:00:00.000Z") {
  const out: string[] = [];
  const err: string[] = [];
  const value: Io = { out: (s) => out.push(s), err: (s) => err.push(s), env: {}, cwd, now: () => new Date(now) };
  return { io: value, out, err, text: () => out.join("\n"), errText: () => err.join("\n") };
}

let dir: string;
let mock: MockServer;
let contoso: string;
beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), "kv-cli-"));
  mock = await startMockServer(0);
  contoso = mock.base + "/contoso/oauth2/default";
});
afterAll(async () => {
  await mock.close();
});

describe("keyvigil CLI", () => {
  it("prints help and version", async () => {
    const h = io(dir);
    expect(await main([], h.io)).toBe(0);
    expect(h.text()).toContain("keyvigil watch <issuer...>");
    const v = io(dir);
    expect(await main(["--version"], v.io)).toBe(0);
    expect(v.text()).toBe("0.2.0");
  });
  it("creates a signing key and refuses to overwrite it", async () => {
    const k = io(dir);
    expect(await main(["keygen", "--out", "k/key.json"], k.io)).toBe(0);
    expect(JSON.parse(k.text()).key_id).toMatch(/^kv1_[0-9a-f]{16}$/);
    expect((statSync(join(dir, "k/key.json")).mode & 0o777).toString(8)).toBe("600");
    expect(await main(["keygen", "--out", "k/key.json"], io(dir).io)).toBe(2);
  });
  it("snapshots the mock issuer and verifies the result", async () => {
    mock.setDay(0);
    const s = io(dir);
    expect(await main(["snapshot", contoso, "--allow-http", "--out", "snap0.json", "--key", "k/key.json"], s.io)).toBe(0);
    expect(s.text()).toContain("ct-a1");
    const v = io(dir);
    expect(await main(["verify", "snap0.json"], v.io)).toBe(0);
    expect(v.text()).toContain("VALID");
    const snap = JSON.parse(readFileSync(join(dir, "snap0.json"), "utf8"));
    expect(snap).toMatchObject({ schema: "keyvigil.snapshot.v1", seq: 0, simulated: false, issuer: contoso });
  });
  it("refuses plain http without --allow-http and reports unreachable issuers", async () => {
    expect(await main(["snapshot", contoso, "--key", "k/key.json"], io(dir).io)).toBe(3);
    const e = io(dir);
    expect(await main(["snapshot", "http://127.0.0.1:9/x", "--allow-http", "--key", "k/key.json", "--out", "dead.json"], e.io)).toBe(3);
    expect(e.errText()).toContain("fetch error");
  });
  it("watches a rotation, alerts by webhook, and keeps a verifiable chain", async () => {
    const received: { body: string; sig: string | undefined }[] = [];
    const hook = createServer((req, res) => {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        received.push({ body, sig: req.headers["keyvigil-signature"] as string | undefined });
        res.end("ok");
      });
    });
    await new Promise<void>((r) => hook.listen(0, "127.0.0.1", () => r()));
    const port = (hook.address() as { port: number }).port;
    const run = async (day: number, now: string) => {
      mock.setDay(day);
      const w = io(dir, now);
      const code = await main(["watch", contoso, "--allow-http", "--once", "--dir", "hist", "--webhook", "http://127.0.0.1:" + port + "/kv", "--webhook-secret", "whsec_t"], w.io);
      return { code, text: w.text() };
    };
    expect((await run(0, "2026-06-01T06:00:00.000Z")).text).toContain("baseline");
    expect((await run(94, "2026-09-03T06:00:00.000Z")).text).toContain("key_added");
    const short = await run(95, "2026-09-04T06:00:00.000Z");
    expect(short.code).toBe(1);
    expect(short.text).toContain("short_overlap");
    const hard = await run(178, "2026-11-26T06:00:00.000Z");
    expect(hard.text).toContain("Hard cut-over");
    hook.close();
    expect(received.length).toBeGreaterThanOrEqual(2);
    const payload = JSON.parse(received[received.length - 1]!.body);
    expect(payload).toMatchObject({ schema: "keyvigil.alert.v1", issuer: contoso, event: { type: "short_overlap", severity: "critical" } });
    expect(verifyWebhookSignature(received[0]!.body, received[0]!.sig ?? null, "whsec_t", Math.floor(new Date("2026-09-04T06:00:00.000Z").getTime() / 1000) + 1)).toBe(true);
    expect(verifyWebhookSignature(received[0]!.body, received[0]!.sig ?? null, "wrong", Math.floor(new Date("2026-09-04T06:00:00.000Z").getTime() / 1000) + 1)).toBe(false);
    const hd = historyDirFor(join(dir, "hist"), contoso);
    expect(readdirSync(hd)).toHaveLength(4);
    const v = io(dir);
    expect(await main(["verify", "hist"], v.io)).toBe(0);
    expect(v.text()).toContain("4 snapshots, anchored at seq 0");
    const h = io(dir);
    expect(await main(["history", hd, "--json"], h.io)).toBe(0);
    const j = JSON.parse(h.text());
    expect(j.health.grade).toBe("D");
    expect(j.events.map((e: { type: string }) => e.type)).toEqual(expect.arrayContaining(["baseline", "single_signing_key", "short_overlap"]));
    const f = join(hd, "00000002.json");
    const t = JSON.parse(readFileSync(f, "utf8"));
    t.raw.jwks.keys.pop();
    writeFileSync(f, JSON.stringify(t));
    const bad = io(dir);
    expect(await main(["verify", "hist"], bad.io)).toBe(1);
    expect(bad.text()).toContain("CHAIN_BROKEN");
  });
  it("diffs two snapshots with a configurable failure threshold", async () => {
    const hd = historyDirFor(join(dir, "hist"), contoso);
    const a = join(hd, "00000002.json");
    const b = join(hd, "00000003.json");
    const d = io(dir);
    expect(await main(["diff", a, b], d.io)).toBe(1);
    expect(d.text()).toContain("short_overlap");
    expect(await main(["diff", a, b, "--fail-on", "none"], io(dir).io)).toBe(0);
    const j = io(dir);
    await main(["diff", a, b, "--json"], j.io);
    expect(JSON.parse(j.text()).events.length).toBeGreaterThan(0);
    expect(await main(["diff", a, b, "--fail-on", "bogus"], io(dir).io)).toBe(2);
    expect(await main(["diff", a], io(dir).io)).toBe(2);
  });
  it("writes simulated demo histories that verify against the demo signer", async () => {
    const o = io(dir);
    expect(await main(["demo", "--out", "sim", "--days", "8"], o.io)).toBe(0);
    expect(o.text()).toContain("PUBLIC fixture key");
    const v = io(dir);
    expect(await main(["verify", "sim"], v.io)).toBe(0);
    expect(v.text().match(/VALID {3}chain/g)).toHaveLength(6);
    const first = JSON.parse(readFileSync(join(dir, "sim/northwind/00000000.json"), "utf8"));
    expect(first.simulated).toBe(true);
    expect(await main(["verify", "sim", "--trust", "kv1_0000000000000000"], io(dir).io)).toBe(1);
    expect(await main(["verify", "sim", "--trust", first.signer.key_id], io(dir).io)).toBe(0);
  });
  it("rejects unknown commands and options", async () => {
    expect(await main(["nope"], io(dir).io)).toBe(2);
    expect(await main(["verify", "--wat"], io(dir).io)).toBe(2);
    expect(await main(["watch"], io(dir).io)).toBe(2);
    expect(await main(["verify", "missing.json"], io(dir).io)).toBe(2);
  });
  it("runs as a built binary", () => {
    const bin = fileURLToPath(new URL("../dist/index.js", import.meta.url));
    if (!existsSync(bin)) return;
    const r = spawnSync(process.execPath, [bin, "--version"], { encoding: "utf8" });
    expect(r.stdout.trim()).toBe("0.2.0");
  });
});

describe("revocation commands", () => {
  const fixtures = fileURLToPath(new URL("../../core/fixtures/revocation/cobalt/", import.meta.url));
  const crl = (i: number) => join(fixtures, "crl-" + i + ".crl");
  const steps: [number, string][] = [[0, "2026-12-01T00:40:00.000Z"], [1, "2026-12-02T00:40:00.000Z"], [2, "2026-12-03T00:40:00.000Z"], [2, "2026-12-04T08:00:00.000Z"], [3, "2026-12-05T00:40:00.000Z"]];
  it("snapshots fixture CRLs into a signed chain and reports lag, stale CRLs and overdue refreshes", async () => {
    const d = mkdtempSync(join(tmpdir(), "kv-rev-cli-"));
    for (const [i, now] of steps) {
      const o = io(d, now);
      expect(await main(["revocation", "snapshot", "--ca", "Cobalt Sim Authority CA", "--crl", crl(i), "--issuer-cert", join(fixtures, "ca.crt"), "--simulated"], o.io)).toBe(0);
      expect(o.text()).toContain("revoked, thisUpdate");
    }
    const rep = io(d, "2026-12-05T01:00:00.000Z");
    expect(await main(["revocation", "report"], rep.io)).toBe(0);
    expect(rep.text()).toContain("[SIMULATED FIXTURE]  VALID chain");
    expect(rep.text()).toMatch(/publication lag \(observed\)  n=4  median 22\.67h .* max 46\.67h/);
    expect(rep.text()).toContain("stale CRL observations      1 (max 8h past nextUpdate)");
    expect(rep.text()).toContain("24h late");
    expect(await main(["revocation", "report", "--fail-on-stale"], io(d).io)).toBe(1);
    const j = io(d, "2026-12-05T01:00:00.000Z");
    await main(["revocation", "report", "--json"], j.io);
    const parsed = JSON.parse(j.text());
    expect(parsed[0].observed_lag.max_hours).toBe(46.67);
    expect(parsed[0].chain_valid).toBe(true);
    // tamper: drop a revoked serial from the derived CRL state of snapshot 1
    const f = join(d, ".keyvigil/revocation/cobalt-sim-authority-ca/00000001.json");
    const s = JSON.parse(readFileSync(f, "utf8"));
    s.crl.revoked.pop();
    writeFileSync(f, JSON.stringify(s));
    const bad = io(d);
    expect(await main(["revocation", "report"], bad.io)).toBe(1);
    expect(bad.text()).toContain("INVALID chain");
  });
  it("rejects a CRL that does not verify against the supplied issuer certificate", async () => {
    const d = mkdtempSync(join(tmpdir(), "kv-rev-cli-"));
    const other = fileURLToPath(new URL("../../core/fixtures/revocation/aurora/ca.crt", import.meta.url));
    const o = io(d);
    expect(await main(["revocation", "snapshot", "--ca", "Cobalt", "--crl", crl(0), "--issuer-cert", other], o.io)).toBe(3);
    expect(o.errText()).toContain("crl signature");
  });
  it("keeps live fetching off by default and public-https-only when enabled", async () => {
    const d = mkdtempSync(join(tmpdir(), "kv-rev-cli-"));
    expect(await main(["revocation", "snapshot", "--ca", "X", "--crl", "https://crl.example.com/a.crl"], io(d).io)).toBe(2);
    const calls: string[] = [];
    const base = io(d);
    const on = { ...base.io, env: { KEYVIGIL_LIVE_POLLING: "true" }, fetch: (async (u: string) => { calls.push(u); return { ok: true, status: 200, arrayBuffer: async () => new Uint8Array(readFileSync(crl(0))).buffer }; }) as never };
    expect(await main(["revocation", "snapshot", "--ca", "X", "--crl", "https://crl.example.com/a.crl"], on)).toBe(0);
    expect(calls).toEqual(["https://crl.example.com/a.crl"]);
    const priv = io(d);
    expect(await main(["revocation", "snapshot", "--ca", "X", "--crl", "https://127.0.0.1/a.crl"], { ...priv.io, env: { KEYVIGIL_LIVE_POLLING: "true" } })).toBe(3);
    expect(calls).toHaveLength(1);
  });
  it("validates usage", async () => {
    const d = mkdtempSync(join(tmpdir(), "kv-rev-cli-"));
    expect(await main(["revocation"], io(d).io)).toBe(2);
    expect(await main(["revocation", "snapshot", "--crl", crl(0)], io(d).io)).toBe(2);
    expect(await main(["revocation", "report"], io(d).io)).toBe(2);
  });
});

describe("mock server", () => {
  it("serves discovery, JWKS, outages and the clock", async () => {
    mock.setDay(0);
    const d = await (await fetch(contoso + "/.well-known/openid-configuration")).json();
    expect(d.issuer).toBe(contoso);
    const jw = await (await fetch(d.jwks_uri)).json();
    expect(jw.keys).toHaveLength(1);
    expect((await fetch(mock.base + "/_sim/advance?days=3", { method: "POST" })).status).toBe(200);
    expect(mock.getDay()).toBe(3);
    await fetch(mock.base + "/_sim/day/186", { method: "POST" });
    expect((await fetch(mock.base + "/adatum/.well-known/openid-configuration")).status).toBe(503);
    expect((await fetch(mock.base + "/nope")).status).toBe(404);
    const sim = await (await fetch(mock.base + "/_sim")).json();
    expect(sim.simulated).toBe(true);
    expect(sim.issuers).toHaveLength(6);
  });
});
