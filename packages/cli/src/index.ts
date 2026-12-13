#!/usr/bin/env node
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import {
  analyzeSnapshots, assertPublicHttpsUrl, buildRevocationSnapshot, fetchDer, livePollingEnabled, REVOCATION_SCHEMA, reportCa, verifyRevocationChain, type BytesFetch, type CaRevocationReport, type RevocationSnapshot,
  atLeast, buildAlertPayload, buildSnapshot, computeHealth, demoSigningKey, describeKey, diffStates, generateKeyPair, generateSimHistory,
  keyId, normalizeIssuer, probeIssuer, publicKeyFromPrivate, SEVERITIES, signWebhook, SIM_ISSUERS, SNAPSHOT_SCHEMA, verifyChain, verifySnapshot,
  type FetchLike, type Policy, type Severity, type SnapshotBundle, type TrustEvent
} from "@keyvigil/core";
import { startMockServer } from "./mock.js";

export const VERSION = "0.2.0";
export const EXIT = { OK: 0, FINDINGS: 1, USAGE: 2, CONFIG: 3 } as const;

const HELP = "keyvigil - OAuth 2.0 / OpenID Connect signing-key lifecycle monitor\n\n" +
  "Usage\n" +
  "  keyvigil snapshot <issuer> [--out snap.json] [--prev prev.json] [--key .keyvigil/key.json] [--allow-http]\n" +
  "  keyvigil watch <issuer...> [--dir .keyvigil] [--interval 300] [--once] [--fail-on high]\n" +
  "                 [--webhook URL] [--webhook-secret S] [--alert-min high] [--allow-http]\n" +
  "  keyvigil diff <before.json> <after.json> [--fail-on high] [--json]\n" +
  "  keyvigil verify <snapshot.json|history-dir...> [--trust kv1_...,kv1_...] [--json]\n" +
  "  keyvigil history <history-dir> [--json]\n" +
  "  keyvigil revocation snapshot --ca NAME --crl <file|https-url> [--ocsp <file|https-url>] [--issuer-cert ca.pem]\n" +
  "                 [--dir .keyvigil/revocation] [--key .keyvigil/key.json] [--simulated] [--json]\n" +
  "  keyvigil revocation report [<dir>...] [--dir .keyvigil/revocation] [--now ISO] [--trust kv1_...] [--fail-on-stale] [--json]\n" +
  "  keyvigil keygen [--out .keyvigil/key.json]\n" +
  "  keyvigil mock [--port 3390] [--day 0]          local mock OIDC provider with simulated rotations\n" +
  "  keyvigil demo [--out examples/simulated]       write signed, simulated fixture histories\n\n" +
  "Revocation URLs are fetched only when KEYVIGIL_LIVE_POLLING=true (public https hosts only); files are always allowed.\n" +
  "Policy flags (watch, diff, history): --min-overlap-hours 48 --max-key-age-days 180 --min-rsa-bits 2048\n\n" +
  "Exit codes: 0 ok - 1 findings at/above --fail-on or invalid snapshot - 2 usage error - 3 network/config error";

export interface Io {
  out: (s: string) => void;
  err: (s: string) => void;
  env: Record<string, string | undefined>;
  cwd: string;
  now: () => Date;
  fetch?: FetchLike;
  sleep?: (ms: number) => Promise<void>;
}

const defaultIo: Io = { out: (s) => process.stdout.write(s + "\n"), err: (s) => process.stderr.write(s + "\n"), env: process.env, cwd: process.cwd(), now: () => new Date() };

class UsageError extends Error {}

const readJson = (p: string): unknown => JSON.parse(readFileSync(p, "utf8"));
const writeJson = (p: string, v: unknown) => {
  mkdirSync(dirname(p), { recursive: true });
  writeFileSync(p, JSON.stringify(v, null, 2) + "\n");
};

function loadOrCreateKey(path: string, io: Io): { privateKey: string; publicKey: string; key_id: string } {
  if (existsSync(path)) {
    const k = readJson(path) as { privateKey: string };
    const publicKey = publicKeyFromPrivate(k.privateKey);
    return { privateKey: k.privateKey, publicKey, key_id: keyId(publicKey) };
  }
  const kp = generateKeyPair();
  const doc = { ...kp, key_id: keyId(kp.publicKey) };
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, JSON.stringify(doc, null, 2) + "\n", { mode: 0o600 });
  chmodSync(path, 0o600);
  io.err("Created signing key " + doc.key_id + " at " + path + " (keep it private; publish only the public key).");
  return doc;
}

function severityArg(v: string | undefined, fallback: Severity | "none"): Severity | "none" {
  const s = (v ?? fallback) as Severity | "none";
  if (s !== "none" && !SEVERITIES.includes(s as Severity)) throw new UsageError("Severity must be one of " + SEVERITIES.join(", ") + ", none.");
  return s;
}

function policyArgs(v: Record<string, unknown>): Partial<Policy> {
  const p: Partial<Policy> = {};
  const num = (k: string) => {
    if (v[k] === undefined) return undefined;
    const n = Number(v[k]);
    if (!Number.isFinite(n) || n < 0) throw new UsageError("--" + k + " must be a non-negative number.");
    return n;
  };
  const a = num("min-overlap-hours"); if (a !== undefined) p.minOverlapHours = a;
  const b = num("max-key-age-days"); if (b !== undefined) p.maxKeyAgeDays = b;
  const c = num("min-rsa-bits"); if (c !== undefined) p.minRsaBits = c;
  return p;
}

const POLICY_OPTS = { "min-overlap-hours": { type: "string" }, "max-key-age-days": { type: "string" }, "min-rsa-bits": { type: "string" } } as const;
const SEV_ICON: Record<Severity, string> = { critical: "CRIT", high: "HIGH", medium: "MED ", low: "LOW ", info: "INFO" };

function printEvents(io: Io, events: TrustEvent[]) {
  if (!events.length) return io.out("  no changes");
  for (const e of events) io.out("  " + e.at.slice(0, 16).replace("T", " ") + "  " + SEV_ICON[e.severity] + "  " + e.type.padEnd(24) + " " + e.title);
}

/** History directory for one issuer: <dir>/<host>[_path]/ with zero-padded seq file names. */
export function historyDirFor(root: string, issuer: string): string {
  const u = new URL(issuer);
  return join(root, (u.host + u.pathname).replace(/[^a-zA-Z0-9.-]+/g, "_").replace(/_+$/, ""));
}

export function loadHistory(dir: string): SnapshotBundle[] {
  if (!existsSync(dir)) return [];
  return readdirSync(dir).filter((f) => /^\d+\.json$/.test(f)).sort().map((f) => readJson(join(dir, f)) as SnapshotBundle).filter((s) => s && s.schema === SNAPSHOT_SCHEMA).sort((a, b) => a.seq - b.seq);
}

async function takeSnapshot(issuerIn: string, io: Io, opts: { allowHttp: boolean; prev: SnapshotBundle | null; privateKey: string }) {
  const issuer = normalizeIssuer(issuerIn, opts.allowHttp);
  const probe = await probeIssuer(issuer, { allowHttp: opts.allowHttp, fetch: io.fetch });
  return buildSnapshot({ issuer, observedAt: io.now().toISOString(), simulated: false, source: probe.source, discovery: probe.discovery, jwks: probe.jwks, prev: opts.prev }, opts.privateKey);
}


const slugOf = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 80) || "ca";

export function loadRevocationHistory(dir: string): RevocationSnapshot[] {
  if (!existsSync(dir)) return [];
  return readdirSync(dir).filter((f) => /^\d+\.json$/.test(f)).sort().map((f) => readJson(join(dir, f)) as RevocationSnapshot).filter((s) => s && s.schema === REVOCATION_SCHEMA).sort((a, b) => a.seq - b.seq);
}

const isUrl = (s: string) => /^[a-z][a-z0-9+.-]*:\/\//i.test(s);

async function loadDer(src: string, io: Io): Promise<Uint8Array> {
  if (!isUrl(src)) return new Uint8Array(readFileSync(resolve(io.cwd, src)));
  if (!livePollingEnabled(io.env)) throw new UsageError("Live fetching is off. Set KEYVIGIL_LIVE_POLLING=true to fetch " + src + " (public https hosts only), or pass a local file.");
  assertPublicHttpsUrl(src);
  return fetchDer(src, { fetch: io.fetch as unknown as BytesFetch | undefined });
}

function printRevocationReport(io: Io, r: CaRevocationReport) {
  const h = (x: number | null) => (x === null ? "n/a" : x + "h");
  io.out(r.ca + (r.simulated ? "  [SIMULATED FIXTURE]" : "") + "  " + (r.chain_valid === null ? "" : r.chain_valid ? "VALID chain" : "INVALID chain") + "  " + r.snapshots + " snapshots, " + r.distinct_crls + " distinct CRLs");
  const l = r.observed_lag;
  io.out("  publication lag (observed)  n=" + l.count + "  median " + h(l.median_hours) + "  p95 " + h(l.p95_hours) + "  max " + h(l.max_hours) + "   (baseline serials excluded: " + r.serials.filter((s) => s.baseline).length + ")");
  io.out("  publication lag (stated)    n=" + r.stated_lag.count + "  median " + h(r.stated_lag.median_hours) + "  p95 " + h(r.stated_lag.p95_hours) + "  max " + h(r.stated_lag.max_hours));
  io.out("  stale CRL observations      " + r.stale_observations + (r.stale_observations ? " (max " + r.max_stale_hours + "h past nextUpdate)" : "") + "   stale now: " + (r.stale_now === null ? "n/a" : r.stale_now ? "YES (" + r.stale_now_hours + "h)" : "no"));
  io.out("  overdue refreshes           " + r.overdue_refreshes.length + r.overdue_refreshes.map((o) => "  [" + o.overdue_hours + "h late: next " + o.previous_next_update + " -> new " + o.new_this_update + "]").join(""));
  if (r.regressions) io.out("  CRL regressions             " + r.regressions);
  if (r.ocsp) io.out("  OCSP " + r.ocsp.cert_status + " serial " + r.ocsp.serial + "  age " + h(r.ocsp.age_hours) + " of " + h(r.ocsp.validity_hours) + "  " + (r.ocsp.fresh ? "fresh" : "STALE"));
}

async function postWebhook(url: string, secret: string | undefined, body: string, io: Io) {
  const headers: Record<string, string> = { "content-type": "application/json", "user-agent": "keyvigil/" + VERSION };
  if (secret) headers["keyvigil-signature"] = signWebhook(body, secret, Math.floor(io.now().getTime() / 1000));
  const f = (io.fetch ?? (globalThis.fetch as unknown as FetchLike)) as unknown as (u: string, i: unknown) => Promise<{ status: number }>;
  try {
    const r = await f(url, { method: "POST", headers, body, signal: AbortSignal.timeout(10_000) });
    io.err("  webhook -> HTTP " + r.status);
  } catch (e) {
    io.err("  webhook failed: " + (e as Error).message);
  }
}

export async function main(argv: string[], io: Io = defaultIo): Promise<number> {
  const [cmd, ...rest] = argv;
  try {
    if (!cmd || cmd === "help" || cmd === "--help" || cmd === "-h") {
      io.out(HELP);
      return EXIT.OK;
    }
    if (cmd === "--version" || cmd === "-v") {
      io.out(VERSION);
      return EXIT.OK;
    }
    switch (cmd) {
      case "revocation": {
        const [sub, ...rrest] = rest;
        if (sub === "snapshot") {
          const { values } = parseArgs({ args: rrest, options: { ca: { type: "string" }, crl: { type: "string" }, ocsp: { type: "string" }, "issuer-cert": { type: "string" }, dir: { type: "string" }, key: { type: "string" }, simulated: { type: "boolean" }, json: { type: "boolean" } } });
          if (!values.ca) throw new UsageError("revocation snapshot needs --ca NAME.");
          if (!values.crl && !values.ocsp) throw new UsageError("revocation snapshot needs --crl and/or --ocsp.");
          const rootDir = resolve(io.cwd, values.dir ?? ".keyvigil/revocation");
          const key = loadOrCreateKey(resolve(io.cwd, values.key ?? ".keyvigil/key.json"), io);
          const dir = join(rootDir, slugOf(values.ca));
          const hist = loadRevocationHistory(dir);
          let error: string | null = null;
          let crlDer: Uint8Array | null = null;
          let ocspDer: Uint8Array | null = null;
          let signature_verified: boolean | null = null;
          try {
            if (values.crl) crlDer = await loadDer(values.crl, io);
            if (values.ocsp) ocspDer = await loadDer(values.ocsp, io);
          } catch (e) {
            if (e instanceof UsageError) throw e;
            error = "fetch: " + (e as Error).message;
          }
          if (!error && crlDer && values["issuer-cert"]) {
            const { verifyCrlSignature } = await import("@keyvigil/core/x509");
            try {
              signature_verified = verifyCrlSignature(crlDer, readFileSync(resolve(io.cwd, values["issuer-cert"]), "utf8"));
            } catch (e) {
              signature_verified = false;
              error = "crl signature: " + (e as Error).message;
            }
            if (signature_verified === false && !error) error = "crl signature: does not verify against the issuer certificate";
          }
          let snap: RevocationSnapshot;
          const source = { crl_url: values.crl && isUrl(values.crl) ? values.crl : null, ocsp_url: values.ocsp && isUrl(values.ocsp) ? values.ocsp : null, error, signature_verified };
          const prev = hist[hist.length - 1] ?? null;
          try {
            snap = buildRevocationSnapshot({ ca: values.ca, observedAt: io.now().toISOString(), simulated: !!values.simulated, source, crlDer: error ? null : crlDer, ocspDer: error ? null : ocspDer, prev }, key.privateKey);
          } catch (e) {
            snap = buildRevocationSnapshot({ ca: values.ca, observedAt: io.now().toISOString(), simulated: !!values.simulated, source: { ...source, error: "parse: " + (e as Error).message }, prev }, key.privateKey);
          }
          writeJson(join(dir, String(snap.seq).padStart(8, "0") + ".json"), snap);
          if (values.json) io.out(JSON.stringify(snap, null, 2));
          else {
            io.out("revocation snapshot " + snap.snapshot_id + " seq " + snap.seq + " -> " + dir);
            if (snap.crl) io.out("  CRL " + snap.crl.revoked_count + " revoked, thisUpdate " + snap.crl.this_update + ", nextUpdate " + (snap.crl.next_update ?? "none") + (snap.metrics.crl_stale ? "  STALE" : ""));
            if (snap.ocsp) io.out("  OCSP " + snap.ocsp.cert_status + " serial " + snap.ocsp.serial + ", thisUpdate " + snap.ocsp.this_update + (snap.metrics.ocsp_fresh ? "  fresh" : "  STALE"));
          }
          if (snap.source.error) {
            io.err("error recorded: " + snap.source.error);
            return EXIT.CONFIG;
          }
          return EXIT.OK;
        }
        if (sub === "report") {
          const { values, positionals } = parseArgs({ args: rrest, allowPositionals: true, options: { dir: { type: "string" }, now: { type: "string" }, trust: { type: "string" }, "fail-on-stale": { type: "boolean" }, json: { type: "boolean" } } });
          const roots = (positionals.length ? positionals : [values.dir ?? ".keyvigil/revocation"]).map((p) => resolve(io.cwd, p));
          const now = values.now ?? io.now().toISOString();
          if (Number.isNaN(Date.parse(now))) throw new UsageError("--now must be an ISO timestamp.");
          const trustedKeyIds = values.trust ? values.trust.split(",").map((s) => s.trim()).filter(Boolean) : undefined;
          const dirs: string[] = [];
          for (const r of roots) {
            if (!existsSync(r)) throw new UsageError("Not found: " + r);
            if (loadRevocationHistory(r).length) dirs.push(r);
            else for (const d of readdirSync(r).sort()) if (statSync(join(r, d)).isDirectory() && loadRevocationHistory(join(r, d)).length) dirs.push(join(r, d));
          }
          if (!dirs.length) throw new UsageError("No revocation snapshots found. Create some with: keyvigil revocation snapshot --ca NAME --crl FILE");
          let bad = false;
          const reports: CaRevocationReport[] = [];
          for (const d of dirs) {
            const hist = loadRevocationHistory(d);
            const chain = await verifyRevocationChain(hist, { trustedKeyIds });
            const rep = reportCa(hist, now, chain.valid);
            reports.push(rep);
            if (!chain.valid) bad = true;
            if (values["fail-on-stale"] && (rep.stale_now || rep.stale_observations > 0)) bad = true;
            if (!values.json) {
              printRevocationReport(io, rep);
              for (const br of chain.breaks) io.out("  seq " + br.seq + ": " + br.reason);
            }
          }
          if (values.json) io.out(JSON.stringify(reports, null, 2));
          return bad ? EXIT.FINDINGS : EXIT.OK;
        }
        throw new UsageError("revocation needs a subcommand: snapshot | report.");
      }
      case "keygen": {
        const { values } = parseArgs({ args: rest, options: { out: { type: "string" } } });
        const path = resolve(io.cwd, values.out ?? ".keyvigil/key.json");
        if (existsSync(path)) throw new UsageError("Refusing to overwrite " + path);
        const k = loadOrCreateKey(path, io);
        io.out(JSON.stringify({ key_id: k.key_id, public_key: k.publicKey, path }, null, 2));
        return EXIT.OK;
      }
      case "snapshot": {
        const { values, positionals } = parseArgs({ args: rest, allowPositionals: true, options: { out: { type: "string" }, prev: { type: "string" }, key: { type: "string" }, "allow-http": { type: "boolean" }, json: { type: "boolean" } } });
        if (positionals.length !== 1) throw new UsageError("snapshot takes exactly one issuer URL.");
        const key = loadOrCreateKey(resolve(io.cwd, values.key ?? ".keyvigil/key.json"), io);
        const prev = values.prev ? (readJson(resolve(io.cwd, values.prev)) as SnapshotBundle) : null;
        const snap = await takeSnapshot(positionals[0]!, io, { allowHttp: !!values["allow-http"], prev, privateKey: key.privateKey });
        if (values.out) writeJson(resolve(io.cwd, values.out), snap);
        if (values.json || !values.out) io.out(JSON.stringify(snap, null, 2));
        else {
          io.out("snapshot " + snap.snapshot_id + " seq " + snap.seq + " -> " + values.out);
          if (snap.state) for (const k of snap.state.keys) io.out("  " + (k.kid ?? "(no kid)").padEnd(28) + describeKey(k));
        }
        if (snap.source.error) {
          io.err("fetch error: " + snap.source.error);
          return EXIT.CONFIG;
        }
        return EXIT.OK;
      }
      case "watch": {
        const { values, positionals } = parseArgs({ args: rest, allowPositionals: true, options: { dir: { type: "string" }, interval: { type: "string" }, once: { type: "boolean" }, key: { type: "string" }, "allow-http": { type: "boolean" }, "fail-on": { type: "string" }, webhook: { type: "string" }, "webhook-secret": { type: "string" }, "alert-min": { type: "string" }, json: { type: "boolean" }, ...POLICY_OPTS } });
        if (!positionals.length) throw new UsageError("watch needs at least one issuer URL.");
        const root = resolve(io.cwd, values.dir ?? ".keyvigil");
        const key = loadOrCreateKey(values.key ? resolve(io.cwd, values.key) : join(root, "key.json"), io);
        const failOn = severityArg(values["fail-on"], "high");
        const alertMin = severityArg(values["alert-min"], "high");
        const policy = policyArgs(values);
        const interval = Number(values.interval ?? "300");
        if (!Number.isFinite(interval) || interval < 30) throw new UsageError("--interval must be at least 30 seconds.");
        const allowHttp = !!values["allow-http"];
        const issuers = positionals.map((p) => normalizeIssuer(p, allowHttp));
        const secret = values["webhook-secret"] ?? io.env.KEYVIGIL_WEBHOOK_SECRET;
        let worst = false;
        const report: unknown[] = [];
        for (;;) {
          for (const issuer of issuers) {
            const dir = historyDirFor(root, issuer);
            const hist = loadHistory(dir);
            const snap = await takeSnapshot(issuer, io, { allowHttp, prev: hist[hist.length - 1] ?? null, privateKey: key.privateKey });
            writeJson(join(dir, String(snap.seq).padStart(8, "0") + ".json"), snap);
            const fresh = analyzeSnapshots([...hist, snap], policy).filter((e) => e.seq === snap.seq);
            if (values.json) report.push({ issuer, seq: snap.seq, snapshot_id: snap.snapshot_id, events: fresh });
            else {
              io.out(issuer + "  seq " + snap.seq + (snap.source.error ? "  (fetch failed)" : "  " + (snap.state?.keys.length ?? 0) + " keys"));
              printEvents(io, fresh);
            }
            if (failOn !== "none" && fresh.some((e) => atLeast(e.severity, failOn))) worst = true;
            if (values.webhook && alertMin !== "none") {
              for (const e of fresh.filter((x) => atLeast(x.severity, alertMin))) {
                const payload = buildAlertPayload({ id: "cli", name: "keyvigil watch", issuer: "*", events: ["*"], min_severity: alertMin, webhook_url: values.webhook, enabled: true }, issuer, e, null, false, io.now().toISOString());
                await postWebhook(values.webhook, secret, JSON.stringify(payload), io);
              }
            }
          }
          if (values.once) break;
          await (io.sleep ?? ((ms: number) => new Promise((r) => setTimeout(r, ms))))(interval * 1000);
        }
        if (values.json) io.out(JSON.stringify(report, null, 2));
        return worst ? EXIT.FINDINGS : EXIT.OK;
      }
      case "diff": {
        const { values, positionals } = parseArgs({ args: rest, allowPositionals: true, options: { "fail-on": { type: "string" }, json: { type: "boolean" }, ...POLICY_OPTS } });
        if (positionals.length !== 2) throw new UsageError("diff takes two snapshot files.");
        const [a, b] = positionals.map((p) => readJson(resolve(io.cwd, p)) as SnapshotBundle);
        if (a!.schema !== SNAPSHOT_SCHEMA || b!.schema !== SNAPSHOT_SCHEMA) throw new UsageError("Both files must be keyvigil snapshots.");
        const events = diffStates(b!.issuer, { at: a!.observed_at, state: a!.state }, { at: b!.observed_at, state: b!.state }, policyArgs(values));
        if (values.json) io.out(JSON.stringify({ issuer: b!.issuer, from: a!.snapshot_id, to: b!.snapshot_id, events }, null, 2));
        else {
          io.out("diff " + b!.issuer + "  " + a!.observed_at + " -> " + b!.observed_at);
          printEvents(io, events);
        }
        const failOn = severityArg(values["fail-on"], "high");
        return failOn !== "none" && events.some((e) => atLeast(e.severity, failOn)) ? EXIT.FINDINGS : EXIT.OK;
      }
      case "verify": {
        const { values, positionals } = parseArgs({ args: rest, allowPositionals: true, options: { trust: { type: "string" }, json: { type: "boolean" } } });
        if (!positionals.length) throw new UsageError("verify needs snapshot files or history directories.");
        const trustedKeyIds = values.trust ? values.trust.split(",").map((s) => s.trim()).filter(Boolean) : undefined;
        let ok = true;
        const results: unknown[] = [];
        for (const p of positionals) {
          const abs = resolve(io.cwd, p);
          if (!existsSync(abs)) throw new UsageError("Not found: " + p);
          if (statSync(abs).isDirectory()) {
            const subdirs = readdirSync(abs).filter((f) => statSync(join(abs, f)).isDirectory());
            const dirs = loadHistory(abs).length ? [abs] : subdirs.map((d) => join(abs, d));
            for (const d of dirs) {
              const v = await verifyChain(loadHistory(d), { trustedKeyIds });
              ok = ok && v.valid;
              results.push({ path: d, chain: v });
              if (!values.json) {
                io.out((v.valid ? "VALID   " : "INVALID ") + "chain " + d + "  (" + v.length + " snapshots" + (v.anchored ? ", anchored at seq 0" : "") + ")");
                for (const br of v.breaks) io.out("  seq " + br.seq + ": " + br.reason);
              }
            }
          } else {
            const v = await verifySnapshot(readJson(abs), { trustedKeyIds });
            ok = ok && v.valid && v.trusted !== false;
            results.push({ path: abs, snapshot: v });
            if (!values.json) {
              io.out((v.valid && v.trusted !== false ? "VALID   " : "INVALID ") + p);
              for (const c of v.checks) io.out("  " + (c.ok ? "ok  " : "FAIL") + " " + c.id.padEnd(10) + c.detail);
            }
          }
        }
        if (values.json) io.out(JSON.stringify(results, null, 2));
        return ok ? EXIT.OK : EXIT.FINDINGS;
      }
      case "history": {
        const { values, positionals } = parseArgs({ args: rest, allowPositionals: true, options: { json: { type: "boolean" }, ...POLICY_OPTS } });
        if (positionals.length !== 1) throw new UsageError("history takes one history directory.");
        const hist = loadHistory(resolve(io.cwd, positionals[0]!));
        if (!hist.length) throw new UsageError("No snapshots in " + positionals[0]);
        const events = analyzeSnapshots(hist, policyArgs(values));
        const last = hist[hist.length - 1]!;
        const health = computeHealth(events, last.observed_at, 30, !last.state);
        if (values.json) io.out(JSON.stringify({ issuer: last.issuer, snapshots: hist.length, simulated: last.simulated, health, events }, null, 2));
        else {
          io.out(last.issuer + (last.simulated ? "  [SIMULATED FIXTURE]" : "") + "  " + hist.length + " snapshots  grade " + health.grade + " (" + health.score + ", " + health.status + ")");
          printEvents(io, events);
        }
        return EXIT.OK;
      }
      case "mock": {
        const { values } = parseArgs({ args: rest, options: { port: { type: "string" }, day: { type: "string" } } });
        const m = await startMockServer(Number(values.port ?? "3390"), Number(values.day ?? "0"));
        io.out("keyvigil mock OIDC provider (SIMULATED fixtures) on " + m.base);
        for (const d of SIM_ISSUERS) io.out("  " + m.base + "/" + d.slug + d.path + "   " + d.scenario);
        io.out("Clock: GET " + m.base + "/_sim · POST /_sim/advance?days=N · POST /_sim/day/N");
        await new Promise<void>((r) => {
          process.once("SIGINT", () => r());
          process.once("SIGTERM", () => r());
        });
        await m.close();
        return EXIT.OK;
      }
      case "demo": {
        const { values } = parseArgs({ args: rest, options: { out: { type: "string" }, days: { type: "string" } } });
        const out = resolve(io.cwd, values.out ?? "examples/simulated");
        const key = demoSigningKey();
        for (const def of SIM_ISSUERS) {
          const hist = generateSimHistory(def, key.privateKey, { days: values.days ? Number(values.days) : undefined });
          const dir = join(out, def.slug);
          for (const s of hist) writeJson(join(dir, String(s.seq).padStart(8, "0") + ".json"), s);
          io.out("wrote " + hist.length + " simulated snapshots -> " + dir);
        }
        io.out("Demo signer " + keyId(key.publicKey) + " is a PUBLIC fixture key. Never trust it for real data.");
        return EXIT.OK;
      }
      default:
        throw new UsageError("Unknown command: " + cmd);
    }
  } catch (e) {
    if (e instanceof UsageError || (e as { code?: string }).code === "ERR_PARSE_ARGS_UNKNOWN_OPTION" || (e as { code?: string }).code === "ERR_PARSE_ARGS_INVALID_OPTION_VALUE") {
      io.err("error: " + (e as Error).message + "\nRun keyvigil --help for usage.");
      return EXIT.USAGE;
    }
    io.err("error: " + ((e as Error).message ?? String(e)));
    return EXIT.CONFIG;
  }
}

const invoked = process.argv[1] ? realpathSync(process.argv[1]) : "";
if (invoked && invoked === realpathSync(fileURLToPath(import.meta.url))) {
  main(process.argv.slice(2)).then((code) => process.exit(code));
}
