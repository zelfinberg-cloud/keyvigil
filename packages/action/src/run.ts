import { appendFileSync, existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { analyzeSnapshots, atLeast, buildSnapshot, computeHealth, generateKeyPair, normalizeIssuer, probeIssuer, SEVERITIES, SEVERITY_RANK, SNAPSHOT_SCHEMA, type FetchLike, type Severity, type SnapshotBundle, type TrustEvent } from "@keyvigil/core";

export interface ActionEnv {
  get(name: string): string;
  env: Record<string, string | undefined>;
  fetch?: FetchLike;
  now?: () => Date;
}

/** Reads an action input the way the runner exposes it: INPUT_<NAME> upper-cased with spaces as underscores. */
export function inputFrom(env: Record<string, string | undefined>) {
  return (name: string) => (env["INPUT_" + name.replace(/ /g, "_").toUpperCase()] ?? "").trim();
}

function setOutput(env: Record<string, string | undefined>, name: string, value: string) {
  if (env.GITHUB_OUTPUT) appendFileSync(env.GITHUB_OUTPUT, name + "<<__KV__\n" + value + "\n__KV__\n");
}

function historyDir(root: string, issuer: string): string {
  const u = new URL(issuer);
  return join(root, (u.host + u.pathname).replace(/[^a-zA-Z0-9.-]+/g, "_").replace(/_+$/, ""));
}

function loadHistory(dir: string): SnapshotBundle[] {
  if (!existsSync(dir)) return [];
  return readdirSync(dir).filter((f) => /^\d+\.json$/.test(f)).sort().map((f) => JSON.parse(readFileSync(join(dir, f), "utf8")) as SnapshotBundle).filter((s) => s.schema === SNAPSHOT_SCHEMA);
}

export interface ActionResult {
  exitCode: number;
  events: { issuer: string; event: TrustEvent }[];
  summaryMarkdown: string;
}

export async function runAction(a: ActionEnv): Promise<ActionResult> {
  const allowHttp = a.get("allow-http") === "true";
  const issuers = a.get("issuers").split(/[\n,]/).map((s) => s.trim()).filter(Boolean).map((s) => normalizeIssuer(s, allowHttp));
  if (!issuers.length) throw new Error("Input 'issuers' is required.");
  const failOn = (a.get("fail-on") || "high") as Severity | "none";
  if (failOn !== "none" && !SEVERITIES.includes(failOn)) throw new Error("fail-on must be one of " + SEVERITIES.join(", ") + ", none.");
  const policy = { minOverlapHours: Number(a.get("min-overlap-hours") || 48), maxKeyAgeDays: Number(a.get("max-key-age-days") || 180) };
  const root = a.get("history-dir") || ".keyvigil";
  const privateKey = a.get("signing-key") || generateKeyPair().privateKey;
  const now = a.now ?? (() => new Date());
  const all: { issuer: string; event: TrustEvent }[] = [];
  const rows: string[] = [];
  for (const issuer of issuers) {
    const dir = historyDir(root, issuer);
    const hist = loadHistory(dir);
    const probe = await probeIssuer(issuer, { allowHttp, fetch: a.fetch });
    const snap = buildSnapshot({ issuer, observedAt: now().toISOString(), simulated: false, source: probe.source, discovery: probe.discovery, jwks: probe.jwks, prev: hist[hist.length - 1] ?? null }, privateKey);
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, String(snap.seq).padStart(8, "0") + ".json"), JSON.stringify(snap, null, 2) + "\n");
    const events = analyzeSnapshots([...hist, snap], policy);
    const fresh = events.filter((e) => e.seq === snap.seq);
    for (const e of fresh) all.push({ issuer, event: e });
    const h = computeHealth(events, snap.observed_at, 30, !snap.state);
    rows.push("| " + issuer + " | " + h.grade + " (" + h.score + ") | " + (snap.state?.keys.length ?? "fetch failed") + " | " + snap.seq + " | " + (fresh.filter((e) => e.type !== "baseline").map((e) => e.severity.toUpperCase() + " " + e.type).join("<br>") || "no changes") + " |");
  }
  const findings = failOn === "none" ? [] : all.filter((x) => atLeast(x.event.severity, failOn));
  const worst = all.reduce<Severity | "">((w, x) => (!w || SEVERITY_RANK[x.event.severity] > SEVERITY_RANK[w] ? x.event.severity : w), "");
  const lines = ["## KeyVigil trust-state check", "", "| Issuer | Health | Keys | Seq | New events |", "|---|---|---|---|---|", ...rows, ""];
  if (findings.length) lines.push("**" + findings.length + " event(s) at or above " + failOn + ":**", "", ...findings.map((f) => "- " + f.event.severity.toUpperCase() + " · " + f.issuer + " · " + f.event.title + ": " + f.event.detail), "");
  lines.push("Snapshots are Ed25519-signed and hash-chained in " + root + ". Verify with: npx @keyvigil/cli verify " + root);
  const summaryMarkdown = lines.join("\n");
  if (a.env.GITHUB_STEP_SUMMARY) appendFileSync(a.env.GITHUB_STEP_SUMMARY, summaryMarkdown + "\n");
  const eventsPath = join(root, "events-latest.json");
  mkdirSync(root, { recursive: true });
  writeFileSync(eventsPath, JSON.stringify(all, null, 2) + "\n");
  setOutput(a.env, "findings", String(findings.length));
  setOutput(a.env, "worst-severity", worst);
  setOutput(a.env, "events-json", eventsPath);
  return { exitCode: findings.length ? 1 : 0, events: all, summaryMarkdown };
}
