import { analyzeSnapshots, buildSnapshot, generateKeyPair, keyId, normalizeIssuer, probeIssuer, publicKeyFromPrivate, snapshotSha256, verifyChain, type ChainVerification, type FetchLike, type SnapshotBundle } from "@keyvigil/core";
import { config } from "../config";
import type { IssuerRow, Repository } from "../repository";
import { HttpError } from "../security/http";
import { nowIso } from "../security/crypto";

/** Ed25519 key for live snapshots: KEYVIGIL_SIGNING_KEY, else generated once and stored in the database. */
export function serverSigningKey(repo: Repository): { privateKey: string; publicKey: string; key_id: string } {
  let priv = config.signingKey || repo.getMeta("server_signing_key");
  if (!priv) {
    priv = generateKeyPair().privateKey;
    repo.setMeta("server_signing_key", priv);
  }
  const publicKey = publicKeyFromPrivate(priv);
  return { privateKey: priv, publicKey, key_id: keyId(publicKey) };
}

const PRIVATE_V4 = [/^10\./, /^127\./, /^0\./, /^169\.254\./, /^192\.168\./, /^172\.(1[6-9]|2\d|3[01])\./, /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./];

/** Blocks loopback, link-local, private and internal hostnames (SSRF guard for literal hosts; see README limitations). */
export function assertPublicHost(url: string): void {
  if (config.allowPrivateHosts) return;
  const host = new URL(url).hostname.toLowerCase().replace(/^\[|\]$/g, "");
  const bad = host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal") || host.endsWith(".home.arpa") || PRIVATE_V4.some((r) => r.test(host)) || host === "::1" || host === "::" || /^f[cd][0-9a-f]{2}:/.test(host) || /^fe[89ab][0-9a-f]:/.test(host) || host.startsWith("::ffff:");
  if (bad) throw new HttpError(422, "PRIVATE_HOST", "Issuer host must be publicly routable.");
}

function requireLive() {
  if (!config.livePolling) throw new HttpError(403, "LIVE_POLLING_DISABLED", "Live polling is off. Set KEYVIGIL_LIVE_POLLING=true to add and poll real issuers.");
}

export function slugFor(issuer: string): string {
  const u = new URL(issuer);
  return (u.hostname + u.pathname).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 80);
}

export async function addIssuer(repo: Repository, body: unknown, fetchImpl?: FetchLike): Promise<IssuerRow> {
  requireLive();
  const b = (body && typeof body === "object" && !Array.isArray(body) ? body : {}) as Record<string, unknown>;
  if (typeof b.issuer_url !== "string") throw new HttpError(400, "INVALID_BODY", "Expected { issuer_url, name? }.");
  let issuer: string;
  try {
    issuer = normalizeIssuer(b.issuer_url);
  } catch (e) {
    throw new HttpError(422, "INVALID_ISSUER", (e as Error).message);
  }
  assertPublicHost(issuer);
  if (repo.getIssuerByUrl(issuer)) throw new HttpError(409, "ALREADY_MONITORED", "This issuer is already monitored.");
  if (repo.listIssuers().filter((i) => !i.simulated).length >= 250) throw new HttpError(409, "ISSUER_LIMIT", "Issuer limit reached.");
  const name = typeof b.name === "string" && b.name.trim() ? b.name.trim().slice(0, 80) : new URL(issuer).hostname;
  const row: IssuerRow = { slug: slugFor(issuer), issuer_url: issuer, name, description: "Live public endpoint (opt-in polling).", simulated: false, public: b.public !== false, created_at: nowIso() };
  if (repo.getIssuer(row.slug)) row.slug = row.slug.slice(0, 70) + "-" + Date.now().toString(36);
  repo.insertIssuer(row);
  await pollIssuer(repo, row.slug, fetchImpl);
  return row;
}

export async function pollIssuer(repo: Repository, slug: string, fetchImpl?: FetchLike): Promise<SnapshotBundle> {
  requireLive();
  const iss = repo.getIssuer(slug);
  if (!iss) throw new HttpError(404, "NOT_FOUND", "Unknown issuer.");
  if (iss.simulated) throw new HttpError(409, "SIMULATED_ISSUER", "Simulated issuers are fixtures and cannot be polled.");
  assertPublicHost(iss.issuer_url);
  const key = serverSigningKey(repo);
  const probe = await probeIssuer(iss.issuer_url, { fetch: fetchImpl });
  if (probe.source.jwks_uri) {
    try {
      assertPublicHost(probe.source.jwks_uri);
    } catch {
      probe.source.error = "jwks_uri points to a non-public host";
      probe.jwks = null;
    }
  }
  return repo.transaction(() => {
    const prev = repo.latestSnapshot(slug);
    const snap = buildSnapshot({ issuer: iss.issuer_url, observedAt: nowIso(), simulated: false, source: probe.source, discovery: probe.discovery, jwks: probe.jwks, prev }, key.privateKey);
    repo.insertSnapshot({ id: snap.snapshot_id, issuer_slug: slug, seq: snap.seq, observed_at: snap.observed_at, sha256: snapshotSha256(snap), prev_sha256: snap.prev_sha256, ok: snap.state !== null, key_count: snap.state?.keys.length ?? 0, key_id: snap.signer.key_id }, JSON.stringify(snap));
    repo.replaceEvents(slug, analyzeSnapshots(repo.allSnapshots(slug)));
    return snap;
  });
}

const g = globalThis as unknown as { __kvChain?: Map<string, ChainVerification> };

/** Full signature + hash-chain verification of an issuer's stored history, memoised by head hash. */
export async function verifyStoredChain(repo: Repository, slug: string): Promise<ChainVerification> {
  const head = repo.listSnapshots(slug, { limit: 1, desc: true })[0];
  const cacheKey = slug + "|" + (head?.sha256 ?? "");
  g.__kvChain ??= new Map();
  const hit = g.__kvChain.get(cacheKey);
  if (hit) return hit;
  const v = await verifyChain(repo.allSnapshots(slug));
  if (g.__kvChain.size > 500) g.__kvChain.clear();
  g.__kvChain.set(cacheKey, v);
  return v;
}
