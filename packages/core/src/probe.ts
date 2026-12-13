import { parseStrictJson, type JsonValue } from "./crypto/jcs.js";
import type { FetchLike } from "./types.js";
import type { SnapshotSource } from "./snapshot.js";

export interface ProbeOptions {
  fetch?: FetchLike;
  timeoutMs?: number;
  maxBytes?: number;
  /** Permit http:// issuers (local mock servers and tests only). */
  allowHttp?: boolean;
}

export interface ProbeOutcome {
  source: SnapshotSource;
  discovery: JsonValue | null;
  jwks: JsonValue | null;
}

/** Validates an issuer identifier: absolute https URL (http only when allowed), no credentials, query or fragment. */
export function normalizeIssuer(input: string, allowHttp = false): string {
  let u: URL;
  try {
    u = new URL(input.trim());
  } catch {
    throw new Error("Issuer must be an absolute URL: " + input);
  }
  if (u.protocol !== "https:" && !(allowHttp && u.protocol === "http:")) throw new Error("Issuer must use https" + (allowHttp ? " or http" : "") + ": " + input);
  if (u.username || u.password) throw new Error("Issuer URL must not contain credentials.");
  if (u.search || u.hash) throw new Error("Issuer URL must not contain a query or fragment.");
  return u.toString().replace(/\/$/, "");
}

export function discoveryUrlFor(issuer: string): string {
  return issuer.replace(/\/$/, "") + "/.well-known/openid-configuration";
}

async function getJson(url: string, o: Required<Pick<ProbeOptions, "timeoutMs" | "maxBytes">> & { fetch: FetchLike }): Promise<{ status: number; body: JsonValue }> {
  const res = await o.fetch(url, { signal: AbortSignal.timeout(o.timeoutMs), headers: { accept: "application/json, application/jwk-set+json", "user-agent": "keyvigil/0.1 (+https://github.com/zelfinberg-cloud/keyvigil)" }, redirect: "follow" });
  const text = await res.text();
  if (!res.ok) throw Object.assign(new Error("HTTP " + res.status + " from " + url), { status: res.status });
  if (text.length > o.maxBytes) throw Object.assign(new Error("Response from " + url + " exceeds " + o.maxBytes + " bytes"), { status: res.status });
  try {
    return { status: res.status, body: parseStrictJson(text, { maxBytes: o.maxBytes, maxDepth: 32, maxArrayLength: 2000, maxStringLength: 100_000 }) };
  } catch (e) {
    throw Object.assign(new Error("Invalid JSON from " + url + ": " + (e as Error).message), { status: res.status });
  }
}

/** Fetches the discovery document and the JWKS it points to. Network and parse errors are captured, never thrown. */
export async function probeIssuer(issuerInput: string, options: ProbeOptions = {}): Promise<ProbeOutcome> {
  const issuer = normalizeIssuer(issuerInput, options.allowHttp);
  const o = { fetch: options.fetch ?? (globalThis.fetch as unknown as FetchLike), timeoutMs: options.timeoutMs ?? 10_000, maxBytes: options.maxBytes ?? 1_000_000 };
  const source: SnapshotSource = { discovery_url: discoveryUrlFor(issuer), jwks_uri: null, discovery_status: null, jwks_status: null, error: null };
  let discovery: JsonValue | null = null;
  try {
    const d = await getJson(source.discovery_url, o);
    source.discovery_status = d.status;
    discovery = d.body;
  } catch (e) {
    source.discovery_status = (e as { status?: number }).status ?? null;
    source.error = "discovery: " + (e as Error).message;
    return { source, discovery: null, jwks: null };
  }
  const jwksUri = discovery && typeof discovery === "object" && !Array.isArray(discovery) && typeof discovery.jwks_uri === "string" ? discovery.jwks_uri : null;
  if (!jwksUri) {
    source.error = "discovery: jwks_uri missing";
    return { source, discovery, jwks: null };
  }
  try {
    normalizeIssuer(jwksUri.split("?")[0]!, options.allowHttp);
  } catch {
    source.error = "jwks_uri is not an allowed https URL: " + jwksUri;
    return { source, discovery, jwks: null };
  }
  source.jwks_uri = jwksUri;
  try {
    const j = await getJson(jwksUri, o);
    source.jwks_status = j.status;
    return { source, discovery, jwks: j.body };
  } catch (e) {
    source.jwks_status = (e as { status?: number }).status ?? null;
    source.error = "jwks: " + (e as Error).message;
    return { source, discovery, jwks: null };
  }
}
