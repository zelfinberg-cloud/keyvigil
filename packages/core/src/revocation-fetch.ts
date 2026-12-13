/** Minimal fetch shape used for CRL / OCSP bytes (global fetch satisfies it). */
export type BytesFetch = (url: string, init?: { signal?: AbortSignal; headers?: Record<string, string>; redirect?: "follow" | "error" | "manual" }) => Promise<{ ok: boolean; status: number; arrayBuffer(): Promise<ArrayBuffer> }>;

const PRIVATE_V4 = [/^10\./, /^127\./, /^0\./, /^169\.254\./, /^192\.168\./, /^172\.(1[6-9]|2\d|3[01])\./, /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./];

/** Live fetching is opt-in: only KEYVIGIL_LIVE_POLLING=true enables it. */
export function livePollingEnabled(env: Record<string, string | undefined>): boolean {
  return env.KEYVIGIL_LIVE_POLLING === "true";
}

/** Accepts only https URLs on publicly routable literal hosts (no credentials). Does not pin DNS (see README limitations). */
export function assertPublicHttpsUrl(url: string): URL {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    throw new Error("Not an absolute URL: " + url);
  }
  if (u.protocol !== "https:") throw new Error("Live fetching requires an https URL: " + url);
  if (u.username || u.password) throw new Error("URL must not contain credentials.");
  const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  const bad = host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal") || host.endsWith(".home.arpa") || PRIVATE_V4.some((r) => r.test(host)) || host === "::1" || host === "::" || /^f[cd][0-9a-f]{2}:/.test(host) || /^fe[89ab][0-9a-f]:/.test(host) || host.startsWith("::ffff:") || !host.includes(".") && !host.includes(":");
  if (bad) throw new Error("Host must be publicly routable: " + host);
  return u;
}

/** Fetches a CRL or OCSP response as bytes with a size cap. Caller must have checked livePollingEnabled. */
export async function fetchDer(url: string, opts: { fetch?: BytesFetch; timeoutMs?: number; maxBytes?: number } = {}): Promise<Uint8Array> {
  const u = assertPublicHttpsUrl(url);
  const f = opts.fetch ?? (globalThis.fetch as unknown as BytesFetch);
  const res = await f(u.toString(), { signal: AbortSignal.timeout(opts.timeoutMs ?? 15_000), headers: { accept: "application/pkix-crl, application/ocsp-response, */*", "user-agent": "keyvigil/0.2 (+https://github.com/zelfinberg-cloud/keyvigil)" }, redirect: "error" });
  if (!res.ok) throw new Error("HTTP " + res.status + " from " + u.toString());
  const buf = new Uint8Array(await res.arrayBuffer());
  const max = opts.maxBytes ?? 20_000_000;
  if (buf.length > max) throw new Error("Response exceeds " + max + " bytes.");
  return buf;
}
