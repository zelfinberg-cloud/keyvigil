import { parseStrictJson } from "@keyvigil/core";

type JsonValue = ReturnType<typeof parseStrictJson>;
import { createHash, randomUUID, timingSafeEqual } from "node:crypto";

export class HttpError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details: unknown;
  constructor(status: number, code: string, message: string, details?: unknown) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

const baseHeaders = { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" };

export function json(data: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return Response.json(data, { status, headers: { ...baseHeaders, ...headers } });
}

/** Consistent error envelope. Never exposes stack traces, SQL or secrets. */
export function errorResponse(e: unknown): Response {
  const requestId = randomUUID();
  if (e instanceof HttpError) {
    const body: Record<string, unknown> = { code: e.code, message: e.message, request_id: requestId };
    if (e.details !== undefined) body.details = e.details;
    return json({ error: body }, e.status);
  }
  console.error("[keyvigil] unhandled error", requestId, e instanceof Error ? e.message : "unknown");
  return json({ error: { code: "INTERNAL_ERROR", message: "An unexpected error occurred.", request_id: requestId } }, 500);
}

export function handler<A extends unknown[]>(fn: (...args: A) => Promise<Response>): (...args: A) => Promise<Response> {
  return async (...args: A) => {
    try {
      return await fn(...args);
    } catch (e) {
      return errorResponse(e);
    }
  };
}

/** Reads a JSON request body with strict limits: content type, size, depth, duplicate keys, UTF-8. */
export async function readJsonBody(req: Request, maxBytes = 2 * 1024 * 1024): Promise<JsonValue> {
  const type = req.headers.get("content-type") ?? "";
  if (!/^application\/json(\s*;\s*charset=utf-8)?$/i.test(type.trim())) {
    throw new HttpError(415, "UNSUPPORTED_MEDIA_TYPE", "Request body must be application/json.");
  }
  const declared = Number(req.headers.get("content-length") ?? "0");
  if (declared > maxBytes) throw new HttpError(413, "PAYLOAD_TOO_LARGE", "Request body exceeds " + maxBytes + " bytes.");
  const buf = new Uint8Array(await req.arrayBuffer());
  if (buf.length > maxBytes) throw new HttpError(413, "PAYLOAD_TOO_LARGE", "Request body exceeds " + maxBytes + " bytes.");
  try {
    return parseStrictJson(buf, { maxBytes, maxDepth: 32, maxArrayLength: 10_000, maxStringLength: 200_000 });
  } catch (e) {
    throw new HttpError(400, "MALFORMED_JSON", (e as Error).message);
  }
}

/** CSRF defence for cookie/session-authenticated state changes: require a same-origin request. */
export function requireSameOrigin(req: Request): void {
  const site = req.headers.get("sec-fetch-site");
  if (site && site !== "same-origin" && site !== "none") throw new HttpError(403, "CSRF_REJECTED", "Cross-site request rejected.");
  const origin = req.headers.get("origin");
  if (!origin) {
    if (!site) throw new HttpError(403, "CSRF_REJECTED", "Missing Origin header.");
    return;
  }
  const host = req.headers.get("x-forwarded-host") ?? req.headers.get("host");
  let originHost: string;
  try {
    originHost = new URL(origin).host;
  } catch {
    throw new HttpError(403, "CSRF_REJECTED", "Invalid Origin header.");
  }
  if (!host || originHost !== host) throw new HttpError(403, "CSRF_REJECTED", "Cross-origin request rejected.");
}

const buckets = new Map<string, { tokens: number; at: number }>();

/** In-memory token bucket rate limiter keyed by client address and route group. */
export function rateLimit(req: Request, group: string, perMinute: number): void {
  const ip = (req.headers.get("x-forwarded-for") ?? "").split(",")[0]?.trim() || req.headers.get("x-real-ip") || "local";
  const key = group + "|" + ip;
  const now = Date.now();
  const b = buckets.get(key) ?? { tokens: perMinute, at: now };
  b.tokens = Math.min(perMinute, b.tokens + ((now - b.at) / 60_000) * perMinute);
  b.at = now;
  if (b.tokens < 1) {
    buckets.set(key, b);
    throw new HttpError(429, "RATE_LIMITED", "Too many requests; slow down.");
  }
  b.tokens -= 1;
  buckets.set(key, b);
  if (buckets.size > 50_000) buckets.clear();
}

export function resetRateLimits(): void {
  buckets.clear();
}

/**
 * Guards state-changing admin routes. With KEYVIGIL_ADMIN_TOKEN set, a matching Bearer token is required;
 * otherwise only same-origin browser requests are accepted (single-tenant self-hosting).
 */
export function requireAdmin(req: Request): void {
  const token = process.env.KEYVIGIL_ADMIN_TOKEN ?? "";
  if (!token) return requireSameOrigin(req);
  const got = (req.headers.get("authorization") ?? "").replace(/^Bearer\s+/i, "");
  const a = createHash("sha256").update(got).digest();
  const b = createHash("sha256").update(token).digest();
  if (!got || !timingSafeEqual(a, b)) throw new HttpError(401, "UNAUTHORIZED", "A valid admin token is required.");
}
