import type { JsonValue } from "./crypto/jcs.js";

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
export const SEVERITY_RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

export type EventType =
  | "baseline"
  | "key_added"
  | "key_removed"
  | "key_rotated"
  | "short_overlap"
  | "kid_reuse"
  | "alg_changed"
  | "kty_changed"
  | "weak_key"
  | "private_key_exposed"
  | "symmetric_key_published"
  | "no_signing_keys"
  | "single_signing_key"
  | "stale_key"
  | "issuer_changed"
  | "issuer_mismatch"
  | "endpoint_changed"
  | "algs_supported_changed"
  | "insecure_alg_advertised"
  | "fetch_failed"
  | "recovered";

export const EVENT_TYPES: EventType[] = ["baseline", "key_added", "key_removed", "key_rotated", "short_overlap", "kid_reuse", "alg_changed", "kty_changed", "weak_key", "private_key_exposed", "symmetric_key_published", "no_signing_keys", "single_signing_key", "stale_key", "issuer_changed", "issuer_mismatch", "endpoint_changed", "algs_supported_changed", "insecure_alg_advertised", "fetch_failed", "recovered"];

export interface KeyFacts {
  kid: string | null;
  /** RFC 7638 JWK SHA-256 thumbprint (base64url). Identifies key material independent of kid. */
  thumbprint: string;
  kty: string;
  alg: string | null;
  use: string | null;
  crv: string | null;
  /** RSA modulus bits, EC/OKP curve strength in bits, null when unknown. */
  bits: number | null;
  has_private: boolean;
  x5c_count: number;
}

export interface DiscoveryFacts {
  issuer: string | null;
  jwks_uri: string | null;
  authorization_endpoint: string | null;
  token_endpoint: string | null;
  userinfo_endpoint: string | null;
  end_session_endpoint: string | null;
  revocation_endpoint: string | null;
  introspection_endpoint: string | null;
  id_token_signing_alg_values_supported: string[];
  token_endpoint_auth_methods_supported: string[];
  response_types_supported: string[];
  grant_types_supported: string[];
  code_challenge_methods_supported: string[];
}

export interface TrustState {
  discovery: DiscoveryFacts;
  keys: KeyFacts[];
  invalid_keys: number;
  discovery_sha256: string;
  jwks_sha256: string;
}

export interface TrustEvent {
  type: EventType;
  severity: Severity;
  at: string;
  /** Sequence number of the snapshot that revealed the event. */
  seq: number;
  kid?: string | null;
  thumbprint?: string;
  title: string;
  detail: string;
  before?: JsonValue;
  after?: JsonValue;
}

export interface Policy {
  /** A retiring key should stay published at least this long after its successor first appeared. */
  minOverlapHours: number;
  /** A key older than this (since first observed) is flagged as stale. */
  maxKeyAgeDays: number;
  /** RSA moduli below this are weak. */
  minRsaBits: number;
}

export const DEFAULT_POLICY: Policy = { minOverlapHours: 48, maxKeyAgeDays: 180, minRsaBits: 2048 };

export type FetchLike = (url: string, init?: { signal?: AbortSignal; headers?: Record<string, string>; redirect?: "follow" | "error" | "manual" }) => Promise<{ status: number; ok: boolean; headers: { get(name: string): string | null }; text(): Promise<string> }>;
