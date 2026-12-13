import { sha256Canonical } from "./crypto/hash.js";
import { keyFacts } from "./jwk.js";
import type { DiscoveryFacts, KeyFacts, TrustState } from "./types.js";

type Obj = Record<string, unknown>;
const s = (v: unknown): string | null => (typeof v === "string" && v.length > 0 ? v : null);
const arr = (v: unknown): string[] => (Array.isArray(v) ? [...new Set(v.filter((x): x is string => typeof x === "string"))].sort() : []);
const obj = (v: unknown): Obj => (v && typeof v === "object" && !Array.isArray(v) ? (v as Obj) : {});

export const ENDPOINT_FIELDS = ["jwks_uri", "authorization_endpoint", "token_endpoint", "userinfo_endpoint", "end_session_endpoint", "revocation_endpoint", "introspection_endpoint"] as const;

export function discoveryFacts(doc: unknown): DiscoveryFacts {
  const d = obj(doc);
  return {
    issuer: s(d.issuer),
    jwks_uri: s(d.jwks_uri),
    authorization_endpoint: s(d.authorization_endpoint),
    token_endpoint: s(d.token_endpoint),
    userinfo_endpoint: s(d.userinfo_endpoint),
    end_session_endpoint: s(d.end_session_endpoint),
    revocation_endpoint: s(d.revocation_endpoint),
    introspection_endpoint: s(d.introspection_endpoint),
    id_token_signing_alg_values_supported: arr(d.id_token_signing_alg_values_supported),
    token_endpoint_auth_methods_supported: arr(d.token_endpoint_auth_methods_supported),
    response_types_supported: arr(d.response_types_supported),
    grant_types_supported: arr(d.grant_types_supported),
    code_challenge_methods_supported: arr(d.code_challenge_methods_supported)
  };
}

/** Deterministic, comparable trust state from raw discovery + JWKS documents. Pure function. */
export function normalizeState(discovery: unknown, jwks: unknown): TrustState {
  const list = obj(jwks).keys;
  const rawKeys = Array.isArray(list) ? (list as unknown[]) : [];
  const keys: KeyFacts[] = [];
  let invalid = 0;
  const seen = new Set<string>();
  for (const k of rawKeys) {
    const f = keyFacts(k);
    if (!f) invalid++;
    else if (!seen.has(f.thumbprint + "|" + (f.kid ?? ""))) {
      seen.add(f.thumbprint + "|" + (f.kid ?? ""));
      keys.push(f);
    }
  }
  keys.sort((a, b) => (a.thumbprint < b.thumbprint ? -1 : a.thumbprint > b.thumbprint ? 1 : (a.kid ?? "").localeCompare(b.kid ?? "")));
  return { discovery: discoveryFacts(discovery), keys, invalid_keys: invalid, discovery_sha256: sha256Canonical(discovery ?? null), jwks_sha256: sha256Canonical(jwks ?? null) };
}
