import { FIXTURE_KEYS } from "./fixture-keys.js";
import { keyPairFromSeed, type Ed25519KeyPair } from "./crypto/ed25519.js";
import { sha256Bytes } from "./crypto/hash.js";
import { utf8Encode } from "./crypto/encoding.js";
import type { JsonValue } from "./crypto/jcs.js";
import { buildSnapshot, type SnapshotBundle } from "./snapshot.js";
import { discoveryUrlFor } from "./probe.js";

/**
 * Simulated identity providers with scripted key-lifecycle scenarios. Everything here is a fixture:
 * hosts use the reserved .example TLD and none of it describes a real provider.
 */
export const SIM_START = "2026-06-01T06:00:00.000Z";
export const SIM_DAYS = 196;

type FixtureName = keyof typeof FIXTURE_KEYS;
interface KeyPeriod { key: FixtureName; kid: string; alg: string; from: number; to?: number; algFrom?: { day: number; alg: string } }
interface DiscoveryPatch { from: number; patch: Record<string, JsonValue> }

export interface SimIssuerDef {
  slug: string;
  name: string;
  host: string;
  path: string;
  style: "okta" | "generic" | "azure";
  scenario: string;
  keys: KeyPeriod[];
  patches: DiscoveryPatch[];
  outages: { from: number; to: number }[];
}

export const SIM_ISSUERS: SimIssuerDef[] = [
  {
    slug: "northwind", name: "Northwind Identity", host: "id.northwind-sim.example", path: "", style: "generic",
    scenario: "Textbook RS256 rotation: two keys always published, each successor pre-published 14 days before the old key retires.",
    keys: [
      { key: "rsa2048_1", kid: "nw-2026-05", alg: "RS256", from: 0, to: 74 },
      { key: "rsa2048_2", kid: "nw-2026-07", alg: "RS256", from: 0, to: 134 },
      { key: "rsa2048_3", kid: "nw-2026-09", alg: "RS256", from: 60 },
      { key: "rsa2048_4", kid: "nw-2026-11", alg: "RS256", from: 120 }
    ],
    patches: [], outages: []
  },
  {
    slug: "contoso", name: "Contoso Workforce", host: "contoso-sim.example", path: "/oauth2/default", style: "okta",
    scenario: "Tenant authorization server with a single signing key: a 1-day overlap rotation, then a hard cut-over.",
    keys: [
      { key: "rsa2048_5", kid: "ct-a1", alg: "RS256", from: 0, to: 95 },
      { key: "rsa2048_6", kid: "ct-b2", alg: "RS256", from: 94, to: 178 },
      { key: "rsa2048_7", kid: "ct-c3", alg: "RS256", from: 178 }
    ],
    patches: [], outages: []
  },
  {
    slug: "fabrikam", name: "Fabrikam Cloud", host: "auth.fabrikam-sim.example", path: "", style: "generic",
    scenario: "A legacy 1024-bit key appears for 17 days, a long-lived key turns stale, then a kid is reused for new key material.",
    keys: [
      { key: "rsa2048_8", kid: "fb-2026a", alg: "RS256", from: 0 },
      { key: "rsa2048_9", kid: "fb-2026b", alg: "RS256", from: 0, to: 182 },
      { key: "rsa1024_1", kid: "fb-legacy", alg: "RS256", from: 123, to: 140 },
      { key: "rsa2048_10", kid: "fb-2026b", alg: "RS256", from: 182 }
    ],
    patches: [], outages: []
  },
  {
    slug: "tailspin", name: "Tailspin SSO", host: "sso.tailspin-sim.example", path: "", style: "azure",
    scenario: "Mixed EC + RSA: HS256 advertised, an alg switch to PS256, then the jwks_uri moves.",
    keys: [
      { key: "p256_1", kid: "ts-ec-1", alg: "ES256", from: 0 },
      { key: "rsa3072_1", kid: "ts-rsa-1", alg: "RS256", from: 0, algFrom: { day: 150, alg: "PS256" } }
    ],
    patches: [
      { from: 100, patch: { id_token_signing_alg_values_supported: ["ES256", "HS256", "RS256"] } },
      { from: 150, patch: { id_token_signing_alg_values_supported: ["ES256", "HS256", "PS256"] } },
      { from: 171, patch: { jwks_uri: "/discovery/v2.0/keys" } }
    ],
    outages: []
  },
  {
    slug: "adatum", name: "Adatum Accounts", host: "accounts.adatum-sim.example", path: "", style: "generic",
    scenario: "One EdDSA key never rotated (stale after 180 days) and a two-day discovery outage.",
    keys: [{ key: "ed25519_1", kid: "ad-ed-1", alg: "EdDSA", from: 0 }],
    patches: [], outages: [{ from: 186, to: 188 }]
  },
  {
    slug: "woodgrove", name: "Woodgrove Bank Login", host: "login.woodgrove-sim.example", path: "", style: "generic",
    scenario: "Healthy ES256 rotations until the issuer value silently gains a trailing slash.",
    keys: [
      { key: "p256_2", kid: "wg-1", alg: "ES256", from: 0, to: 110 },
      { key: "p256_3", kid: "wg-2", alg: "ES256", from: 90 },
      { key: "p256_4", kid: "wg-3", alg: "ES256", from: 170 }
    ],
    patches: [{ from: 189, patch: { issuer: "{issuer}/" } }],
    outages: []
  }
];

export function simIssuer(slug: string): SimIssuerDef | undefined {
  return SIM_ISSUERS.find((s) => s.slug === slug);
}

export function simIssuerUrl(def: SimIssuerDef, base?: string): string {
  return (base ? base.replace(/\/$/, "") + "/" + def.slug : "https://" + def.host) + def.path;
}

export function simDayAt(day: number): string {
  return new Date(Date.parse(SIM_START) + day * 86_400_000).toISOString();
}

function endpoints(def: SimIssuerDef, iss: string): Record<string, string> {
  if (def.style === "okta") return { authorization_endpoint: iss + "/v1/authorize", token_endpoint: iss + "/v1/token", userinfo_endpoint: iss + "/v1/userinfo", jwks_uri: iss + "/v1/keys", end_session_endpoint: iss + "/v1/logout", revocation_endpoint: iss + "/v1/revoke", introspection_endpoint: iss + "/v1/introspect" };
  if (def.style === "azure") return { authorization_endpoint: iss + "/oauth2/v2.0/authorize", token_endpoint: iss + "/oauth2/v2.0/token", userinfo_endpoint: iss + "/oidc/userinfo", jwks_uri: iss + "/discovery/keys", end_session_endpoint: iss + "/oauth2/v2.0/logout" };
  return { authorization_endpoint: iss + "/authorize", token_endpoint: iss + "/oauth/token", userinfo_endpoint: iss + "/userinfo", jwks_uri: iss + "/.well-known/jwks.json", end_session_endpoint: iss + "/logout", revocation_endpoint: iss + "/oauth/revoke" };
}

/** Raw discovery + JWKS documents the simulated issuer serves on a given day, or an error during outages. */
export function simulateDocs(def: SimIssuerDef, day: number, issuerUrl = simIssuerUrl(def)): { discovery: JsonValue; jwks: JsonValue } | { error: string; status: number } {
  if (def.outages.some((o) => day >= o.from && day < o.to)) return { error: "HTTP 503 from " + discoveryUrlFor(issuerUrl), status: 503 };
  const keys = def.keys.filter((k) => day >= k.from && (k.to === undefined || day < k.to)).map((k) => {
    const alg = k.algFrom && day >= k.algFrom.day ? k.algFrom.alg : k.alg;
    return { ...(FIXTURE_KEYS[k.key] as Record<string, string>), kid: k.kid, use: "sig", alg };
  });
  const algs = [...new Set(keys.map((k) => k.alg))].sort();
  const doc: Record<string, JsonValue> = {
    issuer: issuerUrl,
    ...endpoints(def, issuerUrl),
    response_types_supported: ["code", "id_token", "code id_token"],
    response_modes_supported: ["query", "fragment", "form_post"],
    grant_types_supported: ["authorization_code", "refresh_token", "client_credentials"],
    subject_types_supported: ["public"],
    id_token_signing_alg_values_supported: algs,
    scopes_supported: ["openid", "profile", "email", "offline_access"],
    token_endpoint_auth_methods_supported: ["client_secret_basic", "private_key_jwt"],
    claims_supported: ["iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "email", "name"],
    code_challenge_methods_supported: ["S256"]
  };
  for (const p of def.patches) {
    if (day < p.from) continue;
    for (const [k, v] of Object.entries(p.patch)) {
      doc[k] = typeof v === "string" ? (v.startsWith("/") ? issuerUrl + v : v.replace("{issuer}", issuerUrl)) : v;
    }
  }
  return { discovery: doc, jwks: { keys } };
}

/** The public, intentionally non-secret Ed25519 key used to sign simulated demo snapshots. Never trust it for real data. */
export function demoSigningKey(): Ed25519KeyPair {
  return keyPairFromSeed(sha256Bytes(utf8Encode("keyvigil demo signing key - public fixture, never trust")));
}

/** Signed, hash-chained daily snapshot history for one simulated issuer. */
export function generateSimHistory(def: SimIssuerDef, privateKey: string, opts: { days?: number; base?: string } = {}): SnapshotBundle[] {
  const issuer = simIssuerUrl(def, opts.base);
  const out: SnapshotBundle[] = [];
  let prev: SnapshotBundle | null = null;
  for (let day = 0; day < (opts.days ?? SIM_DAYS); day++) {
    const docs = simulateDocs(def, day, issuer);
    const ok = !("error" in docs);
    const discUrl = discoveryUrlFor(issuer);
    const jwksUri = ok && docs.discovery && typeof docs.discovery === "object" && !Array.isArray(docs.discovery) ? String(docs.discovery.jwks_uri) : null;
    const snap: SnapshotBundle = buildSnapshot({
      issuer,
      observedAt: simDayAt(day),
      simulated: true,
      source: { discovery_url: discUrl, jwks_uri: jwksUri, discovery_status: ok ? 200 : docs.status, jwks_status: ok ? 200 : null, error: ok ? null : docs.error },
      discovery: ok ? docs.discovery : null,
      jwks: ok ? docs.jwks : null,
      prev
    }, privateKey);
    out.push(snap);
    prev = snap;
  }
  return out;
}
