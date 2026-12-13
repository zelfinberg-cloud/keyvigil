<p align="center"><img src="apps/web/public/icon.svg" width="72" alt="KeyVigil logo"></p>

<h1 align="center">KeyVigil</h1>

<p align="center"><b>Know the moment your identity provider's signing keys change.</b><br>
An Identity Trust State Observatory for OAuth 2.0 / OpenID Connect: it archives discovery documents and JWKS, flags risky key rotations before they break token validation, and keeps a signed, hash-chained history you can verify offline.</p>

<p align="center">
<a href="https://github.com/zelfinberg-cloud/keyvigil/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/zelfinberg-cloud/keyvigil/actions/workflows/ci.yml/badge.svg"></a>
<a href="https://github.com/zelfinberg-cloud/keyvigil/actions/workflows/security.yml"><img alt="Security" src="https://github.com/zelfinberg-cloud/keyvigil/actions/workflows/security.yml/badge.svg"></a>
<a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue.svg"></a>
<img alt="Node >= 22.12" src="https://img.shields.io/badge/node-%3E%3D22.12-339933.svg">
<img alt="pnpm audit: 0 vulnerabilities" src="https://img.shields.io/badge/pnpm%20audit-0%20vulnerabilities-success.svg">
</p>

![KeyVigil dashboard](artifacts/dashboard.png)

> **All data in the demo is simulated.** The six issuers on `*-sim.example` are fictional identity providers with scripted key rotations, signed by a public demo key. Nothing in this repository is a measurement of any real provider.

https://github.com/zelfinberg-cloud/keyvigil/releases/download/v0.1.0/keyvigil-demo.mp4

## Why

Identity providers rotate signing keys on their own schedule. When a successor key appears in the same poll that removes the old one, when a `kid` is reused for different key material, or when the `issuer` string quietly changes, the first symptom is usually a wave of 401s in production, and nobody has a record of what the JWKS looked like yesterday.

KeyVigil watches the **public** endpoints you already depend on and answers three questions:

1. **What changed?** Keys added, rotated or removed; `alg`/`kty` changes; issuer and endpoint changes.
2. **Is it risky?** Overlap windows shorter than policy, hard cut-overs, `kid` reuse, weak (RSA < 2048) or stale keys, symmetric or private key material in a JWKS, insecure algorithms advertised.
3. **Can you prove it?** Every observation is a signed, canonical snapshot linked into a hash chain, so the history is tamper-evident and verifiable without trusting the server.

## Quickstart

```bash
git clone https://github.com/zelfinberg-cloud/keyvigil && cd keyvigil
pnpm install && pnpm build

# Offline demo: mock OIDC provider + watch across simulated days + verify + tamper test
pnpm demo:cli

# Web app with the simulated archive on http://localhost:3300
pnpm start
```

Watch a real issuer with the CLI (Node >= 22.12):

```bash
node packages/cli/dist/index.js keygen --out .keyvigil/key.json
node packages/cli/dist/index.js watch https://your-tenant.okta.com/oauth2/default --once --dir .keyvigil --fail-on high
node packages/cli/dist/index.js verify .keyvigil/*
```

Once published, the same commands run via `npx @keyvigil/cli` (the packages are npm-ready at 0.1.0 but **not yet published**).

### GitHub Action

```yaml
- uses: actions/cache@v4
  with: { path: .keyvigil, key: keyvigil-${{ github.run_id }}, restore-keys: keyvigil- }
- uses: zelfinberg-cloud/keyvigil/packages/action@v0.1.0
  with:
    issuers: |
      https://login.microsoftonline.com/<tenant>/v2.0
      https://your-tenant.okta.com/oauth2/default
    signing-key: ${{ secrets.KEYVIGIL_SIGNING_KEY }}
    fail-on: high
```

Run it on a schedule (for example hourly) and the job fails when a new risky event appears. Outputs: `findings`, `worst-severity`, `events-json`.

## How it works

```
discovery (.well-known/openid-configuration) ─┐
jwks_uri ─────────────────────────────────────┴─▶ normalize ─▶ trust state ─▶ analyze vs. previous ─▶ events ─▶ alert rules
                                                     │                                                         (signed webhooks)
                                                     └─▶ snapshot = raw docs + state + prev_sha256 ─▶ JCS ─▶ SHA-256 ─▶ Ed25519
```

- **Key identity** is the RFC 7638 JWK thumbprint, so a reused `kid` with new material is detected.
- **Snapshots** (`keyvigil.snapshot.v1`) contain the raw discovery document and JWKS, the derived trust state, `seq` and `prev_sha256`. The signature covers `"keyvigil.snapshot.v1\n" + JCS(snapshot without signature)` (RFC 8785). The signer key id is `kv1_` + 16 hex of SHA-256(public key).
- **Verification** checks the format, signature, signer id, that the trust state really derives from the raw documents, and every hash link. Use the CLI (`keyvigil verify`), the web `/verify` page, or `POST /api/verify`.
- **Default policy:** minimum overlap 48 h, maximum key age 180 days, minimum RSA size 2048 bits. All are configurable.
- **Health grade** (A–F) uses the events in the trailing 30 days; fetch failures are shown but do not count against key hygiene.
- **Alerts** emit `keyvigil.alert.v1` JSON with `KeyVigil-Signature: t=<unix>,v1=<hex HMAC-SHA256(secret, "t.body")>`. The web demo only previews payloads; it never delivers them.

## Web app

| | |
|---|---|
| ![Landing](artifacts/landing.png) | ![Issuer timeline](artifacts/issuer.png) |
| ![Diff viewer](artifacts/diff.png) | ![Alert rules](artifacts/alerts.png) |
| ![Verify](artifacts/verify.png) | ![Public archive](artifacts/archive.png) |

- Dashboard with fleet health, per-issuer key lifecycle chart and timeline, snapshot diff viewer, alert rules with signed payload previews, public archive pages, an offline verifier, settings and billing.
- Self-hosted on SQLite (`node:sqlite`) behind a repository interface. CSP with nonces, same-origin CSRF checks, strict JSON parsing and rate limiting.
- **Live polling is opt-in** (`KEYVIGIL_LIVE_POLLING=true`). Only public `https` hosts are accepted; add `KEYVIGIL_ADMIN_TOKEN` to require a bearer token for adding and polling issuers.
- **Billing** uses Paddle and returns `503 BILLING_NOT_CONFIGURED` until `PADDLE_API_KEY`, `PADDLE_WEBHOOK_SECRET` and the price ids are set.
- **Revocation Reality** (`/revocation`) is a preview: a CRL publication-lag function and a roadmap.

| Variable | Purpose |
|---|---|
| `DATABASE_URL` | `file:./.data/keyvigil.db` by default |
| `KEYVIGIL_DEMO` | Seed the simulated archive (default `true`) |
| `KEYVIGIL_LIVE_POLLING` | Allow adding and polling real issuers |
| `KEYVIGIL_ADMIN_TOKEN` | Bearer token for live-polling endpoints |
| `KEYVIGIL_SIGNING_KEY` | Base64url Ed25519 private key for live snapshots (otherwise generated and stored) |
| `PADDLE_API_KEY`, `PADDLE_WEBHOOK_SECRET`, `PADDLE_PRICE_STARTER/TEAM/SCALE` | Billing |

## Repository layout

| Path | What |
|---|---|
| `packages/core` | Normalization, analysis, snapshots, verification, alerts, simulation (`@keyvigil/core`) |
| `packages/cli` | `keyvigil` CLI and mock OIDC provider (`@keyvigil/cli`) |
| `packages/action` | GitHub Action (bundled `dist/index.js`) |
| `apps/web` | Next.js web app |
| `artifacts` | Retina screenshots (2880×1800) |

## Development

```bash
pnpm test        # core, CLI, action and web API tests (vitest)
pnpm test:e2e    # Playwright against a production build on :3301
pnpm audit       # 0 known vulnerabilities at release
```

## Limitations

- Polling is periodic, so an overlap shorter than your polling interval looks like a hard cut-over; poll at least as often as your shortest acceptable overlap. In the CLI demo the mock clock jumps between simulated days while observation timestamps are real, so overlaps show as minutes.
- No built-in scheduler: run the CLI from cron, the GitHub Action on a schedule, or call `POST /api/v1/issuers/:slug/poll`.
- The SSRF guard rejects private, loopback and link-local literal hosts and `localhost`/`.internal` names, but does not pin DNS resolution (DNS rebinding is not covered). Run live polling with egress controls.
- The web app is single-tenant. Webhook delivery is not implemented in the web app (payload previews only); the CLI can POST signed webhooks.
- Revocation Reality is a stub with a roadmap.
- A signed history proves what this observer saw and when it says it saw it; it does not prove the provider served the same document to everyone.

## License

Apache-2.0 © Zelfinberg Studios
