# Changelog

## 0.2.0 - Revocation Reality

### Added
- **Revocation Reality** is a real feature (was a stub): CRL parsing (`thisUpdate`, `nextUpdate`, CRL number, issuer, revoked serials + dates + reasons) and OCSP response parsing, with a small dependency-free, bounds-checked DER reader (`parseCrl`, `parseOcspResponse`).
- Node-only CRL signature verification against an issuer certificate (`@keyvigil/core/x509`, `verifyCrlSignature`; RSA and ECDSA with SHA-256/384/512).
- Metrics: observed and stated publication lag per revoked serial (with median/p95/max, baseline serials excluded), stale CRL observations, overdue CRL refreshes, CRL regressions and OCSP freshness (`reportCa`, `computeMetrics`).
- Signed revocation history `keyvigil.revocation.v1`: same Ed25519 / RFC 8785 signing and `prev_sha256` hash chain as OIDC snapshots; raw DER is embedded and re-derived on verification (`buildRevocationSnapshot`, `verifyRevocationSnapshot`, `verifyRevocationChain`).
- CLI: `keyvigil revocation snapshot` and `keyvigil revocation report` (`--fail-on-stale`, `--json`, `--trust`).
- Web: **Revocation** page with a per-CA lag chart, metrics table, per-serial table and chain status for three simulated, fictional CAs; added to the navigation; retina screenshot `artifacts/revocation.png`.
- Opt-in live fetching for CRL/OCSP URLs: requires `KEYVIGIL_LIVE_POLLING=true` and public https hosts only (`assertPublicHttpsUrl`, `fetchDer`).
- Deterministic offline fixtures: openssl-generated CRLs and OCSP responses for three fictional CAs, plus `scripts/gen-revocation-fixtures.mjs`.

### Changed
- All packages bumped to 0.2.0; the probe version recorded in new OIDC snapshots is now 0.2.0.
- The sidebar entry is "Revocation" (was "Revocation (preview)"). `REVOCATION_ROADMAP` was removed.
- `signingInputFor(schema, body)` is exported from `@keyvigil/core` so every signed artifact shares one signing-input routine.

### Not included
- Live OCSP querying, OCSP signature verification, delta/indirect CRLs, CCADB discovery, alerts for overdue CRLs.

## 0.1.0
- Initial release: OIDC discovery + JWKS observatory, signed hash-chained snapshots, CLI, GitHub Action, web app.
