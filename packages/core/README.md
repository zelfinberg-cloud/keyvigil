# @keyvigil/core

OpenID Connect discovery + JWKS normalization, key-lifecycle analysis and Ed25519-signed, RFC 8785-canonical, hash-chained trust-state snapshots. Part of [KeyVigil](https://github.com/zelfinberg-cloud/keyvigil).

```ts
import { probeIssuer, buildSnapshot, verifyChain, generateKeyPair } from "@keyvigil/core";

const key = generateKeyPair();
const issuer = "https://your-tenant.okta.com/oauth2/default";
const probe = await probeIssuer(issuer);
const snap = buildSnapshot({ issuer, observedAt: new Date().toISOString(), simulated: false, ...probe, prev: null }, key.privateKey);
console.log((await verifyChain([snap])).valid);
```

Detects keys added, rotated and removed; short overlap windows and hard cut-overs; kid reuse (RFC 7638 thumbprints); weak and stale keys; alg/kty changes; symmetric or private key material; issuer and endpoint changes. Apache-2.0.
