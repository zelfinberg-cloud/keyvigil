# @keyvigil/cli

Snapshot, watch, diff and verify OAuth 2.0 / OpenID Connect signing keys with a signed, hash-chained history. Part of [KeyVigil](https://github.com/zelfinberg-cloud/keyvigil).

```bash
keyvigil keygen --out .keyvigil/key.json
keyvigil watch https://your-tenant.okta.com/oauth2/default --once --dir .keyvigil --fail-on high
keyvigil verify .keyvigil/*
keyvigil mock --port 3390      # local mock OIDC provider with simulated rotations (offline demos)
```

Exit codes: 0 ok, 1 findings at or above ~--fail-on~ or invalid snapshot, 2 usage error, 3 network/config error. Apache-2.0.
