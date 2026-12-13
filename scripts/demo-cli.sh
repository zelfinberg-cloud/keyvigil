#!/usr/bin/env bash
# End-to-end CLI demo against the bundled mock OIDC provider: offline, deterministic, simulated data only.
set -euo pipefail
CLI="node packages/cli/dist/index.js"
PORT="${KEYVIGIL_MOCK_PORT:-3390}"
OUT="${TMPDIR:-/tmp}/keyvigil-demo"
ISS="http://127.0.0.1:$PORT/contoso/oauth2/default"
rm -rf "$OUT" && mkdir -p "$OUT"
$CLI mock --port "$PORT" --day 60 >"$OUT/mock.log" 2>&1 &
MOCK=$!
trap 'kill $MOCK 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do curl -fsS "http://127.0.0.1:$PORT/_sim" >/dev/null 2>&1 && break; sleep 0.1; done
step() { echo; echo "== $*"; }
step "keygen"; $CLI keygen --out "$OUT/key.json"
step "baseline (simulated day 60)"; $CLI watch "$ISS" --once --allow-http --dir "$OUT/history" --key "$OUT/key.json" || true
for day in 94 95 177 178; do
  curl -fsS -X POST "http://127.0.0.1:$PORT/_sim/day/$day" >/dev/null
  step "poll at simulated day $day"; $CLI watch "$ISS" --once --allow-http --dir "$OUT/history" --key "$OUT/key.json" || true
done
step "history"; $CLI history "$OUT"/history/* || true
step "verify chain"; $CLI verify "$OUT/history"
FIRST=$(find "$OUT/history" -name '*.json' | sort | head -n 1)
LAST=$(find "$OUT/history" -name '*.json' | sort | tail -n 1)
step "diff first -> last"; $CLI diff "$FIRST" "$LAST" || true
step "tamper test"
cp -r "$OUT/history" "$OUT/tampered"
T=$(find "$OUT/tampered" -name '*.json' | sort | sed -n 2p)
node -e 'const fs=require("fs");const p=process.argv[1];const s=JSON.parse(fs.readFileSync(p,"utf8"));s.raw.jwks.keys[0].kid="attacker";fs.writeFileSync(p,JSON.stringify(s,null,2))' "$T"
if $CLI verify "$OUT/tampered"; then echo "tampering NOT detected"; exit 1; else echo "tampering detected (expected)"; fi
