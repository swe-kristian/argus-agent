#!/usr/bin/env bash
# Demo of every CLI command against the simulator. Safe to run anywhere:
# no privileges and no kernel support are required.
set -euo pipefail

cd "$(dirname "$0")/.."
BIN=${BIN:-bin/argus}
if [ ! -x "$BIN" ]; then
  echo "building $BIN"
  go build -o "$BIN" ./cmd/argus
fi

OUT=${OUT:-demo-out}
mkdir -p "$OUT"

echo "== argus top (simulator, 3s) =="
"$BIN" top --source sim --duration 3s --top 5 | tee "$OUT/top.txt"

echo
echo "== argus flows (simulator, 3s) =="
"$BIN" flows --source sim --duration 3s | tee "$OUT/flows.txt"

echo
echo "== argus flame (runtime sampling, 2s) =="
"$BIN" flame --duration 2s --interval 5ms --out "$OUT/flame.svg"

echo
echo "== argus anomalies (simulator, 20s, cooldown 1s) =="
"$BIN" anomalies --source sim --duration 20s --interval 1s --json \
  | tee "$OUT/anomalies.jsonl" | head -20 || true

echo
echo "Demo artefacts in $OUT"
ls -l "$OUT"
