#!/usr/bin/env bash
# Phase 5 experiment runner: benign + attack traffic against every configuration, repeated,
# with a database reset before each run so every run starts from the same seed data.
#
#   ./scripts/run-experiment.sh [REPEATS] [SETS] [CONFIGS]
# Defaults: 3 repeats, sets "base test" (Category A + evasion test set), configs "C0 C1 C2 C3 C4".
# Use "base tuning" while tuning the detector; use "base tuning test" for everything.
#
# All traffic stays inside the isolated lab network. Raw sqlmap output and logs go to results/ and logs/.
set -euo pipefail
export MSYS_NO_PATHCONV=1   # Git Bash on Windows: don't rewrite container paths
cd "$(dirname "$0")/.."

REPEATS="${1:-3}"
SETS="${2:-base test}"
CONFIGS="${3:-C0 C1 C2 C3 C4}"
DC="docker compose"
TOOLS() { $DC exec -T tools python "$@"; }

echo "== Phase 5 experiment: repeats=$REPEATS sets=[$SETS] configs=[$CONFIGS]"
echo "== started $(date -u +%FT%TZ)"

# Preflight: every target must answer /health.
for c in $CONFIGS; do
  case "$c" in
    C0) svc=app-vulnerable;;        C1) svc=app-vulnerable-detector;;
    C2) svc=waf;;                   C3) svc=app-secure;;
    C4) svc=app-secure-detector;;   *) echo "unknown config $c"; exit 1;;
  esac
  $DC ps --status running --services | grep -qx "$svc" || { echo "service $svc is not running - run 'docker compose up -d' first"; exit 1; }
done

./scripts/record-versions.sh >/dev/null || true

for r in $(seq 1 "$REPEATS"); do
  for c in $CONFIGS; do
    echo ""
    echo "--- repeat $r / config $c ---"
    ./scripts/reset-db.sh >/dev/null
    TOOLS tools/benign_traffic.py --config "$c" --repeat "$r"
    for set in $SETS; do
      TOOLS tools/attack_traffic.py --config "$c" --repeat "$r" --set "$set"
    done
  done
done

echo ""
echo "== collecting results"
TOOLS tools/collect_results.py
echo "== finished $(date -u +%FT%TZ)"
echo "Raw: logs/ and results/raw/   Consolidated: results/requests_all.csv, results/waf_all.csv, results/runs.csv"
