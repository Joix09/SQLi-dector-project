#!/usr/bin/env bash
# Re-run only the consolidation step (e.g. after copying logs off another machine).
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/.."
docker compose exec -T tools python tools/collect_results.py
