#!/usr/bin/env bash
# Checks that the lab works: every target answers and the two builds behave as designed.
set -euo pipefail
export MSYS_NO_PATHCONV=1   # Git Bash on Windows: don't rewrite container paths
cd "$(dirname "$0")/.."
docker compose exec -T tools python tools/smoke_test.py
