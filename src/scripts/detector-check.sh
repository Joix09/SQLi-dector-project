#!/usr/bin/env bash
# Functional check of the signature-based detector on C1 and C4 (Phase 4).
set -euo pipefail
export MSYS_NO_PATHCONV=1   # Git Bash on Windows: don't rewrite container paths
cd "$(dirname "$0")/.."
docker compose exec -T tools python tools/detector_check.py
