#!/usr/bin/env bash
# Resets both databases to the seed state between experiment runs (Phase 5, procedure step 4).
set -euo pipefail
export MSYS_NO_PATHCONV=1   # Git Bash on Windows: don't rewrite container paths
cd "$(dirname "$0")/.."
docker compose exec -T -u postgres db bash /docker-entrypoint-initdb.d/01-init.sh
echo "databases reset at $(date -u +%FT%TZ)"
