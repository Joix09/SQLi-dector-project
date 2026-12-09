#!/usr/bin/env bash
# One-time preparation before the first "docker compose up". Run from the src/ directory.
set -euo pipefail
export MSYS_NO_PATHCONV=1   # Git Bash on Windows: don't rewrite container paths
cd "$(dirname "$0")/.."

[ -f .env ] || { cp .env.example .env; echo "created .env from .env.example"; }

# Log and result folders are written by containers running as non-root users.
mkdir -p logs/app logs/waf logs/db results
chmod 777 logs/app logs/waf logs/db results
echo "prepared logs/ and results/"
