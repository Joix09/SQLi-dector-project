#!/usr/bin/env bash
# Records the exact versions of every lab component in the lab notebook.
# Run after "docker compose up -d" whenever an image is rebuilt or pulled.
set -uo pipefail
export MSYS_NO_PATHCONV=1   # Git Bash on Windows: don't rewrite container paths
cd "$(dirname "$0")/.."
OUT=../doc/lab-notebook/versions.md
mkdir -p "$(dirname "$OUT")"

dc() { docker compose exec -T "$@" 2>/dev/null | tr -d '\r'; }
digest() { docker image inspect --format '{{if .RepoDigests}}{{index .RepoDigests 0}}{{else}}{{.Id}}{{end}}' "$1" 2>/dev/null; }

POSTGRES_IMG=$(docker compose config --images | grep postgres | head -1)
CRS_IMG=$(docker compose config --images | grep -i modsecurity | head -1)
BOOT=$(grep -A2 '<artifactId>spring-boot-starter-parent</artifactId>' target-app/pom.xml | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)

{
  echo "# Lab component versions"
  echo
  echo "Recorded: $(date -u +%FT%TZ) on $(uname -srm)"
  echo
  echo "| Component | Version |"
  echo "|---|---|"
  echo "| Docker Engine | $(docker version --format '{{.Server.Version}}' 2>/dev/null) |"
  echo "| Docker Compose | $(docker compose version --short 2>/dev/null) |"
  echo "| Java (app container) | $(dc app-vulnerable sh -c 'java -version 2>&1' | grep -m1 -i 'version') |"
  echo "| Spring Boot | $BOOT |"
  echo "| PostgreSQL | $(dc db postgres --version) |"
  echo "| PostgreSQL image | $(digest "$POSTGRES_IMG") |"
  echo "| sqlmap | $(dc tools sqlmap --version) |"
  echo "| Python (tools) | $(dc tools python --version) |"
  echo "| OWASP CRS | $(dc waf sh -c 'grep -rhoE "OWASP_CRS/[0-9.]+" /opt/owasp-crs/rules 2>/dev/null | head -1') |"
  echo "| ModSecurity/CRS image | $(digest "$CRS_IMG") |"
  echo "| CRS paranoia level / engine | $(grep -E '^CRS_PARANOIA' .env | cut -d= -f2) / $(grep -E '^MODSEC_RULE_ENGINE' .env | cut -d= -f2) |"
  echo "| Lab git commit | $(git rev-parse --short HEAD 2>/dev/null) |"
} > "$OUT"
cat "$OUT"
