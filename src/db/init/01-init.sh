#!/bin/bash
# Creates (or re-creates) the two identical lab databases and the least-privilege app user.
# Runs automatically on the first start of the db container, and again from scripts/reset-db.sh.
set -euo pipefail

: "${APP_DB_PASSWORD:?APP_DB_PASSWORD must be set}"
SQL_DIR="${LAB_SQL_DIR:-/lab-db}"

psql -v ON_ERROR_STOP=1 -U postgres -d postgres -v pw="$APP_DB_PASSWORD" <<'SQL'
SELECT format('CREATE ROLE shop_app LOGIN PASSWORD %L', :'pw')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'shop_app') \gexec
SELECT format('ALTER ROLE shop_app PASSWORD %L', :'pw') \gexec
SQL

for db in shop_vuln shop_secure; do
  echo "[lab-db] (re)creating database $db"
  psql -v ON_ERROR_STOP=1 -U postgres -d postgres -c "DROP DATABASE IF EXISTS $db WITH (FORCE);"
  psql -v ON_ERROR_STOP=1 -U postgres -d postgres -c "CREATE DATABASE $db OWNER postgres;"
  psql -v ON_ERROR_STOP=1 -U postgres -d "$db" -f "$SQL_DIR/schema.sql"
  psql -v ON_ERROR_STOP=1 -U postgres -d "$db" -f "$SQL_DIR/seed.sql"
  # Least privilege: the app can read and write shop data, but cannot create, drop or alter anything.
  psql -v ON_ERROR_STOP=1 -U postgres -d "$db" <<SQL
REVOKE ALL ON DATABASE $db FROM PUBLIC;
GRANT CONNECT ON DATABASE $db TO shop_app;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO shop_app;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO shop_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO shop_app;
SQL
done
echo "[lab-db] done"
