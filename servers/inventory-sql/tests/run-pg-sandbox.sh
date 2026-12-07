#!/usr/bin/env bash
# Run the PostgreSQL integration test in a throw-away container that has PostgreSQL 16 and Node >= 22.18.
# The repository (with node_modules) is mounted read-only at /src and copied to /work; nothing leaves the container.
#   docker run --rm --network none -v "$PWD":/src:ro <image> bash /src/servers/inventory-sql/tests/run-pg-sandbox.sh
set -euo pipefail
PGBIN="${PGBIN:-/usr/lib/postgresql/16/bin}"
rm -rf /work && mkdir -p /work && cp -a /src/. /work/
DATA=/var/tmp/ops-mcp-pg
rm -rf "$DATA" && mkdir -p "$DATA" && chown postgres "$DATA"
su postgres -c "$PGBIN/initdb -D $DATA -A trust -U postgres >/dev/null"
su postgres -c "$PGBIN/pg_ctl -D $DATA -o '-c listen_addresses=127.0.0.1 -c port=5432' -l $DATA/log -w start >/dev/null"
trap 'su postgres -c "$PGBIN/pg_ctl -D $DATA -m fast stop" >/dev/null 2>&1 || true' EXIT
cd /work
echo "node $(node -v); $($PGBIN/postgres --version)"
PGTEST_HOST=127.0.0.1 PGTEST_ADMIN_USER=postgres node --test servers/inventory-sql/tests/pg.test.ts
