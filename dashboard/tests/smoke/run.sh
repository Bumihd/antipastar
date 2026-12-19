#!/usr/bin/env bash
# Dashboard smoke test: builds the dashboard, prepares an EMPTY test database,
# starts the backend on it and runs smoke.test.mjs.
#
# Needs: DATABASE_URL = the owner of a throwaway database (name ending in _test;
# migrations and the test users), APP_DATABASE_URL = the login of the backend on
# the same database (no owner, no superuser, NOBYPASSRLS – as install.sh sets it
# up), SECRET_KEY, HMAC_SALT; python with the backend requirements; node with npm.
# Optional: PORT (default 8123; a second backend with MULTI_TENANT=true uses
# PORT+1), PYTHON (default python).
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
port="${PORT:-8123}"
python="${PYTHON:-python}"
mt_port=$((port + 1))
export BASE_URL="http://127.0.0.1:$port"
# Same database, MULTI_TENANT=true: login with the choice of an organisation
export MT_BASE_URL="http://127.0.0.1:$mt_port"

owner_url="${DATABASE_URL:?DATABASE_URL (owner of the test database) is not set}"
app_url="${APP_DATABASE_URL:?APP_DATABASE_URL (login of the backend, not the owner) is not set}"
[[ "$owner_url" == *_test ]] || { echo "DATABASE_URL must name a database ending in _test" >&2; exit 2; }
[[ "$app_url" == *_test ]] || { echo "APP_DATABASE_URL must name a database ending in _test" >&2; exit 2; }
[[ "$app_url" != "$owner_url" ]] \
    || { echo "APP_DATABASE_URL must be a login of its own, not the owner (DATABASE_URL)" >&2; exit 2; }

( cd "$repo/dashboard" && npm ci --no-audit --no-fund && npm run build )
( cd "$here" && npm ci --no-audit --no-fund )

cd "$repo/backend"
# Migrations log in as the owner and grant the app login (the user of DATABASE_URL)
DATABASE_URL="$app_url" MIGRATION_DATABASE_URL="$owner_url" "$python" -m app.cli migrate
DATABASE_URL="$owner_url" "$python" "$here/seed.py" users

# The backends only get the app login
env -u MIGRATION_DATABASE_URL DATABASE_URL="$app_url" MULTI_TENANT=false \
    "$python" -m uvicorn app.main:app --host 127.0.0.1 --port "$port" > "$here/server.log" 2>&1 &
server=$!
env -u MIGRATION_DATABASE_URL DATABASE_URL="$app_url" MULTI_TENANT=true \
    "$python" -m uvicorn app.main:app --host 127.0.0.1 --port "$mt_port" > "$here/server-mt.log" 2>&1 &
mt_server=$!
trap 'kill "$server" "$mt_server" 2>/dev/null; wait "$server" "$mt_server" 2>/dev/null || true' EXIT
for url_pid_log in "$BASE_URL $server server.log" "$MT_BASE_URL $mt_server server-mt.log"; do
    read -r url pid log <<< "$url_pid_log"
    for _ in $(seq 60); do
        curl -sf "$url/api/v1/healthz" >/dev/null && break
        kill -0 "$pid" 2>/dev/null || { cat "$here/$log" >&2; exit 1; }
        sleep 0.5
    done
done

"$python" "$here/seed.py" events
node "$here/smoke.test.mjs" "$BASE_URL"
