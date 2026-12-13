#!/usr/bin/env bash
# Dashboard smoke test: builds the dashboard, prepares an EMPTY test database,
# starts the backend on it and runs smoke.test.mjs.
#
# Needs: DATABASE_URL of a throwaway database (name ending in _test), SECRET_KEY,
# HMAC_SALT; python with the backend requirements; node with npm. Optional: PORT
# (default 8123), PYTHON (default python).
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
port="${PORT:-8123}"
python="${PYTHON:-python}"
export BASE_URL="http://127.0.0.1:$port"

[[ "${DATABASE_URL:?DATABASE_URL is not set}" == *_test ]] \
    || { echo "DATABASE_URL must name a database ending in _test" >&2; exit 2; }

( cd "$repo/dashboard" && npm ci --no-audit --no-fund && npm run build )
( cd "$here" && npm ci --no-audit --no-fund )

cd "$repo/backend"
"$python" -m app.cli migrate
"$python" "$here/seed.py" users

"$python" -m uvicorn app.main:app --host 127.0.0.1 --port "$port" > "$here/server.log" 2>&1 &
server=$!
trap 'kill "$server" 2>/dev/null; wait "$server" 2>/dev/null || true' EXIT
for _ in $(seq 60); do
    curl -sf "$BASE_URL/api/v1/healthz" >/dev/null && break
    kill -0 "$server" 2>/dev/null || { cat "$here/server.log" >&2; exit 1; }
    sleep 0.5
done

"$python" "$here/seed.py" events
node "$here/smoke.test.mjs" "$BASE_URL"
