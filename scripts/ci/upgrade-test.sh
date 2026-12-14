#!/usr/bin/env bash
# Install and upgrade test on a throwaway host (CI runner or a disposable container).
#
#   sudo bash scripts/ci/upgrade-test.sh <native|podman|docker> <new-package.zip> [old-package.zip]
#   sudo bash scripts/ci/upgrade-test.sh <native|podman|docker> <new-package.zip> --fresh
#
# Upgrade (default): install the previous release, add test data, remove Node.js,
# update from the new release package, check data, logins, permissions and layout,
# then update a second time. Without old-package.zip the previous release is
# downloaded and its SHA-256 checked.
# --fresh: remove Node.js, install the new package directly, run the setup wizard,
# ingest events and run the same checks.
#
# Destructive: removes Node.js and installs into /opt/pastegate, nginx and PostgreSQL.
# It only runs in a container or with PASTEGATE_THROWAWAY_HOST=yes (CI sets it), and
# never on a host with a trace of an earlier installation.
# PASTEGATE_EXPECT_UV=yes|no (native): whether install.sh must provide Python with uv.
set -euo pipefail

RUNTIME="${1:?runtime: native, podman or docker}"
NEW_ZIP="$(realpath "${2:?path to the new release package}")"
OLD_ZIP="${3:-}"
FRESH=no
[[ "$OLD_ZIP" == "--fresh" ]] && { FRESH=yes; OLD_ZIP=""; }
OLD_VERSION=0.1.1-alpha.1
OLD_URL="https://github.com/Bumihd/pastegate/releases/download/v${OLD_VERSION}/pastegate-v${OLD_VERSION}.zip"
OLD_SHA256=6e6b5f3379d0d08efd014378a26a5ea3e6a12c91f8387c2d3b9483f897ff6f18
CHECK="$(dirname "$(realpath "$0")")/upgrade_check.py"
REDACT="$(dirname "$(realpath "$0")")/redact.sed"
WORK="$(mktemp -d)"
STATE="$WORK/state.json"
CA=/etc/pastegate/tls/fullchain.pem

case "$RUNTIME" in native|podman|docker) ;; *) echo "unknown runtime: $RUNTIME" >&2; exit 1;; esac
[[ $EUID -eq 0 ]] || { echo "run as root (throwaway host only)" >&2; exit 1; }
if [[ "${PASTEGATE_THROWAWAY_HOST:-}" != yes && ! -e /run/.containerenv && ! -e /.dockerenv ]]; then
    echo "refusing to run: not a container (set PASTEGATE_THROWAWAY_HOST=yes on a disposable machine)" >&2
    exit 1
fi
for path in /opt/pastegate /etc/pastegate /var/lib/pastegate /etc/systemd/system/pastegate.service; do
    [[ -e "$path" ]] && { echo "refusing to run: $path exists (earlier installation)" >&2; exit 1; }
done
if command -v psql >/dev/null && runuser -u postgres -- psql -Atqc \
        "select 1 from pg_database where datname = 'pastegate'" 2>/dev/null | grep -q 1; then
    echo "refusing to run: database pastegate exists (earlier installation)" >&2
    exit 1
fi

step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL $*" >&2; exit 1; }
perm() { stat -c '%U:%G %a' "$1"; }

remove_node() {
    step "Remove Node.js (installing from a release package must not need it)"
    if command -v apt-get >/dev/null; then
        DEBIAN_FRONTEND=noninteractive apt-get purge -y -qq nodejs >/dev/null 2>&1 || true
    fi
    local n
    for tool in node npm npx; do
        while n="$(command -v "$tool")"; do  # e.g. the runner's /usr/local/bin/node
            mv "$n" "$n.hidden"; echo "hidden: $n"
        done
    done
    echo "node: $(command -v node || echo none)"
}

# Output without secrets (job logs can be public): names stay, values are hidden.
# Everything this script prints from install.sh, the services or files goes through it.
mask() { sed -E -f "$REDACT"; }

alembic_head() {  # the revision of the package that no other revision points to
    python3 -I - "$WORK/new/pastegate/backend/alembic/versions" << 'PYEOF'
import pathlib, re, sys
revs, downs = set(), set()
for f in pathlib.Path(sys.argv[1]).glob('*.py'):
    t = f.read_text()
    revs.update(re.findall(r"^revision\b[^=]*=\s*['\"]([^'\"]+)['\"]", t, re.M))
    # a merge migration lists several parents: every quoted name on the line
    for line in re.findall(r"^down_revision\b[^=]*=(.*)$", t, re.M):
        downs.update(re.findall(r"['\"]([^'\"]+)['\"]", line))
heads = revs - downs
print(heads.pop() if len(heads) == 1 else '')
PYEOF
}

db_revision() {
    local q='select version_num from alembic_version' c
    if [[ "$RUNTIME" == native ]]; then
        runuser -u postgres -- psql pastegate -Atc "$q"
    else
        c="$("$RUNTIME" ps --format '{{.Names}}' | grep -E '(^|[_-])db([_-][0-9]+)?$' | head -1)" || true
        [[ -n "$c" ]] || fail "no db container among: $("$RUNTIME" ps --format '{{.Names}}' | tr '\n' ' ')"
        "$RUNTIME" exec "$c" psql -U pastegate -d pastegate -Atc "$q"
    fi
}

wait_ready() {  # a container may still be starting when install.sh returns
    for _ in $(seq 1 60); do
        curl -fsS --cacert "$CA" https://localhost/api/v1/healthz >/dev/null 2>&1 && return 0
        sleep 3
    done
    fail "server not ready after 180 s"
}

# Native with PASTEGATE_EXPECT_UV=yes (Ubuntu 22.04: Python 3.10): install.sh must
# provide the pinned Python with uv and build the venv with it. With no: it must use
# a system Python.
python_provided() {
    [[ "$RUNTIME" == native ]] || return 0
    case "${PASTEGATE_EXPECT_UV:-}" in
        no) grep -q "providing Python .* with uv" "$1" && fail "Python provided with uv, expected a system Python"
            echo "python: system Python"; return 0 ;;
        yes) ;;
        *) echo "python: not checked (PASTEGATE_EXPECT_UV not set)"; return 0 ;;
    esac
    local want
    want="$(sed -n 's/^PY_MANAGED=\([0-9.]*\).*/\1/p' "$WORK/new/pastegate/install.sh")"
    grep -q "providing Python $want with uv" "$1" || fail "no Python $want provided with uv"
    [[ "$(/opt/pastegate/venv/bin/python3 --version)" == "Python $want" ]] \
        || fail "venv uses $(/opt/pastegate/venv/bin/python3 --version), expected $want"
    compgen -G "/opt/pastegate/python/cpython-$want*" >/dev/null || fail "no /opt/pastegate/python/cpython-$want"
    echo "python: $want provided with uv"
}

install_log_uses_package() {
    grep -q "Dashboard: build from the release package" "$1" \
        || fail "install.sh did not use the dashboard build of the package"
    if [[ "$RUNTIME" != native ]] && grep -q '^FROM .*node' /opt/pastegate/Dockerfile; then
        fail "the image still has a Node.js build stage"
    fi
}

# .env after an update: the old file unchanged, at most a new INTEGRATIONS_KEY line
# appended (added by --update since 0.2.0). Its state becomes the expected .env.
env_only_gained_integrations_key() {
    local env=/opt/pastegate/backend/.env old="$WORK/env.before" size rest
    size="$(stat -c %s "$old")"
    head -c "$size" "$env" | cmp -s - "$old" || fail ".env: existing lines were changed by the update"
    rest="$(tail -c +"$((size + 1))" "$env")"
    if [[ -n "$rest" ]] && ! [[ "$rest" =~ ^$'\n'?INTEGRATIONS_KEY=[0-9a-f]{64}$ ]]; then
        fail ".env: the update added more than INTEGRATIONS_KEY"
    fi
    if [[ -n "$rest" ]]; then echo "ok   .env kept, INTEGRATIONS_KEY added"; else echo "ok   .env unchanged"; fi
    cp -p "$env" "$WORK/env.expected"
}

checks() {
    python3 -I "$CHECK" verify --base https://localhost --cafile "$CA" --state "$STATE" \
        --expect-version "$NEW_VERSION"
    sha256sum -c "$WORK/before.sha256"
    cmp -s /opt/pastegate/backend/.env "$WORK/env.expected" || fail ".env changed"
    curl -fsS --cacert "$CA" https://localhost/ | grep -q '<div id="root">' || fail "dashboard not served"
    local allowed_hidden=()
    if [[ "$RUNTIME" == native ]]; then
        [[ "$(perm /opt/pastegate/backend/.env)" == 'root:pastegate 640' ]] \
            || fail ".env permissions: $(perm /opt/pastegate/backend/.env)"
        systemctl is-active --quiet pastegate || fail "service pastegate not active"
    else
        [[ "$(perm /opt/pastegate/backend/.env)" == 'root:root 600' ]] \
            || fail ".env permissions: $(perm /opt/pastegate/backend/.env)"
        [[ "$(perm /opt/pastegate/compose.yml)" == 'root:root 600' ]] \
            || fail "compose.yml permissions: $(perm /opt/pastegate/compose.yml)"
        allowed_hidden=(! -name .dockerignore)  # the image build context needs it
    fi
    local others head rev
    head="$(alembic_head)" || fail "cannot read the alembic head of the package"
    rev="$(db_revision)" || fail "cannot read alembic_version from the database"
    [[ -n "$head" && "$rev" == "$head" ]] || fail "database at '$rev', package head is '$head'"
    echo "alembic: $rev"
    others="$(find /opt/pastegate -not -user root | head -5)"
    [[ -z "$others" ]] || fail "files not owned by root: $others"
    others="$(find /opt/pastegate -mindepth 1 -maxdepth 1 \( -name '.*' "${allowed_hidden[@]}" -o -name docs -o -name scripts \) | head -5)"
    [[ -z "$others" ]] || fail "unexpected entries in /opt/pastegate: $others"
}

mkdir -p "$WORK/new"
unzip -q "$NEW_ZIP" -d "$WORK/new"
NEW_VERSION="$(sed -n 's/^ *"version": *"\([^"]*\)".*/\1/p' "$WORK/new/pastegate/dashboard/package.json" | head -1)"
[[ -n "$NEW_VERSION" ]] || fail "no version in the new package"

if [[ "$FRESH" == yes ]]; then
    remove_node
    step "Fresh install of $NEW_VERSION ($RUNTIME)"
    ( cd "$WORK/new/pastegate" && bash ./install.sh --runtime "$RUNTIME" --tls selfsigned --domain localhost --yes ) \
        2>&1 | mask | tee "$WORK/install.log"
    install_log_uses_package "$WORK/install.log"
    python_provided "$WORK/install.log"
    step "Setup wizard and test data"
    wait_ready
    python3 -I "$CHECK" seed --base https://localhost --cafile "$CA" --state "$STATE"
    sha256sum /etc/nginx/sites-available/pastegate > "$WORK/before.sha256"
    cp -p /opt/pastegate/backend/.env "$WORK/env.expected"
    step "Checks"
    checks
    printf '\nfresh install test passed: %s, %s\n' "$RUNTIME" "$NEW_VERSION"
    exit 0
fi

step "Previous release $OLD_VERSION ($RUNTIME)"
if [[ -z "$OLD_ZIP" ]]; then
    OLD_ZIP="$WORK/old.zip"
    curl -fsSL -o "$OLD_ZIP" "$OLD_URL"
fi
echo "$OLD_SHA256  $OLD_ZIP" | sha256sum -c -
mkdir -p "$WORK/old"
unzip -q "$OLD_ZIP" -d "$WORK/old"
( cd "$WORK/old/pastegate" && bash ./install.sh --runtime "$RUNTIME" --tls selfsigned --domain localhost --yes ) \
    2>&1 | mask

step "Test data"
wait_ready
python3 -I "$CHECK" seed --base https://localhost --cafile "$CA" --state "$STATE"
sha256sum /etc/nginx/sites-available/pastegate > "$WORK/before.sha256"
cp -p /opt/pastegate/backend/.env "$WORK/env.before"

remove_node

step "Update to $NEW_VERSION"
( cd "$WORK/new/pastegate" && bash ./install.sh --update --yes ) 2>&1 | mask | tee "$WORK/update.log"
install_log_uses_package "$WORK/update.log"
python_provided "$WORK/update.log"
env_only_gained_integrations_key

step "Checks after the update"
wait_ready
checks

step "Second update (no changes expected)"
( cd "$WORK/new/pastegate" && bash ./install.sh --update --yes ) > "$WORK/update2.log" 2>&1 \
    || { tail -30 "$WORK/update2.log" | mask; fail "second update failed"; }
if grep -q "Rebuilding the Python environment" "$WORK/update2.log"; then
    fail "second update rebuilt the Python environment"
fi
wait_ready
checks

printf '\nupgrade test passed: %s, %s -> %s\n' "$RUNTIME" "$OLD_VERSION" "$NEW_VERSION"
