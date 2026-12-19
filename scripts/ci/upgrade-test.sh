#!/usr/bin/env bash
# Install and upgrade test on a throwaway host (CI runner or a disposable container).
#
#   sudo bash scripts/ci/upgrade-test.sh <native|podman|docker> <new-package.zip> [--from <version>] [old-package.zip]
#   sudo bash scripts/ci/upgrade-test.sh <native|podman|docker> <new-package.zip> --fresh
#
# Upgrade (default): install a previous release (--from, default the last one),
# add test data, remove Node.js, update from the new release package, check data,
# logins, permissions, layout, the database login of the app (check-db, sessions
# only as pastegate_app, .env changed only as allowed), the move of an installation
# of the former name Pastegate to the new names, and the pre-update database dump;
# then update a second time (dump pruning). Without old-package.zip the previous
# release is downloaded and its SHA-256 checked.
# --fresh: remove Node.js, install the new package directly, run the setup wizard,
# ingest events and run the same checks.
#
# Destructive: removes Node.js and installs into /opt/antipastar, nginx and PostgreSQL.
# It only runs in a container or with ANTIPASTAR_THROWAWAY_HOST=yes (CI sets it), and
# never on a host with a trace of an earlier installation.
# ANTIPASTAR_EXPECT_UV=yes|no (native): whether install.sh must provide Python with uv.
# The former names PASTEGATE_THROWAWAY_HOST and PASTEGATE_EXPECT_UV are still read,
# with a warning; the new names win.
set -euo pipefail

# Environment variable of the new name, else of the former name (with a warning)
compat_env() {  # <suffix>
    local new="ANTIPASTAR_$1" old="PASTEGATE_$1"
    if [[ -n "${!new:-}" ]]; then
        echo "${!new}"
    elif [[ -n "${!old:-}" ]]; then
        echo "warning: $old is deprecated, use $new" >&2
        echo "${!old}"
    fi
}
THROWAWAY_HOST="$(compat_env THROWAWAY_HOST)"
EXPECT_UV="$(compat_env EXPECT_UV)"

RUNTIME="${1:?runtime: native, podman or docker}"
NEW_ZIP="$(realpath "${2:?path to the new release package}")"
shift 2
OLD_ZIP=""
FRESH=no
OLD_VERSION=0.2.0-alpha.1
while [[ $# -gt 0 ]]; do
    case "$1" in
        --fresh) FRESH=yes; shift;;
        --from) OLD_VERSION="${2:?--from needs a version}"; shift 2;;
        *) OLD_ZIP="$1"; shift;;
    esac
done
# Published packages of earlier releases (the repository was renamed; the asset
# names keep the former product name)
case "$OLD_VERSION" in
    0.1.1-alpha.1) OLD_SHA256=6e6b5f3379d0d08efd014378a26a5ea3e6a12c91f8387c2d3b9483f897ff6f18;;
    0.2.0-alpha.1) OLD_SHA256=82761f60a164ba8e83de4e068aa47e77b7e004a20413c7ffc3b39e5a2b630e1a;;
    *) echo "unknown previous release: $OLD_VERSION" >&2; exit 1;;
esac
OLD_URL="https://github.com/Bumihd/antipastar/releases/download/v${OLD_VERSION}/pastegate-v${OLD_VERSION}.zip"
CHECK="$(dirname "$(realpath "$0")")/upgrade_check.py"
REDACT="$(dirname "$(realpath "$0")")/redact.sed"
WORK="$(mktemp -d)"
STATE="$WORK/state.json"

# Names after the update (or a fresh install); an upgrade starts from the former ones
SLUG=antipastar
LEGACY=pastegate
INSTALL_DIR=/opt/$SLUG
CA=/etc/$SLUG/tls/fullchain.pem   # after the update also reachable under /etc/pastegate (symlink)

case "$RUNTIME" in native|podman|docker) ;; *) echo "unknown runtime: $RUNTIME" >&2; exit 1;; esac
[[ $EUID -eq 0 ]] || { echo "run as root (throwaway host only)" >&2; exit 1; }
if [[ "$THROWAWAY_HOST" != yes && ! -e /run/.containerenv && ! -e /.dockerenv ]]; then
    echo "refusing to run: not a container (set ANTIPASTAR_THROWAWAY_HOST=yes on a disposable machine)" >&2
    exit 1
fi
for name in "$SLUG" "$LEGACY"; do
    for path in "/opt/$name" "/etc/$name" "/var/lib/$name" "/etc/systemd/system/$name.service"; do
        [[ -e "$path" ]] && { echo "refusing to run: $path exists (earlier installation)" >&2; exit 1; }
    done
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
    python3 -I - "$NEW_PKG/backend/alembic/versions" << 'PYEOF'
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

# Name of the running compose container of a service (db, app); compose v2 names
# it <project>-<service>-1, podman-compose <project>_<service>_1.
service_container() {
    local c
    c="$("$RUNTIME" ps --format '{{.Names}}' | grep -E "(^|[_-])$1([_-][0-9]+)?\$" | head -1)" || true
    [[ -n "$c" ]] || fail "no $1 container among: $("$RUNTIME" ps --format '{{.Names}}' | tr '\n' ' ')"
    echo "$c"
}

db_sql() {  # <query>: as the database superuser, unaligned output
    local c
    if [[ "$RUNTIME" == native ]]; then
        runuser -u postgres -- psql pastegate -Atc "$1"
    else
        c="$(service_container db)"
        "$RUNTIME" exec "$c" psql -U pastegate -d pastegate -Atc "$1"
    fi
}

db_revision() {
    db_sql 'select version_num from alembic_version'
}

# python -m app.cli check-db with the configuration the app runs with: natively as
# the service user in backend/ (.env), in the container inside the running app
# container (app login only). Exit 0 only for the app login with RLS forced and
# the schema at head.
check_db() {
    local out rc=0 c
    if [[ "$RUNTIME" == native ]]; then
        out="$(cd "$INSTALL_DIR/backend" && runuser -u "$SLUG" -- env PYTHONDONTWRITEBYTECODE=1 \
            "$INSTALL_DIR/venv/bin/python3" -m app.cli check-db 2>&1)" || rc=$?
    else
        c="$(service_container app)"
        out="$("$RUNTIME" exec "$c" python -m app.cli check-db 2>&1)" || rc=$?
    fi
    printf '%s\n' "$out" | mask
    [[ "$rc" == 0 ]] || fail "check-db failed (exit $rc)"
    echo "ok   check-db"
}

# The running app talks to the database only as pastegate_app: every client
# session on the database (except this query) belongs to it. Run after verify,
# so the connection pools of the workers hold open sessions. Up to 5 samples: the
# healthcheck of the db container (pg_isready as pastegate) may show up for a
# moment; a session the app keeps open shows up in every sample.
app_sessions_use_app_login() {
    local users=""
    for _ in 1 2 3 4 5; do
        users="$(db_sql "select distinct usename from pg_stat_activity where datname = 'pastegate'
            and backend_type = 'client backend' and pid <> pg_backend_pid() order by 1")" \
            || fail "cannot read pg_stat_activity"
        if [[ "$users" == pastegate_app ]]; then
            echo "ok   the app is connected as pastegate_app only"
            return 0
        fi
        sleep 1
    done
    fail "database sessions of the app: '$(echo "$users" | paste -sd ' ' -)', expected only pastegate_app"
}

wait_ready() {  # a container may still be starting when install.sh returns
    for _ in $(seq 1 60); do
        curl -fsS --cacert "$CA" https://localhost/api/v1/healthz >/dev/null 2>&1 && return 0
        sleep 3
    done
    fail "server not ready after 180 s"
}

# Native with ANTIPASTAR_EXPECT_UV=yes (Ubuntu 22.04: Python 3.10): install.sh must
# provide the pinned Python with uv and build the venv with it. With no: it must use
# a system Python.
python_provided() {
    [[ "$RUNTIME" == native ]] || return 0
    case "$EXPECT_UV" in
        no) grep -q "providing Python .* with uv" "$1" && fail "Python provided with uv, expected a system Python"
            echo "python: system Python"; return 0 ;;
        yes) ;;
        *) echo "python: not checked (ANTIPASTAR_EXPECT_UV not set)"; return 0 ;;
    esac
    local want
    want="$(sed -n 's/^PY_MANAGED=\([0-9.]*\).*/\1/p' "$NEW_PKG/install.sh")"
    # An installation that already runs on this Python (0.2 on Ubuntu 22.04) keeps it
    if [[ "${2:-}" == kept ]]; then
        grep -q "providing Python .* with uv" "$1" && fail "Python provided again, expected the existing one"
    else
        grep -q "providing Python $want with uv" "$1" || fail "no Python $want provided with uv"
    fi
    [[ "$($INSTALL_DIR/venv/bin/python3 --version)" == "Python $want" ]] \
        || fail "venv uses $($INSTALL_DIR/venv/bin/python3 --version), expected $want"
    compgen -G "$INSTALL_DIR/python/cpython-$want*" >/dev/null || fail "no $INSTALL_DIR/python/cpython-$want"
    echo "python: $want provided with uv${2:+ ($2)}"
}

install_log_uses_package() {
    grep -q "Dashboard: build from the release package" "$1" \
        || fail "install.sh did not use the dashboard build of the package"
    if [[ "$RUNTIME" != native ]] && grep -q '^FROM .*node' "$INSTALL_DIR/Dockerfile"; then
        fail "the image still has a Node.js build stage"
    fi
}

# .env after an update: only the changes install.sh --update may make – DATABASE_URL
# moves to the app login pastegate_app, MIGRATION_DATABASE_URL never stays in .env,
# INTEGRATIONS_KEY (since 0.2.0) and DATA_KEK (since 0.3.0) are added if missing;
# every other line stays. The
# owner login is in the root:root 600 file migration.env (natively the old
# DATABASE_URL, in a container pastegate_owner). upgrade_check.py env prints names
# only. The states of both files become the expected ones.
MIGRATION_ENV=/etc/$SLUG/migration.env
env_changed_only_as_allowed() {
    local env=$INSTALL_DIR/backend/.env
    python3 -I "$CHECK" env --runtime "$RUNTIME" --before "$WORK/env.before" --after "$env" \
        --migration-env "$MIGRATION_ENV" \
        || fail ".env or migration.env was changed in a way the update must not change it"
    cp -p "$env" "$WORK/env.expected"
    cp -p "$MIGRATION_ENV" "$WORK/migration.expected"
}

# The owner login is out of reach of the app: natively the service user cannot
# read migration.env, the app container has no MIGRATION_DATABASE_URL.
owner_login_out_of_reach() {
    local c
    if [[ "$RUNTIME" == native ]]; then
        if runuser -u "$SLUG" -- cat "$MIGRATION_ENV" >/dev/null 2>&1; then
            fail "the service user can read $MIGRATION_ENV"
        fi
    else
        c="$(service_container app)"
        "$RUNTIME" exec "$c" sh -c 'test -z "${MIGRATION_DATABASE_URL+x}"' \
            || fail "MIGRATION_DATABASE_URL is set in the app container"
    fi
    echo "ok   the app cannot read the owner login"
}

# No superuser owns the database pastegate or anything in schema public (SECURITY
# DEFINER functions run as their owner); container: all of it belongs to pastegate_owner.
no_superuser_owner() {
    local n owner
    n="$(db_sql "select (select count(*) from pg_class c join pg_roles r on r.oid = c.relowner
                         where c.relnamespace = 'public'::regnamespace and r.rolsuper)
                      + (select count(*) from pg_proc p join pg_roles r on r.oid = p.proowner
                         where p.pronamespace = 'public'::regnamespace and r.rolsuper)
                      + (select count(*) from pg_type t join pg_roles r on r.oid = t.typowner
                         where t.typnamespace = 'public'::regnamespace and r.rolsuper)
                      + (select count(*) from pg_database d join pg_roles r on r.oid = d.datdba
                         where d.datname = 'pastegate' and r.rolsuper)")" \
        || fail "cannot read the object owners"
    [[ "$n" == 0 ]] || fail "$n object(s) of the database pastegate belong to a superuser"
    if [[ "$RUNTIME" != native ]]; then
        owner="$(db_sql "select string_agg(distinct r.rolname, ' ') from pg_class c join pg_roles r on r.oid = c.relowner
                         where c.relnamespace = 'public'::regnamespace and c.relkind in ('r', 'p')")"
        [[ "$owner" == pastegate_owner ]] || fail "tables belong to '$owner', expected pastegate_owner"
    fi
    echo "ok   no superuser owns the database or its objects"
}

# Pre-update dumps of install.sh --update: a root:root 700 directory of its own
# (not the nightly backup directory, which belongs to postgres) with exactly
# <count> pre-update_*.sql.gz, each root 600, a valid gzip with the events table.
BACKUPS=/var/backups/$SLUG-update
check_pre_update_dumps() {  # <count>
    local f n=0
    [[ -d "$BACKUPS" && ! -L "$BACKUPS" ]] || fail "$BACKUPS is missing or a symlink"
    [[ "$(perm "$BACKUPS")" == 'root:root 700' ]] || fail "$BACKUPS: $(perm "$BACKUPS"), expected root:root 700"
    if compgen -G "/var/backups/$SLUG/pre-update_*" >/dev/null; then
        fail "pre-update dumps in the nightly backup directory /var/backups/$SLUG"
    fi
    for f in "$BACKUPS"/pre-update_*.sql.gz; do
        [[ -e "$f" ]] || continue
        n=$((n + 1))
        [[ "$(stat -c '%U %a' "$f")" == 'root 600' ]] || fail "$f: $(stat -c '%U %a' "$f"), expected root 600"
        gzip -t "$f" || fail "$f is not a valid gzip file"
        zcat "$f" | grep -E 'CREATE TABLE (public\.)?paste_events ' >/dev/null || fail "$f has no table paste_events"
    done
    [[ "$n" == "$1" ]] || fail "expected $1 pre-update dump(s) in $BACKUPS, found $n: $(ls -A "$BACKUPS" | tr '\n' ' ')"
    echo "ok   $n pre-update dump(s), root 600, valid gzip with paste_events"
}

# After an update of an installation of the former name: every directory moved to
# the new name with a symlink at the old path; natively the service user renamed
# (same uid), the old unit name an alias of the new unit, unit and cron of the
# old name replaced (copies in /etc/antipastar/legacy); in a container the compose
# project and the database volume keep the old name.
layout_moved() {
    local d target dirs=(/opt /etc /var/lib)
    [[ "$RUNTIME" == native ]] && dirs+=(/var/backups)   # nightly backups: native only
    for d in "${dirs[@]}"; do
        [[ -d "$d/$SLUG" && ! -L "$d/$SLUG" ]] || fail "$d/$SLUG is missing or a symlink"
        [[ -L "$d/$LEGACY" ]] || fail "$d/$LEGACY is no symlink"
        target="$(readlink "$d/$LEGACY")"
        [[ "$target" == "$d/$SLUG" ]] || fail "$d/$LEGACY points to $target"
    done
    [[ -L "/var/backups/$LEGACY-update" ]] || fail "/var/backups/$LEGACY-update is no symlink"
    [[ -f "/etc/$LEGACY/tls/fullchain.pem" ]] || fail "the certificate is not reachable under /etc/$LEGACY (nginx)"
    if [[ "$RUNTIME" == native ]]; then
        id "$LEGACY" >/dev/null 2>&1 && fail "the user $LEGACY still exists"
        [[ "$(id -u "$SLUG")" == "$(cat "$WORK/service.uid")" ]] || fail "the service user has a new uid"
        systemctl is-active --quiet "$LEGACY" || fail "the old unit name $LEGACY is no alias of $SLUG"
        [[ ! -e "/etc/systemd/system/$LEGACY.service" || -L "/etc/systemd/system/$LEGACY.service" ]] \
            || fail "the unit file of the former name is still there"
        [[ -f "/etc/$SLUG/legacy/$LEGACY.service" ]] || fail "no copy of the old unit in /etc/$SLUG/legacy"
        [[ -f "/etc/cron.d/$SLUG-backup" && ! -e "/etc/cron.d/$LEGACY-backup" ]] || fail "backup cron not replaced"
    else
        grep -qx "# compose-project: $LEGACY" "$INSTALL_DIR/compose.yml" || fail "compose.yml does not keep the project $LEGACY"
        "$RUNTIME" volume inspect "${LEGACY}_${LEGACY}_db" >/dev/null || fail "volume ${LEGACY}_${LEGACY}_db is gone"
        service_container db | grep -q "^$LEGACY" || fail "the db container has a new project name"
    fi
    echo "ok   installation moved from $LEGACY to $SLUG"
}

checks() {
    python3 -I "$CHECK" verify --base https://localhost --cafile "$CA" --state "$STATE" \
        --expect-version "$NEW_VERSION"
    sha256sum -c "$WORK/before.sha256"
    cmp -s "$INSTALL_DIR/backend/.env" "$WORK/env.expected" || fail ".env changed"
    cmp -s "$MIGRATION_ENV" "$WORK/migration.expected" || fail "$MIGRATION_ENV changed"
    # app login in DATABASE_URL, owner login only in migration.env (root:root 600)
    python3 -I "$CHECK" env --runtime "$RUNTIME" --after "$INSTALL_DIR/backend/.env" \
        --migration-env "$MIGRATION_ENV" \
        || fail ".env or migration.env: wrong database logins"
    owner_login_out_of_reach
    no_superuser_owner
    check_db
    app_sessions_use_app_login
    curl -fsS --cacert "$CA" https://localhost/ | grep -q '<div id="root">' || fail "dashboard not served"
    local allowed_hidden=()
    if [[ "$RUNTIME" == native ]]; then
        [[ "$(perm "$INSTALL_DIR/backend/.env")" == "root:$SLUG 640" ]] \
            || fail ".env permissions: $(perm "$INSTALL_DIR/backend/.env")"
        systemctl is-active --quiet "$SLUG" || fail "service $SLUG not active"
    else
        [[ "$(perm "$INSTALL_DIR/backend/.env")" == 'root:root 600' ]] \
            || fail ".env permissions: $(perm "$INSTALL_DIR/backend/.env")"
        [[ "$(perm "$INSTALL_DIR/compose.yml")" == 'root:root 600' ]] \
            || fail "compose.yml permissions: $(perm "$INSTALL_DIR/compose.yml")"
        allowed_hidden=(! -name .dockerignore)  # the image build context needs it
    fi
    local others head rev
    head="$(alembic_head)" || fail "cannot read the alembic head of the package"
    rev="$(db_revision)" || fail "cannot read alembic_version from the database"
    [[ -n "$head" && "$rev" == "$head" ]] || fail "database at '$rev', package head is '$head'"
    echo "alembic: $rev"
    others="$(find "$INSTALL_DIR" -not -user root | head -5)"
    [[ -z "$others" ]] || fail "files not owned by root: $others"
    others="$(find "$INSTALL_DIR" -mindepth 1 -maxdepth 1 \( -name '.*' "${allowed_hidden[@]}" -o -name docs -o -name scripts \) | head -5)"
    [[ -z "$others" ]] || fail "unexpected entries in $INSTALL_DIR: $others"
}

# The one top directory of a release package (antipastar/, before 0.3 pastegate/)
package_dir() {
    local dirs=("$1"/*/)
    [[ ${#dirs[@]} == 1 && -d "${dirs[0]}" ]] || fail "expected one directory in the package, found: ${dirs[*]}"
    echo "${dirs[0]%/}"
}

mkdir -p "$WORK/new"
unzip -q "$NEW_ZIP" -d "$WORK/new"
NEW_PKG="$(package_dir "$WORK/new")"
NEW_VERSION="$(sed -n 's/^ *"version": *"\([^"]*\)".*/\1/p' "$NEW_PKG/dashboard/package.json" | head -1)"
[[ -n "$NEW_VERSION" ]] || fail "no version in the new package"

if [[ "$FRESH" == yes ]]; then
    remove_node
    step "Fresh install of $NEW_VERSION ($RUNTIME)"
    ( cd "$NEW_PKG" && bash ./install.sh --runtime "$RUNTIME" --tls selfsigned --domain localhost --yes ) \
        2>&1 | mask | tee "$WORK/install.log"
    install_log_uses_package "$WORK/install.log"
    python_provided "$WORK/install.log"
    step "Setup wizard and test data"
    wait_ready
    python3 -I "$CHECK" seed --base https://localhost --cafile "$CA" --state "$STATE" \
        --token-file "/var/lib/$SLUG/SETUP_TOKEN"
    sha256sum "/etc/nginx/sites-available/$SLUG" > "$WORK/before.sha256"
    cp -p "$INSTALL_DIR/backend/.env" "$WORK/env.expected"
    cp -p "$MIGRATION_ENV" "$WORK/migration.expected"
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
( cd "$(package_dir "$WORK/old")" && bash ./install.sh --runtime "$RUNTIME" --tls selfsigned --domain localhost --yes ) \
    2>&1 | mask

step "Test data"
CA=/etc/$LEGACY/tls/fullchain.pem
wait_ready
python3 -I "$CHECK" seed --base https://localhost --cafile "$CA" --state "$STATE" \
    --token-file "/var/lib/$LEGACY/SETUP_TOKEN"
# nginx is not touched by an update: its files keep the former name
sha256sum "/etc/nginx/sites-available/$LEGACY" > "$WORK/before.sha256"
cp -p "/opt/$LEGACY/backend/.env" "$WORK/env.before"
if [[ "$RUNTIME" == native ]]; then id -u "$LEGACY" > "$WORK/service.uid"; fi
PY_BEFORE=new
if [[ "$RUNTIME" == native ]] && compgen -G "/opt/$LEGACY/python/cpython-$(sed -n 's/^PY_MANAGED=\([0-9.]*\).*/\1/p' "$NEW_PKG/install.sh")*" >/dev/null; then
    PY_BEFORE=kept
fi

remove_node

step "Update to $NEW_VERSION"
( cd "$NEW_PKG" && bash ./install.sh --update --yes ) 2>&1 | mask | tee "$WORK/update.log"
install_log_uses_package "$WORK/update.log"
python_provided "$WORK/update.log" "$PY_BEFORE"
env_changed_only_as_allowed
check_pre_update_dumps 1
grep -q "Database backup taken before this update: $BACKUPS/pre-update_" "$WORK/update.log" \
    || fail "the update did not print the backup and the restore command"

step "Checks after the update"
CA=/etc/$SLUG/tls/fullchain.pem
wait_ready
layout_moved
checks

# Two older pre-update dumps and a file of another name: with the second update
# there are four pre-update dumps, the oldest must go, the other file must stay.
FIRST_DUMP="$(ls "$BACKUPS"/pre-update_*.sql.gz)"
for old in pre-update_2000-01-01_000000.sql.gz pre-update_2000-01-02_000000.sql.gz pastegate_2000-01-01_0000.sql.gz; do
    cp -p "$FIRST_DUMP" "$BACKUPS/$old"
done

step "Second update (no changes expected)"
( cd "$NEW_PKG" && bash ./install.sh --update --yes ) > "$WORK/update2.log" 2>&1 \
    || { tail -30 "$WORK/update2.log" | mask; fail "second update failed"; }
if grep -q "Rebuilding the Python environment" "$WORK/update2.log"; then
    fail "second update rebuilt the Python environment"
fi
check_pre_update_dumps 3
[[ ! -e "$BACKUPS/pre-update_2000-01-01_000000.sql.gz" ]] || fail "the oldest pre-update dump was not removed"
[[ -e "$BACKUPS/pre-update_2000-01-02_000000.sql.gz" && -e "$FIRST_DUMP" ]] || fail "a newer pre-update dump was removed"
[[ -e "$BACKUPS/pastegate_2000-01-01_0000.sql.gz" ]] || fail "the update removed a file that is no pre-update dump"
echo "ok   only the newest 3 pre-update dumps kept, other files untouched"
wait_ready
layout_moved
checks

printf '\nupgrade test passed: %s, %s -> %s\n' "$RUNTIME" "$OLD_VERSION" "$NEW_VERSION"
