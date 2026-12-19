#!/usr/bin/env bash
# Antipastar – install.sh
# Distro-agnostic installer (phase 1).
#
# Prefers containers (Podman, with Docker as fallback): app + PostgreSQL run as
# containers, so the host setup barely matters. Without a container runtime the
# native fallback with package manager detection kicks in (apt/dnf/zypper/pacman/apk).
#
# No admin account is created. Instead, the installer generates a SETUP_TOKEN;
# the first admin is then created via the browser setup wizard
# (/setup).
#
# Usage:
#   sudo bash install.sh                 # interactive
#   sudo bash install.sh --domain ps.example.com --tls letsencrypt --email a@b.de
#
# Flags (all optional – missing values are prompted for interactively):
#   --domain <fqdn>            Public domain (e.g. antipastar.example.com)
#   --ip <addr>               Additional server IP for server_name
#   --runtime <auto|podman|docker|native>   Runtime (default: auto)
#   --tls <own|letsencrypt|selfsigned|proxy> Certificate mode
#                             proxy = TLS terminates at an upstream proxy
#                             (gateway, Cloudflare, load balancer); nginx serves
#                             the app over HTTP on :80, without redirect
#   --trusted-proxy <ip[,ip]> Upstream proxies whose client IP header is trusted
#   --real-ip-header <name>   Header carrying the client IP (default X-Forwarded-For,
#                             behind Cloudflare: CF-Connecting-IP)
#   --container-subnet <cidr> Network of the app containers (default 10.231.250.0/24;
#                             --update keeps the subnet of the existing compose.yml)
#   --cert-fullchain <path>   Path to fullchain.pem  (--tls own only)
#   --cert-key <path>         Path to privkey.pem    (--tls own only)
#   --email <addr>            Contact email for Let's Encrypt
#   --db-pass <pw>            PostgreSQL password (randomly generated otherwise)
#   --update                  Update an existing installation in place: code,
#                             dependencies, dashboard, DB migrations, permissions,
#                             systemd unit. Keeps nginx, TLS and the database; .env
#                             only gains keys that newer versions need, and
#                             DATABASE_URL moves to the login of the application
#                             (pastegate_app). Dumps the database to
#                             /var/backups/antipastar-update/pre-update_*.sql.gz
#                             first (the newest 3 are kept). An installation of
#                             the former name Pastegate (/opt/pastegate) is moved
#                             to the new names; symlinks stay at the old paths.
#   --yes                     No prompts (non-interactive; use defaults)
#   -h | --help               Show this help

set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'

info()    { echo -e "${CYAN}  >${RESET} $*"; }
success() { echo -e "${GREEN}  ok${RESET} $*"; }
warn()    { echo -e "${YELLOW}  warn${RESET} $*"; }
error()   { echo -e "${RED}  error${RESET} $*"; exit 1; }
header()  { echo -e "\n${BOLD}── $* ${RESET}"; }

usage() { awk 'NR > 1 && !/^#/ { exit } NR > 1 { sub(/^# ?/, ""); print }' "$0"; exit 0; }

# ── Names ─────────────────────────────────────────────────────────
# The product name in technical form. Until 0.2 the product was called Pastegate:
# installations made then use LEGACY_SLUG in paths, the systemd unit, the service
# user and the container project. --update moves them to the new names
# (migrate_legacy_layout) and leaves a symlink at every old path.
# Kept on purpose on every installation: the database 'pastegate' and its roles
# (pastegate, pastegate_app, pastegate_owner). Renaming a role clears an MD5
# password, dumps name the roles, and a rollback to 0.2 needs the old names.
PRODUCT=Antipastar
SLUG=antipastar
LEGACY_SLUG=pastegate
INSTALL_DIR=/opt/$SLUG
STATE_DIR=/var/lib/$SLUG       # SETUP_TOKEN; native: systemd StateDirectory of the service
SIEM_LOG_DIR=/var/log/$SLUG    # SIEM 'file' destination; native: systemd LogsDirectory
SERVICE=$SLUG                  # native: systemd unit, service user and its group
CONF_DIR=/etc/$SLUG            # migration.env, TLS files of a self-signed certificate
NIGHTLY_BACKUP_DIR=/var/backups/$SLUG   # native: daily dumps (owned by postgres)
COMPOSE_PROJECT=$SLUG          # container: compose project (-p), kept by upgraded installations
CONTAINER_UID=10001            # app user in the container image (APP_UID in write_dockerfile)
PY_MIN=3.11                    # oldest Python for the native runtime (the container uses 3.13)
PY_MANAGED=3.13.18             # exact Python provided with uv when no system Python is new enough
# uv (github.com/astral-sh/uv) provides PY_MANAGED. The release archive is checked
# against these SHA-256 values; uv checks the Python download against the checksums
# built into this uv version. To update: new version, then the four values from
# https://github.com/astral-sh/uv/releases/download/<version>/uv-<target>.tar.gz.sha256
UV_VERSION=0.13.15
UV_SHA256_X86_64_GNU=0bfe1e1319fcf977189b2cae1e39de6525f9412714a580b5c6d209d03e7dceab
UV_SHA256_AARCH64_GNU=9c7ffc5ef480251577f6388ef1c09b5d717a61df5b23bdbd03ebf63ee9102767
UV_SHA256_X86_64_MUSL=9312d81a64fc84137f4dadcd7159dbe5d646abb5d1d409a7f3c5a3ba2f6eed3b
UV_SHA256_AARCH64_MUSL=eab6756903bfbaf27015064efa62cf673666824af90cae099f5ba309005fd133
NODE_MIN=22.12                 # oldest Node.js for the dashboard build (source checkouts only)
NODE_INSTALL=26                # Node.js major installed natively when none or an older one is found
CONTAINER_SUBNET=""            # compose network of the app (--container-subnet, see write_compose)
# Dumps taken by --update. Not the nightly backup directory NIGHTLY_BACKUP_DIR:
# that one belongs to postgres. Only root may write here (root:root 700).
UPDATE_BACKUP_DIR=/var/backups/$SLUG-update
UPDATE_BACKUP_UID=0            # required owner of UPDATE_BACKUP_DIR
PRE_UPDATE_KEEP=3              # --update keeps the newest 3 pre-update dumps
PRE_UPDATE_MARGIN_MB=256       # free space needed for the dump: database size + this margin
PRE_UPDATE_DUMP=""             # the dump of this --update, once it is complete
PRE_UPDATE_TMP=""              # the dump while it is written (removed on exit)
PRE_UPDATE_DUMP_LEGACY=""      # PRE_UPDATE_DUMP under the old name (undo_legacy_layout)
SERVICE_STOPPED_BY_UPDATE=no   # native: the service stopped by this --update
APP_STOPPED_BY_UPDATE=no       # container: the app container stopped by this --update
MIGRATION_STARTED=no           # native: the migration has started (no automatic restart)
CODE_REPLACED=no               # the new code is in place (no automatic restart)
DB_CONTAINER=""                # container: name of the running db container
# The application logs in as its own role: no owner of any table, no superuser,
# NOBYPASSRLS (row-level security applies to it). Migrations log in as the owner of
# the tables: natively 'pastegate', in the container 'pastegate_owner' (the
# container's POSTGRES_USER 'pastegate' is the bootstrap superuser and stays the
# database admin only). Passwords are generated, never printed.
APP_DB_USER=pastegate_app
APP_DB_PASS=""
CONTAINER_OWNER_USER=pastegate_owner
# The owner login (MIGRATION_DATABASE_URL) lives only in this root-only file, never
# in backend/.env: the service user and the app container cannot read it. install.sh
# passes it to the migration on stdin. Directory root-owned and not writable for
# others, file root 600 (MIGRATION_ENV_UID: required owner).
MIGRATION_ENV_DIR=$CONF_DIR
MIGRATION_ENV_UID=0
SRC_DIR="$(cd "$(dirname "$0")" && pwd)"

# ── Defaults / Flags ──────────────────────────────────────────────
DOMAIN=""; SERVER_IP=""; RUNTIME="auto"; TLS_MODE=""
CERT_FULLCHAIN=""; CERT_KEY=""; LE_EMAIL=""
DB_PASS=""; ASSUME_YES="no"; UPDATE="no"
TRUSTED_PROXY=""; REAL_IP_HEADER="X-Forwarded-For"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --domain)         DOMAIN="$2"; shift 2;;
        --ip)             SERVER_IP="$2"; shift 2;;
        --runtime)        RUNTIME="$2"; shift 2;;
        --tls)            TLS_MODE="$2"; shift 2;;
        --cert-fullchain) CERT_FULLCHAIN="$2"; shift 2;;
        --cert-key)       CERT_KEY="$2"; shift 2;;
        --email)          LE_EMAIL="$2"; shift 2;;
        --db-pass)        DB_PASS="$2"; shift 2;;
        --trusted-proxy)  TRUSTED_PROXY="$2"; shift 2;;
        --real-ip-header) REAL_IP_HEADER="$2"; shift 2;;
        --container-subnet) CONTAINER_SUBNET="$2"; shift 2;;
        --update)         UPDATE="yes"; shift;;
        --yes|-y)         ASSUME_YES="yes"; shift;;
        -h|--help)        usage;;
        *) error "Unknown argument: $1 (see --help)";;
    esac
done

# ── Installation of the former name ───────────────────────────────
# The paths of an installation made before the rename. Each one that exists is
# moved to the new name by migrate_legacy_layout, with a symlink left behind.
LEGACY_LAYOUT=no      # yes: --update of an installation with the old names
LAYOUT_MIGRATING=no   # yes while migrate_legacy_layout runs (undone on a failure)
LAYOUT_UNDO=()        # undo steps of migrate_legacy_layout, newest last
LAYOUT_SAVE=""        # copies of replaced files (unit, cron, logrotate) for the undo
legacy_dir_pairs() {  # "old new" per line
    printf '%s\n' \
        "/opt/$LEGACY_SLUG /opt/$SLUG" \
        "/etc/$LEGACY_SLUG /etc/$SLUG" \
        "/var/lib/$LEGACY_SLUG /var/lib/$SLUG" \
        "/var/log/$LEGACY_SLUG /var/log/$SLUG" \
        "/var/backups/$LEGACY_SLUG /var/backups/$SLUG" \
        "/var/backups/$LEGACY_SLUG-update /var/backups/$SLUG-update"
}
# An installation with the old names: a real directory (no symlink) with a .env
legacy_layout_present() {
    [[ -d "/opt/$LEGACY_SLUG" && ! -L "/opt/$LEGACY_SLUG" && -f "/opt/$LEGACY_SLUG/backend/.env" ]]
}
# The old names, used by --update until the backup is taken
use_legacy_names() {
    INSTALL_DIR=/opt/$LEGACY_SLUG; STATE_DIR=/var/lib/$LEGACY_SLUG; SIEM_LOG_DIR=/var/log/$LEGACY_SLUG
    SERVICE=$LEGACY_SLUG; CONF_DIR=/etc/$LEGACY_SLUG; MIGRATION_ENV_DIR=$CONF_DIR
    NIGHTLY_BACKUP_DIR=/var/backups/$LEGACY_SLUG; UPDATE_BACKUP_DIR=/var/backups/$LEGACY_SLUG-update
}
use_new_names() {
    INSTALL_DIR=/opt/$SLUG; STATE_DIR=/var/lib/$SLUG; SIEM_LOG_DIR=/var/log/$SLUG
    SERVICE=$SLUG; CONF_DIR=/etc/$SLUG; MIGRATION_ENV_DIR=$CONF_DIR
    NIGHTLY_BACKUP_DIR=/var/backups/$SLUG; UPDATE_BACKUP_DIR=/var/backups/$SLUG-update
}
# Checks before anything is changed: none of the new names is taken
legacy_preflight() {
    local old new
    while read -r old new; do
        [[ -e "$new" || -L "$new" ]] && error "$old (installation of the former name) and $new both exist – remove the one that is not in use, then run the update again. Nothing was changed."
    done < <(legacy_dir_pairs)
    if id "$LEGACY_SLUG" &>/dev/null && { id "$SLUG" &>/dev/null || getent group "$SLUG" &>/dev/null; }; then
        error "The user or group '$SLUG' exists already; the service user '$LEGACY_SLUG' cannot be renamed to it. Nothing was changed."
    fi
    [[ -e "/etc/systemd/system/$SLUG.service" ]] \
        && error "/etc/systemd/system/$SLUG.service exists already. Nothing was changed."
    return 0
}
if legacy_layout_present; then
    [[ "$UPDATE" == yes ]] \
        || error "An installation of the former name ($LEGACY_SLUG) is in /opt/$LEGACY_SLUG. Run install.sh --update: it moves it to /opt/$SLUG."
    legacy_preflight
    LEGACY_LAYOUT=yes
    use_legacy_names
fi

# Compose project of an existing container installation: written into compose.yml
# since 0.3; before that compose took the directory name. The project names the
# containers and the database volume (<project>_<project>_db), so an installation
# keeps its project for good: renaming it would mean copying the database.
if [[ -f "$INSTALL_DIR/compose.yml" ]]; then
    COMPOSE_PROJECT="$(sed -n 's/^# compose-project: *\([a-z0-9_-]*\)$/\1/p' "$INSTALL_DIR/compose.yml" | head -1)"
    COMPOSE_PROJECT="${COMPOSE_PROJECT:-$(basename "$INSTALL_DIR")}"
fi
DB_VOLUME="${COMPOSE_PROJECT}_${COMPOSE_PROJECT}_db"   # compose volume of the database

# Container network: --container-subnet, else the subnet of an existing
# compose.yml (--update), else the default. The gateway (first address) is
# where the host nginx connects from – the only address FORWARDED_ALLOW_IPS trusts.
[[ -z "$CONTAINER_SUBNET" && -f "$INSTALL_DIR/compose.yml" ]] \
    && CONTAINER_SUBNET="$(sed -n 's/^ *- subnet: *//p' "$INSTALL_DIR/compose.yml" | head -1)"
CONTAINER_SUBNET="${CONTAINER_SUBNET:-10.231.250.0/24}"
__octet='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'   # 0-255, no leading zeros
[[ "$CONTAINER_SUBNET" =~ ^${__octet}\.${__octet}\.${__octet}\.${__octet}/([1-9][0-9]?)$ ]] \
    && (( BASH_REMATCH[5] >= 8 && BASH_REMATCH[5] <= 30 && BASH_REMATCH[4] <= 253 )) \
    || error "Invalid --container-subnet: $CONTAINER_SUBNET (expected a network like 10.231.250.0/24, prefix /8 to /30)"
CONTAINER_GATEWAY="${BASH_REMATCH[1]}.${BASH_REMATCH[2]}.${BASH_REMATCH[3]}.$(( BASH_REMATCH[4] + 1 ))"

ask() {  # ask <varname> <prompt> [default]  – honours --yes
    local __var="$1" __prompt="$2" __def="${3:-}" __val
    if [[ -n "${!__var:-}" ]]; then return; fi
    if [[ "$ASSUME_YES" == "yes" ]]; then printf -v "$__var" '%s' "$__def"; return; fi
    if [[ -n "$__def" ]]; then read -rp "  $__prompt [$__def]: " __val; else read -rp "  $__prompt: " __val; fi
    printf -v "$__var" '%s' "${__val:-$__def}"
}

# ── Root-Check ────────────────────────────────────────────────────
[[ $EUID -ne 0 ]] && error "Please run as root or with sudo."

# ── Package manager detection ─────────────────────────────────────
detect_pkg_mgr() {
    for pm in apt-get dnf zypper pacman apk; do
        command -v "$pm" &>/dev/null && { echo "$pm"; return; }
    done
    echo "none"
}
PKG_MGR="$(detect_pkg_mgr)"

# ── Runtime-Detection ─────────────────────────────────────────────
detect_runtime() {
    case "$RUNTIME" in
        podman|docker|native) echo "$RUNTIME"; return;;
    esac
    if command -v podman &>/dev/null; then echo "podman"; return; fi
    if command -v docker &>/dev/null && docker info &>/dev/null; then echo "docker"; return; fi
    echo "native"
}

# Compose output without secret values. podman-compose prints the podman commands it
# runs, including '-e POSTGRES_PASSWORD=...'; the name stays, the value is hidden.
# Also hidden: the password in a connection URL (scheme://user:***@host) and in
# SQL (PASSWORD '***', e.g. in a psql error that quotes the statement).
hide_secrets() {
    sed -E -e "s/([A-Za-z0-9_]*(PASSWORD|SECRET|SALT|TOKEN|_KEY|_KEK)[A-Za-z0-9_]*=)[^ ,'\"]+/\1***/g" \
        -e "s#(://[^:/@[:space:]]+:)[^@[:space:]]+@#\1***@#g" \
        -e "s/(PASSWORD[[:space:]]+')([^']|'')*'?/\1***'/Ig"
}

compose_cmd() {  # echo the matching compose command for the selected runtime
    if [[ "$RUNTIME_EFF" == "podman" ]]; then
        if command -v podman-compose &>/dev/null; then echo "podman-compose";
        elif podman compose version &>/dev/null 2>&1; then echo "podman compose";
        else echo ""; fi
    else
        if docker compose version &>/dev/null 2>&1; then echo "docker compose";
        elif command -v docker-compose &>/dev/null; then echo "docker-compose";
        else echo ""; fi
    fi
}

# Container runtime that holds the database of the existing installation: the
# one that has the compose volume of the database. Prints docker or podman;
# exit 1 if no runtime or both have it.
installed_runtime() {
    local vol found=()
    vol="$DB_VOLUME"
    command -v docker &>/dev/null && docker volume inspect "$vol" &>/dev/null && found+=(docker)
    command -v podman &>/dev/null && podman volume inspect "$vol" &>/dev/null && found+=(podman)
    [[ ${#found[@]} -eq 1 ]] || return 1
    echo "${found[0]}"
}

# Runtime for --update. A container installation keeps its runtime: on a host with
# Docker and Podman, auto-detection would pick Podman and start a second stack with
# an empty database next to the Docker one. Runs in $(...): errors go to stderr.
update_runtime() {
    local have
    if [[ ! -f "$INSTALL_DIR/compose.yml" ]]; then
        [[ "$RUNTIME" == auto ]] && echo native || echo "$RUNTIME"
        return 0
    fi
    if have="$(installed_runtime)"; then
        [[ "$RUNTIME" == auto || "$RUNTIME" == "$have" ]] \
            || error "The database of this installation is in ${have}, not ${RUNTIME}. Run --update with --runtime ${have}." >&2
        echo "$have"
        return 0
    fi
    case "$RUNTIME" in
        docker|podman) echo "$RUNTIME";;
        *) error "Cannot tell whether this installation runs with Docker or Podman (database volume $DB_VOLUME found in neither or in both). Run --update with --runtime docker or --runtime podman." >&2;;
    esac
}

# ── Input ─────────────────────────────────────────────────────────
header "$PRODUCT Setup"
echo ""
info "Package manager: ${PKG_MGR}"
RUNTIME_EFF="$(detect_runtime)"
# an update keeps the runtime of the installation (update_runtime, below)
[[ "$UPDATE" == "yes" ]] || info "Runtime:         ${RUNTIME_EFF}$( [[ "$RUNTIME" == auto ]] && echo ' (auto-detected)' )"
echo ""

if [[ "$UPDATE" == "yes" ]]; then
    # Update: no questions. Domain, TLS, nginx, secrets, DB password and the
    # setup token of the existing installation stay as they are.
    [[ -f "$INSTALL_DIR/backend/.env" ]] || error "No installation found in $INSTALL_DIR (backend/.env is missing)."
    RUNTIME_EFF="$(update_runtime)"
    info "Updating the existing installation in $INSTALL_DIR (runtime: $RUNTIME_EFF)"
    if [[ "$ASSUME_YES" != "yes" ]]; then
        read -rp "  Continue? [y/N]: " CONFIRM
        [[ "${CONFIRM,,}" != 'y' ]] && { echo "Aborted."; exit 0; }
    fi
else
    # A fresh install writes a new .env (SECRET_KEY, HMAC_SALT): on an existing
    # installation that would invalidate every API key and device hash.
    [[ -f "$INSTALL_DIR/backend/.env" ]] \
        && error "Existing installation found in $INSTALL_DIR. Use --update (a fresh install would replace SECRET_KEY and HMAC_SALT)."

    ask DOMAIN    "Domain (e.g. antipastar.example.com)"
    ask SERVER_IP "Additional server IP (optional, press Enter to skip)" " "
    SERVER_IP="${SERVER_IP// /}"
    [[ -z "$DOMAIN" ]] && error "Domain must not be empty."

    if [[ -z "$TLS_MODE" ]]; then
        echo ""
        echo "  TLS certificate mode:"
        echo "    1) own certificate (provide fullchain + privkey)"
        echo "    2) Let's Encrypt (certbot; requires public DNS + ports 80/443)"
        echo "    3) self-signed (internal / testing)"
        echo "    4) behind a proxy that terminates TLS (gateway, Cloudflare, load balancer)"
        if [[ "$ASSUME_YES" == "yes" ]]; then TLS_MODE="selfsigned"; else
            read -rp "  Choice [1/2/3/4] (default: 3): " __tls
            case "${__tls:-3}" in 1) TLS_MODE="own";; 2) TLS_MODE="letsencrypt";; 4) TLS_MODE="proxy";; *) TLS_MODE="selfsigned";; esac
        fi
    fi

    case "$TLS_MODE" in
        own)
            ask CERT_FULLCHAIN "Path to fullchain.pem"
            ask CERT_KEY       "Path to privkey.pem"
            [[ -f "$CERT_FULLCHAIN" ]] || error "Certificate not found: $CERT_FULLCHAIN"
            [[ -f "$CERT_KEY"       ]] || error "Private key not found: $CERT_KEY"
            ;;
        letsencrypt)
            ask LE_EMAIL "Contact email for Let's Encrypt"
            [[ -z "$LE_EMAIL" ]] && error "Let's Encrypt requires a contact email."
            ;;
        selfsigned) ;;
        proxy)
            ask TRUSTED_PROXY "IP of the upstream proxy (for real client IPs, Enter = none)" " "
            TRUSTED_PROXY="${TRUSTED_PROXY// /}"
            ;;
        *) error "Invalid TLS mode: $TLS_MODE (own|letsencrypt|selfsigned|proxy)";;
    esac

    # DB password: generate a cryptographically random one if not provided
    if [[ -z "$DB_PASS" ]]; then
        DB_PASS="$(openssl rand -hex 24 2>/dev/null || head -c18 /dev/urandom | base64 | tr -dc 'a-zA-Z0-9')"
    fi

    PROTO="https"  # The phase 1 installer always terminates TLS at the reverse proxy

    echo ""
    info "Domain:    $DOMAIN"
    [[ -n "$SERVER_IP" ]] && info "Server-IP: $SERVER_IP"
    info "Runtime:   $RUNTIME_EFF"
    info "TLS:       $TLS_MODE"
    [[ -n "$TRUSTED_PROXY" ]] && info "Proxy:     $TRUSTED_PROXY ($REAL_IP_HEADER)"
    echo ""
    if [[ "$ASSUME_YES" != "yes" ]]; then
        read -rp "  Continue? [y/N]: " CONFIRM
        [[ "${CONFIRM,,}" != 'y' ]] && { echo "Aborted."; exit 0; }
    fi
fi

# ── Reverse proxy: nginx site + TLS (on the host, for both paths) ──
# $1 = upstream (e.g. 127.0.0.1:8000). For containers the upstream points to the
# published app container port.
configure_nginx() {
    local upstream="$1"
    header "Configuring nginx reverse proxy"

    command -v nginx &>/dev/null || install_pkgs nginx
    mkdir -p /etc/nginx/sites-available /etc/nginx/sites-enabled /etc/nginx/conf.d

    cat > "/etc/nginx/conf.d/${SLUG}_limit.conf" << 'LIMITEOF'
limit_req_zone $binary_remote_addr zone=auth_limit:10m rate=5r/m;
LIMITEOF

    # Provide TLS material depending on the mode
    local ssl_cert ssl_key
    case "$TLS_MODE" in
        own)
            ssl_cert="$CERT_FULLCHAIN"; ssl_key="$CERT_KEY"
            ;;
        selfsigned)
            mkdir -p "$CONF_DIR/tls"
            ssl_cert=$CONF_DIR/tls/fullchain.pem
            ssl_key=$CONF_DIR/tls/privkey.pem
            if [[ ! -f "$ssl_cert" ]]; then
                openssl req -x509 -nodes -newkey rsa:2048 -days 825 \
                    -keyout "$ssl_key" -out "$ssl_cert" \
                    -subj "/CN=${DOMAIN}" \
                    -addext "subjectAltName=DNS:${DOMAIN}${SERVER_IP:+,IP:$SERVER_IP}" 2>/dev/null
                chmod 600 "$ssl_key"
                success "Self-signed certificate created"
            fi
            ;;
        letsencrypt|proxy)
            # letsencrypt: HTTP site first (ACME challenge), certbot adds TLS.
            # proxy: TLS terminates upstream, HTTP only here.
            ssl_cert=""; ssl_key=""
            ;;
    esac

    # Pass through the upstream proto; without an upstream proxy our own scheme applies
    cat > "/etc/nginx/conf.d/${SLUG}_proto.conf" << 'PROTOEOF'
map $http_x_forwarded_proto $pg_fwd_proto {
    default $scheme;
    "~.+"   $http_x_forwarded_proto;
}
PROTOEOF

    # Real client IP behind an upstream proxy (affects limit_req and X-Forwarded-For).
    # Forwarded headers are only trusted from the configured --trusted-proxy. The
    # backend always gets exactly one X-Forwarded-For value, $remote_addr: the real
    # client (resolved via real_ip) or, without a trusted proxy, the TCP peer.
    # Client-supplied X-Forwarded-For is never passed on.
    local real_ip=""
    if [[ "$TLS_MODE" == "proxy" && -n "$TRUSTED_PROXY" ]]; then
        local ip
        for ip in ${TRUSTED_PROXY//,/ }; do real_ip+="    set_real_ip_from ${ip};"$'\n'; done
        real_ip+="    real_ip_header ${REAL_IP_HEADER};"$'\n'"    real_ip_recursive on;"
    fi

    if [[ "$TLS_MODE" == "proxy" ]]; then
        cat > "/etc/nginx/sites-available/$SLUG" << NGINXEOF
# TLS terminates at the upstream proxy. No redirect to https: the proxy talks to
# this box over HTTP, so a redirect would point to the internal address.
server {
    listen 80 default_server;
    server_name ${DOMAIN} ${SERVER_IP} _;
${real_ip}

    location ~ ^/api/v1/auth/(login|ldap/login)\$ {
        limit_req zone=auth_limit burst=3 nodelay;
        proxy_pass         http://${upstream};
        proxy_set_header   Host \$host;
        proxy_set_header   X-Real-IP \$remote_addr;
        proxy_set_header   X-Forwarded-For \$remote_addr;
        proxy_set_header   X-Forwarded-Proto \$pg_fwd_proto;
    }
    location /api/ {
        proxy_pass         http://${upstream};
        proxy_set_header   Host \$host;
        proxy_set_header   X-Real-IP \$remote_addr;
        proxy_set_header   X-Forwarded-For \$remote_addr;
        proxy_set_header   X-Forwarded-Proto \$pg_fwd_proto;
        proxy_read_timeout 30s;
        client_max_body_size 512k;
    }
    location / {
        proxy_pass         http://${upstream};
        proxy_set_header   Host \$host;
        proxy_set_header   X-Forwarded-Proto \$pg_fwd_proto;
    }
}
NGINXEOF
    elif [[ -n "$ssl_cert" ]]; then
        cat > "/etc/nginx/sites-available/$SLUG" << NGINXEOF
server {
    listen 80;
    server_name ${DOMAIN} ${SERVER_IP};
    return 301 https://\$host\$request_uri;
}
server {
    listen 443 ssl http2;
    server_name ${DOMAIN} ${SERVER_IP};

    ssl_certificate     ${ssl_cert};
    ssl_certificate_key ${ssl_key};
    ssl_protocols TLSv1.2 TLSv1.3;

    location ~ ^/api/v1/auth/(login|ldap/login)\$ {
        limit_req zone=auth_limit burst=3 nodelay;
        proxy_pass         http://${upstream};
        proxy_set_header   Host \$host;
        proxy_set_header   X-Real-IP \$remote_addr;
        proxy_set_header   X-Forwarded-For \$remote_addr;
        proxy_set_header   X-Forwarded-Proto \$scheme;
    }
    location /api/ {
        proxy_pass         http://${upstream};
        proxy_set_header   Host \$host;
        proxy_set_header   X-Real-IP \$remote_addr;
        proxy_set_header   X-Forwarded-For \$remote_addr;
        proxy_set_header   X-Forwarded-Proto \$scheme;
        proxy_read_timeout 30s;
        client_max_body_size 512k;
    }
    location / {
        proxy_pass         http://${upstream};
        proxy_set_header   Host \$host;
        proxy_set_header   X-Forwarded-Proto \$scheme;
    }
}
NGINXEOF
    else
        # Let's Encrypt: HTTP-only site, certbot adds TLS + redirect itself.
        cat > "/etc/nginx/sites-available/$SLUG" << NGINXEOF
server {
    listen 80;
    server_name ${DOMAIN} ${SERVER_IP};

    location ~ ^/api/v1/auth/(login|ldap/login)\$ {
        limit_req zone=auth_limit burst=3 nodelay;
        proxy_pass http://${upstream};
        proxy_set_header Host \$host;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
    location /api/ {
        proxy_pass http://${upstream};
        proxy_set_header Host \$host;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-Forwarded-Proto \$scheme;
        client_max_body_size 512k;
    }
    location / {
        proxy_pass http://${upstream};
        proxy_set_header Host \$host;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
}
NGINXEOF
    fi

    ln -sf "/etc/nginx/sites-available/$SLUG" "/etc/nginx/sites-enabled/$SLUG"
    rm -f /etc/nginx/sites-enabled/default 2>/dev/null || true
    # On distros without sites-enabled (RHEL/SUSE), include via conf.d
    if ! grep -rq 'sites-enabled' /etc/nginx/nginx.conf 2>/dev/null; then
        ln -sf "/etc/nginx/sites-available/$SLUG" "/etc/nginx/conf.d/$SLUG.conf"
    fi

    nginx -t && { systemctl reload nginx 2>/dev/null || systemctl restart nginx 2>/dev/null || nginx -s reload; }
    success "nginx configured"

    if [[ "$TLS_MODE" == "letsencrypt" ]]; then
        header "Let's Encrypt"
        install_pkgs certbot python3-certbot-nginx || warn "certbot installation failed"
        certbot --nginx -d "$DOMAIN" --non-interactive --agree-tos -m "$LE_EMAIL" --redirect \
            && success "Let's Encrypt certificate issued" \
            || warn "certbot failed – run manually: certbot --nginx -d $DOMAIN"
    fi
}

# ── Package installation (distro-agnostic) ────────────────────────
install_pkgs() {
    case "$PKG_MGR" in
        apt-get) apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@";;
        dnf)     dnf install -y -q "$@";;
        zypper)  zypper --non-interactive install "$@";;
        pacman)  pacman -Sy --noconfirm "$@";;
        apk)     apk add --no-cache "$@";;
        *)       warn "No supported package manager – please install manually: $*"; return 1;;
    esac
}

# ==================================================================
#  CONTAINER PATH
# ==================================================================
# Build context filter. Generated (like the Dockerfile) because hidden top-level
# entries are not copied into $INSTALL_DIR. Keeps secrets out of image layers:
# the app gets its configuration from compose (env_file), never from a file in the image.
write_dockerignore() {
    cat > "$INSTALL_DIR/.dockerignore" << 'IGNOREEOF'
.env
.env.*
**/.env
**/.env.*
extension/config.js
SETUP_TOKEN
.git
**/node_modules
**/__pycache__
**/.pytest_cache
docs/
venv/
python/
compose.yml
Dockerfile
.dockerignore
IGNOREEOF
}

write_dockerfile() {  # multi-stage: build dashboard → python runtime
    write_dockerignore
    local prebuilt=0
    dashboard_prebuilt && prebuilt=1
    {
    # Source checkout: build the dashboard in a Node stage. A release package
    # ships the build in backend/static, which 'COPY backend/' takes along.
    [[ "$prebuilt" == 1 ]] || cat << 'DOCKEREOF'
# Build stage for the dashboard (source checkout only)
FROM docker.io/library/node:26-alpine AS dashboard
WORKDIR /build
COPY dashboard/package*.json ./
RUN npm ci || npm install
COPY dashboard/ ./
RUN npm run build

DOCKEREOF
    cat << 'DOCKEREOF'
# Python runtime
FROM docker.io/library/python:3.13-slim
# Unprivileged app user. The UID must match CONTAINER_UID in install.sh, which
# owns the bind-mounted token directory on the host.
ARG APP_UID=10001
RUN groupadd --system --gid ${APP_UID} app \
    && useradd --system --uid ${APP_UID} --gid app --no-create-home \
       --shell /usr/sbin/nologin app
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends libpq5 curl \
    && rm -rf /var/lib/apt/lists/*
COPY backend/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
# Code stays root-owned and read-only for the app user
COPY backend/ ./
COPY extension/ /extension/
DOCKEREOF
    [[ "$prebuilt" == 1 ]] || cat << 'DOCKEREOF'
# Vite writes the dashboard build to ../backend/static (relative to the dashboard dir).
# In the build stage that is /backend/static.
COPY --from=dashboard /backend/static/ ./static/
DOCKEREOF
    cat << 'DOCKEREOF'
RUN python -m compileall -q /app
ENV PYTHONDONTWRITEBYTECODE=1
USER app
EXPOSE 8000
# Only the server: migrations run before the start in a one-off container with
# the owner login (install.sh, container_db_steps). The app login cannot migrate.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "2"]
DOCKEREOF
    } > "$INSTALL_DIR/Dockerfile"
    if [[ "$prebuilt" == 1 ]]; then
        success "Dashboard: build from the release package"
    else
        info "Dashboard: built in the image (Node.js build stage)"
    fi
}

install_container() {
    header "Container installation (${RUNTIME_EFF})"
    local CT="$RUNTIME_EFF"

    install_app_files

    # .env for the app container: uvicorn trusts X-Forwarded-For only from the
    # host nginx, which reaches the container from the gateway of the compose network.
    # It holds the app login only; the superuser password stays in compose.yml, the
    # owner login in $MIGRATION_ENV_DIR/migration.env.
    APP_DB_PASS="$(new_db_password)"
    FWD_ALLOW_IPS="$CONTAINER_GATEWAY" write_env "db" "5432"

    # Host directory for the SETUP_TOKEN, bind-mounted read-write so the app can
    # delete the token after setup (podman refuses missing bind sources).
    prepare_container_state_dir

    write_dockerfile
    apply_permissions
    write_compose

    local COMPOSE; COMPOSE="$(compose_cmd)"
    if [[ -z "$COMPOSE" ]]; then
        warn "No compose tool found for $CT – attempting installation"
        if [[ "$CT" == "podman" ]]; then install_pkgs podman-compose || true
        else install_pkgs docker-compose-plugin || install_pkgs docker-compose || true; fi
        COMPOSE="$(compose_cmd)"
        [[ -z "$COMPOSE" ]] && error "compose not available – please install podman-compose or docker compose."
    fi

    info "Building images ($COMPOSE)…"
    ( cd "$INSTALL_DIR" && $COMPOSE -p "$COMPOSE_PROJECT" -f compose.yml build ) 2>&1 | hide_secrets
    # Database first: owner, app login and the schema before the app starts
    start_db_container ""
    ensure_container_owner
    header "Database login of the application"
    create_app_db_role "$APP_DB_PASS" "$CONTAINER_OWNER_USER"
    success "Database role $APP_DB_USER ready"
    container_db_steps
    info "Starting containers ($COMPOSE)…"
    ( cd "$INSTALL_DIR" && $COMPOSE -p "$COMPOSE_PROJECT" -f compose.yml up -d ) 2>&1 | hide_secrets
    success "Containers running"

    configure_nginx "127.0.0.1:8000"
}

# compose.yml (install and update). The app network has a fixed subnet so that
# the address the host nginx connects from (the network gateway) is known:
# FORWARDED_ALLOW_IPS trusts exactly that address, never '*'.
write_compose() {
    install -m 600 /dev/null "$INSTALL_DIR/compose.yml"   # contains the DB password
    cat > "$INSTALL_DIR/compose.yml" << COMPOSEEOF
# compose-project: ${COMPOSE_PROJECT}
# Written by install.sh. Use: cd ${INSTALL_DIR} && <compose> -p ${COMPOSE_PROJECT} -f compose.yml ...
services:
  db:
    image: docker.io/library/postgres:16-alpine
    environment:
      POSTGRES_USER: pastegate
      POSTGRES_PASSWORD: ${DB_PASS}
      POSTGRES_DB: pastegate
    volumes:
      - ${COMPOSE_PROJECT}_db:/var/lib/postgresql/data
    networks: [${COMPOSE_PROJECT}]
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U pastegate"]
      interval: 5s
      timeout: 5s
      retries: 10
    restart: unless-stopped
  app:
    build:
      context: .
      dockerfile: Dockerfile
    env_file: ./backend/.env
    depends_on:
      db:
        condition: service_healthy
    ports:
      - "127.0.0.1:8000:8000"
    volumes:
      - ${STATE_DIR}:/var/lib/${SLUG}:Z
      - ${SIEM_LOG_DIR}:/var/log/${SLUG}:Z
    networks: [${COMPOSE_PROJECT}]
    restart: unless-stopped
networks:
  ${COMPOSE_PROJECT}:
    ipam:
      config:
        - subnet: ${CONTAINER_SUBNET}
          gateway: ${CONTAINER_GATEWAY}
volumes:
  ${COMPOSE_PROJECT}_db:
COMPOSEEOF
}

# The app runs as CONTAINER_UID (rootful podman/docker: same UID on the host),
# so the bind-mounted token directory belongs to that UID. ':Z' in compose.yml
# gives it the container's SELinux label (no-op without SELinux).
prepare_container_state_dir() {
    mkdir -p "$STATE_DIR"
    chown -R "$CONTAINER_UID:$CONTAINER_UID" "$STATE_DIR"
    chmod 700 "$STATE_DIR"
    # SIEM files: written by the app user, readable for root on the host (agent)
    mkdir -p "$SIEM_LOG_DIR"
    chown -R "$CONTAINER_UID:$CONTAINER_UID" "$SIEM_LOG_DIR"
    chmod 750 "$SIEM_LOG_DIR"
}

# Update of a container installation: the DB password (from the existing
# compose.yml) and .env stay, except that DATABASE_URL moves to the app login;
# compose.yml itself is regenerated.
# Order: dump → owner role, database and object owners → app login (role, .env)
# → build → migrate → check-db → start.
update_container() {
    header "Container update (${RUNTIME_EFF})"
    local COMPOSE; COMPOSE="$(compose_cmd)"
    [[ -z "$COMPOSE" ]] && error "compose not available – please install podman-compose or docker compose."
    [[ -f "$INSTALL_DIR/compose.yml" ]] || error "$INSTALL_DIR/compose.yml not found – not a container installation?"
    DB_PASS="$(sed -n 's/^ *POSTGRES_PASSWORD: *//p' "$INSTALL_DIR/compose.yml" | head -1)"
    [[ -n "$DB_PASS" ]] || error "POSTGRES_PASSWORD not found in $INSTALL_DIR/compose.yml."

    # Backup before anything is replaced, with the existing compose.yml. The app is
    # stopped first so that the dump has its last writes; migrations run only
    # after the dump.
    prepare_update_backup_dir
    start_db_container
    check_backup_space
    info "Stopping the app container for the backup…"
    APP_STOPPED_BY_UPDATE=yes   # until files are replaced, a failure starts it again
    ( cd "$INSTALL_DIR" && $COMPOSE -p "$COMPOSE_PROJECT" -f compose.yml stop app ) 2>&1 | hide_secrets \
        || error "Could not stop the app container – nothing was changed."
    if ! pre_update_dump; then
        APP_STOPPED_BY_UPDATE=no   # started again here, not by on_update_exit
        if ( cd "$INSTALL_DIR" && $COMPOSE -p "$COMPOSE_PROJECT" -f compose.yml start app ) 2>&1 | hide_secrets; then
            error "The backup before the update failed – the update was not started, the app container runs again."
        fi
        warn "The app container did not start again – start it with: cd \"$INSTALL_DIR\" && $COMPOSE -p $COMPOSE_PROJECT -f compose.yml start app"
        error "The backup before the update failed – the update was not started."
    fi

    # Installation of the former name: new paths (undone on a failure)
    migrate_legacy_layout

    # From here on the old files are gone: a failure leaves the app stopped
    CODE_REPLACED=yes
    install_app_files
    prepare_container_state_dir
    # Older versions trusted X-Forwarded-For from everyone ('*')
    sed -i "s/^FORWARDED_ALLOW_IPS=.*/FORWARDED_ALLOW_IPS=${CONTAINER_GATEWAY}/" "$INSTALL_DIR/backend/.env"

    write_dockerfile
    apply_permissions
    ensure_env_secret INTEGRATIONS_KEY
    ensure_env_secret DATA_KEK   # before the migration: app.cli migrate needs it
    # The db container still runs from the backup: roles, owners and .env before the rebuild
    ensure_container_owner
    ensure_app_db_login container
    write_compose

    info "Rebuilding images and restarting containers ($COMPOSE)…"
    info "The app stays down until the new image is built and started (stopped for the backup)."
    # 'down' (containers + network, never volumes) before 'up': otherwise compose may
    # keep a network with an old subnet, and FORWARDED_ALLOW_IPS would not match it.
    ( cd "$INSTALL_DIR" && $COMPOSE -p "$COMPOSE_PROJECT" -f compose.yml build \
        && $COMPOSE -p "$COMPOSE_PROJECT" -f compose.yml down ) 2>&1 | hide_secrets
    DB_CONTAINER=""   # removed by 'down'
    start_db_container " – the app container stays stopped."
    container_db_steps
    ( cd "$INSTALL_DIR" && $COMPOSE -p "$COMPOSE_PROJECT" -f compose.yml up -d ) 2>&1 | hide_secrets
    success "Containers running"
}

# compose_app_step <shell command> [<stdin line>]: runs the command in a one-off
# app container (no dependencies, no published ports, no terminal) before the app
# starts, with backend/.env (the app login only). A secret the command needs goes
# in as one line on stdin (printf is a shell builtin): never on a command line,
# where the host process list would show it. Neither '-e NAME=value' nor
# '-e NAME' works for that: podman-compose 1.0.3, 1.0.6 and 1.6 put every
# environment value on the podman command line, and they reject '-e NAME'
# without a value. All of them and docker compose keep stdin open for 'run'
# (podman run -i). Output goes through hide_secrets. The exit code is printed by
# the command itself and read from the output: podman-compose 1.0.3 (Ubuntu
# 22.04) does not pass on the exit code of 'run'. The marker line carries the
# code; the echoed command line only has the unexpanded '$?'.
compose_app_step() {
    local cmd="$1" input="${2-}" out
    out="$( cd "$INSTALL_DIR" && if [[ -n "$input" ]]; then printf '%s\n' "$input"; fi \
        | $COMPOSE -p "$COMPOSE_PROJECT" -f compose.yml run --rm --no-deps -T app \
            sh -c "$cmd"'; echo "antipastar-step-exit=$?"' 2>&1 )" || true
    printf '%s\n' "$out" | grep -v '^antipastar-step-exit=' | hide_secrets || true
    printf '%s\n' "$out" | grep -qx 'antipastar-step-exit=0'
}

# Container: migrations, then the check of the app login and the schema, each in
# a one-off container before the app starts (the image CMD does not migrate).
# Only the migration container gets the owner login (pastegate_owner, from
# $MIGRATION_ENV_DIR/migration.env) on stdin, kept in memory by app.cli migrate;
# check-db runs with the app login alone, like the app.
container_db_steps() {
    local url
    header "Database migrations"
    url="$(read_migration_url)" || error "Cannot read the owner login – the app container stays stopped."
    [[ -n "$url" ]] || error "No owner login in $MIGRATION_ENV_DIR/migration.env – the app container stays stopped."
    compose_app_step 'python -m app.cli migrate --url-stdin' \
        "$url" \
        || error "Database migration failed – the app container stays stopped. Check the output above."
    success "Schema up to date"
    compose_app_step "python -m app.cli check-db" \
        || error "Database check failed – the app container stays stopped. Check the output above."
    success "Database login and schema checked"
}

# Python of the native runtime: the backend needs PY_MIN or newer.
# python_ok <interpreter> → exit 0 if it is new enough.
python_ok() {
    "$1" -c "import sys; sys.exit(0 if sys.version_info[:2] >= tuple(map(int, '$PY_MIN'.split('.'))) else 1)" 2>/dev/null
}

python_version() {
    "$1" -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null || echo "?"
}

# Node.js for the dashboard build (Vite needs NODE_MIN or newer).
node_ok() {
    command -v node &>/dev/null || return 1
    node -e "const [a, b] = process.versions.node.split('.').map(Number); const [x, y] = '$NODE_MIN'.split('.').map(Number); process.exit(a > x || (a === x && b >= y) ? 0 : 1)" 2>/dev/null
}

# A system Python that can hold the venv (PY_MIN or newer, with the venv module):
# python3 or a versioned interpreter, e.g. python3.11 from a distribution package.
# Prints its path; exit 1 if none.
system_python() {
    local py path
    for py in python3 python3.13 python3.12 python3.11; do
        path="$(command -v "$py" 2>/dev/null)" || continue
        python_ok "$path" && "$path" -c 'import ensurepip, venv' &>/dev/null && { echo "$path"; return 0; }
    done
    return 1
}

# uv target triple of this machine: x86_64/aarch64, glibc or musl.
uv_target() {
    local arch libc=gnu
    case "$(uname -m)" in
        x86_64|amd64)  arch=x86_64;;
        aarch64|arm64) arch=aarch64;;
        *) return 1;;
    esac
    if ls /lib/ld-musl-* &>/dev/null || ldd --version 2>&1 | grep -qi musl; then libc=musl; fi
    echo "${arch}-unknown-linux-${libc}"
}

# uv_sha256 <target>: the pinned SHA-256 of the uv release archive for <target>.
uv_sha256() {
    case "$1" in
        x86_64-unknown-linux-gnu)   echo "$UV_SHA256_X86_64_GNU";;
        aarch64-unknown-linux-gnu)  echo "$UV_SHA256_AARCH64_GNU";;
        x86_64-unknown-linux-musl)  echo "$UV_SHA256_X86_64_MUSL";;
        aarch64-unknown-linux-musl) echo "$UV_SHA256_AARCH64_MUSL";;
        *) return 1;;
    esac
}

# fetch_uv <dir>: the pinned uv release for this machine into <dir>, checked
# against uv_sha256 before it is unpacked. Prints the path of the uv binary;
# exit 1 on any failure.
fetch_uv() {
    local dir="$1" target want got archive
    target="$(uv_target)" || { warn "No uv build for this architecture ($(uname -m))" >&2; return 1; }
    want="$(uv_sha256 "$target")"
    [[ "$want" =~ ^[0-9a-f]{64}$ ]] || { warn "No checksum for uv on ${target}" >&2; return 1; }
    command -v curl &>/dev/null || { warn "curl is needed to download uv" >&2; return 1; }
    archive="$dir/uv-${target}.tar.gz"
    curl -fsSL --proto '=https' --tlsv1.2 -o "$archive" \
        "https://github.com/astral-sh/uv/releases/download/${UV_VERSION}/uv-${target}.tar.gz" \
        || { warn "Could not download uv ${UV_VERSION} from github.com" >&2; return 1; }
    got="$(sha256sum "$archive" | cut -d' ' -f1)"
    if [[ "$got" != "$want" ]]; then
        warn "Checksum mismatch for uv-${target}.tar.gz: expected ${want}, got ${got}" >&2
        return 1
    fi
    tar -xzf "$archive" -C "$dir" "uv-${target}/uv" || return 1
    echo "$dir/uv-${target}/uv"
}

# Interpreter for the venv, in VENV_PYTHON: a system Python of at least PY_MIN
# (no download), otherwise exactly PY_MANAGED from uv in $INSTALL_DIR/python
# (root-owned, kept on update, removed with the installation). uv itself only
# lives in a temporary directory.
provide_python() {
    if VENV_PYTHON="$(system_python)"; then
        info "Using the system Python $(python_version "$VENV_PYTHON") ($VENV_PYTHON)"
        return 0
    fi
    info "No Python ${PY_MIN} or newer found (python3: $(python_version python3)) – providing Python ${PY_MANAGED} with uv ${UV_VERSION}…"
    local boot uv_bin
    boot="$(mktemp -d)"
    VENV_PYTHON=""
    if uv_bin="$(fetch_uv "$boot")"; then
        local uv=(env UV_PYTHON_INSTALL_DIR="$INSTALL_DIR/python" UV_CACHE_DIR="$boot/cache" UV_NO_CONFIG=1 "$uv_bin")
        if "${uv[@]}" python install --no-bin "$PY_MANAGED" >/dev/null 2>&1; then
            VENV_PYTHON="$("${uv[@]}" python find --managed-python --no-project "$PY_MANAGED" 2>/dev/null || true)"
        else
            warn "uv could not install Python ${PY_MANAGED} (download from github.com/astral-sh/python-build-standalone)"
        fi
    fi
    rm -rf "$boot"
    if [[ -z "$VENV_PYTHON" ]] || ! python_ok "$VENV_PYTHON"; then
        error "No Python ${PY_MIN} or newer available. Either install one from your distribution
       (e.g. Ubuntu 22.04: sudo apt-get install python3.11 python3.11-venv) and run this
       command again – it is used without any download – or allow HTTPS access to github.com
       for the pinned uv ${UV_VERSION} and Python ${PY_MANAGED}, or use the container runtime
       (--runtime podman or --runtime docker)."
    fi
    success "Python $(python_version "$VENV_PYTHON") provided in $INSTALL_DIR/python"
}

# Release packages ship the dashboard build: backend/static with a build-info.json
# of the same version as dashboard/package.json. Only a source checkout (no or an
# outdated build) needs Node.js to build it.
dashboard_prebuilt() {
    local info="$SRC_DIR/backend/static/build-info.json" want got
    [[ -f "$info" && -f "$SRC_DIR/backend/static/index.html" ]] || return 1
    want="$(sed -n 's/^ *"version": *"\([^"]*\)".*/\1/p' "$SRC_DIR/dashboard/package.json" | head -1)"
    got="$(sed -n 's/.*"version": *"\([^"]*\)".*/\1/p' "$info" | head -1)"
    [[ -n "$want" && "$want" == "$got" ]]
}

build_dashboard() {
    if dashboard_prebuilt; then
        success "Dashboard: build from the release package"
        return 0
    fi
    header "Building dashboard"
    ( cd "$INSTALL_DIR/dashboard" && npm install --silent && npm run build --silent )
    success "Dashboard built"
}

# ==================================================================
#  NATIVE PATH
# ==================================================================
install_native() {
    header "Native installation (package manager: ${PKG_MGR})"
    [[ "$PKG_MGR" == "none" ]] && error "No supported package manager and no container runtime found."

    header "Installing system packages"
    case "$PKG_MGR" in
        apt-get) install_pkgs python3 python3-pip python3-venv postgresql postgresql-contrib nginx curl git unzip zip openssl;;
        dnf)     install_pkgs python3 python3-pip postgresql-server postgresql nginx curl git unzip zip openssl;;
        zypper)  install_pkgs python3 python3-pip postgresql-server postgresql nginx curl git unzip zip openssl;;
        pacman)  install_pkgs python python-pip postgresql nginx curl git unzip zip openssl;;
        apk)     install_pkgs python3 py3-pip postgresql postgresql-contrib nginx curl git unzip zip openssl;;
    esac
    success "System packages installed"
    provide_python

    # Node.js only for a source checkout (release packages ship the dashboard build)
    if ! dashboard_prebuilt; then
        if ! node_ok; then
            info "Installing Node.js ${NODE_INSTALL} for the dashboard build…"
            if [[ "$PKG_MGR" == "apt-get" ]]; then
                curl -fsSL "https://deb.nodesource.com/setup_${NODE_INSTALL}.x" | bash - && install_pkgs nodejs
            elif [[ "$PKG_MGR" == "dnf" ]]; then
                curl -fsSL "https://rpm.nodesource.com/setup_${NODE_INSTALL}.x" | bash - && install_pkgs nodejs
            else
                install_pkgs nodejs npm || true
            fi
        fi
        node_ok || error "Node.js ${NODE_MIN} or newer is needed to build the dashboard of a source checkout, found $(node -v 2>/dev/null || echo 'none'). Install it or use a release package."
        success "Node.js $(node -v) ready"
    fi

    # Initialize PostgreSQL (distro-specific, best effort)
    header "Setting up PostgreSQL"
    case "$PKG_MGR" in
        dnf|zypper) [[ -d /var/lib/pgsql/data/base ]] || postgresql-setup --initdb 2>/dev/null || \
                    su - postgres -c "initdb -D /var/lib/pgsql/data" 2>/dev/null || true;;
        pacman)     [[ -d /var/lib/postgres/data/base ]] || su - postgres -c "initdb -D /var/lib/postgres/data" 2>/dev/null || true;;
    esac
    systemctl enable --now postgresql 2>/dev/null || { service postgresql start 2>/dev/null || true; }

    sudo -u postgres psql -v ON_ERROR_STOP=0 -c "
      DO \$\$ BEGIN
        IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='pastegate') THEN
          CREATE ROLE pastegate LOGIN PASSWORD '${DB_PASS}';
        ELSE ALTER ROLE pastegate PASSWORD '${DB_PASS}'; END IF;
      END \$\$;" 2>/dev/null
    sudo -u postgres psql -tc "SELECT 1 FROM pg_database WHERE datname='pastegate'" 2>/dev/null | grep -q 1 \
        || sudo -u postgres psql -c "CREATE DATABASE pastegate OWNER pastegate;" 2>/dev/null
    # The application's own login (DATABASE_URL); the owner only migrates, with
    # its login in the root-only migration.env
    APP_DB_PASS="$(new_db_password)"
    create_app_db_role "$APP_DB_PASS" pastegate
    write_migration_env "postgresql://pastegate:$(url_encode "$DB_PASS")@localhost:5432/pastegate"
    success "PostgreSQL configured (owner pastegate, application login $APP_DB_USER)"

    # System user with its own dedicated group (.env is group-readable for it,
    # so the group must not be shared with anyone else)
    getent group "$SERVICE" &>/dev/null || groupadd --system "$SERVICE"
    if ! id "$SERVICE" &>/dev/null; then
        useradd --system -g "$SERVICE" --no-create-home --shell /usr/sbin/nologin "$SERVICE" 2>/dev/null \
            || useradd --system -g "$SERVICE" --shell /sbin/nologin "$SERVICE" 2>/dev/null || true
    fi

    install_app_files
    apply_permissions   # before any installed code runs

    info "Setting up Python environment…"
    "$VENV_PYTHON" -m venv "$INSTALL_DIR/venv"
    "$INSTALL_DIR/venv/bin/pip" install --quiet --upgrade pip
    "$INSTALL_DIR/venv/bin/pip" install --quiet -r "$INSTALL_DIR/backend/requirements.txt"
    success "Python dependencies installed"

    build_dashboard

    write_env "localhost" "5432"
    apply_permissions   # .env root:<service group> 640, so the service user can read it

    header "Database schema"
    # Alembic is the only source of the schema: on the empty database 0001
    # creates the baseline, the later migrations bring it to head. Same command
    # as --update; it logs in as the owner (MIGRATION_DATABASE_URL on stdin).
    run_app_migrate || error "Database migration failed – check the output above."
    success "Schema created (alembic head)"
    run_check_db || error "Database check failed – check the output above."
    success "Database login and schema checked"

    compile_python
    apply_permissions
    write_service_unit
    write_logrotate
    systemctl enable "$SERVICE"
    restart_service

    configure_nginx "127.0.0.1:8000"
    setup_native_backup
}

# Update of a native installation: no packages, no nginx; existing secrets stay.
# Order: dump → app login (role, .env) → migrate → check-db → start.
update_native() {
    header "Native update"
    systemctl cat "$SERVICE" &>/dev/null || error "$SERVICE.service not found – not a native installation?"
    # Room for the pre-update dump, before anything is changed
    prepare_update_backup_dir
    check_backup_space

    # Prepare Python before anything is stopped or replaced. A venv of a Python
    # older than PY_MIN (e.g. Ubuntu 22.04: 3.10) is rebuilt with the system Python
    # if that is new enough, otherwise with Python PY_MANAGED from uv.
    local rebuild_venv=0
    if ! python_ok "$INSTALL_DIR/venv/bin/python3"; then
        info "The Python environment uses Python $(python_version "$INSTALL_DIR/venv/bin/python3"), $PRODUCT needs ${PY_MIN} or newer"
        provide_python
        rebuild_venv=1
    fi
    # --update installs no system packages: a source checkout needs a current
    # Node.js for the dashboard build (release packages ship the build)
    dashboard_prebuilt || node_ok || error "Node.js ${NODE_MIN} or newer is needed to build the dashboard of a source checkout, found $(node -v 2>/dev/null || echo 'none'). Use a release package (contains the build) or update Node.js and run the update again."

    # Nothing running as the service user may touch the tree while it is replaced
    # (before 0.1.1 the service owned backend/). The service is down until the end.
    SERVICE_STOPPED_BY_UPDATE=yes   # until the code is replaced, a failure starts it again
    systemctl stop "$SERVICE"
    if command -v pkill &>/dev/null; then pkill -KILL -u "$SERVICE" || true; fi

    # Dump with the service stopped (no more writes), before any file is replaced
    if ! pre_update_dump; then
        SERVICE_STOPPED_BY_UPDATE=no   # started again here, not by on_update_exit
        systemctl start "$SERVICE" \
            && error "The backup before the update failed – the update was not started, $SERVICE.service runs again."
        error "The backup before the update failed – the update was not started. $SERVICE.service did not start again – check: journalctl -u $SERVICE -n 50"
    fi

    # Installation of the former name: new paths, user and unit (undone on a failure)
    migrate_legacy_layout

    # From here on the old code is gone: a failure leaves the service stopped
    # (new code must never run against the old schema)
    CODE_REPLACED=yes
    install_app_files
    apply_permissions   # before any installed code runs
    ensure_env_secret INTEGRATIONS_KEY
    ensure_env_secret DATA_KEK   # before the migration: app.cli migrate needs it
    # The app gets its own login; the owner login moves to migration.env
    ensure_app_db_login native

    if [[ "$rebuild_venv" == 1 ]]; then
        info "Rebuilding the Python environment with Python $(python_version "$VENV_PYTHON")…"
        rm -rf "$INSTALL_DIR/venv"
        "$VENV_PYTHON" -m venv "$INSTALL_DIR/venv"
        "$INSTALL_DIR/venv/bin/pip" install --quiet --upgrade pip
    fi
    info "Updating Python dependencies…"
    "$INSTALL_DIR/venv/bin/pip" install --quiet -r "$INSTALL_DIR/backend/requirements.txt"
    success "Python dependencies updated"

    build_dashboard

    header "Database migrations"
    # Same command as the container start: Alembic to head (an unstamped schema
    # is stamped first) plus any later non-Alembic steps
    MIGRATION_STARTED=yes
    run_app_migrate \
        || error "Database migration failed – $SERVICE.service stays stopped. Check the output above."
    success "Schema up to date"
    # The app refuses to start with a wrong login or an old schema: say why here
    run_check_db \
        || error "Database check failed – $SERVICE.service stays stopped. Check the output above."
    success "Database login and schema checked"

    compile_python
    apply_permissions
    write_service_unit
    write_logrotate
    if [[ "$LEGACY_LAYOUT" == yes ]]; then
        systemctl enable --quiet "$SERVICE"   # also creates the alias of the old unit name
        setup_native_backup                   # the cron of the old name was moved away
    fi
    restart_service
}

# python -m app.cli migrate as the service user, as in the container's migration
# step. The owner login comes from the root-only migration.env and reaches the
# process on stdin only (printf is a shell builtin): never on a command line, in
# .env, in the process environment (/proc/<pid>/environ) or in the output.
run_app_migrate() {
    local url
    url="$(read_migration_url)" || return 1
    [[ -n "$url" ]] || { echo "No owner login (MIGRATION_DATABASE_URL) in $MIGRATION_ENV_DIR/migration.env"; return 1; }
    printf '%s\n' "$url" | run_as_service_user_stdin "$INSTALL_DIR/venv/bin/python3" -m app.cli migrate --url-stdin \
        2>&1 | hide_secrets
}

# python -m app.cli check-db: the app login owns no table, is no superuser, has
# no BYPASSRLS, the schema is at head and row-level security is forced. Prints
# one JSON object; exit 0 only when all is right.
run_check_db() {
    run_as_service_user "$INSTALL_DIR/venv/bin/python3" -m app.cli check-db 2>&1 | hide_secrets
}

# run_as_service_user <command...>: runs in $INSTALL_DIR/backend as the service
# user, without bytecode writes.
run_as_service_user() {
    local cmd=(env PYTHONDONTWRITEBYTECODE=1 "$@")
    if command -v runuser &>/dev/null; then
        # Own session, no stdin: the process must not get root's terminal (TIOCSTI)
        ( cd "$INSTALL_DIR/backend" && setsid -w runuser -u "$SERVICE" -- "${cmd[@]}" </dev/null )
    else
        ( cd "$INSTALL_DIR/backend" && setsid -w su -s /bin/sh "$SERVICE" -c "$(printf '%q ' "${cmd[@]}")" </dev/null )
    fi
}

# run_as_service_user_stdin <command...>: as run_as_service_user, for a command
# that reads stdin. Stdin must be a pipe, never a terminal (TIOCSTI); own session.
run_as_service_user_stdin() {
    [[ -p /dev/stdin ]] || error "run_as_service_user_stdin: stdin is not a pipe"
    local cmd=(env PYTHONDONTWRITEBYTECODE=1 "$@")
    if command -v runuser &>/dev/null; then
        ( cd "$INSTALL_DIR/backend" && setsid -w runuser -u "$SERVICE" -- "${cmd[@]}" )
    else
        ( cd "$INSTALL_DIR/backend" && setsid -w su -s /bin/sh "$SERVICE" -c "$(printf '%q ' "${cmd[@]}")" )
    fi
}

# Bytecode is compiled once as root: the service may not write into the code
# (PYTHONDONTWRITEBYTECODE=1, no ReadWritePaths).
compile_python() {
    "$INSTALL_DIR/venv/bin/python3" -m compileall -q "$INSTALL_DIR/backend" >/dev/null || true
}

# Permission model: code is owned by root and only readable for everyone else
# (dirs 755, files 644, executables 755). The service needs no writable path
# under $INSTALL_DIR – temp files go to PrivateTmp, the setup token to
# $STATE_DIR. Restricted: .env root:<service group> 640 (the app reads it) and the
# container's compose.yml root 600 (DB password).
# Symlinks are never passed to chmod: chmod would change the file they point to.
apply_permissions() {
    header "Setting permissions"
    local env="$INSTALL_DIR/backend/.env" compose="$INSTALL_DIR/compose.yml"
    local env_group=root env_mode=600
    if id "$SERVICE" &>/dev/null; then
        # Group read only for the dedicated group – never for a shared primary group
        [[ "$(id -gn "$SERVICE")" == "$SERVICE" ]] \
            || error "Primary group of user '$SERVICE' is '$(id -gn "$SERVICE")', expected '$SERVICE' – .env would be readable for that group. Fix with: usermod -g $SERVICE $SERVICE"
        env_group=$SERVICE; env_mode=640
    fi                                          # else container: only compose (root) reads .env
    # chown/chmod on a single path follow symlinks: a .env replaced by a link (e.g.
    # by the service user while it still owned backend/) would hand the target to
    # the service user. Both secrets must be plain files with exactly one link.
    local f
    for f in "$env" "$compose"; do
        if [[ -L "$f" ]] || { [[ -e "$f" ]] && { [[ ! -f "$f" ]] || [[ "$(stat -c %h "$f")" != 1 ]]; }; }; then
            error "$f is a symlink, hard link or not a regular file – refusing to continue. Check the installation for tampering."
        fi
    done
    # Secrets first and never through the recursive chmod (they would be 644 in between)
    [[ -f "$env" ]] && { chown "root:$env_group" "$env"; chmod "$env_mode" "$env"; }
    [[ -f "$compose" ]] && { chown root:root "$compose"; chmod 600 "$compose"; }
    chown -R root:root "$INSTALL_DIR"
    [[ -f "$env" ]] && chgrp "$env_group" "$env"
    find "$INSTALL_DIR" ! -type l ! -path "$env" ! -path "$compose" -exec chmod u=rwX,go=rX {} +
    success "Code root:root (755/644)$([[ -f "$env" ]] && echo ", .env $(stat -c '%U:%G %a' "$env")")"
}

restart_service() {
    systemctl restart "$SERVICE"
    sleep 3
    systemctl is-active --quiet "$SERVICE" \
        && success "$SERVICE.service is running" \
        || error "Service did not start – check: journalctl -u $SERVICE -n 50"
}

# An installation moved from the former name keeps the old unit name as an
# alias, so 'systemctl status pastegate' and monitoring checks still work.
write_service_unit() {
    header "systemd-Service"
    local alias=""
    [[ -L "/opt/$LEGACY_SLUG" ]] && alias="Alias=$LEGACY_SLUG.service"
    cat > "/etc/systemd/system/$SERVICE.service" << SVCEOF
[Unit]
Description=$PRODUCT API Server
After=network.target postgresql.service
Requires=postgresql.service

[Service]
Type=simple
User=$SERVICE
Group=$SERVICE
WorkingDirectory=${INSTALL_DIR}/backend
EnvironmentFile=${INSTALL_DIR}/backend/.env
ExecStart=${INSTALL_DIR}/venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 2
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
StateDirectory=$SERVICE
StateDirectoryMode=0700
# SIEM 'file' destination; root (e.g. the Wazuh agent) reads it
LogsDirectory=$SERVICE
LogsDirectoryMode=0750
ProtectSystem=strict
Environment=PYTHONDONTWRITEBYTECODE=1

[Install]
WantedBy=multi-user.target
$alias
SVCEOF
    systemctl daemon-reload
}

# Rotation of the SIEM JSON Lines files. No copytruncate: the file is renamed
# and created again, the worker notices the new inode and reopens it. 'su':
# the directory belongs to the service user, not to root.
write_logrotate() {
    [[ -d /etc/logrotate.d ]] || { warn "No /etc/logrotate.d – rotate $SIEM_LOG_DIR/*.jsonl yourself."; return 0; }
    cat > "/etc/logrotate.d/$SERVICE" << LREOF
$SIEM_LOG_DIR/*.jsonl {
    su $SERVICE $SERVICE
    daily
    maxsize 100M
    rotate 14
    missingok
    notifempty
    compress
    delaycompress
    create 0640 $SERVICE $SERVICE
}
LREOF
    chmod 644 "/etc/logrotate.d/$SERVICE"
    success "logrotate: /etc/logrotate.d/$SERVICE"
}

# ── Shared helpers ────────────────────────────────────────────────
# Not part of an installation: every hidden entry at the top level of the
# source (repository and tooling metadata – nothing there is read at runtime),
# internal docs, dev scripts, local notes, and secrets/build output. The .env
# of an existing installation is never overwritten (the source's .env is excluded).
INSTALL_EXCLUDES=(
    './.*' ./docs ./scripts './*.local.md'
    ./backend/.env ./extension/config.js
    node_modules __pycache__ .pytest_cache
)
# Left behind by older versions (copied with 'cp -r') – removed on install/update,
# together with every hidden top-level entry of $INSTALL_DIR
STALE_PATHS=(docs scripts SETUP_TOKEN)

# Symlinks in the source are refused: a link like extension/x -> ../backend/.env
# would be copied as-is and could expose files when permissions are set.
# node_modules is never copied (excluded) and may contain links.
check_source_symlinks() {
    local links
    links="$(find "$SRC_DIR" -mindepth 1 \( -path "$SRC_DIR/.*" -o -name node_modules \) -prune \
             -o -type l -print)"
    [[ -z "$links" ]] || error "The source contains symlinks – refusing to install:"$'\n'"$links"
}

install_app_files() {
    header "Installing application"
    mkdir -p "$INSTALL_DIR"
    if [[ "$SRC_DIR" == "$INSTALL_DIR" ]]; then
        warn "Running from $INSTALL_DIR itself – nothing copied, repository files stay in place."
    else
        check_source_symlinks
        info "Copying files to $INSTALL_DIR…"
        # Start from empty code directories: tar would keep files that are no
        # longer (or never were) in the source – e.g. planted by the service
        # account while it still owned backend/ (layout before 0.1.1).
        # The directory itself goes back to root first, so nobody else can add
        # entries between the cleanup and the extraction.
        if [[ -d "$INSTALL_DIR/backend" && ! -L "$INSTALL_DIR/backend" ]]; then
            chown -h root:root "$INSTALL_DIR/backend"; chmod 755 "$INSTALL_DIR/backend"
            find "$INSTALL_DIR/backend" -mindepth 1 -maxdepth 1 ! -name .env -exec rm -rf {} +
        fi
        rm -rf "${INSTALL_DIR:?}/extension"
        local excludes=() p
        for p in "${INSTALL_EXCLUDES[@]}"; do excludes+=(--exclude="$p"); done
        tar -C "$SRC_DIR" "${excludes[@]}" -cf - . | tar -C "$INSTALL_DIR" --no-same-owner -xf -
        for p in "${STALE_PATHS[@]}"; do rm -rf "${INSTALL_DIR:?}/$p"; done
        find "$INSTALL_DIR" -mindepth 1 -maxdepth 1 -name '.*' -exec rm -rf {} +
    fi
    # Never ship a generated extension config from the source tree
    rm -f "$INSTALL_DIR/extension/config.js" 2>/dev/null || true
    success "Files ready"
}

# write_env <db-host> <db-port>
# DATABASE_URL is the app login (APP_DB_USER, APP_DB_PASS). The owner login is
# never in .env (native and container): it is in $MIGRATION_ENV_DIR/migration.env.
write_env() {
    local db_host="$1" db_port="$2"
    local secret_key hmac_salt integrations_key data_kek
    [[ -n "$APP_DB_PASS" ]] || error "write_env: no password for $APP_DB_USER"
    secret_key="$(openssl rand -hex 32)"
    hmac_salt="$(openssl rand -hex 32)"
    integrations_key="$(openssl rand -hex 32)"
    data_kek="$(openssl rand -hex 32)"
    # Create the file as 600 first: 'cat >' alone would leave it 644 until the chmod
    install -m 600 /dev/null "$INSTALL_DIR/backend/.env"
    cat > "$INSTALL_DIR/backend/.env" << ENV
# Login of the application ($APP_DB_USER): owns no table, row-level security applies
DATABASE_URL=postgresql://${APP_DB_USER}:$(url_encode "$APP_DB_PASS")@${db_host}:${db_port}/pastegate
SECRET_KEY=${secret_key}
HMAC_SALT=${hmac_salt}
# Encrypts the secrets of SIEM integrations. Keep it with the backups: without it
# the stored integration secrets have to be entered again.
INTEGRATIONS_KEY=${integrations_key}
# Encrypts the data keys of the organisations (device hashes, identities). Keep it
# with the backups of the database: without it the app does not start.
DATA_KEK=${data_kek}
SERVER_URL=${PROTO}://${DOMAIN}
DEBUG=false
EVENT_RETENTION_DAYS=90

# Reverse proxies whose X-Forwarded-For uvicorn trusts (comma-separated, '*' = all).
# If another proxy/gateway sits in front of nginx, add its IP here – otherwise the
# login rate limit and audit log only see the gateway IP instead of the real client IP.
FORWARDED_ALLOW_IPS=${FWD_ALLOW_IPS:-127.0.0.1}

AZURE_TENANT_ID=
AZURE_CLIENT_ID=
AZURE_CLIENT_SECRET=

LDAP_HOST=
LDAP_PORT=636
LDAP_BASE_DN=
LDAP_BIND_DN=
LDAP_BIND_PASSWORD=
LDAP_USER_ATTR=sAMAccountName
ENV
    chmod 600 "$INSTALL_DIR/backend/.env"
    success ".env written"
}

# Update: adds a secret that newer versions need to an existing .env. A value
# that is already set is never touched. Appending keeps owner and mode of the
# file; runs after apply_permissions, which has checked the file.
ensure_env_secret() {  # ensure_env_secret <NAME>
    local env="$INSTALL_DIR/backend/.env" name="$1"
    if [[ -L "$env" || ! -f "$env" ]] || [[ "$(stat -c %h "$env")" != 1 ]]; then
        error "$env is a symlink, hard link or not a regular file – refusing to continue. Check the installation for tampering."
    fi
    grep -Eq "^${name}=.+" "$env" && return 0
    # An empty 'NAME=' line may stay: the last assignment wins (python-dotenv
    # and systemd EnvironmentFile). The file may end without a newline.
    [[ -s "$env" && -n "$(tail -c1 "$env")" ]] && echo >> "$env"
    printf '%s=%s\n' "$name" "$(openssl rand -hex 32)" >> "$env"
    success "$name added to .env"
}

# ── Database login of the application ─────────────────────────────
# A new random password (hex: nothing to quote in SQL, URLs or .env).
new_db_password() {
    openssl rand -hex 24
}

# url_encode <text>: percent-encodes everything but A-Z a-z 0-9 . _ ~ - (for the
# password in a connection URL).
url_encode() {
    local LC_ALL=C s="$1" out="" c i
    for (( i = 0; i < ${#s}; i++ )); do
        c="${s:i:1}"
        if [[ "$c" =~ ^[A-Za-z0-9._~-]$ ]]; then out+="$c"; else printf -v c '%%%02X' "'$c"; out+="$c"; fi
    done
    printf '%s' "$out"
}

# url_decode <text>: reverses the %XX escapes (nothing else is interpreted).
url_decode() {
    local s="$1" out="" c
    while [[ -n "$s" ]]; do
        if [[ "$s" =~ ^%([0-9A-Fa-f]{2}) ]]; then
            printf -v c "\\x${BASH_REMATCH[1]}"; out+="$c"; s="${s:3}"
        else
            out+="${s:0:1}"; s="${s:1}"
        fi
    done
    printf '%s' "$out"
}

# parse_db_url <url>: splits scheme://user[:password]@host[:port]/db into
# DBURL_SCHEME, DBURL_USER, DBURL_PASS (still encoded) and DBURL_REST
# (host[:port]/db...). Returns 1 if the URL does not look like that.
parse_db_url() {
    DBURL_SCHEME=""; DBURL_USER=""; DBURL_PASS=""; DBURL_REST=""
    [[ "$1" =~ ^([A-Za-z][A-Za-z0-9+.-]*)://([^:@/]+)(:(.*))?@([^@/]+/[^@]+)$ ]] || return 1
    DBURL_SCHEME="${BASH_REMATCH[1]}"; DBURL_USER="${BASH_REMATCH[2]}"
    DBURL_PASS="${BASH_REMATCH[4]}"; DBURL_REST="${BASH_REMATCH[5]}"
}

# app_role_sql <app-role> <password> <owner-role>: SQL that creates the login of
# the application or resets it (attributes and password), so it is idempotent.
# Runs as the superuser.
# - The password is sent in plain text (ALTER ROLE ... PASSWORD): this session
#   turns off statement logging (also for a failing statement) and, if the
#   module is loaded, pg_stat_statements' tracking of utility statements.
# - Only the owner and the app may connect to the database. This also removes
#   CONNECT from other roles an admin relied on PUBLIC for (monitoring, BI):
#   they need GRANT CONNECT ON DATABASE pastegate TO <role> (the update says so).
# - No membership in the owner role: the app must have no way to SET ROLE to it.
# - Nobody but the owner may create objects in schema public (PostgreSQL 14 and
#   older grant CREATE to PUBLIC; check-db fails on an app login that can create
#   objects). There public belongs to postgres and the owner had CREATE only
#   through PUBLIC: it gets USAGE and CREATE itself first. The schema owner is
#   not changed.
# Literals and names are quoted for SQL; standard_conforming_strings is on
# (default since 9.1), so a backslash in the password is an ordinary character.
# psql runs \gexec.
app_role_sql() {
    local q="'" qq="''" d='"' dd='""'
    local role_lit="'${1//$q/$qq}'" role_id="\"${1//$d/$dd}\"" pw_lit="'${2//$q/$qq}'" owner_id="\"${3//$d/$dd}\""
    cat << SQL
SET client_min_messages = error;
SET log_statement = 'none';
SET log_min_duration_statement = -1;
SET log_min_error_statement = panic;
SELECT 'SET pg_stat_statements.track_utility = off'
 WHERE EXISTS (SELECT FROM pg_settings WHERE name = 'pg_stat_statements.track_utility')
\gexec
SELECT 'CREATE ROLE ${role_id//$q/$qq}' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = ${role_lit})
\gexec
ALTER ROLE ${role_id} WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION NOINHERIT PASSWORD ${pw_lit};
REVOKE ${owner_id} FROM ${role_id};
REVOKE CONNECT ON DATABASE pastegate FROM PUBLIC;
GRANT CONNECT ON DATABASE pastegate TO ${owner_id}, ${role_id};
GRANT USAGE, CREATE ON SCHEMA public TO ${owner_id};
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
SQL
}

# db_psql_script: SQL from stdin into the database pastegate as the superuser
# (native: postgres; container: the owner in the db container), stops at the
# first error. The SQL goes through stdin, so no password is on a command line.
db_psql_script() {
    if [[ "$RUNTIME_EFF" == native ]]; then
        db_cmd psql -X -q -v ON_ERROR_STOP=1 -d pastegate
    else
        "$RUNTIME_EFF" exec -i "$DB_CONTAINER" psql -U pastegate -X -q -v ON_ERROR_STOP=1 -d pastegate
    fi
}

# create_app_db_role <password> <owner-role>: creates or resets APP_DB_USER.
create_app_db_role() {
    app_role_sql "$APP_DB_USER" "$1" "$2" | db_psql_script 2>&1 | hide_secrets \
        || error "Could not create or update the database role $APP_DB_USER – check the output above."
}

# --- Owner login: root-only file $MIGRATION_ENV_DIR/migration.env ---------------
# The directory is created root-owned 755; an existing one must not be a symlink,
# must belong to root and must not be writable by group or others. The file must
# be a regular file with one link, owned by root, mode 600. Anything else is
# refused: the file holds the login of the owner of all tables.
migration_env_dir() {
    local d="$MIGRATION_ENV_DIR"
    if [[ ! -e "$d" && ! -L "$d" ]]; then
        mkdir -m 755 -- "$d" && chown "$MIGRATION_ENV_UID:0" "$d" || error "Cannot create $d"
    fi
    if [[ -L "$d" || ! -d "$d" ]] || [[ "$(stat -c %u "$d")" != "$MIGRATION_ENV_UID" ]] \
        || (( 8#$(stat -c %a "$d") & 8#022 )); then
        error "$d must be a directory owned by root and not writable by group or others – refusing to continue. Check the system for tampering."
    fi
}

# migration_env_file: checks directory and file; returns 1 when the file is missing.
migration_env_file() {
    local f="$MIGRATION_ENV_DIR/migration.env"
    migration_env_dir
    [[ -e "$f" || -L "$f" ]] || return 1
    if [[ -L "$f" || ! -f "$f" ]] || [[ "$(stat -c '%h %u %a' "$f")" != "1 $MIGRATION_ENV_UID 600" ]]; then
        error "$f must be a regular file owned by root with mode 600 – refusing to continue. Check the system for tampering."
    fi
}

# read_migration_url: the owner login (MIGRATION_DATABASE_URL) from the file, the
# last assignment wins; empty when the file is missing. Use it in $(...) only.
read_migration_url() {
    local v
    migration_env_file || return 0
    v="$(sed -n 's/^MIGRATION_DATABASE_URL=//p' "$MIGRATION_ENV_DIR/migration.env" | tail -n 1)"
    # a hand-written file may quote the value, as .env does (env_get)
    [[ "$v" =~ ^\"(.*)\"$ || "$v" =~ ^\'(.*)\'$ ]] && v="${BASH_REMATCH[1]}"
    printf '%s\n' "$v"
}

# write_migration_env <url>: writes the file atomically (600 temporary file in the
# same directory, owner and mode set before the rename). Unchanged: not touched.
write_migration_env() {
    local url="$1" f="$MIGRATION_ENV_DIR/migration.env" tmp
    [[ "$url" =~ ^[a-z0-9+]+://[^[:space:]]+$ ]] || error "write_migration_env: invalid URL"
    migration_env_file || true
    tmp="$(umask 077 && mktemp "$MIGRATION_ENV_DIR/.migration.env.XXXXXX")" || error "Cannot create a temporary file in $MIGRATION_ENV_DIR"
    if ! { echo "# Owner of the Antipastar tables: install.sh passes it to the migrations. Never for the app."
           printf 'MIGRATION_DATABASE_URL=%s\n' "$url"; } > "$tmp"; then
        rm -f -- "$tmp"; error "Cannot write $f"
    fi
    if [[ -f "$f" ]] && cmp -s "$tmp" "$f"; then rm -f -- "$tmp"; return 0; fi
    chown "$MIGRATION_ENV_UID:0" "$tmp" && chmod 600 "$tmp" && mv -f -- "$tmp" "$f" \
        || { rm -f -- "$tmp"; error "Cannot replace $f – it was not changed."; }
}

# owner_role_sql <owner> <password> <admin>: container only. Creates or resets the
# owner role (no superuser), makes it owner of database pastegate and moves every
# object in schema public of that database from the bootstrap superuser <admin> to
# it, in one transaction. Explicit ALTER ... OWNER per object, never REASSIGN OWNED:
# the bootstrap superuser also owns template0/1, postgres and the system catalogs.
# Tables first (their indexes, owned sequences and row types follow), then the
# other sequences, views, functions/procedures/aggregates, types and domains;
# extension members and dependent types are left to their parents.
# A database that went through 0016 as the superuser (development states) also
# gets its policies and default privileges moved to the owner. At the end no
# object in public may belong to <admin>, otherwise the transaction fails.
owner_role_sql() {
    local q="'" qq="''" d='"' dd='""'
    local role_lit="'${1//$q/$qq}'" role_id="\"${1//$d/$dd}\"" pw_lit="'${2//$q/$qq}'"
    local admin_lit="'${3//$q/$qq}'" admin_id="\"${3//$d/$dd}\""
    cat << SQL
SET client_min_messages = error;
SET log_statement = 'none';
SET log_min_duration_statement = -1;
SET log_min_error_statement = panic;
SELECT 'SET pg_stat_statements.track_utility = off'
 WHERE EXISTS (SELECT FROM pg_settings WHERE name = 'pg_stat_statements.track_utility')
\gexec
BEGIN;
SELECT 'CREATE ROLE ${role_id//$q/$qq}' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = ${role_lit})
\gexec
ALTER ROLE ${role_id} WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION PASSWORD ${pw_lit};
REVOKE ${admin_id} FROM ${role_id};
ALTER DATABASE pastegate OWNER TO ${role_id};
DO \$pastegate_owner\$
DECLARE
    adm oid := (SELECT oid FROM pg_roles WHERE rolname = ${admin_lit});
    own oid := (SELECT oid FROM pg_roles WHERE rolname = ${role_lit});
    own_name text := ${role_lit};
    pub oid := 'public'::regnamespace;
    r record;
BEGIN
    IF adm IS NULL OR own IS NULL THEN
        RAISE EXCEPTION 'database role % or % is missing', ${admin_lit}, own_name;
    END IF;
    -- Tables, views, materialized views, foreign tables, free sequences
    FOR r IN
        SELECT c.relname, CASE c.relkind WHEN 'v' THEN 'VIEW' WHEN 'm' THEN 'MATERIALIZED VIEW'
                                         WHEN 'S' THEN 'SEQUENCE' WHEN 'f' THEN 'FOREIGN TABLE'
                                         ELSE 'TABLE' END AS kind
          FROM pg_class c
         WHERE c.relnamespace = pub AND c.relowner = adm AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
           AND NOT EXISTS (SELECT FROM pg_depend dp WHERE dp.classid = 'pg_class'::regclass
                            AND dp.objid = c.oid AND dp.deptype IN ('a', 'i', 'e')
                            AND (c.relkind = 'S' OR dp.deptype = 'e'))
         ORDER BY c.relkind = 'S', c.relname
    LOOP
        EXECUTE format('ALTER %s public.%I OWNER TO %I', r.kind, r.relname, own_name);
    END LOOP;
    -- Functions, procedures, aggregates
    FOR r IN
        SELECT p.oid::regprocedure AS sig, CASE p.prokind WHEN 'a' THEN 'AGGREGATE' ELSE 'ROUTINE' END AS kind
          FROM pg_proc p
         WHERE p.pronamespace = pub AND p.proowner = adm
           AND NOT EXISTS (SELECT FROM pg_depend dp WHERE dp.classid = 'pg_proc'::regclass
                            AND dp.objid = p.oid AND dp.deptype = 'e')
    LOOP
        EXECUTE format('ALTER %s %s OWNER TO %I', r.kind, r.sig, own_name);
    END LOOP;
    -- Types and domains of their own (no row types of tables, no array types)
    FOR r IN
        SELECT t.typname, CASE t.typtype WHEN 'd' THEN 'DOMAIN' ELSE 'TYPE' END AS kind
          FROM pg_type t
         WHERE t.typnamespace = pub AND t.typowner = adm
           AND t.typtype IN ('b', 'c', 'd', 'e', 'r', 'm')  -- a multirange does not follow its range
           AND (t.typrelid = 0 OR (SELECT relkind FROM pg_class WHERE oid = t.typrelid) = 'c')
           AND NOT EXISTS (SELECT FROM pg_type e WHERE e.typarray = t.oid)
           AND NOT EXISTS (SELECT FROM pg_depend dp WHERE dp.classid = 'pg_type'::regclass
                            AND dp.objid = t.oid AND dp.deptype = 'e')
    LOOP
        EXECUTE format('ALTER %s public.%I OWNER TO %I', r.kind, r.typname, own_name);
    END LOOP;
    -- Development states (0016 ran as the superuser): policies for the superuser
    FOR r IN
        SELECT p.polname, c.relname,
               (SELECT string_agg(CASE WHEN x.rid = 0 THEN 'PUBLIC' ELSE (SELECT quote_ident(rolname) FROM pg_roles WHERE oid = x.rid) END, ', ')
                  FROM unnest(array_replace(p.polroles, adm, own)) AS x(rid)) AS roles
          FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid
         WHERE c.relnamespace = pub AND adm = ANY (p.polroles)
    LOOP
        EXECUTE format('ALTER POLICY %I ON public.%I TO %s', r.polname, r.relname, r.roles);
    END LOOP;
    -- ... and default privileges of the superuser in public
    IF EXISTS (SELECT FROM pg_default_acl WHERE defaclrole = adm AND defaclnamespace <> pub) THEN
        RAISE EXCEPTION 'role % has default privileges outside schema public in this database – move them by hand', ${admin_lit};
    END IF;
    FOR r IN
        SELECT CASE d.defaclobjtype WHEN 'r' THEN 'TABLES' WHEN 'S' THEN 'SEQUENCES'
                                    WHEN 'f' THEN 'FUNCTIONS' WHEN 'T' THEN 'TYPES' END AS kind,
               a.privilege_type AS priv, a.is_grantable AS opt,
               CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE (SELECT quote_ident(rolname) FROM pg_roles WHERE oid = a.grantee) END AS grantee
          FROM pg_default_acl d, aclexplode(d.defaclacl) a
         WHERE d.defaclrole = adm AND d.defaclnamespace = pub AND a.grantee NOT IN (adm, own)
    LOOP
        EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public GRANT %s ON %s TO %s%s',
                       own_name, r.priv, r.kind, r.grantee, CASE WHEN r.opt THEN ' WITH GRANT OPTION' ELSE '' END);
        EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public REVOKE ALL ON %s FROM %s',
                       ${admin_lit}, r.kind, r.grantee);
    END LOOP;
    -- Nothing in public may stay with the superuser, except members of an
    -- extension (they belong to the extension, which is not moved)
    IF EXISTS (SELECT FROM pg_class c WHERE c.relnamespace = pub AND c.relowner = adm
                  AND NOT EXISTS (SELECT FROM pg_depend dp WHERE dp.classid = 'pg_class'::regclass
                                     AND dp.objid = c.oid AND dp.deptype = 'e'))
       OR EXISTS (SELECT FROM pg_proc p WHERE p.pronamespace = pub AND p.proowner = adm
                  AND NOT EXISTS (SELECT FROM pg_depend dp WHERE dp.classid = 'pg_proc'::regclass
                                     AND dp.objid = p.oid AND dp.deptype = 'e'))
       OR EXISTS (SELECT FROM pg_type t WHERE t.typnamespace = pub AND t.typowner = adm
                  AND NOT EXISTS (SELECT FROM pg_depend dp WHERE dp.classid = 'pg_type'::regclass
                                     AND dp.objid = t.oid AND dp.deptype = 'e'))
       OR EXISTS (SELECT FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid
                   WHERE c.relnamespace = pub AND adm = ANY (p.polroles)) THEN
        RAISE EXCEPTION 'objects in schema public still belong to %: move them to % by hand', ${admin_lit}, own_name;
    END IF;
END
\$pastegate_owner\$;
COMMIT;
SQL
}

# Container: the owner of the tables is the role CONTAINER_OWNER_USER (not the
# image's bootstrap superuser 'pastegate', which stays the database admin). Its
# password is kept from migration.env, otherwise generated; the role is set up
# first, then the file is written. Idempotent.
ensure_container_owner() {
    local mig pass=""
    header "Database owner"
    mig="$(read_migration_url)" || error "Cannot read the owner login – nothing was changed in the database."
    if [[ -n "$mig" ]] && parse_db_url "$mig" && [[ "$DBURL_USER" == "$CONTAINER_OWNER_USER" && -n "$DBURL_PASS" ]]; then
        pass="$(url_decode "$DBURL_PASS")"
    else
        pass="$(new_db_password)"
    fi
    owner_role_sql "$CONTAINER_OWNER_USER" "$pass" pastegate | db_psql_script 2>&1 | hide_secrets \
        || error "Could not set up the database owner $CONTAINER_OWNER_USER – check the output above. The schema was not migrated."
    write_migration_env "postgresql://${CONTAINER_OWNER_USER}:$(url_encode "$pass")@db:5432/pastegate"
    success "Database pastegate and its objects belong to $CONTAINER_OWNER_USER"
}

# env_get <NAME>: value of NAME in backend/.env (the last assignment wins, as in
# python-dotenv and systemd); surrounding quotes are dropped. Empty if missing.
env_get() {
    local v
    v="$(sed -n "s/^$1=//p" "$INSTALL_DIR/backend/.env" | tail -n 1)"
    [[ "$v" =~ ^\"(.*)\"$ || "$v" =~ ^\'(.*)\'$ ]] && v="${BASH_REMATCH[1]}"
    printf '%s' "$v"
}

# env_rewrite NAME=VALUE... -NAME...: sets (replaces the first assignment, drops
# later ones, appends if missing) or removes keys of backend/.env in one atomic
# step. Refuses a symlink, hard link or non-regular file (like ensure_env_secret).
# The new file is written as a 600 temporary file next to .env, gets owner and
# mode of the old one and replaces it with a rename: never a moment with a
# partial or a more readable .env. Nothing is written when nothing changes.
env_rewrite() {
    local env="$INSTALL_DIR/backend/.env" dir tmp owner mode a
    if [[ -L "$env" || ! -f "$env" ]] || [[ "$(stat -c %h "$env")" != 1 ]]; then
        error "$env is a symlink, hard link or not a regular file – refusing to continue. Check the installation for tampering."
    fi
    for a in "$@"; do
        [[ "$a" =~ ^(-[A-Z_][A-Z0-9_]*|[A-Z_][A-Z0-9_]*=.*)$ && "$a" != *$'\n'* ]] || error "env_rewrite: invalid argument"
    done
    dir="$(dirname "$env")"
    owner="$(stat -c '%u:%g' "$env")"; mode="$(stat -c '%a' "$env")"
    tmp="$(umask 077 && mktemp "$dir/.env.XXXXXX")" || error "Cannot create a temporary file in $dir"
    # The assignments go through the environment: awk -v would interpret backslashes
    if ! ENV_REWRITE="$(printf '%s\n' "$@")" awk '
        BEGIN {
            n = split(ENVIRON["ENV_REWRITE"], items, "\n")
            for (i = 1; i <= n; i++) {
                if (items[i] == "") continue
                if (substr(items[i], 1, 1) == "-") { drop[substr(items[i], 2)] = 1; continue }
                p = index(items[i], "="); name = substr(items[i], 1, p - 1)
                line[name] = items[i]; order[++m] = name
            }
        }
        {
            p = index($0, "="); name = p > 0 ? substr($0, 1, p - 1) : ""
            if (name in drop) next
            if (name in line) { if (!(name in done)) { print line[name]; done[name] = 1 }; next }
            print
        }
        END { for (i = 1; i <= m; i++) if (!(order[i] in done)) print line[order[i]] }
    ' "$env" > "$tmp"; then
        rm -f -- "$tmp"; error "Cannot rewrite $env – it was not changed."
    fi
    if cmp -s "$tmp" "$env"; then rm -f -- "$tmp"; return 0; fi
    chown "$owner" "$tmp" && chmod "$mode" "$tmp" && mv -f -- "$tmp" "$env" \
        || { rm -f -- "$tmp"; error "Cannot replace $env – it was not changed."; }
}

# Update: the application gets its own login (role APP_DB_USER), idempotent.
# ensure_app_db_login <native|container>
# - native: the owner login comes from migration.env; if it is not there yet, from
#   MIGRATION_DATABASE_URL in .env (block A/B development states) or from the
#   current DATABASE_URL (0.2: the owner). It is written to migration.env, then
#   DATABASE_URL becomes the app login and MIGRATION_DATABASE_URL leaves .env.
# - container: the owner is CONTAINER_OWNER_USER (ensure_container_owner runs first).
# - A DATABASE_URL of APP_DB_USER keeps its password and the role is reset to it;
#   one of the owner gets a new app login. Another role is left as it is (check-db
#   decides).
# The role is set before the files are written, migration.env before .env: a
# failure in between leaves a state the next run starts from.
ensure_app_db_login() {
    local mode="$1" cur mig="" owner scheme user upass rest pass url changes=()
    local env="$INSTALL_DIR/backend/.env"
    header "Database login of the application"
    cur="$(env_get DATABASE_URL)"
    parse_db_url "$cur" \
        || error "DATABASE_URL in $env is missing or not a URL like postgresql://user:password@host:port/pastegate – fix it and run the update again."
    scheme="$DBURL_SCHEME"; user="$DBURL_USER"; upass="$DBURL_PASS"; rest="$DBURL_REST"
    if [[ "$mode" == container ]]; then
        owner="$CONTAINER_OWNER_USER"
    else
        mig="$(read_migration_url)" || error "Cannot read the owner login – nothing was changed."
        [[ -n "$mig" ]] || mig="$(env_get MIGRATION_DATABASE_URL)"
        if [[ -n "$mig" ]]; then
            parse_db_url "$mig" \
                || error "MIGRATION_DATABASE_URL is not a URL like postgresql://user:password@host:port/pastegate – fix it ($MIGRATION_ENV_DIR/migration.env or $env) and run the update again."
            owner="$DBURL_USER"
        else
            [[ "$user" != "$APP_DB_USER" ]] \
                || error "DATABASE_URL in $env uses $APP_DB_USER, but the owner login is missing – put MIGRATION_DATABASE_URL=<owner URL> into $MIGRATION_ENV_DIR/migration.env (root, mode 600) and run the update again."
            owner="$user"; mig="$cur"
        fi
    fi
    if [[ "$user" == "$APP_DB_USER" && -n "$upass" ]]; then
        pass="$(url_decode "$upass")"
    elif [[ "$user" == "$owner" || "$mode" == container || "$user" == "$APP_DB_USER" ]]; then
        pass="$(new_db_password)"
    else
        warn "DATABASE_URL uses the role '$user' (neither the owner nor $APP_DB_USER) – left as it is; the database check decides whether it may be used."
        pass=""
    fi
    if [[ -n "$pass" ]]; then
        create_app_db_role "$pass" "$owner"
        info "Only $owner and $APP_DB_USER may connect to the database now: other database roles (monitoring, BI) need GRANT CONNECT ON DATABASE pastegate TO <role>."
        url="${scheme}://${APP_DB_USER}:$(url_encode "$pass")@${rest}"
        [[ "$url" == "$cur" ]] || changes+=("DATABASE_URL=$url")
    fi
    [[ "$mode" != native ]] || write_migration_env "$mig"
    if grep -q '^MIGRATION_DATABASE_URL=' "$env"; then changes+=("-MIGRATION_DATABASE_URL"); fi
    if (( ${#changes[@]} )); then
        env_rewrite "${changes[@]}"
        success "Database login ready, .env updated ($(printf '%s\n' "${changes[@]}" | sed -E 's/^-?([A-Z_]+).*/\1/' | paste -sd ' ' -))"
    else
        success "Database login ready, .env unchanged"
    fi
}

# ── Database backup before an update ──────────────────────────────
# --update dumps the database before any file is replaced and before any
# migration can run: $UPDATE_BACKUP_DIR/pre-update_<date>_<time>.sql.gz, root,
# mode 600. The directory is root:root 700 and separate from the nightly backups
# (owned by postgres), so nobody else can swap, replace or plant files there.
# After a successful update the newest PRE_UPDATE_KEEP are kept; a failed update
# never prunes. uninstall.sh --purge deletes them.

# db_cmd <tool> [args...]: a PostgreSQL client tool against the database server
# of the installation. Native: as OS user postgres (peer auth). Container: in the
# db container as the database owner, started with the runtime itself and not
# through compose (some compose versions print their own lines to stdout, which
# would end up in the dump).
db_cmd() {
    local tool="$1"; shift
    if [[ "$RUNTIME_EFF" == native ]]; then
        if command -v runuser &>/dev/null; then
            ( cd / && runuser -u postgres -- "$tool" "$@" )
        else
            ( cd / && su -s /bin/sh postgres -c "$(printf '%q ' "$tool" "$@")" )
        fi
    else
        "$RUNTIME_EFF" exec "$DB_CONTAINER" "$tool" -U pastegate "$@"
    fi
}

# Name of the running db container of the installation; exit 1 if there is none.
# Compose v2 normalises the project name (directory name in lower case, only
# a-z 0-9 _ -, no leading _ or -); podman-compose may keep the directory name.
db_container_name() {
    local raw project name p
    raw="$COMPOSE_PROJECT"
    project="$(printf '%s' "$raw" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9_-' | sed 's/^[_-]*//')"
    for p in "$project" "$raw"; do
        name="$("$RUNTIME_EFF" ps --filter "label=com.docker.compose.project=$p" \
            --filter "label=com.docker.compose.service=db" --format '{{.Names}}' 2>/dev/null | head -1)" || name=""
        [[ -n "$name" ]] && { echo "$name"; return 0; }
    done
    for p in "$project" "$raw"; do
        name="$("$RUNTIME_EFF" ps --format '{{.Names}}' 2>/dev/null \
            | grep -Fx -e "${p}-db-1" -e "${p}_db_1" | head -1)" || name=""
        [[ -n "$name" ]] && { echo "$name"; return 0; }
    done
    return 1
}

# Container: the db service of compose.yml must run for the size check, the dump,
# the app login and the migrations. Starts only the db service if needed and
# waits until it accepts connections. Sets DB_CONTAINER.
# start_db_container [<note>]: <note> ends every error message (default: nothing
# was changed – the update before the backup).
# Ready means ready over TCP: on the first start the image initialises the
# database with a temporary server that listens on the socket only.
start_db_container() {
    local note="${1- – nothing was changed.}"
    DB_CONTAINER="$(db_container_name)" || DB_CONTAINER=""
    if [[ -z "$DB_CONTAINER" ]]; then
        info "Starting the database container…"
        ( cd "$INSTALL_DIR" && $COMPOSE -p "$COMPOSE_PROJECT" -f compose.yml up -d db ) 2>&1 | hide_secrets \
            || error "Could not start the database container${note}"
        DB_CONTAINER="$(db_container_name)" || error "No running database container found${note}"
    fi
    for _ in $(seq 1 60); do
        db_cmd pg_isready -q -h 127.0.0.1 &>/dev/null && return 0
        sleep 2
    done
    error "The database container $DB_CONTAINER is not ready after 120 s${note}"
}

# update_backup_dir_ok: UPDATE_BACKUP_DIR is a real directory (no symlink),
# owned by UPDATE_BACKUP_UID, mode 700. Prints the problem and returns 1 otherwise.
update_backup_dir_ok() {
    local d="$UPDATE_BACKUP_DIR" got
    if [[ -L "$d" || ! -d "$d" ]]; then
        echo "$d is a symlink or not a directory"; return 1
    fi
    got="$(stat -c '%u %a' "$d")" || { echo "cannot read owner and mode of $d"; return 1; }
    [[ "$got" == "$UPDATE_BACKUP_UID 700" ]] \
        || { echo "$d has owner uid and mode '$got', expected '$UPDATE_BACKUP_UID 700'"; return 1; }
}

# Creates UPDATE_BACKUP_DIR (root:root 700) if it is missing and refuses to go
# on when it is not a private root directory. Runs before any other change.
prepare_update_backup_dir() {
    local problem
    if [[ ! -e "$UPDATE_BACKUP_DIR" && ! -L "$UPDATE_BACKUP_DIR" ]]; then
        mkdir -p "$(dirname "$UPDATE_BACKUP_DIR")"
        mkdir -m 700 "$UPDATE_BACKUP_DIR" || error "Cannot create $UPDATE_BACKUP_DIR – nothing was changed."
        chown root:root "$UPDATE_BACKUP_DIR"
    fi
    problem="$(update_backup_dir_ok)" \
        || error "Backup directory not safe: $problem. Fix it (root:root, mode 700, no symlink) and run the update again – nothing was changed."
}

# Free space in bytes on the file system of $UPDATE_BACKUP_DIR (of its nearest
# existing parent while it does not exist yet).
backup_free_bytes() {
    local dir="$UPDATE_BACKUP_DIR" kb
    while [[ ! -d "$dir" ]]; do dir="$(dirname "$dir")"; done
    kb="$(df -Pk "$dir" 2>/dev/null | awk 'NR == 2 { print $4 }')" || kb=""
    [[ "$kb" =~ ^[0-9]+$ ]] || return 1
    echo $(( kb * 1024 ))
}

# Aborts before any change when the file system of $UPDATE_BACKUP_DIR has less
# free space than the database size plus PRE_UPDATE_MARGIN_MB (the gzip dump is
# smaller than the database, so this is an upper bound).
check_backup_space() {
    local size free need mib=1048576
    size="$(db_cmd psql -X -Atq -d pastegate -c "SELECT pg_database_size('pastegate')" 2>/dev/null)" || size=""
    [[ "$size" =~ ^[0-9]+$ ]] \
        || error "Cannot read the size of the database 'pastegate' (is PostgreSQL running?) – nothing was changed."
    free="$(backup_free_bytes)" || error "Cannot read the free space for $UPDATE_BACKUP_DIR – nothing was changed."
    need=$(( size + PRE_UPDATE_MARGIN_MB * mib ))
    if (( free < need )); then
        error "Not enough free space for the database backup in $UPDATE_BACKUP_DIR: $(( (need + mib - 1) / mib )) MiB needed (database $(( (size + mib - 1) / mib )) MiB + ${PRE_UPDATE_MARGIN_MB} MiB margin), $(( free / mib )) MiB free. Free up space and run the update again – nothing was changed."
    fi
    success "Free space for the backup: $(( free / mib )) MiB (needed: $(( (need + mib - 1) / mib )) MiB)"
}

# Dumps the database to a new pre-update file. Returns 1 (never exits) when the
# dump fails, so the caller can restart what it stopped; no partial file is left
# behind. Old dumps are pruned only at the end of a successful update.
pre_update_dump() {
    header "Database backup before the update"
    local problem file
    problem="$(update_backup_dir_ok)" || { warn "$problem"; return 1; }
    file="$UPDATE_BACKUP_DIR/pre-update_$(date +%Y-%m-%d_%H%M%S).sql.gz"
    if [[ -e "$file" || -L "$file" ]]; then warn "$file exists already"; return 1; fi
    # Written under a temporary name (mode 600 from the start) and renamed when
    # complete; on_update_exit removes it if the update is interrupted
    PRE_UPDATE_TMP="$(umask 077 && mktemp "$UPDATE_BACKUP_DIR/.pre-update.XXXXXX")" \
        || { PRE_UPDATE_TMP=""; warn "Cannot create a file in $UPDATE_BACKUP_DIR"; return 1; }
    info "Dumping the database to $file…"
    if ! ( set -o pipefail; umask 077; db_cmd pg_dump pastegate | gzip > "$PRE_UPDATE_TMP" ); then
        rm -f -- "$PRE_UPDATE_TMP"; PRE_UPDATE_TMP=""; warn "pg_dump failed"; return 1
    fi
    # A valid gzip whose content ends like every complete plain-text pg_dump
    # (newer versions add a few lines such as \unrestrict after the marker)
    if [[ ! -s "$PRE_UPDATE_TMP" ]] || ! gzip -t "$PRE_UPDATE_TMP" 2>/dev/null \
        || ! gzip -cd "$PRE_UPDATE_TMP" | tail -n 20 | grep 'PostgreSQL database dump complete' >/dev/null; then
        rm -f -- "$PRE_UPDATE_TMP"; PRE_UPDATE_TMP=""; warn "The dump is empty or incomplete"; return 1
    fi
    mv -f -- "$PRE_UPDATE_TMP" "$file" \
        || { rm -f -- "$PRE_UPDATE_TMP"; PRE_UPDATE_TMP=""; warn "Cannot rename the dump to $file"; return 1; }
    PRE_UPDATE_TMP=""
    PRE_UPDATE_DUMP="$file"
    success "Database backup: $file ($(du -h "$file" | cut -f1))"
}

# Keeps the newest PRE_UPDATE_KEEP pre-update dumps (by the date in the name).
# Called only at the end of a successful update. Only regular files with exactly
# the name pre-update dumps get are touched.
prune_pre_update_dumps() {
    local LC_ALL=C dumps=() f i
    update_backup_dir_ok >/dev/null || return 0
    for f in "$UPDATE_BACKUP_DIR"/pre-update_*.sql.gz; do
        [[ -f "$f" && ! -L "$f" ]] || continue
        [[ "${f##*/}" =~ ^pre-update_[0-9]{4}-[0-9]{2}-[0-9]{2}_[0-9]{6}\.sql\.gz$ ]] && dumps+=("$f")
    done
    for (( i = 0; i < ${#dumps[@]} - PRE_UPDATE_KEEP; i++ )); do
        rm -f -- "${dumps[i]}"
        info "Old pre-update backup removed: ${dumps[i]}"
    done
}

# Where the pre-update dump is and how to go back with it. Printed at the end of
# --update and when it fails after the dump was taken. Restore steps: stop the
# app, drop and re-create the database owned by pastegate, load the dump (plain
# SQL with owner statements; as superuser natively, as the superuser pastegate in the
# container), then install the previous release again with its install.sh --update.
print_restore_hint() {
    [[ -n "$PRE_UPDATE_DUMP" ]] || return 0
    local f="$PRE_UPDATE_DUMP" c
    echo ""
    echo "  Database backup taken before this update: $f"
    echo "  To go back: restore it as below, then run 'sudo bash install.sh --update'"
    echo "  from the package of the previous release."
    if [[ "$LEGACY_LAYOUT" == yes && "$LAYOUT_MIGRATING" == no && -L "/opt/$LEGACY_SLUG" ]]; then
        echo "  This update moved the installation from $LEGACY_SLUG to $SLUG: before the"
        echo "  previous release, move it back as described in docs/upgrade-antipastar.md (Rollback)."
    fi
    if [[ "$RUNTIME_EFF" == native ]]; then
        cat << EOF
    sudo systemctl stop $SERVICE
    sudo -u postgres psql -c 'DROP DATABASE pastegate'
    sudo -u postgres psql -c 'CREATE DATABASE pastegate OWNER pastegate'
    sudo sh -c 'gunzip -c "$f" | runuser -u postgres -- psql -q -1 -v ON_ERROR_STOP=1 pastegate'
EOF
        echo "  A release older than 0.3 logs in as the owner: before its install.sh --update,"
        echo "  set DATABASE_URL in $INSTALL_DIR/backend/.env to the value of MIGRATION_DATABASE_URL"
        echo "  in $MIGRATION_ENV_DIR/migration.env."
        echo "  After restoring a dump of 0.3 or later, run install.sh --update of that release"
        echo "  once: it sets the connect rights of the database again."
    else
        c="$(compose_cmd) -p $COMPOSE_PROJECT -f compose.yml"
        cat << EOF
    cd "$INSTALL_DIR"
    sudo $c stop app
    sudo $c up -d db
    sudo $c exec -T db psql -U pastegate -d postgres -c 'DROP DATABASE pastegate'
    sudo $c exec -T db psql -U pastegate -d postgres -c 'CREATE DATABASE pastegate OWNER pastegate'
    sudo sh -c 'gunzip -c "$f" | $c exec -T db psql -U pastegate -q -1 -v ON_ERROR_STOP=1 pastegate'
EOF
        echo "  A release older than 0.3 logs in as the owner and migrates at start: before its"
        echo "  install.sh --update, set DATABASE_URL in $INSTALL_DIR/backend/.env to"
        echo "  postgresql://pastegate:<POSTGRES_PASSWORD from compose.yml>@db:5432/pastegate."
        echo "  After restoring a dump of 0.3 or later, run install.sh --update of that release"
        echo "  once: it sets the database owner and the connect rights again."
    fi
    echo ""
}

# ── Move an installation of the former name to the new names ──────
# Runs in --update after the database backup, while the service (native) or the
# app container is stopped, and before any file is replaced. Moves every
# directory of the old name and leaves a symlink at the old path: nginx keeps
# finding the certificate under /etc/pastegate/tls, a SIEM agent keeps reading
# /var/log/pastegate, scripts keep working. Native: also renames the service user
# and its group (same uid and gid, so file owners stay right) and replaces the
# systemd unit, the backup cron and the logrotate file; copies of the old ones
# stay in $CONF_DIR/legacy for a rollback. The database is not touched.
# Container: the compose project keeps its old name (it names the database
# volume). Every step is recorded; a failure undoes them in reverse order
# (undo_legacy_layout, from on_update_exit), so the old installation starts again.
layout_record() {  # <command...>: one undo step
    LAYOUT_UNDO+=("$(printf '%q ' "$@")")
}
layout_unmove() {  # <old> <new>: undo of a move
    if [[ -L "$1" ]]; then rm -f -- "$1"; fi
    mv -- "$2" "$1"
}
layout_restore() {  # <saved copy> <path>
    cp -p -- "$1" "$2"
}
# Files of the old name that the move replaces (native)
legacy_files() {
    printf '%s\n' "/etc/systemd/system/$LEGACY_SLUG.service" "/etc/cron.d/$LEGACY_SLUG-backup" \
        "/usr/local/bin/$LEGACY_SLUG-backup" "/etc/logrotate.d/$LEGACY_SLUG"
}
# Name of the saved copy in $CONF_DIR/legacy (cron and logrotate files get a suffix)
legacy_file_name() {
    case "$1" in
        */cron.d/*) echo "${1##*/}.cron";;
        */logrotate.d/*) echo "${1##*/}.logrotate";;
        *) echo "${1##*/}";;
    esac
}
migrate_legacy_layout() {
    [[ "$LEGACY_LAYOUT" == yes ]] || return 0
    header "Moving the installation to the new name ($LEGACY_SLUG → $SLUG)"
    LAYOUT_MIGRATING=yes
    LAYOUT_SAVE="$(mktemp -d)"
    local old new f name
    if [[ "$RUNTIME_EFF" == native ]]; then
        systemctl disable --quiet "$LEGACY_SLUG" 2>/dev/null || true
        layout_record systemctl enable --quiet "$LEGACY_SLUG"
        # Unit, backup cron, backup script and logrotate file of the old name
        while read -r f; do
            [[ -f "$f" && ! -L "$f" ]] || continue
            name="$(legacy_file_name "$f")"
            cp -p -- "$f" "$LAYOUT_SAVE/$name"
            rm -f -- "$f"
            layout_record layout_restore "$LAYOUT_SAVE/$name" "$f"
        done < <(legacy_files)
        systemctl daemon-reload
        if id "$LEGACY_SLUG" &>/dev/null; then
            pkill -KILL -u "$LEGACY_SLUG" 2>/dev/null || true
            usermod -l "$SLUG" "$LEGACY_SLUG" || error "Could not rename the user $LEGACY_SLUG to $SLUG."
            layout_record usermod -l "$LEGACY_SLUG" "$SLUG"
            if getent group "$LEGACY_SLUG" &>/dev/null; then
                groupmod -n "$SLUG" "$LEGACY_SLUG" || error "Could not rename the group $LEGACY_SLUG to $SLUG."
                layout_record groupmod -n "$LEGACY_SLUG" "$SLUG"
            fi
            success "Service user and group: $LEGACY_SLUG → $SLUG (uid and gid unchanged)"
        fi
    fi
    while read -r old new; do
        [[ -d "$old" && ! -L "$old" ]] || continue
        mv -- "$old" "$new" || error "Could not move $old to $new."
        layout_record layout_unmove "$old" "$new"
        ln -s -- "$new" "$old" || error "Could not create the symlink $old."
        success "$old → $new (symlink left at $old)"
    done < <(legacy_dir_pairs)
    PRE_UPDATE_DUMP_LEGACY="$PRE_UPDATE_DUMP"
    use_new_names
    if [[ -n "$PRE_UPDATE_DUMP" ]]; then PRE_UPDATE_DUMP="$UPDATE_BACKUP_DIR/${PRE_UPDATE_DUMP##*/}"; fi
    if compgen -G "$LAYOUT_SAVE/*" >/dev/null; then
        # Kept for a rollback to a release of the former name (docs/upgrade-antipastar.md)
        mkdir -p "$CONF_DIR/legacy"
        chmod 700 "$CONF_DIR/legacy"
        layout_record rm -rf -- "$CONF_DIR/legacy"
        cp -p -- "$LAYOUT_SAVE"/* "$CONF_DIR/legacy/"
        success "Copies of the old unit, cron and logrotate files: $CONF_DIR/legacy"
    fi
    LAYOUT_MIGRATING=no
}

# Undo of an unfinished migrate_legacy_layout (from on_update_exit): back to the
# old names, so the old installation can start again.
undo_legacy_layout() {
    local i
    warn "Moving the installation back to the old name ($LEGACY_SLUG)…"
    for (( i = ${#LAYOUT_UNDO[@]} - 1; i >= 0; i-- )); do
        eval "${LAYOUT_UNDO[i]}" || warn "Undo step failed: ${LAYOUT_UNDO[i]}"
    done
    LAYOUT_UNDO=()
    if [[ "$RUNTIME_EFF" == native ]]; then systemctl daemon-reload || true; fi
    use_legacy_names
    if [[ -n "$PRE_UPDATE_DUMP_LEGACY" ]]; then PRE_UPDATE_DUMP="$PRE_UPDATE_DUMP_LEGACY"; fi
    LAYOUT_MIGRATING=no
}

# EXIT trap of --update: removes an unfinished dump file. On a failure or an
# interruption: starts the service (native) or the app container again only
# while the old code and schema are untouched (stopped by this update, no file
# replaced, no migration started); otherwise it stays stopped, because new code
# must never run against the old schema. Then says where the backup is.
on_update_exit() {
    local rc="$1" stopped=no compose
    if [[ -n "$PRE_UPDATE_TMP" ]]; then rm -f -- "$PRE_UPDATE_TMP"; PRE_UPDATE_TMP=""; fi
    [[ "$rc" != 0 && "$LAYOUT_MIGRATING" == yes ]] && undo_legacy_layout
    if [[ -n "$LAYOUT_SAVE" ]]; then rm -rf -- "$LAYOUT_SAVE"; LAYOUT_SAVE=""; fi
    (( rc == 0 )) && return 0
    if [[ "$SERVICE_STOPPED_BY_UPDATE" == yes ]]; then
        stopped=yes
        if [[ "$CODE_REPLACED" == no && "$MIGRATION_STARTED" == no ]]; then
            warn "Starting $SERVICE.service again (old code, no migration has run)…"
            if systemctl start "$SERVICE"; then success "$SERVICE.service started again"
            else warn "$SERVICE.service did not start – check: journalctl -u $SERVICE -n 50"; fi
            SERVICE_STOPPED_BY_UPDATE=no
        else
            warn "$SERVICE.service stays stopped: the new code is in place but the update did not finish. Run the update again, or restore the backup below and reinstall the previous release."
        fi
    fi
    if [[ "$APP_STOPPED_BY_UPDATE" == yes ]]; then
        stopped=yes
        compose="$(compose_cmd) -p $COMPOSE_PROJECT -f compose.yml"
        if [[ "$CODE_REPLACED" == no ]]; then
            warn "Starting the app container again (no file was replaced)…"
            if ( cd "$INSTALL_DIR" && $compose start app ) 2>&1 | hide_secrets; then
                success "App container started again"
            else
                warn "The app container did not start – start it with: cd \"$INSTALL_DIR\" && $compose start app"
            fi
            APP_STOPPED_BY_UPDATE=no
        else
            warn "The app container is stopped: the new files are in place but the update did not finish. Run the update again, or restore the backup below and reinstall the previous release; then start it with: cd \"$INSTALL_DIR\" && $compose up -d"
        fi
    fi
    if [[ -z "$PRE_UPDATE_DUMP" && "$stopped" == yes ]]; then
        warn "The update stopped before the database backup was complete: no file was replaced and the database is unchanged."
    fi
    print_restore_hint
    return 0
}

setup_native_backup() {
    header "Backup configuration"
    local BACKUP_DIR="$NIGHTLY_BACKUP_DIR"
    mkdir -p "$BACKUP_DIR"; chmod 700 "$BACKUP_DIR"; chown postgres:postgres "$BACKUP_DIR" 2>/dev/null || true
    # The database keeps its name 'pastegate'. Dumps of the former name
    # (pastegate_*.sql.gz) age out with the same 7 days.
    cat > "/usr/local/bin/$SLUG-backup" << BACKUP_SCRIPT
#!/usr/bin/env bash
set -euo pipefail
BACKUP_DIR=$BACKUP_DIR
FILE="\${BACKUP_DIR}/${SLUG}_\$(date +%Y-%m-%d_%H%M).sql.gz"
# Runs as OS user postgres (peer auth via the local socket)
pg_dump pastegate | gzip > "\$FILE"
chmod 600 "\$FILE"
find "\$BACKUP_DIR" \( -name '${SLUG}_*.sql.gz' -o -name '${LEGACY_SLUG}_*.sql.gz' \) -mtime +7 -delete
echo "Backup created: \$FILE"
BACKUP_SCRIPT
    chmod 755 "/usr/local/bin/$SLUG-backup"
    local CRON_FILE="/etc/cron.d/$SLUG-backup"
    # Output goes to syslog/journal: postgres may not create files under /var/log,
    # and redirecting there would abort the job before it starts.
    if [[ -d /etc/cron.d ]]; then
        echo "0 2 * * * postgres /usr/local/bin/$SLUG-backup 2>&1 | logger -t $SLUG-backup" > "$CRON_FILE"
        chmod 644 "$CRON_FILE"
    fi
    success "Backup cron configured (daily at 02:00, 7-day retention)"
}

# ── Generate SETUP_TOKEN ──────────────────────────────────────────
# The token lives in $STATE_DIR and belongs to the account the app runs as
# (native: the service user, 600), so the backend can delete it after setup. The file
# is only cleanup: once setup_state.completed is set in the DB, every setup
# endpoint answers 403, token or not.
write_setup_token() {
    header "Generating setup token"
    SETUP_TOKEN="$(openssl rand -hex 32)"
    local owner="$CONTAINER_UID"   # container: app user of the image (bind mount $STATE_DIR)
    [[ "$RUNTIME_EFF" == "native" ]] && owner=$SERVICE
    mkdir -p "$STATE_DIR"
    chown "$owner:$owner" "$STATE_DIR"; chmod 700 "$STATE_DIR"
    ( umask 077; echo -n "$SETUP_TOKEN" > "$STATE_DIR/SETUP_TOKEN" )
    chown "$owner:$owner" "$STATE_DIR/SETUP_TOKEN"; chmod 600 "$STATE_DIR/SETUP_TOKEN"
    # Token location of older versions – no longer read by the backend
    rm -f "$INSTALL_DIR/SETUP_TOKEN"
    success "SETUP_TOKEN written to $STATE_DIR/SETUP_TOKEN"
}

# ==================================================================
#  Main flow
# ==================================================================
connectivity_test() {
    header "Connectivity test"
    sleep 2
    API_CODE=$(curl -sk -o /dev/null -w "%{http_code}" "http://127.0.0.1:8000/api/v1/ping" 2>/dev/null || echo "000")
    [[ "$API_CODE" == "200" ]] && success "Backend reachable (port 8000)" \
        || warn "Backend not responding (HTTP $API_CODE) – check (container: logs / native: journalctl -u $SERVICE)"
}

if [[ "$UPDATE" == "yes" ]]; then
    # Failure or interruption: clean up, restart if safe, say where the backup is
    trap 'on_update_exit $?' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    case "$RUNTIME_EFF" in
        podman|docker) update_container;;
        native)        update_native;;
        *)             error "Unknown runtime: $RUNTIME_EFF";;
    esac
    # Only after a successful update: a failed one keeps every dump
    prune_pre_update_dumps
    connectivity_test
    echo ""
    echo -e "${GREEN}  $PRODUCT update complete${RESET} (nginx, TLS and data unchanged; .env only gained missing keys, the app logs in as $APP_DB_USER)"
    print_restore_hint
    echo ""
    exit 0
fi

case "$RUNTIME_EFF" in
    podman|docker) install_container; write_setup_token;;
    native)        install_native;    write_setup_token;;
    *)             error "Unknown runtime: $RUNTIME_EFF";;
esac

connectivity_test

# ── Summary ───────────────────────────────────────────────────────
echo ""
echo -e "${BOLD}══════════════════════════════════════════════════════${RESET}"
echo -e "${GREEN}  $PRODUCT installation complete${RESET}"
echo -e "${BOLD}══════════════════════════════════════════════════════${RESET}"
echo ""
echo -e "  Dashboard:   ${CYAN}${PROTO}://${DOMAIN}${RESET}"
echo -e "  Setup-URL:   ${CYAN}${PROTO}://${DOMAIN}/setup${RESET}"
echo ""
echo -e "  ${BOLD}SETUP_TOKEN (for the initial setup in the browser):${RESET}"
echo -e "  ${YELLOW}${SETUP_TOKEN}${RESET}"
echo ""
echo -e "  Open ${PROTO}://${DOMAIN}/setup and enter the token"
echo -e "  to create the first admin account."
echo -e "  /setup is locked for good (also with the token) as soon as the wizard is"
echo -e "  finished or an admin logs in for the first time."
echo ""
echo -e "  Token file:  ${STATE_DIR}/SETUP_TOKEN (chmod 600, deleted after setup)"
echo -e "  Runtime:     ${RUNTIME_EFF}"
if [[ "$RUNTIME_EFF" == "native" ]]; then
    echo -e "  Logs:        journalctl -u $SERVICE -f"
    echo -e "  Config:      ${INSTALL_DIR}/backend/.env (root:$SERVICE 640)"
else
    echo -e "  Logs:        cd ${INSTALL_DIR} && $(compose_cmd) -p $COMPOSE_PROJECT logs -f"
fi
echo -e "  Update:      sudo bash install.sh --update   (from a new source checkout)"
echo -e "  Uninstall:   sudo bash ${INSTALL_DIR}/uninstall.sh   (--purge wipes data)"
echo ""
