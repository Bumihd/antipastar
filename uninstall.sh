#!/usr/bin/env bash
# Antipastar – uninstall.sh
#
# Removes an Antipastar installation. Automatically detects container vs.
# native installation. Idempotent: running it multiple times is harmless.
# Also removes an installation of the former name Pastegate (/opt/pastegate),
# and the symlinks that install.sh --update leaves at the old paths.
#
#   sudo bash uninstall.sh            Default (DATA-SAFE):
#                                       - stop + disable + remove systemd service
#                                       - remove nginx site + reload
#                                       - remove app directory + SETUP_TOKEN
#                                       - stop + remove containers (volumes are KEPT)
#                                     DB, DB users, backups and the owner login
#                                     /etc/antipastar/migration.env are KEPT.
#
#   sudo bash uninstall.sh --purge    Additionally (DESTRUCTIVE, asks for confirmation):
#                                       - drop PostgreSQL DB + DB users (the database
#                                         keeps its former name: database pastegate,
#                                         owner pastegate, application login pastegate_app)
#                                       - delete container volumes
#                                       - delete backups under /var/backups/antipastar
#                                         and the pre-update dumps under
#                                         /var/backups/antipastar-update
#                                       - delete SIEM files under /var/log/antipastar
#                                       - delete /etc/antipastar incl. migration.env
#
#   --yes      Skip the --purge confirmation (for automation)
#   -h|--help  Help

set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'
info()    { echo -e "${CYAN}  >${RESET} $*"; }
success() { echo -e "${GREEN}  ok${RESET} $*"; }
warn()    { echo -e "${YELLOW}  warn${RESET} $*"; }
header()  { echo -e "\n${BOLD}── $* ${RESET}"; }

PRODUCT=Antipastar
SLUG=antipastar
LEGACY_SLUG=pastegate   # the former product name (paths of installations made before 0.3)
NAMES=("$SLUG" "$LEGACY_SLUG")
INSTALL_DIR=/opt/$SLUG
# An installation of the former name that was never updated
if [[ ! -d "$INSTALL_DIR" && -d /opt/$LEGACY_SLUG && ! -L /opt/$LEGACY_SLUG ]]; then
    INSTALL_DIR=/opt/$LEGACY_SLUG
fi
PURGE="no"; ASSUME_YES="no"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --purge) PURGE="yes"; shift;;
        --yes|-y) ASSUME_YES="yes"; shift;;
        -h|--help) sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'; exit 0;;
        *) echo "Unknown argument: $1"; exit 1;;
    esac
done

[[ $EUID -ne 0 ]] && { echo -e "${RED}Please run as root or with sudo.${RESET}"; exit 1; }

header "$PRODUCT uninstall"
[[ "$PURGE" == "yes" ]] && warn "PURGE mode: DB, volumes and backups will be deleted!" \
                        || info "Data-safe mode: DB and backups are kept."

# remove_path <path>: a symlink is removed, never followed
remove_path() {
    if [[ -L "$1" ]]; then rm -f -- "$1"; elif [[ -e "$1" ]]; then rm -rf -- "$1"; fi
}

# ── Detect & remove container installation ────────────────────────
COMPOSE=""
# Compose project: written into compose.yml by install.sh since 0.3, else the
# directory name. It names the containers and the database volume.
PROJECT="$(basename "$INSTALL_DIR")"
if [[ -f "$INSTALL_DIR/compose.yml" ]]; then
    p="$(sed -n 's/^# compose-project: *\([a-z0-9_-]*\)$/\1/p' "$INSTALL_DIR/compose.yml" | head -1)"
    PROJECT="${p:-$PROJECT}"
fi

# Runtime that holds the database volume of the installation (docker or podman);
# exit 1 if no runtime or both have it.
installed_runtime() {
    local vol="${PROJECT}_${PROJECT}_db" found=()
    command -v docker &>/dev/null && docker volume inspect "$vol" &>/dev/null && found+=(docker)
    command -v podman &>/dev/null && podman volume inspect "$vol" &>/dev/null && found+=(podman)
    [[ ${#found[@]} -eq 1 ]] || return 1
    echo "${found[0]}"
}

# Compose tool of the runtime the installation uses; on a host with Docker and
# Podman the other runtime's compose would not find the containers.
detect_compose() {
    local rt
    rt="$(installed_runtime)" || rt=""
    if [[ "$rt" != docker ]]; then
        if command -v podman-compose &>/dev/null; then echo "podman-compose"; return
        elif podman compose version &>/dev/null 2>&1; then echo "podman compose"; return; fi
    fi
    if [[ "$rt" != podman ]]; then
        if docker compose version &>/dev/null 2>&1; then echo "docker compose"; return
        elif command -v docker-compose &>/dev/null; then echo "docker-compose"; return; fi
    fi
    echo ""
}

if [[ -f "$INSTALL_DIR/compose.yml" ]]; then
    header "Stopping + removing containers"
    COMPOSE="$(detect_compose)"
    if [[ -n "$COMPOSE" ]]; then
        if [[ "$PURGE" == "yes" ]]; then
            ( cd "$INSTALL_DIR" && $COMPOSE -p "$PROJECT" -f compose.yml down -v ) 2>/dev/null \
                && success "Containers + volumes removed" || warn "compose down -v failed"
        else
            ( cd "$INSTALL_DIR" && $COMPOSE -p "$PROJECT" -f compose.yml down ) 2>/dev/null \
                && success "Containers stopped + removed (volumes kept)" || warn "compose down failed"
        fi
    else
        warn "No compose tool found – remove containers manually if needed."
    fi
fi

# ── Remove systemd service ────────────────────────────────────────
header "Removing systemd service"
# Always stop – service detection via list-unit-files is unreliable.
for n in "${NAMES[@]}"; do
    systemctl stop "$n" 2>/dev/null || true
    systemctl disable "$n" 2>/dev/null || true
done
# Fallback: kill the running process hard in case the unit file is already gone
pkill -f 'uvicorn app.main:app' 2>/dev/null || true
success "Service stopped (if it was active)"
for n in "${NAMES[@]}"; do remove_path "/etc/systemd/system/$n.service"; done
systemctl daemon-reload 2>/dev/null || true

# ── Remove nginx site ─────────────────────────────────────────────
header "Removing nginx configuration"
removed_nginx="no"
for n in "${NAMES[@]}"; do
    for p in "/etc/nginx/sites-enabled/$n" "/etc/nginx/sites-available/$n" "/etc/nginx/conf.d/$n.conf" \
             "/etc/nginx/conf.d/${n}_limit.conf" "/etc/nginx/conf.d/${n}_proto.conf"; do
        if [[ -e "$p" || -L "$p" ]]; then rm -f "$p"; removed_nginx="yes"; fi
    done
done
if [[ "$removed_nginx" == "yes" ]]; then
    if command -v nginx &>/dev/null && nginx -t &>/dev/null; then
        systemctl reload nginx 2>/dev/null || nginx -s reload 2>/dev/null || true
    fi
    success "nginx site removed + reloaded"
else
    info "No nginx site found"
fi

# ── Remove backup cron + helper (backups themselves are kept unless --purge) ──
for n in "${NAMES[@]}"; do
    rm -f "/etc/cron.d/$n-backup" "/usr/local/bin/$n-backup" 2>/dev/null || true
    # logrotate of the SIEM files (the files themselves are kept unless --purge)
    rm -f "/etc/logrotate.d/$n" 2>/dev/null || true
done

# ── Remove app directory + SETUP_TOKEN ────────────────────────────
header "Removing application files"
for n in "${NAMES[@]}"; do
    if [[ -d "/var/lib/$n" && ! -L "/var/lib/$n" ]]; then
        rm -f "/var/lib/$n/SETUP_TOKEN" 2>/dev/null || true
        rmdir "/var/lib/$n" 2>/dev/null || true
    fi
done
for n in "${NAMES[@]}"; do
    [[ -L "/var/lib/$n" && ! -e "/var/lib/$n" ]] && rm -f "/var/lib/$n"
done
if [[ -d "$INSTALL_DIR" ]]; then
    rm -f "$INSTALL_DIR/SETUP_TOKEN" 2>/dev/null || true
    rm -rf "$INSTALL_DIR"
    success "App directory removed ($INSTALL_DIR)"
else
    info "App directory already removed"
fi
remove_path "/opt/$LEGACY_SLUG"   # symlink left by the move to the new name
# /etc/<name>: TLS files and the copies of the old unit go; the owner login of the
# kept database (migration.env, read by install.sh) stays until --purge
for n in "${NAMES[@]}"; do
    if [[ -d "/etc/$n" && ! -L "/etc/$n" ]]; then
        find "/etc/$n" -mindepth 1 -maxdepth 1 ! -name migration.env -exec rm -rf -- {} + 2>/dev/null || true
        rmdir "/etc/$n" 2>/dev/null || true
    fi
done
for n in "${NAMES[@]}"; do
    [[ -L "/etc/$n" && ! -e "/etc/$n" ]] && rm -f "/etc/$n"
done

# ── PURGE: DB + DB-User + Backups ─────────────────────────────────
if [[ "$PURGE" == "yes" ]]; then
    header "PURGE: deleting database + backups"
    if [[ "$ASSUME_YES" != "yes" ]]; then
        echo -e "${RED}  This IRREVERSIBLY deletes the PostgreSQL database 'pastegate', the DB users,${RESET}"
        echo -e "${RED}  all backups under /var/backups/$SLUG and /var/backups/$SLUG-update and SIEM files under /var/log/$SLUG${RESET}"
        echo -e "${RED}  (and the same paths of the former name $LEGACY_SLUG).${RESET}"
        read -rp "  Type '$SLUG' to confirm: " CONFIRM
        [[ "$CONFIRM" != "$SLUG" ]] && { warn "Aborted – DB/backups are kept."; exit 0; }
    fi

    # Native PostgreSQL (via the local postgres superuser). The database and its
    # roles keep the former name on every installation.
    if command -v psql &>/dev/null && id postgres &>/dev/null; then
        sudo -u postgres psql -c "DROP DATABASE IF EXISTS pastegate;" 2>/dev/null \
            && success "Database 'pastegate' deleted" || warn "DB drop failed (possibly a container DB)"
        # The application's login (install.sh since 0.3); after the database, which
        # holds its grants
        sudo -u postgres psql -c "DROP ROLE IF EXISTS pastegate_app;" 2>/dev/null \
            && success "DB user 'pastegate_app' deleted" || warn "Role drop skipped (pastegate_app)"
        sudo -u postgres psql -c "DROP ROLE IF EXISTS pastegate;" 2>/dev/null \
            && success "DB user 'pastegate' deleted" || warn "Role drop skipped"
    else
        info "No local PostgreSQL – container volume was already removed via 'down -v'."
    fi

    # Backups (nightly dumps and the dumps taken by install.sh --update), SIEM JSON
    # Lines files and the owner login, under both names; symlinks are only unlinked
    for n in "${NAMES[@]}"; do
        for d in "/var/backups/$n" "/var/backups/$n-update" "/var/log/$n" "/etc/$n"; do
            if [[ -e "$d" || -L "$d" ]]; then
                remove_path "$d"
                success "Deleted $d"
            fi
        done
    done
fi

echo ""
echo -e "${GREEN}  $PRODUCT has been removed.${RESET}"
if [[ "$PURGE" != "yes" ]]; then
    echo -e "  ${YELLOW}Note:${RESET} DB 'pastegate', backups under /var/backups/$SLUG and /var/backups/$SLUG-update,"
    echo -e "  SIEM files under /var/log/$SLUG and the owner login /etc/$SLUG/migration.env are kept"
    echo -e "  (an installation that was never updated keeps them under the paths of the former name $LEGACY_SLUG)."
    echo -e "  Remove completely with: ${CYAN}sudo bash uninstall.sh --purge${RESET}"
fi
echo ""
