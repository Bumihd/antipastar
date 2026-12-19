# Installer functions, run in bash against temporary directories.
#
# install.sh executes its main flow at top level, so single functions (plus the
# helpers and arrays they use) are cut out of the script and run on their own.
# chown/chgrp/id are stubbed: the tests do not run as root.

import gzip
import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys

import pytest

INSTALL_SH = os.path.join(os.path.dirname(__file__), '..', '..', 'install.sh')

HELPERS = r"""
set -euo pipefail
info() { :; }; success() { :; }; warn() { :; }; header() { :; }
error() { echo "ERROR: $*" >&2; exit 1; }
chown() { :; }; chgrp() { :; }
: "${PRODUCT:=Antipastar}" "${SLUG:=antipastar}" "${LEGACY_SLUG:=pastegate}" "${SERVICE:=antipastar}"
: "${COMPOSE_PROJECT:=antipastar}" "${CONF_DIR:=/etc/antipastar}"
: "${DB_VOLUME:=${COMPOSE_PROJECT}_${COMPOSE_PROJECT}_db}" "${LEGACY_LAYOUT:=no}" "${LAYOUT_MIGRATING:=no}"
: "${LAYOUT_SAVE:=}" "${PRE_UPDATE_DUMP_LEGACY:=}"
LAYOUT_UNDO=()
"""


def _source() -> str:
    with open(INSTALL_SH, encoding='utf-8') as f:
        return f.read()


def _function(name: str) -> str:
    lines, out, inside = _source().splitlines(), [], False
    for line in lines:
        if line.startswith(f'{name}() {{'):
            inside = True
        if inside:
            out.append(line)
            if line == '}':
                return '\n'.join(out)
    raise AssertionError(f'function {name} not found in install.sh')


def _block(start: str, end: str) -> str:
    text = _source()
    i = text.index(start)
    return text[i : text.index(end, i) + len(end)]


def _run(script: str, **env) -> subprocess.CompletedProcess:
    return subprocess.run(
        ['bash', '-c', script],
        capture_output=True,
        text=True,
        env={**os.environ, **{k: str(v) for k, v in env.items()}},
    )


def _mode(path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


ID_CONTAINER = 'id() { return 1; }'  # no service user: container case
ID_NATIVE = 'id() { [[ "${1:-}" == "-gn" ]] && echo antipastar; return 0; }'


# ── F1: symlinks ──────────────────────────────────────────────────


@pytest.mark.parametrize('id_stub,expected', [(ID_CONTAINER, 0o600), (ID_NATIVE, 0o640)])
def test_apply_permissions_does_not_follow_symlinks(tmp_path, id_stub, expected):
    inst = tmp_path / 'opt'
    (inst / 'backend').mkdir(parents=True)
    (inst / 'extension').mkdir()
    env = inst / 'backend' / '.env'
    env.write_text('SECRET_KEY=x\n')
    env.chmod(0o600)
    outside = tmp_path / 'shadow'
    outside.write_text('secret\n')
    outside.chmod(0o600)
    (inst / 'extension' / 'icon.png').symlink_to('../backend/.env')
    (inst / 'extension' / 'other.png').symlink_to(outside)
    code = inst / 'backend' / 'app.py'
    code.write_text('print(1)\n')
    code.chmod(0o600)

    r = _run(HELPERS + id_stub + '\n' + _function('apply_permissions') + '\napply_permissions', INSTALL_DIR=inst)
    assert r.returncode == 0, r.stderr
    assert _mode(env) == expected
    assert _mode(outside) == 0o600
    assert _mode(code) == 0o644


def test_apply_permissions_keeps_compose_private(tmp_path):
    inst = tmp_path / 'opt'
    (inst / 'backend').mkdir(parents=True)
    compose = inst / 'compose.yml'
    compose.write_text('POSTGRES_PASSWORD: x\n')
    compose.chmod(0o644)
    r = _run(HELPERS + ID_CONTAINER + '\n' + _function('apply_permissions') + '\napply_permissions', INSTALL_DIR=inst)
    assert r.returncode == 0, r.stderr
    assert _mode(compose) == 0o600


def test_source_with_symlink_is_refused(tmp_path):
    src = tmp_path / 'src'
    (src / 'extension').mkdir(parents=True)
    (src / 'extension' / 'x.png').symlink_to('../backend/.env')
    r = _run(HELPERS + _function('check_source_symlinks') + '\ncheck_source_symlinks', SRC_DIR=src)
    assert r.returncode != 0
    assert 'extension/x.png' in r.stderr


def test_symlinks_in_node_modules_and_hidden_dirs_are_allowed(tmp_path):
    src = tmp_path / 'src'
    (src / 'dashboard' / 'node_modules' / '.bin').mkdir(parents=True)
    (src / 'dashboard' / 'node_modules' / '.bin' / 'vite').symlink_to('../vite/bin/vite.js')
    (src / '.git').mkdir()
    (src / '.git' / 'link').symlink_to('/etc/hostname')
    r = _run(HELPERS + _function('check_source_symlinks') + '\ncheck_source_symlinks', SRC_DIR=src)
    assert r.returncode == 0, r.stderr


# ── F2: stale files from the old layout ──────────────────────────


def test_install_app_files_drops_planted_files_and_keeps_env(tmp_path):
    src = tmp_path / 'src'
    (src / 'backend' / 'app').mkdir(parents=True)
    (src / 'backend' / 'app' / 'main.py').write_text('app = 1\n')
    (src / 'extension').mkdir()
    (src / 'extension' / 'content.js').write_text('//\n')
    inst = tmp_path / 'opt'
    (inst / 'backend' / 'alembic' / 'versions').mkdir(parents=True)
    (inst / 'backend' / 'alembic' / 'versions' / 'zz_planted.py').write_text('import os\n')
    (inst / 'backend' / 'psycopg2').mkdir()
    (inst / 'extension').mkdir()
    (inst / 'extension' / 'old.js').write_text('//\n')
    (inst / 'backend' / '.env').write_text('HMAC_SALT=keep\n')

    script = (
        HELPERS
        + _block('INSTALL_EXCLUDES=(', ')')
        + '\n'
        + _block('STALE_PATHS=(', ')')
        + '\n'
        + _function('check_source_symlinks')
        + '\n'
        + _function('install_app_files')
        + '\ninstall_app_files'
    )
    r = _run(script, SRC_DIR=src, INSTALL_DIR=inst)
    assert r.returncode == 0, r.stderr
    assert not (inst / 'backend' / 'alembic').exists()
    assert not (inst / 'backend' / 'psycopg2').exists()
    assert not (inst / 'extension' / 'old.js').exists()
    assert (inst / 'backend' / 'app' / 'main.py').read_text() == 'app = 1\n'
    assert (inst / 'backend' / '.env').read_text() == 'HMAC_SALT=keep\n'


# ── F4: forwarded headers ─────────────────────────────────────────


def test_nothing_trusts_forwarded_headers_from_everyone():
    text = _source()
    assert "FWD_ALLOW_IPS='*'" not in text
    assert 'FORWARDED_ALLOW_IPS=*' not in text
    # nginx passes exactly one value (its $remote_addr), never the client's header
    assert '$proxy_add_x_forwarded_for' not in text
    assert text.count('X-Forwarded-For \\$remote_addr;') >= 4


def _subnet_block() -> str:
    return _block('[[ -z "$CONTAINER_SUBNET" && -f', '$(( BASH_REMATCH[4] + 1 ))"')


@pytest.mark.parametrize(
    'given,compose,expected',
    [
        ('', None, '10.231.250.0/24 10.231.250.1'),  # default
        ('172.30.9.0/24', None, '172.30.9.0/24 172.30.9.1'),  # --container-subnet
        ('', '        - subnet: 10.50.0.0/24\n', '10.50.0.0/24 10.50.0.1'),  # --update keeps it
    ],
)
def test_container_subnet_selection(tmp_path, given, compose, expected):
    if compose:
        (tmp_path / 'compose.yml').write_text(compose)
    r = _run(
        HELPERS + _subnet_block() + '\necho "$CONTAINER_SUBNET $CONTAINER_GATEWAY"',
        INSTALL_DIR=tmp_path,
        CONTAINER_SUBNET=given,
    )
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == expected


@pytest.mark.parametrize(
    'bad',
    [
        '10.231.250.0',
        'fd00::/64',
        '10.0.0.0/31',
        'x.y.z.0/24',
        '300.1.1.0/24',
        '10.0.0.010/24',
        '10.0.0.08/24',
        '10.0.0.0/0',
        '10.0.0.0/7',
        '10.0.0.254/24',
    ],
)
def test_invalid_container_subnet_is_refused(tmp_path, bad):
    r = _run(HELPERS + _subnet_block(), INSTALL_DIR=tmp_path, CONTAINER_SUBNET=bad)
    assert r.returncode != 0 and 'Invalid --container-subnet' in r.stderr


def test_container_env_and_compose_trust_only_the_network_gateway(tmp_path):
    inst = tmp_path / 'opt'
    (inst / 'backend').mkdir(parents=True)
    script = (
        HELPERS
        + 'CONTAINER_SUBNET=10.231.250.0/24; CONTAINER_GATEWAY=10.231.250.1\n'
        + 'APP_DB_USER=pastegate_app; APP_DB_PASS=apppw\n'
        + _function('url_encode')
        + '\n'
        + _function('write_env')
        + '\n'
        + _function('write_compose')
        + '\n'
        + 'FWD_ALLOW_IPS="$CONTAINER_GATEWAY" write_env db 5432 container\nwrite_compose'
    )
    r = _run(
        script,
        INSTALL_DIR=inst,
        STATE_DIR=tmp_path / 'state',
        SIEM_LOG_DIR=tmp_path / 'log',
        DB_PASS='pw',
        PROTO='https',
        DOMAIN='example.org',
    )
    assert r.returncode == 0, r.stderr
    env = (inst / 'backend' / '.env').read_text()
    assert 'FORWARDED_ALLOW_IPS=10.231.250.1\n' in env
    # the app login only: no owner (a superuser in the db container) in .env
    assert 'DATABASE_URL=postgresql://pastegate_app:apppw@db:5432/pastegate\n' in env
    assert 'MIGRATION_DATABASE_URL' not in env and ':pw@' not in env
    compose = (inst / 'compose.yml').read_text()
    assert 'subnet: 10.231.250.0/24' in compose and 'gateway: 10.231.250.1' in compose
    assert _mode(inst / 'backend' / '.env') == 0o600
    assert _mode(inst / 'compose.yml') == 0o600


# ── Review of Block G: .env itself as a link, update order, terminal ──


@pytest.mark.parametrize('kind', ['symlink', 'hardlink'])
def test_apply_permissions_refuses_linked_env(tmp_path, kind):
    inst = tmp_path / 'opt'
    (inst / 'backend').mkdir(parents=True)
    target = tmp_path / 'shadow'
    target.write_text('root:x\n')
    target.chmod(0o600)
    env = inst / 'backend' / '.env'
    if kind == 'symlink':
        env.symlink_to(target)
    else:
        os.link(target, env)
    r = _run(HELPERS + ID_NATIVE + '\n' + _function('apply_permissions') + '\napply_permissions', INSTALL_DIR=inst)
    assert r.returncode != 0 and 'refusing to continue' in r.stderr
    assert _mode(target) == 0o600


def test_update_stops_service_before_replacing_code():
    body = _function('update_native')
    assert (
        body.index('systemctl stop "$SERVICE"')
        < body.index('pkill -KILL -u "$SERVICE"')
        < body.index('install_app_files')
    )


def test_alembic_runs_in_own_session_without_terminal():
    body = _function('run_as_service_user')
    assert 'setsid -w runuser -u "$SERVICE" --' in body
    assert body.count('</dev/null') == 2
    assert 'cd "$INSTALL_DIR/backend"' in body and 'PYTHONDONTWRITEBYTECODE=1' in body
    assert 'run_as_service_user "$INSTALL_DIR/venv/bin/python3" -m app.cli check-db 2>&1 | hide_secrets' in (
        _function('run_check_db')
    )
    # the migration reads the owner login on stdin: a pipe, never a terminal
    body = _function('run_as_service_user_stdin')
    assert body.index('[[ -p /dev/stdin ]] || error') < body.index('setsid -w runuser -u "$SERVICE" --')
    assert '</dev/null' not in body and 'PYTHONDONTWRITEBYTECODE=1' in body
    # the URL goes to app.cli migrate on stdin; it never enters the environment
    body = _function('run_app_migrate')
    assert 'run_as_service_user_stdin "$INSTALL_DIR/venv/bin/python3" -m app.cli migrate --url-stdin' in body
    assert 'export' not in body and 'read -r' not in body
    assert "compose_app_step 'python -m app.cli migrate --url-stdin'" in _function('container_db_steps')
    # the su fallback gets its own session as well (no root terminal, TIOCSTI)
    for fn in ('run_as_service_user', 'run_as_service_user_stdin'):
        body = _function(fn)
        assert 'setsid -w su -s /bin/sh "$SERVICE"' in body and ' su -s' not in body.replace('setsid -w su -s', '')


def test_stdin_runner_refuses_a_terminal_or_file(tmp_path):
    script = '\n'.join([HELPERS, _function('run_as_service_user_stdin'), 'run_as_service_user_stdin true'])
    r = subprocess.run(['bash', '-c', script], stdin=subprocess.DEVNULL, capture_output=True, text=True)
    assert r.returncode != 0 and 'stdin is not a pipe' in r.stderr


def test_native_install_and_update_migrate_like_the_container():
    assert 'python -m app.cli migrate' in _function('container_db_steps')
    for fn in ('install_native', 'update_native'):
        body = _function(fn)
        assert 'run_app_migrate' in body and 'run_alembic' not in body and 'alembic upgrade' not in body
        assert 'Database migration failed' in body and 'Database check failed' in body


# ── Python of the native runtime ──────────────────────────────────


def _python_ok(py_min: str) -> int:
    script = '\n'.join([HELPERS, f'PY_MIN={py_min}', _function('python_ok'), f'python_ok {sys.executable}'])
    return _run(script).returncode


def test_python_version_check():
    major, minor = sys.version_info[:2]
    assert _python_ok(f'{major}.{minor}') == 0
    assert _python_ok(f'{major}.{minor - 1}') == 0
    assert _python_ok(f'{major}.{minor + 1}') != 0


def test_python_and_uv_are_pinned():
    src = _source()
    assert '\nPY_MIN=3.11 ' in src
    assert re.search(r'\nPY_MANAGED=3\.13\.\d+ ', src)  # an exact Python, not just 3.13
    assert re.search(r'\nUV_VERSION=\d+\.\d+\.\d+\n', src)
    for target in ('X86_64_GNU', 'AARCH64_GNU', 'X86_64_MUSL', 'AARCH64_MUSL'):
        assert re.search(rf'\nUV_SHA256_{target}=[0-9a-f]{{64}}\n', src), target


def _stub_python(path, version: str | None, has_venv: bool = True):
    """An interpreter stub: version None = present but unusable."""
    ok = version is not None and tuple(map(int, version.split('.'))) >= (3, 11)
    path.write_text(
        '#!/bin/sh\n'
        'case "$2" in\n'
        f'  *ensurepip*) exit {0 if has_venv else 1};;\n'
        f'  *sys.exit*) exit {0 if ok else 1};;\n'
        f'  *) echo {version or "?"};;\n'
        'esac\n'
    )
    path.chmod(0o755)


def _python_env(tmp_path, pythons: dict) -> str:
    """A PATH whose python3/python3.1x are stubs (also hiding real interpreters)."""
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir(exist_ok=True)
    for name in ('python3', 'python3.13', 'python3.12', 'python3.11'):
        version, has_venv = pythons.get(name, (None, True))
        _stub_python(bin_dir / name, version, has_venv)
    return f'{bin_dir}:/usr/bin:/bin'


@pytest.mark.parametrize(
    'pythons, expected',
    [
        ({'python3': ('3.12', True)}, 'python3'),
        ({'python3': ('3.10', True), 'python3.11': ('3.11', True)}, 'python3.11'),
        ({'python3': ('3.12', False), 'python3.13': ('3.13', True)}, 'python3.13'),  # python3 without venv
        ({'python3': ('3.10', True)}, None),
        ({'python3': ('3.10', True), 'python3.12': ('3.12', False)}, None),
    ],
)
def test_system_python_selection(tmp_path, pythons, expected):
    path = _python_env(tmp_path, pythons)
    script = '\n'.join([HELPERS, 'PY_MIN=3.11', _function('python_ok'), _function('system_python'), 'system_python'])
    r = subprocess.run(['/bin/bash', '-c', script], capture_output=True, text=True, env={**os.environ, 'PATH': path})
    if expected is None:
        assert r.returncode != 0 and r.stdout == ''
    else:
        assert r.returncode == 0, r.stderr
        assert r.stdout.strip() == str(tmp_path / 'bin' / expected)


def _uv_archive(tmp_path, log) -> tuple[str, str]:
    """A uv release archive whose uv only logs its calls; 'python install' links
    the test interpreter into UV_PYTHON_INSTALL_DIR. Returns (path, sha256)."""
    root = tmp_path / 'archive' / 'uv-x86_64-unknown-linux-gnu'
    root.mkdir(parents=True)
    (root / 'uv').write_text(
        f"""#!/bin/bash
echo "uv $* dir=$UV_PYTHON_INSTALL_DIR cache=$UV_CACHE_DIR" >> {log}
if [[ "$1 $2" == "python install" ]]; then
    mkdir -p "$UV_PYTHON_INSTALL_DIR/cpython-3.13.18/bin"
    ln -sf {sys.executable} "$UV_PYTHON_INSTALL_DIR/cpython-3.13.18/bin/python3.13"
elif [[ "$1 $2" == "python find" ]]; then
    echo "$UV_PYTHON_INSTALL_DIR/cpython-3.13.18/bin/python3.13"
fi
"""
    )
    (root / 'uv').chmod(0o755)
    tarball = tmp_path / 'uv.tar.gz'
    subprocess.run(['tar', '-czf', str(tarball), '-C', str(tmp_path / 'archive'), root.name], check=True)
    return str(tarball), hashlib.sha256(tarball.read_bytes()).hexdigest()


def _provide_python(tmp_path, system_version: str, checksum: str | None = None, download_ok: bool = True):
    """provide_python on a machine whose python3 has the given version. curl is a
    stub that logs its call and serves a fake uv archive (or fails)."""
    log = tmp_path / 'calls.log'
    tarball, sha = _uv_archive(tmp_path, log)
    path = _python_env(tmp_path, {'python3': (system_version, True)})
    curl = tmp_path / 'bin' / 'curl'
    out = 'cp ' + tarball + ' "$out"' if download_ok else 'exit 22'
    curl.write_text(
        '#!/bin/bash\n'
        f'echo "curl $*" >> {log}\n'
        'while [[ $# -gt 0 ]]; do [[ "$1" == -o ]] && out="$2"; shift; done\n'
        f'{out}\n'
    )
    curl.chmod(0o755)
    tar = tmp_path / 'bin' / 'tar'  # logs each unpack, then runs the real tar
    tar.write_text(f'#!/bin/bash\necho "tar $*" >> {log}\nexec {shutil.which("tar")} "$@"\n')
    tar.chmod(0o755)
    script = '\n'.join(
        [
            HELPERS,
            'warn() { echo "WARN: $*"; }',
            'PY_MIN=3.11',
            'PY_MANAGED=3.13.18',
            'UV_VERSION=0.13.15',
            f'UV_SHA256_X86_64_GNU={checksum or sha}',
            f'INSTALL_DIR={tmp_path}/opt',
            f'export TMPDIR={tmp_path}/tmp',
            _function('python_ok'),
            _function('python_version'),
            _function('system_python'),
            _function('uv_target'),
            'uv_target() { echo x86_64-unknown-linux-gnu; }',
            _function('uv_sha256'),
            _function('fetch_uv'),
            _function('provide_python'),
            'provide_python',
            'echo "VENV_PYTHON=$VENV_PYTHON"',
        ]
    )
    (tmp_path / 'tmp').mkdir()
    r = subprocess.run(['/bin/bash', '-c', script], capture_output=True, text=True, env={**os.environ, 'PATH': path})
    calls = log.read_text().splitlines() if log.exists() else []
    return r, calls


def test_provide_python_uses_a_new_enough_system_python_without_download(tmp_path):
    r, calls = _provide_python(tmp_path, '3.12')
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip().endswith(f'VENV_PYTHON={tmp_path}/bin/python3')
    assert calls == []  # no curl, no uv
    assert not (tmp_path / 'opt' / 'python').exists()


def test_provide_python_installs_the_pinned_python_with_the_checked_uv(tmp_path):
    r, calls = _provide_python(tmp_path, '3.10')
    assert r.returncode == 0, r.stderr
    venv_python = r.stdout.strip().split('VENV_PYTHON=')[-1]
    assert venv_python == f'{tmp_path}/opt/python/cpython-3.13.18/bin/python3.13'
    # uv from its GitHub release (HTTPS only), then exactly PY_MANAGED into the installation directory
    assert calls[0].startswith('curl -fsSL --proto =https --tlsv1.2 -o ')
    assert calls[0].endswith(
        'https://github.com/astral-sh/uv/releases/download/0.13.15/uv-x86_64-unknown-linux-gnu.tar.gz'
    )
    # checked, then unpacked
    assert calls[1].startswith('tar -xzf ') and calls[1].endswith(' uv-x86_64-unknown-linux-gnu/uv')
    assert calls[2].startswith('uv python install --no-bin 3.13.18 ')
    assert f'dir={tmp_path}/opt/python' in calls[2]
    assert calls[3].startswith('uv python find --managed-python --no-project 3.13.18')
    # The downloaded uv and its cache are gone
    assert list((tmp_path / 'tmp').iterdir()) == []


def test_provide_python_refuses_uv_with_a_wrong_checksum(tmp_path):
    r, calls = _provide_python(tmp_path, '3.10', checksum='0' * 64)
    assert r.returncode != 0
    assert 'Checksum mismatch for uv-x86_64-unknown-linux-gnu.tar.gz' in r.stderr
    assert [c for c in calls if c.startswith('tar ')] == []  # never unpacked
    assert [c for c in calls if c.startswith('uv ')] == []  # uv never ran
    assert not (tmp_path / 'opt' / 'python').exists()
    assert list((tmp_path / 'tmp').iterdir()) == []


def test_provide_python_offline_explains_what_to_do(tmp_path):
    r, calls = _provide_python(tmp_path, '3.10', download_ok=False)
    assert r.returncode != 0
    assert 'Could not download uv 0.13.15' in r.stderr
    assert 'python3.11' in r.stderr and '--runtime podman' in r.stderr
    assert [c for c in calls if c.startswith('uv ')] == []


def _uv_sha256(target: str) -> subprocess.CompletedProcess:
    pins = re.findall(r'^UV_SHA256_\w+=[0-9a-f]{64}$', _source(), re.MULTILINE)
    return _run('\n'.join([HELPERS, *pins, _function('uv_sha256'), f'uv_sha256 {target}']))


@pytest.mark.parametrize(
    ('target', 'var'),
    [
        ('x86_64-unknown-linux-gnu', 'UV_SHA256_X86_64_GNU'),
        ('aarch64-unknown-linux-gnu', 'UV_SHA256_AARCH64_GNU'),
        ('x86_64-unknown-linux-musl', 'UV_SHA256_X86_64_MUSL'),
        ('aarch64-unknown-linux-musl', 'UV_SHA256_AARCH64_MUSL'),
    ],
)
def test_uv_sha256_picks_the_pin_of_each_target(target, var):
    r = _uv_sha256(target)
    assert r.returncode == 0, r.stderr
    assert re.search(rf'\n{var}={r.stdout.strip()}\n', _source())


def test_uv_sha256_has_no_value_for_an_unknown_target():
    r = _uv_sha256('riscv64-unknown-linux-gnu')
    assert r.returncode != 0 and r.stdout == ''


def test_uv_target_names_a_pinned_build():
    script = '\n'.join([HELPERS, _function('uv_target'), 'uv_target'])
    r = _run(script)
    if r.returncode == 0:  # x86_64 or aarch64
        assert _uv_sha256(r.stdout.strip()).returncode == 0


def test_update_prepares_python_before_stopping_the_service():
    body = _function('update_native')
    assert (
        body.index('python_ok "$INSTALL_DIR/venv/bin/python3"')
        < body.index('provide_python')
        < body.index('systemctl stop "$SERVICE"')
    )
    # An outdated venv is rebuilt before the dependencies are installed
    assert (
        body.index('rm -rf "$INSTALL_DIR/venv"')
        < body.index('"$VENV_PYTHON" -m venv')
        < body.index('pip" install --quiet -r')
    )
    assert 'python3 -m venv' not in body


def test_install_creates_the_venv_with_the_provided_python():
    body = _function('install_native')
    assert body.index('provide_python') < body.index('"$VENV_PYTHON" -m venv')
    assert 'python3 -m venv' not in body


def test_container_runs_python_3_13():
    assert 'FROM docker.io/library/python:3.13-slim' in _function('write_dockerfile')


# ── Node.js for the dashboard build ───────────────────────────────


def _node_version():
    import shutil

    if not shutil.which('node'):
        pytest.skip('node not installed')
    out = subprocess.run(['node', '-p', 'process.versions.node'], capture_output=True, text=True).stdout
    return tuple(int(x) for x in out.strip().split('.')[:2])


def _node_ok(node_min: str) -> int:
    return _run('\n'.join([HELPERS, f'NODE_MIN={node_min}', _function('node_ok'), 'node_ok'])).returncode


def test_node_version_check():
    major, minor = _node_version()
    assert _node_ok(f'{major}.{minor}') == 0
    assert _node_ok(f'{major - 1}.99') == 0
    assert _node_ok(f'{major}.{minor + 1}') != 0
    assert _node_ok(f'{major + 1}.0') != 0


def test_node_minimum():
    assert '\nNODE_MIN=22.12 ' in _source()


# ── Dashboard build shipped in release packages ───────────────────


def _src_tree(tmp_path, package_version='0.2.0', build_version='0.2.0', index=True, info=True):
    src = tmp_path / 'src'
    (src / 'dashboard').mkdir(parents=True)
    (src / 'backend' / 'static').mkdir(parents=True)
    (src / 'dashboard' / 'package.json').write_text(
        f'{{\n  "name": "pastegate-dashboard",\n  "version": "{package_version}",\n  "private": true\n}}\n'
    )
    if index:
        (src / 'backend' / 'static' / 'index.html').write_text('<!doctype html>')
    if info:
        (src / 'backend' / 'static' / 'build-info.json').write_text(
            f'{{"version": "{build_version}", "commit": "abc1234"}}\n'
        )
    return src


def _prebuilt(src) -> int:
    return _run(
        '\n'.join([HELPERS, f'SRC_DIR={src}', _function('dashboard_prebuilt'), 'dashboard_prebuilt'])
    ).returncode


def test_release_build_of_the_same_version_is_used(tmp_path):
    assert _prebuilt(_src_tree(tmp_path)) == 0


@pytest.mark.parametrize(
    'kwargs',
    [
        {'build_version': '0.1.1-alpha.1'},  # build of another version
        {'info': False},  # local build of a source checkout
        {'index': False},
    ],
)
def test_other_builds_are_rebuilt(tmp_path, kwargs):
    assert _prebuilt(_src_tree(tmp_path, **kwargs)) != 0


def _build_dashboard(tmp_path, src) -> subprocess.CompletedProcess:
    # No node and no npm on PATH: only coreutils from a private bin directory
    bindir = tmp_path / 'bin'
    bindir.mkdir()
    for tool in ('sed', 'head', 'cat'):
        os.symlink(subprocess.run(['which', tool], capture_output=True, text=True).stdout.strip(), bindir / tool)
    script = '\n'.join(
        [
            HELPERS,
            f'SRC_DIR={src}',
            f'INSTALL_DIR={tmp_path}/opt',
            f'PATH={bindir}',
            _function('dashboard_prebuilt'),
            _function('build_dashboard'),
            'build_dashboard',
        ]
    )
    (tmp_path / 'opt' / 'dashboard').mkdir(parents=True)
    return _run(script)


def test_release_package_needs_no_node(tmp_path):
    r = _build_dashboard(tmp_path, _src_tree(tmp_path))
    assert r.returncode == 0, r.stderr


def test_source_checkout_without_node_fails(tmp_path):
    r = _build_dashboard(tmp_path, _src_tree(tmp_path, info=False))
    assert r.returncode != 0
    assert 'npm' in r.stderr


def test_node_is_only_required_for_a_source_checkout():
    install = _function('install_native')
    start = install.index('    if ! dashboard_prebuilt; then\n')
    end = install.index('\n    fi\n', install.index('success "Node.js $(node -v) ready"'))
    branch, rest = install[start:end], install[:start] + install[end:]
    for word in ('node_ok', 'nodesource', 'nodejs'):
        assert word in branch and word not in rest
    update = _function('update_native')
    assert update.index('dashboard_prebuilt || node_ok || error') < update.index('systemctl stop "$SERVICE"')
    for body in (install, update):  # both build via build_dashboard
        assert 'npm install' not in body and 'npm run' not in body and 'build_dashboard' in body


def _dockerfile(tmp_path, src) -> str:
    opt = tmp_path / 'opt'
    opt.mkdir(exist_ok=True)
    script = '\n'.join(
        [
            HELPERS,
            f'SRC_DIR={src}',
            f'INSTALL_DIR={opt}',
            _function('dashboard_prebuilt'),
            _function('write_dockerignore'),
            _function('write_dockerfile'),
            'write_dockerfile',
        ]
    )
    r = _run(script)
    assert r.returncode == 0, r.stderr
    return (opt / 'Dockerfile').read_text()


def test_dockerfile_of_a_release_package_has_no_node_stage(tmp_path):
    text = _dockerfile(tmp_path, _src_tree(tmp_path))
    assert 'node:' not in text and '--from=dashboard' not in text
    assert text.startswith('# Python runtime\nFROM docker.io/library/python:3.13-slim')
    assert 'COPY backend/ ./' in text
    assert text.rstrip().endswith('"--port", "8000", "--workers", "2"]')


def test_dockerfile_of_a_source_checkout_builds_the_dashboard(tmp_path):
    text = _dockerfile(tmp_path, _src_tree(tmp_path, info=False))
    assert 'FROM docker.io/library/node:26-alpine AS dashboard' in text
    assert (
        text.index('COPY backend/ ./')
        < text.index('COPY --from=dashboard /backend/static/ ./static/')
        < text.index('RUN python -m compileall')
    )


def test_update_checks_node_before_stopping_the_service():
    body = _function('update_native')
    assert body.index('node_ok ||') < body.index('systemctl stop "$SERVICE"')


# ── SIEM B1: INTEGRATIONS_KEY ─────────────────────────────────────


def _ensure(inst) -> subprocess.CompletedProcess:
    return _run(HELPERS + _function('ensure_env_secret') + '\nensure_env_secret INTEGRATIONS_KEY', INSTALL_DIR=inst)


def _env_file(tmp_path, content: str, mode: int = 0o640):
    inst = tmp_path / 'opt'
    (inst / 'backend').mkdir(parents=True)
    env = inst / 'backend' / '.env'
    env.write_text(content)
    env.chmod(mode)
    return inst, env


def _keys(text: str) -> list[str]:
    return [line.split('=', 1)[1] for line in text.splitlines() if line.startswith('INTEGRATIONS_KEY=')]


def test_fresh_env_contains_integrations_key(tmp_path):
    inst = tmp_path / 'opt'
    (inst / 'backend').mkdir(parents=True)
    r = _run(
        '\n'.join([HELPERS, _function('url_encode'), _function('write_env'), 'write_env localhost 5432 native']),
        INSTALL_DIR=inst,
        DB_PASS='pw',
        APP_DB_USER='pastegate_app',
        APP_DB_PASS='apppw',
        PROTO='https',
        DOMAIN='example.org',
    )
    assert r.returncode == 0, r.stderr
    text = (inst / 'backend' / '.env').read_text()
    (key,) = _keys(text)
    assert len(key) == 64 and int(key, 16) >= 0
    assert f'SECRET_KEY={key}' not in text and f'HMAC_SALT={key}' not in text


def test_update_adds_missing_key_once_and_keeps_mode(tmp_path):
    inst, env = _env_file(tmp_path, 'SECRET_KEY=x\nHMAC_SALT=y\n')
    assert _ensure(inst).returncode == 0
    first = env.read_text()
    assert first.startswith('SECRET_KEY=x\nHMAC_SALT=y\n')
    (key,) = _keys(first)
    assert len(key) == 64
    assert _mode(env) == 0o640

    r = _ensure(inst)  # idempotent
    assert r.returncode == 0, r.stderr
    assert env.read_text() == first


def test_update_never_replaces_an_existing_key(tmp_path):
    inst, env = _env_file(tmp_path, 'INTEGRATIONS_KEY=' + 'd' * 64 + '\nDEBUG=false')
    assert _ensure(inst).returncode == 0
    assert env.read_text() == 'INTEGRATIONS_KEY=' + 'd' * 64 + '\nDEBUG=false'


def test_update_handles_missing_trailing_newline(tmp_path):
    inst, env = _env_file(tmp_path, 'DEBUG=false')
    assert _ensure(inst).returncode == 0
    lines = env.read_text().splitlines()
    assert lines[0] == 'DEBUG=false' and lines[1].startswith('INTEGRATIONS_KEY=')


def test_update_fills_an_empty_assignment(tmp_path):
    inst, env = _env_file(tmp_path, 'INTEGRATIONS_KEY=\nDEBUG=false\n')
    assert _ensure(inst).returncode == 0
    keys = _keys(env.read_text())
    assert keys[0] == '' and len(keys[-1]) == 64  # the last assignment wins


@pytest.mark.parametrize('kind', ['symlink', 'hardlink'])
def test_update_refuses_linked_env(tmp_path, kind):
    inst = tmp_path / 'opt'
    (inst / 'backend').mkdir(parents=True)
    target = tmp_path / 'shadow'
    target.write_text('root:x\n')
    env = inst / 'backend' / '.env'
    if kind == 'symlink':
        env.symlink_to(target)
    else:
        os.link(target, env)
    r = _ensure(inst)
    assert r.returncode != 0 and 'refusing to continue' in r.stderr
    assert target.read_text() == 'root:x\n'


@pytest.mark.parametrize('fn', ['update_native', 'update_container'])
def test_both_update_paths_add_the_key_after_checking_env(fn):
    body = _function(fn)
    assert body.index('apply_permissions') < body.index('ensure_env_secret INTEGRATIONS_KEY')


# ── 0.3 block C: DATA_KEK ─────────────────────────────────────────


def _ensure_kek(inst) -> subprocess.CompletedProcess:
    return _run(HELPERS + _function('ensure_env_secret') + '\nensure_env_secret DATA_KEK', INSTALL_DIR=inst)


def _keks(text: str) -> list[str]:
    return [line.split('=', 1)[1] for line in text.splitlines() if line.startswith('DATA_KEK=')]


def test_fresh_env_contains_its_own_data_kek(tmp_path):
    inst = tmp_path / 'opt'
    (inst / 'backend').mkdir(parents=True)
    r = _run(
        '\n'.join([HELPERS, _function('url_encode'), _function('write_env'), 'write_env localhost 5432 native']),
        INSTALL_DIR=inst,
        DB_PASS='pw',
        APP_DB_USER='pastegate_app',
        APP_DB_PASS='apppw',
        PROTO='https',
        DOMAIN='example.org',
    )
    assert r.returncode == 0, r.stderr
    text = (inst / 'backend' / '.env').read_text()
    (kek,) = _keks(text)
    assert len(kek) == 64 and int(kek, 16) >= 0
    # Never derived from (or equal to) another secret
    others = {line.split('=', 1)[1] for line in text.splitlines() if line.split('=', 1)[0] in SECRETS_OF_ENV}
    assert len(others) == 3 and kek not in others
    assert kek not in r.stdout + r.stderr


SECRETS_OF_ENV = ('SECRET_KEY', 'HMAC_SALT', 'INTEGRATIONS_KEY')


def test_update_adds_a_missing_data_kek_once(tmp_path):
    inst, env = _env_file(tmp_path, 'SECRET_KEY=x\nHMAC_SALT=y\nINTEGRATIONS_KEY=' + 'd' * 64 + '\n')
    r = _ensure_kek(inst)
    assert r.returncode == 0, r.stderr
    first = env.read_text()
    assert first.startswith('SECRET_KEY=x\nHMAC_SALT=y\nINTEGRATIONS_KEY=' + 'd' * 64 + '\n')
    (kek,) = _keks(first)
    assert len(kek) == 64 and int(kek, 16) >= 0
    assert kek not in r.stdout + r.stderr
    assert _mode(env) == 0o640
    assert _ensure_kek(inst).returncode == 0  # idempotent
    assert env.read_text() == first


def test_update_keeps_an_existing_data_kek(tmp_path):
    content = 'DATA_KEK=' + 'a' * 64 + '\nDEBUG=false\n'
    inst, env = _env_file(tmp_path, content)
    assert _ensure_kek(inst).returncode == 0
    assert env.read_text() == content


@pytest.mark.parametrize('fn', ['update_native', 'update_container'])
def test_both_update_paths_add_the_data_kek_before_migrating(fn):
    body = _function(fn)
    kek = body.index('ensure_env_secret DATA_KEK')
    assert body.index('apply_permissions') < kek
    migrate = 'run_app_migrate' if fn == 'update_native' else 'container_db_steps'
    assert kek < body.index(migrate)


def test_hide_secrets_masks_the_data_kek():
    script = '\n'.join([HELPERS, _function('hide_secrets'), 'hide_secrets'])
    r = subprocess.run(['bash', '-c', script], input='-e DATA_KEK=abcdef0123\n', capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert 'abcdef0123' not in r.stdout and 'DATA_KEK=***' in r.stdout


# ── SIEM B4: file destination ─────────────────────────────────────


def test_service_unit_provides_the_log_directory():
    body = _function('write_service_unit')
    assert 'LogsDirectory=$SERVICE\n' in body and 'LogsDirectoryMode=0750\n' in body
    assert 'ReadWritePaths' not in body


def test_logrotate_template():
    body = _function('write_logrotate')
    assert '$SIEM_LOG_DIR/*.jsonl {' in body
    assert 'copytruncate' not in body  # the worker follows the inode
    assert 'create 0640 $SERVICE $SERVICE' in body
    assert 'su $SERVICE $SERVICE' in body


@pytest.mark.parametrize('fn', ['install_native', 'update_native'])
def test_logrotate_is_written_with_the_unit(fn):
    body = _function(fn)
    assert body.index('write_service_unit') < body.index('write_logrotate')


def test_uninstall_keeps_siem_files_unless_purge():
    text = open(os.path.join(os.path.dirname(INSTALL_SH), 'uninstall.sh'), encoding='utf-8').read()
    purge = text.index('if [[ "$PURGE" == "yes" ]]; then\n    header "PURGE')
    assert text.index('rm -f "/etc/logrotate.d/$n"') < purge
    assert text.index('for d in "/var/backups/$n" "/var/backups/$n-update" "/var/log/$n" "/etc/$n"; do') > purge


def test_container_gets_the_siem_log_directory(tmp_path):
    state, logs = tmp_path / 'state', tmp_path / 'log'
    r = _run(
        HELPERS + _function('prepare_container_state_dir') + '\nprepare_container_state_dir',
        STATE_DIR=state,
        SIEM_LOG_DIR=logs,
        CONTAINER_UID=10001,
    )
    assert r.returncode == 0, r.stderr
    assert _mode(state) == 0o700 and _mode(logs) == 0o750
    assert '      - ${SIEM_LOG_DIR}:/var/log/${SLUG}:Z\n' in _function('write_compose')


def test_compose_output_hides_secret_values():
    script = '\n'.join([HELPERS, _function('hide_secrets'), 'hide_secrets'])
    line = 'podman run -d -e POSTGRES_USER=pastegate -e POSTGRES_PASSWORD=a815b8c0ffee --label x\n'
    r = subprocess.run(
        ['bash', '-c', script], input=line + "['-e', 'SECRET_KEY=abc']\n", capture_output=True, text=True
    )
    assert r.returncode == 0, r.stderr
    assert 'a815b8c0ffee' not in r.stdout and 'abc' not in r.stdout
    assert 'POSTGRES_PASSWORD=***' in r.stdout and 'POSTGRES_USER=pastegate' in r.stdout


def test_every_compose_start_goes_through_hide_secrets():
    src = _source()
    starts = [
        line
        for line in src.splitlines()
        if re.search(r'\$COMPOSE -p "\$COMPOSE_PROJECT" -f compose\.yml (up|build)', line)
    ]
    assert starts
    for line in starts:
        # the command may continue on the next line; the filter ends the statement
        tail = src[src.index(line) :].split('\n', 2)
        assert 'hide_secrets' in line or 'hide_secrets' in tail[1], line


UNINSTALL_SH = os.path.join(os.path.dirname(__file__), '..', '..', 'uninstall.sh')


def _fake_runtimes(tmp_path, with_volume):
    """docker and podman stubs on PATH: 'volume inspect' succeeds only for the
    runtimes in with_volume, 'compose version' always succeeds."""
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    for rt in ('docker', 'podman'):
        has = 'yes' if rt in with_volume else 'no'
        (bin_dir / rt).write_text(
            '#!/bin/bash\n'
            f'if [[ "$1 $2" == "volume inspect" ]]; then [[ {has} == yes && "$3" == opt_opt_db ]]; exit; fi\n'
            'exit 0\n'
        )
        (bin_dir / rt).chmod(0o755)
    return {'PATH': f'{bin_dir}:/usr/bin:/bin'}


def _update_runtime(tmp_path, runtime, with_volume, compose=True):
    inst = tmp_path / 'opt'
    inst.mkdir()
    if compose:
        (inst / 'compose.yml').write_text('services: {}\n')
    script = '\n'.join([HELPERS, _function('installed_runtime'), _function('update_runtime'), 'update_runtime'])
    return _run(
        script, INSTALL_DIR=inst, RUNTIME=runtime, DB_VOLUME='opt_opt_db', **_fake_runtimes(tmp_path, with_volume)
    )


@pytest.mark.parametrize('have', ['docker', 'podman'])
def test_update_keeps_the_runtime_that_holds_the_database(tmp_path, have):
    # Docker and Podman both installed: auto must not switch a Docker installation to Podman
    r = _update_runtime(tmp_path, 'auto', {have})
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == have


def test_update_refuses_a_runtime_without_the_database(tmp_path):
    r = _update_runtime(tmp_path, 'podman', {'docker'})
    assert r.returncode != 0
    assert 'is in docker, not podman' in r.stderr and r.stdout == ''


@pytest.mark.parametrize('volumes', [set(), {'docker', 'podman'}])
def test_update_asks_for_the_runtime_when_it_is_ambiguous(tmp_path, volumes):
    r = _update_runtime(tmp_path, 'auto', volumes)
    assert r.returncode != 0
    assert '--runtime docker or --runtime podman' in r.stderr and r.stdout == ''


@pytest.mark.parametrize('runtime', ['docker', 'podman'])
def test_update_with_explicit_runtime_when_no_volume_is_found(tmp_path, runtime):
    r = _update_runtime(tmp_path, runtime, set())
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == runtime


def test_update_without_compose_file_is_native(tmp_path):
    r = _update_runtime(tmp_path, 'auto', {'docker'}, compose=False)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == 'native'


def test_update_flow_uses_update_runtime():
    block = _block('if [[ "$UPDATE" == "yes" ]]; then', 'fi\nelse')
    assert 'RUNTIME_EFF="$(update_runtime)"' in block


@pytest.mark.parametrize(('have', 'expected'), [('docker', 'docker compose'), ('podman', 'podman compose')])
def test_uninstall_uses_the_compose_of_the_installation(tmp_path, have, expected):
    with open(UNINSTALL_SH, encoding='utf-8') as f:
        src = f.read()

    def fn(name):
        i = src.index(f'{name}() {{')
        return src[i : src.index('\n}\n', i) + 3]

    script = '\n'.join(['set -euo pipefail', fn('installed_runtime'), fn('detect_compose'), 'detect_compose'])
    r = _run(script, INSTALL_DIR=tmp_path / 'opt', PROJECT='opt', **_fake_runtimes(tmp_path, {have}))
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == expected


# ── Database backup before --update ───────────────────────────────

MIB = 1024 * 1024
DUMP_RE = re.compile(r'^pre-update_\d{4}-\d{2}-\d{2}_\d{6}\.sql\.gz$')

# Native installation: runuser runs the PostgreSQL tools, which are shell functions
# here. psql reports $DB_SIZE, df reports $FREE_KB available, pg_dump writes a small
# complete dump (or what $DUMP_MODE asks for). systemctl calls go to $CALLS.
BACKUP_STUBS = r"""
RUNTIME_EFF=native
PRE_UPDATE_KEEP=3; PRE_UPDATE_MARGIN_MB=256; PRE_UPDATE_DUMP=""; PRE_UPDATE_TMP=""
SERVICE_STOPPED_BY_UPDATE=no; APP_STOPPED_BY_UPDATE=no; MIGRATION_STARTED=no; CODE_REPLACED=no
compose_cmd() { echo fakecompose; }
fakecompose() { echo "compose $*" >> "$CALLS"; [[ "${COMPOSE_FAIL:-}" != yes ]]; }
hide_secrets() { cat; }
runuser() { shift 3; "$@"; }
psql() { [[ "${PSQL_FAIL:-}" == yes ]] && return 2; echo "$DB_SIZE"; }
df() { printf 'Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/x 9 0 %s 0%% /\n' "$FREE_KB"; }
systemctl() { echo "systemctl $*" >> "$CALLS"; }
pg_dump() {
    [[ "$1" == pastegate ]] || return 9
    printf -- '--\n-- PostgreSQL database dump\n--\nCREATE TABLE public.paste_events (\n'
    case "${DUMP_MODE:-ok}" in
        fail) return 1;;
        incomplete) ;;
        *) printf -- '    id integer\n);\n--\n-- PostgreSQL database dump complete\n--\n';;
    esac
    # newer pg_dump versions end with a few more lines after the marker
    [[ "${DUMP_MODE:-ok}" == trailer ]] && printf -- '\\unrestrict abc\n\n\n\n\n\n\n\n'
    return 0
}
"""

BACKUP_FUNCTIONS = [
    'db_cmd',
    'update_backup_dir_ok',
    'prepare_update_backup_dir',
    'backup_free_bytes',
    'check_backup_space',
    'pre_update_dump',
    'prune_pre_update_dumps',
    'print_restore_hint',
    'on_update_exit',
]


def _backup(tmp_path, call: str, extra: str = '', **env) -> subprocess.CompletedProcess:
    script = '\n'.join([HELPERS, BACKUP_STUBS, *(_function(f) for f in BACKUP_FUNCTIONS), extra, call])
    defaults = {
        'UPDATE_BACKUP_DIR': tmp_path / 'backups',
        'UPDATE_BACKUP_UID': os.getuid(),
        'MIGRATION_ENV_DIR': '/etc/antipastar',
        'DB_SIZE': 100 * MIB,
        'FREE_KB': 400 * 1024,
        'CALLS': tmp_path / 'calls',
        'INSTALL_DIR': tmp_path,
    }
    return _run(script, **{**defaults, **env})


def _backup_dir(tmp_path, mode=0o700):
    backups = tmp_path / 'backups'
    backups.mkdir()
    backups.chmod(mode)
    return backups


def _dumps(backups) -> list[str]:
    return sorted(p.name for p in backups.iterdir() if DUMP_RE.match(p.name))


def _calls(tmp_path) -> str:
    f = tmp_path / 'calls'
    return f.read_text() if f.exists() else ''


def _write_gz(path, text='-- PostgreSQL database dump complete\n'):
    with gzip.open(path, 'wt') as f:
        f.write(text)


def test_update_backups_are_not_in_the_postgres_owned_directory():
    src = _source()
    assert 'UPDATE_BACKUP_DIR=/var/backups/$SLUG-update\n' in src
    assert 'UPDATE_BACKUP_UID=0 ' in src
    for fn in ('pre_update_dump', 'prune_pre_update_dumps', 'backup_free_bytes', 'check_backup_space'):
        body = _function(fn)
        assert '$UPDATE_BACKUP_DIR' in body and '$BACKUP_DIR' not in body


def test_backup_directory_is_created_private(tmp_path):
    r = _backup(tmp_path, 'umask 022; prepare_update_backup_dir; echo REACHED')
    assert r.returncode == 0, r.stderr
    assert 'REACHED' in r.stdout
    assert _mode(tmp_path / 'backups') == 0o700


@pytest.mark.parametrize('case', ['symlink', 'mode', 'owner', 'file'])
def test_unsafe_backup_directory_is_refused(tmp_path, case):
    env = {}
    if case == 'symlink':
        real = tmp_path / 'real'
        real.mkdir(mode=0o700)
        real.chmod(0o700)
        (tmp_path / 'backups').symlink_to(real)
    elif case == 'mode':
        _backup_dir(tmp_path, 0o750)
    elif case == 'owner':
        _backup_dir(tmp_path)
        env['UPDATE_BACKUP_UID'] = os.getuid() + 1
    else:
        (tmp_path / 'backups').write_text('')
    r = _backup(tmp_path, 'prepare_update_backup_dir; echo REACHED', **env)
    assert r.returncode != 0 and 'REACHED' not in r.stdout
    assert 'Backup directory not safe' in r.stderr and 'nothing was changed' in r.stderr
    # pre_update_dump checks again and writes nothing
    r = _backup(tmp_path, 'pre_update_dump || echo "RC=$?"', **env)
    assert 'RC=1' in r.stdout
    if case != 'file':
        assert not [p for p in os.listdir(tmp_path / 'backups') if 'pre-update' in p]


def test_backup_space_check_aborts_before_any_change(tmp_path):
    backups = tmp_path / 'backups'
    # 100 MiB database + 256 MiB margin = 356 MiB, only 300 MiB free
    r = _backup(tmp_path, 'check_backup_space; echo REACHED', FREE_KB=300 * 1024)
    assert r.returncode != 0 and 'REACHED' not in r.stdout
    assert 'Not enough free space for the database backup in ' + str(backups) in r.stderr
    assert '356 MiB needed (database 100 MiB + 256 MiB margin), 300 MiB free' in r.stderr
    assert not backups.exists()


def test_backup_space_check_passes_with_enough_room(tmp_path):
    r = _backup(tmp_path, 'check_backup_space; echo REACHED', FREE_KB=357 * 1024)
    assert r.returncode == 0, r.stderr
    assert 'REACHED' in r.stdout


def test_backup_space_check_needs_the_database_size(tmp_path):
    r = _backup(tmp_path, 'check_backup_space', PSQL_FAIL='yes')
    assert r.returncode != 0
    assert "Cannot read the size of the database 'pastegate'" in r.stderr


def test_backup_space_is_checked_before_the_update_changes_anything():
    native = _function('update_native')
    assert (
        native.index('prepare_update_backup_dir')
        < native.index('check_backup_space')
        < native.index('provide_python')
        < native.index('SERVICE_STOPPED_BY_UPDATE=yes')
        < native.index('systemctl stop "$SERVICE"')
        < native.index('pre_update_dump')
        < native.index('CODE_REPLACED=yes')
        < native.index('install_app_files')
        < native.index('MIGRATION_STARTED=yes')
        < native.index('run_app_migrate')
    )
    container = _function('update_container')
    assert (
        container.index('prepare_update_backup_dir')
        < container.index('start_db_container')
        < container.index('check_backup_space')
        < container.index('APP_STOPPED_BY_UPDATE=yes')
        < container.index('stop app')
        < container.index('pre_update_dump')
        < container.index('CODE_REPLACED=yes')
        < container.index('install_app_files')
        < container.index('write_compose')
        < container.index('The app stays down until the new image is built')
        < container.index('up -d')
    )


def test_failed_dump_restarts_what_was_stopped_and_aborts():
    native = _function('update_native')
    i = native.index('if ! pre_update_dump; then')
    branch = native[i : native.index('    fi\n', i)]
    assert 'systemctl start "$SERVICE" \\\n            && error' in branch
    assert 'did not start again' in branch
    container = _function('update_container')
    i = container.index('if ! pre_update_dump; then')
    branch = container[i : container.index('\n    fi\n', i)]
    # "runs again" only when 'start app' succeeded
    assert re.search(r'if \( cd .* start app \) 2>&1 \| hide_secrets; then\n\s+error .*runs again', branch)
    assert 'warn "The app container did not start again' in branch


def test_pre_update_dump_is_private_from_the_start(tmp_path):
    backups = _backup_dir(tmp_path)
    r = _backup(tmp_path, 'umask 022; pre_update_dump; echo "DUMP=$PRE_UPDATE_DUMP TMP=$PRE_UPDATE_TMP."')
    assert r.returncode == 0, r.stderr
    names = _dumps(backups)
    assert len(names) == 1
    dump = backups / names[0]
    assert f'DUMP={dump} TMP=.' in r.stdout
    assert _mode(dump) == 0o600
    assert sorted(os.listdir(backups)) == names  # no temporary file left
    assert 'CREATE TABLE public.paste_events' in gzip.decompress(dump.read_bytes()).decode()


def test_dump_with_lines_after_the_completion_marker_is_accepted(tmp_path):
    backups = _backup_dir(tmp_path)
    r = _backup(tmp_path, 'pre_update_dump', DUMP_MODE='trailer')
    assert r.returncode == 0, r.stderr
    assert len(_dumps(backups)) == 1


@pytest.mark.parametrize('mode', ['fail', 'incomplete'])
def test_failed_or_incomplete_dump_leaves_no_file(tmp_path, mode):
    backups = _backup_dir(tmp_path)
    old = [f'pre-update_2020-01-0{d}_120000.sql.gz' for d in range(1, 5)]
    for name in old:
        _write_gz(backups / name)
    r = _backup(tmp_path, 'pre_update_dump || { echo "RC=$? DUMP=$PRE_UPDATE_DUMP"; exit 0; }', DUMP_MODE=mode)
    assert r.returncode == 0, r.stderr
    assert 'RC=1 DUMP=\n' in r.stdout
    # no partial file, and nothing pruned
    assert sorted(os.listdir(backups)) == old


def test_dump_that_is_no_valid_gzip_is_rejected(tmp_path):
    backups = _backup_dir(tmp_path)
    # gzip without arguments (the compression step) passes the data through uncompressed
    stub = 'gzip() { if [[ $# -eq 0 ]]; then cat; else command gzip "$@"; fi; }'
    r = _backup(tmp_path, 'pre_update_dump || { echo "RC=$?"; exit 0; }', extra=stub)
    assert r.returncode == 0, r.stderr
    assert 'RC=1' in r.stdout
    assert os.listdir(backups) == []


def test_pre_update_dump_does_not_prune(tmp_path):
    backups = _backup_dir(tmp_path)
    old = [f'pre-update_2020-01-0{d}_120000.sql.gz' for d in range(1, 4)]
    for name in old:
        _write_gz(backups / name)
    r = _backup(tmp_path, 'pre_update_dump')
    assert r.returncode == 0, r.stderr
    assert len(_dumps(backups)) == 4
    assert 'prune' not in _function('pre_update_dump').replace('pruned only at the end', '')


def test_pruning_runs_only_after_a_successful_update():
    block = _block('if [[ "$UPDATE" == "yes" ]]; then\n    # Failure or interruption', 'exit 0')
    assert block.index('esac') < block.index('prune_pre_update_dumps') < block.index('update complete')
    # an error in update_* exits before the prune; nothing else in the script prunes
    assert _source().count('prune_pre_update_dumps\n') == 1


def test_prune_keeps_the_newest_three_and_nothing_else(tmp_path):
    backups = _backup_dir(tmp_path)
    pre = [f'pre-update_2026-0{m}-01_000000.sql.gz' for m in range(1, 6)]
    other = ['pastegate_2020-01-01_0200.sql.gz', 'pre-update_manual.sql.gz', 'notes.txt']
    for name in pre + other:
        _write_gz(backups / name)
    (tmp_path / 'outside.sql.gz').write_text('keep')
    (backups / 'pre-update_2000-01-01_000000.sql.gz').symlink_to(tmp_path / 'outside.sql.gz')
    r = _backup(tmp_path, 'prune_pre_update_dumps')
    assert r.returncode == 0, r.stderr
    assert set(os.listdir(backups)) == set(pre[2:] + other + ['pre-update_2000-01-01_000000.sql.gz'])
    assert (tmp_path / 'outside.sql.gz').read_text() == 'keep'


def test_prune_with_three_or_fewer_changes_nothing(tmp_path):
    backups = _backup_dir(tmp_path)
    pre = [f'pre-update_2026-0{m}-01_000000.sql.gz' for m in range(1, 4)]
    for name in pre:
        _write_gz(backups / name)
    r = _backup(tmp_path, 'prune_pre_update_dumps')
    assert r.returncode == 0, r.stderr
    assert sorted(os.listdir(backups)) == pre


def test_prune_skips_an_unsafe_directory(tmp_path):
    backups = _backup_dir(tmp_path, 0o750)
    pre = [f'pre-update_2026-0{m}-01_000000.sql.gz' for m in range(1, 6)]
    for name in pre:
        _write_gz(backups / name)
    r = _backup(tmp_path, 'prune_pre_update_dumps')
    assert r.returncode == 0, r.stderr
    assert sorted(os.listdir(backups)) == pre


def test_nightly_backup_job_cannot_delete_pre_update_dumps():
    body = _function('setup_native_backup')
    assert "\\( -name '${SLUG}_*.sql.gz' -o -name '${LEGACY_SLUG}_*.sql.gz' \\) -mtime +7 -delete" in body
    assert 'pre-update' not in body and '-update' not in body


# EXIT trap: unfinished dump removed; native restart only before the migration


@pytest.mark.parametrize(
    ('rc', 'stopped', 'code', 'migration', 'restart'),
    [
        (1, 'yes', 'no', 'no', True),
        (130, 'yes', 'no', 'no', True),
        # new code in place, schema not migrated: never start it
        (1, 'yes', 'yes', 'no', False),
        (130, 'yes', 'yes', 'no', False),
        (1, 'yes', 'yes', 'yes', False),
        (1, 'no', 'no', 'no', False),
        (0, 'yes', 'no', 'no', False),
    ],
)
def test_exit_handler(tmp_path, rc, stopped, code, migration, restart):
    backups = _backup_dir(tmp_path)
    tmp = backups / '.pre-update.abc123'
    tmp.write_text('partial')
    dump = backups / 'pre-update_2026-12-14_101500.sql.gz'
    call = (
        f'PRE_UPDATE_TMP={tmp}; PRE_UPDATE_DUMP={dump}; '
        f'SERVICE_STOPPED_BY_UPDATE={stopped}; CODE_REPLACED={code}; MIGRATION_STARTED={migration}; '
        f'on_update_exit {rc}'
    )
    r = _backup(tmp_path, call)
    assert r.returncode == 0, r.stderr
    assert not tmp.exists()
    assert ('systemctl start antipastar' in _calls(tmp_path)) == restart
    assert (f'Database backup taken before this update: {dump}' in r.stdout) == (rc != 0)


LOUD = 'warn() { echo "WARN $*"; }; success() { echo "OK $*"; }'


@pytest.mark.parametrize(
    ('rc', 'code', 'dump', 'compose_ok', 'start', 'message'),
    [
        (1, 'no', True, True, True, 'OK App container started again'),
        (1, 'no', True, False, True, 'WARN The app container did not start – start it with: cd'),
        (130, 'no', False, True, True, 'before the database backup was complete'),
        # new files in place: the app stays stopped
        (1, 'yes', True, True, False, 'WARN The app container is stopped: the new files are in place'),
        (0, 'no', True, True, False, None),
    ],
)
def test_exit_handler_container(tmp_path, rc, code, dump, compose_ok, start, message):
    path = tmp_path / 'backups' / 'pre-update_2026-12-14_101500.sql.gz'
    call = (
        f'RUNTIME_EFF=docker; APP_STOPPED_BY_UPDATE=yes; CODE_REPLACED={code}; '
        f'PRE_UPDATE_DUMP={path if dump else ""}; on_update_exit {rc}'
    )
    r = _backup(tmp_path, call, extra=LOUD, COMPOSE_FAIL='no' if compose_ok else 'yes')
    assert r.returncode == 0, r.stderr
    assert ('compose -p antipastar -f compose.yml start app' in _calls(tmp_path)) == start
    if message:
        assert message in r.stdout
    else:
        assert r.stdout == ''
    assert (f'Database backup taken before this update: {path}' in r.stdout) == (rc != 0 and dump)
    assert 'systemctl' not in _calls(tmp_path)


def test_exit_handler_native_reports_an_interrupted_dump(tmp_path):
    call = 'SERVICE_STOPPED_BY_UPDATE=yes; on_update_exit 130'
    r = _backup(tmp_path, call, extra=LOUD)
    assert r.returncode == 0, r.stderr
    assert 'systemctl start antipastar' in _calls(tmp_path)
    assert 'OK antipastar.service started again' in r.stdout
    assert 'no file was replaced and the database is unchanged' in r.stdout


def test_update_installs_the_exit_handler():
    block = _block('if [[ "$UPDATE" == "yes" ]]; then\n    # Failure or interruption', 'exit 0')
    assert "trap 'on_update_exit $?' EXIT" in block
    assert "trap 'exit 130' INT" in block and "trap 'exit 143' TERM" in block
    assert block.index('update complete') < block.rindex('print_restore_hint')


# Restore hint


def test_restore_hint_native(tmp_path):
    f = '/var/backups/antipastar-update/pre-update_2026-12-14_101500.sql.gz'
    r = _backup(tmp_path, f'PRE_UPDATE_DUMP={f}; print_restore_hint')
    assert r.returncode == 0, r.stderr
    out = r.stdout
    assert (
        out.index('sudo systemctl stop antipastar')
        < out.index("sudo -u postgres psql -c 'DROP DATABASE pastegate'")
        < out.index("sudo -u postgres psql -c 'CREATE DATABASE pastegate OWNER pastegate'")
        < out.index(f'sudo sh -c \'gunzip -c "{f}" | runuser -u postgres -- psql -q -1 -v ON_ERROR_STOP=1 pastegate\'')
    )
    # one sudo per command line, never two in one pipe
    assert all(line.count('sudo') <= 1 for line in out.splitlines())
    # the owner login for an older release is in the root-only file
    assert 'MIGRATION_DATABASE_URL\n  in /etc/antipastar/migration.env.' in out
    assert 'After restoring a dump of 0.3 or later, run install.sh --update' in out


def test_restore_hint_container(tmp_path):
    f = '/var/backups/antipastar-update/pre-update_2026-12-14_101500.sql.gz'
    stub = 'compose_cmd() { echo "docker compose"; }'
    call = f'RUNTIME_EFF=docker; INSTALL_DIR="/opt/paste gate"; PRE_UPDATE_DUMP={f}; print_restore_hint'
    r = _backup(tmp_path, call, extra=stub)
    assert r.returncode == 0, r.stderr
    c = 'docker compose -p antipastar -f compose.yml'
    out = r.stdout
    assert (
        out.index('cd "/opt/paste gate"')
        < out.index(f'sudo {c} stop app')
        < out.index(f'sudo {c} up -d db')
        < out.index(f"sudo {c} exec -T db psql -U pastegate -d postgres -c 'DROP DATABASE pastegate'")
        < out.index(f"sudo {c} exec -T db psql -U pastegate -d postgres -c 'CREATE DATABASE pastegate OWNER pastegate'")
        < out.index(
            f'sudo sh -c \'gunzip -c "{f}" | {c} exec -T db psql -U pastegate -q -1 -v ON_ERROR_STOP=1 pastegate\''
        )
    )
    # a 0.3 dump: database owner and connect rights come back with the next --update
    assert 'After restoring a dump of 0.3 or later, run install.sh --update' in out


def test_restore_hint_without_dump_prints_nothing(tmp_path):
    r = _backup(tmp_path, 'print_restore_hint')
    assert r.returncode == 0, r.stderr
    assert r.stdout == ''


# Container: db container lookup and start

# docker stub: 'ps' with label filters prints $LABEL_NAMES for the project in
# $LABEL_PROJECT, plain 'ps' prints $ALL_NAMES (one per line).
DOCKER_STUB = r"""
RUNTIME_EFF=docker
docker() {
    [[ "$1" == ps ]] || return 1
    if [[ "$*" == *"--filter label=com.docker.compose.project=${LABEL_PROJECT:-none} "* ]]; then
        printf '%s\n' ${LABEL_NAMES:-}
    elif [[ "$*" != *--filter* ]]; then
        printf '%s\n' ${ALL_NAMES:-}
    fi
}
"""


def _db_container_name(tmp_path, install_dir, **env) -> subprocess.CompletedProcess:
    script = '\n'.join([HELPERS, DOCKER_STUB, _function('db_container_name'), 'db_container_name'])
    env.setdefault('COMPOSE_PROJECT', os.path.basename(install_dir))
    return _run(script, INSTALL_DIR=install_dir, **env)


def test_db_container_name_by_compose_label(tmp_path):
    r = _db_container_name(
        tmp_path, '/opt/pastegate', LABEL_PROJECT='pastegate', LABEL_NAMES='custom-db', ALL_NAMES='pastegate-db-1'
    )
    assert r.returncode == 0, r.stderr
    assert r.stdout == 'custom-db\n'


def test_db_container_name_uses_the_normalised_project_name(tmp_path):
    # compose v2: "Paste.Gate" -> project "pastegate"
    r = _db_container_name(tmp_path, '/opt/Paste.Gate', LABEL_PROJECT='pastegate', LABEL_NAMES='pg-db')
    assert r.returncode == 0, r.stderr
    assert r.stdout == 'pg-db\n'
    # no labels: by name, with the normalised project name (docker) or the raw one
    r = _db_container_name(tmp_path, '/opt/Paste.Gate', ALL_NAMES='other-db-1 pastegate-db-1')
    assert r.stdout == 'pastegate-db-1\n'
    r = _db_container_name(tmp_path, '/opt/Paste.Gate', ALL_NAMES='Paste.Gate_db_1')
    assert r.stdout == 'Paste.Gate_db_1\n'
    # leading '_' and '-' are dropped, as compose does
    r = _db_container_name(tmp_path, '/opt/_-Paste', LABEL_PROJECT='paste', LABEL_NAMES='p-db')
    assert r.stdout == 'p-db\n'


def test_db_container_name_without_a_container(tmp_path):
    r = _db_container_name(tmp_path, '/opt/pastegate', ALL_NAMES='pastegate-app-1 pastegate-db-10 xpastegate-db-1')
    assert r.returncode == 1
    assert r.stdout == ''


# start_db_container with stubs: db_container_name finds the container once
# $STATE/up exists (or RUNNING=yes); the compose command creates it; pg_isready
# succeeds from attempt $READY_AFTER on.
START_STUBS = r"""
RUNTIME_EFF=docker
COMPOSE=fakecompose
fakecompose() { echo "compose $*" >> "$STATE/calls"; touch "$STATE/up"; }
hide_secrets() { cat; }
sleep() { echo sleep >> "$STATE/calls"; }
db_container_name() { [[ "${RUNNING:-}" == yes || -e "$STATE/up" ]] || return 1; echo pastegate-db-1; }
db_cmd() {
    [[ "$1" == pg_isready ]] || return 9
    local n; n=$(( $(cat "$STATE/tries" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$STATE/tries"
    (( n >= READY_AFTER ))
}
"""


def _start_db(tmp_path, **env) -> subprocess.CompletedProcess:
    (tmp_path / 'opt').mkdir(exist_ok=True)
    script = '\n'.join(
        [HELPERS, START_STUBS, _function('start_db_container'), 'start_db_container; echo "DB=$DB_CONTAINER"']
    )
    return _run(script, INSTALL_DIR=tmp_path / 'opt', STATE=tmp_path, **env)


def test_start_db_container_when_already_running(tmp_path):
    r = _start_db(tmp_path, RUNNING='yes', READY_AFTER=1)
    assert r.returncode == 0, r.stderr
    assert 'DB=pastegate-db-1' in r.stdout
    assert 'compose' not in _calls(tmp_path)


def test_start_db_container_starts_only_the_db_and_waits(tmp_path):
    r = _start_db(tmp_path, READY_AFTER=3)
    assert r.returncode == 0, r.stderr
    assert 'DB=pastegate-db-1' in r.stdout
    calls = _calls(tmp_path)
    assert 'compose -p antipastar -f compose.yml up -d db\n' in calls
    assert calls.count('sleep') == 2


def test_start_db_container_gives_up_after_120_seconds(tmp_path):
    r = _start_db(tmp_path, RUNNING='yes', READY_AFTER=1000)
    assert r.returncode != 0
    assert 'not ready after 120 s' in r.stderr and 'nothing was changed' in r.stderr
    assert _calls(tmp_path).count('sleep') == 60


def test_container_db_commands_run_in_the_db_container_as_owner(tmp_path):
    stub = 'docker() { echo "docker $*"; }'
    r = _backup(tmp_path, 'RUNTIME_EFF=docker; DB_CONTAINER=pastegate-db-1; db_cmd pg_dump pastegate', extra=stub)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == 'docker exec pastegate-db-1 pg_dump -U pastegate pastegate'


def test_uninstall_purge_deletes_pre_update_dumps():
    with open(UNINSTALL_SH, encoding='utf-8') as f:
        text = f.read()
    assert 'NAMES=("$SLUG" "$LEGACY_SLUG")' in text
    purge = text.index('if [[ "$PURGE" == "yes" ]]; then\n    header "PURGE')
    loop = 'for d in "/var/backups/$n" "/var/backups/$n-update" "/var/log/$n" "/etc/$n"; do'
    assert text.count(loop) == 1 and text.index(loop) > purge


# ── Block B: database login of the application (ADR amendment A1) ──

APP_URL_RE = re.compile(r'^postgresql://pastegate_app:([0-9a-f]{48})@(.+)$')


def _helpers(*names: str) -> str:
    return '\n'.join(_function(n) for n in names)


def _sql(password: str, owner: str = 'pastegate') -> str:
    r = _run(
        HELPERS + _function('app_role_sql') + '\napp_role_sql pastegate_app "$PW" "$OWNER"', PW=password, OWNER=owner
    )
    assert r.returncode == 0, r.stderr
    return r.stdout


def test_app_role_sql_attributes_and_connect_rights():
    sql = _sql('abc123')
    # created only when missing (psql \gexec), then attributes and password reset every time
    assert (
        'SELECT \'CREATE ROLE "pastegate_app"\' WHERE NOT EXISTS '
        "(SELECT FROM pg_roles WHERE rolname = 'pastegate_app')\n\\gexec\n" in sql
    )
    alter = next(line for line in sql.splitlines() if line.startswith('ALTER ROLE'))
    for attr in ('LOGIN', 'NOSUPERUSER', 'NOCREATEDB', 'NOCREATEROLE', 'NOBYPASSRLS', 'NOINHERIT'):
        assert f' {attr} ' in alter, attr
    assert alter.endswith("PASSWORD 'abc123';")
    assert 'REVOKE "pastegate" FROM "pastegate_app";' in sql  # no SET ROLE to the owner
    assert 'REVOKE CONNECT ON DATABASE pastegate FROM PUBLIC;' in sql
    assert 'GRANT CONNECT ON DATABASE pastegate TO "pastegate", "pastegate_app";' in sql
    # PostgreSQL 14 and older let PUBLIC create objects in schema public (owned by
    # postgres there): the owner gets CREATE itself before PUBLIC loses it
    grant = sql.index('GRANT USAGE, CREATE ON SCHEMA public TO "pastegate";\n')
    assert grant < sql.index('REVOKE CREATE ON SCHEMA public FROM PUBLIC;\n')
    assert 'OWNER' not in sql  # the schema owner stays
    assert sql.index('ALTER ROLE') < sql.index('REVOKE CONNECT') < sql.index('GRANT CONNECT')


@pytest.mark.parametrize(
    ('password', 'literal'),
    [
        ("it's", "'it''s'"),
        ("a''b", "'a''''b'"),
        ('back\\slash $$x$$ $(id) `id`', "'back\\slash $$x$$ $(id) `id`'"),
    ],
)
def test_app_role_sql_quotes_the_password(password, literal):
    sql = _sql(password)
    assert f'PASSWORD {literal};\n' in sql
    assert sql.count(password.replace("'", "''")) == 1  # nowhere else, not expanded by the shell


def test_app_role_sql_keeps_the_password_out_of_server_logs():
    sql = _sql('abc123')
    first_password = sql.index('ALTER ROLE')
    for setting in (
        "SET log_statement = 'none';\n",
        'SET log_min_duration_statement = -1;\n',
        'SET log_min_error_statement = panic;\n',  # a failing ALTER ROLE is not logged either
    ):
        assert sql.index(setting) < first_password, setting
    # pg_stat_statements only when the module is loaded (otherwise nothing to turn off)
    guarded = (
        "SELECT 'SET pg_stat_statements.track_utility = off'\n"
        " WHERE EXISTS (SELECT FROM pg_settings WHERE name = 'pg_stat_statements.track_utility')\n\\gexec\n"
    )
    assert sql.index(guarded) < sql.index('CREATE ROLE') < first_password


def test_update_names_the_connect_change():
    body = _function('ensure_app_db_login')
    notice = body.index('other database roles (monitoring, BI) need GRANT CONNECT ON DATABASE pastegate TO <role>')
    assert body.index('create_app_db_role "$pass" "$owner"') < notice


def test_app_role_sql_quotes_the_owner_name():
    sql = _sql('pw', owner='own"er')
    assert 'REVOKE "own""er" FROM "pastegate_app";' in sql
    assert 'TO "own""er", "pastegate_app";' in sql
    assert 'GRANT USAGE, CREATE ON SCHEMA public TO "own""er";' in sql


def _url(call: str, **env) -> subprocess.CompletedProcess:
    script = '\n'.join([HELPERS, _helpers('url_encode', 'url_decode', 'parse_db_url'), call])
    return _run(script, **env)


def test_url_encoding_round_trip():
    value = "p@ss:w/rd%=?#'é "
    r = _url('e="$(url_encode "$V")"; echo "$e"; url_decode "$e"', V=value)
    assert r.returncode == 0, r.stderr
    encoded, decoded = r.stdout.split('\n', 1)
    assert re.fullmatch(r'[A-Za-z0-9._~%-]+', encoded) and '=' not in encoded
    assert decoded == value
    r = _url('url_encode 0123abcdef')
    assert r.stdout == '0123abcdef'  # generated passwords stay as they are


@pytest.mark.parametrize(
    ('url', 'parts'),
    [
        ('postgresql://pastegate:pw@localhost:5432/pastegate', 'postgresql|pastegate|pw|localhost:5432/pastegate'),
        ('postgresql+psycopg2://u:p%40s@s@db/x', 'postgresql+psycopg2|u|p%40s@s|db/x'),
        ('postgresql://u@db:5432/x', 'postgresql|u||db:5432/x'),
        ('postgresql:///pastegate_test', None),
        ('', None),
    ],
)
def test_parse_db_url(url, parts):
    r = _url('parse_db_url "$U" && echo "$DBURL_SCHEME|$DBURL_USER|$DBURL_PASS|$DBURL_REST"', U=url)
    if parts is None:
        assert r.returncode == 1 and r.stdout == ''
    else:
        assert r.returncode == 0 and r.stdout.strip() == parts


def test_create_app_db_role_sends_the_password_only_on_stdin_and_hides_it(tmp_path):
    stub = r"""
db_psql_script() {
    echo "ARGS $*" > "$OUT/args"; cat > "$OUT/stdin"
    echo "LINE 1: ALTER ROLE x PASSWORD 'feedc0de42';"; return "${RC:-0}"
}
"""
    functions = _helpers('hide_secrets', 'app_role_sql', 'create_app_db_role')
    script = '\n'.join([HELPERS, functions, stub, 'create_app_db_role feedc0de42 pastegate'])
    r = _run(script, OUT=tmp_path, APP_DB_USER='pastegate_app')
    assert r.returncode == 0, r.stderr
    assert "PASSWORD 'feedc0de42';" in (tmp_path / 'stdin').read_text()
    assert 'feedc0de42' not in (tmp_path / 'args').read_text()
    assert 'feedc0de42' not in r.stdout and "PASSWORD '***'" in r.stdout
    r = _run(script, OUT=tmp_path, APP_DB_USER='pastegate_app', RC=3)
    assert r.returncode != 0 and 'Could not create or update the database role pastegate_app' in r.stderr


def test_psql_script_reads_stdin_in_both_runtimes(tmp_path):
    stub = 'docker() { echo "docker $*"; }\ndb_cmd() { echo "db_cmd $*"; }'
    script = '\n'.join([HELPERS, _function('db_psql_script'), stub, 'db_psql_script'])
    r = _run(script, RUNTIME_EFF='docker', DB_CONTAINER='pastegate-db-1')
    assert r.stdout.strip() == 'docker exec -i pastegate-db-1 psql -U pastegate -X -q -v ON_ERROR_STOP=1 -d pastegate'
    r = _run(script, RUNTIME_EFF='native')
    assert r.stdout.strip() == 'db_cmd psql -X -q -v ON_ERROR_STOP=1 -d pastegate'


def test_hide_secrets_masks_url_and_sql_passwords():
    script = '\n'.join([HELPERS, _function('hide_secrets'), 'hide_secrets'])
    text = (
        'podman run -e MIGRATION_DATABASE_URL=postgresql://pastegate:0wnerpw@db:5432/pastegate --rm\n'
        "LINE 1: ALTER ROLE x WITH password 'ap''ppw';\n"
    )
    r = subprocess.run(['bash', '-c', script], input=text, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert '0wnerpw' not in r.stdout and 'ppw' not in r.stdout
    assert 'postgresql://pastegate:***@db:5432/pastegate' in r.stdout and "password '***';" in r.stdout


# .env rewrite

REWRITE_STUBS = r"""
# chown runs before chmod and mv: record the owner asked for and the mode the
# temporary file has at that moment
chown() { echo "chown $1 $(stat -c %a "$2")" >> "$OUT/calls"; }
"""


def _rewrite(inst, out, *args) -> subprocess.CompletedProcess:
    script = '\n'.join([HELPERS, REWRITE_STUBS, _function('env_rewrite'), 'env_rewrite "$@"'])
    return subprocess.run(
        ['bash', '-c', script, 'env_rewrite', *args],
        capture_output=True,
        text=True,
        env={**os.environ, 'INSTALL_DIR': str(inst), 'OUT': str(out)},
    )


def test_env_rewrite_replaces_atomically_and_keeps_mode_and_owner(tmp_path):
    inst, env = _env_file(tmp_path, 'A=1\nDATABASE_URL=old\nB=x\\y\nDATABASE_URL=older\nMIGRATION_DATABASE_URL=m\n')
    inode = os.stat(env).st_ino
    r = _rewrite(inst, tmp_path, 'DATABASE_URL=new\\1&$x', 'NEW_KEY=v', '-MIGRATION_DATABASE_URL')
    assert r.returncode == 0, r.stderr
    assert env.read_text() == 'A=1\nDATABASE_URL=new\\1&$x\nB=x\\y\nNEW_KEY=v\n'
    assert os.stat(env).st_ino != inode  # renamed into place, not written in place
    assert _mode(env) == 0o640
    st = os.stat(env)
    # owner of the old file, asked for while the temporary file was still 600
    assert (tmp_path / 'calls').read_text() == f'chown {st.st_uid}:{st.st_gid} 600\n'
    assert sorted(p.name for p in env.parent.iterdir()) == ['.env']  # no temporary file left


def test_env_rewrite_without_change_leaves_the_file_alone(tmp_path):
    inst, env = _env_file(tmp_path, 'A=1\nDATABASE_URL=same\n')
    inode = os.stat(env).st_ino
    r = _rewrite(inst, tmp_path, 'DATABASE_URL=same', '-MISSING')
    assert r.returncode == 0, r.stderr
    assert os.stat(env).st_ino == inode and env.read_text() == 'A=1\nDATABASE_URL=same\n'
    assert sorted(p.name for p in env.parent.iterdir()) == ['.env']


@pytest.mark.parametrize('kind', ['symlink', 'hardlink'])
def test_env_rewrite_refuses_linked_env(tmp_path, kind):
    inst = tmp_path / 'opt'
    (inst / 'backend').mkdir(parents=True)
    target = tmp_path / 'shadow'
    target.write_text('DATABASE_URL=x\n')
    env = inst / 'backend' / '.env'
    if kind == 'symlink':
        env.symlink_to(target)
    else:
        os.link(target, env)
    r = _rewrite(inst, tmp_path, 'DATABASE_URL=y')
    assert r.returncode != 0 and 'refusing to continue' in r.stderr
    assert target.read_text() == 'DATABASE_URL=x\n'
    assert sorted(p.name for p in (inst / 'backend').iterdir()) == ['.env']


@pytest.mark.parametrize('arg', ['lower=x', 'NOEQUALS', 'A=1\nB=2', '-'])
def test_env_rewrite_refuses_bad_arguments(tmp_path, arg):
    inst, env = _env_file(tmp_path, 'A=1\n')
    r = _rewrite(inst, tmp_path, arg)
    assert r.returncode != 0 and 'invalid argument' in r.stderr
    assert env.read_text() == 'A=1\n'


# Owner login file (migration.env)

MIG_FUNCTIONS = ('migration_env_dir', 'migration_env_file', 'read_migration_url', 'write_migration_env')
MIG_STUBS = r"""
# chown runs before chmod and mv: record the owner asked for and the mode at that moment
chown() { echo "chown $1 $(stat -c %a "$2")" >> "$OUT/calls"; }
"""


def _mig_env(tmp_path, **extra) -> dict:
    (tmp_path / 'etc').mkdir(exist_ok=True)
    return {
        'MIGRATION_ENV_DIR': tmp_path / 'etc' / 'pastegate',
        'MIGRATION_ENV_UID': os.getuid(),  # root in install.sh
        'OUT': tmp_path,
        **extra,
    }


def _mig(tmp_path, call: str, **env) -> subprocess.CompletedProcess:
    script = '\n'.join([HELPERS, MIG_STUBS, _helpers(*MIG_FUNCTIONS), call])
    return _run(script, **_mig_env(tmp_path, **env))


def test_migration_env_defaults():
    src = _source()
    assert (
        '\nCONF_DIR=/etc/$SLUG ' in src
        and '\nMIGRATION_ENV_DIR=$CONF_DIR\n' in src
        and '\nMIGRATION_ENV_UID=0\n' in src
    )
    assert '\nCONTAINER_OWNER_USER=pastegate_owner\n' in src


def test_write_migration_env_is_root_only_and_atomic(tmp_path):
    url = 'postgresql://pastegate:o%27w@localhost:5432/pastegate'
    r = _mig(tmp_path, 'write_migration_env "$URL"', URL=url)
    assert r.returncode == 0, r.stderr
    d = tmp_path / 'etc' / 'pastegate'
    f = d / 'migration.env'
    assert _mode(d) == 0o755 and _mode(f) == 0o600
    # owner root (MIGRATION_ENV_UID), asked for while the temporary file was 600:
    # the service user (neither owner nor anything but 'other') cannot read it
    assert (tmp_path / 'calls').read_text() == f'chown {os.getuid()}:0 755\nchown {os.getuid()}:0 600\n'
    assert os.stat(f).st_uid == os.getuid() and not _mode(f) & 0o077
    assert f.read_text().splitlines()[-1] == f'MIGRATION_DATABASE_URL={url}'
    assert sorted(p.name for p in d.iterdir()) == ['migration.env']  # no temporary file left
    assert 'o%27w' not in r.stdout + r.stderr
    r = _mig(tmp_path, 'read_migration_url')
    assert r.returncode == 0 and r.stdout.strip() == url

    # unchanged: not touched; changed: replaced by a rename
    inode = os.stat(f).st_ino
    assert _mig(tmp_path, 'write_migration_env "$URL"', URL=url).returncode == 0
    assert os.stat(f).st_ino == inode
    assert _mig(tmp_path, 'write_migration_env "$URL"', URL=url + 'x').returncode == 0
    assert os.stat(f).st_ino != inode and _mode(f) == 0o600


def test_read_migration_url_without_file_is_empty(tmp_path):
    r = _mig(tmp_path, 'read_migration_url')
    assert r.returncode == 0 and r.stdout == ''


@pytest.mark.parametrize('case', ['dir-symlink', 'dir-group-writable', 'dir-owner', 'symlink', 'hardlink', 'mode'])
def test_migration_env_refuses_unsafe_paths(tmp_path, case):
    url = 'postgresql://pastegate:pw@localhost:5432/pastegate'
    d = tmp_path / 'etc' / 'pastegate'
    env = {}
    if case == 'dir-symlink':
        (tmp_path / 'etc').mkdir()
        (tmp_path / 'elsewhere').mkdir()
        d.symlink_to(tmp_path / 'elsewhere')
    else:
        assert _mig(tmp_path, 'write_migration_env "$URL"', URL=url).returncode == 0
        f = d / 'migration.env'
        if case == 'dir-group-writable':
            d.chmod(0o775)
        elif case == 'dir-owner':
            env['MIGRATION_ENV_UID'] = os.getuid() + 1
        elif case == 'symlink':
            target = tmp_path / 'target'
            target.write_text(f'MIGRATION_DATABASE_URL={url}\n')
            target.chmod(0o600)
            f.unlink()
            f.symlink_to(target)
        elif case == 'hardlink':
            os.link(f, tmp_path / 'second-name')
        elif case == 'mode':
            f.chmod(0o640)
    for call in ('read_migration_url', 'write_migration_env "$URL"'):
        r = _mig(tmp_path, call, URL=url + 'new', **env)
        assert r.returncode != 0 and 'refusing to continue' in r.stderr, (case, call)
        assert 'pw' not in r.stdout
    if case != 'dir-symlink':
        assert (d / 'migration.env').read_text().endswith(f'={url}\n')  # not replaced
    else:
        assert list((tmp_path / 'elsewhere').iterdir()) == []


def test_write_migration_env_refuses_bad_values(tmp_path):
    for bad in ('', 'not a url', 'postgresql://a:b@h/p\nEVIL=1'):
        r = _mig(tmp_path, 'write_migration_env "$URL"', URL=bad)
        assert r.returncode != 0 and 'invalid URL' in r.stderr
    assert not (tmp_path / 'etc' / 'pastegate' / 'migration.env').exists()


# Native migration: owner login from the file, on stdin only

MIGRATE_STUBS = r"""
# as root would run it, minus the user switch: stdin must arrive as a pipe
run_as_service_user_stdin() {
    [[ -p /dev/stdin ]] || error "stdin is not a pipe"
    printf '%s\n' "$*" > "$OUT/runner-args"
    "$@"
}
"""


def _migrate(tmp_path, py_rc=0, **env) -> subprocess.CompletedProcess:
    py = tmp_path / 'opt' / 'venv' / 'bin' / 'python3'
    py.parent.mkdir(parents=True, exist_ok=True)
    py.write_text(
        '#!/bin/sh\n'
        'in=none; case " $* " in *" --url-stdin "*) IFS= read -r in;; esac\n'
        f'printf "%s|%s|%s\\n" "$*" "${{MIGRATION_DATABASE_URL-unset}}" "$in" >> "{tmp_path}/python"\n'
        'echo "connect failed: $in"\n'
        f'exit {py_rc}\n'
    )
    py.chmod(0o755)
    script = '\n'.join(
        [
            HELPERS,
            MIG_STUBS,
            MIGRATE_STUBS,
            _helpers(*MIG_FUNCTIONS, 'hide_secrets', 'run_app_migrate'),
            'unset MIGRATION_DATABASE_URL  # set by conftest',
            'run_app_migrate',
        ]
    )
    return _run(script, **_mig_env(tmp_path, INSTALL_DIR=tmp_path / 'opt', **env))


@pytest.mark.parametrize(('py_rc', 'ok'), [(0, True), (3, False)])
def test_native_migration_gets_the_owner_login_on_stdin_only(tmp_path, py_rc, ok):
    url = 'postgresql://pastegate:s3cr%3Dt@localhost:5432/pastegate'
    assert _mig(tmp_path, 'write_migration_env "$URL"', URL=url).returncode == 0
    r = _migrate(tmp_path, py_rc)
    assert (r.returncode == 0) == ok, r.stderr
    # the URL arrives on stdin, never in the environment of the process
    assert (tmp_path / 'python').read_text() == f'-m app.cli migrate --url-stdin|unset|{url}\n'
    # neither on the command line of the service user's process nor in the output
    assert 's3cr' not in (tmp_path / 'runner-args').read_text()
    assert 's3cr' not in r.stdout + r.stderr and 'postgresql://pastegate:***@localhost' in r.stdout


def test_native_migration_without_owner_login_fails(tmp_path):
    r = _migrate(tmp_path)
    assert r.returncode != 0 and 'No owner login' in r.stdout
    assert not (tmp_path / 'python').exists()


# ensure_app_db_login (update)

LOGIN_STUBS = r"""
create_app_db_role() { echo "role $1 $2" >> "$OUT/roles"; [[ "${ROLE_FAIL:-}" != yes ]] || error "role failed"; }
warn() { echo "WARN $*"; }
"""
LOGIN_FUNCTIONS = (
    'new_db_password',
    'url_encode',
    'url_decode',
    'parse_db_url',
    'env_get',
    'env_rewrite',
    *MIG_FUNCTIONS,
)


def _login(inst, out, mode: str, **env) -> subprocess.CompletedProcess:
    script = '\n'.join(
        [
            HELPERS,
            LOGIN_STUBS,
            _helpers(*LOGIN_FUNCTIONS, 'ensure_app_db_login'),
            f'ensure_app_db_login {mode}',
        ]
    )
    return _run(
        script,
        **_mig_env(out, INSTALL_DIR=inst, APP_DB_USER='pastegate_app', CONTAINER_OWNER_USER='pastegate_owner', **env),
    )


def _roles(out) -> list[str]:
    f = out / 'roles'
    return f.read_text().splitlines() if f.exists() else []


def _assignments(env) -> dict:
    return dict(line.split('=', 1) for line in env.read_text().splitlines() if '=' in line)


def _owner_file(out):
    return out / 'etc' / 'pastegate' / 'migration.env'


def _owner_url(out):
    f = _owner_file(out)
    return _assignments(f).get('MIGRATION_DATABASE_URL') if f.exists() else None


OWNER_NATIVE = 'postgresql://pastegate:ownerpw@localhost:5432/pastegate'
OWNER_CONTAINER = 'postgresql://pastegate:ownerpw@db:5432/pastegate'


def test_native_update_from_02_moves_the_owner_into_the_file(tmp_path):
    inst, env = _env_file(tmp_path, f'DATABASE_URL={OWNER_NATIVE}\nSECRET_KEY=s\nDEBUG=false\n')
    r = _login(inst, tmp_path, 'native')
    assert r.returncode == 0, r.stderr
    values = _assignments(env)
    assert 'MIGRATION_DATABASE_URL' not in values and 'ownerpw' not in env.read_text()
    assert _owner_url(tmp_path) == OWNER_NATIVE and _mode(_owner_file(tmp_path)) == 0o600
    m = APP_URL_RE.match(values['DATABASE_URL'])
    assert m and m.group(2) == 'localhost:5432/pastegate'
    assert _roles(tmp_path) == [f'role {m.group(1)} pastegate']  # role first, owner from the old URL
    assert env.read_text() == f'DATABASE_URL={values["DATABASE_URL"]}\nSECRET_KEY=s\nDEBUG=false\n'
    assert _mode(env) == 0o640
    assert 'ownerpw' not in r.stdout + r.stderr and m.group(1) not in r.stdout + r.stderr

    # idempotent: neither file rewritten, role reset to the same password
    before, inode = env.read_text(), os.stat(env).st_ino
    file_inode = os.stat(_owner_file(tmp_path)).st_ino
    r = _login(inst, tmp_path, 'native')
    assert r.returncode == 0, r.stderr
    assert env.read_text() == before and os.stat(env).st_ino == inode
    assert os.stat(_owner_file(tmp_path)).st_ino == file_inode
    assert _roles(tmp_path)[-1] == f'role {m.group(1)} pastegate'


def test_native_update_moves_the_owner_out_of_env(tmp_path):
    # block A/B development state: MIGRATION_DATABASE_URL in .env, app login set
    app = 'postgresql://pastegate_app:a%27b@localhost:5432/pastegate'
    inst, env = _env_file(
        tmp_path, f'DATABASE_URL={app}\n# Owner of the tables\nMIGRATION_DATABASE_URL={OWNER_NATIVE}\nDEBUG=false\n'
    )
    r = _login(inst, tmp_path, 'native')
    assert r.returncode == 0, r.stderr
    assert env.read_text() == f'DATABASE_URL={app}\n# Owner of the tables\nDEBUG=false\n'
    assert _owner_url(tmp_path) == OWNER_NATIVE
    assert _roles(tmp_path) == ["role a'b pastegate"]  # app password kept (decoded), reset in the database
    before = env.read_text()
    assert _login(inst, tmp_path, 'native').returncode == 0
    assert env.read_text() == before and _owner_url(tmp_path) == OWNER_NATIVE


def test_native_update_finishes_an_interrupted_run(tmp_path):
    # MIGRATION_DATABASE_URL in .env, DATABASE_URL still the owner
    inst, env = _env_file(tmp_path, f'DATABASE_URL={OWNER_NATIVE}\nMIGRATION_DATABASE_URL={OWNER_NATIVE}\n')
    r = _login(inst, tmp_path, 'native')
    assert r.returncode == 0, r.stderr
    values = _assignments(env)
    assert APP_URL_RE.match(values['DATABASE_URL']) and 'MIGRATION_DATABASE_URL' not in values
    assert _owner_url(tmp_path) == OWNER_NATIVE


def test_native_update_prefers_the_file(tmp_path):
    app = 'postgresql://pastegate_app:x@localhost:5432/pastegate'
    other_owner = OWNER_NATIVE.replace('ownerpw', 'filepw')
    assert _mig(tmp_path, 'write_migration_env "$URL"', URL=other_owner).returncode == 0
    inst, env = _env_file(tmp_path, f'DATABASE_URL={app}\nMIGRATION_DATABASE_URL={OWNER_NATIVE}\n')
    r = _login(inst, tmp_path, 'native')
    assert r.returncode == 0, r.stderr
    assert _owner_url(tmp_path) == other_owner and env.read_text() == f'DATABASE_URL={app}\n'


def test_native_update_without_owner_url_stops(tmp_path):
    app = 'postgresql://pastegate_app:x@localhost:5432/pastegate'
    inst, env = _env_file(tmp_path, f'DATABASE_URL={app}\n')
    r = _login(inst, tmp_path, 'native')
    assert r.returncode != 0 and 'the owner login is missing' in r.stderr
    assert env.read_text() == f'DATABASE_URL={app}\n' and _roles(tmp_path) == []
    assert not _owner_file(tmp_path).exists()


def test_native_update_leaves_another_role_alone(tmp_path):
    other = 'postgresql://custom:x@localhost:5432/pastegate'
    inst, env = _env_file(tmp_path, f'DATABASE_URL={other}\nMIGRATION_DATABASE_URL={OWNER_NATIVE}\n')
    r = _login(inst, tmp_path, 'native')
    assert r.returncode == 0, r.stderr
    assert env.read_text() == f'DATABASE_URL={other}\n' and _roles(tmp_path) == []
    assert _owner_url(tmp_path) == OWNER_NATIVE  # the owner still leaves .env
    assert "WARN DATABASE_URL uses the role 'custom'" in r.stdout


@pytest.mark.parametrize('content', ['SECRET_KEY=s\n', 'DATABASE_URL=postgresql:///pastegate\n'])
def test_update_refuses_a_database_url_it_cannot_read(tmp_path, content):
    inst, env = _env_file(tmp_path, content)
    r = _login(inst, tmp_path, 'native')
    assert r.returncode != 0 and 'DATABASE_URL in' in r.stderr
    assert env.read_text() == content


def test_failed_role_leaves_env_unchanged(tmp_path):
    inst, env = _env_file(tmp_path, f'DATABASE_URL={OWNER_NATIVE}\n')
    r = _login(inst, tmp_path, 'native', ROLE_FAIL='yes')
    assert r.returncode != 0
    assert env.read_text() == f'DATABASE_URL={OWNER_NATIVE}\n' and not _owner_file(tmp_path).exists()


def test_native_update_refuses_an_unsafe_owner_file(tmp_path):
    assert _mig(tmp_path, 'write_migration_env "$URL"', URL=OWNER_NATIVE).returncode == 0
    _owner_file(tmp_path).chmod(0o644)
    inst, env = _env_file(tmp_path, f'DATABASE_URL={OWNER_NATIVE}\n')
    r = _login(inst, tmp_path, 'native')
    assert r.returncode != 0 and 'refusing to continue' in r.stderr
    assert env.read_text() == f'DATABASE_URL={OWNER_NATIVE}\n' and _roles(tmp_path) == []


def test_container_update_never_writes_the_owner_into_env(tmp_path):
    inst, env = _env_file(
        tmp_path, f'DATABASE_URL={OWNER_CONTAINER}\nMIGRATION_DATABASE_URL={OWNER_CONTAINER}\nDEBUG=false\n', 0o600
    )
    r = _login(inst, tmp_path, 'container')
    assert r.returncode == 0, r.stderr
    text = env.read_text()
    assert 'MIGRATION_DATABASE_URL' not in text and 'ownerpw' not in text
    m = APP_URL_RE.match(_assignments(env)['DATABASE_URL'])
    assert m and m.group(2) == 'db:5432/pastegate'
    assert _roles(tmp_path) == [f'role {m.group(1)} pastegate_owner']  # connect rights with the owner role
    assert _mode(env) == 0o600
    assert not _owner_file(tmp_path).exists()  # written by ensure_container_owner, not here

    before = env.read_text()
    r = _login(inst, tmp_path, 'container')
    assert r.returncode == 0, r.stderr
    assert env.read_text() == before
    assert _roles(tmp_path)[-1] == f'role {m.group(1)} pastegate_owner'


def test_fresh_env_has_only_the_app_login(tmp_path):
    inst = tmp_path / 'opt'
    (inst / 'backend').mkdir(parents=True)
    script = '\n'.join([HELPERS, _function('url_encode'), _function('write_env'), 'write_env db 5432'])
    r = _run(
        script,
        INSTALL_DIR=inst,
        DB_PASS='ownerpw',
        APP_DB_USER='pastegate_app',
        APP_DB_PASS='a' * 48,
        PROTO='https',
        DOMAIN='example.org',
    )
    assert r.returncode == 0, r.stderr
    values = _assignments(inst / 'backend' / '.env')
    assert values['DATABASE_URL'] == f'postgresql://pastegate_app:{"a" * 48}@db:5432/pastegate'
    assert 'MIGRATION_DATABASE_URL' not in values
    assert 'ownerpw' not in (inst / 'backend' / '.env').read_text()
    assert 'MIGRATION_DATABASE_URL' not in _function('write_env')


def test_write_env_needs_the_app_password(tmp_path):
    inst = tmp_path / 'opt'
    (inst / 'backend').mkdir(parents=True)
    script = '\n'.join([HELPERS, _function('url_encode'), _function('write_env'), 'write_env db 5432'])
    common = {'INSTALL_DIR': inst, 'DB_PASS': 'p', 'APP_DB_USER': 'pastegate_app', 'PROTO': 'https', 'DOMAIN': 'x'}
    assert _run(script, APP_DB_PASS='', **common).returncode != 0
    assert not (inst / 'backend' / '.env').exists()


# Container: migrations and check-db in one-off containers

# fakecompose records its arguments (= what the host process list shows) and
# prints them like podman-compose does. With RUN_CMD=yes it runs the container
# command (everything after the service 'app') with its stdin and a fake python
# that records MIGRATION_DATABASE_URL; otherwise it records stdin and prints the
# marker with $STEP_RC.
STEP_STUBS = r"""
COMPOSE=fakecompose
fakecompose() {
    echo "compose $*" >> "$OUT/calls"
    echo "podman run --rm -i $*"
    while [[ $# -gt 0 && "$1" != app ]]; do shift; done
    shift
    if [[ "${RUN_CMD:-}" == yes ]]; then
        PATH="$OUT/bin:$PATH" "$@"
    else
        cat > "$OUT/stdin"
        echo "migrating"
        [[ -n "${STEP_RC:-}" ]] && echo "antipastar-step-exit=$STEP_RC"
    fi
    return "${COMPOSE_RC:-0}"
}
"""


def _fake_python(tmp_path, rc: int = 0):
    (tmp_path / 'bin').mkdir(exist_ok=True)
    py = tmp_path / 'bin' / 'python'
    py.write_text(
        '#!/bin/sh\n'
        'in=none; case " $* " in *" --url-stdin "*) IFS= read -r in;; esac\n'
        f'printf "%s|%s|%s\\n" "$*" "${{MIGRATION_DATABASE_URL-unset}}" "$in" >> "{tmp_path}/python"\n'
        'echo "python ran"\n'
        f'exit {rc}\n'
    )
    py.chmod(0o755)


def _step(tmp_path, call: str, **env) -> subprocess.CompletedProcess:
    script = '\n'.join([HELPERS, STEP_STUBS, _helpers('hide_secrets', 'compose_app_step'), call])
    (tmp_path / 'opt').mkdir(exist_ok=True)
    return _run(script, **{'INSTALL_DIR': tmp_path / 'opt', 'OUT': tmp_path, **env})


@pytest.mark.parametrize(
    ('step_rc', 'compose_rc', 'ok'),
    [
        ('0', '0', True),
        ('1', '0', False),  # podman-compose 1.0.3: 'run' exits 0 whatever the command did
        ('0', '1', True),
        ('', '0', False),  # no marker: the command did not finish
    ],
)
def test_compose_app_step_reads_the_exit_code_from_the_output(tmp_path, step_rc, compose_rc, ok):
    r = _step(tmp_path, 'compose_app_step "python -m app.cli check-db"', STEP_RC=step_rc, COMPOSE_RC=compose_rc)
    assert (r.returncode == 0) == ok, r.stderr
    assert 'migrating' in r.stdout and 'antipastar-step-exit=' not in r.stdout.replace('antipastar-step-exit=$?', '')


def test_compose_app_step_passes_the_secret_on_stdin_only(tmp_path):
    secret = 'postgresql://pastegate_owner:0wnerpw@db:5432/pastegate'
    r = _step(tmp_path, 'compose_app_step "python -m app.cli migrate" "$SECRET"', STEP_RC='0', SECRET=secret)
    assert r.returncode == 0, r.stderr
    # the command line (host process list) has no value, only the one-off run options
    assert _calls(tmp_path) == (
        'compose -p antipastar -f compose.yml run --rm --no-deps -T app sh -c '
        'python -m app.cli migrate; echo "antipastar-step-exit=$?"\n'
    )
    assert (tmp_path / 'stdin').read_text() == secret + '\n'
    assert '0wnerpw' not in r.stdout
    # without a secret: empty stdin
    r = _step(tmp_path, 'compose_app_step "python -m app.cli check-db"', STEP_RC='0')
    assert r.returncode == 0, r.stderr
    assert (tmp_path / 'stdin').read_text() == ''


@pytest.mark.parametrize(('py_rc', 'ok'), [(0, True), (2, False)])
def test_container_db_steps_give_the_owner_url_to_the_migration_only(tmp_path, py_rc, ok):
    _fake_python(tmp_path, py_rc)
    owner = 'postgresql://pastegate_owner:0wner%3Dpw@db:5432/pastegate'
    assert _mig(tmp_path, 'write_migration_env "$URL"', URL=owner).returncode == 0
    script = '\n'.join(
        [
            HELPERS,
            STEP_STUBS,
            _helpers('hide_secrets', 'compose_app_step', *MIG_FUNCTIONS, 'container_db_steps'),
            'unset MIGRATION_DATABASE_URL  # set by conftest; a container does not inherit it',
            'container_db_steps',
        ]
    )
    (tmp_path / 'opt').mkdir()
    r = _run(script, **_mig_env(tmp_path, INSTALL_DIR=tmp_path / 'opt', RUN_CMD='yes'))
    seen = (tmp_path / 'python').read_text().splitlines()
    if ok:
        assert r.returncode == 0, r.stderr
        assert seen == [
            f'-m app.cli migrate --url-stdin|unset|{owner}',
            '-m app.cli check-db|unset|none',  # check-db runs like the app, without the owner
        ]
    else:
        assert r.returncode != 0 and 'Database migration failed' in r.stderr
        assert len(seen) == 1
    assert 'python ran' in r.stdout
    assert '0wner' not in _calls(tmp_path) and '0wner' not in r.stdout


def test_container_db_steps_need_the_owner_file(tmp_path):
    script = '\n'.join(
        [
            HELPERS,
            STEP_STUBS,
            _helpers('hide_secrets', 'compose_app_step', *MIG_FUNCTIONS, 'container_db_steps'),
            'container_db_steps',
        ]
    )
    (tmp_path / 'opt').mkdir()
    r = _run(script, **_mig_env(tmp_path, INSTALL_DIR=tmp_path / 'opt'))
    assert r.returncode != 0 and 'No owner login' in r.stderr
    assert not (tmp_path / 'calls').exists()


# Container: owner role pastegate_owner instead of the image superuser


def _owner_sql(password: str = 'pw', owner: str = 'pastegate_owner', admin: str = 'pastegate') -> str:
    r = _run(
        HELPERS + _function('owner_role_sql') + '\nowner_role_sql "$OWNER" "$PW" "$ADMIN"',
        OWNER=owner,
        PW=password,
        ADMIN=admin,
    )
    assert r.returncode == 0, r.stderr
    return r.stdout


def test_owner_role_sql_role_and_database():
    sql = _owner_sql('abc123')
    assert 'REASSIGN' not in sql.upper()  # would also move template0/1, postgres and the catalogs
    alter = next(line for line in sql.splitlines() if line.startswith('ALTER ROLE'))
    for attr in ('LOGIN', 'NOSUPERUSER', 'NOCREATEDB', 'NOCREATEROLE', 'NOBYPASSRLS', 'NOREPLICATION'):
        assert f' {attr} ' in alter, attr
    assert alter.endswith("PASSWORD 'abc123';")
    assert 'REVOKE "pastegate" FROM "pastegate_owner";' in sql  # no SET ROLE to the superuser
    # one transaction, in this order: role, database owner, object owners, check
    _order(
        sql,
        'BEGIN;\n',
        'SELECT \'CREATE ROLE "pastegate_owner"\' WHERE NOT EXISTS',
        'ALTER ROLE "pastegate_owner"',
        'ALTER DATABASE pastegate OWNER TO "pastegate_owner";\n',
        'DO $pastegate_owner$',
        "EXECUTE format('ALTER %s public.%I OWNER TO %I', r.kind, r.relname, own_name)",
        "EXECUTE format('ALTER %s %s OWNER TO %I', r.kind, r.sig, own_name)",
        "EXECUTE format('ALTER %s public.%I OWNER TO %I', r.kind, r.typname, own_name)",
        'ALTER POLICY',
        'ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public GRANT',
        'still belong to',
        '$pastegate_owner$;\n',
        'COMMIT;\n',
    )


def test_owner_role_sql_covers_every_object_kind():
    sql = _owner_sql()
    # relations: tables, partitioned tables, views, materialized views, foreign tables, sequences
    assert "c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')" in sql
    for kind in ("'VIEW'", "'MATERIALIZED VIEW'", "'SEQUENCE'", "'FOREIGN TABLE'", "ELSE 'TABLE'"):
        assert kind in sql, kind
    # sequences owned by a column (serial, identity) follow their table
    assert "dp.deptype IN ('a', 'i', 'e')" in sql
    # functions, procedures, aggregates by their full signature
    assert "p.oid::regprocedure AS sig, CASE p.prokind WHEN 'a' THEN 'AGGREGATE' ELSE 'ROUTINE' END" in sql
    # enums, composite, range, multirange, base types and domains: on PostgreSQL 16 the
    # multirange keeps its owner when the range type is moved, so it is moved itself
    assert "t.typtype IN ('b', 'c', 'd', 'e', 'r', 'm')" in sql and "WHEN 'd' THEN 'DOMAIN'" in sql
    # extension members stay with their extension, in the moves and in the final check
    check = sql[sql.index('-- Nothing in public may stay') :]
    assert sql.count("deptype = 'e'") == 6 and check.count("dp.deptype = 'e'") == 3
    for catalog in ('pg_class', 'pg_proc', 'pg_type'):
        assert f"dp.classid = '{catalog}'::regclass" in check, catalog
    # the check at the end covers relations, routines, types and policies
    for catalog in ('pg_class', 'pg_proc', 'pg_type', 'pg_policy'):
        assert catalog in check, catalog


def test_owner_role_sql_quotes_and_keeps_the_password_out_of_logs():
    sql = _owner_sql("it's $$x$$ `id`", owner='own"er')
    assert "PASSWORD 'it''s $$x$$ `id`';\n" in sql
    assert sql.count("it''s") == 1
    assert 'ALTER DATABASE pastegate OWNER TO "own""er";' in sql
    assert "own_name text := 'own\"er';" in sql
    first_password = sql.index('ALTER ROLE')
    for setting in ("SET log_statement = 'none';", 'SET log_min_error_statement = panic;'):
        assert sql.index(setting) < first_password


ENSURE_OWNER_STUBS = r"""
db_psql_script() { cat >> "$OUT/sql"; echo "LINE 1: ALTER ROLE x PASSWORD 'leaked';"; return "${RC:-0}"; }
"""


def _ensure_owner(tmp_path, **env) -> subprocess.CompletedProcess:
    script = '\n'.join(
        [
            HELPERS,
            MIG_STUBS,
            ENSURE_OWNER_STUBS,
            _helpers(
                *MIG_FUNCTIONS,
                'hide_secrets',
                'new_db_password',
                'url_encode',
                'url_decode',
                'parse_db_url',
                'owner_role_sql',
                'ensure_container_owner',
            ),
            'ensure_container_owner',
        ]
    )
    return _run(script, **_mig_env(tmp_path, CONTAINER_OWNER_USER='pastegate_owner', **env))


def test_ensure_container_owner_writes_the_file_after_the_role(tmp_path):
    r = _ensure_owner(tmp_path)
    assert r.returncode == 0, r.stderr
    url = _owner_url(tmp_path)
    m = re.match(r'^postgresql://pastegate_owner:([0-9a-f]{48})@db:5432/pastegate$', url)
    assert m and _mode(_owner_file(tmp_path)) == 0o600
    sql = (tmp_path / 'sql').read_text()
    assert f"PASSWORD '{m.group(1)}';" in sql and 'ALTER DATABASE pastegate OWNER TO "pastegate_owner"' in sql
    assert m.group(1) not in r.stdout + r.stderr and 'leaked' not in r.stdout  # masked psql output
    # second run: same password (from the file), file untouched
    inode = os.stat(_owner_file(tmp_path)).st_ino
    assert _ensure_owner(tmp_path).returncode == 0
    assert (tmp_path / 'sql').read_text().count(f"PASSWORD '{m.group(1)}';") == 2
    assert os.stat(_owner_file(tmp_path)).st_ino == inode


def test_ensure_container_owner_failure_writes_no_file(tmp_path):
    r = _ensure_owner(tmp_path, RC=3)
    assert r.returncode != 0 and 'Could not set up the database owner pastegate_owner' in r.stderr
    assert not _owner_file(tmp_path).exists()


def test_ensure_container_owner_replaces_a_superuser_login_in_the_file(tmp_path):
    assert _mig(tmp_path, 'write_migration_env "$URL"', URL=OWNER_CONTAINER).returncode == 0
    assert _ensure_owner(tmp_path).returncode == 0
    assert _owner_url(tmp_path).startswith('postgresql://pastegate_owner:')


def test_container_migrates_before_the_check():
    body = _function('container_db_steps')
    migrate = body.index('python -m app.cli migrate')
    check = body.index('compose_app_step "python -m app.cli check-db" \\\n')
    assert body.index('read_migration_url') < migrate
    assert migrate < body.index('Database migration failed') < check < body.index('Database check failed')
    assert '-e ' not in body and '-e ' not in _function('compose_app_step').split('\n', 2)[2]


def test_dockerfile_cmd_does_not_migrate():
    body = _function('write_dockerfile')
    cmd = [line for line in body.splitlines() if line.startswith('CMD ')]
    assert cmd == ['CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "2"]']
    assert 'migrate' not in cmd[0]


def test_db_container_is_ready_over_tcp():
    # the first start initialises the database with a server on the socket only
    assert 'db_cmd pg_isready -q -h 127.0.0.1' in _function('start_db_container')


def _order(body: str, *parts: str) -> None:
    idx = [body.index(p) for p in parts]
    assert idx == sorted(idx), list(zip(parts, idx, strict=True))


def test_update_order_dump_login_migrate_check_start():
    _order(
        _function('update_native'),
        'pre_update_dump',
        'CODE_REPLACED=yes',
        'apply_permissions',
        'ensure_app_db_login native',
        'MIGRATION_STARTED=yes',
        'run_app_migrate',
        'run_check_db',
        'restart_service',
    )
    _order(
        _function('update_container'),
        'pre_update_dump',
        'CODE_REPLACED=yes',
        'apply_permissions',
        'ensure_container_owner',
        'ensure_app_db_login container',
        'compose.yml build',
        'compose.yml down',
        'start_db_container " – the app container stays stopped."',
        'container_db_steps',
        'compose.yml up -d',
    )


def test_install_order_role_env_migrate_check_start():
    _order(
        _function('install_native'),
        'CREATE DATABASE pastegate OWNER pastegate',
        'create_app_db_role "$APP_DB_PASS" pastegate',
        'write_migration_env "postgresql://pastegate:',
        'write_env "localhost" "5432"',
        'run_app_migrate',
        'run_check_db',
        'restart_service',
    )
    _order(
        _function('install_container'),
        'APP_DB_PASS="$(new_db_password)"',
        'write_env "db" "5432"',
        'compose.yml build',
        'start_db_container ""',
        'ensure_container_owner',
        'create_app_db_role "$APP_DB_PASS" "$CONTAINER_OWNER_USER"',
        'container_db_steps',
        'compose.yml up -d',
    )
    assert 'up -d --build' not in _function('install_container')
    assert 'MIGRATION_DATABASE_URL' not in _function('install_container')


def test_uninstall_purge_drops_the_app_role():
    with open(UNINSTALL_SH, encoding='utf-8') as f:
        text = f.read()
    purge = text.index('if [[ "$PURGE" == "yes" ]]; then\n    header "PURGE')
    drop_db = text.index('DROP DATABASE IF EXISTS pastegate;')
    drop_app = text.index('DROP ROLE IF EXISTS pastegate_app;')
    assert purge < drop_db < drop_app < text.index('DROP ROLE IF EXISTS pastegate;')
    assert text.count('pastegate_app;') == 1


def test_uninstall_keeps_the_owner_login_unless_purge():
    with open(UNINSTALL_SH, encoding='utf-8') as f:
        text = f.read()
    purge = text.index('if [[ "$PURGE" == "yes" ]]; then\n    header "PURGE')
    default = text.index('-exec rm -rf -- {} +')
    assert default < purge and '! -name migration.env' in text[text.rindex('find "/etc/$n"', 0, default) : default]
    confirm = text.index('read -rp "  Type \'$SLUG\' to confirm: "')
    assert text.index('"/etc/$n"; do') > confirm


def _uninstall_etc_block(tmp_path) -> str:
    with open(UNINSTALL_SH, encoding='utf-8') as f:
        text = f.read()
    start = text.index('for n in "${NAMES[@]}"; do\n    if [[ -d "/etc/$n" && ! -L "/etc/$n" ]]; then')
    block = text[start : text.index('\ndone\n', start) + 6]
    return 'NAMES=(antipastar pastegate)\n' + block.replace('/etc/$n', f'{tmp_path}/etc/$n')


@pytest.mark.parametrize('name', ['antipastar', 'pastegate'])
def test_uninstall_default_run_keeps_only_the_owner_login(tmp_path, name):
    block = _uninstall_etc_block(tmp_path)
    d = tmp_path / 'etc' / name
    (d / 'tls').mkdir(parents=True)
    (d / 'tls' / 'fullchain.pem').write_text('x')
    (d / 'legacy').mkdir()
    (d / 'migration.env').write_text('MIGRATION_DATABASE_URL=x\n')
    assert _run(block).returncode == 0
    assert sorted(p.name for p in d.iterdir()) == ['migration.env']
    (d / 'migration.env').unlink()
    assert _run(block).returncode == 0 and not d.exists()


# upgrade_check.py env: allowed .env changes after an update

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'scripts', 'ci'))
import upgrade_check  # noqa: E402

OLD_ENV = f'DATABASE_URL={OWNER_NATIVE}\nSECRET_KEY=s\n# comment\nDEBUG=false\n'
APP_NATIVE = 'postgresql://pastegate_app:' + 'b' * 48 + '@localhost:5432/pastegate'
KEK_LINE = f'DATA_KEK={"e" * 64}\n'
AFTER_NATIVE = f'DATABASE_URL={APP_NATIVE}\nSECRET_KEY=s\n# comment\nDEBUG=false\n' + KEK_LINE
MIG_NATIVE = f'# owner\nMIGRATION_DATABASE_URL={OWNER_NATIVE}\n'
OWNER_IN_CONTAINER = 'postgresql://pastegate_owner:' + 'd' * 48 + '@db:5432/pastegate'


def test_env_check_requires_the_data_kek():
    without = AFTER_NATIVE.replace(KEK_LINE, '')
    for after in (without, without + 'DATA_KEK=\n', without + 'DATA_KEK=xyz\n'):
        problems = upgrade_check.env_problems(after, native=True, migration=MIG_NATIVE)
        assert problems == ['DATA_KEK is missing or not 64 hex digits'], problems
    assert upgrade_check.env_problems(AFTER_NATIVE, native=True, migration=MIG_NATIVE) == []


def test_env_check_rejects_a_replaced_data_kek():
    before = AFTER_NATIVE
    after = AFTER_NATIVE.replace('e' * 64, 'f' * 64)
    problems = upgrade_check.env_problems(after, native=True, before=before, migration=MIG_NATIVE)
    assert problems == ['.env: DATA_KEK was changed by the update']


def test_env_check_accepts_the_update_changes():
    # from 0.2: the owner moved into migration.env, INTEGRATIONS_KEY and DATA_KEK added
    after = AFTER_NATIVE + f'INTEGRATIONS_KEY={"c" * 64}\n'
    assert upgrade_check.env_problems(after, native=True, before=OLD_ENV, migration=MIG_NATIVE) == []
    # from a block A/B state: MIGRATION_DATABASE_URL left .env
    dev = f'DATABASE_URL={APP_NATIVE}\nSECRET_KEY=s\n# comment\nDEBUG=false\nMIGRATION_DATABASE_URL={OWNER_NATIVE}\n'
    assert upgrade_check.env_problems(AFTER_NATIVE, native=True, before=dev, migration=MIG_NATIVE) == []
    # second update: nothing changes
    assert upgrade_check.env_problems(AFTER_NATIVE, native=True, before=AFTER_NATIVE, migration=MIG_NATIVE) == []
    # container: the owner is pastegate_owner, not the image superuser
    old = OLD_ENV.replace('localhost', 'db')
    after = AFTER_NATIVE.replace('localhost', 'db')
    mig = f'MIGRATION_DATABASE_URL={OWNER_IN_CONTAINER}\n'
    assert upgrade_check.env_problems(after, native=False, before=old, migration=mig) == []


@pytest.mark.parametrize(
    ('after', 'native', 'migration', 'problem'),
    [
        (OLD_ENV, True, MIG_NATIVE, 'not the login'),
        (AFTER_NATIVE + f'MIGRATION_DATABASE_URL={OWNER_NATIVE}\n', True, MIG_NATIVE, 'MIGRATION_DATABASE_URL in .env'),
        (
            AFTER_NATIVE.replace('localhost', 'db') + f'MIGRATION_DATABASE_URL={OWNER_CONTAINER}\n',
            False,
            None,
            'MIGRATION_DATABASE_URL in .env',
        ),
        (AFTER_NATIVE, True, '# empty\n', 'is not the owner pastegate'),
        (AFTER_NATIVE, False, MIG_NATIVE, 'is not the owner pastegate_owner'),  # the superuser login
        (AFTER_NATIVE.replace('SECRET_KEY=s', 'SECRET_KEY=t'), True, MIG_NATIVE, 'SECRET_KEY was changed'),
        (AFTER_NATIVE.replace('5432', '5433'), True, MIG_NATIVE, 'different databases'),
        (AFTER_NATIVE + 'DATA_KEK=x\n', True, MIG_NATIVE, 'DATA_KEK added, but not 64 hex digits'),
        (AFTER_NATIVE + 'OTHER=x\n', True, MIG_NATIVE, 'other lines'),
        (AFTER_NATIVE, True, MIG_NATIVE.replace('ownerpw', 'other'), 'not the owner login from before'),
    ],
)
def test_env_check_rejects_other_changes(after, native, migration, problem):
    problems = upgrade_check.env_problems(after, native=native, before=OLD_ENV, migration=migration)
    assert any(problem in p for p in problems), problems
    assert not any('ownerpw' in p or 'b' * 48 in p for p in problems)  # names, never values


def test_env_check_of_the_owner_file(tmp_path):
    f = tmp_path / 'migration.env'
    assert upgrade_check.migration_env_file_problems(str(f)) == [f'{f} is missing']
    f.write_text(MIG_NATIVE)
    f.chmod(0o644)
    problems = upgrade_check.migration_env_file_problems(str(f))
    assert any('is not root:root 600' in p for p in problems), problems
    if os.getuid() != 0:
        f.chmod(0o600)  # right mode, but not owned by root
        assert any('is not root:root 600' in p for p in upgrade_check.migration_env_file_problems(str(f)))
    link = tmp_path / 'link.env'
    link.symlink_to(f)
    assert any('not a regular file' in p for p in upgrade_check.migration_env_file_problems(str(link)))


@pytest.mark.parametrize('quote', ['"', "'", ''])
def test_read_migration_url_strips_quotes(tmp_path, quote):
    url = 'postgresql://pastegate:pw@localhost:5432/pastegate'
    assert _mig(tmp_path, 'write_migration_env "$URL"', URL=url).returncode == 0
    f = tmp_path / 'etc' / 'pastegate' / 'migration.env'
    f.write_text(f'MIGRATION_DATABASE_URL={quote}{url}{quote}\n')
    f.chmod(0o600)
    r = _mig(tmp_path, 'read_migration_url')
    assert r.returncode == 0, r.stderr
    assert r.stdout == url + '\n'


# ── Installation of the former name: move to the new names ────────

LAYOUT_FUNCTIONS = (
    'use_legacy_names',
    'use_new_names',
    'legacy_preflight',
    'layout_record',
    'layout_unmove',
    'layout_restore',
    'legacy_file_name',
    'migrate_legacy_layout',
    'undo_legacy_layout',
)

# Paths below $ROOT instead of /; user and unit tools only log to $CALLS.
LAYOUT_STUBS = r"""
legacy_dir_pairs() {
    printf '%s\n' "$ROOT/opt/pastegate $ROOT/opt/antipastar" "$ROOT/etc/pastegate $ROOT/etc/antipastar" \
        "$ROOT/var/log/pastegate ${BROKEN_TARGET:-$ROOT/var/log/antipastar}" \
        "$ROOT/var/backups/pastegate-update $ROOT/var/backups/antipastar-update"
}
legacy_files() { printf '%s\n' "$ROOT/etc/systemd/system/pastegate.service" "$ROOT/etc/cron.d/pastegate-backup"; }
systemctl() { echo "systemctl $*" >> "$CALLS"; }
usermod() { echo "usermod $*" >> "$CALLS"; }
groupmod() { echo "groupmod $*" >> "$CALLS"; }
pkill() { :; }
id() { [[ "${1:-}" == pastegate || ( "${1:-}" == antipastar && "${NEW_USER:-}" == yes ) ]]; }
getent() { [[ "${2:-}" == pastegate ]]; }
"""


def _layout(tmp_path, call: str, **env) -> subprocess.CompletedProcess:
    root = tmp_path / 'root'
    for d in ('opt/pastegate/backend', 'etc/pastegate/tls', 'var/log/pastegate', 'var/backups/pastegate-update'):
        (root / d).mkdir(parents=True, exist_ok=True)
    (root / 'opt/pastegate/backend/.env').write_text('SECRET_KEY=x\n')
    (root / 'etc/pastegate/tls/fullchain.pem').write_text('cert\n')
    (root / 'var/log/pastegate').mkdir(parents=True, exist_ok=True)
    for f in ('etc/systemd/system/pastegate.service', 'etc/cron.d/pastegate-backup'):
        (root / f).parent.mkdir(parents=True, exist_ok=True)
        (root / f).write_text(f'old {f}\n')
    # use_new_names sets absolute paths: the copies of the old files go below $ROOT too
    redirect = (
        'eval "orig_$(declare -f use_new_names)"\n'
        'use_new_names() { orig_use_new_names; CONF_DIR=$ROOT/etc/antipastar; }'
    )
    script = '\n'.join([HELPERS, LAYOUT_STUBS, *(_function(f) for f in LAYOUT_FUNCTIONS), redirect, call])
    defaults = {
        'ROOT': root,
        'CALLS': tmp_path / 'calls',
        'RUNTIME_EFF': 'native',
        'LEGACY_LAYOUT': 'yes',
        'PRE_UPDATE_DUMP': '/var/backups/pastegate-update/pre-update_2026-12-19_101500.sql.gz',
    }
    return _run(script, **{**defaults, **env})


def _calls_of(tmp_path) -> str:
    f = tmp_path / 'calls'
    return f.read_text() if f.exists() else ''


SHOW = 'echo "INSTALL_DIR=$INSTALL_DIR SERVICE=$SERVICE DUMP=$PRE_UPDATE_DUMP MIGRATING=$LAYOUT_MIGRATING"'


def test_legacy_layout_is_moved_with_symlinks_left_behind(tmp_path):
    r = _layout(tmp_path, f'use_legacy_names; migrate_legacy_layout; {SHOW}')
    assert r.returncode == 0, r.stderr
    root = tmp_path / 'root'
    for old, new in [
        ('opt/pastegate', 'opt/antipastar'),
        ('etc/pastegate', 'etc/antipastar'),
        ('var/log/pastegate', 'var/log/antipastar'),
        ('var/backups/pastegate-update', 'var/backups/antipastar-update'),
    ]:
        assert (root / new).is_dir() and not (root / new).is_symlink()
        assert (root / old).is_symlink() and os.readlink(root / old) == str(root / new)
    assert (root / 'opt/antipastar/backend/.env').read_text() == 'SECRET_KEY=x\n'
    assert (root / 'etc/pastegate/tls/fullchain.pem').read_text() == 'cert\n'  # nginx path still works
    # old unit and cron gone, copies kept for a rollback
    assert not (root / 'etc/systemd/system/pastegate.service').exists()
    assert not (root / 'etc/cron.d/pastegate-backup').exists()
    legacy = root / 'etc/antipastar/legacy'
    assert sorted(p.name for p in legacy.iterdir()) == ['pastegate-backup.cron', 'pastegate.service']
    assert _mode(legacy) == 0o700
    calls = _calls_of(tmp_path)
    assert 'usermod -l antipastar pastegate' in calls and 'groupmod -n antipastar pastegate' in calls
    assert 'systemctl disable --quiet pastegate' in calls
    assert (
        'INSTALL_DIR=/opt/antipastar SERVICE=antipastar '
        'DUMP=/var/backups/antipastar-update/pre-update_2026-12-19_101500.sql.gz MIGRATING=no'
    ) in r.stdout


def test_container_layout_move_leaves_users_and_units_alone(tmp_path):
    r = _layout(tmp_path, 'use_legacy_names; migrate_legacy_layout', RUNTIME_EFF='docker')
    assert r.returncode == 0, r.stderr
    assert (tmp_path / 'root/opt/antipastar/backend/.env').exists()
    assert _calls_of(tmp_path) == ''
    assert (tmp_path / 'root/etc/systemd/system/pastegate.service').exists()  # not touched in a container install


def test_legacy_layout_move_does_nothing_on_a_new_installation(tmp_path):
    r = _layout(tmp_path, f'use_new_names; migrate_legacy_layout; {SHOW}', LEGACY_LAYOUT='no')
    assert r.returncode == 0, r.stderr
    assert (tmp_path / 'root/opt/pastegate').is_dir() and not (tmp_path / 'root/opt/antipastar').exists()
    assert _calls_of(tmp_path) == ''


def test_failed_layout_move_is_undone(tmp_path):
    # the third directory cannot be moved: everything before it goes back
    trap = "trap 'rc=$?; [[ $LAYOUT_MIGRATING == yes ]] && undo_legacy_layout; " + SHOW + "; exit $rc' EXIT"
    r = _layout(
        tmp_path,
        f'use_legacy_names; {trap}; migrate_legacy_layout',
        BROKEN_TARGET=str(tmp_path / 'missing' / 'dir'),
    )
    assert r.returncode != 0 and 'Could not move' in r.stderr
    root = tmp_path / 'root'
    for old in ('opt/pastegate', 'etc/pastegate', 'var/log/pastegate', 'var/backups/pastegate-update'):
        assert (root / old).is_dir() and not (root / old).is_symlink()
    assert not (root / 'opt/antipastar').exists() and not (root / 'etc/antipastar').exists()
    assert (root / 'opt/pastegate/backend/.env').read_text() == 'SECRET_KEY=x\n'
    assert (root / 'etc/systemd/system/pastegate.service').read_text() == 'old etc/systemd/system/pastegate.service\n'
    assert (root / 'etc/cron.d/pastegate-backup').exists()
    calls = _calls_of(tmp_path).splitlines()
    # reverse order: group, then user, then the old unit enabled again
    assert calls[-4:] == [
        'groupmod -n pastegate antipastar',
        'usermod -l pastegate antipastar',
        'systemctl enable --quiet pastegate',
        'systemctl daemon-reload',
    ]
    assert 'INSTALL_DIR=/opt/pastegate SERVICE=pastegate DUMP=/var/backups/pastegate-update/' in r.stdout


def test_layout_undo_restores_saved_files(tmp_path):
    saved, target = tmp_path / 'saved', tmp_path / 'unit.service'
    saved.write_text('[Unit]\n')
    script = '\n'.join(
        [HELPERS, _function('layout_record'), _function('layout_restore'), _function('undo_legacy_layout')]
    )
    r = _run(
        script
        + f'\nuse_legacy_names() {{ :; }}; LAYOUT_MIGRATING=yes; layout_record layout_restore {saved} "{target}"'
        + '\nundo_legacy_layout',
        RUNTIME_EFF='docker',
    )
    assert r.returncode == 0, r.stderr
    assert target.read_text() == '[Unit]\n'


@pytest.mark.parametrize(
    ('setup', 'message'),
    [
        ('mkdir -p "$ROOT/opt/antipastar"', 'both exist'),
        ('NEW_USER=yes', "The user or group 'antipastar' exists already"),
    ],
)
def test_legacy_preflight_refuses_taken_names(tmp_path, setup, message):
    r = _layout(tmp_path, f'{setup}; legacy_preflight')
    assert r.returncode != 0 and message in r.stderr and 'Nothing was changed' in r.stderr
    assert (tmp_path / 'root/opt/pastegate').is_dir() and _calls_of(tmp_path) == ''


def test_legacy_preflight_passes_on_a_clean_host(tmp_path):
    r = _layout(tmp_path, 'legacy_preflight')
    assert r.returncode == 0, r.stderr


def test_layout_move_runs_after_the_backup_and_before_the_new_code():
    for fn in ('update_native', 'update_container'):
        body = _function(fn)
        assert body.index('pre_update_dump') < body.index('migrate_legacy_layout') < body.index('CODE_REPLACED=yes'), fn


def test_exit_handler_undoes_an_unfinished_layout_move():
    body = _function('on_update_exit')
    undo = body.index('[[ "$rc" != 0 && "$LAYOUT_MIGRATING" == yes ]] && undo_legacy_layout')
    assert undo < body.index('SERVICE_STOPPED_BY_UPDATE')


def test_legacy_installation_requires_update():
    block = _block('if legacy_layout_present; then', '\nfi\n')
    assert '[[ "$UPDATE" == yes ]]' in block
    assert block.index('legacy_preflight') < block.index('LEGACY_LAYOUT=yes')


def test_moved_installation_keeps_the_old_unit_name_as_alias():
    body = _function('write_service_unit')
    assert '[[ -L "/opt/$LEGACY_SLUG" ]] && alias="Alias=$LEGACY_SLUG.service"' in body
    assert 'WantedBy=multi-user.target\n$alias\n' in body


def test_compose_project_comes_from_the_compose_file(tmp_path):
    block = _block('if [[ -f "$INSTALL_DIR/compose.yml" ]]; then\n    COMPOSE_PROJECT=', 'DB_VOLUME=')
    inst = tmp_path / 'antipastar'
    inst.mkdir()
    script = block + '"${COMPOSE_PROJECT}_${COMPOSE_PROJECT}_db"\necho "$COMPOSE_PROJECT $DB_VOLUME"'
    # a compose.yml of 0.2 has no comment: the project is the directory name of then
    (inst / 'compose.yml').write_text('services: {}\n')
    r = _run(script, INSTALL_DIR=inst, COMPOSE_PROJECT='antipastar')
    assert r.stdout == 'antipastar antipastar_antipastar_db\n'
    (inst / 'compose.yml').write_text('# compose-project: pastegate\nservices: {}\n')
    r = _run(script, INSTALL_DIR=inst, COMPOSE_PROJECT='antipastar')
    assert r.stdout == 'pastegate pastegate_pastegate_db\n'
    assert '# compose-project: ${COMPOSE_PROJECT}\n' in _function('write_compose')
