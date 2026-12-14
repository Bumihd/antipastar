# Installer functions, run in bash against temporary directories.
#
# install.sh executes its main flow at top level, so single functions (plus the
# helpers and arrays they use) are cut out of the script and run on their own.
# chown/chgrp/id are stubbed: the tests do not run as root.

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
ID_NATIVE = 'id() { [[ "${1:-}" == "-gn" ]] && echo pastegate; return 0; }'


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
        + _function('write_env')
        + '\n'
        + _function('write_compose')
        + '\n'
        + 'FWD_ALLOW_IPS="$CONTAINER_GATEWAY" write_env db 5432\nwrite_compose'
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
        body.index('systemctl stop pastegate')
        < body.index('pkill -KILL -u pastegate')
        < body.index('install_app_files')
    )


def test_alembic_runs_in_own_session_without_terminal():
    body = _function('run_alembic')
    assert 'setsid -w runuser -u pastegate --' in body
    assert body.count('</dev/null') == 2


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
        < body.index('systemctl stop pastegate')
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
    assert update.index('dashboard_prebuilt || node_ok || error') < update.index('systemctl stop pastegate')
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
    assert 'COPY backend/ ./' in text and text.rstrip().endswith('--workers 2"]')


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
    assert body.index('node_ok ||') < body.index('systemctl stop pastegate')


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
        HELPERS + _function('write_env') + '\nwrite_env localhost 5432',
        INSTALL_DIR=inst,
        DB_PASS='pw',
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


# ── SIEM B4: file destination ─────────────────────────────────────


def test_service_unit_provides_the_log_directory():
    body = _function('write_service_unit')
    assert 'LogsDirectory=pastegate\n' in body and 'LogsDirectoryMode=0750\n' in body
    assert 'ReadWritePaths' not in body


def test_logrotate_template():
    body = _function('write_logrotate')
    assert '/var/log/pastegate/*.jsonl {' in body
    assert 'copytruncate' not in body  # the worker follows the inode
    assert 'create 0640 pastegate pastegate' in body
    assert 'su pastegate pastegate' in body


@pytest.mark.parametrize('fn', ['install_native', 'update_native'])
def test_logrotate_is_written_with_the_unit(fn):
    body = _function(fn)
    assert body.index('write_service_unit') < body.index('write_logrotate')


def test_uninstall_keeps_siem_files_unless_purge():
    text = open(os.path.join(os.path.dirname(INSTALL_SH), 'uninstall.sh'), encoding='utf-8').read()
    purge = text.index('if [[ "$PURGE" == "yes" ]]; then\n    header "PURGE')
    assert text.index('rm -f /etc/logrotate.d/pastegate') < purge
    assert text.index('rm -rf "$SIEM_LOG_DIR"') > purge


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
    assert '      - ${SIEM_LOG_DIR}:/var/log/pastegate:Z\n' in _function('write_compose')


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
    starts = [line for line in src.splitlines() if re.search(r'\$COMPOSE -f compose\.yml (up|build)', line)]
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
            f'if [[ "$1 $2" == "volume inspect" ]]; then [[ {has} == yes && "$3" == opt_pastegate_db ]]; exit; fi\n'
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
    return _run(script, INSTALL_DIR=inst, RUNTIME=runtime, **_fake_runtimes(tmp_path, with_volume))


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
    r = _run(script, INSTALL_DIR=tmp_path / 'opt', **_fake_runtimes(tmp_path, {have}))
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == expected
