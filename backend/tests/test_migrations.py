# Alembic chain against the real schema: a fresh database must reach head with
# `alembic upgrade head` alone, and the result must match the models exactly.
# Plus the three installation paths of app.cli migrate: fresh native install,
# update of an old native install (stamped), update of an old container (unstamped).

import uuid

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from fastapi.testclient import TestClient
from sqlalchemy import inspect, text
from sqlalchemy.exc import ProgrammingError

from alembic import command
from app.cli import main as cli
from app.core import migrations, tenancy
from app.core.config import get_settings
from app.core.database import Base, SessionLocal
from app.core.security import hash_password
from app.main import app
from app.models.models import OrgMember, RoleAssignment, User, UserRole
from tests.conftest import PASSWORD
from tests.dbschema import drop_schema, upgrade_head
from tests.dbschema import owner_engine as engine


def _schema_diff() -> list:
    with engine.connect() as conn:
        return compare_metadata(MigrationContext.configure(conn, opts={'compare_type': True}), Base.metadata)


def _drop_version_table() -> None:
    with engine.begin() as conn:
        conn.execute(text('DROP TABLE IF EXISTS alembic_version'))


# Tables that installations from before 0010 cannot have
_AFTER_0009 = ('setup_state', 'siem_integrations', 'siem_outbox')

# Tables and columns of 0.3 (0013–0017)
_TENANCY_TABLES = (
    'org_members',
    'organizations',
    'groups',
    'device_groups',
    'delegations',
    'role_assignments',
    'enrollment_tokens',
    'device_tokens',
    'org_keys',
    'org_settings',
    'security_log',
)
# Constraints of 0.2 that 0015 replaced (dropped together with org_id below)
_PRE_TENANCY_CONSTRAINTS = (
    ('devices', 'ADD UNIQUE (device_hash)'),
    ('domain_rules', 'ADD CONSTRAINT uq_domain_rules_pattern UNIQUE (pattern)'),
    ('paste_events', 'ADD FOREIGN KEY (device_id) REFERENCES devices (id)'),
    ('event_findings', 'ADD FOREIGN KEY (event_id) REFERENCES paste_events (id)'),
    ('viewer_device_assignments', 'ADD FOREIGN KEY (device_id) REFERENCES devices (id)'),
)


def _create_all_except(*names: str) -> None:
    """Schema as create_all() of an older version produced it (unstamped):
    today's models without the tenancy tables and columns of 0.3."""
    Base.metadata.create_all(bind=engine, tables=[t for t in Base.metadata.sorted_tables if t.name not in names])
    with engine.begin() as conn:
        for table in Base.metadata.sorted_tables:
            if table.name not in names + _TENANCY_TABLES and 'org_id' in table.c:
                conn.execute(text(f'ALTER TABLE {table.name} DROP COLUMN org_id CASCADE'))
        conn.execute(text(f'DROP TABLE {", ".join(_TENANCY_TABLES)} CASCADE'))
        for table, change in _PRE_TENANCY_CONSTRAINTS:
            conn.execute(text(f'ALTER TABLE {table} {change}'))


@pytest.fixture
def empty_db():
    """Drop the session schema (incl. enum types and alembic_version); restore it
    with `upgrade head` afterwards."""
    drop_schema()
    yield
    drop_schema()
    upgrade_head()


def test_upgrade_head_on_empty_database(empty_db):
    command.upgrade(migrations.alembic_config(), 'head')
    assert migrations.current_revision() == migrations.head_revision()
    assert _schema_diff() == []


def test_baseline_is_noop_on_unstamped_existing_schema(empty_db):
    """Unstamped installation with tables: 0001 must not touch them."""
    Base.metadata.create_all(bind=engine)
    command.upgrade(migrations.alembic_config(), '0001_baseline')
    assert migrations.current_revision() == '0001_baseline'
    assert _schema_diff() == []


# ── app.cli migrate: installation paths ──────────────────────────


def test_fresh_native_install(empty_db, capsys):
    assert cli(['migrate']) == 0
    assert migrations.current_revision() == migrations.head_revision()
    assert _schema_diff() == []
    assert 'stamped' not in capsys.readouterr().out


def test_fresh_install_grants_the_app_login(empty_db, capsys):
    """Fresh install: `migrate` as the owner (MIGRATION_DATABASE_URL), then the
    app runs as the login of DATABASE_URL. The grants come from 0016 itself,
    not from default privileges left by an earlier schema."""
    app_role = get_settings().app_role
    with engine.begin() as conn:
        conn.execute(text(f'ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM {app_role}'))
        conn.execute(text(f'ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON SEQUENCES FROM {app_role}'))
    assert cli(['migrate']) == 0
    capsys.readouterr()
    assert cli(['check-db']) == 0, capsys.readouterr().out
    with SessionLocal() as db:
        # As the setup wizard: a member of the default organisation with an admin assignment
        tenancy.set_session_org(db, tenancy.default_org_id(db))
        user = User(username='fresh-admin', email='f@example.com', password_hash=hash_password(PASSWORD))
        db.add(user)
        db.flush()
        db.add(OrgMember(user_id=user.id))
        db.flush()
        db.add(RoleAssignment(user_id=user.id, role=UserRole.admin, scope_type='org'))
        db.commit()
    with TestClient(app) as client:
        r = client.post('/api/v1/auth/login', json={'username': 'fresh-admin', 'password': PASSWORD})
        assert r.status_code == 200, r.text
        headers = {'Authorization': f'Bearer {r.json()["access_token"]}'}
        assert client.post('/api/v1/admin/api-keys', json={'name': 'k'}, headers=headers).status_code == 201
        assert client.get('/api/v1/admin/devices', headers=headers).status_code == 200


def test_same_login_for_app_and_migrations_gets_no_grants(empty_db, capsys, monkeypatch):
    """Development with one URL: 0016 grants nothing and says so."""
    app_role = get_settings().app_role
    with engine.begin() as conn:
        owner = conn.execute(text('SELECT current_user')).scalar()
        # Default privileges of the session schema would grant on their own
        conn.execute(text(f'ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM {app_role}'))
        conn.execute(text(f'ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON SEQUENCES FROM {app_role}'))
    monkeypatch.setattr(get_settings(), 'app_db_role', owner)
    assert cli(['migrate']) == 0
    assert 'no grants' in capsys.readouterr().err
    with engine.connect() as conn:
        granted = conn.execute(
            text('SELECT count(*) FROM information_schema.role_table_grants WHERE grantee = :r'),
            {'r': app_role},
        ).scalar()
    assert granted == 0


def test_update_old_native_install(empty_db):
    """Native alpha.3: create_all + 'stamp head' back then = 0009, no setup_state."""
    _create_all_except(*_AFTER_0009)
    command.stamp(migrations.alembic_config(), '0009_access_tokens')
    adopted, before, _ = migrations.migrate()
    assert adopted is None and before == '0009_access_tokens'
    assert migrations.current_revision() == migrations.head_revision()
    assert _schema_diff() == []


def test_update_old_container_without_revision(empty_db, capsys):
    """Container alpha.3: schema from create_all at startup, never stamped."""
    _create_all_except(*_AFTER_0009)
    assert cli(['migrate']) == 0
    assert 'stamped as 0009_access_tokens' in capsys.readouterr().out
    assert migrations.current_revision() == migrations.head_revision()
    assert _schema_diff() == []


def test_update_older_container_missing_columns(empty_db):
    """Container whose schema dates from before 0004 (no host column)."""
    command.upgrade(migrations.alembic_config(), '0003_event_indexes')
    _drop_version_table()
    adopted, _, _ = migrations.migrate()
    assert adopted == '0001_baseline'
    assert migrations.current_revision() == migrations.head_revision()
    assert _schema_diff() == []


def test_inconsistent_container_schema_fails_loudly(empty_db):
    """Later table present, earlier column missing: the upgrade must fail, not guess."""
    command.upgrade(migrations.alembic_config(), '0003_event_indexes')
    _drop_version_table()
    with engine.begin() as conn:
        conn.execute(text('CREATE TABLE access_tokens (id UUID PRIMARY KEY)'))
    with pytest.raises(ProgrammingError, match='access_tokens.*already exists'):
        migrations.migrate()


def test_siem_downgrade_and_upgrade_again(empty_db):
    cfg = migrations.alembic_config()
    command.upgrade(cfg, 'head')
    command.downgrade(cfg, '0011_event_client_id')
    tables = set(inspect(engine).get_table_names())
    assert 'siem_outbox' not in tables and 'siem_integrations' not in tables
    command.upgrade(cfg, 'head')
    assert _schema_diff() == []


def test_audit_actor_kind_for_existing_rows(empty_db):
    cfg = migrations.alembic_config()
    command.upgrade(cfg, '0011_event_client_id')
    with engine.begin() as conn:
        conn.execute(
            text("""INSERT INTO users (id, username, email, password_hash, role, is_active,
                                                totp_enabled, totp_failed_attempts, created_at)
                             VALUES ('00000000-0000-0000-0000-000000000001', 'u', 'u@x', 'h', 'admin',
                                     true, false, 0, now())""")
        )
        conn.execute(
            text("""INSERT INTO audit_log (id, ts, actor_id, action)
                             VALUES (gen_random_uuid(), now(), '00000000-0000-0000-0000-000000000001', 'login')""")
        )
    command.upgrade(cfg, 'head')
    with engine.begin() as conn:
        assert conn.execute(text('SELECT actor_kind FROM audit_log')).scalar_one() == 'user'
        conn.execute(
            text(
                'INSERT INTO audit_log (id, org_id, ts, actor_kind, action) '
                "SELECT gen_random_uuid(), id, now(), 'system', 'siem_key_rotated' FROM organizations"
            )
        )
    # Entries without a user cannot exist before 0012: the downgrade refuses
    # instead of deleting audit entries
    with pytest.raises(RuntimeError, match='Downgrade refused'):
        command.downgrade(cfg, '0011_event_client_id')
    # One transaction: the tenancy revisions undone on the way are rolled back too
    assert migrations.current_revision() == migrations.head_revision()
    with engine.begin() as conn:
        assert sorted(conn.execute(text('SELECT action FROM audit_log')).scalars()) == ['login', 'siem_key_rotated']
    assert _schema_diff() == []


def test_0011_and_0012_can_run_twice(empty_db):
    """Not in _NON_IDEMPOTENT, so they must survive a second run on an adopted schema
    (whose tables predate 0010, so the tenancy revisions never run twice there)."""
    cfg = migrations.alembic_config()
    command.upgrade(cfg, '0012_siem')
    command.stamp(cfg, '0010_setup_state')
    command.upgrade(cfg, '0012_siem')
    command.upgrade(cfg, 'head')
    assert _schema_diff() == []


# ── 0018_siem_names ───────────────────────────────────────────────


def _siem_doc(event_id: str, new: bool, test: bool = False) -> dict:
    """A document as 0.2 rendered it (new=False) or as it reads after 0018."""
    key, vendor = ('antipastar', 'Antipastar') if new else ('pastegate', 'Pastegate')
    product = {'device_hash': f'{key}-test' if test else 'a' * 64, 'severity': 'high', 'findings': []}
    doc = {
        '@timestamp': '2026-12-11T09:41:00Z',
        'schema_version': '1.0',
        'ecs': {'version': '8.11'},
        'event': {
            'id': event_id,
            'kind': 'alert',
            'module': key,
            'dataset': f'{key}.test' if test else f'{key}.paste',
            'action': 'blocked',
            'created': '2026-12-11T09:41:27.512000Z',
        },
        'observer': {'vendor': vendor, 'product': vendor, 'version': '0.2.0', 'hostname': 'siem.example.com'},
        key: product,
    }
    if test:
        doc['message'] = f'{vendor} test event (no real data)'
        doc['tags'] = [f'{key}-test']
        product['test'] = True
    return doc


# (name, kind, enabled, config before, config after 0018)
_SIEM_INTEGRATIONS = [
    ('file', 'file', True, {'filename': 'events.jsonl'}, {'filename': 'events.jsonl'}),
    ('syslog-default', 'syslog', False, {'app_name': 'pastegate'}, {'app_name': 'antipastar'}),
    ('syslog-own', 'syslog', False, {'app_name': 'wazuh-dlp'}, {'app_name': 'wazuh-dlp'}),
    (
        'sentinel-default',
        'sentinel',
        False,
        {'stream_name': 'Custom-PastegateEvents'},
        {'stream_name': 'Custom-AntipastarEvents'},
    ),
    ('sentinel-own', 'sentinel', False, {'stream_name': 'Custom-DlpEvents'}, {'stream_name': 'Custom-DlpEvents'}),
]
_SIEM_EVENTS = [('pending', False), ('pending', True), ('delivered', False), ('dead', False)]


def _siem_state() -> tuple[dict, list]:
    with engine.connect() as conn:
        configs = dict(conn.execute(text('SELECT name, config FROM siem_integrations')).all())
        payloads = list(conn.execute(text('SELECT payload FROM siem_outbox ORDER BY id')).scalars())
    return configs, payloads


def test_siem_names_renamed_in_queued_documents_and_configs(empty_db, monkeypatch, tmp_path):
    import json
    import random

    from app.siem import transports  # noqa: F401  (registers the transports)
    from app.siem.worker import Worker

    cfg = migrations.alembic_config()
    command.upgrade(cfg, '0017_auth')
    ids = {}
    with engine.begin() as conn:
        org = conn.execute(text('SELECT id FROM organizations')).scalar_one()
        for name, kind, enabled, config, _after in _SIEM_INTEGRATIONS:
            ids[name] = conn.execute(
                text(
                    'INSERT INTO siem_integrations (id, org_id, name, kind, enabled, config, actions, '
                    'created_at, updated_at) VALUES (gen_random_uuid(), :org, :name, :kind, :enabled, '
                    'CAST(:config AS jsonb), \'["blocked"]\', now(), now()) RETURNING id'
                ),
                {'org': org, 'name': name, 'kind': kind, 'enabled': enabled, 'config': json.dumps(config)},
            ).scalar_one()
        for n, (status, test) in enumerate(_SIEM_EVENTS):
            conn.execute(
                text(
                    'INSERT INTO siem_outbox (org_id, integration_id, event_id, payload, status) '
                    'VALUES (:org, :integration, :event, CAST(:payload AS jsonb), :status)'
                ),
                {
                    'org': org,
                    'integration': ids['file'],
                    'event': str(uuid.UUID(int=n)),
                    'payload': json.dumps(_siem_doc(str(uuid.UUID(int=n)), new=False, test=test)),
                    'status': status,
                },
            )
    old = (
        {n: before for n, _k, _e, before, _a in _SIEM_INTEGRATIONS},
        [_siem_doc(str(uuid.UUID(int=n)), new=False, test=t) for n, (_s, t) in enumerate(_SIEM_EVENTS)],
    )
    new = (
        {n: after for n, _k, _e, _b, after in _SIEM_INTEGRATIONS},
        [_siem_doc(str(uuid.UUID(int=n)), new=True, test=t) for n, (_s, t) in enumerate(_SIEM_EVENTS)],
    )
    assert _siem_state() == old

    command.upgrade(cfg, 'head')
    assert _siem_state() == new
    # Idempotent: running it again on renamed data changes nothing
    command.stamp(cfg, '0017_auth')
    command.upgrade(cfg, 'head')
    assert _siem_state() == new
    # Downgrade restores the former names, the upgrade renames them again
    command.downgrade(cfg, '0017_auth')
    assert _siem_state() == old
    command.upgrade(cfg, 'head')
    assert _siem_state() == new
    assert _schema_diff() == []

    # A row queued under 0.2 is delivered with the new names
    monkeypatch.setattr(get_settings(), 'siem_file_dir', str(tmp_path))
    worker = Worker(rng=random.Random(1))
    try:
        assert worker.run_once() == 2
    finally:
        worker.close()
    lines = [json.loads(line) for line in (tmp_path / 'events.jsonl').read_text().splitlines()]
    assert lines == [new[1][0], new[1][1]]
    assert all('pastegate' not in json.dumps(line).lower() for line in lines)


def test_second_migrate_is_noop(empty_db):
    migrations.migrate()
    adopted, before, _ = migrations.migrate()
    assert adopted is None and before == migrations.head_revision()


# ── App start ─────────────────────────────────────────────────────


def test_app_start_does_not_create_tables(empty_db):
    # It refuses to start on a schema that is not at head
    with pytest.raises(RuntimeError, match='schema is not at head'), TestClient(app):
        pass
    assert set(inspect(engine).get_table_names()) - {'alembic_version'} == set()


# ── Owner login on stdin (installer) ──────────────────────────────


def test_migrate_with_url_on_stdin(empty_db):
    """`app.cli migrate --url-stdin` as the installer runs it: no owner login in the
    environment, DATABASE_URL is the app login (it cannot create tables), the owner
    URL is the first line of stdin."""
    import os
    import subprocess
    import sys

    # empty, not unset: an empty value also overrides a MIGRATION_DATABASE_URL in .env
    env = {**os.environ, 'MIGRATION_DATABASE_URL': ''}
    env['DATABASE_URL'] = os.environ['DATABASE_URL']  # app login, set by conftest
    owner = os.environ['MIGRATION_DATABASE_URL']
    r = subprocess.run(
        [sys.executable, '-m', 'app.cli', 'migrate', '--url-stdin'],
        input=owner + '\n',
        capture_output=True,
        text=True,
        env=env,
        cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    )
    assert r.returncode == 0, r.stdout + r.stderr
    assert f'-> {migrations.head_revision()}' in r.stdout
    assert migrations.current_revision() == migrations.head_revision()


def test_migrate_url_on_stdin_stays_out_of_the_environment(monkeypatch):
    import io
    import os

    monkeypatch.delenv('MIGRATION_DATABASE_URL', raising=False)
    monkeypatch.setattr('sys.stdin', io.StringIO('postgresql://own:s3cr3t@db:5432/pastegate\n'))
    monkeypatch.setattr(migrations, 'migrate', lambda: (None, migrations.head_revision(), []))
    monkeypatch.setattr(migrations, '_url', None)
    monkeypatch.setattr(migrations, '_engine', None)
    assert cli(['migrate', '--url-stdin']) == 0
    assert migrations.migration_url() == 'postgresql+psycopg2://own:s3cr3t@db:5432/pastegate'
    assert not any('s3cr3t' in v for v in os.environ.values())


def test_migrate_url_stdin_needs_a_line(monkeypatch, capsys):
    import io

    monkeypatch.setattr('sys.stdin', io.StringIO(''))
    monkeypatch.setattr(migrations, 'migrate', lambda: pytest.fail('must not migrate'))
    assert cli(['migrate', '--url-stdin']) == 2
    assert 'No owner login on stdin' in capsys.readouterr().err
