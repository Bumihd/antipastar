# Tenancy data model (0013–0015): catalog rules for tenant and global tables,
# composite foreign keys, the organisation context of inserts, and the
# migration paths (no rewrite, idempotent data step, downgrade rules, upgrade
# of a 0.1.1 database).

import uuid

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from alembic import command
from app.core import migrations, tenancy
from app.core.database import Base
from app.models.models import Device
from tests import seed_02
from tests.conftest import org_session
from tests.dbschema import drop_schema, upgrade_head
from tests.dbschema import owner_engine as engine

ORG_CONTEXT_DEFAULT = "(NULLIF(current_setting('app.org_id'::text, true), ''::text))::uuid"

# Tables without org_id, on purpose. A new table must either get org_id (and
# show up in the checks below) or be added here deliberately.
GLOBAL_TABLES = {
    'users',
    'revoked_tokens',
    'rate_limit_hits',
    'setup_state',
    'app_settings',
    'security_log',
    'alembic_version',
}
# The tenant itself, and delegations, which belong to two organisations
ORG_TABLES = {'organizations', 'delegations'}

TENANT_TABLES = {
    'api_keys',
    'access_tokens',
    'devices',
    'paste_events',
    'event_findings',
    'audit_log',
    'domain_rules',
    'viewer_device_assignments',
    'custom_rules',
    'siem_integrations',
    'siem_outbox',
    'groups',
    'device_groups',
    'role_assignments',
    'enrollment_tokens',
    'device_tokens',
    'org_keys',
    'org_settings',
    'org_members',
}

# (table, columns, parent, parent columns, on delete)
COMPOSITE_FKS = {
    ('paste_events', ('org_id', 'device_id'), 'devices', ('org_id', 'id'), 'a'),
    ('event_findings', ('org_id', 'event_id'), 'paste_events', ('org_id', 'id'), 'a'),
    ('viewer_device_assignments', ('org_id', 'device_id'), 'devices', ('org_id', 'id'), 'a'),
    ('siem_outbox', ('org_id', 'integration_id'), 'siem_integrations', ('org_id', 'id'), 'c'),
    ('device_groups', ('org_id', 'device_id'), 'devices', ('org_id', 'id'), 'c'),
    ('device_groups', ('org_id', 'group_id'), 'groups', ('org_id', 'id'), 'c'),
    ('device_tokens', ('org_id', 'device_id'), 'devices', ('org_id', 'id'), 'c'),
    ('role_assignments', ('org_id', 'user_id'), 'org_members', ('org_id', 'user_id'), 'c'),
}
# Tenant → tenant foreign keys without org_id, each with its reason
SINGLE_COLUMN_EXCEPTIONS = {
    # Composite ON DELETE SET NULL would also null org_id (PostgreSQL 14)
    ('api_keys', ('parent_id',), 'api_keys'),
}

_FKS_SQL = """
    SELECT c.conrelid::regclass::text AS tbl,
           ARRAY(SELECT a.attname::text FROM unnest(c.conkey) WITH ORDINALITY k(n, i)
                 JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.n ORDER BY k.i) AS cols,
           c.confrelid::regclass::text AS parent,
           ARRAY(SELECT a.attname::text FROM unnest(c.confkey) WITH ORDINALITY k(n, i)
                 JOIN pg_attribute a ON a.attrelid = c.confrelid AND a.attnum = k.n ORDER BY k.i) AS parent_cols,
           c.confdeltype AS ondelete
      FROM pg_constraint c
     WHERE c.contype = 'f' AND c.connamespace = 'public'::regnamespace
"""


def _foreign_keys() -> list[tuple]:
    with engine.connect() as conn:
        return [
            (r.tbl, tuple(r.cols), r.parent, tuple(r.parent_cols), r.ondelete) for r in conn.execute(text(_FKS_SQL))
        ]


def _schema_diff() -> list:
    with engine.connect() as conn:
        return compare_metadata(MigrationContext.configure(conn, opts={'compare_type': True}), Base.metadata)


def _default_org() -> uuid.UUID:
    with engine.connect() as conn:
        return conn.execute(text('SELECT id FROM organizations WHERE is_default')).scalar_one()


def _add_org(conn, slug: str = 'second') -> uuid.UUID:
    return conn.execute(
        text(
            'INSERT INTO organizations (id, name, slug, reporting_level) '
            "VALUES (gen_random_uuid(), :slug, :slug, 'device') RETURNING id"
        ),
        {'slug': slug},
    ).scalar_one()


def _insert_device(conn, device_hash: str, org: uuid.UUID | None = None) -> tuple[uuid.UUID, uuid.UUID]:
    """Raw insert; without org the column default (context) decides. Returns (id, org_id)."""
    cols, values = ('org_id, ', ':org, ') if org else ('', '')
    row = conn.execute(
        text(
            f'INSERT INTO devices (id, {cols}device_hash, first_seen, last_seen, event_count) '
            f'VALUES (gen_random_uuid(), {values}:hash, now(), now(), 0) RETURNING id, org_id'
        ),
        {'hash': device_hash, 'org': org},
    ).one()
    return row.id, row.org_id


# ── Catalog ───────────────────────────────────────────────────────


def test_every_table_is_tenant_or_explicitly_global():
    with engine.connect() as conn:
        tables = set(conn.execute(text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")).scalars().all())
        with_org = set(
            conn.execute(
                text(
                    'SELECT table_name FROM information_schema.columns '
                    "WHERE table_schema = 'public' AND column_name = 'org_id'"
                )
            )
            .scalars()
            .all()
        )
    assert with_org == TENANT_TABLES
    assert tables - with_org - ORG_TABLES == GLOBAL_TABLES


def test_tenant_org_id_is_not_null_with_context_default_and_fk():
    with engine.connect() as conn:
        cols = conn.execute(
            text(
                'SELECT table_name, is_nullable, column_default FROM information_schema.columns '
                "WHERE table_schema = 'public' AND column_name = 'org_id'"
            )
        ).all()
    assert {t for t, *_ in cols} == TENANT_TABLES
    for table, nullable, default in cols:
        assert nullable == 'NO', table
        assert default == ORG_CONTEXT_DEFAULT, table
    org_fks = {t for t, c, parent, pc, _ in _foreign_keys() if c == ('org_id',) and parent == 'organizations'}
    assert org_fks == TENANT_TABLES


def test_composite_foreign_keys_between_tenant_tables():
    fks = _foreign_keys()
    assert COMPOSITE_FKS <= set(fks)
    for table, cols, parent, _, _ in fks:
        if table in TENANT_TABLES and parent in TENANT_TABLES:
            assert 'org_id' in cols or (table, cols, parent) in SINGLE_COLUMN_EXCEPTIONS, (table, cols, parent)


def test_uniques_per_organisation():
    with engine.connect() as conn:
        uniques = set(
            conn.execute(
                text(
                    "SELECT conrelid::regclass::text || ':' || pg_get_constraintdef(oid) FROM pg_constraint "
                    "WHERE contype = 'u' AND connamespace = 'public'::regnamespace"
                )
            )
            .scalars()
            .all()
        )
    assert {
        'devices:UNIQUE (org_id, device_hash)',
        'domain_rules:UNIQUE (org_id, pattern)',
        'siem_integrations:UNIQUE (org_id, name)',
        # looked up before the organisation is known
        'api_keys:UNIQUE (key_hash)',
        'access_tokens:UNIQUE (token_hash)',
    } <= uniques
    assert not {'devices:UNIQUE (device_hash)', 'domain_rules:UNIQUE (pattern)', 'siem_integrations:UNIQUE (name)'} & (
        uniques
    )


# ── Composite keys and context ────────────────────────────────────


def test_event_cannot_point_to_a_device_of_another_org():
    insert_event = text(
        'INSERT INTO paste_events (id, org_id, device_id, ts, received_at, url_hash, action) '
        "VALUES (gen_random_uuid(), :org, :device, now(), now(), 'h', 'blocked')"
    )
    with engine.begin() as conn:
        other = _add_org(conn)
        device_id, own = _insert_device(conn, 'a', _default_org())
        conn.execute(insert_event, {'org': own, 'device': device_id})
    with pytest.raises(IntegrityError, match='fk_paste_events_device'), engine.begin() as conn:
        conn.execute(insert_event, {'org': other, 'device': device_id})


def test_same_device_hash_in_two_orgs():
    with engine.begin() as conn:
        other = _add_org(conn)
        _insert_device(conn, 'same', _default_org())
        _insert_device(conn, 'same', other)
    with pytest.raises(IntegrityError, match='uq_devices_org_hash'), engine.begin() as conn:
        _insert_device(conn, 'same', _default_org())


def test_insert_without_context_fails():
    with pytest.raises(IntegrityError, match='null value in column "org_id"'), engine.begin() as conn:
        conn.execute(text("SELECT set_config('app.org_id', '', true)"))
        _insert_device(conn, 'x')


def test_insert_takes_the_org_of_the_context():
    with engine.begin() as conn:
        other = _add_org(conn)
    with engine.begin() as conn:
        conn.execute(text("SELECT set_config('app.org_id', :org, true)"), {'org': str(other)})
        assert _insert_device(conn, 'x')[1] == other


def test_context_survives_commits_in_a_session():
    """The code commits in the middle of requests: every new transaction gets the context again."""
    with engine.begin() as conn:
        other = _add_org(conn)
    with org_session(other) as db:
        first = Device(device_hash='first')
        db.add(first)
        db.commit()
        second = Device(device_hash='second')
        db.add(second)
        db.commit()
        assert db.connection().execute(text("SELECT current_setting('app.org_id', true)")).scalar() == str(other)
        assert (first.org_id, second.org_id) == (other, other)


def test_setting_does_not_stay_on_the_pooled_connection():
    """Transaction-local: the next user of the same physical connection starts without it.
    Read through the raw DBAPI connection, so no begin hook sets the value again."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from app.core.config import get_settings

    with engine.begin() as conn:
        other = _add_org(conn)
    one = create_engine(get_settings().database_url, pool_size=1, max_overflow=0)
    maker = sessionmaker(bind=one)
    tenancy.install(maker)
    try:
        with maker() as db:
            tenancy.set_session_org(db, other)
            pid = db.connection().execute(text('SELECT pg_backend_pid()')).scalar()
            assert db.connection().execute(text("SELECT current_setting('app.org_id', true)")).scalar() == str(other)
            db.commit()
        raw = one.raw_connection()
        try:
            cur = raw.cursor()
            cur.execute("SELECT pg_backend_pid(), current_setting('app.org_id', true)")
            raw_pid, value = cur.fetchone()
            raw.rollback()
        finally:
            raw.close()
        assert raw_pid == pid
        assert value in (None, '')
    finally:
        one.dispose()


def test_orm_child_rows_take_the_org_of_the_context(db):
    """Device and event created in one flush: the composite key must hold."""
    from datetime import UTC, datetime

    from app.models.models import EventAction, EventFinding, PasteEvent, Severity

    device = Device(device_hash='orm')
    event = PasteEvent(ts=datetime.now(UTC), url_hash='h', action=EventAction.blocked)
    event.findings.append(EventFinding(rule_id='aws_access_key', severity=Severity.critical))
    device.events.append(event)
    db.add(device)
    db.commit()
    org = _default_org()
    assert (device.org_id, event.org_id, event.findings[0].org_id) == (org, org, org)


# ── Migration paths ───────────────────────────────────────────────


@pytest.fixture
def empty_db():
    drop_schema()
    yield migrations.alembic_config()
    drop_schema()
    upgrade_head()


def _upgrade(cfg, revision: str) -> None:
    command.upgrade(cfg, revision)
    tenancy.reset_default_org_cache()


def _catalog() -> tuple:
    """Columns, constraints and indexes of schema public, for exact comparisons."""
    with engine.connect() as conn:
        cols = conn.execute(
            text(
                'SELECT table_name, column_name, data_type, is_nullable, column_default '
                "FROM information_schema.columns WHERE table_schema = 'public'"
            )
        ).all()
        cons = conn.execute(
            text(
                'SELECT conrelid::regclass::text, conname, pg_get_constraintdef(oid) FROM pg_constraint '
                "WHERE connamespace = 'public'::regnamespace"
            )
        ).all()
        idx = conn.execute(text("SELECT indexname, indexdef FROM pg_indexes WHERE schemaname = 'public'")).all()
    return sorted(map(tuple, cols)), sorted(map(tuple, cons)), sorted(map(tuple, idx))


def _relfilenodes(conn, *tables: str) -> dict:
    return {
        t: conn.execute(text('SELECT relfilenode FROM pg_class WHERE oid = CAST(:t AS regclass)'), {'t': t}).scalar()
        for t in tables
    }


def test_0013_does_not_rewrite_tables(empty_db):
    _upgrade(empty_db, seed_02.REVISION)
    with engine.begin() as conn:
        seed_02.seed(conn)
        before = _relfilenodes(conn, 'paste_events', 'devices', 'event_findings')
    _upgrade(empty_db, '0013_tenancy_tables')
    with engine.connect() as conn:
        assert _relfilenodes(conn, 'paste_events', 'devices', 'event_findings') == before
        assert conn.execute(text('SELECT count(DISTINCT org_id) FROM paste_events')).scalar() == 1
    _upgrade(empty_db, 'head')
    with engine.connect() as conn:
        assert _relfilenodes(conn, 'paste_events', 'devices', 'event_findings') == before


def test_fresh_install_gets_device_level(empty_db):
    _upgrade(empty_db, 'head')
    with engine.connect() as conn:
        orgs = conn.execute(text('SELECT slug, reporting_level, is_default FROM organizations')).all()
    assert [tuple(o) for o in orgs] == [('default', 'device', True)]


def test_0014_runs_twice_without_change(empty_db):
    _upgrade(empty_db, seed_02.REVISION)
    with engine.begin() as conn:
        seed_02.seed(conn)
    _upgrade(empty_db, '0014_tenancy_data')

    def snapshot():
        with engine.connect() as conn:
            return (
                sorted(
                    map(
                        tuple,
                        conn.execute(
                            text(
                                'SELECT id, user_id, org_id, role::text, scope_type, scope_id, granted_by, granted_at '
                                'FROM role_assignments'
                            )
                        ),
                    )
                ),
                conn.execute(text('SELECT * FROM org_settings')).all(),
            )

    first = snapshot()
    assert len(first[0]) == len(seed_02.USERS) - 2 + sum(map(len, seed_02.VIEWER_DEVICES.values()))
    command.stamp(empty_db, '0013_tenancy_tables')
    _upgrade(empty_db, '0014_tenancy_data')
    assert snapshot() == first
    _upgrade(empty_db, 'head')
    assert _schema_diff() == []


def test_downgrade_to_02_keeps_data_and_upgrades_again(empty_db):
    _upgrade(empty_db, seed_02.REVISION)
    with engine.begin() as conn:
        manifest = seed_02.seed(conn)
    catalog_02 = _catalog()
    _upgrade(empty_db, 'head')
    command.downgrade(empty_db, seed_02.REVISION)
    tenancy.reset_default_org_cache()
    assert migrations.current_revision() == seed_02.REVISION
    assert _catalog() == catalog_02
    with engine.connect() as conn:
        assert seed_02.counts(conn) == manifest['counts']
    _upgrade(empty_db, 'head')
    assert _schema_diff() == []
    with engine.connect() as conn:
        assert seed_02.counts(conn) == manifest['counts']
        assert conn.execute(text('SELECT count(DISTINCT org_id) FROM paste_events')).scalar() == 1
        assert conn.execute(text("SELECT count(*) FROM role_assignments WHERE scope_type = 'device'")).scalar() == 3


@pytest.mark.parametrize(
    ('stamp', 'target'),
    [
        ('head', '0014_tenancy_data'),
        ('0014_tenancy_data', '0013_tenancy_tables'),
        ('0013_tenancy_tables', '0012_siem'),
    ],
)
def test_downgrade_refused_with_two_orgs(empty_db, stamp, target):
    _upgrade(empty_db, 'head')
    with engine.begin() as conn:
        _add_org(conn)
    # The refusal comes first, so each revision can be checked on the full schema
    command.stamp(empty_db, stamp)
    catalog = _catalog()
    with pytest.raises(RuntimeError, match='Downgrade refused'):
        command.downgrade(empty_db, target)
    assert migrations.current_revision() == (migrations.head_revision() if stamp == 'head' else stamp)
    assert _catalog() == catalog


def test_upgrade_from_011_database(empty_db):
    """Reduced 0.1.1 data set (revision 0010_setup_state) up to head."""
    _upgrade(empty_db, '0010_setup_state')
    admin, viewer, device, event, key = (uuid.uuid4() for _ in range(5))
    with engine.begin() as conn:
        conn.execute(
            text(
                'INSERT INTO users (id, username, email, password_hash, role, is_active, totp_enabled, '
                'totp_failed_attempts, created_at) VALUES '
                "(:admin, 'a', 'a@x', 'h', 'admin', true, false, 0, now() - interval '1 year'), "
                "(:viewer, 'v', 'v@x', 'h', 'viewer', false, false, 0, now())"
            ),
            {'admin': admin, 'viewer': viewer},
        )
        conn.execute(
            text(
                'INSERT INTO devices (id, device_hash, identity_enc, first_seen, last_seen, event_count) '
                "VALUES (:d, 'hash', 'blob', now(), now(), 1)"
            ),
            {'d': device},
        )
        conn.execute(
            text(
                'INSERT INTO paste_events (id, device_id, ts, received_at, url_hash, action) '
                "VALUES (:e, :d, now(), now(), 'u', 'blocked')"
            ),
            {'e': event, 'd': device},
        )
        conn.execute(
            text(
                'INSERT INTO event_findings (id, event_id, rule_id, severity) '
                "VALUES (gen_random_uuid(), :e, 'r', 'low')"
            ),
            {'e': event},
        )
        conn.execute(
            text(
                'INSERT INTO api_keys (id, user_id, name, key_hash, is_active, created_at) '
                "VALUES (:k, :a, 'k', 'kh', true, now())"
            ),
            {'k': key, 'a': admin},
        )
        conn.execute(
            text(
                'INSERT INTO viewer_device_assignments (id, user_id, device_id, assigned_at) '
                'VALUES (gen_random_uuid(), :v, :d, now())'
            ),
            {'v': viewer, 'd': device},
        )
        conn.execute(
            text("INSERT INTO audit_log (id, ts, actor_id, action) VALUES (gen_random_uuid(), now(), :a, 'login')"),
            {'a': admin},
        )
    adopted, before, _ = migrations.migrate()
    tenancy.reset_default_org_cache()
    assert (adopted, before) == (None, '0010_setup_state')
    assert _schema_diff() == []
    org = _default_org()
    with engine.connect() as conn:
        assert conn.execute(text('SELECT reporting_level FROM organizations')).scalar_one() == 'identity'
        for table in (
            'devices',
            'paste_events',
            'event_findings',
            'api_keys',
            'viewer_device_assignments',
            'audit_log',
        ):
            assert conn.execute(text(f'SELECT array_agg(DISTINCT org_id) FROM {table}')).scalar_one() == [org], table
        assignments = conn.execute(
            text('SELECT user_id, role::text, scope_type, scope_id FROM role_assignments ORDER BY scope_type')
        ).all()
    # The inactive viewer keeps its device assignment
    assert [tuple(a) for a in assignments] == [(viewer, 'viewer', 'device', device), (admin, 'admin', 'org', None)]
