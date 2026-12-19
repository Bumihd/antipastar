# Catalog of the database layer (0016_rls): row-level security on every
# tenant table, the SECURITY DEFINER id lookups, the rights of the app login,
# and the database check of the app (check-db, startup).

import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app import main
from app.cli import main as cli
from app.core import dbcheck, tenancy
from app.core.config import get_settings
from app.core.database import engine
from tests.dbschema import owner_engine
from tests.tenancy.conftest import MEMBER_RLS_TABLES, RLS_TABLES

# Tables without org_id and without RLS, on purpose. A new table must either
# get org_id (and with it RLS) or be added here deliberately.
GLOBAL_TABLES = {
    'revoked_tokens',
    'rate_limit_hits',
    'setup_state',
    'app_settings',
    'security_log',
    'alembic_version',
}
CTX = "(NULLIF(current_setting('app.org_id'::text, true), ''::text))::uuid"

# name → result type; nothing but ids (and the schema revision for the startup check)
DEFINER_FUNCTIONS = {
    'tenancy_default_org_id': 'uuid',
    'tenancy_active_org_ids': 'SETOF uuid',
    'tenancy_api_key_org': 'TABLE(id uuid, org_id uuid)',
    'tenancy_access_token_org': 'TABLE(id uuid, org_id uuid)',
    'schema_revision': 'text',
    'tenancy_user_by_name': 'uuid',
    'tenancy_user_by_email': 'uuid',
    'tenancy_user_org_ids': 'SETOF uuid',
    'tenancy_user_all_org_ids': 'SETOF uuid',
    'tenancy_all_org_ids': 'SETOF uuid',
    'tenancy_user_member_elsewhere': 'boolean',
}
# users: global, rows visible to members of the context's organisation only
MEMBER = f'(EXISTS ( SELECT 1\n   FROM org_members m\n  WHERE ((m.user_id = users.id) AND (m.org_id = {CTX}))))'
# The account itself (app.user_id), or an account of no other organisation
SELF = "(id = (NULLIF(current_setting('app.user_id'::text, true), ''::text))::uuid)"
ONLY_HERE = '(NOT tenancy_user_member_elsewhere(id))'
MEMBER_UPDATE = f'({MEMBER} AND ({SELF} OR {ONLY_HERE}))'
MEMBER_DELETE = f'({MEMBER} AND {ONLY_HERE})'


def _owner() -> str:
    with owner_engine.connect() as conn:
        return conn.execute(text('SELECT current_user')).scalar()


def _app() -> str:
    return get_settings().app_role


def _rows(sql: str, **params) -> list:
    with owner_engine.connect() as conn:
        return conn.execute(text(sql), params).all()


def test_every_org_table_has_forced_rls_and_others_are_allowlisted():
    tables = {r[0] for r in _rows("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")}
    with_org = {
        r[0]
        for r in _rows(
            "SELECT table_name FROM information_schema.columns WHERE table_schema = 'public' AND column_name = 'org_id'"
        )
    }
    assert with_org == tenancy.tenant_tables()
    assert tables - set(RLS_TABLES) - set(MEMBER_RLS_TABLES) == GLOBAL_TABLES
    rls = {
        r.relname: (r.relrowsecurity, r.relforcerowsecurity)
        for r in _rows(
            'SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class '
            "WHERE relnamespace = 'public'::regnamespace AND relkind = 'r'"
        )
    }
    for table in RLS_TABLES + MEMBER_RLS_TABLES:
        assert rls[table] == (True, True), table
    for table in GLOBAL_TABLES:
        assert rls[table] == (False, False), table


def test_policies_bind_rows_to_the_context():
    policies = {
        (r.tablename, r.policyname): r
        for r in _rows(
            "SELECT tablename, policyname, roles, cmd, qual, with_check FROM pg_policies WHERE schemaname = 'public'"
        )
    }
    assert {t for t, _ in policies} == set(RLS_TABLES) | set(MEMBER_RLS_TABLES)
    customer, provider = f'(customer_org_id = {CTX})', f'(provider_org_id = {CTX})'
    for table in RLS_TABLES + MEMBER_RLS_TABLES:
        if table == 'users':
            # Members read a row; they change or delete it only while the
            # account belongs to no other organisation (the account itself
            # changes its own row); a new row needs a context (its membership
            # follows in the same transaction)
            expected = {
                'member_read': ('SELECT', MEMBER, None),
                'member_update': ('UPDATE', MEMBER_UPDATE, MEMBER_UPDATE),
                'member_delete': ('DELETE', MEMBER_DELETE, None),
                'tenant_insert': ('INSERT', None, f'({CTX} IS NOT NULL)'),
            }
        elif table == 'delegations':
            # Both organisations read a delegation, only the customer writes it (ADR §4)
            expected = {
                'tenant_read': ('SELECT', f'({customer} OR {provider})', None),
                'tenant_insert': ('INSERT', None, customer),
                'tenant_update': ('UPDATE', customer, customer),
                'tenant_delete': ('DELETE', customer, None),
            }
        else:
            condition = f'(id = {CTX})' if table == 'organizations' else f'(org_id = {CTX})'
            expected = {'tenant_isolation': ('ALL', condition, condition)}
        for name, (cmd, qual, check) in expected.items():
            p = policies[(table, name)]
            assert p.roles == ['public'] and (p.cmd, p.qual, p.with_check) == (cmd, qual, check), (table, name)
        m = policies[(table, 'owner_maintenance')]
        assert m.roles == [_owner()] and m.cmd == 'ALL' and m.qual == m.with_check, table
        assert m.qual == "(current_setting('app.maintenance'::text, true) = 'on'::text)", table
        assert {k[1] for k in policies if k[0] == table} == {*expected, 'owner_maintenance'}, table


def test_definer_functions_are_narrow():
    rows = _rows(
        """
        SELECT p.proname, pg_get_userbyid(p.proowner) AS owner, p.prosecdef, p.proconfig,
               pg_get_function_result(p.oid) AS result,
               has_function_privilege(:app, p.oid, 'EXECUTE') AS app_exec,
               EXISTS (SELECT 1 FROM aclexplode(p.proacl) a WHERE a.grantee = 0) AS public_exec,
               p.proacl IS NULL AS default_acl
          FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace
        """,
        app=_app(),
    )
    assert {r.proname for r in rows} == set(DEFINER_FUNCTIONS)
    for r in rows:
        assert r.prosecdef, r.proname
        assert r.owner == _owner(), r.proname
        assert r.proconfig == ['search_path=pg_catalog, public'], r.proname
        assert r.result == DEFINER_FUNCTIONS[r.proname], r.proname
        assert r.app_exec and not r.public_exec and not r.default_acl, r.proname


def test_definer_lookups_return_ids_only_and_keep_the_context(orgs):
    with engine.connect() as conn:
        conn.execute(text("SELECT set_config('app.org_id', :org, true)"), {'org': str(orgs.a.org)})
        from app.core.security import hash_api_key

        assert tenancy.api_key_org(conn, hash_api_key(orgs.b.api_key)) == (orgs.b.ids['api_key'], orgs.b.org)
        assert tenancy.access_token_org(conn, hash_api_key(orgs.b.token)) == (orgs.b.ids['token'], orgs.b.org)
        assert tenancy.api_key_org(conn, 'nope') is None
        assert set(tenancy.active_org_ids(conn)) == {orgs.a.org, orgs.b.org}
        # The maintenance flag of the functions does not outlive the call
        assert conn.execute(text("SELECT current_setting('app.maintenance', true)")).scalar() in (None, '')
        assert conn.execute(text('SELECT count(*) FROM devices')).scalar() == 1


def test_app_login_has_no_owner_rights():
    with engine.connect() as conn:
        role = conn.execute(
            text(
                'SELECT current_user AS name, rolsuper, rolbypassrls, rolcreaterole, rolcreatedb '
                'FROM pg_roles WHERE rolname = current_user'
            )
        ).one()
        owned = conn.execute(
            text(
                "SELECT count(*) FROM pg_class c WHERE pg_has_role(current_user, c.relowner, 'MEMBER') "
                "AND c.relnamespace = 'public'::regnamespace"
            )
        ).scalar()
        owned_other = conn.execute(
            text(
                'WITH me AS (SELECT oid FROM pg_roles WHERE rolname = current_user) '
                'SELECT (SELECT count(*) FROM pg_proc, me WHERE proowner = me.oid) '
                '+ (SELECT count(*) FROM pg_type, me WHERE typowner = me.oid)'
            )
        ).scalar()
    assert role.name == _app() != _owner()
    assert not (role.rolsuper or role.rolbypassrls or role.rolcreaterole or role.rolcreatedb)
    assert owned == 0 and owned_other == 0


def test_app_login_cannot_become_the_owner():
    with engine.connect() as conn, pytest.raises(DBAPIError, match='permission denied'):
        conn.execute(text(f'SET ROLE {_owner()}'))


def test_app_grants():
    rows = _rows(
        """
        SELECT c.relname,
               has_table_privilege(:app, c.oid, 'SELECT') AS sel,
               has_table_privilege(:app, c.oid, 'INSERT') AS ins,
               has_table_privilege(:app, c.oid, 'UPDATE') AS upd,
               has_table_privilege(:app, c.oid, 'DELETE') AS dele,
               has_table_privilege(:app, c.oid, 'TRUNCATE') AS trunc,
               has_table_privilege(:app, c.oid, 'REFERENCES') AS refs,
               has_table_privilege(:app, c.oid, 'TRIGGER') AS trig
          FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'r'
        """,
        app=_app(),
    )
    for r in rows:
        dml = (r.sel, r.ins, r.upd, r.dele)
        if r.relname == 'alembic_version':
            assert not any(dml), r
        else:
            assert all(dml), r
        assert not (r.trunc or r.refs or r.trig), r
    sequences = _rows(
        "SELECT c.relname, has_sequence_privilege(:app, c.oid, 'USAGE') AS usage FROM pg_class c "
        "WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'S'",
        app=_app(),
    )
    assert sequences and all(s.usage for s in sequences)
    defaults = _rows(
        "SELECT defaclobjtype, array_to_string(defaclacl, ',') AS acl FROM pg_default_acl "
        'WHERE defaclrole = (SELECT oid FROM pg_roles WHERE rolname = :owner)',
        owner=_owner(),
    )
    acl = {d.defaclobjtype: d.acl for d in defaults}
    assert f'{_app()}=arwd/{_owner()}' in acl['r']
    assert f'{_app()}=rU/{_owner()}' in acl['S']


def test_app_cannot_create_a_table_in_the_tenant_schema_objects():
    """No DDL on the owner's tables."""
    with engine.connect() as conn, pytest.raises(DBAPIError, match='must be owner'):
        conn.execute(text('ALTER TABLE devices DISABLE ROW LEVEL SECURITY'))


# ── Database check (check-db, startup) ────────────────────────────


def test_check_db_passes_for_the_app_login(capsys):
    assert cli(['check-db']) == 0
    report = json.loads(capsys.readouterr().out)
    assert report['ok'] and report['user'] == _app() and report['problems'] == []
    assert report['revision'] == report['head'] and report['rls_missing'] == []
    assert report['rls_tables'] == len(RLS_TABLES) + len(MEMBER_RLS_TABLES)


def test_check_db_fails_for_the_owner():
    report = dbcheck.check(owner_engine)
    assert not report['ok']
    assert 'login owns database objects' in report['problems']


def test_check_db_fails_without_rls_on_a_table():
    try:
        with owner_engine.begin() as conn:
            conn.execute(text('ALTER TABLE devices NO FORCE ROW LEVEL SECURITY'))
        report = dbcheck.check(engine)
    finally:
        with owner_engine.begin() as conn:
            conn.execute(text('ALTER TABLE devices FORCE ROW LEVEL SECURITY'))
    assert report['rls_missing'] == ['devices'] and not report['ok']


def test_app_refuses_to_start_with_the_owner_login(monkeypatch):
    monkeypatch.setattr(main, 'engine', owner_engine)
    with pytest.raises(RuntimeError, match='Database check failed'), TestClient(main.app):
        pass


def test_debug_only_warns(monkeypatch, capfd):
    monkeypatch.setattr(main, 'engine', owner_engine)
    monkeypatch.setattr(main.settings, 'debug', True)
    with TestClient(main.app):
        pass
    out, err = capfd.readouterr()
    assert 'Database check failed: login owns database objects' in out + err


def test_check_db_reports_create_on_schema_public(monkeypatch):
    """The app login must not create objects in schema public. Holds either way:
    with the privilege (test DB before the revoke) the check names the fix,
    without it the check is clean."""
    from tests.conftest import SCHEMA_CREATE_GRANTED

    monkeypatch.setattr(dbcheck, 'IGNORE_SCHEMA_CREATE', False)
    report = dbcheck.check(engine)
    assert report['schema_create'] is SCHEMA_CREATE_GRANTED
    problem = f'login can create objects in schema public – fix: {dbcheck.SCHEMA_CREATE_FIX}'
    if SCHEMA_CREATE_GRANTED:
        assert problem in report['problems'] and not report['ok']
        monkeypatch.setattr(main, 'engine', engine)
        with pytest.raises(RuntimeError, match='REVOKE CREATE ON SCHEMA public FROM PUBLIC'), TestClient(main.app):
            pass
    else:
        assert report['ok'] and report['problems'] == []


def test_check_db_fails_on_create_on_schema_public(monkeypatch):
    """Independent of the test database: a login with CREATE on public fails the check."""
    monkeypatch.setattr(dbcheck, 'IGNORE_SCHEMA_CREATE', False)
    monkeypatch.setattr(dbcheck, '_SCHEMA_CREATE', text('SELECT true'))
    report = dbcheck.check(engine)
    assert not report['ok'] and report['schema_create'] is True
    assert any('REVOKE CREATE ON SCHEMA public FROM PUBLIC' in p for p in report['problems'])


def test_owner_keeps_create_on_public_and_the_app_login_does_not():
    """Migrations need CREATE on public; the app login must not have it. The
    app half holds once REVOKE CREATE ON SCHEMA public FROM PUBLIC is done
    (until then the conftest sets IGNORE_SCHEMA_CREATE)."""
    sql = "SELECT has_schema_privilege(:r, 'public', 'CREATE')"
    assert _rows(sql, r=_owner())[0][0] is True
    if not dbcheck.IGNORE_SCHEMA_CREATE:
        assert _rows(sql, r=_app())[0][0] is False


# Roles cannot be created by the test owner (no CREATEROLE), so the role
# checks below force the values the catalog queries return; the queries
# themselves run against the real catalog in the other tests.


def test_check_db_reports_role_attributes_and_memberships():
    report = dbcheck.check(engine)
    assert report['createrole'] is False and report['member_of'] == []


def test_check_db_fails_on_createrole(monkeypatch):
    monkeypatch.setattr(
        dbcheck,
        '_ROLE',
        text('SELECT current_user AS name, false AS rolsuper, false AS rolbypassrls, true AS rolcreaterole'),
    )
    report = dbcheck.check(engine)
    assert not report['ok'] and report['problems'] == ['login has CREATEROLE']


@pytest.mark.parametrize(
    ('attributes', 'reason'),
    [
        ('true, false, false, false, false', 'is a superuser'),
        ('false, true, false, false, false', 'has BYPASSRLS'),
        ('false, false, true, false, false', 'has CREATEROLE'),
        ('false, false, false, true, false', 'owns database objects'),
        ('false, false, false, false, true', 'is the migration owner'),
    ],
)
def test_check_db_fails_on_a_dangerous_member_role(monkeypatch, attributes, reason):
    monkeypatch.setattr(
        dbcheck,
        '_MEMBER_OF',
        text(
            'SELECT * FROM (VALUES '
            f"('risky', {attributes}), ('harmless', false, false, false, false, false)) "
            'AS t(name, rolsuper, rolbypassrls, rolcreaterole, owns_objects, migration_owner)'
        ),
    )
    report = dbcheck.check(engine)
    assert not report['ok'] and report['member_of'] == ['risky', 'harmless']
    assert report['problems'] == [f'login is a member of role risky, which {reason}']


def test_member_role_columns_on_the_real_catalog():
    """The attribute columns of the membership query, for the owner and the
    app login instead of the roles the app login is a member of."""
    where = "r.rolname <> current_user AND pg_has_role(current_user, r.oid, 'MEMBER')"
    assert where in dbcheck._MEMBER_OF.text
    sql = dbcheck._MEMBER_OF.text.replace(where, 'r.rolname = :r')
    owner = _rows(sql, r=_owner())[0]
    assert owner.owns_objects and owner.migration_owner
    app = _rows(sql, r=_app())[0]
    assert not (app.rolsuper or app.rolbypassrls or app.rolcreaterole or app.owns_objects or app.migration_owner)


@pytest.mark.parametrize('role', sorted(dbcheck.SERVER_ACCESS_ROLES))
def test_check_db_fails_on_server_access_roles(monkeypatch, role):
    """COPY ... PROGRAM and server file access, by role name (forced query result)."""
    monkeypatch.setattr(
        dbcheck,
        '_MEMBER_OF',
        text(
            f"SELECT * FROM (VALUES ('{role}', false, false, false, false, false)) "
            'AS t(name, rolsuper, rolbypassrls, rolcreaterole, owns_objects, migration_owner)'
        ),
    )
    report = dbcheck.check(engine)
    assert not report['ok'] and report['member_of'] == [role]
    assert report['problems'] == [f'login is a member of role {role}, which gives access to server files or programs']


# ── Owners of tenant tables and definer functions ─────────────────


def test_tenant_objects_have_no_privileged_owner_on_the_real_catalog():
    """Today the owner (ps in the test database) is no superuser: the check passes."""
    report = dbcheck.check(engine)
    assert report['privileged_owners'] == []
    assert not any('is a superuser or has BYPASSRLS and owns' in p for p in report['problems'])


def test_privileged_owner_query_selects_tenant_tables_and_definer_functions():
    """The object selection of the real query, with the owner filter turned off."""
    where = 'WHERE r.rolsuper OR r.rolbypassrls'
    assert where in dbcheck._PRIVILEGED_OWNERS.text
    rows = _rows(dbcheck._PRIVILEGED_OWNERS.text.replace(where, ''))
    assert {r.name for r in rows if r.kind == 'table'} == set(RLS_TABLES) | set(MEMBER_RLS_TABLES)
    assert {r.name for r in rows if r.kind == 'function'} == set(DEFINER_FUNCTIONS)
    assert {r.owner for r in rows} == {_owner()}


def test_check_db_fails_on_privileged_owners(monkeypatch):
    """Forced query result: the test owner cannot create a superuser."""
    monkeypatch.setattr(
        dbcheck,
        '_PRIVILEGED_OWNERS',
        text(
            "SELECT * FROM (VALUES ('postgres', 'function', 'tenancy_api_key_org'), "
            "('postgres', 'table', 'devices'), ('rlsfree', 'table', 'paste_events')) AS t(owner, kind, name)"
        ),
    )
    report = dbcheck.check(engine)
    assert not report['ok']
    assert report['privileged_owners'] == [
        {'kind': 'function', 'name': 'tenancy_api_key_org', 'owner': 'postgres'},
        {'kind': 'table', 'name': 'devices', 'owner': 'postgres'},
        {'kind': 'table', 'name': 'paste_events', 'owner': 'rlsfree'},
    ]
    fix = '– fix: transfer ownership to a plain owner role (NOSUPERUSER, NOBYPASSRLS)'
    assert report['problems'] == [
        f'owner postgres is a superuser or has BYPASSRLS and owns: function tenancy_api_key_org, table devices {fix}',
        f'owner rlsfree is a superuser or has BYPASSRLS and owns: table paste_events {fix}',
    ]


def test_app_refuses_to_start_with_a_privileged_owner(monkeypatch):
    monkeypatch.setattr(
        dbcheck,
        '_PRIVILEGED_OWNERS',
        text("SELECT 'table' AS kind, 'devices' AS name, 'postgres' AS owner"),
    )
    monkeypatch.setattr(main, 'engine', engine)
    with pytest.raises(RuntimeError, match='owner postgres is a superuser or has BYPASSRLS'), TestClient(main.app):
        pass


def test_app_startup_never_reads_the_migration_url(monkeypatch, capfd):
    """MIGRATION_DATABASE_URL is for `app.cli migrate` only: startup neither
    reads nor logs it."""
    from app.core.config import Settings

    marker = 'postgresql://owner-marker:secret-marker@nowhere/x'
    monkeypatch.setattr(get_settings(), 'migration_database_url', marker)

    def forbidden(self):
        raise AssertionError('migration_url read at runtime')

    monkeypatch.setattr(Settings, 'migration_url', property(forbidden))
    with TestClient(main.app) as c:
        assert c.get('/api/v1/healthz').status_code == 200
    out, err = capfd.readouterr()
    assert 'marker' not in out + err
    assert 'marker' not in repr(get_settings())
