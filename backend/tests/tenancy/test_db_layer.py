# Row-level security alone, as the app login, with raw SQL (no app filter in
# the way): a context sees only its own organisation, writes into another
# organisation fail, and without a context nothing is visible.

import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.core.database import engine
from tests.dbschema import owner_engine
from tests.tenancy.conftest import RLS_TABLES

# Tables that the seed fills for both organisations
SEEDED = (
    'api_keys',
    'access_tokens',
    'devices',
    'paste_events',
    'event_findings',
    'audit_log',
    'domain_rules',
    'role_assignments',
    'org_members',
    'custom_rules',
    'siem_integrations',
    'siem_outbox',
)


def _org_column(table: str) -> str:
    return {'organizations': 'id', 'delegations': 'customer_org_id'}.get(table, 'org_id')


def _in_context(conn, org: uuid.UUID | None) -> None:
    conn.execute(text("SELECT set_config('app.org_id', :org, true)"), {'org': str(org) if org else ''})


def test_context_a_sees_no_row_of_b(orgs):
    with engine.begin() as conn:
        _in_context(conn, orgs.a.org)
        for table in RLS_TABLES:
            col = _org_column(table)
            assert (
                conn.execute(text(f'SELECT count(*) FROM {table} WHERE {col} <> :a'), {'a': orgs.a.org}).scalar() == 0
            )
        for table in SEEDED:
            assert conn.execute(text(f'SELECT count(*) FROM {table}')).scalar() >= 1, table
    with engine.begin() as conn:
        _in_context(conn, orgs.b.org)
        for table in SEEDED:
            assert conn.execute(text(f'SELECT count(DISTINCT org_id) FROM {table}')).scalar() == 1, table
            assert conn.execute(text(f'SELECT min(org_id::text) FROM {table}')).scalar() == str(orgs.b.org), table


def test_without_context_nothing_is_visible(orgs):
    with engine.begin() as conn:
        _in_context(conn, None)
        for table in RLS_TABLES:
            assert conn.execute(text(f'SELECT count(*) FROM {table}')).scalar() == 0, table


def _usernames(conn) -> set[str]:
    return set(conn.execute(text('SELECT username FROM users')).scalars())


def test_users_are_readable_by_members_of_the_context_only(orgs):
    """users is global, but the app login sees an account only in an
    organisation it belongs to (0017_auth); the viewer belongs to both."""
    with engine.begin() as conn:
        _in_context(conn, orgs.a.org)
        assert _usernames(conn) == {'a-admin', 'a-itsec', 'a-viewer'}
        # Changing an account of B only: no row
        assert conn.execute(text("UPDATE users SET is_active = false WHERE username = 'b-owner'")).rowcount == 0
        assert conn.execute(text("DELETE FROM users WHERE username = 'b-owner'")).rowcount == 0
    with engine.begin() as conn:
        _in_context(conn, orgs.b.org)
        assert _usernames(conn) == {'b-owner', 'a-viewer'}
    with engine.begin() as conn:
        _in_context(conn, None)
        assert _usernames(conn) == set()
        with pytest.raises(DBAPIError, match='row-level security'):
            conn.execute(
                text(
                    'INSERT INTO users (id, username, email, password_hash, role, is_active, totp_enabled) '
                    "VALUES (gen_random_uuid(), 'x', 'x@example.com', 'x', 'viewer', true, false)"
                )
            )
    with owner_engine.connect() as conn:
        assert conn.execute(text("SELECT is_active FROM users WHERE username = 'b-owner'")).scalar() is True


def _as_user(conn, user_id) -> None:
    conn.execute(text("SELECT set_config('app.user_id', :u, true)"), {'u': str(user_id) if user_id else ''})


def _user_id(name: str):
    with owner_engine.connect() as conn:
        return conn.execute(text('SELECT id FROM users WHERE username = :n'), {'n': name}).scalar_one()


def test_a_shared_account_changes_only_for_itself(orgs):
    """a-viewer belongs to A and B: neither organisation may change or delete
    the global row for the other one; the account itself may change its own
    row (login, 2FA, password) in either. a-admin belongs to A only."""
    viewer, admin = _user_id('a-viewer'), _user_id('a-admin')
    for org in (orgs.a.org, orgs.b.org):
        with engine.begin() as conn:
            _in_context(conn, org)
            assert conn.execute(text('UPDATE users SET is_active = false WHERE id = :u'), {'u': viewer}).rowcount == 0
            assert conn.execute(text('DELETE FROM users WHERE id = :u'), {'u': viewer}).rowcount == 0
            # Another account as the subject does not help
            _as_user(conn, admin)
            assert conn.execute(text('UPDATE users SET is_active = false WHERE id = :u'), {'u': viewer}).rowcount == 0
    with engine.begin() as conn:
        _in_context(conn, orgs.b.org)
        _as_user(conn, viewer)
        own = conn.execute(text('UPDATE users SET totp_failed_attempts = 3 WHERE id = :u'), {'u': viewer})
        assert own.rowcount == 1
        # Deleting stays refused, also for the account itself
        assert conn.execute(text('DELETE FROM users WHERE id = :u'), {'u': viewer}).rowcount == 0
    with engine.begin() as conn:
        _in_context(conn, orgs.a.org)
        # An account of A only: A changes it
        assert conn.execute(text('UPDATE users SET is_active = false WHERE id = :u'), {'u': admin}).rowcount == 1
        conn.rollback()
    with owner_engine.connect() as conn:
        rows = dict(conn.execute(text('SELECT username, totp_failed_attempts FROM users')).all())
    assert rows['a-viewer'] == 3 and rows['a-admin'] == 0


def test_user_lookups_return_ids_only(orgs):
    """Login and SSO find an account before the organisation is known: ids only."""
    from app.core import tenancy

    with engine.begin() as conn:
        _in_context(conn, orgs.a.org)
        b_owner = tenancy.user_id_by_name(conn, 'b-owner')
        assert b_owner == tenancy.user_id_by_email(conn, 'b-owner@example.com') and b_owner is not None
        assert tenancy.user_org_ids(conn, b_owner) == [orgs.b.org]
        viewer = tenancy.user_id_by_name(conn, 'a-viewer')
        assert tenancy.user_org_ids(conn, viewer) == [orgs.a.org, orgs.b.org]  # default first
        assert tenancy.user_id_by_name(conn, 'nobody') is None
        # The context and the maintenance flag are unchanged after the calls
        assert conn.execute(text("SELECT current_setting('app.org_id', true)")).scalar() == str(orgs.a.org)
        assert conn.execute(text("SELECT current_setting('app.maintenance', true)")).scalar() in (None, '')
        assert _usernames(conn) == {'a-admin', 'a-itsec', 'a-viewer'}


def test_organizations_shows_only_the_current_org(orgs):
    with engine.begin() as conn:
        _in_context(conn, orgs.b.org)
        assert conn.execute(text('SELECT id FROM organizations')).scalars().all() == [orgs.b.org]


def test_delegations_visible_to_customer_and_provider(orgs):
    third = uuid.uuid4()
    with owner_engine.begin() as conn:
        conn.execute(
            text("INSERT INTO organizations (id, name, slug, reporting_level) VALUES (:id, 'c', 'c', 'device')"),
            {'id': third},
        )
        conn.execute(
            text(
                'INSERT INTO delegations (id, customer_org_id, provider_org_id, max_role, scope_type) '
                "VALUES (gen_random_uuid(), :b, :c, 'itsec', 'org')"
            ),
            {'b': orgs.b.org, 'c': third},
        )
    seen = {}
    for org in (orgs.a.org, orgs.b.org, third):
        with engine.begin() as conn:
            _in_context(conn, org)
            seen[org] = conn.execute(text('SELECT count(*) FROM delegations')).scalar()
    assert seen == {orgs.a.org: 0, orgs.b.org: 1, third: 1}


def test_update_of_b_rows_touches_nothing(orgs):
    with engine.begin() as conn:
        _in_context(conn, orgs.a.org)
        assert conn.execute(text("UPDATE devices SET label = 'x' WHERE org_id = :b"), {'b': orgs.b.org}).rowcount == 0
        assert conn.execute(text('DELETE FROM paste_events WHERE org_id = :b'), {'b': orgs.b.org}).rowcount == 0


@pytest.mark.parametrize(
    'statement',
    [
        'INSERT INTO domain_rules (id, org_id, pattern, mode, is_active, created_at) '
        "VALUES (gen_random_uuid(), :b, 'x.example', 'warn', true, now())",
        'UPDATE devices SET org_id = :b WHERE org_id = :a',
        'UPDATE audit_log SET org_id = :b',
    ],
)
def test_write_into_b_fails(orgs, statement):
    with pytest.raises(DBAPIError, match='row-level security|violates foreign key'), engine.begin() as conn:
        _in_context(conn, orgs.a.org)
        conn.execute(text(statement), {'a': orgs.a.org, 'b': orgs.b.org})


def test_insert_without_context_fails(orgs):
    with pytest.raises(DBAPIError, match='null value in column "org_id"|row-level security'), engine.begin() as conn:
        _in_context(conn, None)
        conn.execute(
            text(
                'INSERT INTO domain_rules (id, pattern, mode, is_active, created_at) '
                "VALUES (gen_random_uuid(), 'y.example', 'warn', true, now())"
            )
        )


def test_maintenance_flag_does_not_help_the_app_login(orgs):
    """owner_maintenance applies to the owner only."""
    with engine.begin() as conn:
        _in_context(conn, None)
        conn.execute(text("SELECT set_config('app.maintenance', 'on', true)"))
        assert conn.execute(text('SELECT count(*) FROM devices')).scalar() == 0


def test_event_cannot_point_to_a_device_of_another_org(orgs):
    with pytest.raises(DBAPIError, match='fk_paste_events_device'), engine.begin() as conn:
        _in_context(conn, orgs.a.org)
        conn.execute(
            text(
                'INSERT INTO paste_events (id, device_id, ts, received_at, url_hash, action) '
                "VALUES (gen_random_uuid(), :d, now(), now(), 'h', 'blocked')"
            ),
            {'d': orgs.b.ids['device']},
        )


def _delegation(customer: uuid.UUID, provider: uuid.UUID) -> uuid.UUID:
    """A delegation from `customer` to `provider`, created by the owner."""
    with owner_engine.begin() as conn:
        return conn.execute(
            text(
                'INSERT INTO delegations (id, customer_org_id, provider_org_id, max_role, scope_type) '
                "VALUES (gen_random_uuid(), :c, :p, 'itsec', 'org') RETURNING id"
            ),
            {'c': customer, 'p': provider},
        ).scalar_one()


def _delegation_role(delegation: uuid.UUID):
    with owner_engine.connect() as conn:
        return conn.execute(text('SELECT max_role::text FROM delegations WHERE id = :d'), {'d': delegation}).scalar()


def test_provider_cannot_write_delegations(orgs):
    """ADR §4: only the customer creates, changes or ends a delegation; the
    provider (B) sees it but cannot touch it."""
    delegation = _delegation(orgs.a.org, orgs.b.org)
    with engine.begin() as conn:
        _in_context(conn, orgs.b.org)
        assert conn.execute(text('SELECT count(*) FROM delegations')).scalar() == 1
        assert conn.execute(text("UPDATE delegations SET max_role = 'admin'")).rowcount == 0
        assert conn.execute(text('DELETE FROM delegations')).rowcount == 0
    assert _delegation_role(delegation) == 'itsec'
    with pytest.raises(DBAPIError, match='row-level security'), engine.begin() as conn:
        _in_context(conn, orgs.b.org)
        conn.execute(
            text(
                'INSERT INTO delegations (id, customer_org_id, provider_org_id, max_role, scope_type) '
                "VALUES (gen_random_uuid(), :a, :b, 'admin', 'org')"
            ),
            {'a': orgs.a.org, 'b': orgs.b.org},
        )
    # Nor can the provider turn the delegation into one of its own
    with engine.begin() as conn:
        _in_context(conn, orgs.b.org)
        assert conn.execute(text('UPDATE delegations SET customer_org_id = :b'), {'b': orgs.b.org}).rowcount == 0


def test_customer_writes_its_delegations(orgs):
    with engine.begin() as conn:
        _in_context(conn, orgs.a.org)
        delegation = conn.execute(
            text(
                'INSERT INTO delegations (id, customer_org_id, provider_org_id, max_role, scope_type) '
                "VALUES (gen_random_uuid(), :a, :b, 'itsec', 'org') RETURNING id"
            ),
            {'a': orgs.a.org, 'b': orgs.b.org},
        ).scalar_one()
        assert conn.execute(text("UPDATE delegations SET max_role = 'viewer'")).rowcount == 1
    assert _delegation_role(delegation) == 'viewer'
    # The customer cannot hand the delegation to the provider as customer
    with pytest.raises(DBAPIError, match='row-level security'), engine.begin() as conn:
        _in_context(conn, orgs.a.org)
        conn.execute(text('UPDATE delegations SET customer_org_id = :b, provider_org_id = :a'), orgs_ids(orgs))
    with engine.begin() as conn:
        _in_context(conn, orgs.a.org)
        assert conn.execute(text('DELETE FROM delegations')).rowcount == 1
    assert _delegation_role(delegation) is None


def orgs_ids(orgs) -> dict:
    return {'a': orgs.a.org, 'b': orgs.b.org}
