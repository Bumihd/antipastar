# 0017_auth re-derives role_assignments from users.role and
# viewer_device_assignments once, as a full sync: whatever 0014 derived and
# changed since (role changes, removed viewer assignments, devices deleted by
# retention) leaves no stale grant. From then on the app writes
# role_assignments only.

import uuid

import pytest
from sqlalchemy import text

from alembic import command
from app.core import migrations
from tests.dbschema import drop_schema, owner_engine, upgrade_head


@pytest.fixture
def at_0016():
    drop_schema()
    command.upgrade(migrations.alembic_config(), '0016_rls')
    yield
    drop_schema()
    upgrade_head()


def _user(conn, name: str, role: str) -> uuid.UUID:
    return conn.execute(
        text(
            'INSERT INTO users (id, username, email, password_hash, role, is_active, totp_enabled, created_at) '
            "VALUES (gen_random_uuid(), :n, :n || '@example.com', 'x', :r, true, false, now()) RETURNING id"
        ),
        {'n': name, 'r': role},
    ).scalar_one()


def test_rederivation_leaves_no_stale_grant(at_0016):
    with owner_engine.begin() as conn:
        org = conn.execute(text('SELECT id FROM organizations WHERE is_default')).scalar_one()
        conn.execute(text("SELECT set_config('app.org_id', :o, true)"), {'o': str(org)})
        admin = _user(conn, 'admin', 'admin')
        demoted = _user(conn, 'demoted', 'viewer')  # was itsec when 0014 ran
        viewer = _user(conn, 'viewer', 'viewer')
        promoted = _user(conn, 'promoted', 'management')  # was a viewer with a device
        kept, unassigned = (
            conn.execute(
                text(
                    'INSERT INTO devices (id, device_hash, first_seen, last_seen, event_count) '
                    'VALUES (gen_random_uuid(), :h, now(), now(), 0) RETURNING id'
                ),
                {'h': h * 64},
            ).scalar_one()
            for h in 'ab'
        )
        gone = uuid.uuid4()  # a device retention deleted
        for user in (viewer, promoted):
            conn.execute(
                text(
                    'INSERT INTO viewer_device_assignments (id, user_id, device_id, assigned_at, note) '
                    "VALUES (gen_random_uuid(), :u, :d, now(), 'desk')"
                ),
                {'u': user, 'd': kept},
            )
        # What 0014 derived back then, now partly stale
        for user, role, scope_type, scope_id in (
            (admin, 'admin', 'org', None),
            (demoted, 'itsec', 'org', None),
            (viewer, 'viewer', 'device', kept),
            (viewer, 'viewer', 'device', unassigned),
            (viewer, 'viewer', 'device', gone),
            (promoted, 'viewer', 'device', kept),
        ):
            conn.execute(
                text(
                    'INSERT INTO role_assignments (id, user_id, org_id, role, scope_type, scope_id) '
                    'VALUES (gen_random_uuid(), :u, :o, :r, :t, :s)'
                ),
                {'u': user, 'o': org, 'r': role, 't': scope_type, 's': scope_id},
            )

    command.upgrade(migrations.alembic_config(), '0017_auth')

    with owner_engine.begin() as conn:
        rows = conn.execute(
            text('SELECT user_id, org_id, role::text, scope_type, scope_id, note FROM role_assignments')
        ).all()
        members = conn.execute(text('SELECT org_id, user_id FROM org_members')).all()
    assert sorted(rows, key=str) == sorted(
        [
            (admin, org, 'admin', 'org', None, None),
            (promoted, org, 'management', 'org', None, None),
            (viewer, org, 'viewer', 'device', kept, 'desk'),
        ],
        key=str,
    )
    assert sorted(members, key=str) == sorted([(org, u) for u in (admin, demoted, viewer, promoted)], key=str)


def test_sso_values_of_env_are_copied_once_into_the_default_organisation(at_0016, monkeypatch):
    from app.core.config import get_settings

    for name, value in {'ldap_host': 'dc.example.com', 'ldap_base_dn': 'DC=example', 'azure_client_id': 'cid'}.items():
        monkeypatch.setattr(get_settings(), name, value)
    command.upgrade(migrations.alembic_config(), '0017_auth')
    with owner_engine.connect() as conn:
        row = conn.execute(
            text(
                'SELECT sso_ldap_host, sso_ldap_base_dn, sso_ldap_port, sso_azure_client_id, sso_azure_tenant_id, '
                'sso_ldap_bind_password_enc FROM org_settings s JOIN organizations o ON o.id = s.org_id '
                'WHERE o.is_default'
            )
        ).one()
    # Secrets stay in .env (fallback), never copied
    assert tuple(row) == ('dc.example.com', 'DC=example', 636, 'cid', None, None)
