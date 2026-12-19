"""Accounts are global and may belong to several organisations. The guards
that ask "does the account belong to another organisation?" count suspended
organisations too, the CLI finds them, and the account itself keeps changing
its own row (login, 2FA, password) wherever it signs in, while a member
organisation cannot change it for the others."""

import sys

import pyotp
import pytest
from sqlalchemy import text

from app.cli import main as cli
from app.core import tenancy
from app.core.config import get_settings
from app.models.models import OrgMember, RoleAssignment, UserRole
from tests.conftest import PASSWORD, add_user, default_org, org_session
from tests.dbschema import owner_engine
from tests.tenancy.conftest import add_org
from tests.test_sso import _fake_ldap3

R = UserRole


@pytest.fixture
def multi(monkeypatch):
    monkeypatch.setattr(get_settings(), 'multi_tenant', True)


def _suspend(org) -> None:
    with owner_engine.begin() as conn:
        conn.execute(text("UPDATE organizations SET status = 'suspended' WHERE id = :o"), {'o': org})


def _join(org, user, role: UserRole | None = None) -> None:
    with org_session(org) as db:
        db.add(OrgMember(user_id=user.id))
        db.flush()
        if role is not None:
            db.add(RoleAssignment(user_id=user.id, role=role, scope_type='org'))
        db.commit()


def _user(name: str):
    with owner_engine.connect() as conn:
        return conn.execute(text('SELECT * FROM users WHERE username = :n'), {'n': name}).one()


# ── Suspended organisations count ────────────────────────────────


def test_lookups_with_and_without_suspended_organisations():
    a, b = default_org(), add_org('b')
    user = add_user(b, R.admin, username='only-b')
    _suspend(b)
    with org_session(a) as db:
        assert tenancy.user_org_ids(db, user.id) == []
        assert tenancy.user_all_org_ids(db, user.id) == [b]
        assert tenancy.all_org_ids(db) == [a, b]
        assert tenancy.active_org_ids(db) == [a]


def test_sso_cannot_take_over_an_account_of_a_suspended_organisation(client, monkeypatch, multi):
    monkeypatch.setitem(sys.modules, 'ldap3', _fake_ldap3())
    b, c = add_org('b'), add_org('c')
    with owner_engine.begin() as conn:
        conn.execute(
            text(
                "UPDATE org_settings SET sso_ldap_host = 'dc.b.example', sso_ldap_base_dn = 'DC=b', "
                "sso_ldap_bind_dn = 'CN=svc' WHERE org_id = :b"
            ),
            {'b': b},
        )
    add_user(c, R.admin, username='erika')  # the directory's name, an account of C
    _suspend(c)
    r = client.post('/api/v1/auth/ldap/login', json={'username': 'erika', 'password': 'secret', 'org_id': str(b)})
    assert r.status_code == 403 and 'access_token' not in r.json()
    with owner_engine.connect() as conn:
        orgs = conn.execute(
            text('SELECT m.org_id FROM org_members m JOIN users u ON u.id = m.user_id WHERE u.username = :n'),
            {'n': 'erika'},
        ).scalars()
        assert list(orgs) == [c]


def test_an_account_of_a_suspended_organisation_is_not_deactivated_here(client, make_user, login):
    admin = make_user(R.admin)
    shared = make_user(R.itsec, username='shared')
    b = add_org('b')
    _join(b, shared, R.admin)
    _suspend(b)
    r = client.post(f'/api/v1/admin/users/{shared.id}/deactivate', headers=login(admin.username))
    assert r.status_code == 409
    assert _user('shared').is_active is True


def test_reset_password_finds_an_account_of_a_suspended_organisation(monkeypatch, capsys):
    b = add_org('b')
    add_user(b, R.admin, username='only-b')
    _suspend(b)
    monkeypatch.setattr('getpass.getpass', lambda prompt='': 'a-new-long-password')
    assert cli(['reset-password', 'only-b']) == 0
    assert 'has been reset' in capsys.readouterr().out
    from app.core.security import verify_password

    assert verify_password('a-new-long-password', _user('only-b').password_hash)


def test_rotate_org_key_finds_a_suspended_organisation(capsys):
    b = add_org('b')
    _suspend(b)
    assert cli(['rotate-org-key', 'b']) == 0
    assert 'Rotation to key version 2' in capsys.readouterr().out


# ── The account changes its own row in every organisation ────────


@pytest.fixture
def shared():
    """An account of A (admin) and B (itsec)."""
    a, b = default_org(), add_org('b')
    user = add_user(a, R.admin, username='both')
    _join(b, user, R.itsec)
    return {'a': a, 'b': b, 'user': user}


def test_a_shared_account_signs_in_and_changes_its_own_security(client, shared, multi):
    b = str(shared['b'])
    r = client.post('/api/v1/auth/login', json={'username': 'both', 'password': PASSWORD, 'org_id': b})
    assert r.status_code == 200, r.text
    assert _user('both').last_login is not None
    headers = {'Authorization': f'Bearer {r.json()["access_token"]}'}

    secret = client.post('/api/v1/auth/totp/setup', headers=headers).json()['secret']
    r = client.post('/api/v1/auth/totp/confirm', json={'totp_code': pyotp.TOTP(secret).now()}, headers=headers)
    assert r.status_code == 200 and _user('both').totp_enabled is True

    # A wrong code is counted on the account
    r = client.post(
        '/api/v1/auth/login', json={'username': 'both', 'password': PASSWORD, 'org_id': b, 'totp_code': '000000'}
    )
    assert r.status_code == 401 and _user('both').totp_failed_attempts == 1

    r = client.post(
        '/api/v1/auth/change-password',
        json={'current_password': PASSWORD, 'new_password': 'another-long-password'},
        headers=headers,
    )
    assert r.status_code == 204, r.text
    from app.core.security import verify_password

    assert verify_password('another-long-password', _user('both').password_hash)


def test_reset_password_of_a_shared_account(monkeypatch, shared):
    monkeypatch.setattr('getpass.getpass', lambda prompt='': 'a-new-long-password')
    assert cli(['reset-password', 'both', '--disable-2fa']) == 0
    from app.core.security import verify_password

    assert verify_password('a-new-long-password', _user('both').password_hash)


def test_an_admin_session_cannot_change_a_shared_account_row(shared, make_user):
    """Through the app (app login, app filter and RLS): A's admin, bound as
    the session's user, changes nothing on the account that B shares."""
    from sqlalchemy import update

    from app.models.models import User

    admin = add_user(shared['a'], R.admin, username='a-only')
    with org_session(shared['a']) as db:
        tenancy.set_session_user(db, admin.id)
        assert db.execute(update(User).where(User.id == shared['user'].id).values(is_active=False)).rowcount == 0
        assert db.execute(update(User).where(User.id == admin.id).values(email='x@example.com')).rowcount == 1
        db.rollback()
