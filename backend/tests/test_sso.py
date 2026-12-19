"""SSO logins (LDAP) with a mocked ldap3: the directory is never contacted."""

import sys
import types

import pytest
from sqlalchemy import select

from app.api import sso
from app.models.models import AuditLog, User


class _Attr:
    def __init__(self, value):
        self.value = value

    def __str__(self):
        return str(self.value)

    def __iter__(self):
        return iter(self.value if isinstance(self.value, list) else [self.value])


class _Entry:
    entry_dn = 'CN=Erika Muster,OU=Staff,DC=example,DC=com'
    groups = ['CN=antipastar-itsec,OU=Groups,DC=example,DC=com']

    def __init__(self):
        self._attrs = {
            'mail': _Attr('erika@example.com'),
            'memberOf': _Attr(list(self.groups)),
        }

    def __contains__(self, name):
        return name in self._attrs

    def __getattr__(self, name):
        try:
            return self.__dict__['_attrs'][name]
        except KeyError:
            raise AttributeError(name) from None


def _fake_ldap3(password_ok=True):
    """A stand-in ldap3 module: the service bind works, the user bind checks the password."""
    mod = types.ModuleType('ldap3')
    mod.ALL = 'ALL'
    mod.SIMPLE = 'SIMPLE'
    mod.Server = lambda *a, **k: object()

    class Connection:
        def __init__(self, server, user=None, password=None, **kw):
            if user == _Entry.entry_dn and not password_ok:
                raise RuntimeError('invalid credentials')
            self.entries = []

        def search(self, **kw):
            self.entries = [_Entry()]

    mod.Connection = Connection
    mod.utils = types.SimpleNamespace(conv=types.SimpleNamespace(escape_filter_chars=lambda s: s))
    return mod


@pytest.fixture
def ldap(monkeypatch):
    for name, value in {
        'ldap_host': 'dc.example.com',
        'ldap_base_dn': 'DC=example,DC=com',
        'ldap_bind_dn': 'CN=svc,DC=example,DC=com',
        'ldap_bind_password': 'x',
    }.items():
        monkeypatch.setattr(sso.settings, name, value, raising=False)

    def use(password_ok=True):
        monkeypatch.setitem(sys.modules, 'ldap3', _fake_ldap3(password_ok))

    return use


def test_ldap_first_login_creates_the_user_and_an_audit_entry(client, db, ldap):
    ldap()
    r = client.post('/api/v1/auth/ldap/login', json={'username': 'erika', 'password': 'secret'})
    assert r.status_code == 200, r.text
    assert r.json()['role'] == 'itsec' and r.json()['access_token']
    user = db.scalar(select(User).where(User.username == 'erika'))
    assert user is not None and user.email == 'erika@example.com'
    entry = db.scalar(select(AuditLog).where(AuditLog.action == 'ldap_login'))
    assert entry is not None and entry.actor_id == user.id


def test_ldap_second_login_reuses_the_user(client, db, ldap):
    ldap()
    for _ in range(2):
        r = client.post('/api/v1/auth/ldap/login', json={'username': 'erika', 'password': 'secret'})
        assert r.status_code == 200, r.text
    assert len(db.scalars(select(User).where(User.username == 'erika')).all()) == 1
    assert len(db.scalars(select(AuditLog).where(AuditLog.action == 'ldap_login')).all()) == 2


def test_ldap_wrong_password_creates_nothing(client, db, ldap):
    ldap(password_ok=False)
    r = client.post('/api/v1/auth/ldap/login', json={'username': 'erika', 'password': 'wrong'})
    assert r.status_code == 401
    assert db.scalar(select(User).where(User.username == 'erika')) is None


# ── Role groups: antipastar-<role>, and pastegate-<role> of the former name ──


@pytest.mark.parametrize(
    'group,role',
    [
        ('antipastar-infosec', 'infosec'),
        ('pastegate-infosec', 'infosec'),
        ('antipastar-dataprivacy', 'dataprivacy'),
        ('pastegate-admin', 'admin'),
        ('other-admin', 'viewer'),
    ],
)
def test_ldap_role_from_new_and_legacy_group_names(client, ldap, monkeypatch, group, role):
    monkeypatch.setattr(_Entry, 'groups', [f'CN={group},OU=Groups,DC=example,DC=com'])
    ldap()
    r = client.post('/api/v1/auth/ldap/login', json={'username': 'erika', 'password': 'secret'})
    assert r.status_code == 200, r.text
    assert r.json()['role'] == role


@pytest.mark.parametrize('prefix', ['antipastar-', 'pastegate-'])
def test_azure_role_groups_with_both_prefixes(prefix):
    names = ['Staff', f'{prefix}management', 'antipastar-unknown']
    assert sso._role_group_names(names) == [f'{prefix}management', 'antipastar-unknown']
    assert sso._azure_role_from_groups(sso._role_group_names(names)).value == 'management'


def test_azure_first_role_group_wins_across_prefixes():
    assert sso._azure_role_from_groups(['pastegate-admin', 'antipastar-itsec']).value == 'admin'
    assert sso._azure_role_from_groups(['antipastar-itsec', 'pastegate-admin']).value == 'itsec'
    assert sso._azure_role_from_groups([]).value == 'viewer'
