"""SSO secrets belong to the endpoint they were entered for: the .env secrets
of the default organisation only while its endpoint is the .env one, and a
stored secret is cleared when an admin points the provider elsewhere."""

import sys

import pytest

from app.api import sso
from app.core import sso_config
from app.models.models import UserRole
from tests.test_sso import _Entry, _fake_ldap3

ENV = {
    'ldap_host': 'dc.example.com',
    'ldap_port': 636,
    'ldap_base_dn': 'DC=example,DC=com',
    'ldap_bind_dn': 'CN=svc,DC=example,DC=com',
    'ldap_bind_password': 'env-ldap-secret',
    'azure_tenant_id': '11111111-2222-3333-4444-555555555555',
    'azure_client_id': 'env-client',
    'azure_client_secret': 'env-azure-secret',
}
TENANT = '99999999-8888-7777-6666-555555555555'
CLIENT_B = 'bbbbbbbb-0000-0000-0000-000000000002'
CLIENT_C = 'cccccccc-0000-0000-0000-000000000003'


@pytest.fixture
def env(monkeypatch):
    for name, value in ENV.items():
        monkeypatch.setattr(sso.settings, name, value, raising=False)


@pytest.fixture
def binds(monkeypatch):
    """The service binds of LDAP logins: (host, port, use_ssl, bind DN, password)."""
    seen: list[tuple] = []
    mod = _fake_ldap3()

    class Server:
        def __init__(self, host, port=None, use_ssl=False, **kw):
            self.target = (host, port, use_ssl)

    real = mod.Connection

    class Connection(real):
        def __init__(self, server, user=None, password=None, **kw):
            if user != _Entry.entry_dn:  # the service bind, not the user's
                seen.append((*server.target, user, password))
            super().__init__(server, user=user, password=password, **kw)

    mod.Server = Server
    mod.Connection = Connection
    monkeypatch.setitem(sys.modules, 'ldap3', mod)
    return seen


def _ldap_login(client):
    return client.post('/api/v1/auth/ldap/login', json={'username': 'erika', 'password': 'secret'})


def test_env_ldap_secret_is_used_for_the_env_endpoint(client, env, binds):
    assert _ldap_login(client).status_code == 200
    assert binds == [('dc.example.com', 636, True, ENV['ldap_bind_dn'], 'env-ldap-secret')]


@pytest.mark.parametrize(
    'change',
    [{'ldap_host': 'attacker.example'}, {'ldap_port': 389}, {'ldap_bind_dn': 'CN=other,DC=example,DC=com'}],
)
def test_env_ldap_secret_is_never_sent_to_another_endpoint(client, env, binds, login, make_user, change):
    headers = login(make_user(UserRole.admin).username)
    r = client.put('/api/v1/admin/sso', json=change, headers=headers)
    assert r.status_code == 200, r.text
    assert r.json()['ldap_bind_password_from_env'] is False
    _ldap_login(client)
    assert binds and all(b[4] == '' for b in binds), binds


def test_changing_the_base_dn_keeps_the_env_secret(client, env, binds, login, make_user):
    headers = login(make_user(UserRole.admin).username)
    r = client.put('/api/v1/admin/sso', json={'ldap_base_dn': 'OU=Staff,DC=example,DC=com'}, headers=headers)
    assert r.json()['ldap_bind_password_from_env'] is True
    _ldap_login(client)
    assert binds[0][4] == 'env-ldap-secret'


def test_env_azure_secret_only_for_the_env_app(db, env):
    assert sso_config.load(db).azure_client_secret == 'env-azure-secret'
    row = sso_config.org_row(db)
    row.sso_azure_tenant_id = TENANT
    db.flush()
    assert sso_config.load(db).azure_client_secret == ''
    row.sso_azure_tenant_id = None
    row.sso_azure_client_id = 'other-client'
    db.flush()
    assert sso_config.load(db).azure_client_secret == ''
    db.rollback()


def test_moving_the_ldap_endpoint_clears_the_stored_secret(client, env, binds, login, make_user):
    headers = login(make_user(UserRole.admin).username)
    put = lambda body: client.put('/api/v1/admin/sso', json=body, headers=headers)  # noqa: E731
    assert put({'ldap_bind_password': 'stored'}).json()['ldap_bind_password_set'] is True
    # Not bound fields: kept
    assert put({'ldap_base_dn': 'OU=x,DC=example,DC=com'}).json()['ldap_bind_password_set'] is True
    # The same host again: no change, kept
    assert put({'ldap_host': 'dc.example.com'}).json()['ldap_bind_password_set'] is True
    out = put({'ldap_host': 'attacker.example'}).json()
    assert out['ldap_bind_password_set'] is False and out['ldap_bind_password_from_env'] is False
    _ldap_login(client)
    assert binds[-1][0] == 'attacker.example' and binds[-1][4] == ''
    # A new secret in the same request is kept
    out = put({'ldap_port': 389, 'ldap_bind_password': 'for-389'}).json()
    assert out['ldap_bind_password_set'] is True
    _ldap_login(client)
    assert binds[-1][1:] == (389, False, ENV['ldap_bind_dn'], 'for-389')
    # "" (keep) is no new secret
    assert put({'ldap_bind_dn': 'CN=x', 'ldap_bind_password': ''}).json()['ldap_bind_password_set'] is False


def test_moving_the_azure_app_clears_the_stored_secret(client, env, login, make_user):
    headers = login(make_user(UserRole.admin).username)
    put = lambda body: client.put('/api/v1/admin/sso', json=body, headers=headers)  # noqa: E731
    assert put({'azure_client_secret': 'stored'}).json()['azure_client_secret_set'] is True
    assert put({'ldap_host': 'x.example'}).json()['azure_client_secret_set'] is True
    out = put({'azure_tenant_id': TENANT}).json()
    assert out['azure_client_secret_set'] is False and out['azure_client_secret_from_env'] is False
    assert put({'azure_client_secret': 'again'}).json()['azure_client_secret_set'] is True
    assert put({'azure_client_id': CLIENT_B}).json()['azure_client_secret_set'] is False
    out = put({'azure_client_id': CLIENT_C, 'azure_client_secret': 'new'}).json()
    assert out['azure_client_secret_set'] is True


@pytest.mark.parametrize(
    ('tenant', 'status'),
    [
        (TENANT, 200),
        ('contoso.onmicrosoft.com', 200),
        ('', 200),
        ('evil.example/../x', 422),
        ('tenant id', 422),
        ('common?x=1', 422),
        ('no-dot', 422),
    ],
)
def test_azure_tenant_id_is_validated(client, login, make_user, tenant, status):
    headers = login(make_user(UserRole.admin).username)
    assert client.put('/api/v1/admin/sso', json={'azure_tenant_id': tenant}, headers=headers).status_code == status


@pytest.mark.parametrize(
    ('client_id', 'status'),
    [
        (CLIENT_B, 200),
        ('', 200),
        ('x&redirect_uri=https://evil.example', 422),
        ('env-client', 422),
        (CLIENT_B + '#', 422),
    ],
)
def test_azure_client_id_is_validated(client, login, make_user, client_id, status):
    headers = login(make_user(UserRole.admin).username)
    r = client.put('/api/v1/admin/sso', json={'azure_client_id': client_id}, headers=headers)
    assert r.status_code == status
