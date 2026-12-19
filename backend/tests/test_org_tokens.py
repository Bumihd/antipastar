# Tokens bound to an organisation (block D): JWT and personal tokens carry
# one organisation, the login with several organisations, the switch, and
# SSO per organisation.

import sys
from datetime import timedelta
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import select, text

from app.core.config import get_settings
from app.core.security import create_access_token, decode_token
from app.models.models import AccessToken, OrgMember, RoleAssignment, UserRole
from tests.conftest import PASSWORD, add_user, default_org, org_session
from tests.dbschema import owner_engine
from tests.tenancy.conftest import add_org
from tests.test_sso import _fake_ldap3

R = UserRole
ORG = 'X-Antipastar-Org'


@pytest.fixture
def multi(monkeypatch):
    monkeypatch.setattr(get_settings(), 'multi_tenant', True)


@pytest.fixture
def two_orgs():
    """Default organisation A and organisation B, and an account in both:
    admin in A, itsec in B."""
    a, b = default_org(), add_org('b')
    user = add_user(a, R.admin, username='both')
    with org_session(b) as db:
        db.add(OrgMember(user_id=user.id))
        db.flush()
        db.add(RoleAssignment(user_id=user.id, role=R.itsec, scope_type='org'))
        db.commit()
    return {'a': a, 'b': b, 'user': user}


def _bearer(token: str) -> dict:
    return {'Authorization': f'Bearer {token}'}


# ── JWT and personal tokens ───────────────────────────────────────


def test_the_jwt_names_its_organisation(client, login, make_user):
    headers = login(make_user(R.admin).username)
    claims = decode_token(headers['Authorization'].split()[1])
    assert claims['org'] == str(default_org()) and claims['auth'] == 'local'


def test_a_token_of_org_a_is_refused_in_a_request_for_org_b(client, login, two_orgs):
    headers = login('both')
    assert client.get('/api/v1/admin/events', headers={**headers, ORG: str(two_orgs['a'])}).status_code == 200
    r = client.get('/api/v1/admin/events', headers={**headers, ORG: str(two_orgs['b'])})
    assert r.status_code == 401 and 'another organisation' in r.json()['detail']
    assert client.get('/api/v1/admin/events', headers={**headers, ORG: 'not-a-uuid'}).status_code == 401


def test_a_jwt_without_organisation_is_refused(client, make_user):
    token, _jti = create_access_token(make_user(R.admin).username)
    assert client.get('/api/v1/auth/me', headers=_bearer(token)).status_code == 401


def test_a_jwt_for_an_organisation_of_which_the_user_is_no_member(client, make_user):
    b = add_org('b')
    token, _jti = create_access_token(make_user(R.admin).username, claims={'org': str(b)})
    assert client.get('/api/v1/auth/me', headers=_bearer(token)).status_code == 401


def test_a_personal_token_belongs_to_its_organisation(client, db, login, two_orgs):
    headers = login('both')
    raw = client.post('/api/v1/tokens', json={'name': 'Grafana'}, headers=headers).json()['token']
    assert db.scalar(select(AccessToken.org_id)) == two_orgs['a']
    assert client.get('/api/v1/data/stats', headers={**_bearer(raw), ORG: str(two_orgs['a'])}).status_code == 200
    assert client.get('/api/v1/data/stats', headers={**_bearer(raw), ORG: str(two_orgs['b'])}).status_code == 401


def test_a_suspended_organisation_refuses_its_tokens(client, login, two_orgs, multi):
    headers = login('both', org_id=str(two_orgs['b']))
    with owner_engine.begin() as conn:
        conn.execute(text("UPDATE organizations SET status = 'suspended' WHERE id = :b"), {'b': two_orgs['b']})
    assert client.get('/api/v1/auth/me', headers=headers).status_code == 401


# ── Login with several organisations ──────────────────────────────


def test_without_multi_tenant_the_login_uses_the_default_organisation(client, two_orgs):
    r = client.post('/api/v1/auth/login', json={'username': 'both', 'password': PASSWORD})
    assert r.status_code == 200 and r.json()['org_required'] is False
    assert decode_token(r.json()['access_token'])['org'] == str(two_orgs['a'])


def test_several_organisations_are_chosen_after_the_login(client, two_orgs, multi):
    r = client.post('/api/v1/auth/login', json={'username': 'both', 'password': PASSWORD})
    body = r.json()
    assert r.status_code == 200 and body['access_token'] == '' and body['org_required'] is True
    assert [o['id'] for o in body['orgs']] == [str(two_orgs['a']), str(two_orgs['b'])]
    assert body['orgs'][1]['name'] == 'Org b'
    # The select token is no session token
    assert client.get('/api/v1/auth/me', headers=_bearer(body['select_token'])).status_code == 401

    choice = {'select_token': body['select_token'], 'org_id': str(two_orgs['b'])}
    r = client.post('/api/v1/auth/select-org', json=choice)
    assert r.status_code == 200 and r.json()['role'] == 'itsec' and r.json()['org_id'] == str(two_orgs['b'])
    me = client.get('/api/v1/auth/me', headers=_bearer(r.json()['access_token'])).json()
    assert me['org']['id'] == str(two_orgs['b']) and me['roles'] == ['itsec'] and me['multi_tenant'] is True
    # Used once
    assert client.post('/api/v1/auth/select-org', json=choice).status_code == 401


def test_the_login_can_name_the_organisation(client, two_orgs, multi):
    body = {'username': 'both', 'password': PASSWORD, 'org_id': str(two_orgs['b'])}
    r = client.post('/api/v1/auth/login', json=body)
    assert r.status_code == 200 and decode_token(r.json()['access_token'])['org'] == str(two_orgs['b'])
    other = add_org('c')
    r = client.post('/api/v1/auth/login', json={**body, 'org_id': str(other)})
    assert r.status_code == 403 and not r.json().get('access_token')


def test_select_org_only_for_a_member(client, two_orgs, multi):
    token = client.post('/api/v1/auth/login', json={'username': 'both', 'password': PASSWORD}).json()['select_token']
    r = client.post('/api/v1/auth/select-org', json={'select_token': token, 'org_id': str(add_org('c'))})
    assert r.status_code == 403


def test_switch_issues_a_token_of_the_other_organisation(client, login, two_orgs, multi):
    headers = login('both', org_id=str(two_orgs['a']))
    orgs = client.get('/api/v1/auth/orgs', headers=headers).json()
    assert [o['id'] for o in orgs] == [str(two_orgs['a']), str(two_orgs['b'])]
    r = client.post('/api/v1/auth/switch-org', json={'org_id': str(two_orgs['b'])}, headers=headers)
    assert r.status_code == 200
    me = client.get('/api/v1/auth/me', headers=_bearer(r.json()['access_token'])).json()
    assert me['org']['id'] == str(two_orgs['b']) and me['role'] == 'itsec'
    # The switch is audited in the organisation switched to
    with org_session(two_orgs['b']) as db:
        from app.models.models import AuditLog

        assert db.scalar(select(AuditLog.action).where(AuditLog.action == 'org_switched')) == 'org_switched'
    # The token of the previous organisation is revoked by the switch
    assert client.get('/api/v1/auth/me', headers=headers).status_code == 401
    headers = _bearer(r.json()['access_token'])
    r = client.post('/api/v1/auth/switch-org', json={'org_id': str(add_org('c'))}, headers=headers)
    assert r.status_code == 403


# ── SSO per organisation ──────────────────────────────────────────


def _ldap_settings(org, host='dc.b.example') -> None:
    with owner_engine.begin() as conn:
        conn.execute(
            text(
                "UPDATE org_settings SET sso_ldap_host = :h, sso_ldap_base_dn = 'DC=b', sso_ldap_bind_dn = 'CN=svc' "
                'WHERE org_id = :org'
            ),
            {'h': host, 'org': org},
        )


@pytest.fixture
def ldap(monkeypatch):
    monkeypatch.setitem(sys.modules, 'ldap3', _fake_ldap3())


def _grants(org, username) -> list[tuple]:
    with owner_engine.connect() as conn:
        return [
            tuple(r)
            for r in conn.execute(
                text(
                    'SELECT r.role::text, r.scope_type FROM role_assignments r JOIN users u ON u.id = r.user_id '
                    'WHERE r.org_id = :org AND u.username = :name'
                ),
                {'org': org, 'name': username},
            )
        ]


def test_ldap_of_org_b_grants_only_in_org_b(client, ldap, multi):
    b = add_org('b')
    _ldap_settings(b)
    r = client.post('/api/v1/auth/ldap/login', json={'username': 'erika', 'password': 'secret', 'org_id': str(b)})
    assert r.status_code == 200, r.text
    claims = decode_token(r.json()['access_token'])
    assert (claims['org'], claims['auth'], r.json()['role']) == (str(b), f'sso:{b}', 'itsec')
    assert _grants(b, 'erika') == [('itsec', 'org')]
    assert _grants(default_org(), 'erika') == []
    with owner_engine.connect() as conn:
        assert conn.execute(text('SELECT org_id FROM org_members')).scalars().all() == [b]


def test_ldap_of_org_b_cannot_take_over_an_account_of_org_a(client, make_user, ldap, multi):
    b = add_org('b')
    _ldap_settings(b)
    make_user(R.admin, username='erika')  # an account of A with the directory's name
    r = client.post('/api/v1/auth/ldap/login', json={'username': 'erika', 'password': 'secret', 'org_id': str(b)})
    assert r.status_code == 403 and 'access_token' not in r.json()
    assert _grants(b, 'erika') == []
    assert _grants(default_org(), 'erika') == [('admin', 'org')]


def test_an_sso_session_stays_in_its_organisation(client, two_orgs, ldap, multi):
    """The account is a member of A and B; signed in through B's directory it
    cannot switch to A (A's own sign-in decides about A)."""
    _ldap_settings(two_orgs['b'])
    with owner_engine.begin() as conn:
        conn.execute(text("UPDATE users SET username = 'erika' WHERE username = 'both'"))
    r = client.post(
        '/api/v1/auth/ldap/login', json={'username': 'erika', 'password': 'secret', 'org_id': str(two_orgs['b'])}
    )
    assert r.status_code == 200, r.text
    headers = _bearer(r.json()['access_token'])
    r = client.post('/api/v1/auth/switch-org', json={'org_id': str(two_orgs['a'])}, headers=headers)
    assert r.status_code == 403
    # A's assignments are untouched by B's directory
    assert _grants(two_orgs['a'], 'erika') == [('admin', 'org')]


def test_the_env_fallback_is_only_for_the_default_organisation(client, ldap, monkeypatch, multi):
    for name, value in {'ldap_host': 'dc.example.com', 'ldap_base_dn': 'DC=example', 'ldap_bind_dn': 'CN=svc'}.items():
        monkeypatch.setattr(get_settings(), name, value)
    b = add_org('b')
    r = client.post('/api/v1/auth/ldap/login', json={'username': 'erika', 'password': 'secret', 'org_id': str(b)})
    assert r.status_code == 503
    r = client.post('/api/v1/auth/ldap/login', json={'username': 'erika', 'password': 'secret'})
    assert r.status_code == 200 and decode_token(r.json()['access_token'])['org'] == str(default_org())


def test_azure_state_carries_the_organisation(client, multi):
    b = add_org('b')
    with owner_engine.begin() as conn:
        conn.execute(
            text("UPDATE org_settings SET sso_azure_tenant_id = 'tid', sso_azure_client_id = 'cid' WHERE org_id = :b"),
            {'b': b},
        )
    r = client.get(f'/api/v1/auth/azure/login?org={b}', follow_redirects=False)
    assert r.status_code == 307 and 'login.microsoftonline.com/tid/' in r.headers['location']
    state = r.headers['location'].split('state=')[1]
    assert b.hex in state
    # A state whose organisation was changed is refused
    forged = state.replace(b.hex, default_org().hex)
    assert client.get(f'/api/v1/auth/azure/callback?code=x&state={forged}').status_code == 400
    assert client.get('/api/v1/auth/azure/login', follow_redirects=False).status_code == 503


def test_azure_login_url_encodes_stored_values(client, multi):
    """Stored values (written before validation existed, or from .env) cannot
    add or replace parameters of the authorize URL."""
    b = add_org('b')
    with owner_engine.begin() as conn:
        conn.execute(
            text('UPDATE org_settings SET sso_azure_tenant_id = :t, sso_azure_client_id = :c WHERE org_id = :b'),
            {'b': b, 't': 'tid/../common?x=1', 'c': 'x&redirect_uri=https://evil.example&scope=all'},
        )
    r = client.get(f'/api/v1/auth/azure/login?org={b}', follow_redirects=False)
    assert r.status_code == 307
    url = urlsplit(r.headers['location'])
    assert url.netloc == 'login.microsoftonline.com'
    assert url.path == '/tid%2F..%2Fcommon%3Fx%3D1/oauth2/v2.0/authorize'
    query = parse_qs(url.query, strict_parsing=True)
    assert query['client_id'] == ['x&redirect_uri=https://evil.example&scope=all']
    assert query['redirect_uri'] == [f'{get_settings().server_url}/api/v1/auth/azure/callback']
    assert len(query['scope']) == 1 and 'all' not in query['scope'][0].split()
    assert sorted(query) == ['client_id', 'redirect_uri', 'response_mode', 'response_type', 'scope', 'state']


def test_sso_settings_per_organisation(client, login, make_user):
    headers = login(make_user(R.admin).username)
    body = {'ldap_host': 'dc.example.org', 'ldap_port': 389, 'ldap_bind_password': 's3cret'}
    r = client.put('/api/v1/admin/sso', json=body, headers=headers)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out['ldap_host'] == 'dc.example.org' and out['ldap_bind_password_set'] is True
    assert 's3cret' not in r.text and out['env_fallback'] is True
    # Omitted secret: kept; null: removed
    r = client.put('/api/v1/admin/sso', json={'ldap_base_dn': 'DC=x'}, headers=headers)
    assert r.json()['ldap_bind_password_set']
    r = client.put('/api/v1/admin/sso', json={'ldap_bind_password': None}, headers=headers)
    assert r.json()['ldap_bind_password_set'] is False


def test_expired_select_token_is_refused(client, two_orgs, multi):
    token, _jti = create_access_token('both', expires_delta=timedelta(seconds=-1), claims={'typ': 'org_select'})
    r = client.post('/api/v1/auth/select-org', json={'select_token': token, 'org_id': str(two_orgs['b'])})
    assert r.status_code == 401


def test_an_sso_session_cannot_change_the_global_account_security(client, two_orgs, ldap, multi, login):
    """The account is a member of A and B. A session from B's directory must
    not replace or disable its second factor or change its password: they
    protect the account in A as well."""
    _ldap_settings(two_orgs['b'])
    with owner_engine.begin() as conn:
        conn.execute(text("UPDATE users SET username = 'erika' WHERE username = 'both'"))
    r = client.post(
        '/api/v1/auth/ldap/login', json={'username': 'erika', 'password': 'secret', 'org_id': str(two_orgs['b'])}
    )
    assert r.status_code == 200, r.text
    sso_headers = _bearer(r.json()['access_token'])
    calls = [
        ('/api/v1/auth/totp/setup', {}),
        ('/api/v1/auth/totp/confirm', {'totp_code': '123456'}),
        ('/api/v1/auth/change-password', {'current_password': PASSWORD, 'new_password': 'another-long-password'}),
    ]
    for path, body in calls:
        r = client.post(path, json=body, headers=sso_headers)
        assert r.status_code == 403, (path, r.text)
        assert 'signed in with the Antipastar password' in r.json()['detail']
    with owner_engine.connect() as conn:
        row = conn.execute(text("SELECT totp_secret, password_hash FROM users WHERE username = 'erika'")).one()
    assert row.totp_secret is None
    # A token without the claim is no local session either
    token, _jti = create_access_token('erika', claims={'org': str(two_orgs['b'])})
    assert client.post('/api/v1/auth/totp/setup', headers=_bearer(token)).status_code == 403
    # The password session of the same account may
    local = login('erika', org_id=str(two_orgs['b']))
    assert client.post('/api/v1/auth/totp/setup', headers=local).status_code == 200
