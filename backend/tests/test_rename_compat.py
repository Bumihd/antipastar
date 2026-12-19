# The product name in one place (app/core/brand.py) and the names of the
# former product name Pastegate that keep working: the org header
# X-Pastegate-Org, API keys pg_…, personal tokens pgr_… and the setup token
# in /var/lib/pastegate. SSO group names: tests/test_sso.py.

import re
import secrets
import uuid
from datetime import UTC, datetime
from urllib.parse import parse_qs, urlsplit

import pytest

from app.api import setup as setup_api
from app.core import brand
from app.core.config import Settings
from app.core.i18n import translate
from app.core.security import generate_access_token, generate_api_key, hash_api_key
from app.main import app
from app.models.models import AccessToken, ApiKey, UserRole
from tests.conftest import default_org

NEW_HEADER, OLD_HEADER = 'X-Antipastar-Org', 'X-Pastegate-Org'


def _bearer(token: str) -> dict:
    return {'Authorization': f'Bearer {token}'}


def _batch():
    return {
        'device_id': 'rename-device',
        'events': [
            {
                'ts': datetime.now(UTC).isoformat(),
                'url_hash': 'a' * 64,
                'host': 'chat.example.com',
                'action': 'blocked',
                'findings': [{'rule_id': 'aws_access_key', 'severity': 'critical'}],
            }
        ],
    }


# ── Central name ──────────────────────────────────────────────────


def test_product_name_is_used_centrally():
    assert brand.PRODUCT_NAME == 'Antipastar' and brand.PRODUCT_SLUG == 'antipastar'
    assert app.title == 'Antipastar API'
    assert Settings.model_fields['server_url'].default == 'https://antipastar.example.com'
    assert Settings.model_fields['siem_file_dir'].default == '/var/log/antipastar'


@pytest.mark.parametrize('lang', ['en', 'de', 'es', 'fr'])
def test_locale_product_placeholder_is_filled(lang):
    msg = translate('auth.local_session_required', lang)
    assert 'Antipastar' in msg and '{product}' not in msg


def test_totp_issuer_is_the_product_name(client, make_user, login):
    r = client.post('/api/v1/auth/totp/setup', headers=login(make_user(UserRole.admin).username))
    assert r.status_code == 200, r.text
    assert parse_qs(urlsplit(r.json()['qr_uri']).query)['issuer'] == ['Antipastar']


# ── Org header ────────────────────────────────────────────────────


@pytest.mark.parametrize('header', [NEW_HEADER, OLD_HEADER, OLD_HEADER.lower()])
def test_org_header_new_and_legacy_name(client, make_user, login, header):
    headers = login(make_user(UserRole.admin).username)
    assert client.get('/api/v1/admin/events', headers={**headers, header: str(default_org())}).status_code == 200
    r = client.get('/api/v1/admin/events', headers={**headers, header: str(uuid.uuid4())})
    assert r.status_code == 401 and 'another organisation' in r.json()['detail']


def test_org_headers_both_present(client, make_user, login):
    headers = login(make_user(UserRole.admin).username)
    org = str(default_org())
    same = {**headers, NEW_HEADER: org, OLD_HEADER: org.upper()}
    assert client.get('/api/v1/admin/events', headers=same).status_code == 200
    # Different values: refused, whichever one matches the token
    for new, old in ((org, str(uuid.uuid4())), (str(uuid.uuid4()), org)):
        r = client.get('/api/v1/admin/events', headers={**headers, NEW_HEADER: new, OLD_HEADER: old})
        assert r.status_code == 400 and 'X-Antipastar-Org' in r.json()['detail']


# ── API keys ──────────────────────────────────────────────────────


def test_new_api_keys_have_the_new_prefix():
    assert re.fullmatch(r'ap_[0-9a-f]{64}', generate_api_key())


def test_legacy_pg_api_key_still_ingests(client, db, make_user):
    raw = 'pg_' + secrets.token_hex(32)
    db.add(ApiKey(user_id=make_user(UserRole.admin).id, name='Old', key_hash=hash_api_key(raw)))
    db.commit()
    assert client.get('/api/v1/health', headers={'X-API-Key': raw}).status_code == 200
    assert client.post('/api/v1/events/batch', json=_batch(), headers={'X-API-Key': raw}).status_code == 202


def test_new_ap_api_key_ingests(client, api_key):
    raw, _key = api_key
    assert raw.startswith('ap_')
    assert client.post('/api/v1/events/batch', json=_batch(), headers={'X-API-Key': raw}).status_code == 202


# ── Personal reporting tokens ─────────────────────────────────────


def test_new_personal_tokens_have_the_new_prefix():
    assert re.fullmatch(r'apr_[0-9a-f]{64}', generate_access_token())


@pytest.fixture
def legacy_token(db, make_user):
    raw = 'pgr_' + secrets.token_hex(32)
    db.add(AccessToken(user_id=make_user(UserRole.management).id, name='Old BI', token_hash=hash_api_key(raw)))
    db.commit()
    return raw


def test_legacy_pgr_token_still_reads_data(client, legacy_token):
    r = client.get('/api/v1/data/stats', headers=_bearer(legacy_token))
    assert r.status_code == 200, r.text


def test_new_apr_token_reads_data(client, make_user, login):
    headers = login(make_user(UserRole.management).username)
    raw = client.post('/api/v1/tokens', json={'name': 'BI'}, headers=headers).json()['token']
    assert raw.startswith('apr_')
    assert client.get('/api/v1/data/stats', headers=_bearer(raw)).status_code == 200


def test_dashboard_endpoints_refuse_both_token_prefixes(client, make_user, login, legacy_token):
    headers = login(make_user(UserRole.management).username)
    new_token = client.post('/api/v1/tokens', json={'name': 'BI'}, headers=headers).json()['token']
    for raw in (new_token, legacy_token):
        assert client.get('/api/v1/auth/me', headers=_bearer(raw)).status_code == 401


def test_unknown_tokens_of_both_prefixes_are_refused(client):
    for prefix in ('apr_', 'pgr_'):
        assert client.get('/api/v1/data/stats', headers=_bearer(prefix + '0' * 64)).status_code == 401


# ── Setup token file ──────────────────────────────────────────────


def test_setup_token_candidates_new_then_legacy():
    assert setup_api.TOKEN_PATHS == ('/var/lib/antipastar/SETUP_TOKEN', '/var/lib/pastegate/SETUP_TOKEN')


def test_setup_token_legacy_path_is_read(tmp_path, monkeypatch):
    new, old = tmp_path / 'antipastar' / 'SETUP_TOKEN', tmp_path / 'pastegate' / 'SETUP_TOKEN'
    old.parent.mkdir()
    old.write_text('legacy-token\n')
    monkeypatch.setattr(setup_api, '_TOKEN_CANDIDATES', ['', str(new), str(old)])
    assert setup_api._token_path() == str(old) and setup_api._read_token() == 'legacy-token'

    # Both present: the new path wins
    new.parent.mkdir()
    new.write_text('new-token\n')
    assert setup_api._read_token() == 'new-token'
