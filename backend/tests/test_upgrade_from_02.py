# Upgrade of a seeded 0.2 database (revision 0012_siem) to head, the way
# installs run it (app.cli migrate), checked through the app and the catalog.
#
# One seed per module: the tests only add rows (an event, audit entries) and
# compare against the counts taken right after the upgrade.

import uuid
from datetime import UTC, datetime

import pyotp
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from alembic import command
from app.cli import main as cli
from app.core import migrations
from app.main import app
from app.models.models import SiemIntegration
from app.siem import credentials
from tests import seed_02
from tests.conftest import org_session
from tests.dbschema import drop_schema, upgrade_head
from tests.dbschema import owner_engine as engine

# Tables of 0.2 that belong to an organisation from 0.3 on
TENANT_TABLES_02 = (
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
)


@pytest.fixture(scope='module')
def upgraded():
    drop_schema()
    cfg = migrations.alembic_config()
    command.upgrade(cfg, seed_02.REVISION)
    with engine.begin() as conn:
        manifest = seed_02.seed(conn)
    with engine.connect() as conn:
        manifest['assignments_before'] = [
            tuple(r)
            for r in conn.execute(
                text('SELECT user_id, device_id, assigned_by, assigned_at FROM viewer_device_assignments')
            )
        ]
        manifest['roles_before'] = dict(conn.execute(text('SELECT id, role::text FROM users')).all())
    assert cli(['migrate']) == 0
    with engine.connect() as conn:
        manifest['counts_after'] = seed_02.counts(conn)
    yield manifest
    # Back to the empty session schema for the other modules
    drop_schema()
    upgrade_head()


@pytest.fixture(autouse=True)
def _clean_db():
    """Overrides the per-test TRUNCATE of conftest: the seed is shared by the module.
    Only the rate limit counters are reset (logins of several tests add up)."""
    with engine.begin() as conn:
        conn.execute(text('DELETE FROM rate_limit_hits'))
    yield


@pytest.fixture(scope='module')
def client(upgraded):
    with TestClient(app) as c:
        yield c


def _login(client, manifest, username) -> dict:
    body = {'username': username, 'password': manifest['password']}
    if username == manifest['totp_user']:
        body['totp_code'] = pyotp.TOTP(manifest['totp_secret']).now()
    r = client.post('/api/v1/auth/login', json=body)
    assert r.status_code == 200, r.text
    assert r.json().get('access_token'), r.text
    return {'Authorization': f'Bearer {r.json()["access_token"]}'}


def _count(table: str) -> int:
    with engine.connect() as conn:
        return conn.execute(text(f'SELECT count(*) FROM {table}')).scalar_one()


def test_head_reached_and_counts_unchanged(upgraded):
    assert migrations.current_revision() == migrations.head_revision()
    assert upgraded['counts_after'] == upgraded['counts']
    # Every table of the data set has rows
    assert all(upgraded['counts'].values()), upgraded['counts']


def test_every_seeded_user_logs_in(client, upgraded):
    assert sorted(set(upgraded['users'].values())) == sorted(seed_02.ROLES)
    for username in upgraded['users']:
        _login(client, upgraded, username)


def test_totp_user_needs_the_code(client, upgraded):
    r = client.post('/api/v1/auth/login', json={'username': upgraded['totp_user'], 'password': upgraded['password']})
    assert r.status_code == 200 and r.json().get('totp_required') is True
    assert not r.json().get('access_token')


def test_old_api_key_ingests_onto_the_same_device(client, upgraded):
    devices = _count('devices')
    events = _count('paste_events')
    body = {
        'device_id': upgraded['device']['raw_id'],
        'events': [
            {
                'ts': datetime.now(UTC).isoformat(),
                'url_hash': 'a' * 64,
                'host': 'claude.ai',
                'action': 'blocked',
                'findings': [{'rule_id': 'aws_access_key', 'severity': 'critical'}],
            }
        ],
    }
    for key in (upgraded['api_key'], upgraded['deploy_key']):
        r = client.post('/api/v1/events/batch', json=body, headers={'X-API-Key': key})
        assert r.status_code == 202 and r.json() == {'accepted': 1}, r.text
    assert _count('devices') == devices
    assert _count('paste_events') == events + 2
    with engine.connect() as conn:
        device_of_new = (
            conn.execute(
                text(
                    'SELECT DISTINCT d.device_hash FROM paste_events e '
                    'JOIN devices d ON d.id = e.device_id WHERE e.url_hash = :h'
                ),
                {'h': 'a' * 64},
            )
            .scalars()
            .all()
        )
    assert device_of_new == [upgraded['device']['hash']]


def test_revoked_api_key_stays_revoked(client, upgraded):
    with engine.connect() as conn:
        revoked = conn.execute(text('SELECT count(*) FROM api_keys WHERE NOT is_active')).scalar_one()
    assert revoked == 1
    r = client.get('/api/v1/health', headers={'X-API-Key': upgraded['api_key']})
    assert r.status_code == 200, r.text
    r = client.get('/api/v1/health', headers={'X-API-Key': upgraded['revoked_key']})
    assert r.status_code == 401


def test_revoked_personal_token_stays_revoked(client, upgraded):
    r = client.get('/api/v1/data/stats', headers={'Authorization': f'Bearer {upgraded["revoked_personal_token"]}'})
    assert r.status_code == 401


def test_extension_config_keeps_inactive_rules_off(client, upgraded):
    r = client.get('/api/v1/config', headers={'X-API-Key': upgraded['api_key']})
    assert r.status_code == 200, r.text
    assert [c['name'] for c in r.json()['custom_rules']] == ['Project codenames']
    assert sorted(d['pattern'] for d in r.json()['domain_rules']) == [
        '*.chatgpt.com',
        'claude.ai',
        'intranet.corp.example',
    ]


def test_itsec_reveals_the_same_identity_with_audit(client, upgraded):
    headers = _login(client, upgraded, 'seed-itsec')
    device = upgraded['device']
    with engine.connect() as conn:
        before = conn.execute(
            text("SELECT count(*) FROM audit_log WHERE action = 'identity_viewed' AND target_hash = :h"),
            {'h': device['hash']},
        ).scalar_one()
    r = client.post(f'/api/v1/admin/devices/{device["id"]}/identity', headers=headers)
    assert r.status_code == 200, r.text
    assert r.json() == {'device_hash': device['hash'], 'identity': device['identity']}
    with engine.connect() as conn:
        after = conn.execute(
            text("SELECT count(*) FROM audit_log WHERE action = 'identity_viewed' AND target_hash = :h"),
            {'h': device['hash']},
        ).scalar_one()
    assert after == before + 1


def test_device_list_keeps_hashes_and_hides_identities(client, upgraded):
    r = client.get('/api/v1/admin/devices', headers=_login(client, upgraded, 'seed-itsec'))
    assert r.status_code == 200
    assert {d['device_hash'] for d in r.json()} >= set(upgraded['device_hashes'])
    assert upgraded['device']['identity'] not in r.text


def test_personal_token_reads_stats(client, upgraded):
    r = client.get('/api/v1/data/stats', headers={'Authorization': f'Bearer {upgraded["personal_token"]}'})
    assert r.status_code == 200, r.text
    assert r.json()['total_events'] >= upgraded['counts']['paste_events']


@pytest.mark.parametrize('viewer', ['seed-viewer-a', 'seed-viewer-b'])
def test_viewer_sees_exactly_the_assigned_devices(client, upgraded, viewer):
    r = client.get('/api/v1/data/events?limit=1000', headers=_login(client, upgraded, viewer))
    assert r.status_code == 200, r.text
    assert sorted({ev['device_hash'] for ev in r.json()['items']}) == upgraded['viewer_devices'][viewer]


def test_siem_secret_still_decrypts(upgraded):
    with org_session(uuid.UUID(_default_org())) as db:
        integration = db.get(SiemIntegration, upgraded['siem']['integration_id'])
        assert credentials.get_secret(integration, upgraded['siem']['field']) == upgraded['siem']['secret']


def test_siem_documents_and_stream_carry_the_new_names(upgraded):
    """0018_siem_names: queued 0.2 documents and the former default stream."""
    with engine.connect() as conn:
        payloads = list(conn.execute(text('SELECT payload FROM siem_outbox')).scalars())
        config = conn.execute(
            text('SELECT config FROM siem_integrations WHERE id = :id'), {'id': upgraded['siem']['integration_id']}
        ).scalar_one()
    assert payloads and all('pastegate' not in p and 'antipastar' in p for p in payloads)
    assert {(p['event']['module'], p['event']['dataset'], p['observer']['vendor']) for p in payloads} == {
        ('antipastar', 'antipastar.paste', 'Antipastar')
    }
    assert config['stream_name'] == 'Custom-AntipastarEvents'


def test_settings_and_setup_lock_survive(client, upgraded):
    r = client.get('/api/v1/setup/status')
    assert r.status_code == 200 and r.json().get('needs_setup') is False, r.text
    with engine.connect() as conn:
        lang = conn.execute(text("SELECT value FROM app_settings WHERE key = 'default_lang'")).scalar_one()
    assert lang == upgraded['default_lang']


# ── Tenancy (0013–0015) ───────────────────────────────────────────


def _default_org() -> str:
    with engine.connect() as conn:
        return str(conn.execute(text('SELECT id FROM organizations WHERE is_default')).scalar_one())


def test_one_default_organisation_with_identity_level(upgraded):
    with engine.connect() as conn:
        orgs = conn.execute(text('SELECT slug, kind, status, reporting_level, is_default FROM organizations')).all()
        settings_rows = conn.execute(text('SELECT * FROM org_settings')).mappings().all()
    # The seed stores identities: the upgraded installation keeps sending them
    assert [tuple(o) for o in orgs] == [('default', 'customer', 'active', 'identity', True)]
    assert len(settings_rows) == 1
    assert settings_rows[0]['org_id'] == uuid.UUID(_default_org())
    assert settings_rows[0]['event_retention_days'] is None
    assert settings_rows[0]['device_retention_days'] is None
    assert settings_rows[0]['audit_retention_days'] is None


@pytest.mark.parametrize('table', TENANT_TABLES_02)
def test_every_row_belongs_to_the_default_organisation(upgraded, table):
    with engine.connect() as conn:
        org_ids = conn.execute(text(f'SELECT DISTINCT org_id::text FROM {table}')).scalars().all()
    assert org_ids == [_default_org()]


def test_non_viewers_get_one_org_assignment_of_their_role(upgraded):
    with engine.connect() as conn:
        rows = conn.execute(
            text("SELECT user_id, role::text, org_id::text FROM role_assignments WHERE scope_type = 'org'")
        ).all()
    expected = {uid: role for uid, role in upgraded['roles_before'].items() if role != 'viewer'}
    assert len(rows) == len(expected)
    assert {uid: role for uid, role, _ in rows} == expected
    assert {org for *_, org in rows} == {_default_org()}


def test_viewer_assignments_map_one_to_one(upgraded):
    with engine.connect() as conn:
        rows = conn.execute(
            text("SELECT user_id, scope_id, granted_by, granted_at FROM role_assignments WHERE scope_type = 'device'")
        ).all()
        roles = conn.execute(text("SELECT DISTINCT role::text FROM role_assignments WHERE scope_type <> 'org'")).all()
        group_scoped = conn.execute(text("SELECT count(*) FROM role_assignments WHERE scope_type = 'group'")).scalar()
    assert sorted(tuple(r) for r in rows) == sorted(upgraded['assignments_before'])
    assert roles == [('viewer',)]
    assert group_scoped == 0


# ── Row-level security (0016) ─────────────────────────────────────


def test_app_runs_as_the_app_login_after_the_upgrade(client, upgraded):
    from app.core import dbcheck
    from app.core.config import get_settings
    from app.core.database import engine as app_engine

    report = dbcheck.check(app_engine)
    assert report['ok'], report
    assert report['user'] == get_settings().app_role
    with engine.connect() as conn:
        assert conn.execute(text('SELECT current_user')).scalar() != report['user']


# ── Data keys (app.cli migrate, after Alembic) ────────────────────


def test_default_org_key_holds_the_keys_of_02(upgraded):
    from app.core import keys
    from app.core.config import get_settings

    with engine.connect() as conn:
        rows = conn.execute(text('SELECT org_id::text, version, provider, retired_at FROM org_keys')).all()
    assert [tuple(r) for r in rows] == [(_default_org(), 1, 'local', None)]
    with org_session(uuid.UUID(_default_org())) as db:
        version, key = keys.current_key(db)
    assert version == 1
    assert key.hmac_key == get_settings().hmac_salt.encode()
    assert key.enc_key == keys.legacy_data_key(get_settings().hmac_salt).enc_key


def test_after_the_upgrade_hmac_salt_is_not_used(client, upgraded, monkeypatch):
    """Same device row and same identity with a different HMAC_SALT: the app
    reads the default organisation's data key only."""
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), 'hmac_salt', 'not-the-salt-' + '0' * 51)
    devices = _count('devices')
    body = {
        'device_id': upgraded['device']['raw_id'],
        'identity': upgraded['device']['identity'],
        'events': [
            {
                'ts': datetime.now(UTC).isoformat(),
                'url_hash': 'e' * 64,
                'host': 'claude.ai',
                'action': 'blocked',
                'findings': [{'rule_id': 'aws_access_key', 'severity': 'critical'}],
            }
        ],
    }
    r = client.post('/api/v1/events/batch', json=body, headers={'X-API-Key': upgraded['api_key']})
    assert r.status_code == 202, r.text
    assert _count('devices') == devices
    with engine.connect() as conn:
        identity_enc = conn.execute(
            text('SELECT identity_enc FROM devices WHERE device_hash = :h'), {'h': upgraded['device']['hash']}
        ).scalar_one()
    # Unchanged identity: the blob of 0.2 is kept (it opens with the org key)
    assert not identity_enc.startswith('k')
    r = client.post(
        f'/api/v1/admin/devices/{upgraded["device"]["id"]}/identity', headers=_login(client, upgraded, 'seed-itsec')
    )
    assert r.json()['identity'] == upgraded['device']['identity']


def test_migrate_again_keeps_the_data_keys(upgraded):
    with engine.connect() as conn:
        before = conn.execute(text('SELECT * FROM org_keys')).all()
    assert cli(['migrate']) == 0
    with engine.connect() as conn:
        assert conn.execute(text('SELECT * FROM org_keys')).all() == before
