# SIEM integration API (app/api/siem.py): roles, write-only secrets, validation,
# test documents, deletion, a missing INTEGRATIONS_KEY, and the redaction of
# secrets in the worker's error texts.

import json
import logging
import random
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select

from app.core.config import get_settings
from app.models.models import AuditLog, PasteEvent, SiemIntegration, SiemOutbox, UserRole
from app.siem import credentials
from app.siem import worker as w

BASE = '/api/v1/admin/siem'
CLIENT_SECRET = 'Zq8~client-secret-value-0123456789'
KEY_BODY = 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7secretkeyline'
CLIENT_KEY = f'-----BEGIN PRIVATE KEY-----\n{KEY_BODY}\n-----END PRIVATE KEY-----\n'
CLIENT_CERT = '-----BEGIN CERTIFICATE-----\nMIIBcertificate\n-----END CERTIFICATE-----\n'
SECRETS = (CLIENT_SECRET, KEY_BODY)

READ_ROLES = {UserRole.itsec, UserRole.infosec, UserRole.admin, UserRole.dataprivacy}
WRITE_ROLES = {UserRole.itsec, UserRole.infosec}

SENTINEL_CONFIG = {
    'tenant_id': '11111111-2222-3333-4444-555555555555',
    'client_id': '66666666-7777-8888-9999-000000000000',
    'endpoint': 'https://pg-abcd.westeurope-1.ingest.monitor.azure.com/',
    'dcr_immutable_id': 'dcr-' + 'a' * 32,
}


def _syslog(name='Wazuh', **kw):
    return {'name': name, 'kind': 'syslog', 'enabled': True, 'config': {'host': 'siem.example.org', 'port': 6514}, **kw}


def _sentinel(name='Sentinel', **kw):
    body = {'name': name, 'kind': 'sentinel', 'enabled': True, 'config': dict(SENTINEL_CONFIG)}
    body['secrets'] = {'client_secret': CLIENT_SECRET}
    return {**body, **kw}


@pytest.fixture
def headers(make_user, login):
    def _h(role=UserRole.itsec):
        return login(make_user(role).username)

    return _h


@pytest.fixture
def itsec(headers):
    return headers(UserRole.itsec)


def _create(client, h, body):
    r = client.post(f'{BASE}/integrations', headers=h, json=body)
    assert r.status_code == 201, r.text
    return r.json()


def _integ(db, integration_id) -> SiemIntegration:
    db.expire_all()
    return db.get(SiemIntegration, uuid.UUID(integration_id))


def _rows(db, integration_id=None) -> list[SiemOutbox]:
    db.expire_all()
    q = select(SiemOutbox).order_by(SiemOutbox.id)
    if integration_id:
        q = q.where(SiemOutbox.integration_id == uuid.UUID(integration_id))
    return db.scalars(q).all()


def _no_secret_in(text: str) -> None:
    for secret in SECRETS:
        assert secret not in text


def _audit_dump(db) -> str:
    db.expire_all()
    return json.dumps(
        [
            {c.name: str(getattr(a, c.name)) for c in AuditLog.__table__.columns}
            for a in db.scalars(select(AuditLog)).all()
        ]
    )


# ── Roles ─────────────────────────────────────────────────────────


@pytest.mark.parametrize('role', list(UserRole))
def test_read_endpoints_by_role(client, headers, role, db):
    db.add(SiemIntegration(name='x', kind='file', config={}))
    db.commit()
    h = headers(role)
    expected = 200 if role in READ_ROLES else 403
    assert client.get(f'{BASE}/integrations', headers=h).status_code == expected
    assert client.get(f'{BASE}/kinds', headers=h).status_code == expected


@pytest.mark.parametrize('role', list(UserRole))
def test_write_endpoints_by_role(client, headers, role, db):
    integ = SiemIntegration(name='x', kind='file', enabled=True, config={})
    db.add(integ)
    db.commit()
    h = headers(role)
    allowed = role in WRITE_ROLES
    body = {'name': 'y', 'kind': 'file'}
    r = client.post(f'{BASE}/integrations', headers=h, json=body)
    assert r.status_code == (201 if allowed else 403)
    r = client.put(f'{BASE}/integrations/{integ.id}', headers=h, json={'name': 'x', 'kind': 'file', 'enabled': True})
    assert r.status_code == (200 if allowed else 403)
    r = client.post(f'{BASE}/integrations/{integ.id}/test', headers=h)
    assert r.status_code == (202 if allowed else 403)
    r = client.delete(f'{BASE}/integrations/{integ.id}', headers=h)
    assert r.status_code == (204 if allowed else 403)
    if not allowed:
        assert db.scalar(select(func.count()).select_from(SiemOutbox)) == 0
        assert db.scalar(select(func.count()).select_from(SiemIntegration)) == 1


def test_endpoints_require_authentication(client):
    some = uuid.uuid4()
    assert client.get(f'{BASE}/integrations').status_code == 401
    assert client.get(f'{BASE}/kinds').status_code == 401
    assert client.post(f'{BASE}/integrations', json=_syslog()).status_code == 401
    assert client.put(f'{BASE}/integrations/{some}', json=_syslog()).status_code == 401
    assert client.delete(f'{BASE}/integrations/{some}').status_code == 401
    assert client.post(f'{BASE}/integrations/{some}/test').status_code == 401


# ── Create / list ─────────────────────────────────────────────────


def test_create_and_list(client, itsec, headers, db):
    created = _create(client, itsec, _syslog(min_severity='high', actions=['blocked', 'blocked_hard']))
    assert created['kind'] == 'syslog' and created['enabled'] is True
    assert created['config'] == {'host': 'siem.example.org', 'port': 6514}
    assert created['secrets_set'] == {'tls_client_key': False}
    assert created['min_severity'] == 'high' and created['actions'] == ['blocked', 'blocked_hard']
    assert created['include_url_hash'] is False and created['schema_major'] == 1
    assert created['health']['queued'] == 0 and created['health']['dead'] == 0
    assert created['health']['state'] == 'new' and created['health']['insecure_transport'] is False

    integ = _integ(db, created['id'])
    db.add_all(
        [
            SiemOutbox(integration_id=integ.id, event_id=uuid.uuid4(), payload={}, status=s)
            for s in ('pending', 'pending', 'dead', 'delivered')
        ]
    )
    db.commit()
    listed = client.get(f'{BASE}/integrations', headers=headers(UserRole.dataprivacy)).json()
    assert [i['id'] for i in listed] == [created['id']]
    health = listed[0]['health']
    assert health['queued'] == 2 and health['dead'] == 1
    assert set(health) >= {
        'last_success_at',
        'last_error_at',
        'last_error',
        'consecutive_failures',
        'backoff_until',
        'queued',
        'dead',
    }
    assert listed[0]['created_at'] and listed[0]['updated_at']


def test_defaults_and_stored_config(client, itsec, db):
    created = _create(client, itsec, {'name': '  Local file ', 'kind': 'file'})
    assert created['name'] == 'Local file' and created['enabled'] is False
    assert created['config'] == {} and created['secrets_set'] == {}
    assert created['actions'] == ['blocked', 'blocked_hard', 'allowed'] and created['min_severity'] == 'low'

    # Normalised by the model, only given fields stored
    s = _create(client, itsec, _sentinel())
    assert s['config']['endpoint'] == 'https://pg-abcd.westeurope-1.ingest.monitor.azure.com'
    assert 'stream_name' not in s['config']
    assert _integ(db, s['id']).created_by is not None


def test_kinds_describe_the_forms(client, headers):
    body = client.get(f'{BASE}/kinds', headers=headers(UserRole.admin)).json()
    assert body['secrets_available'] is True
    kinds = {k['kind']: k for k in body['kinds']}
    assert set(kinds) == {'syslog', 'file', 'sentinel'}

    fields = {f['name']: f for f in kinds['syslog']['fields']}
    assert fields['host']['required'] is True and fields['host']['type'] == 'string'
    assert fields['port'] == {**fields['port'], 'type': 'integer', 'minimum': 1, 'maximum': 65535, 'required': True}
    assert fields['transport']['choices'] == ['tls', 'tcp', 'udp'] and fields['transport']['default'] == 'tls'
    assert fields['framing']['nullable'] is True and fields['framing']['choices'] == ['lf', 'octet']
    assert fields['tls_ca_pem']['multiline'] is True and fields['host']['multiline'] is False
    assert kinds['syslog']['secret_fields'] == [
        {'name': 'tls_client_key', 'required': False, 'required_with': 'tls_client_cert_pem'}
    ]
    assert kinds['sentinel']['secret_fields'] == [{'name': 'client_secret', 'required': True, 'required_with': None}]
    assert kinds['file']['secret_fields'] == []
    assert {f['name'] for f in kinds['file']['fields']} == {'filename'}


# ── Secrets ───────────────────────────────────────────────────────


def test_secrets_never_leave_the_server(client, itsec, headers, db):
    s = _create(client, itsec, _sentinel())
    cert_cfg = {'host': 'h.example', 'port': 6514, 'tls_client_cert_pem': CLIENT_CERT}
    first_key = '-----BEGIN EC PRIVATE KEY-----\nfirst-key-value\n-----END EC PRIVATE KEY-----\n'
    t = _create(client, itsec, _syslog(config=cert_cfg, secrets={'tls_client_key': first_key}))
    r = client.put(
        f'{BASE}/integrations/{t["id"]}',
        headers=itsec,
        json=_syslog(config=cert_cfg, secrets={'tls_client_key': CLIENT_KEY}),
    )
    assert r.status_code == 200
    assert s['secrets_set'] == {'client_secret': True} and r.json()['secrets_set'] == {'tls_client_key': True}

    responses = [json.dumps(s), json.dumps(t), r.text]
    for role in READ_ROLES:
        responses.append(client.get(f'{BASE}/integrations', headers=headers(role)).text)
    for text in responses:
        _no_secret_in(text)
    _no_secret_in(_audit_dump(db))

    # Stored encrypted only
    integ = _integ(db, s['id'])
    _no_secret_in(json.dumps(integ.secrets_enc) + json.dumps(integ.config))
    assert credentials.get_secret(integ, 'client_secret') == CLIENT_SECRET
    assert credentials.get_secret(_integ(db, t['id']), 'tls_client_key') == CLIENT_KEY


def test_rejected_secret_is_not_echoed(client, itsec):
    long_secret = CLIENT_SECRET * 2000  # above the length limit
    r = client.post(f'{BASE}/integrations', headers=itsec, json=_sentinel(secrets={'client_secret': long_secret}))
    assert r.status_code == 422
    assert CLIENT_SECRET not in r.text
    r = client.post(f'{BASE}/integrations', headers=itsec, json=[CLIENT_SECRET])
    assert r.status_code == 422 and CLIENT_SECRET not in r.text
    r = client.post(f'{BASE}/integrations', headers=itsec, json=_sentinel(oops=CLIENT_SECRET))
    assert r.status_code == 422 and CLIENT_SECRET not in r.text


def _encrypted_key(fmt: str) -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    private_format = {
        'pkcs8': serialization.PrivateFormat.PKCS8,
        'legacy': serialization.PrivateFormat.TraditionalOpenSSL,
    }
    return (
        ec.generate_private_key(ec.SECP256R1())
        .private_bytes(
            serialization.Encoding.PEM, private_format[fmt], serialization.BestAvailableEncryption(b'pw-0123456789')
        )
        .decode()
    )


@pytest.mark.parametrize(
    ('key', 'message'),
    [
        (
            'pkcs8',
            'The secret "tls_client_key" is a password-protected private key. Password-protected keys are not'
            ' supported: export the key without a password (PEM).',
        ),
        ('legacy', 'The secret "tls_client_key" is a password-protected private key.'),
        ('not-a-key-' + KEY_BODY, 'The secret "tls_client_key" is not a PEM private key'),
        (CLIENT_CERT, 'The secret "tls_client_key" is not a PEM private key'),
        (CLIENT_KEY.replace('END PRIVATE', 'END RSA PRIVATE'), 'The secret "tls_client_key" is not a PEM private key'),
    ],
)
def test_unusable_client_key_is_rejected(client, itsec, db, key, message):
    key = _encrypted_key(key) if key in ('pkcs8', 'legacy') else key
    cert_cfg = {'host': 'h.example', 'port': 6514, 'tls_client_cert_pem': CLIENT_CERT}
    r = client.post(
        f'{BASE}/integrations', headers=itsec, json=_syslog(config=cert_cfg, secrets={'tls_client_key': key})
    )
    assert r.status_code == 422
    assert message in r.json()['detail']
    for line in key.splitlines():
        if line.strip() and not line.startswith('-----'):
            assert line.strip() not in r.text
    assert db.scalar(select(func.count()).select_from(SiemIntegration)) == 0

    # Replacing a usable key by an unusable one is rejected the same way
    t = _create(client, itsec, _syslog(config=cert_cfg, secrets={'tls_client_key': CLIENT_KEY}))
    r = client.put(
        f'{BASE}/integrations/{t["id"]}', headers=itsec, json=_syslog(config=cert_cfg, secrets={'tls_client_key': key})
    )
    assert r.status_code == 422 and message in r.json()['detail']
    assert credentials.get_secret(_integ(db, t['id']), 'tls_client_key') == CLIENT_KEY


def test_encrypted_client_key_message_is_translated(client, itsec):
    cert_cfg = {'host': 'h.example', 'port': 6514, 'tls_client_cert_pem': CLIENT_CERT}
    r = client.post(
        f'{BASE}/integrations',
        headers={**itsec, 'Accept-Language': 'de'},
        json=_syslog(config=cert_cfg, secrets={'tls_client_key': _encrypted_key('pkcs8')}),
    )
    assert r.status_code == 422
    assert r.json()['detail'].startswith('Das Geheimnis "tls_client_key" ist ein passwortgeschützter')


@pytest.mark.parametrize(
    'field,value',
    [
        ('tls_client_cert_pem', CLIENT_CERT + CLIENT_KEY),  # certificate + key bundle
        ('tls_client_cert_pem', CLIENT_KEY.replace('PRIVATE KEY', 'EC PRIVATE KEY')),
        ('tls_ca_pem', CLIENT_CERT + CLIENT_KEY.replace('PRIVATE KEY', 'RSA PRIVATE KEY')),
        (
            'tls_client_cert_pem',
            CLIENT_CERT + f'Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\n{KEY_BODY}\n',
        ),
    ],
)
def test_private_key_in_a_pem_config_field_is_rejected(client, itsec, db, field, value):
    """Config is shown to every read role: a key pasted with the certificate
    would be readable in cleartext."""
    config = {'host': 'h.example', 'port': 6514, field: value}
    secrets = {'tls_client_key': CLIENT_KEY}
    r = client.post(f'{BASE}/integrations', headers=itsec, json=_syslog(config=config, secrets=secrets))
    assert r.status_code == 422
    assert r.json()['detail'].startswith(f'The field "config.{field}" contains a private key.')
    assert KEY_BODY not in r.text and 'MIIBcertificate' not in r.text
    assert db.scalar(select(func.count()).select_from(SiemIntegration)) == 0

    created = _create(client, itsec, _syslog())
    r = client.put(
        f'{BASE}/integrations/{created["id"]}',
        headers={**itsec, 'Accept-Language': 'de'},
        json=_syslog(config=config, secrets=secrets),
    )
    assert r.status_code == 422 and 'privaten Schlüssel' in r.json()['detail'] and KEY_BODY not in r.text
    assert field not in _integ(db, created['id']).config


def test_url_hash_off_strips_it_from_queued_documents(client, itsec, api_key, db):
    """Switching "include URL hash" off also applies to documents still queued
    (ECS document and the Sentinel row built from it); delivered ones and other
    integrations are left as they are."""
    from app.siem.schema import to_sentinel

    raw, _key = api_key
    on = _create(client, itsec, _sentinel(include_url_hash=True))
    other = _create(client, itsec, _syslog(include_url_hash=True))
    assert _post_event(client, raw).status_code == 202
    sent = _rows(db, on['id'])[0]
    assert sent.payload['antipastar']['url_hash'] == 'f' * 64
    sent.status = 'delivered'
    db.commit()
    assert _post_event(client, raw).status_code == 202

    body = _sentinel(include_url_hash=False)
    del body['secrets']
    r = client.put(f'{BASE}/integrations/{on["id"]}', headers=itsec, json=body)
    assert r.status_code == 200 and r.json()['include_url_hash'] is False

    rows = {r.status: r.payload for r in _rows(db, on['id'])}
    assert 'url_hash' not in rows['pending']['antipastar']
    assert rows['pending']['antipastar']['device_hash']  # the rest of the document stays
    assert to_sentinel(rows['pending'])['UrlHash'] is None
    assert rows['delivered']['antipastar']['url_hash'] == 'f' * 64
    assert {r.payload['antipastar']['url_hash'] for r in _rows(db, other['id'])} == {'f' * 64}


def test_secret_keep_replace_clear(client, itsec, db):
    created = _create(client, itsec, _sentinel())
    url = f'{BASE}/integrations/{created["id"]}'
    body = _sentinel()
    del body['secrets']

    def put(**kw):
        return client.put(url, headers=itsec, json={**body, **kw})

    # missing → kept
    r = put(name='Sentinel 2')
    assert r.status_code == 200 and r.json()['secrets_set'] == {'client_secret': True}
    assert credentials.get_secret(_integ(db, created['id']), 'client_secret') == CLIENT_SECRET
    # empty string → kept
    assert put(secrets={'client_secret': ''}).status_code == 200
    assert credentials.get_secret(_integ(db, created['id']), 'client_secret') == CLIENT_SECRET
    # non-empty → replaced
    before = _integ(db, created['id']).updated_at
    r = put(secrets={'client_secret': 'new-secret-value'})
    assert r.status_code == 200
    integ = _integ(db, created['id'])
    assert credentials.get_secret(integ, 'client_secret') == 'new-secret-value'
    assert integ.updated_at > before
    # null → cleared; refused here because Sentinel needs the secret
    r = put(secrets={'client_secret': None})
    assert r.status_code == 422 and 'client_secret' in r.json()['detail']
    assert credentials.has_secret(_integ(db, created['id']), 'client_secret')

    # Syslog: the key may be cleared once no client certificate is configured
    cert_cfg = {'host': 'h.example', 'port': 6514, 'tls_client_cert_pem': CLIENT_CERT}
    sy = _create(client, itsec, _syslog(config=cert_cfg, secrets={'tls_client_key': CLIENT_KEY}))
    assert sy['secrets_set'] == {'tls_client_key': True}
    sy_url = f'{BASE}/integrations/{sy["id"]}'
    r = client.put(sy_url, headers=itsec, json=_syslog(config=cert_cfg, secrets={'tls_client_key': None}))
    assert r.status_code == 422
    r = client.put(sy_url, headers=itsec, json=_syslog(secrets={'tls_client_key': None}))
    assert r.status_code == 200 and r.json()['secrets_set'] == {'tls_client_key': False}
    assert _integ(db, sy['id']).secrets_enc == {}

    entries = db.scalars(select(AuditLog).where(AuditLog.action == 'siem_integration_updated')).all()
    reasons = ' | '.join(e.reason for e in entries)
    assert 'secret client_secret replaced' in reasons and 'secret tls_client_key cleared' in reasons
    _no_secret_in(reasons)
    assert 'new-secret-value' not in reasons


def test_update_without_changes_keeps_updated_at(client, itsec, db):
    created = _create(client, itsec, _syslog())
    before = _integ(db, created['id']).updated_at
    r = client.put(f'{BASE}/integrations/{created["id"]}', headers=itsec, json=_syslog())
    assert r.status_code == 200
    assert _integ(db, created['id']).updated_at == before
    assert db.scalar(select(func.count()).where(AuditLog.action == 'siem_integration_updated')) == 0


def test_update_changes_and_ends_a_pause(client, itsec, db):
    created = _create(client, itsec, _syslog())
    integ = _integ(db, created['id'])
    integ.backoff_until = datetime.now(UTC) + timedelta(hours=1)
    integ.consecutive_failures = 3
    db.commit()
    before = integ.updated_at
    body = _syslog(name='Wazuh EU', config={'host': 'siem.example.org', 'port': 1514, 'transport': 'tcp'})
    r = client.put(f'{BASE}/integrations/{created["id"]}', headers=itsec, json=body)
    assert r.status_code == 200
    out = r.json()
    assert out['name'] == 'Wazuh EU' and out['config']['port'] == 1514
    assert out['health']['insecure_transport'] is True
    integ = _integ(db, created['id'])
    assert integ.updated_at > before and integ.backoff_until is None and integ.consecutive_failures == 3
    reason = db.scalar(select(AuditLog.reason).where(AuditLog.action == 'siem_integration_updated'))
    assert reason == 'syslog: Wazuh EU; changed: name, config.port, config.transport'


# ── Validation ────────────────────────────────────────────────────


@pytest.mark.parametrize(
    'body,status,message',
    [
        (_syslog(config={'port': 6514}), 422, 'Field "config.host" is missing.'),
        (_syslog(config={'host': 'h', 'port': 0}), 422, 'Field "config.port" must be at least 1.'),
        (_syslog(config={'host': 'h', 'port': 1, 'colour': 'red'}), 422, 'Unknown field "config.colour".'),
        (_syslog(config={'host': 'h', 'port': 1, 'transport': 'x'}), 422, 'Invalid value for "config.transport".'),
        (
            _syslog(config={'host': 'h', 'port': 1, 'transport': 'tcp', 'tls_ca_pem': 'x'}),
            422,
            'TLS settings (CA or client certificate) require the transport "tls".',
        ),
        (
            _sentinel(config={**SENTINEL_CONFIG, 'endpoint': 'https://evil.example.com'}),
            422,
            'The endpoint must be an Azure Monitor ingestion host (*.ingest.monitor.azure.com).',
        ),
        (
            _sentinel(config={**SENTINEL_CONFIG, 'endpoint': 'https://x.ingest.monitor.azure.com/path'}),
            422,
            'The endpoint must be https://<host> without a path.',
        ),
        (_sentinel(secrets={}), 422, 'The secret "client_secret" is required.'),
        (_sentinel(secrets={'password': 'x'}), 422, 'Unknown secret "password" for this integration type.'),
        (
            _syslog(config={'host': 'h', 'port': 1, 'tls_client_cert_pem': CLIENT_CERT}),
            422,
            'The secret "tls_client_key" is required.',
        ),
        ({'name': 'f', 'kind': 'file', 'secrets': {'client_secret': 'x'}}, 422, 'Unknown secret "client_secret"'),
        ({'name': 'f', 'kind': 'file', 'config': {'filename': '../etc/passwd'}}, 422, 'config.filename'),
        ({'name': 'f', 'kind': 'splunk'}, 422, 'Invalid value for "kind".'),
        ({'name': '  ', 'kind': 'file'}, 422, '"name"'),
        ({'name': 'f', 'kind': 'file', 'actions': []}, 422, '"actions"'),
        ({'name': 'f', 'kind': 'file', 'actions': ['deleted']}, 422, 'actions[0]'),
        ({'name': 'f', 'kind': 'file', 'min_severity': 'extreme'}, 422, '"min_severity"'),
        ({'name': 'f', 'kind': 'file', 'schema_major': 2}, 422, 'Unknown field "schema_major".'),
        (None, 422, '"body"'),
    ],
)
def test_validation_errors(client, itsec, db, body, status, message):
    r = client.post(f'{BASE}/integrations', headers=itsec, json=body)
    assert r.status_code == status, r.text
    assert message in r.json()['detail']
    assert db.scalar(select(func.count()).select_from(SiemIntegration)) == 0


def test_validation_error_is_translated(client, itsec):
    r = client.post(
        f'{BASE}/integrations',
        headers={**itsec, 'Accept-Language': 'de'},
        json=_sentinel(config={**SENTINEL_CONFIG, 'cloud': 'usgov'}),
    )
    assert r.status_code == 422
    assert r.json()['detail'] == 'Der Endpunkt muss ein Azure-Monitor-Ingestion-Host sein (*.ingest.monitor.azure.us).'


def test_name_must_be_unique(client, itsec):
    _create(client, itsec, _syslog('A'))
    b = _create(client, itsec, _syslog('B'))
    r = client.post(f'{BASE}/integrations', headers=itsec, json=_syslog('A'))
    assert r.status_code == 409 and r.json()['detail'] == 'An integration with this name already exists.'
    r = client.put(f'{BASE}/integrations/{b["id"]}', headers=itsec, json=_syslog('A'))
    assert r.status_code == 409


def test_kind_cannot_change(client, itsec, db):
    created = _create(client, itsec, _syslog())
    r = client.put(f'{BASE}/integrations/{created["id"]}', headers=itsec, json={'name': 'Wazuh', 'kind': 'file'})
    assert r.status_code == 422 and 'cannot be changed' in r.json()['detail']
    assert _integ(db, created['id']).kind == 'syslog'


def test_unknown_integration_is_404(client, itsec):
    some = uuid.uuid4()
    assert client.put(f'{BASE}/integrations/{some}', headers=itsec, json=_syslog()).status_code == 404
    assert client.delete(f'{BASE}/integrations/{some}', headers=itsec).status_code == 404
    assert client.post(f'{BASE}/integrations/{some}/test', headers=itsec).status_code == 404
    assert client.delete(f'{BASE}/integrations/not-a-uuid', headers=itsec).status_code == 422


# ── Test document ─────────────────────────────────────────────────


def test_test_queues_one_marked_document_for_that_integration_only(client, itsec, db):
    a = _create(client, itsec, _syslog('A'))
    b = _create(client, itsec, _syslog('B'))
    integ = _integ(db, a['id'])
    integ.backoff_until = datetime.now(UTC) + timedelta(hours=1)
    db.commit()

    r = client.post(f'{BASE}/integrations/{a["id"]}/test', headers=itsec)
    assert r.status_code == 202
    out = r.json()
    assert out['queued'] is True

    rows = _rows(db)
    assert len(rows) == 1 and str(rows[0].integration_id) == a['id'] and _rows(db, b['id']) == []
    row = rows[0]
    assert row.id == out['outbox_id'] and str(row.event_id) == out['test_id'] and row.status == 'pending'
    doc = row.payload
    assert doc['event']['dataset'] == 'antipastar.test' and doc['event']['kind'] == 'alert'
    assert doc['event']['id'] == out['test_id'] and doc['antipastar']['test'] is True
    assert doc['antipastar']['device_hash'] == 'antipastar-test' and doc['antipastar']['findings'] == []
    assert 'url' not in doc and 'rule' not in doc and 'url_hash' not in doc['antipastar']
    assert doc['message'] == 'Antipastar test event (no real data)' and doc['tags'] == ['antipastar-test']
    assert doc['event']['module'] == 'antipastar' and doc['observer']['product'] == 'Antipastar'
    assert 'pastegate' not in json.dumps(doc).lower()
    assert _integ(db, a['id']).backoff_until is None  # tried at once

    log = db.scalar(select(AuditLog).where(AuditLog.action == 'siem_integration_tested'))
    assert log.target_hash == uuid.UUID(a['id']).hex and out['test_id'] in log.reason
    assert db.scalar(select(func.count()).select_from(PasteEvent)) == 0  # no real event


def test_test_requires_an_enabled_integration(client, itsec, db):
    created = _create(client, itsec, _syslog(enabled=False))
    r = client.post(f'{BASE}/integrations/{created["id"]}/test', headers=itsec)
    assert r.status_code == 409 and r.json()['detail'] == 'The integration is disabled. Enable it to send a test event.'
    assert _rows(db) == []
    assert db.scalar(select(func.count()).where(AuditLog.action == 'siem_integration_tested')) == 0


def test_test_document_is_delivered_by_the_worker(client, itsec, db, tmp_path, monkeypatch):
    import app.siem.transports  # noqa: F401  (registers the transports)

    monkeypatch.setattr(get_settings(), 'siem_file_dir', str(tmp_path))
    created = _create(client, itsec, {'name': 'File', 'kind': 'file', 'enabled': True})
    test_id = client.post(f'{BASE}/integrations/{created["id"]}/test', headers=itsec).json()['test_id']
    worker = w.Worker()
    try:
        assert worker.run_once() == 1
    finally:
        worker.close()
    line = json.loads((tmp_path / 'events.jsonl').read_text())
    assert line['event']['id'] == test_id and line['event']['dataset'] == 'antipastar.test'
    assert _rows(db)[0].status == 'delivered'


# ── Delete ────────────────────────────────────────────────────────


def test_delete_removes_the_queue_of_that_integration(client, itsec, db):
    a = _create(client, itsec, _syslog('A'))
    b = _create(client, itsec, _syslog('B'))
    for integ_id in (a['id'], b['id']):
        db.add_all(
            [
                SiemOutbox(integration_id=uuid.UUID(integ_id), event_id=uuid.uuid4(), payload={}, status=s)
                for s in ('pending', 'dead', 'delivered')
            ]
        )
    db.commit()
    assert client.delete(f'{BASE}/integrations/{a["id"]}', headers=itsec).status_code == 204
    assert _integ(db, a['id']) is None
    assert _rows(db, a['id']) == [] and len(_rows(db, b['id'])) == 3
    log = db.scalar(select(AuditLog).where(AuditLog.action == 'siem_integration_deleted'))
    assert log.reason == 'syslog: A; 3 queued document(s) dropped'
    assert log.target_hash == uuid.UUID(a['id']).hex


def test_audit_entries(client, itsec, db):
    created = _create(client, itsec, _sentinel())
    client.put(f'{BASE}/integrations/{created["id"]}', headers=itsec, json=_sentinel(enabled=False))
    client.put(f'{BASE}/integrations/{created["id"]}', headers=itsec, json=_sentinel(enabled=True))
    client.post(f'{BASE}/integrations/{created["id"]}/test', headers=itsec)
    client.delete(f'{BASE}/integrations/{created["id"]}', headers=itsec)
    actions = db.scalars(select(AuditLog.action).where(AuditLog.action.like('siem_%')).order_by(AuditLog.ts)).all()
    assert actions == [
        'siem_integration_created',
        'siem_integration_updated',
        'siem_integration_updated',
        'siem_integration_tested',
        'siem_integration_deleted',
    ]
    dump = _audit_dump(db)
    _no_secret_in(dump)
    assert SENTINEL_CONFIG['tenant_id'] not in dump  # config values stay out as well


# ── INTEGRATIONS_KEY missing ──────────────────────────────────────


def test_missing_integrations_key(client, itsec, headers, db, monkeypatch):
    stored = _create(client, itsec, _sentinel())
    monkeypatch.setattr(get_settings(), 'integrations_key', '')

    # Reading works, secrets are reported as set
    listed = client.get(f'{BASE}/integrations', headers=headers(UserRole.admin))
    assert listed.status_code == 200 and listed.json()[0]['secrets_set'] == {'client_secret': True}
    assert client.get(f'{BASE}/kinds', headers=itsec).json()['secrets_available'] is False

    # Storing a secret is refused with a clear message
    r = client.post(f'{BASE}/integrations', headers=itsec, json=_sentinel('Other'))
    assert r.status_code == 409 and 'INTEGRATIONS_KEY is not set' in r.json()['detail']
    r = client.put(f'{BASE}/integrations/{stored["id"]}', headers=itsec, json=_sentinel())
    assert r.status_code == 409 and 'INTEGRATIONS_KEY' in r.json()['detail']
    r = client.post(
        f'{BASE}/integrations',
        headers={**itsec, 'Accept-Language': 'fr'},
        json=_sentinel('Other'),
    )
    assert r.status_code == 409 and 'INTEGRATIONS_KEY' in r.json()['detail'] and 'serveur' in r.json()['detail']

    # Everything without a new secret still works
    body = _sentinel(enabled=False)
    del body['secrets']
    assert client.put(f'{BASE}/integrations/{stored["id"]}', headers=itsec, json=body).status_code == 200
    assert _create(client, itsec, _syslog())['secrets_set'] == {'tls_client_key': False}
    syslog_id = client.get(f'{BASE}/integrations', headers=itsec).json()[1]['id']
    r = client.put(f'{BASE}/integrations/{syslog_id}', headers=itsec, json=_syslog(secrets={'tls_client_key': None}))
    assert r.status_code == 200


# ── Ingest is never blocked ───────────────────────────────────────


def _post_event(client, raw):
    body = {
        'device_id': 'device-uuid-1',
        'events': [
            {
                'ts': datetime.now(UTC).isoformat(),
                'url_hash': 'f' * 64,
                'host': 'chat.example.com',
                'action': 'blocked',
                'findings': [{'rule_id': 'aws_access_key', 'severity': 'critical'}],
            }
        ],
    }
    return client.post('/api/v1/events/batch', json=body, headers={'X-API-Key': raw})


def test_ingest_works_while_an_integration_is_misconfigured(client, itsec, api_key, db, monkeypatch, caplog):
    import app.siem.transports  # noqa: F401  (registers the transports)

    raw, _key = api_key
    created = _create(client, itsec, _sentinel())
    # Broken in every way at once: key gone, stored config invalid
    integ = _integ(db, created['id'])
    integ.config = {'endpoint': 'nonsense'}
    db.commit()
    monkeypatch.setattr(get_settings(), 'integrations_key', '')

    assert _post_event(client, raw).status_code == 202
    assert db.scalar(select(func.count()).select_from(PasteEvent)) == 1
    assert len(_rows(db, created['id'])) == 1

    caplog.set_level(logging.DEBUG)
    worker = w.Worker(rng=random.Random(1))
    try:
        assert worker.run_once() == 0
    finally:
        worker.close()
    integ = _integ(db, created['id'])
    assert integ.last_error.startswith('configuration:') and integ.backoff_until is not None
    assert _post_event(client, raw).status_code == 202
    assert db.scalar(select(func.count()).select_from(PasteEvent)) == 2


# ── Redaction in the worker ───────────────────────────────────────


class LeakyTransport:
    """Echoes the integration's secret in every error it reports."""

    batch_size = 10
    mode = 'send'

    def __init__(self, integration):
        secret = credentials.get_secret(integration, 'client_secret')
        key = credentials.get_secret(integration, 'tls_client_key')
        self.leak = f'secret={secret} keyline={KEY_BODY if key else ""}'
        if LeakyTransport.mode == 'factory':
            raise ValueError(f'cannot build: {self.leak}')

    def send(self, documents, deadline=None):
        if LeakyTransport.mode == 'reject':
            return {0: f'refused: {self.leak}'}
        if LeakyTransport.mode == 'permanent':
            raise w.PermanentError(f'HTTP 400 {self.leak}', rejected={0: self.leak})
        raise RuntimeError(f'boom {self.leak}')

    def close(self):
        pass


@pytest.mark.parametrize('mode', ['factory', 'send', 'permanent', 'reject'])
def test_worker_never_stores_or_logs_a_secret(db, monkeypatch, caplog, mode):
    monkeypatch.setitem(w.TRANSPORTS, 'leaky', LeakyTransport)
    monkeypatch.setattr(LeakyTransport, 'mode', mode)
    integ = SiemIntegration(name='leaky', kind='leaky', enabled=True, config={})
    credentials.set_secret(integ, 'client_secret', CLIENT_SECRET)
    credentials.set_secret(integ, 'tls_client_key', CLIENT_KEY)
    db.add(integ)
    db.commit()
    db.add_all([SiemOutbox(integration_id=integ.id, event_id=uuid.uuid4(), payload={'n': i}) for i in range(2)])
    db.commit()

    caplog.set_level(logging.DEBUG)
    worker = w.Worker(rng=random.Random(1))
    try:
        worker.run_once()
    finally:
        worker.close()

    db.expire_all()
    stored = db.get(SiemIntegration, integ.id)
    texts = [stored.last_error or ''] + [r.last_error or '' for r in _rows(db)]
    assert stored.last_error and credentials.REDACTED in stored.last_error
    for text in texts:
        _no_secret_in(text)
    for record in caplog.records:
        _no_secret_in(record.getMessage() + json.dumps(record.__dict__, default=str))


def test_redact_keeps_ordinary_text(db):
    integ = SiemIntegration(name='r', kind='file', config={})
    credentials.set_secret(integ, 'client_secret', CLIENT_SECRET)
    assert credentials.redact(integ, 'HTTP 401 invalid_client') == 'HTTP 401 invalid_client'
    assert credentials.redact(integ, f'x {CLIENT_SECRET} y') == 'x [redacted] y'
    assert credentials.redact(integ, '') == ''
