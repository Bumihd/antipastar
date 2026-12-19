# Transactional outbox: queueing in the ingest path, filters, data minimisation,
# encrypted integration secrets and key rotation (CLI).

import json
import uuid
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError

from app.cli import main as cli
from app.core import secretbox
from app.core.config import get_settings
from app.main import app
from app.models.models import (
    AuditLog,
    Device,
    EventAction,
    PasteEvent,
    Severity,
    SiemIntegration,
    SiemOutbox,
    UserRole,
)
from app.siem import credentials
from app.siem import outbox as siem_outbox

IDENTITY = 'alice.liddell@corp.example'
LABEL = 'Alice Liddell, Finance'


def _event(action='blocked', severity='critical', rule='aws_access_key', host='chat.example.com'):
    return {
        'ts': datetime.now(UTC).isoformat(),
        'url_hash': 'f' * 64,
        'host': host,
        'action': action,
        'findings': [{'rule_id': rule, 'severity': severity}] if severity else [],
    }


def _post(client, raw, *events, identity=None):
    body = {'device_id': 'device-uuid-1', 'events': list(events)}
    if identity:
        body['identity'] = identity
    r = client.post('/api/v1/events/batch', json=body, headers={'X-API-Key': raw})
    assert r.status_code == 202, r.text
    return r


@pytest.fixture
def integration(db):
    def _make(name='siem', enabled=True, **kw) -> SiemIntegration:
        integ = SiemIntegration(
            name=name, kind='syslog', enabled=enabled, config={'host': 'siem.example.org', 'port': 6514}, **kw
        )
        db.add(integ)
        db.commit()
        return integ

    return _make


def _rows(db) -> list[SiemOutbox]:
    db.expire_all()
    return db.scalars(select(SiemOutbox).order_by(SiemOutbox.id)).all()


# ── Queueing ──────────────────────────────────────────────────────


def test_event_is_queued_per_enabled_integration(client, api_key, db, integration):
    raw, _ = api_key
    a, b = integration('a'), integration('b')
    integration('off', enabled=False)
    _post(client, raw, _event(), _event())

    rows = _rows(db)
    assert sorted(r.integration_id for r in rows) == sorted([a.id, a.id, b.id, b.id])
    event_ids = set(db.scalars(select(PasteEvent.id)))
    assert {r.event_id for r in rows} == event_ids
    row = rows[0]
    assert row.status == 'pending' and row.attempts == 0 and row.lease_until is None
    assert row.payload['event']['id'] == str(row.event_id)
    assert row.payload['schema_version'] == '1.0'
    assert row.payload['url']['domain'] == 'chat.example.com'


def test_retried_event_is_queued_once(client, api_key, db, integration):
    """A batch retried after a lost response must not reach the SIEM twice."""
    raw, _ = api_key
    integration('a')
    event = {**_event(), 'event_id': str(uuid.uuid4())}
    _post(client, raw, event)
    r = _post(client, raw, event)
    assert r.json() == {'accepted': 0}
    rows = _rows(db)
    assert len(rows) == 1
    assert rows[0].event_id == db.scalar(select(PasteEvent.id))


def test_events_without_event_id_are_all_queued(client, api_key, db, integration):
    raw, _ = api_key
    integration('a')
    _post(client, raw, _event())
    _post(client, raw, _event())
    assert len(_rows(db)) == 2


def test_no_integration_no_rows(client, api_key, db):
    raw, _ = api_key
    _post(client, raw, _event())
    assert _rows(db) == []


def test_filtered_out_events_are_not_queued(client, api_key, db, integration):
    raw, _ = api_key
    integration(min_severity=Severity.high, actions=['blocked', 'blocked_hard'])
    _post(
        client,
        raw,
        _event(severity='critical'),  # queued
        _event(severity='high', action='blocked_hard'),  # queued
        _event(severity='medium'),  # below min_severity
        _event(action='allowed'),  # action not selected
        _event(severity=None),
    )  # no findings
    assert [r.payload['event']['action'] for r in _rows(db)] == ['blocked', 'blocked_hard']


def test_event_without_findings_passes_min_severity_low(client, api_key, db, integration):
    raw, _ = api_key
    integration()
    _post(client, raw, _event(severity=None))
    assert len(_rows(db)) == 1


def test_url_hash_is_opt_in(client, api_key, db, integration):
    raw, _ = api_key
    integration('without')
    integration('with', include_url_hash=True)
    _post(client, raw, _event())
    by_name = {db.get(SiemIntegration, r.integration_id).name: r.payload for r in _rows(db)}
    assert 'url_hash' not in by_name['without']['antipastar']
    assert by_name['with']['antipastar']['url_hash'] == 'f' * 64


def test_identity_label_and_raw_device_id_never_reach_the_payload(client, api_key, db, integration):
    raw, _ = api_key
    integration(include_url_hash=True)
    _post(client, raw, _event(), identity=IDENTITY)
    device = db.scalar(select(Device))
    device.label = LABEL
    db.commit()
    _post(client, raw, _event(), identity=IDENTITY)  # label set before this event

    rows = _rows(db)
    assert len(rows) == 2
    for row in rows:
        text = json.dumps(row.payload).lower()
        for needle in (
            'alice',
            'liddell',
            'finance',
            'corp.example',
            'device-uuid-1',
            'identity',
            'label',
            device.identity_enc.lower()[:16],
        ):
            assert needle not in text, needle
        assert row.payload['antipastar']['device_hash'] == device.device_hash


def test_custom_rule_names_are_not_sent(client, api_key, db, integration):
    raw, _ = api_key
    integration()
    _post(client, raw, _event(rule='custom_1a2b3c4d'))
    payload = _rows(db)[0].payload
    assert payload['rule'] == {'id': 'custom_1a2b3c4d'}
    assert payload['antipastar']['findings'] == [{'rule_id': 'custom_1a2b3c4d', 'severity': 'critical'}]


def test_event_and_outbox_are_one_transaction(api_key, db, integration, monkeypatch):
    """A failure after queueing (e.g. in the commit) takes the queued rows along."""
    raw, _ = api_key
    integration()
    real_enqueue = siem_outbox.enqueue

    def failing_enqueue(session, records):
        real_enqueue(session, records)
        raise RuntimeError('boom')

    monkeypatch.setattr(siem_outbox, 'enqueue', failing_enqueue)
    with TestClient(app, raise_server_exceptions=False) as c:
        r = c.post('/api/v1/events/batch', json={'device_id': 'd', 'events': [_event()]}, headers={'X-API-Key': raw})
    assert r.status_code == 500
    db.expire_all()
    assert db.scalar(select(func.count()).select_from(PasteEvent)) == 0
    assert _rows(db) == []


def test_failing_device_update_is_not_reported_as_siem_error(api_key, db, integration, monkeypatch):
    """N-1: the device update is flushed before enqueue(). A failure there is an
    ingest error, not a SIEM queueing error inside enqueue's savepoint."""
    raw, _ = api_key
    integration()
    with TestClient(app, raise_server_exceptions=False) as c:
        _post(c, raw, _event())
        device = db.scalar(select(Device))
        device.event_count = 2**31 - 1  # the next event overflows the integer column
        db.commit()

        warnings = []
        monkeypatch.setattr(siem_outbox.log, 'warning', lambda *a, **kw: warnings.append(kw.get('extra')))
        body = {'device_id': 'device-uuid-1', 'events': [_event()]}
        r = c.post('/api/v1/events/batch', json=body, headers={'X-API-Key': raw})
    assert r.status_code == 500
    assert warnings == []
    db.expire_all()
    assert db.scalar(select(func.count()).select_from(PasteEvent)) == 1
    assert len(_rows(db)) == 1


# ── Ingest never fails because of the SIEM ────────────────────────


def test_broken_integration_does_not_block_the_healthy_one(client, api_key, db, integration):
    raw, _ = api_key
    broken = integration('broken', schema_major=99)
    healthy = integration('healthy')
    _post(client, raw, _event(), _event())

    assert db.scalar(select(func.count()).select_from(PasteEvent)) == 2
    rows = _rows(db)
    assert len(rows) == 2 and {r.integration_id for r in rows} == {healthy.id}
    db.refresh(broken)
    db.refresh(healthy)
    assert broken.consecutive_failures == 1 and broken.last_error_at is not None
    assert 'unknown schema major version 99' in broken.last_error
    assert healthy.consecutive_failures == 0 and healthy.last_error is None


def test_database_error_while_queueing_keeps_the_events(client, api_key, db, integration, monkeypatch):
    """An error that aborts the SQL transaction (here: missing table) only
    rolls back the savepoint."""
    raw, _ = api_key
    integration()

    def broken_enqueue(session, records):
        session.connection().execute(text('SELECT * FROM siem_outbox_missing'))

    monkeypatch.setattr(siem_outbox, '_enqueue', broken_enqueue)
    r = _post(client, raw, _event(), _event())
    assert r.json() == {'accepted': 2}
    db.expire_all()
    assert db.scalar(select(func.count()).select_from(PasteEvent)) == 2
    assert db.scalar(select(Device)).event_count == 2
    assert _rows(db) == []


def test_outbox_rows_survive_event_retention(client, api_key, db, integration):
    """No FK to paste_events: deleting the event keeps the queued document."""
    raw, _ = api_key
    integration()
    _post(client, raw, _event())
    from app.core.retention import _delete_events

    _delete_events(db, PasteEvent.id.isnot(None))
    db.commit()
    assert len(_rows(db)) == 1


def test_deleting_an_integration_drops_its_queue(client, api_key, db, integration):
    raw, _ = api_key
    integ = integration()
    _post(client, raw, _event())
    db.delete(integ)
    db.commit()
    assert _rows(db) == []


def test_defaults_of_a_new_integration(db):
    integ = SiemIntegration(name='x', kind='file')
    db.add(integ)
    db.commit()
    assert integ.enabled is False and integ.include_url_hash is False
    assert integ.min_severity == Severity.low and integ.schema_major == 1
    assert integ.actions == [a.value for a in EventAction]
    assert integ.secrets_enc == {} and integ.config == {}


# ── Secrets ───────────────────────────────────────────────────────

KEY_OLD = 'c' * 64  # conftest
KEY_NEW = '0123456789abcdef' * 4


def test_secret_roundtrip_and_binding(db, integration):
    a, b = integration('a'), integration('b')
    credentials.set_secret(a, 'client_secret', 's3cr3t')
    db.commit()
    db.expire_all()
    assert credentials.has_secret(a, 'client_secret')
    assert credentials.get_secret(a, 'client_secret') == 's3cr3t'
    assert 's3cr3t' not in json.dumps(a.secrets_enc)

    # A blob copied to another integration or field does not open
    b.secrets_enc = {'client_secret': a.secrets_enc['client_secret']}
    a.secrets_enc = {**a.secrets_enc, 'tls_key': a.secrets_enc['client_secret']}
    with pytest.raises(secretbox.SecretBoxError):
        credentials.get_secret(b, 'client_secret')
    with pytest.raises(secretbox.SecretBoxError):
        credentials.get_secret(a, 'tls_key')

    credentials.clear_secret(a, 'client_secret')
    assert not credentials.has_secret(a, 'client_secret')
    assert credentials.get_secret(a, 'client_secret') is None


def test_set_secret_on_new_integration_assigns_an_id(db):
    integ = SiemIntegration(name='new', kind='sentinel')
    credentials.set_secret(integ, 'client_secret', 'x')
    db.add(integ)
    db.commit()
    assert credentials.get_secret(integ, 'client_secret') == 'x'


def _set_keys(monkeypatch, current, previous=''):
    monkeypatch.setattr(get_settings(), 'integrations_key', current)
    monkeypatch.setattr(get_settings(), 'integrations_key_previous', previous)


def test_cli_rotation(db, integration, monkeypatch, capsys):
    a, b = integration('a'), integration('b')
    credentials.set_secret(a, 'client_secret', 'one')
    credentials.set_secret(b, 'tls_key', 'two')
    db.commit()
    _set_keys(monkeypatch, KEY_NEW, previous=KEY_OLD)

    assert cli(['rotate-integrations-key', '--dry-run']) == 0
    assert '2 secret(s) would be re-encrypted' in capsys.readouterr().out
    db.expire_all()
    assert secretbox.needs_reencrypt(a.secrets_enc['client_secret'], credentials.secret_aad(a.id, 'client_secret'))

    assert cli(['rotate-integrations-key']) == 0
    out = capsys.readouterr().out
    assert '2 secret(s) re-encrypted' in out and 'INTEGRATIONS_KEY_PREVIOUS can now be removed' in out

    _set_keys(monkeypatch, KEY_NEW)  # previous key removed
    db.expire_all()
    assert credentials.get_secret(a, 'client_secret') == 'one'
    assert credentials.get_secret(b, 'tls_key') == 'two'
    assert cli(['rotate-integrations-key']) == 0
    assert '0 secret(s) re-encrypted' in capsys.readouterr().out


def test_cli_rotation_is_all_or_nothing(db, integration, monkeypatch, capsys):
    good, bad = integration('good'), integration('bad')
    credentials.set_secret(good, 'client_secret', 'one')
    db.commit()
    _set_keys(monkeypatch, 'e' * 64)
    credentials.set_secret(bad, 'client_secret', 'lost')  # key nobody has any more
    db.commit()
    before = dict(good.secrets_enc)

    _set_keys(monkeypatch, KEY_NEW, previous=KEY_OLD)
    assert cli(['rotate-integrations-key']) == 1
    assert 'bad' in capsys.readouterr().err
    db.expire_all()
    assert good.secrets_enc == before


def test_cli_rotation_stopping_in_one_org_keeps_the_others_and_says_so(db, integration, monkeypatch, capsys):
    """Pass 2 commits per organisation: a failure there leaves the earlier
    organisations re-encrypted and the rest unchanged, and both keys still
    open every secret; running again finishes the rest."""
    from tests.conftest import org_session
    from tests.tenancy.conftest import add_org

    first = integration('first')
    credentials.set_secret(first, 'client_secret', 'one')
    db.commit()
    second_org = add_org('second')
    with org_session(second_org) as other:
        second = SiemIntegration(name='second', kind='syslog', config={'host': 'siem.example.org', 'port': 6514})
        credentials.set_secret(second, 'client_secret', 'two')
        other.add(second)
        other.commit()
        second_id = second.id
    _set_keys(monkeypatch, KEY_NEW, previous=KEY_OLD)

    real, calls = credentials.rotate, []

    def failing_in_pass_2(integ):
        calls.append(integ.name)
        if calls.count('second') == 2:  # pass 1 saw it once
            raise RuntimeError('connection lost')
        return real(integ)

    monkeypatch.setattr(credentials, 'rotate', failing_in_pass_2)
    assert cli(['rotate-integrations-key']) == 1
    err = capsys.readouterr().err
    assert '1 secret(s) of 1 organisation(s) were re-encrypted and saved' in err
    assert 'Both keys still open every secret' in err and 'Nothing was changed' not in err

    def needs(org, integration_id) -> bool:
        with org_session(org) as s:
            integ = s.get(SiemIntegration, integration_id)
            assert credentials.get_secret(integ, 'client_secret') in ('one', 'two')
            return secretbox.needs_reencrypt(
                integ.secrets_enc['client_secret'], credentials.secret_aad(integ.id, 'client_secret')
            )

    assert not needs(first.org_id, first.id) and needs(second_org, second_id)
    monkeypatch.setattr(credentials, 'rotate', real)
    assert cli(['rotate-integrations-key']) == 0
    assert '1 secret(s) re-encrypted' in capsys.readouterr().out
    assert not needs(second_org, second_id)


def test_cli_rotation_is_audited_as_system(db, integration, monkeypatch, client, make_user, login):
    integ = integration()
    credentials.set_secret(integ, 'client_secret', 'one')
    db.commit()
    _set_keys(monkeypatch, KEY_NEW, previous=KEY_OLD)
    assert cli(['rotate-integrations-key', '--dry-run']) == 0
    assert db.scalar(select(func.count()).select_from(AuditLog)) == 0  # dry run: no entry
    assert cli(['rotate-integrations-key']) == 0

    log = db.scalar(select(AuditLog).where(AuditLog.action == 'siem_key_rotated'))
    assert log.actor_kind == 'system' and log.actor_id is None
    assert log.reason == '1 secret(s) re-encrypted'

    dp = make_user(UserRole.dataprivacy)
    entries = client.get('/api/v1/admin/audit-log', headers=login(dp.username)).json()
    entry = next(e for e in entries if e['action'] == 'siem_key_rotated')
    assert entry['actor_kind'] == 'system'
    assert entry['actor_id'] is None and entry['actor_name'] is None
    user_entry = next(e for e in entries if e['action'] == 'login')
    assert user_entry['actor_kind'] == 'user' and user_entry['actor_name'] == dp.username


def test_user_audit_entry_requires_an_actor(db):
    db.add(AuditLog(action='identity_viewed'))  # actor_kind defaults to 'user'
    with pytest.raises(IntegrityError, match='ck_audit_log_user_actor'):
        db.commit()
    db.rollback()
    db.add(AuditLog(actor_kind='robot', action='x'))
    with pytest.raises(IntegrityError, match='ck_audit_log_actor_kind'):
        db.commit()


def test_cli_rotation_needs_a_key(monkeypatch, capsys):
    _set_keys(monkeypatch, '', previous=KEY_OLD)
    assert cli(['rotate-integrations-key']) == 1
    assert 'INTEGRATIONS_KEY is not set' in capsys.readouterr().err
