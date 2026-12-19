from datetime import UTC, datetime

import pytest
from pydantic import ValidationError
from sqlalchemy import func, select

from app.api import events as events_api
from app.core import ratelimit
from app.core.config import Settings
from app.core.security import generate_api_key, hash_api_key, hash_device_id
from app.models.models import ApiKey, AuditLog, Device, PasteEvent

from .test_events import _batch


def _post(client, raw, device_id, n=1):
    return client.post('/api/v1/events/batch', json=_batch(n, device_id=device_id), headers={'X-API-Key': raw})


def _devices(db):
    return db.scalar(select(func.count()).select_from(Device))


@pytest.fixture
def small_limit(monkeypatch):
    monkeypatch.setattr(events_api.settings, 'ingest_new_devices_per_key_hour', 3)
    return 3


class _FrozenClock(datetime):
    """15 minutes into an hour: the new-device window ends in 45 minutes."""

    @classmethod
    def now(cls, tz=None):
        return datetime(2026, 12, 13, 10, 15, 0, tzinfo=UTC)


def test_new_device_limit_returns_429_without_creating_the_device(client, api_key, db, small_limit, monkeypatch):
    monkeypatch.setattr(ratelimit, 'datetime', _FrozenClock)
    raw, _ = api_key
    for i in range(small_limit):
        assert _post(client, raw, f'dev-{i}').status_code == 202

    r = _post(client, raw, 'dev-new')
    assert r.status_code == 429
    assert r.headers['Retry-After'] == '2700'  # seconds until the hour ends
    assert _devices(db) == small_limit
    assert db.scalar(select(Device).where(Device.device_hash == hash_device_id(db, 'dev-new'))) is None
    assert db.scalar(select(func.count()).select_from(PasteEvent)) == small_limit


def test_known_device_still_accepted_after_limit(client, api_key, db, small_limit):
    raw, _ = api_key
    for i in range(small_limit):
        assert _post(client, raw, f'dev-{i}').status_code == 202
    assert _post(client, raw, 'dev-new').status_code == 429

    r = _post(client, raw, 'dev-0', n=2)
    assert r.status_code == 202
    assert r.json() == {'accepted': 2}


def test_empty_batch_does_not_count_as_new_device(client, api_key, db, small_limit):
    raw, _ = api_key
    for i in range(small_limit + 2):
        r = client.post('/api/v1/events/batch', json={'device_id': f'e-{i}', 'events': []}, headers={'X-API-Key': raw})
        assert r.status_code == 202
    assert _devices(db) == 0
    for i in range(small_limit):
        assert _post(client, raw, f'dev-{i}').status_code == 202


def test_key_limit_rejection_does_not_count_as_new_device(client, api_key, db, small_limit, monkeypatch):
    raw, _ = api_key
    monkeypatch.setattr(events_api, '_INGEST_MAX', 0)
    for i in range(small_limit + 2):
        assert _post(client, raw, f'dev-{i}').status_code == 429
    monkeypatch.setattr(events_api, '_INGEST_MAX', 6000)
    for i in range(small_limit):
        assert _post(client, raw, f'other-{i}').status_code == 202


def test_limit_audited_once_per_key(client, api_key, db, small_limit):
    raw, key = api_key
    for i in range(small_limit):
        assert _post(client, raw, f'dev-{i}').status_code == 202
    for i in range(4):
        assert _post(client, raw, f'flood-{i}').status_code == 429

    entries = db.scalars(select(AuditLog).where(AuditLog.action == 'ingest_new_device_limit')).all()
    assert len(entries) == 1
    entry = entries[0]
    assert entry.actor_kind == 'system'
    assert entry.target_hash == key.id.hex
    assert key.name in entry.reason
    assert str(small_limit) in entry.reason
    # No field holds a rejected device ID or its hash
    fields = ' '.join(str(getattr(entry, c.name)) for c in AuditLog.__table__.columns)
    for i in range(4):
        assert f'flood-{i}' not in fields
        assert hash_device_id(db, f'flood-{i}') not in fields


def test_limit_is_per_key(client, api_key, db, small_limit):
    raw, key = api_key
    for i in range(small_limit):
        assert _post(client, raw, f'dev-{i}').status_code == 202
    assert _post(client, raw, 'dev-new').status_code == 429

    other_raw = generate_api_key()
    db.add(ApiKey(user_id=key.user_id, name='Other', key_hash=hash_api_key(other_raw)))
    db.commit()
    assert _post(client, other_raw, 'dev-new').status_code == 202
    assert _devices(db) == small_limit + 1


def test_setting_default_and_override(monkeypatch):
    assert Settings(_env_file=None).ingest_new_devices_per_key_hour == 100
    monkeypatch.setenv('INGEST_NEW_DEVICES_PER_KEY_HOUR', '7')
    assert Settings(_env_file=None).ingest_new_devices_per_key_hour == 7
    monkeypatch.setenv('INGEST_NEW_DEVICES_PER_KEY_HOUR', '0')
    with pytest.raises(ValidationError):
        Settings(_env_file=None)
