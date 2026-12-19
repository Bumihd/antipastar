import uuid
from datetime import UTC, datetime

from sqlalchemy import func, select

from app.api import events as events_api
from app.api.events import _INGEST_DEVICE_MAX
from app.core.security import hash_device_id
from app.models.models import Device, EventFinding, PasteEvent, UserRole


def _batch(
    n=1, device_id='device-uuid-1', action='blocked', severity='critical', host='chat.example.com', event_ids=None
):
    return {
        'device_id': device_id,
        'events': [
            {
                **({'event_id': str(event_ids[i])} if event_ids else {}),
                'ts': datetime.now(UTC).isoformat(),
                'url_hash': 'a' * 64,
                'host': host,
                'action': action,
                'findings': [{'rule_id': 'aws_access_key', 'severity': severity}],
            }
            for i in range(n)
        ],
    }


def test_health_requires_valid_key(client, api_key):
    raw, _ = api_key
    assert client.get('/api/v1/health').status_code == 401
    assert client.get('/api/v1/health', headers={'X-API-Key': 'pg_' + '0' * 64}).status_code == 401
    assert client.get('/api/v1/health', headers={'X-API-Key': raw}).status_code == 200


def test_revoked_key_rejected(client, api_key, db):
    raw, key = api_key
    key.is_active = False
    db.commit()
    assert client.get('/api/v1/health', headers={'X-API-Key': raw}).status_code == 401


def test_ingest_stores_hashed_device(client, api_key, db):
    raw, _ = api_key
    r = client.post('/api/v1/events/batch', json=_batch(3), headers={'X-API-Key': raw})
    assert r.status_code == 202
    assert db.scalar(select(func.count()).select_from(PasteEvent)) == 3

    device = db.scalar(select(Device))
    assert device.device_hash == hash_device_id(db, 'device-uuid-1')
    assert 'device-uuid-1' not in device.device_hash


def test_ingest_rejects_invalid_action(client, api_key):
    raw, _ = api_key
    r = client.post('/api/v1/events/batch', json=_batch(action='exfiltrated'), headers={'X-API-Key': raw})
    assert r.status_code == 422


def test_ingest_batch_size_limit(client, api_key):
    raw, _ = api_key
    r = client.post('/api/v1/events/batch', json=_batch(101), headers={'X-API-Key': raw})
    assert r.status_code == 422


def test_ingest_rate_limit_per_device(client, api_key):
    raw, _ = api_key
    headers = {'X-API-Key': raw}
    empty = {'device_id': 'd', 'events': []}
    for _ in range(_INGEST_DEVICE_MAX):
        assert client.post('/api/v1/events/batch', json=empty, headers=headers).status_code == 202
    r = client.post('/api/v1/events/batch', json=empty, headers=headers)
    assert r.status_code == 429
    assert 1 <= int(r.headers['Retry-After']) <= 60
    # Other devices on the same key are not affected
    assert (
        client.post('/api/v1/events/batch', json={'device_id': 'e', 'events': []}, headers=headers).status_code == 202
    )


def test_ingest_rate_limit_per_key(client, api_key, monkeypatch):
    monkeypatch.setattr(events_api, '_INGEST_MAX', 5)
    raw, _ = api_key
    headers = {'X-API-Key': raw}
    for i in range(5):
        assert (
            client.post('/api/v1/events/batch', json={'device_id': f'd{i}', 'events': []}, headers=headers).status_code
            == 202
        )
    r = client.post('/api/v1/events/batch', json={'device_id': 'd-new', 'events': []}, headers=headers)
    assert r.status_code == 429
    assert 1 <= int(r.headers['Retry-After']) <= 60


def test_ingest_key_limit_fits_large_fleet():
    # A deploy key shared by 1,000 devices, each flushing twice a minute
    assert events_api._INGEST_MAX >= 2 * 1000


def test_duplicate_event_id_stored_once(client, api_key, db):
    raw, _ = api_key
    headers = {'X-API-Key': raw}
    ids = [uuid.uuid4(), uuid.uuid4()]

    r = client.post('/api/v1/events/batch', json=_batch(2, event_ids=ids), headers=headers)
    assert r.json() == {'accepted': 2}
    # Retry of the same batch (response was lost): nothing new is stored or counted
    r = client.post('/api/v1/events/batch', json=_batch(2, event_ids=ids), headers=headers)
    assert r.status_code == 202 and r.json() == {'accepted': 0}
    # Duplicate inside one batch plus one new event
    new = uuid.uuid4()
    r = client.post('/api/v1/events/batch', json=_batch(3, event_ids=[ids[0], new, new]), headers=headers)
    assert r.json() == {'accepted': 1}

    assert db.scalar(select(func.count()).select_from(PasteEvent)) == 3
    assert db.scalar(select(func.count()).select_from(EventFinding)) == 3
    assert db.scalar(select(Device)).event_count == 3
    assert set(db.scalars(select(PasteEvent.client_event_id))) == {*ids, new}


def test_same_event_id_on_other_device_is_stored(client, api_key, db):
    raw, _ = api_key
    headers = {'X-API-Key': raw}
    eid = [uuid.uuid4()]
    client.post('/api/v1/events/batch', json=_batch(1, device_id='dev-a', event_ids=eid), headers=headers)
    client.post('/api/v1/events/batch', json=_batch(1, device_id='dev-b', event_ids=eid), headers=headers)
    assert db.scalar(select(func.count()).select_from(PasteEvent)) == 2


def test_events_without_event_id_are_not_deduplicated(client, api_key, db):
    raw, _ = api_key
    headers = {'X-API-Key': raw}
    client.post('/api/v1/events/batch', json=_batch(2), headers=headers)
    client.post('/api/v1/events/batch', json=_batch(2), headers=headers)
    assert db.scalar(select(func.count()).select_from(PasteEvent)) == 4
    assert db.scalar(select(func.count()).select_from(EventFinding)) == 4


def test_event_list_filters(client, api_key, make_user, login):
    raw, _ = api_key
    headers = {'X-API-Key': raw}
    client.post('/api/v1/events/batch', json=_batch(2, action='blocked', severity='critical'), headers=headers)
    client.post('/api/v1/events/batch', json=_batch(1, action='allowed', severity='low'), headers=headers)

    auth = login(make_user(UserRole.itsec).username)

    def get(q=''):
        return client.get(f'/api/v1/admin/events{q}', headers=auth)

    assert get().json()['total'] == 3
    assert get('?action=allowed').json()['total'] == 1
    assert get('?severity=critical').json()['total'] == 2
    assert get('?action=bogus').status_code == 422
    assert get('?limit=5000').status_code == 422
    assert get().json()['items'][0]['host'] == 'chat.example.com'
