# Per-organisation data keys (app/core/keys.py): device hash and identity key
# per organisation, DATA_KEK checks at start and in `app.cli migrate`, the
# migration step, rotation of the identity key, and that DATA_KEK never shows
# up in logs, output or exceptions. Continuity of the 0.2 hashes and
# identities through a real upgrade: tests/test_upgrade_from_02.py.

import logging
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, text

from alembic import command
from app.cli import main as cli
from app.core import keys, migrations
from app.core.config import get_settings
from app.core.security import decrypt_identity, encrypt_identity, generate_api_key, hash_api_key, hash_device_id
from app.main import app
from app.models.models import ApiKey, AuditLog, Device, OrgKey, UserRole
from tests import seed_02
from tests.conftest import default_org, org_session
from tests.dbschema import owner_engine, upgrade_head

KEK = get_settings().data_kek
WRONG_KEK = 'f' * 64


@pytest.fixture(autouse=True)
def _fresh_keys():
    keys.reset()
    yield
    keys.reset()


def _set_kek(monkeypatch, value: str) -> None:
    monkeypatch.setattr(get_settings(), 'data_kek', value)
    keys.reset()


def _add_org(slug: str) -> uuid.UUID:
    with owner_engine.begin() as conn:
        org = conn.execute(
            text(
                'INSERT INTO organizations (id, name, slug, reporting_level) '
                "VALUES (gen_random_uuid(), :slug, :slug, 'device') RETURNING id"
            ),
            {'slug': slug},
        ).scalar_one()
        conn.execute(text('INSERT INTO org_settings (org_id) VALUES (:org)'), {'org': org})
        assert keys.ensure_org_keys(conn) == [org]
    return org


def _key_rows() -> list[tuple]:
    with owner_engine.connect() as conn:
        return [
            tuple(r)
            for r in conn.execute(
                text(
                    'SELECT org_id, version, wrapped_key, provider, created_at, retired_at FROM org_keys ORDER BY 1, 2'
                )
            )
        ]


def _data_key(org: uuid.UUID, version: int = 1) -> keys.DataKey:
    with org_session(org) as db:
        return keys.key_version(db, version)


def _batch(device_id: str, identity: str | None = None) -> dict:
    body = {
        'device_id': device_id,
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
    if identity:
        body['identity'] = identity
    return body


# ── Migration step ────────────────────────────────────────────────


def test_default_org_gets_the_keys_of_02():
    key = _data_key(default_org())
    legacy = keys.legacy_data_key(get_settings().hmac_salt)
    assert key.hmac_key == get_settings().hmac_salt.encode()
    assert key.enc_key == legacy.enc_key
    (row,) = _key_rows()
    assert row[1:4:2] == (1, 'local') and row[5] is None
    # Wrapped, not stored in the clear
    assert get_settings().hmac_salt not in row[2]


def test_migration_step_is_idempotent():
    org_b = _add_org('second')
    before = _key_rows()
    assert len(before) == 2
    with owner_engine.begin() as conn:
        assert keys.ensure_org_keys(conn) == []
    assert _key_rows() == before
    assert _data_key(org_b).hmac_key != _data_key(default_org()).hmac_key


def test_cli_migrate_at_head_keeps_the_keys(capsys):
    before = _key_rows()
    assert cli(['migrate']) == 0
    assert cli(['migrate']) == 0
    assert 'Data keys present.' in capsys.readouterr().out
    assert _key_rows() == before


def test_migrate_creates_the_missing_key(capsys):
    with owner_engine.begin() as conn:
        conn.execute(text('TRUNCATE org_keys'))
    assert cli(['migrate']) == 0
    assert 'Data keys created for 1 organisation(s).' in capsys.readouterr().out
    assert _data_key(default_org()).hmac_key == get_settings().hmac_salt.encode()


def test_new_orgs_get_random_subkeys():
    a, b = _add_org('one'), _add_org('two')
    legacy = keys.legacy_data_key(get_settings().hmac_salt)
    ka, kb = _data_key(a), _data_key(b)
    assert len({ka.hmac_key, kb.hmac_key, legacy.hmac_key}) == 3
    assert len({ka.enc_key, kb.enc_key, legacy.enc_key}) == 3


def test_create_org_key_for_a_new_org_session():
    with owner_engine.begin() as conn:
        org = conn.execute(
            text(
                'INSERT INTO organizations (id, name, slug, reporting_level) '
                "VALUES (gen_random_uuid(), 'n', 'n', 'device') RETURNING id"
            )
        ).scalar_one()
    with org_session(org) as db:
        assert keys.create_org_key(db) == 1
        db.commit()
    assert _data_key(org).enc_key != keys.legacy_data_key(get_settings().hmac_salt).enc_key


# ── Per-organisation device hash and identity ─────────────────────


def test_same_device_in_two_orgs_gets_different_hashes(client, api_key, make_user):
    org_b = _add_org('second')
    admin = make_user(UserRole.admin)
    raw_b = generate_api_key()
    with org_session(org_b) as db:
        db.add(ApiKey(user_id=admin.id, name='B', key_hash=hash_api_key(raw_b)))
        db.commit()
    raw_a, _ = api_key
    for raw in (raw_a, raw_b):
        r = client.post('/api/v1/events/batch', json=_batch('same-device-uuid'), headers={'X-API-Key': raw})
        assert r.status_code == 202, r.text
    with org_session(default_org()) as db:
        (hash_a,) = db.scalars(select(Device.device_hash)).all()
        assert hash_a == hash_device_id(db, 'same-device-uuid')
    with org_session(org_b) as db:
        (hash_b,) = db.scalars(select(Device.device_hash)).all()
        assert hash_b == hash_device_id(db, 'same-device-uuid')
    assert hash_a != hash_b


def test_identity_of_one_org_does_not_open_in_another(client, make_user):
    org_b = _add_org('second')
    admin = make_user(UserRole.admin)
    raw_b = generate_api_key()
    with org_session(org_b) as db:
        db.add(ApiKey(user_id=admin.id, name='B', key_hash=hash_api_key(raw_b)))
        db.commit()
    r = client.post('/api/v1/events/batch', json=_batch('dev-b', 'b@example.com'), headers={'X-API-Key': raw_b})
    assert r.status_code == 202, r.text
    with org_session(org_b) as db:
        blob = db.scalar(select(Device.identity_enc))
        assert blob.startswith('k1:')
        assert decrypt_identity(db, blob) == 'b@example.com'
    with org_session(default_org()) as db:
        assert decrypt_identity(db, blob) is None


def test_runtime_does_not_read_hmac_salt(client, api_key, monkeypatch):
    raw, _ = api_key
    r = client.post('/api/v1/events/batch', json=_batch('dev-1', 'x@example.com'), headers={'X-API-Key': raw})
    assert r.status_code == 202
    monkeypatch.setattr(get_settings(), 'hmac_salt', 'another-salt-' + '0' * 51)
    r = client.post('/api/v1/events/batch', json=_batch('dev-1', 'x@example.com'), headers={'X-API-Key': raw})
    assert r.status_code == 202
    with org_session(default_org()) as db:
        (device,) = db.scalars(select(Device)).all()
        assert device.event_count == 2
        assert decrypt_identity(db, device.identity_enc) == 'x@example.com'


def test_identity_written_by_02_still_opens(db):
    blob = seed_02._encrypt_identity_02(get_settings().hmac_salt, 'old@example.com')
    assert decrypt_identity(db, blob) == 'old@example.com'


# ── DATA_KEK at start and in migrate ──────────────────────────────


def _stale_device() -> uuid.UUID:
    """A device the startup cleanup would delete: proves that nothing ran."""
    with org_session(default_org()) as db:
        device = Device(device_hash='s' * 64, last_seen=datetime.now(UTC) - timedelta(days=400))
        db.add(device)
        db.commit()
        return device.id


def _device_exists(device_id: uuid.UUID) -> bool:
    with org_session(default_org()) as db:
        return db.get(Device, device_id) is not None


def test_the_cleanup_deletes_the_stale_device_with_the_right_kek():
    device = _stale_device()
    with TestClient(app):
        pass
    assert not _device_exists(device)


@pytest.mark.parametrize(
    ('value', 'message'),
    [
        ('', 'DATA_KEK is not set'),
        ('not-hex-' + 'a' * 56, 'DATA_KEK must be 64 hex characters'),
        ('c' * 64, 'must not reuse SECRET_KEY, HMAC_SALT or INTEGRATIONS_KEY'),  # = INTEGRATIONS_KEY
        (WRONG_KEK, 'DATA_KEK does not open the data key of organisation'),
    ],
)
def test_app_refuses_to_start_on_a_bad_kek(monkeypatch, value, message):
    device = _stale_device()
    _set_kek(monkeypatch, value)
    with pytest.raises(RuntimeError, match=message) as exc:
        with TestClient(app):
            pass
    assert _device_exists(device)
    if value:
        assert value not in str(exc.value)


def test_debug_does_not_relax_the_kek_check(monkeypatch):
    monkeypatch.setattr(get_settings(), 'debug', True)
    _set_kek(monkeypatch, '')
    with pytest.raises(RuntimeError, match='DATA_KEK is not set'):
        with TestClient(app):
            pass


def test_app_refuses_to_start_when_an_active_org_has_no_key():
    org_b = _add_org('second')
    with owner_engine.begin() as conn:
        conn.execute(text("SELECT set_config('app.maintenance', 'on', true)"))
        conn.execute(text('DELETE FROM org_keys WHERE org_id = :o'), {'o': org_b})
    with pytest.raises(RuntimeError, match=f'organisation {org_b} has no data key'):
        with TestClient(app):
            pass


@pytest.fixture
def pending_revision(monkeypatch):
    """Schema one revision behind head, so a migrate run would change it.
    Afterwards back to head with the data keys (and the right DATA_KEK)."""
    command.downgrade(migrations.alembic_config(), '0015_tenancy_constraints')
    yield
    monkeypatch.undo()
    keys.reset()
    upgrade_head()


@pytest.mark.parametrize(('value', 'message'), [('', 'DATA_KEK is not set'), (WRONG_KEK, 'does not open')])
def test_migrate_touches_nothing_on_a_bad_kek(pending_revision, monkeypatch, capsys, value, message):
    keys_before = _key_rows()
    _set_kek(monkeypatch, value)
    assert cli(['migrate']) == 1
    err = capsys.readouterr().err
    assert message in err and 'Nothing was changed.' in err
    assert migrations.current_revision() == '0015_tenancy_constraints'
    assert _key_rows() == keys_before


# ── Rotation ──────────────────────────────────────────────────────

IDENTITIES = [f'person-{i}@example.com' for i in range(7)]


def _seed_identities() -> dict[uuid.UUID, str]:
    """Devices of the default organisation: some with blobs of 0.2 (no
    version prefix), some written by this version, one without identity."""
    salt = get_settings().hmac_salt
    out = {}
    with org_session(default_org()) as db:
        for i, identity in enumerate(IDENTITIES):
            blob = seed_02._encrypt_identity_02(salt, identity) if i % 2 else None
            device = Device(device_hash=f'{i:064d}')
            db.add(device)
            db.flush()
            device.identity_enc = blob or encrypt_identity(db, identity)
            out[device.id] = identity
        db.add(Device(device_hash='n' * 64))
        db.commit()
    return out


def _identities() -> dict[uuid.UUID, str | None]:
    with org_session(default_org()) as db:
        return {
            d.id: decrypt_identity(db, d.identity_enc)
            for d in db.scalars(select(Device).where(Device.identity_enc.is_not(None)))
        }


def _blob_versions() -> list[int]:
    with org_session(default_org()) as db:
        return sorted(
            keys.blob_version(b)[0]
            for b in db.scalars(select(Device.identity_enc).where(Device.identity_enc.is_not(None)))
        )


def _versions() -> list[tuple[int, bool]]:
    """(version, retired) of the default organisation's keys."""
    with org_session(default_org()) as db:
        return [(k.version, k.retired_at is not None) for k in db.scalars(select(OrgKey).order_by(OrgKey.version))]


def test_rotation_interrupted_and_resumed(monkeypatch, capsys):
    expected = _seed_identities()
    hmac_before = _data_key(default_org()).hmac_key
    monkeypatch.setattr(keys, 'ROTATION_BATCH', 2)
    real_seal = keys.seal_identity
    calls = {'n': 0}

    def failing_seal(*args):
        calls['n'] += 1
        if calls['n'] > 3:  # the second batch fails half-way
            raise OSError('disk gone')
        return real_seal(*args)

    monkeypatch.setattr(keys, 'seal_identity', failing_seal)
    assert cli(['rotate-org-key', 'default']) == 1
    assert 'Run this command again' in capsys.readouterr().err

    # Interrupted: the first batch is on version 2, the rest still on 1;
    # version 1 is not retired and every identity opens
    assert _versions() == [(1, False), (2, False)]
    assert _blob_versions() == [1, 1, 1, 1, 1, 2, 2]
    assert _identities() == expected

    monkeypatch.setattr(keys, 'seal_identity', real_seal)
    assert cli(['rotate-org-key', 'default']) == 0
    assert 'Resumed rotation to key version 2: 5 identities re-encrypted.' in capsys.readouterr().out
    assert _versions() == [(1, True), (2, False)]
    assert _blob_versions() == [2] * len(expected)
    assert _identities() == expected
    # The device hash key is never rotated
    assert _data_key(default_org(), 2).hmac_key == hmac_before
    assert _data_key(default_org(), 2).enc_key != _data_key(default_org(), 1).enc_key
    with org_session(default_org()) as db:
        audit = db.scalars(select(AuditLog.reason).where(AuditLog.action == 'org_key_rotated')).all()
    assert audit == ['version 2, 5 identities re-encrypted']

    # The next run starts a new rotation
    assert cli(['rotate-org-key', str(default_org())]) == 0
    assert 'Rotation to key version 3: 7 identities re-encrypted.' in capsys.readouterr().out
    assert _versions() == [(1, True), (2, True), (3, False)]
    assert _identities() == expected


def test_rotation_keeps_device_continuity(client, api_key):
    raw, _ = api_key
    body = _batch('dev-rot', 'rot@example.com')
    assert client.post('/api/v1/events/batch', json=body, headers={'X-API-Key': raw}).status_code == 202
    assert cli(['rotate-org-key', 'default']) == 0
    assert client.post('/api/v1/events/batch', json=body, headers={'X-API-Key': raw}).status_code == 202
    with org_session(default_org()) as db:
        (device,) = db.scalars(select(Device)).all()
        assert device.event_count == 2
        assert device.identity_enc.startswith('k2:')
        assert decrypt_identity(db, device.identity_enc) == 'rot@example.com'
        assert db.scalar(select(func.count()).select_from(OrgKey)) == 2


def test_rotation_leaves_unopenable_identities_and_keeps_the_old_version(capsys):
    with org_session(default_org()) as db:
        db.add(Device(device_hash='u' * 64, identity_enc='k1:' + 'A' * 40))
        db.commit()
    assert cli(['rotate-org-key', 'default']) == 1
    assert '1 identities open with no key version' in capsys.readouterr().err
    assert _versions() == [(1, False), (2, False)]


def test_rotation_of_an_unknown_org(capsys):
    assert cli(['rotate-org-key', 'nope']) == 1
    assert 'No organisation with id or slug' in capsys.readouterr().err


def test_a_second_rotation_of_the_same_org_stops_at_once(capsys):
    """While a rotation runs (its lock is held), a second one for the same
    organisation exits with a clear message and changes nothing; once the
    first has ended, a run goes through."""
    from app.core import tenancy

    _seed_identities()
    with org_session(default_org()) as running:
        assert tenancy.try_lock_org(running, 'rotate_org_key', default_org())
        assert cli(['rotate-org-key', 'default']) == 1
        assert 'Another rotation of the key of organisation' in capsys.readouterr().err
        assert _versions() == [(1, False)]
    assert cli(['rotate-org-key', 'default']) == 0
    assert _versions() == [(1, True), (2, False)]


def _rotation_lock_holders() -> list[tuple[int, bool]]:
    """(pid, in a transaction) of the backends holding the rotation lock of the
    default organisation. An open transaction always holds its virtualxid."""
    with owner_engine.connect() as conn:
        return [
            tuple(r)
            for r in conn.execute(
                text(
                    'SELECT l.pid, EXISTS (SELECT 1 FROM pg_locks v '
                    "WHERE v.pid = l.pid AND v.locktype = 'virtualxid') "
                    "FROM pg_locks l WHERE l.locktype = 'advisory' AND l.granted AND l.objsubid = 2 "
                    'AND l.classid::bigint = hashtext(:name)::bigint & 4294967295 '
                    'AND l.objid::bigint = hashtext(:org)::bigint & 4294967295'
                ),
                {'name': 'antipastar.rotate_org_key', 'org': str(default_org())},
            ).all()
        ]


def test_the_rotation_lock_is_not_held_in_an_open_transaction(monkeypatch, capsys):
    """An idle-in-transaction timeout cannot end the lock during a run: it is
    held by a connection that is not in a transaction. Released after the run."""
    _seed_identities()
    seen = []
    real = keys._reencrypt_pass

    def watching(*args):
        seen.append(_rotation_lock_holders())
        return real(*args)

    monkeypatch.setattr(keys, '_reencrypt_pass', watching)
    assert cli(['rotate-org-key', 'default']) == 0
    assert seen and all(len(h) == 1 and h[0][1] is False for h in seen)
    assert _rotation_lock_holders() == []
    # A second run afterwards goes through
    assert cli(['rotate-org-key', 'default']) == 0
    assert _versions() == [(1, True), (2, True), (3, False)]
    capsys.readouterr()


def test_the_rotation_lock_is_released_after_an_error(monkeypatch, capsys):
    _seed_identities()

    def failing(*args):
        raise OSError('disk gone')

    with monkeypatch.context() as m:
        m.setattr(keys, '_reencrypt_pass', failing)
        assert cli(['rotate-org-key', 'default']) == 1
        assert 'Run this command again' in capsys.readouterr().err
    assert _rotation_lock_holders() == []
    assert cli(['rotate-org-key', 'default']) == 0
    assert 'Resumed rotation to key version 2' in capsys.readouterr().out
    assert _versions() == [(1, True), (2, False)]


# ── DATA_KEK never in logs, output or exceptions ──────────────────


def test_kek_never_logged(monkeypatch, caplog, capsys):
    caplog.set_level(logging.DEBUG)
    _seed_identities()
    secrets_ = {KEK, KEK.upper(), WRONG_KEK}
    assert KEK not in repr(get_settings())
    assert KEK not in repr(keys.provider())
    assert 'hidden' in repr(_data_key(default_org()))

    assert cli(['migrate']) == 0
    assert cli(['rotate-org-key', 'default']) == 0
    with TestClient(app):
        pass
    _set_kek(monkeypatch, WRONG_KEK)
    with pytest.raises(RuntimeError) as exc:
        with TestClient(app):
            pass
    assert cli(['rotate-org-key', 'default']) == 1
    out = capsys.readouterr()
    for secret in secrets_:
        assert secret not in caplog.text
        assert secret not in out.out and secret not in out.err
        assert secret not in str(exc.value) and secret not in repr(exc.value)


# ── Deleting retired versions (retention job) ─────────────────────


def _retire_days_ago(org: uuid.UUID, version: int, days: float) -> None:
    with org_session(org) as db:
        row = db.scalars(select(OrgKey).where(OrgKey.version == version)).one()
        row.retired_at = datetime.now(UTC) - timedelta(days=days)
        db.commit()


def _org_versions(org: uuid.UUID) -> list[int]:
    with org_session(org) as db:
        return list(db.scalars(select(OrgKey.version).order_by(OrgKey.version)))


def _deleted_audit(org: uuid.UUID) -> list[str]:
    with org_session(org) as db:
        return list(db.scalars(select(AuditLog.reason).where(AuditLog.action == 'org_key_deleted')))


def test_retired_version_is_deleted_after_the_retired_days(capsys):
    from app.core import retention

    expected = _seed_identities()
    assert cli(['rotate-org-key', 'default']) == 0
    _retire_days_ago(default_org(), 1, 6.9)
    assert retention.run_cleanup()['org_keys'] == 0
    assert _org_versions(default_org()) == [1, 2]

    _retire_days_ago(default_org(), 1, 7.1)
    assert retention.run_cleanup()['org_keys'] == 1
    assert _org_versions(default_org()) == [2]
    assert _deleted_audit(default_org()) == ['version 1']
    assert _identities() == expected
    # Nothing left to do on the next run
    assert retention.run_cleanup()['org_keys'] == 0


def test_retired_days_setting(monkeypatch):
    from pydantic import ValidationError

    from app.core import retention
    from app.core.config import Settings

    assert get_settings().org_key_retired_days == 7
    with pytest.raises(ValidationError):
        Settings(org_key_retired_days=0)
    assert cli(['rotate-org-key', 'default']) == 0
    _retire_days_ago(default_org(), 1, 1.5)
    assert retention.run_cleanup()['org_keys'] == 0
    monkeypatch.setattr(get_settings(), 'org_key_retired_days', 1)
    assert retention.run_cleanup()['org_keys'] == 1
    assert _org_versions(default_org()) == [2]


@pytest.mark.parametrize('blob', ['legacy', 'prefixed'])
def test_a_version_still_used_by_an_identity_is_kept(blob):
    """An identity on a retired version (e.g. restored by hand) keeps the
    version, whether its blob is of 0.2 (no prefix) or carries 'k1:'."""
    from app.core import retention

    assert cli(['rotate-org-key', 'default']) == 0
    salt = get_settings().hmac_salt
    with org_session(default_org()) as db:
        v1 = keys.key_version(db, 1)
        enc = (
            seed_02._encrypt_identity_02(salt, 'old@example.com')
            if blob == 'legacy'
            else keys.seal_identity(1, v1, 'old@example.com')
        )
        db.add(Device(device_hash='o' * 64, identity_enc=enc))
        db.commit()
    _retire_days_ago(default_org(), 1, 30)
    assert retention.run_cleanup()['org_keys'] == 0
    assert _org_versions(default_org()) == [1, 2]
    assert _deleted_audit(default_org()) == []
    with org_session(default_org()) as db:
        assert decrypt_identity(db, enc) == 'old@example.com'


def test_a_used_version_of_version_2_is_kept_and_unused_1_goes():
    """Two rotations: version 1 unused goes, version 2 still used by one
    identity stays, version 3 is current."""
    from app.core import retention

    assert cli(['rotate-org-key', 'default']) == 0
    with org_session(default_org()) as db:
        enc = keys.seal_identity(2, keys.key_version(db, 2), 'two@example.com')
    assert cli(['rotate-org-key', 'default']) == 0
    with org_session(default_org()) as db:
        db.add(Device(device_hash='t' * 64, identity_enc=enc))
        db.commit()
    _retire_days_ago(default_org(), 1, 30)
    _retire_days_ago(default_org(), 2, 30)
    assert retention.run_cleanup()['org_keys'] == 1
    assert _org_versions(default_org()) == [2, 3]


def test_the_current_and_unretired_versions_are_never_deleted():
    from app.core import retention

    # Only version: even with retired_at set, it is the current one
    _retire_days_ago(default_org(), 1, 30)
    assert retention.run_cleanup()['org_keys'] == 0
    assert _org_versions(default_org()) == [1]
    # Interrupted rotation: version 1 not retired, version 2 current (retired_at set by hand)
    with org_session(default_org()) as db:
        db.scalars(select(OrgKey)).one().retired_at = None
        key = keys.DataKey.random(hmac_key=keys.key_version(db, 1).hmac_key)
        db.add(OrgKey(version=2, wrapped_key=keys.wrap(default_org(), 2, key), provider=keys.PROVIDER_LOCAL))
        db.commit()
    _retire_days_ago(default_org(), 2, 30)
    assert retention.run_cleanup()['org_keys'] == 0
    assert _org_versions(default_org()) == [1, 2]


def test_retired_versions_are_deleted_per_organisation():
    """Org B's retired version stays when only A's is due, and a device of B
    on version 1 does not keep A's version 1."""
    from app.core import retention

    b = _add_org('org-b')
    assert cli(['rotate-org-key', 'default']) == 0
    assert cli(['rotate-org-key', 'org-b']) == 0
    with org_session(b) as db:
        db.add(
            Device(device_hash='b' * 64, identity_enc=keys.seal_identity(1, keys.key_version(db, 1), 'b@example.com'))
        )
        db.commit()
    _retire_days_ago(default_org(), 1, 30)
    _retire_days_ago(b, 1, 1)
    assert retention.run_cleanup()['org_keys'] == 1
    assert _org_versions(default_org()) == [2]
    assert _org_versions(b) == [1, 2]
    assert _deleted_audit(b) == []
    _retire_days_ago(b, 1, 30)
    assert retention.run_cleanup()['org_keys'] == 0  # B's version 1 is still used
    assert _org_versions(b) == [1, 2]


def test_retired_versions_wait_while_a_rotation_runs():
    from app.core import retention, tenancy

    assert cli(['rotate-org-key', 'default']) == 0
    _retire_days_ago(default_org(), 1, 30)
    with org_session(default_org()) as running:
        assert tenancy.try_lock_org(running, 'rotate_org_key', default_org())
        assert retention.run_cleanup()['org_keys'] == 0
        assert _org_versions(default_org()) == [1, 2]
    assert retention.run_cleanup()['org_keys'] == 1
