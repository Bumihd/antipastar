# app/core/keys.py
# Per-organisation data keys (ADR §9, amendment A2).
#
# Every organisation has a data key with two subkeys:
#   - hmac: the device hash, HMAC-SHA256(hmac, raw device UUID)
#   - enc:  AES-256-GCM key of the device identities (devices.identity_enc)
# Data keys are stored in org_keys, wrapped by a KeyProvider. The only
# provider in 0.3 is `local`: AES-256-GCM with the key-encryption key DATA_KEK
# from .env. DATA_KEK is never derived from another secret; without it the
# application does not start.
#
# Versions: org_keys has one row per (org_id, version). The highest version is
# the current one: it encrypts new identities. Older versions stay until every
# identity is re-encrypted (`python -m app.cli rotate-org-key`), then they get
# retired_at. A retired version is kept for ORG_KEY_RETIRED_DAYS, so a blob
# written by a process that had not yet seen the new version still opens; then
# the retention job deletes it (purge_retired_keys), unless an identity still
# uses it. The current version is never deleted. All versions of an organisation share the
# same hmac subkey: the device hash cannot be rotated, because the raw device
# UUID is never stored – a new hmac key would turn every device into a new one.
#
# Identity blobs: 'k<version>:' + base64(nonce[12] || ciphertext || tag). Blobs
# without a prefix were written before 0.3 and belong to version 1.
#
# Migration from 0.2 (ensure_org_keys, run by `app.cli migrate` after Alembic):
# the default organisation gets version 1 with hmac = HMAC_SALT and enc = the
# key 0.2 derived from it, so existing device hashes and identities stay valid.
# Other organisations get random subkeys. After that HMAC_SALT is not read by
# the running application.
#
# Queries name the organisation explicitly (on top of the app filter and
# row-level security): a key of another organisation must never be used.
#
# Key material (DATA_KEK, data keys) never goes into a log line, an exception
# message or a repr.

import base64
import hashlib
import hmac
import json
import re
import secrets
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import func, inspect, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.engine import Connection
from sqlalchemy.orm import Session, sessionmaker

from app.core import tenancy
from app.core.config import get_settings

PROVIDER_LOCAL = 'local'
_KEK_RE = re.compile(r'^[0-9a-fA-F]{64}$')
_NONCE_LEN = 12
_WRAP_PREFIX = 'v1:'
IDENTITY_AAD = b'device-identity'
LEGACY_VERSION = 1  # identity blobs without a version prefix


class KeyStoreError(RuntimeError):
    """Base class of the key errors. Messages never contain key material."""


class KeyConfigError(KeyStoreError):
    """DATA_KEK is missing or invalid, or does not open the stored data keys."""


class OrgKeyMissing(KeyStoreError):
    """The organisation has no data key (app.cli migrate has not run)."""


class RotationRunning(KeyStoreError):
    """Another rotation of the same organisation's key is running."""


# ── Key provider ──────────────────────────────────────────────────


class KeyProvider(ABC):
    """Wraps and unwraps data keys. `context` binds a wrapped key to its place
    (organisation and version): a wrapped key copied into another row does not
    open."""

    name: str

    @abstractmethod
    def wrap(self, data_key: bytes, context: str) -> str: ...

    @abstractmethod
    def unwrap(self, wrapped: str, context: str) -> bytes:
        """Raises KeyConfigError when the wrapped key does not open."""


class LocalKeyProvider(KeyProvider):
    """AES-256-GCM with the key-encryption key from DATA_KEK.
    wrapped = 'v1:' + base64(nonce[12] || ciphertext || tag)."""

    name = PROVIDER_LOCAL

    def __init__(self, kek: bytes):
        if len(kek) != 32:
            raise KeyConfigError('DATA_KEK must be 32 bytes (64 hex characters)')
        self._aead = AESGCM(kek)  # the raw key is not kept on the object

    def __repr__(self) -> str:
        return 'LocalKeyProvider()'

    def wrap(self, data_key: bytes, context: str) -> str:
        nonce = secrets.token_bytes(_NONCE_LEN)
        ct = self._aead.encrypt(nonce, data_key, context.encode())
        return _WRAP_PREFIX + base64.b64encode(nonce + ct).decode()

    def unwrap(self, wrapped: str, context: str) -> bytes:
        try:
            if not wrapped.startswith(_WRAP_PREFIX):
                raise ValueError
            raw = base64.b64decode(wrapped[len(_WRAP_PREFIX) :], validate=True)
            return self._aead.decrypt(raw[:_NONCE_LEN], raw[_NONCE_LEN:], context.encode())
        except (InvalidTag, ValueError):
            raise KeyConfigError('DATA_KEK does not open the data key') from None


def load_kek() -> bytes:
    """DATA_KEK from the settings, checked. Raises KeyConfigError with a message
    that names the variable, never its value."""
    s = get_settings()
    value = (s.data_kek or '').strip()
    if not value:
        raise KeyConfigError(
            'DATA_KEK is not set in .env. It encrypts the data keys of the organisations; '
            'install.sh adds it (install and --update). By hand: openssl rand -hex 32. If this '
            'installation already has data keys, restore DATA_KEK from the backup of .env instead: '
            'a new value cannot open them.'
        )
    if not _KEK_RE.match(value):
        raise KeyConfigError('DATA_KEK must be 64 hex characters (generate with: openssl rand -hex 32).')
    value = value.lower()
    if value in {v.strip().lower() for v in (s.secret_key, s.hmac_salt, s.integrations_key) if v}:
        raise KeyConfigError('DATA_KEK must not reuse SECRET_KEY, HMAC_SALT or INTEGRATIONS_KEY.')
    return bytes.fromhex(value)


_providers: dict[str, KeyProvider] = {}


def provider(name: str = PROVIDER_LOCAL) -> KeyProvider:
    """The key provider of that name (created on first use)."""
    if name != PROVIDER_LOCAL:
        raise KeyConfigError(f'unknown key provider: {name}')
    if name not in _providers:
        _providers[name] = LocalKeyProvider(load_kek())
    return _providers[name]


def reset() -> None:
    """Forget providers and unwrapped keys (tests that change DATA_KEK)."""
    _providers.clear()
    _unwrapped.clear()


# ── Data keys ─────────────────────────────────────────────────────


@dataclass(frozen=True, repr=False)
class DataKey:
    hmac_key: bytes
    enc_key: bytes

    def __repr__(self) -> str:
        return 'DataKey(<hidden>)'

    def to_bytes(self) -> bytes:
        return json.dumps(
            {'hmac': base64.b64encode(self.hmac_key).decode(), 'enc': base64.b64encode(self.enc_key).decode()}
        ).encode()

    @classmethod
    def from_bytes(cls, raw: bytes) -> 'DataKey':
        try:
            data = json.loads(raw)
            key = cls(base64.b64decode(data['hmac']), base64.b64decode(data['enc']))
        except (ValueError, KeyError, TypeError):
            raise KeyConfigError('data key has an unknown format') from None
        if not key.hmac_key or len(key.enc_key) != 32:
            raise KeyConfigError('data key has an unknown format')
        return key

    @classmethod
    def random(cls, hmac_key: bytes | None = None) -> 'DataKey':
        return cls(hmac_key or secrets.token_bytes(32), secrets.token_bytes(32))


def legacy_data_key(hmac_salt: str) -> DataKey:
    """The keys of 0.2: the device hash used HMAC_SALT directly, the identity
    key was HMAC-SHA256(HMAC_SALT, 'pastegate-identity-v1')."""
    salt = hmac_salt.encode()
    # Stable identifier, kept from the former name Pastegate (existing identities)
    return DataKey(salt, hmac.new(salt, b'pastegate-identity-v1', hashlib.sha256).digest())


def _context(org: uuid.UUID, version: int) -> str:
    # Stable identifier, kept from the former name Pastegate: it is bound into
    # every wrapped key, a change would make the stored data keys unreadable.
    return f'pastegate-org-key:{org}:{version}'


def wrap(org: uuid.UUID, version: int, key: DataKey, name: str = PROVIDER_LOCAL) -> str:
    return provider(name).wrap(key.to_bytes(), _context(org, version))


# (org, version, wrapped) → DataKey; the wrapped value is part of the cache key,
# so a changed row is never answered from the cache
_unwrapped: dict[tuple[uuid.UUID, int, str], DataKey] = {}


def unwrap(org: uuid.UUID, version: int, wrapped: str, name: str = PROVIDER_LOCAL) -> DataKey:
    cache_key = (uuid.UUID(str(org)), version, wrapped)
    key = _unwrapped.get(cache_key)
    if key is None:
        try:
            raw = provider(name).unwrap(wrapped, _context(cache_key[0], version))
        except KeyConfigError:
            raise KeyConfigError(
                f'DATA_KEK does not open the data key of organisation {org} (version {version}); '
                'set the DATA_KEK the keys were created with (backup of .env).'
            ) from None
        key = _unwrapped[cache_key] = DataKey.from_bytes(raw)
    return key


# ── Keys of the session's organisation (application login) ───────


def _session_org(db: Session) -> uuid.UUID:
    org = tenancy.session_org(db)
    if org is None:
        raise tenancy.TenantContextError('data key without organisation context')
    return org


def current_key(db: Session) -> tuple[int, DataKey]:
    """(version, key) of the current data key of the session's organisation."""
    from app.models.models import OrgKey

    org = _session_org(db)
    row = db.scalars(select(OrgKey).where(OrgKey.org_id == org).order_by(OrgKey.version.desc()).limit(1)).first()
    if row is None:
        raise OrgKeyMissing(f'organisation {org} has no data key – run "python -m app.cli migrate"')
    return row.version, unwrap(org, row.version, row.wrapped_key, row.provider)


def key_version(db: Session, version: int) -> DataKey | None:
    """A data key version of the session's organisation (None if it does not exist)."""
    from app.models.models import OrgKey

    org = _session_org(db)
    row = db.scalars(select(OrgKey).where(OrgKey.org_id == org, OrgKey.version == version)).first()
    return unwrap(org, row.version, row.wrapped_key, row.provider) if row else None


def create_org_key(db: Session) -> int:
    """Version 1 with random subkeys for the session's (new) organisation.
    Call it in the transaction that creates the organisation."""
    from app.models.models import OrgKey

    org = _session_org(db)
    db.add(OrgKey(version=1, wrapped_key=wrap(org, 1, DataKey.random()), provider=PROVIDER_LOCAL))
    db.flush()
    return 1


# ── Identity blobs ────────────────────────────────────────────────


def blob_version(blob: str) -> tuple[int, str]:
    """(version, base64 part) of an identity blob."""
    head, sep, rest = blob.partition(':')
    if sep and head.startswith('k') and head[1:].isdigit():
        return int(head[1:]), rest
    return LEGACY_VERSION, blob


def seal_identity(version: int, key: DataKey, identity: str) -> str:
    nonce = secrets.token_bytes(_NONCE_LEN)
    ct = AESGCM(key.enc_key).encrypt(nonce, identity.encode(), IDENTITY_AAD)
    return f'k{version}:' + base64.b64encode(nonce + ct).decode()


def open_identity(key: DataKey, payload: str) -> str:
    """Raises InvalidTag or ValueError when the blob does not open."""
    raw = base64.b64decode(payload, validate=True)
    return AESGCM(key.enc_key).decrypt(raw[:_NONCE_LEN], raw[_NONCE_LEN:], IDENTITY_AAD).decode()


# ── Migration step (owner login, after Alembic) ───────────────────


def _maintenance(conn: Connection) -> None:
    # Row-level security binds the owner too; its policy owner_maintenance
    # (0016_rls) opens every organisation while app.maintenance = 'on'
    conn.execute(select(func.set_config('app.maintenance', 'on', True)))


def verify_stored_keys(conn: Connection) -> int:
    """Unwrap every stored data key (owner connection, open transaction).
    Raises KeyConfigError when DATA_KEK does not open one. Returns the count.
    Without an org_keys table (schema before 0013) there is nothing to check."""
    from app.models.models import OrgKey

    if not inspect(conn).has_table('org_keys'):
        return 0
    _maintenance(conn)
    k = OrgKey.__table__.c
    rows = conn.execute(select(k.org_id, k.version, k.wrapped_key, k.provider)).all()
    for row in rows:
        unwrap(row.org_id, row.version, row.wrapped_key, row.provider)
    return len(rows)


def ensure_org_keys(conn: Connection) -> list[uuid.UUID]:
    """Give every organisation without a data key its version 1 (idempotent):
    the default organisation the keys of 0.2 (from HMAC_SALT), every other one
    random subkeys. Checks first that DATA_KEK opens the keys already stored.
    Owner connection inside a transaction. Returns the organisations that got
    a key."""
    from app.models.models import Organization, OrgKey

    verify_stored_keys(conn)
    _maintenance(conn)
    o, k = Organization.__table__.c, OrgKey.__table__.c
    orgs = conn.execute(
        select(o.id, o.is_default)
        .where(~select(k.org_id).where(k.org_id == o.id).exists())
        .order_by(o.created_at, o.id)
    ).all()
    created = []
    for org, is_default in orgs:
        key = legacy_data_key(get_settings().hmac_salt) if is_default else DataKey.random()
        inserted = conn.execute(
            pg_insert(OrgKey.__table__)
            .values(org_id=org, version=1, wrapped_key=wrap(org, 1, key), provider=PROVIDER_LOCAL)
            .on_conflict_do_nothing()
        ).rowcount
        if inserted:
            created.append(org)
    return created


# ── Start-up check (application login) ────────────────────────────


def check_org_keys(factory: sessionmaker) -> list[str]:
    """Problems with the data keys of the active organisations (empty: all
    right): no key, or a key DATA_KEK does not open. DATA_KEK itself is
    checked first (KeyConfigError)."""
    from app.models.models import OrgKey

    provider()
    problems = []
    for org, db in tenancy.org_sessions(factory):
        rows = db.scalars(select(OrgKey).where(OrgKey.org_id == org).order_by(OrgKey.version)).all()
        if not rows:
            problems.append(f'organisation {org} has no data key')
        for row in rows:
            try:
                unwrap(org, row.version, row.wrapped_key, row.provider)
            except KeyConfigError as exc:
                problems.append(str(exc))
    return problems


# ── Retired versions (retention job) ──────────────────────────────


def _blob_of_version(version: int):
    """Condition on Device.identity_enc: the blob belongs to `version`."""
    from app.models.models import Device

    if version == LEGACY_VERSION:
        # Blobs of 0.2 carry no prefix and belong to version 1
        return Device.identity_enc.startswith(f'k{version}:') | ~Device.identity_enc.regexp_match(r'^k[0-9]+:')
    return Device.identity_enc.startswith(f'k{version}:')


def purge_retired_keys(db: Session, days: int, now: datetime) -> list[int]:
    """Delete the key versions of the session's organisation that were retired
    more than `days` days ago. Never the current (highest) version, never one
    that is not retired, never one an identity still uses. Skipped while a
    rotation of the organisation runs. Writes one audit entry per deleted
    version. Does not commit. Returns the deleted versions."""
    from app.models.models import AuditLog, Device, OrgKey

    org = _session_org(db)
    if not tenancy.try_lock_org(db, 'rotate_org_key', org):
        return []
    rows = db.scalars(select(OrgKey).where(OrgKey.org_id == org).order_by(OrgKey.version).with_for_update()).all()
    if len(rows) < 2:
        return []
    cutoff = now - timedelta(days=days)
    deleted = []
    for row in rows[:-1]:
        if row.retired_at is None or row.retired_at >= cutoff:
            continue
        used = db.scalar(
            select(
                select(Device.id)
                .where(Device.org_id == org, Device.identity_enc.is_not(None), _blob_of_version(row.version))
                .exists()
            )
        )
        if used:
            continue
        db.delete(row)
        db.add(AuditLog(actor_kind='system', action='org_key_deleted', reason=f'version {row.version}'))
        _unwrapped_forget(org, row.version)
        deleted.append(row.version)
    db.flush()
    return deleted


def _unwrapped_forget(org: uuid.UUID, version: int) -> None:
    for cache_key in [k for k in _unwrapped if k[0] == org and k[1] == version]:
        del _unwrapped[cache_key]


# ── Rotation of the identity key ──────────────────────────────────

ROTATION_BATCH = 500


@dataclass
class RotationResult:
    version: int  # the current version after the run
    started: bool  # a new version was created by this run (False: resumed)
    reencrypted: int
    failed: int  # identities that open with no version (left as they are)


def rotate_org_key(factory: sessionmaker, org: uuid.UUID, batch_size: int | None = None) -> RotationResult:
    """New identity key version for `org`, then re-encrypt the identities in
    batches (one transaction each). Resumable: when an older version is not
    retired yet, the rotation of the last run is continued instead of starting
    a new one. The hmac subkey is copied: device hashes cannot be rotated (the
    raw device UUID is not stored). Older versions get retired_at once no
    identity uses them; they are kept (see the module comment)."""
    # One rotation per organisation at a time: a session-level lock on a
    # connection of its own that is never in a transaction, so no
    # idle-in-transaction timeout ends it during the run (released at the
    # end, also on an error or when the process dies)
    with tenancy.hold_org_lock(factory.kw['bind'], 'rotate_org_key', org) as held:
        if not held:
            raise RotationRunning(
                f'Another rotation of the key of organisation {org} is running. Wait until it has finished.'
            )
        return _rotate_org_key(factory, org, batch_size or ROTATION_BATCH)


def _rotate_org_key(factory: sessionmaker, org: uuid.UUID, batch_size: int) -> RotationResult:
    from app.models.models import AuditLog, OrgKey

    with factory() as db:
        tenancy.set_session_org(db, org)
        rows = db.scalars(select(OrgKey).where(OrgKey.org_id == org).order_by(OrgKey.version).with_for_update()).all()
        if not rows:
            raise OrgKeyMissing(f'organisation {org} has no data key – run "python -m app.cli migrate"')
        current = rows[-1]
        started = not any(r.retired_at is None for r in rows[:-1])
        if started:
            old = unwrap(org, current.version, current.wrapped_key, current.provider)
            version = current.version + 1
            new = DataKey.random(hmac_key=old.hmac_key)
            db.add(OrgKey(version=version, wrapped_key=wrap(org, version, new), provider=PROVIDER_LOCAL))
        else:
            version = current.version
        db.commit()

    # Passes until one re-encrypts nothing: a request that read the old
    # current version just before the new one was committed may still have
    # written an old blob behind the first pass. What is left then opens with
    # no version and stays as it is.
    reencrypted = 0
    while True:
        done, failed = _reencrypt_pass(factory, org, version, batch_size)
        reencrypted += done
        if done == 0:
            break

    with factory() as db:
        tenancy.set_session_org(db, org)
        if failed == 0:
            now = datetime.now(UTC)
            for row in db.scalars(
                select(OrgKey).where(OrgKey.org_id == org, OrgKey.version < version, OrgKey.retired_at.is_(None))
            ).all():
                row.retired_at = now
            db.add(
                AuditLog(
                    actor_kind='system',
                    action='org_key_rotated',
                    reason=f'version {version}, {reencrypted} identities re-encrypted',
                )
            )
        db.commit()
    return RotationResult(version=version, started=started, reencrypted=reencrypted, failed=failed)


def _reencrypt_pass(factory: sessionmaker, org: uuid.UUID, version: int, batch_size: int) -> tuple[int, int]:
    """One pass over the identities not on `version`, in batches of one
    transaction each. Returns (re-encrypted, not opening)."""
    from app.models.models import Device

    prefix = f'k{version}:'
    reencrypted = failed = 0
    last_id: uuid.UUID | None = None
    while True:
        with factory() as db:
            tenancy.set_session_org(db, org)
            query = select(Device).where(
                Device.org_id == org, Device.identity_enc.is_not(None), ~Device.identity_enc.startswith(prefix)
            )
            if last_id is not None:
                query = query.where(Device.id > last_id)
            devices = db.scalars(query.order_by(Device.id).limit(batch_size).with_for_update()).all()
            if not devices:
                return reencrypted, failed
            target = key_version(db, version)
            keys: dict[int, DataKey | None] = {}
            for device in devices:
                v, payload = blob_version(device.identity_enc)
                if v not in keys:
                    keys[v] = key_version(db, v)
                try:
                    if keys[v] is None:
                        raise ValueError
                    identity = open_identity(keys[v], payload)
                except (InvalidTag, ValueError):
                    failed += 1
                    continue
                device.identity_enc = seal_identity(version, target, identity)
                reencrypted += 1
            last_id = devices[-1].id
            db.commit()
