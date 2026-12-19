# A realistic Pastegate 0.2 data set for migration tests.
#
#   manifest = seed(conn)   # conn: SQLAlchemy connection to a schema at 0012_siem
#
# Raw SQL only, no ORM models: the models change from 0.3 on, this data set must
# keep describing a 0.2 database. For the same reason the hashes and ciphertexts
# are produced by a FROZEN copy of the 0.2 derivations below (from
# app/core/security.py and app/core/secretbox.py at 0.2.0-alpha.1). Do not
# replace them with imports from app.*: after the app code changes, the seed
# must still contain exactly what a 0.2 installation wrote.
#
# Keys come from the arguments or, by default, from SECRET_KEY, HMAC_SALT and
# INTEGRATIONS_KEY in the environment (the test conftest sets them).

import base64
import hashlib
import hmac
import json
import os
import secrets
import uuid
from datetime import UTC, datetime, timedelta

import bcrypt
import pyotp
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import text
from sqlalchemy.engine import Connection

REVISION = '0012_siem'
PASSWORD = 'seed-password-02'

# ── Frozen 0.2 derivations (do not import from app.*) ─────────────


def _hash_key_02(secret_key: str, raw: str) -> str:
    """API keys (pg_…) and personal tokens (pgr_…): HMAC-SHA256 with SECRET_KEY."""
    return hmac.new(secret_key.encode(), raw.encode(), hashlib.sha256).hexdigest()


def _hash_device_02(hmac_salt: str, device_id: str) -> str:
    """Device hash: HMAC-SHA256 of the raw device UUID with HMAC_SALT."""
    return hmac.new(hmac_salt.encode(), device_id.encode(), hashlib.sha256).hexdigest()


def _encrypt_identity_02(hmac_salt: str, identity: str) -> str:
    """devices.identity_enc: AES-GCM, key HMAC(HMAC_SALT, 'pastegate-identity-v1'),
    associated data 'device-identity', base64(nonce[12] || ciphertext || tag)."""
    key = hmac.new(hmac_salt.encode(), b'pastegate-identity-v1', hashlib.sha256).digest()
    nonce = secrets.token_bytes(12)
    return base64.b64encode(nonce + AESGCM(key).encrypt(nonce, identity.encode(), b'device-identity')).decode()


def _secretbox_02(integrations_key: str, plaintext: str, aad: str) -> str:
    """SIEM secrets: 'v1:' + base64(nonce[12] || AES-256-GCM(INTEGRATIONS_KEY))."""
    nonce = secrets.token_bytes(12)
    ct = AESGCM(bytes.fromhex(integrations_key)).encrypt(nonce, plaintext.encode(), aad.encode())
    return 'v1:' + base64.b64encode(nonce + ct).decode()


def _bcrypt_02(password: str) -> str:
    # 0.2 truncates to 72 bytes; low cost keeps the seed fast and verifies the same way
    return bcrypt.hashpw(password.encode()[:72], bcrypt.gensalt(rounds=4)).decode()


# ── Data set ──────────────────────────────────────────────────────

ROLES = ('itsec', 'infosec', 'admin', 'management', 'dataprivacy', 'viewer')

# username → role; seed-admin has TOTP enabled
USERS = {
    'seed-itsec': 'itsec',
    'seed-infosec': 'infosec',
    'seed-admin': 'admin',
    'seed-management': 'management',
    'seed-dataprivacy': 'dataprivacy',
    'seed-viewer-a': 'viewer',
    'seed-viewer-b': 'viewer',
}
TOTP_USER = 'seed-admin'

# Raw device UUIDs as the extension keeps them; identities for the first three
DEVICES = [
    ('3f1c2a9e-6b1d-4f7a-9d1e-0a1b2c3d4e01', 'alice.liddell@corp.example', 'Finance laptop'),
    ('3f1c2a9e-6b1d-4f7a-9d1e-0a1b2c3d4e02', 'bob.builder@corp.example', None),
    ('3f1c2a9e-6b1d-4f7a-9d1e-0a1b2c3d4e03', 'carol.danvers@corp.example', None),
    ('3f1c2a9e-6b1d-4f7a-9d1e-0a1b2c3d4e04', None, 'Kiosk'),
    ('3f1c2a9e-6b1d-4f7a-9d1e-0a1b2c3d4e05', None, None),
]
VIEWER_DEVICES = {'seed-viewer-a': [0, 1], 'seed-viewer-b': [2]}

ACTIONS = ('blocked', 'blocked_hard', 'allowed')
HOSTS = ('chat.openai.com', 'claude.ai', 'gemini.google.com', None)
FINDINGS = (
    (),
    (('aws_access_key', 'critical'),),
    (('github_token', 'high'), ('email_address', 'low')),
    (('iban', 'medium'),),
)
EVENTS_PER_DEVICE = 8

TABLES = (
    'users',
    'devices',
    'viewer_device_assignments',
    'paste_events',
    'event_findings',
    'audit_log',
    'domain_rules',
    'custom_rules',
    'api_keys',
    'access_tokens',
    'revoked_tokens',
    'siem_integrations',
    'siem_outbox',
    'setup_state',
    'app_settings',
)


def _id() -> uuid.UUID:
    return uuid.uuid4()


def _insert(conn: Connection, table: str, rows: list[dict]) -> None:
    if not rows:
        return
    cols = list(rows[0])
    values = ', '.join(f':{c}' for c in cols)
    conn.execute(text(f'INSERT INTO {table} ({", ".join(cols)}) VALUES ({values})'), rows)


def counts(conn: Connection) -> dict[str, int]:
    return {t: conn.execute(text(f'SELECT count(*) FROM {t}')).scalar_one() for t in TABLES}


def _siem_document_02(ev: dict) -> dict:
    """A queued SIEM document as 0.2 rendered it (former product name)."""
    return {
        '@timestamp': ev['ts'].isoformat(),
        'schema_version': '1.0',
        'ecs': {'version': '8.11'},
        'event': {'id': str(ev['id']), 'kind': 'alert', 'module': 'pastegate', 'dataset': 'pastegate.paste'},
        'observer': {'vendor': 'Pastegate', 'product': 'Pastegate', 'version': '0.2.0'},
        'pastegate': {'device_hash': 'a' * 64, 'severity': None, 'findings': []},
    }


def seed(
    conn: Connection,
    *,
    secret_key: str | None = None,
    hmac_salt: str | None = None,
    integrations_key: str | None = None,
) -> dict:
    """Insert the data set; does not commit. Returns the manifest."""
    secret_key = secret_key or os.environ['SECRET_KEY']
    hmac_salt = hmac_salt or os.environ['HMAC_SALT']
    integrations_key = integrations_key or os.environ['INTEGRATIONS_KEY']
    rev = conn.execute(text('SELECT version_num FROM alembic_version')).scalar_one()
    if rev != REVISION:
        raise RuntimeError(f'seed_02 needs a schema at {REVISION}, found {rev}')

    # Recent timestamps: the retention at app start must not remove anything
    now = datetime.now(UTC).replace(second=0, microsecond=0)

    # Users
    totp_secret = pyotp.random_base32()
    users = {name: _id() for name in USERS}
    _insert(
        conn,
        'users',
        [
            {
                'id': users[name],
                'username': name,
                'email': f'{name}@corp.example',
                'password_hash': _bcrypt_02(PASSWORD),
                'role': role,
                'totp_secret': totp_secret if name == TOTP_USER else None,
                'totp_enabled': name == TOTP_USER,
                'is_active': True,
                'created_at': now - timedelta(days=60),
                'last_login': now - timedelta(days=1),
                'totp_failed_attempts': 0,
            }
            for name, role in USERS.items()
        ],
    )
    itsec, admin = users['seed-itsec'], users['seed-admin']

    # Devices
    device_ids = [_id() for _ in DEVICES]
    _insert(
        conn,
        'devices',
        [
            {
                'id': device_ids[i],
                'device_hash': _hash_device_02(hmac_salt, raw),
                'first_seen': now - timedelta(days=20),
                'last_seen': now - timedelta(hours=i + 1),
                'event_count': EVENTS_PER_DEVICE,
                'label': label,
                'identity_enc': _encrypt_identity_02(hmac_salt, identity) if identity else None,
            }
            for i, (raw, identity, label) in enumerate(DEVICES)
        ],
    )

    _insert(
        conn,
        'viewer_device_assignments',
        [
            {
                'id': _id(),
                'user_id': users[viewer],
                'device_id': device_ids[i],
                'assigned_at': now - timedelta(days=10),
                'assigned_by': itsec,
                'note': 'seed',
            }
            for viewer, indexes in VIEWER_DEVICES.items()
            for i in indexes
        ],
    )

    # Events and findings: every action, with and without host and client_event_id
    events, findings = [], []
    for d, device_id in enumerate(device_ids):
        for n in range(EVENTS_PER_DEVICE):
            k = d * EVENTS_PER_DEVICE + n
            event_id = _id()
            events.append(
                {
                    'id': event_id,
                    'device_id': device_id,
                    'ts': now - timedelta(days=n, minutes=d),
                    'received_at': now - timedelta(days=n, minutes=d) + timedelta(seconds=30),
                    'url_hash': hashlib.sha256(f'https://example.org/{k}'.encode()).hexdigest(),
                    'action': ACTIONS[k % len(ACTIONS)],
                    'host': HOSTS[k % len(HOSTS)],
                    'client_event_id': _id() if k % 2 else None,
                }
            )
            for rule_id, severity in FINDINGS[k % len(FINDINGS)]:
                findings.append({'id': _id(), 'event_id': event_id, 'rule_id': rule_id, 'severity': severity})
    _insert(conn, 'paste_events', events)
    _insert(conn, 'event_findings', findings)

    # Rules
    _insert(
        conn,
        'domain_rules',
        [
            {'id': _id(), 'pattern': p, 'mode': m, 'is_active': a, 'created_at': now - timedelta(days=30)}
            for p, m, a in (
                ('*.chatgpt.com', 'hard_block', True),
                ('claude.ai', 'warn', True),
                ('intranet.corp.example', 'allow', True),
                ('old.example', 'warn', False),
            )
        ],
    )
    custom_rule_id = _id()
    _insert(
        conn,
        'custom_rules',
        [
            {
                'id': custom_rule_id,
                'name': 'Project codenames',
                'description': 'Internal project names',
                'kind': 'keywords',
                'config': json.dumps({'words': ['bluebird', 'nightjar'], 'case_sensitive': False, 'whole_word': True}),
                'severity': 'high',
                'is_active': True,
                'created_at': now - timedelta(days=15),
                'updated_at': now - timedelta(days=15),
                'created_by': admin,
            },
            {
                'id': _id(),
                'name': 'Ticket numbers',
                'description': None,
                'kind': 'regex',
                'config': json.dumps({'pattern': r'\bSEC-\d{4,6}\b', 'case_sensitive': True}),
                'severity': 'medium',
                'is_active': False,
                'created_at': now - timedelta(days=14),
                'updated_at': now - timedelta(days=2),
                'created_by': None,
            },
        ],
    )
    # A finding of the custom rule (public id custom_<8 hex>)
    findings_custom = {
        'id': _id(),
        'event_id': events[0]['id'],
        'rule_id': f'custom_{custom_rule_id.hex[:8]}',
        'severity': 'high',
    }
    _insert(conn, 'event_findings', [findings_custom])

    # API keys: active base key, deploy key under it, revoked key
    raw_api_key = 'pg_' + secrets.token_hex(32)
    raw_deploy_key = 'pg_' + secrets.token_hex(32)
    raw_revoked_key = 'pg_' + secrets.token_hex(32)
    base_key = _id()
    _insert(
        conn,
        'api_keys',
        [
            {
                'id': base_key,
                'user_id': admin,
                'name': 'Initial key',
                'key_hash': _hash_key_02(secret_key, raw_api_key),
                'is_active': True,
                'created_at': now - timedelta(days=60),
                'last_used': now - timedelta(hours=1),
                'parent_id': None,
            },
            {
                'id': _id(),
                'user_id': admin,
                'name': 'Deploy: Initial key',
                'key_hash': _hash_key_02(secret_key, raw_deploy_key),
                'is_active': True,
                'created_at': now - timedelta(days=50),
                'last_used': None,
                'parent_id': base_key,
            },
            {
                'id': _id(),
                'user_id': admin,
                'name': 'Revoked key',
                'key_hash': _hash_key_02(secret_key, raw_revoked_key),
                'is_active': False,
                'created_at': now - timedelta(days=40),
                'last_used': None,
                'parent_id': None,
            },
        ],
    )

    # Personal tokens: active, active with expiry, revoked
    raw_token = 'pgr_' + secrets.token_hex(32)
    raw_revoked_token = 'pgr_' + secrets.token_hex(32)
    _insert(
        conn,
        'access_tokens',
        [
            {
                'id': _id(),
                'user_id': uid,
                'name': name,
                'token_hash': _hash_key_02(secret_key, raw),
                'is_active': active,
                'created_at': now - timedelta(days=5),
                'last_used': None,
                'expires_at': expires,
            }
            for uid, name, raw, active, expires in (
                (itsec, 'Grafana', raw_token, True, None),
                (users['seed-management'], 'BI', 'pgr_' + secrets.token_hex(32), True, now + timedelta(days=30)),
                (itsec, 'Old', raw_revoked_token, False, None),
            )
        ],
    )

    # A logged-out JWT (expires in the future, so the start-up cleanup keeps it)
    _insert(
        conn,
        'revoked_tokens',
        [{'jti': secrets.token_hex(16), 'user_id': itsec, 'revoked_at': now, 'expires_at': now + timedelta(hours=8)}],
    )

    # SIEM integration with an encrypted secret and outbox rows in every status
    integration_id = _id()
    siem_secret = 'sentinel-client-secret-' + secrets.token_hex(8)
    aad = f'integration:{integration_id}:client_secret'
    _insert(
        conn,
        'siem_integrations',
        [
            {
                'id': integration_id,
                'name': 'Sentinel',
                'kind': 'sentinel',
                'enabled': True,
                'config': json.dumps(
                    {
                        'tenant_id': '11111111-2222-3333-4444-555555555555',
                        'client_id': '66666666-7777-8888-9999-000000000000',
                        'endpoint': 'https://dce-seed.westeurope-1.ingest.monitor.azure.com',
                        'dcr_immutable_id': 'dcr-' + '0' * 32,
                        'stream_name': 'Custom-PastegateEvents',
                        'cloud': 'public',
                    }
                ),
                'secrets_enc': json.dumps({'client_secret': _secretbox_02(integrations_key, siem_secret, aad)}),
                'min_severity': 'low',
                'actions': json.dumps(list(ACTIONS)),
                'include_url_hash': False,
                'schema_major': 1,
                'consecutive_failures': 0,
                'created_at': now - timedelta(days=7),
                'updated_at': now - timedelta(days=7),
                'created_by': itsec,
            }
        ],
    )
    outbox = []
    for status, ev in zip(('pending', 'pending', 'delivered', 'dead'), events[:4], strict=True):
        outbox.append(
            {
                'integration_id': integration_id,
                'event_id': ev['id'],
                'payload': json.dumps(_siem_document_02(ev)),
                'status': status,
                'attempts': {'pending': 0, 'delivered': 1, 'dead': 3}[status],
                'refusals': 0,
                'next_attempt_at': now,
                'last_error': 'HTTP 400: rejected' if status == 'dead' else None,
                'created_at': ev['received_at'],
                'delivered_at': now if status == 'delivered' else None,
            }
        )
    _insert(conn, 'siem_outbox', outbox)

    # Audit log: user and system entries
    target = _hash_device_02(hmac_salt, DEVICES[0][0])
    _insert(
        conn,
        'audit_log',
        [
            {
                'id': _id(),
                'ts': now - timedelta(days=d),
                'actor_id': actor,
                'actor_kind': kind,
                'approver_id': None,
                'action': action,
                'target_hash': th,
                'reason': reason,
                'ip_address': ip,
            }
            for d, actor, kind, action, th, reason, ip in (
                (9, admin, 'user', 'login', None, None, '10.0.0.5'),
                (8, itsec, 'user', 'identity_viewed', target, None, '10.0.0.6'),
                (7, itsec, 'user', 'viewer_assigned', target, None, '10.0.0.6'),
                (6, itsec, 'user', 'token_created', None, 'Grafana', None),
                (5, None, 'system', 'siem_key_rotated', None, '1 integration', None),
                (4, None, 'system', 'ingest_new_device_limit', base_key.hex, 'key Initial key: more', '10.0.0.9'),
            )
        ],
    )

    _insert(conn, 'setup_state', [{'id': 1, 'completed': True, 'completed_at': now - timedelta(days=60)}])
    _insert(conn, 'app_settings', [{'key': 'default_lang', 'value': 'de', 'updated_at': now - timedelta(days=60)}])

    return {
        'counts': counts(conn),
        'password': PASSWORD,
        'users': dict(USERS),
        'totp_user': TOTP_USER,
        'totp_secret': totp_secret,
        'api_key': raw_api_key,
        'deploy_key': raw_deploy_key,
        'revoked_key': raw_revoked_key,
        'personal_token': raw_token,
        'revoked_personal_token': raw_revoked_token,
        'personal_token_user': 'seed-itsec',
        'device': {
            'raw_id': DEVICES[0][0],
            'hash': _hash_device_02(hmac_salt, DEVICES[0][0]),
            'identity': DEVICES[0][1],
            'id': str(device_ids[0]),
        },
        'device_hashes': [_hash_device_02(hmac_salt, raw) for raw, _, _ in DEVICES],
        'viewer_devices': {
            viewer: sorted(_hash_device_02(hmac_salt, DEVICES[i][0]) for i in idx)
            for viewer, idx in VIEWER_DEVICES.items()
        },
        'siem': {'integration_id': str(integration_id), 'field': 'client_secret', 'secret': siem_secret},
        'default_lang': 'de',
    }
