# app/core/security.py

import functools
import hashlib
import hmac
import secrets
from datetime import UTC, datetime, timedelta

import bcrypt
import jwt
from cryptography.exceptions import InvalidTag

from app.core import keys
from app.core.config import get_settings

settings = get_settings()

# bcrypt processes at most 72 bytes. Older versions truncated silently, bcrypt >= 5
# raises an error – truncating explicitly keeps existing hashes compatible.
_BCRYPT_MAX_BYTES = 72


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode()[:_BCRYPT_MAX_BYTES], bcrypt.gensalt()).decode()


def verify_password(plain: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(plain.encode()[:_BCRYPT_MAX_BYTES], hashed.encode())
    except ValueError:
        # Not a valid bcrypt hash
        return False


@functools.cache
def _dummy_hash() -> str:
    # Same cost as every stored hash (hash_password), made once per process
    return hash_password(secrets.token_hex(16))


def verify_no_password(plain: str) -> bool:
    """For a login without a matching account (unknown, inactive, no organisation):
    one bcrypt check against a throwaway hash, so the answer takes as long as a
    wrong password and does not tell whether the account exists. Always False."""
    verify_password(plain, _dummy_hash())
    return False


def create_access_token(
    subject: str, expires_delta: timedelta | None = None, claims: dict | None = None
) -> tuple[str, str]:
    """Return (token, jti). The jti is needed for revocation. `claims` adds
    claims such as the organisation ('org') or the token type ('typ')."""
    expire = datetime.now(UTC) + (expires_delta or timedelta(minutes=settings.access_token_expire_minutes))
    jti = secrets.token_hex(16)
    token = jwt.encode(
        {**(claims or {}), 'sub': subject, 'exp': expire, 'jti': jti},
        settings.secret_key,
        algorithm=settings.algorithm,
    )
    return token, jti


def decode_token(token: str) -> dict | None:
    """All claims of a valid, unexpired token, else None."""
    try:
        return jwt.decode(token, settings.secret_key, algorithms=[settings.algorithm])
    except Exception:
        return None


def decode_access_token(token: str) -> tuple[str | None, str | None]:
    """Return (subject, jti)."""
    payload = decode_token(token) or {}
    return payload.get('sub'), payload.get('jti')


def hash_device_id(db, device_id: str) -> str:
    """
    Create a deterministic, irreversible hash of the device ID with the hmac
    subkey of the session's organisation (app/core/keys.py).
    Same device ID in the same organisation → always the same hash; in another
    organisation a different one. Cannot be reversed without the data key.
    """
    _version, key = keys.current_key(db)
    return hmac.new(key.hmac_key, device_id.encode(), hashlib.sha256).hexdigest()


# Prefixes of new keys and tokens. Keys and tokens of the former name Pastegate
# (pg_…, pgr_…) stay valid: the hash is over the whole string, so they need no
# migration; only the prefix check for personal tokens has to know both.
API_KEY_PREFIX = 'ap_'
LEGACY_API_KEY_PREFIX = 'pg_'  # pg_/pgr_ accepted until 0.4
ACCESS_TOKEN_PREFIX = 'apr_'
LEGACY_ACCESS_TOKEN_PREFIX = 'pgr_'
ACCESS_TOKEN_PREFIXES = (ACCESS_TOKEN_PREFIX, LEGACY_ACCESS_TOKEN_PREFIX)


def generate_api_key() -> str:
    """Generate a secure API key in the format ap_<64 hex chars>."""
    return f'{API_KEY_PREFIX}{secrets.token_hex(32)}'


def generate_access_token() -> str:
    """Personal, read-only reporting token in the format apr_<64 hex chars>."""
    return f'{ACCESS_TOKEN_PREFIX}{secrets.token_hex(32)}'


def hash_api_key(key: str) -> str:
    """
    HMAC-SHA256 of the API key with SECRET_KEY as salt.
    Safer than plain SHA-256 – prevents rainbow-table attacks after a DB leak.
    Deterministic: same key + same secret = same hash.
    """
    return hmac.new(
        settings.secret_key.encode(),
        key.encode(),
        hashlib.sha256,
    ).hexdigest()


# ── Device identity (encrypted at rest) ───────────────────────────
# The extension transmits the identity (e.g. profile email). Only AES-GCM
# ciphertext is stored, with the identity key of the session's organisation
# (current version; app/core/keys.py); it is decrypted only for itsec/infosec
# and every access is audited.


def encrypt_identity(db, identity: str) -> str:
    version, key = keys.current_key(db)
    return keys.seal_identity(version, key, identity)


def decrypt_identity(db, blob: str | None) -> str | None:
    if not blob:
        return None
    version, payload = keys.blob_version(blob)
    key = keys.key_version(db, version)
    if key is None:
        return None
    try:
        return keys.open_identity(key, payload)
    except (InvalidTag, ValueError):
        return None
