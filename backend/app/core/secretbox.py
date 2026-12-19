# app/core/secretbox.py
# Encryption for secrets that Antipastar has to use again in cleartext later
# (SIEM integrations: client secrets, TLS client keys). Passwords and API keys
# are hashed instead and never go through here.
#
#   blob = 'v1:' + base64(nonce[12] || ciphertext || tag[16])
#
# AES-256-GCM with INTEGRATIONS_KEY. The associated data names the place the
# secret belongs to (e.g. 'integration:<id>:client_secret'): a blob copied into
# another row or field no longer decrypts.
#
# Rotation: the old key moves to INTEGRATIONS_KEY_PREVIOUS. decrypt() still
# accepts it, needs_reencrypt() tells which blobs to encrypt again.

import base64
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core.config import get_settings

_PREFIX = 'v1:'
_NONCE_LEN = 12


class SecretBoxUnavailable(RuntimeError):
    """INTEGRATIONS_KEY is not set."""


class SecretBoxError(ValueError):
    """The blob is malformed or does not decrypt with any configured key."""


def is_configured() -> bool:
    return bool(get_settings().integrations_key)


def _current() -> AESGCM:
    key = get_settings().integrations_key
    if not key:
        raise SecretBoxUnavailable('INTEGRATIONS_KEY is not set')
    return AESGCM(bytes.fromhex(key))


def _all_keys() -> list[tuple[bool, AESGCM]]:
    """(is_current, key) for every configured key, current first."""
    s = get_settings()
    return [
        (current, AESGCM(bytes.fromhex(k)))
        for current, k in ((True, s.integrations_key), (False, s.integrations_key_previous))
        if k
    ]


def encrypt(plaintext: str, aad: str) -> str:
    nonce = secrets.token_bytes(_NONCE_LEN)
    ct = _current().encrypt(nonce, plaintext.encode(), aad.encode())
    return _PREFIX + base64.b64encode(nonce + ct).decode()


def _open(blob: str, aad: str) -> tuple[str, bool]:
    """Return (plaintext, whether the current key decrypted it)."""
    keys = _all_keys()
    if not keys:
        raise SecretBoxUnavailable('INTEGRATIONS_KEY is not set')
    if not blob.startswith(_PREFIX):
        raise SecretBoxError('unknown format')
    try:
        raw = base64.b64decode(blob[len(_PREFIX) :], validate=True)
    except ValueError:
        raise SecretBoxError('invalid encoding') from None
    if len(raw) < _NONCE_LEN + 16:
        raise SecretBoxError('too short')
    for current, key in keys:
        try:
            return key.decrypt(raw[:_NONCE_LEN], raw[_NONCE_LEN:], aad.encode()).decode(), current
        except InvalidTag:
            continue
    raise SecretBoxError('does not decrypt with the configured key(s)')


def decrypt(blob: str, aad: str) -> str:
    return _open(blob, aad)[0]


def needs_reencrypt(blob: str, aad: str) -> bool:
    """True if the blob only decrypts with INTEGRATIONS_KEY_PREVIOUS."""
    return not _open(blob, aad)[1]


def reencrypt(blob: str, aad: str) -> str:
    """Encrypt again with the current key (fresh nonce)."""
    return encrypt(decrypt(blob, aad), aad)
