# Secrets of integrations: AES-256-GCM with INTEGRATIONS_KEY (app/core/secretbox.py)
# and the validation of the key in the settings.

import base64

import pytest
from pydantic import ValidationError

from app.core import secretbox
from app.core.config import Settings, get_settings

KEY_A = 'a' * 64
KEY_B = '0123456789abcdef' * 4
AAD = 'integration:6f0c:client_secret'


@pytest.fixture
def keys(monkeypatch):
    def _set(current: str = KEY_A, previous: str = ''):
        monkeypatch.setattr(get_settings(), 'integrations_key', current)
        monkeypatch.setattr(get_settings(), 'integrations_key_previous', previous)

    _set()
    return _set


# ── Encryption ────────────────────────────────────────────────────


def test_roundtrip(keys):
    blob = secretbox.encrypt('s3cr3t-ä', AAD)
    assert blob.startswith('v1:')
    assert 's3cr3t' not in blob
    assert secretbox.decrypt(blob, AAD) == 's3cr3t-ä'


def test_empty_plaintext_roundtrip(keys):
    assert secretbox.decrypt(secretbox.encrypt('', AAD), AAD) == ''


def test_fresh_nonce_per_encryption(keys):
    assert secretbox.encrypt('x', AAD) != secretbox.encrypt('x', AAD)


def test_blob_is_bound_to_its_place(keys):
    blob = secretbox.encrypt('x', AAD)
    with pytest.raises(secretbox.SecretBoxError):
        secretbox.decrypt(blob, 'integration:6f0c:tls_client_key')
    with pytest.raises(secretbox.SecretBoxError):
        secretbox.decrypt(blob, 'integration:other:client_secret')


def test_tampered_blob_is_rejected(keys):
    raw = bytearray(base64.b64decode(secretbox.encrypt('x', AAD)[3:]))
    raw[-1] ^= 1
    with pytest.raises(secretbox.SecretBoxError):
        secretbox.decrypt('v1:' + base64.b64encode(bytes(raw)).decode(), AAD)


@pytest.mark.parametrize('blob', ['', 'plain', 'v2:AAAA', 'v1:not base64!', 'v1:' + 'A' * 8])
def test_malformed_blobs(keys, blob):
    with pytest.raises(secretbox.SecretBoxError):
        secretbox.decrypt(blob, AAD)


def test_wrong_key_does_not_decrypt(keys):
    blob = secretbox.encrypt('x', AAD)
    keys(KEY_B)
    with pytest.raises(secretbox.SecretBoxError):
        secretbox.decrypt(blob, AAD)


def test_unconfigured_key(keys):
    keys('')
    assert not secretbox.is_configured()
    with pytest.raises(secretbox.SecretBoxUnavailable):
        secretbox.encrypt('x', AAD)
    with pytest.raises(secretbox.SecretBoxUnavailable):
        secretbox.decrypt('v1:AAAA', AAD)


# ── Rotation ──────────────────────────────────────────────────────


def test_previous_key_still_decrypts_and_is_flagged(keys):
    old = secretbox.encrypt('x', AAD)
    keys(KEY_B, previous=KEY_A)
    assert secretbox.decrypt(old, AAD) == 'x'
    assert secretbox.needs_reencrypt(old, AAD)

    new = secretbox.reencrypt(old, AAD)
    assert not secretbox.needs_reencrypt(new, AAD)
    keys(KEY_B)  # previous key removed after the rotation
    assert secretbox.decrypt(new, AAD) == 'x'


def test_only_previous_key_set(keys):
    old = secretbox.encrypt('x', AAD)
    keys('', previous=KEY_A)
    assert secretbox.decrypt(old, AAD) == 'x'
    assert secretbox.needs_reencrypt(old, AAD)
    with pytest.raises(secretbox.SecretBoxUnavailable):
        secretbox.reencrypt(old, AAD)


# ── Settings validation ───────────────────────────────────────────


def _settings(**kw) -> Settings:
    base = {'secret_key': 's' * 64, 'hmac_salt': 'h' * 64}
    return Settings(_env_file=None, **{**base, **kw})


@pytest.mark.parametrize('value', ['abc', 'g' * 64, 'a' * 63, 'a' * 65, 'a' * 32])
def test_invalid_key_is_refused(value):
    with pytest.raises(ValidationError, match='INTEGRATIONS_KEY must be 64 hex'):
        _settings(integrations_key=value)
    with pytest.raises(ValidationError, match='INTEGRATIONS_KEY_PREVIOUS must be 64 hex'):
        _settings(integrations_key=KEY_A, integrations_key_previous=value)


def test_key_is_normalised():
    assert _settings(integrations_key=' ' + KEY_A.upper() + ' ').integrations_key == KEY_A


def test_empty_key_is_allowed():
    assert _settings(integrations_key='').integrations_key == ''


@pytest.mark.parametrize('field', ['secret_key', 'hmac_salt'])
def test_key_must_not_reuse_other_secrets(field):
    with pytest.raises(ValidationError, match='must not reuse'):
        _settings(integrations_key=KEY_A, **{field: KEY_A.upper()})


def test_previous_must_differ():
    with pytest.raises(ValidationError, match='must differ'):
        _settings(integrations_key=KEY_A, integrations_key_previous=KEY_A)
