# app/siem/credentials.py
# Secrets of an integration (client secret, TLS client key). Stored in
# siem_integrations.secrets_enc as {field: secretbox blob}; the associated data
# binds every blob to its integration and field.

import uuid

from app.core import secretbox
from app.models.models import SiemIntegration


def secret_aad(integration_id: uuid.UUID, field: str) -> str:
    return f'integration:{integration_id}:{field}'


def set_secret(integration: SiemIntegration, field: str, value: str) -> None:
    """Encrypt and store; needs an id, so assign one before the first flush."""
    if integration.id is None:
        integration.id = uuid.uuid4()
    blob = secretbox.encrypt(value, secret_aad(integration.id, field))
    # Assign a new dict: in-place changes of a JSONB value are not tracked
    integration.secrets_enc = {**(integration.secrets_enc or {}), field: blob}


def clear_secret(integration: SiemIntegration, field: str) -> None:
    integration.secrets_enc = {k: v for k, v in (integration.secrets_enc or {}).items() if k != field}


def has_secret(integration: SiemIntegration, field: str) -> bool:
    return field in (integration.secrets_enc or {})


def get_secret(integration: SiemIntegration, field: str) -> str | None:
    blob = (integration.secrets_enc or {}).get(field)
    return secretbox.decrypt(blob, secret_aad(integration.id, field)) if blob else None


def rotate(integration: SiemIntegration) -> int:
    """Re-encrypt every secret that only opens with INTEGRATIONS_KEY_PREVIOUS.
    Returns the number of re-encrypted fields; raises SecretBoxError if a blob
    opens with neither key."""
    current, changed = dict(integration.secrets_enc or {}), 0
    for field, blob in current.items():
        aad = secret_aad(integration.id, field)
        if secretbox.needs_reencrypt(blob, aad):
            current[field] = secretbox.reencrypt(blob, aad)
            changed += 1
    if changed:
        integration.secrets_enc = current
    return changed


# ── Redaction ─────────────────────────────────────────────────────
# Error texts of a destination (exception messages, refusal reasons) end up in
# last_error, which the API shows. A transport never puts a secret there on
# purpose; this is the safety net against a library that echoes its input.

REDACTED = '[redacted]'
_MIN_REDACT_LEN = 8  # shorter fragments would garble ordinary words


def _secret_values(integration: SiemIntegration) -> list[str]:
    values = []
    for field in integration.secrets_enc or {}:
        try:
            value = get_secret(integration, field)
        except Exception:
            continue  # key missing or blob broken: nothing a transport could echo
        if value:
            values.append(value)
    return values


def redact(integration: SiemIntegration, text: str) -> str:
    """Replace every stored secret of the integration in `text` – the whole
    value and each longer line of it (a PEM key may be echoed in parts)."""
    if not text:
        return text
    fragments = set()
    for value in _secret_values(integration):
        fragments.add(value)
        fragments.update(line.strip() for line in value.splitlines())
    for fragment in sorted(fragments, key=len, reverse=True):
        if len(fragment) >= _MIN_REDACT_LEN or fragment in text.split():
            text = text.replace(fragment, REDACTED)
    return text
