# app/siem/health.py
# Health columns of an integration. Plain UPDATE statements: atomic across
# workers (failures are counted in SQL) and they never touch updated_at, which
# only changes with the configuration.

import uuid
from datetime import UTC, datetime

from sqlalchemy import update
from sqlalchemy.orm import Session

from app.models.models import SiemIntegration


def _now() -> datetime:
    return datetime.now(UTC)


def record_failure(
    db: Session,
    integration_id: uuid.UUID,
    error: str,
    *,
    now: datetime | None = None,
    backoff_until: datetime | None = None,
) -> None:
    """Count a failure; does not commit. backoff_until pauses the destination;
    without it, a running pause stays as it is."""
    values = {
        'last_error_at': now or _now(),
        'last_error': error[:512],
        'consecutive_failures': SiemIntegration.consecutive_failures + 1,
    }
    if backoff_until is not None:
        values['backoff_until'] = backoff_until
    db.execute(update(SiemIntegration).where(SiemIntegration.id == integration_id).values(**values))


def record_success(db: Session, integration_id: uuid.UUID, *, now: datetime | None = None) -> None:
    """Delivery worked: failures reset, pause lifted. last_error stays for the dashboard."""
    db.execute(
        update(SiemIntegration)
        .where(SiemIntegration.id == integration_id)
        .values(
            last_success_at=now or _now(),
            consecutive_failures=0,
            backoff_until=None,
        )
    )


def record_rejection(db: Session, integration_id: uuid.UUID, error: str, *, now: datetime | None = None) -> None:
    """A single document was refused while delivery as such works: shown as the
    last error, but not counted as a failure and no pause."""
    db.execute(
        update(SiemIntegration)
        .where(SiemIntegration.id == integration_id)
        .values(
            last_error_at=now or _now(),
            last_error=error[:512],
        )
    )


def is_insecure(integration: SiemIntegration) -> bool:
    """Events leave in cleartext: syslog over plain TCP or UDP."""
    return integration.kind == 'syslog' and (integration.config or {}).get('transport') in ('tcp', 'udp')


def summary(integration: SiemIntegration, *, now: datetime | None = None) -> dict:
    """Health block of an integration for the API (B6).

    state: disabled | paused (backoff running) | failing | ok | new (nothing delivered yet)
    """
    now = now or _now()
    if not integration.enabled:
        state = 'disabled'
    elif integration.backoff_until and integration.backoff_until > now:
        state = 'paused'
    elif integration.consecutive_failures:
        state = 'failing'
    elif integration.last_success_at:
        state = 'ok'
    else:
        state = 'new'
    iso = lambda dt: dt.isoformat() if dt else None  # noqa: E731
    return {
        'state': state,
        'insecure_transport': is_insecure(integration),
        'last_success_at': iso(integration.last_success_at),
        'last_error_at': iso(integration.last_error_at),
        'last_error': integration.last_error,
        'consecutive_failures': integration.consecutive_failures or 0,
        'backoff_until': iso(integration.backoff_until),
    }
