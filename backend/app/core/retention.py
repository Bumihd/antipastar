# app/core/retention.py
# Data minimisation: regular cleanup, at startup and periodically afterwards.
#
#   • events older than EVENT_RETENTION_DAYS
#   • devices that have not reported for DEVICE_RETENTION_DAYS – including their
#     events, findings, viewer assignments, device-scoped role assignments and
#     encrypted identity
#   • expired token revocations and rate-limit windows
#   • SIEM outbox rows past their retention (app/siem/outbox.py: cleanup)
#   • data key versions retired more than ORG_KEY_RETIRED_DAYS ago and no
#     longer used by an identity (app/core/keys.py: purge_retired_keys)
#
# The FKs have no ON DELETE CASCADE → delete children first. With multiple
# workers/replicas, an advisory lock ensures only one run at a time. Tenant
# data is cleaned per active organisation, one transaction each.

import logging
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, select
from sqlalchemy.orm import Session, sessionmaker

from app.core import keys, ratelimit, tenancy
from app.core.brand import PRODUCT_SLUG
from app.core.config import get_settings
from app.core.database import SessionLocal
from app.models.models import (
    Device,
    EventFinding,
    PasteEvent,
    RevokedToken,
    RoleAssignment,
    ViewerDeviceAssignment,
)
from app.siem import outbox as siem_outbox

log = logging.getLogger(PRODUCT_SLUG)

_LOCK_ID = 0x70617374  # arbitrary but fixed ("past")
INTERVAL_SECONDS = 6 * 3600


def _delete_events(db: Session, where) -> int:
    ids = select(PasteEvent.id).where(where)
    db.execute(delete(EventFinding).where(EventFinding.event_id.in_(ids)))
    return db.execute(delete(PasteEvent).where(where)).rowcount


def stale_devices(days: int, now: datetime | None = None):
    cutoff = (now or datetime.now(UTC)) - timedelta(days=days)
    return select(Device.id).where(Device.last_seen < cutoff)


def purge_stale_devices(db: Session, days: int, now: datetime | None = None) -> int:
    """Delete devices that have not reported for `days` days, including all related data."""
    ids = stale_devices(days, now)
    _delete_events(db, PasteEvent.device_id.in_(ids))
    db.execute(delete(ViewerDeviceAssignment).where(ViewerDeviceAssignment.device_id.in_(ids)))
    # No foreign key on scope_id: a grant on a deleted device must not stay
    db.execute(delete(RoleAssignment).where(RoleAssignment.scope_type == 'device', RoleAssignment.scope_id.in_(ids)))
    return db.execute(delete(Device).where(Device.id.in_(ids))).rowcount


def cleanup_org(db: Session, now: datetime) -> dict:
    """Retention of one organisation; `db` is bound to it. Does not commit."""
    settings = get_settings()
    return {
        'events': _delete_events(db, PasteEvent.ts < now - timedelta(days=settings.event_retention_days)),
        'devices': purge_stale_devices(db, settings.device_retention_days, now)
        if settings.device_retention_days > 0
        else 0,
        'siem_outbox': _cleanup_siem_outbox(db, now),
        'org_keys': len(keys.purge_retired_keys(db, settings.org_key_retired_days, now)),
    }


def run_cleanup(session_factory: sessionmaker = SessionLocal) -> dict | None:
    """One cleanup run: global tables, then every active organisation in a
    transaction of its own. Returns None if another worker is cleaning up (the
    lock is held by the global transaction until all organisations are done)."""
    now = datetime.now(UTC)
    result = {'revoked_tokens': 0, 'events': 0, 'devices': 0, 'org_keys': 0, 'siem_outbox': {}}
    with session_factory() as db:
        if not tenancy.try_advisory_lock(db, _LOCK_ID):
            return None
        result['revoked_tokens'] = db.execute(delete(RevokedToken).where(RevokedToken.expires_at < now)).rowcount
        ratelimit.purge_expired(db)
        for org, org_db in tenancy.org_sessions(session_factory):
            try:
                org_result = cleanup_org(org_db, now)
                org_db.commit()
            except Exception:
                # One organisation must not stop the cleanup of the others
                org_db.rollback()
                log.warning(
                    'Retention cleanup of an organisation failed – skipped.',
                    exc_info=True,
                    extra={'event': 'retention_org_failed', 'org_id': str(org)},
                )
                continue
            result['events'] += org_result['events']
            result['devices'] += org_result['devices']
            result['org_keys'] += org_result['org_keys']
            for key, n in org_result['siem_outbox'].items():
                result['siem_outbox'][key] = result['siem_outbox'].get(key, 0) + n
        db.commit()

    if (
        result['revoked_tokens']
        or result['events']
        or result['devices']
        or result['org_keys']
        or any(result['siem_outbox'].values())
    ):
        log.info('retention cleanup', extra={'event': 'retention_cleanup', **result})
    return result


def _cleanup_siem_outbox(db: Session, now: datetime) -> dict:
    """In a savepoint: a SIEM problem must not stop the rest of the cleanup."""
    try:
        with db.begin_nested():
            return siem_outbox.cleanup(db, now)
    except Exception:
        log.warning('SIEM outbox cleanup failed – ignored.', exc_info=True, extra={'event': 'siem_cleanup_failed'})
        return {}
