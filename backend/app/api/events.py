# app/api/events.py
# Receives events from the extension

import uuid
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import insert
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.core import ratelimit
from app.core.config import get_settings
from app.core.database import get_db
from app.core.deps import get_api_key
from app.core.i18n import _
from app.core.security import decrypt_identity, encrypt_identity, hash_device_id
from app.models.models import ApiKey, AuditLog, Device, EventAction, EventFinding, PasteEvent, Severity
from app.siem import outbox as siem_outbox
from app.siem.schema import EventRecord, Finding

router = APIRouter(prefix='/api/v1', tags=['events'])

settings = get_settings()

# ── Rate limits (in the DB, shared across all workers) ────────────
# Per device: an extension flushes about every 30s in batches of <=100, so
# 30 requests/min also drain a large offline backlog quickly.
# Per API key: a deploy key is shared by every device of an organization, so
# its limit only guards against abuse: 6,000/min covers 1,000 devices
# flushing at the same time with room for backlogs.
_INGEST_WINDOW = 60
_INGEST_DEVICE_MAX = 30
_INGEST_MAX = 6000
# Per API key: new devices per hour (limit from INGEST_NEW_DEVICES_PER_KEY_HOUR)
_NEW_DEVICE_WINDOW = 3600


# ── Schemas ───────────────────────────────────────────────────────


class FindingIn(BaseModel):
    rule_id: str = Field(max_length=64)
    severity: Severity


class EventIn(BaseModel):
    # Random UUID per event from the extension; makes retries idempotent
    event_id: uuid.UUID | None = None
    ts: datetime
    url_hash: str = Field(max_length=64)
    host: str | None = Field(default=None, max_length=255)
    action: EventAction
    findings: list[FindingIn] = Field(max_length=50)


class BatchIn(BaseModel):
    device_id: str = Field(min_length=1, max_length=128)
    # Identity set by policy (MDM user_identity or report_identity) – stored only in encrypted form
    identity: str | None = Field(default=None, max_length=254)
    events: list[EventIn] = Field(max_length=100)


# ── Endpoints ─────────────────────────────────────────────────────


@router.get('/health')
def health(api_key: Annotated[ApiKey, Depends(get_api_key)]):
    """Connection test – the extension uses it to check that server + key are correct."""
    return {'status': 'ok'}


def _rate_limited(retry_after: int) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        detail=_('events.rate_limited'),
        headers={'Retry-After': str(retry_after)},
    )


def _check_new_device_limit(db: Session, request: Request, api_key: ApiKey) -> None:
    """Count a new device for the key; over the hourly limit → 429 and one audit entry per hour.

    The slot is counted before the device row exists. Two first batches of the same
    new device at the same time (or a later failure in this request) can count it
    twice; that only makes the limit stricter, never looser.
    """
    limit = settings.ingest_new_devices_per_key_hour
    if not ratelimit.hit(db, f'ingest-new-device:{api_key.id}', limit, _NEW_DEVICE_WINDOW):
        return
    # The first rejection in the window is audited; the second hit on this bucket
    # (and every later one) exceeds 1 and is not.
    if not ratelimit.hit(db, f'ingest-new-device-audit:{api_key.id}', 1, _NEW_DEVICE_WINDOW):
        # Key and limit only – never the device ID or its hash
        db.add(
            AuditLog(
                actor_kind='system',
                action='ingest_new_device_limit',
                target_hash=api_key.id.hex,
                reason=f'key {api_key.name}: more than {limit} new devices per hour',
                ip_address=request.client.host if request.client else None,
            )
        )
        db.commit()
    raise _rate_limited(ratelimit.retry_after(_NEW_DEVICE_WINDOW))


@router.post('/events/batch', status_code=status.HTTP_202_ACCEPTED)
def ingest_batch(
    payload: BatchIn,
    request: Request,
    db: Session = Depends(get_db),
    api_key: ApiKey = Depends(get_api_key),
):
    """
    Receives up to 100 events from an extension instance.
    The device ID is hashed server-side – the raw UUID never leaves the extension.
    Events whose event_id is already stored for the device are skipped and not
    counted again, so the extension can safely retry a batch.
    """
    device_hash = hash_device_id(db, payload.device_id)

    if ratelimit.hit(db, f'ingest:{api_key.id}', _INGEST_MAX, _INGEST_WINDOW):
        raise _rate_limited(ratelimit.retry_after(_INGEST_WINDOW))
    if ratelimit.hit(db, f'ingest:{api_key.id}:{device_hash}', _INGEST_DEVICE_MAX, _INGEST_WINDOW):
        raise _rate_limited(ratelimit.retry_after(_INGEST_WINDOW))

    if not payload.events:
        return {'accepted': 0}

    max_age_days = settings.event_retention_days
    now = datetime.now(UTC)

    # Device upsert
    device = db.query(Device).filter_by(device_hash=device_hash).first()
    if not device:
        _check_new_device_limit(db, request, api_key)
        device = Device(device_hash=device_hash)
        db.add(device)
        db.flush()

    identity = (payload.identity or '').strip()
    if identity and decrypt_identity(db, device.identity_enc) != identity:
        device.identity_enc = encrypt_identity(db, identity)

    rows: list[dict] = []
    findings_by_event: dict[uuid.UUID, list[FindingIn]] = {}
    seen_ids: set[uuid.UUID] = set()
    siem_records: list[EventRecord] = []

    for ev in payload.events:
        # Normalise the timestamp – treat tz-naive values as UTC
        ts = ev.ts if ev.ts.tzinfo is not None else ev.ts.replace(tzinfo=UTC)

        # Timestamp must not be in the future
        if ts > now:
            continue

        # Timestamp must not be older than the retention period
        if (now - ts).days > max_age_days:
            continue

        # Same event twice in one batch
        if ev.event_id is not None:
            if ev.event_id in seen_ids:
                continue
            seen_ids.add(ev.event_id)

        row_id = uuid.uuid4()
        rows.append(
            {
                'id': row_id,
                'device_id': device.id,
                'ts': ts,
                'received_at': now,
                'url_hash': ev.url_hash,
                'host': ev.host or None,
                'action': ev.action,
                'client_event_id': ev.event_id,
            }
        )
        findings_by_event[row_id] = ev.findings

    accepted = 0
    if rows:
        # Already known (device, event_id) pairs are skipped by the unique index;
        # RETURNING yields only the rows that were actually inserted.
        inserted = db.scalars(
            pg_insert(PasteEvent)
            .values(rows)
            .on_conflict_do_nothing(index_elements=['device_id', 'client_event_id'])
            .returning(PasteEvent.id)
        ).all()
        accepted = len(inserted)
        rows_by_id = {row['id']: row for row in rows}

        finding_rows = [
            {'id': uuid.uuid4(), 'event_id': event_id, 'rule_id': f.rule_id, 'severity': f.severity}
            for event_id in inserted
            for f in findings_by_event[event_id]
        ]
        if finding_rows:
            db.execute(insert(EventFinding), finding_rows)

        # Only events that were actually stored go to the SIEM (no duplicates on retry)
        for event_id in inserted:
            row = rows_by_id[event_id]
            siem_records.append(
                EventRecord(
                    id=event_id,
                    ts=row['ts'],
                    received_at=row['received_at'],
                    action=row['action'],
                    host=row['host'],
                    url_hash=row['url_hash'],
                    device_hash=device_hash,
                    findings=tuple(Finding(f.rule_id, f.severity) for f in findings_by_event[event_id]),
                )
            )

    device.last_seen = now
    device.event_count = (device.event_count or 0) + accepted
    # Flush the device update here: enqueue() opens a savepoint, which flushes
    # first, and would report a failure of this update as a SIEM error.
    db.flush()
    # Same transaction: an event is stored and queued for the SIEM, or neither
    siem_outbox.enqueue(db, siem_records)
    db.commit()

    return {'accepted': accepted}
