# app/siem/outbox.py
# Transactional outbox: the ingest path calls enqueue() before its commit, so
# a queued document is never visible without its event.
#
# Rule: SIEM delivery never blocks or fails event ingest. enqueue() runs in a
# savepoint and swallows every error – the events are stored either way. A
# destination whose document cannot be rendered is skipped and marked as
# failing in its health columns; the other destinations still get the event.

import logging
from datetime import datetime, timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.core.brand import PRODUCT_SLUG
from app.core.config import get_settings
from app.models.models import SiemIntegration, SiemOutbox
from app.siem.health import record_failure
from app.siem.schema import SEVERITY_LEVEL, EventRecord, render

log = logging.getLogger(PRODUCT_SLUG)


def matches(integration: SiemIntegration, record: EventRecord) -> bool:
    """Filter of a destination. An event without findings only passes when the
    minimum severity is 'low'."""
    if record.action.value not in (integration.actions or []):
        return False
    top = record.top_finding
    level = SEVERITY_LEVEL[top.severity] if top else 1
    return level >= SEVERITY_LEVEL[integration.min_severity]


def _rows_for(integration: SiemIntegration, records: list[EventRecord]) -> list[dict]:
    return [
        {
            'integration_id': integration.id,
            'event_id': record.id,
            'payload': render(record, major=integration.schema_major, include_url_hash=integration.include_url_hash),
        }
        for record in records
        if matches(integration, record)
    ]


def _enqueue(db: Session, records: list[EventRecord]) -> int:
    integrations = db.scalars(select(SiemIntegration).where(SiemIntegration.enabled == True)).all()  # noqa: E712
    rows: list[dict] = []
    for integration in integrations:
        try:
            rows += _rows_for(integration, records)
        except Exception as exc:
            log.warning(
                'SIEM document could not be rendered – destination skipped.',
                extra={
                    'event': 'siem_render_failed',
                    'integration_id': str(integration.id),
                    'error': type(exc).__name__,
                },
            )
            record_failure(db, integration.id, f'render failed: {type(exc).__name__}: {exc}')
    if rows:
        # An event already queued for a destination is not queued twice
        db.execute(
            insert(SiemOutbox).values(rows).on_conflict_do_nothing(constraint='uq_siem_outbox_integration_event')
        )
    return len(rows)


def enqueue(db: Session, records: list[EventRecord]) -> int:
    """Queue the records for every enabled destination; does not commit.
    Returns the number of outbox rows (0 if queueing failed as a whole)."""
    if not records:
        return 0
    try:
        with db.begin_nested():
            return _enqueue(db, records)
    except Exception:
        # Savepoint rolled back (e.g. outbox table missing because the migration
        # has not run); the events of the surrounding transaction stay.
        log.warning(
            'SIEM queueing failed – events stored but not forwarded.',
            exc_info=True,
            extra={'event': 'siem_enqueue_failed', 'events': len(records)},
        )
        return 0


# ── Retention (called by app.core.retention) ──────────────────────


def cleanup(db: Session, now: datetime) -> dict:
    """Delete delivered and dead rows past their retention, pending rows older
    than the event retention, and the oldest pending rows of a destination
    above SIEM_MAX_BACKLOG. Does not commit."""
    s = get_settings()
    result = {
        'delivered': db.execute(
            delete(SiemOutbox).where(
                SiemOutbox.status == 'delivered',
                SiemOutbox.delivered_at < now - timedelta(hours=s.siem_delivered_retention_hours),
            )
        ).rowcount,
        'dead': db.execute(
            delete(SiemOutbox).where(
                SiemOutbox.status == 'dead',
                SiemOutbox.created_at < now - timedelta(days=s.siem_dead_retention_days),
            )
        ).rowcount,
        'expired': db.execute(
            delete(SiemOutbox).where(
                SiemOutbox.status == 'pending',
                SiemOutbox.created_at < now - timedelta(days=s.event_retention_days),
            )
        ).rowcount,
        'dropped': 0,
    }

    backlog = db.execute(
        select(SiemOutbox.integration_id, func.count())
        .where(SiemOutbox.status == 'pending')
        .group_by(SiemOutbox.integration_id)
        .having(func.count() > s.siem_max_backlog)
    ).all()
    for integration_id, count in backlog:
        excess = count - s.siem_max_backlog
        oldest = (
            select(SiemOutbox.id)
            .where(SiemOutbox.integration_id == integration_id, SiemOutbox.status == 'pending')
            .order_by(SiemOutbox.id)
            .limit(excess)
        )
        dropped = db.execute(delete(SiemOutbox).where(SiemOutbox.id.in_(oldest))).rowcount
        result['dropped'] += dropped
        log.warning(
            'SIEM backlog limit reached – oldest events dropped.',
            extra={'event': 'siem_backlog_dropped', 'integration_id': str(integration_id), 'dropped': dropped},
        )
        record_failure(
            db,
            integration_id,
            f'backlog limit ({s.siem_max_backlog}) reached: {dropped} oldest event(s) dropped',
            now=now,
        )
    return result
