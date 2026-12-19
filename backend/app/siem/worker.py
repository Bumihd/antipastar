# app/siem/worker.py
# Delivers queued documents (siem_outbox) to their destinations.
#
# Runs in every uvicorn process (main.py starts the loop). Several workers
# never take the same rows: a short claim transaction marks a batch with a
# lease (FOR UPDATE SKIP LOCKED), the delivery itself happens outside any
# transaction, then the outcome is written. A worker that dies mid-batch
# leaves its lease to expire and the rows are delivered again – at least
# once; SIEMs deduplicate on event.id.
#
# Organisations: a pass lists the active organisations (id lookup) and works
# on each one's destinations in sessions bound to that organisation, so a
# destination only ever sees rows of its own organisation (app filter + RLS).
#
# Lease: the clock is read for every destination right before its claim, and
# a batch gets BATCH_SECONDS to deliver (the transports stop starting new
# messages or calls after that deadline). LEASE_SECONDS adds a margin for the
# one network operation that may still be running at the deadline. Outcome
# updates only touch rows that still carry the lease of this claim: a worker
# whose lease expired (and whose rows another worker may have taken) cannot
# change them any more.
#
# Failures:
#   TransientError (network, TLS, 5xx, 429, other exceptions)
#       rows retried with exponential backoff, destination paused as well;
#       rows older than SIEM_MAX_RETRY_HOURS become dead
#   PermanentError (documents refused, e.g. HTTP 400)
#       - after part of the batch got through: the rest is dead at once,
#         destination not paused (the destination works, it refuses these rows)
#       - nothing of the batch got through: most likely a configuration error
#         (e.g. table and DCR do not match). Handled like a transient error
#         (rows kept, destination paused); each such refusal is counted per
#         row (refusals), and rows refused PERMANENT_MAX_ATTEMPTS times become
#         dead. A misconfigured destination thus gives up at most one batch per
#         few growing pauses instead of draining the whole queue into dead.
#   BudgetExhausted (the batch's time budget ran out, e.g. a slow receiver)
#       not a failure: the delivered part is settled, the rest is released at
#       once (no backoff, no pause, not counted as an attempt) and taken again
#       by the next pass. If nothing got through, it is handled as transient.
# All of them may report how many documents at the start of the batch got through.
# A transport can also reject single documents (send() returns
# {index: reason}): only those rows become dead, the rest counts as delivered.

import logging
import random
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol

from sqlalchemy import or_, select, update
from sqlalchemy.orm import Session

from app.core import tenancy
from app.core.brand import PRODUCT_SLUG
from app.core.config import get_settings
from app.core.database import SessionLocal
from app.models.models import SiemIntegration, SiemOutbox
from app.siem import credentials
from app.siem.health import record_failure, record_rejection, record_success
from app.siem.schema import PRODUCT_KEY

log = logging.getLogger(PRODUCT_SLUG)

BATCH_SECONDS = 60  # time budget of one batch (deadline passed to the transport)
# Margin for the operation running at the deadline: syslog connect + TLS
# handshake + probe (about 21 s), Sentinel token request + call, each with one
# renewal (4 x 15 s)
LEASE_MARGIN_SECONDS = 60
LEASE_SECONDS = BATCH_SECONDS + LEASE_MARGIN_SECONDS
PERMANENT_MAX_ATTEMPTS = 3  # whole-batch refusals before the rows are given up
BATCH_SIZE = 100
BACKOFF_BASE = 10  # seconds after the first failure
BACKOFF_CAP = 3600
IDLE_SECONDS = 2


# ── Transports ────────────────────────────────────────────────────


class DeliveryError(Exception):
    """`delivered`: documents at the start of the batch that were handled
    (sent, or rejected as listed in `rejected`).
    `rejected`: {index: reason} of single documents refused for good.
    `retry_after`: seconds the destination asked to wait (e.g. HTTP 429)."""

    permanent = False

    def __init__(
        self,
        message: str,
        *,
        delivered: int = 0,
        rejected: dict[int, str] | None = None,
        retry_after: float | None = None,
    ):
        super().__init__(message)
        self.delivered = delivered
        self.rejected = rejected or {}
        self.retry_after = retry_after


class TransientError(DeliveryError):
    pass


class PermanentError(DeliveryError):
    permanent = True


class BudgetExhausted(DeliveryError):
    """The deadline passed before the whole batch was sent; `delivered` as above."""


class Transport(Protocol):
    batch_size: int

    def send(self, documents: list[dict], deadline: float | None = None) -> dict[int, str] | None:
        """Deliver the documents in order or raise a DeliveryError. May return
        {index: reason} for single documents it refused for good. `deadline`
        (time.monotonic()): start no new message or call after it, raise
        BudgetExhausted with the number delivered instead."""

    def close(self) -> None: ...


# kind → factory. The factory reads config and secrets of the integration
# (raise to report a broken configuration). Filled by the transport modules.
TRANSPORTS: dict[str, Callable[[SiemIntegration], Transport]] = {}


def backoff_seconds(failures: int, rng: random.Random | None = None) -> float:
    """10 s, 20 s, 40 s … up to 1 h, with jitter (50–100 %)."""
    delay = min(BACKOFF_BASE * 2 ** min(max(failures - 1, 0), 20), BACKOFF_CAP)
    return delay * (rng or random).uniform(0.5, 1.0)


# ── Claim ─────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Claimed:
    id: int
    payload: dict
    attempts: int
    refusals: int
    created_at: datetime
    lease_until: datetime  # the claim's token: outcomes only apply while it is unchanged


def claim(db: Session, integration_id: uuid.UUID, limit: int, now: datetime) -> list[Claimed]:
    """Lease up to `limit` due rows of one destination; the caller commits."""
    due = (
        select(SiemOutbox.id)
        .where(
            SiemOutbox.integration_id == integration_id,
            SiemOutbox.status == 'pending',
            SiemOutbox.next_attempt_at <= now,
            or_(SiemOutbox.lease_until.is_(None), SiemOutbox.lease_until < now),
        )
        .order_by(SiemOutbox.id)
        .limit(limit)
        .with_for_update(skip_locked=True)
    )
    rows = db.execute(
        update(SiemOutbox)
        .where(SiemOutbox.id.in_(due))
        .values(lease_until=now + timedelta(seconds=LEASE_SECONDS), attempts=SiemOutbox.attempts + 1)
        .returning(
            SiemOutbox.id,
            SiemOutbox.payload,
            SiemOutbox.attempts,
            SiemOutbox.refusals,
            SiemOutbox.created_at,
            SiemOutbox.lease_until,
        ),
        execution_options={'synchronize_session': False},
    ).all()
    return sorted((Claimed(*r) for r in rows), key=lambda c: c.id)


# ── Worker ────────────────────────────────────────────────────────


def _redacted(integration: SiemIntegration, exc: DeliveryError) -> DeliveryError:
    """Same error without the integration's secrets in message and reasons:
    both are stored as last_error and shown by the API."""
    return type(exc)(
        credentials.redact(integration, str(exc)),
        delivered=exc.delivered,
        rejected={i: credentials.redact(integration, r) for i, r in exc.rejected.items()},
        retry_after=exc.retry_after,
    )


def _without_url_hash(doc: dict) -> dict:
    product = doc.get(PRODUCT_KEY)
    if isinstance(product, dict) and 'url_hash' in product:
        return {**doc, PRODUCT_KEY: {k: v for k, v in product.items() if k != 'url_hash'}}
    return doc


def _utcnow() -> datetime:
    return datetime.now(UTC)


def deadline_passed(deadline: float | None) -> bool:
    """For transports: True once the batch's time budget is used up."""
    return deadline is not None and time.monotonic() >= deadline


def _leased(c: Claimed):
    """WHERE clause of an outcome update: the row and still our lease."""
    return (SiemOutbox.id == c.id) & (SiemOutbox.lease_until == c.lease_until)


class Worker:
    def __init__(
        self,
        session_factory: Callable[[], Session] = SessionLocal,
        clock: Callable[[], datetime] = _utcnow,
        rng: random.Random | None = None,
    ):
        self._session = session_factory
        self._clock = clock
        self._rng = rng
        # integration id → (updated_at it was built for, transport)
        self._transports: dict[uuid.UUID, tuple[datetime, Transport]] = {}

    def _db(self, org_id: uuid.UUID) -> Session:
        """Session bound to one organisation (one per transaction)."""
        db = self._session()
        tenancy.set_session_org(db, org_id)
        return db

    def run_once(self) -> int:
        """One pass over every due destination of every active organisation.
        Returns the number of documents handled."""
        with self._session() as db:
            orgs = tenancy.active_org_ids(db)
        integrations: list[SiemIntegration] = []
        for org in orgs:
            integrations += self._due_integrations(org)

        for stale in set(self._transports) - {i.id for i in integrations}:
            self._drop(stale)
        return sum(self._run_integration(i) for i in integrations)

    def run_org(self, org_id: uuid.UUID) -> int:
        """One pass over the due destinations of one organisation."""
        return sum(self._run_integration(i) for i in self._due_integrations(org_id))

    def _due_integrations(self, org_id: uuid.UUID) -> list[SiemIntegration]:
        now = self._clock()
        with self._db(org_id) as db:
            integrations = db.scalars(
                select(SiemIntegration)
                .where(
                    SiemIntegration.enabled == True,  # noqa: E712
                    or_(SiemIntegration.backoff_until.is_(None), SiemIntegration.backoff_until <= now),
                )
                .order_by(SiemIntegration.name)
            ).all()
            db.expunge_all()
        return list(integrations)

    def close(self) -> None:
        for integration_id in list(self._transports):
            self._drop(integration_id)

    # ── per destination ──

    def _run_integration(self, integration: SiemIntegration) -> int:
        try:
            transport = self._transport(integration)
        except Exception as exc:
            error = credentials.redact(integration, f'configuration: {type(exc).__name__}: {exc}')
            self._pause(integration, error, self._clock())
            return 0

        # Clock read per destination: an earlier slow destination must not
        # shorten this lease
        with self._db(integration.org_id) as db:
            batch = claim(db, integration.id, transport.batch_size, self._clock())
            # Read with the claim, not with the integration list: a row queued
            # by an ingest that still saw the old setting can arrive after the
            # API stripped the queue
            include_url_hash = db.scalar(
                select(SiemIntegration.include_url_hash).where(SiemIntegration.id == integration.id)
            )
            db.commit()
        if not batch:
            return 0

        # Every transport builds its output from these documents only
        documents = [c.payload if include_url_hash else _without_url_hash(c.payload) for c in batch]
        deadline = time.monotonic() + BATCH_SECONDS
        try:
            rejected = transport.send(documents, deadline=deadline) or {}
        except BudgetExhausted as exc:
            if exc.delivered:
                self._budget_used(integration, batch, exc)
            else:
                self._failed(integration, batch, _redacted(integration, exc), self._clock())
        except DeliveryError as exc:
            self._failed(integration, batch, _redacted(integration, exc), self._clock())
        except Exception as exc:
            error = TransientError(f'{type(exc).__name__}: {exc}')
            self._failed(integration, batch, _redacted(integration, error), self._clock())
        else:
            now = self._clock()
            rejected = {i: credentials.redact(integration, reason) for i, reason in rejected.items()}
            with self._db(integration.org_id) as db:
                self._settle(db, integration.id, batch, rejected, now)
                record_success(db, integration.id, now=now)
                if rejected:
                    record_rejection(db, integration.id, next(iter(rejected.values())), now=now)
                db.commit()
        return len(batch)

    def _settle(
        self, db: Session, integration_id: uuid.UUID, handled: list[Claimed], rejected: dict[int, str], now: datetime
    ) -> None:
        """Handled rows: delivered, except the rejected ones, which become dead."""
        self._mark_delivered(db, [c for i, c in enumerate(handled) if i not in rejected], now)
        for i, reason in rejected.items():
            if i < len(handled):
                db.execute(
                    update(SiemOutbox)
                    .where(_leased(handled[i]))
                    .values(status='dead', lease_until=None, last_error=reason[:512])
                )
        if rejected:
            log.warning(
                'SIEM destination refused single documents.',
                extra={
                    'event': 'siem_documents_rejected',
                    'integration_id': str(integration_id),
                    'documents': len(rejected),
                },
            )

    def _budget_used(self, integration: SiemIntegration, batch: list[Claimed], exc: BudgetExhausted) -> None:
        """Time budget used up after part of the batch: that part counts, the
        rest is released for the next pass at once – the destination works."""
        now = self._clock()
        handled, rest = batch[: exc.delivered], batch[exc.delivered :]
        rejected = {i: credentials.redact(integration, reason) for i, reason in exc.rejected.items()}
        log.info(
            'SIEM batch time budget used up.',
            extra={'event': 'siem_batch_budget_used', 'integration_id': str(integration.id), 'documents': len(rest)},
        )
        with self._db(integration.org_id) as db:
            self._settle(db, integration.id, handled, rejected, now)
            for c in rest:
                # Not sent, so not an attempt; next_attempt_at is already due
                db.execute(
                    update(SiemOutbox).where(_leased(c)).values(lease_until=None, attempts=SiemOutbox.attempts - 1)
                )
            record_success(db, integration.id, now=now)
            if rejected:
                record_rejection(db, integration.id, next(iter(rejected.values())), now=now)
            db.commit()

    def _transport(self, integration: SiemIntegration) -> Transport:
        cached = self._transports.get(integration.id)
        if cached and cached[0] == integration.updated_at:
            return cached[1]
        self._drop(integration.id)
        factory = TRANSPORTS.get(integration.kind)
        if factory is None:
            raise LookupError(f'no transport for kind {integration.kind!r}')
        transport = factory(integration)
        self._transports[integration.id] = (integration.updated_at, transport)
        return transport

    def _drop(self, integration_id: uuid.UUID) -> None:
        cached = self._transports.pop(integration_id, None)
        if cached:
            try:
                cached[1].close()
            except Exception:
                pass

    # ── outcomes ──

    @staticmethod
    def _mark_delivered(db: Session, rows: list[Claimed], now: datetime) -> None:
        if rows:
            # One claim, one lease for all rows of the batch
            db.execute(
                update(SiemOutbox)
                .where(SiemOutbox.id.in_([c.id for c in rows]), SiemOutbox.lease_until == rows[0].lease_until)
                .values(status='delivered', delivered_at=now, lease_until=None, last_error=None)
            )

    def _failed(self, integration: SiemIntegration, batch: list[Claimed], exc: DeliveryError, now: datetime) -> None:
        integration_id = integration.id
        error = str(exc)[:512] or type(exc).__name__
        delivered, rest = batch[: exc.delivered], batch[exc.delivered :]
        max_age = timedelta(hours=get_settings().siem_max_retry_hours)
        # Refused after part of the batch got through: these rows, not the destination
        refused = exc.permanent and exc.delivered > 0
        # Nothing got through: counted per row, given up after PERMANENT_MAX_ATTEMPTS
        whole_refusal = exc.permanent and exc.delivered == 0
        log.warning(
            'SIEM delivery failed.',
            extra={
                'event': 'siem_delivery_failed',
                'integration_id': str(integration_id),
                'permanent': exc.permanent,
                'documents': len(rest),
                'error': type(exc).__name__,
            },
        )
        if not exc.permanent:
            self._drop(integration_id)  # reconnect on the next attempt

        with self._db(integration.org_id) as db:
            self._settle(db, integration_id, delivered, exc.rejected, now)
            for c in rest:
                values = {'refusals': SiemOutbox.refusals + 1} if whole_refusal else {}
                if (
                    refused
                    or (whole_refusal and c.refusals + 1 >= PERMANENT_MAX_ATTEMPTS)
                    or now - c.created_at > max_age
                ):
                    values['status'] = 'dead'
                else:
                    values['next_attempt_at'] = now + timedelta(seconds=backoff_seconds(c.attempts, self._rng))
                db.execute(update(SiemOutbox).where(_leased(c)).values(lease_until=None, last_error=error, **values))
            if refused:
                record_failure(db, integration_id, error, now=now)
            else:
                self._record_pause(db, integration_id, error, now, exc.retry_after)
            db.commit()

    def _pause(self, integration: SiemIntegration, error: str, now: datetime) -> None:
        log.warning(
            'SIEM destination not usable.',
            extra={'event': 'siem_destination_failed', 'integration_id': str(integration.id)},
        )
        with self._db(integration.org_id) as db:
            self._record_pause(db, integration.id, error, now)
            db.commit()

    def _record_pause(
        self, db: Session, integration_id: uuid.UUID, error: str, now: datetime, retry_after: float | None = None
    ) -> None:
        failures = (
            db.scalar(select(SiemIntegration.consecutive_failures).where(SiemIntegration.id == integration_id)) or 0
        )
        # A destination may ask for a longer pause, but not for more than the cap
        delay = max(backoff_seconds(failures + 1, self._rng), min(retry_after or 0, BACKOFF_CAP))
        record_failure(db, integration_id, error, now=now, backoff_until=now + timedelta(seconds=delay))
