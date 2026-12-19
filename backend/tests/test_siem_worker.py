# SIEM worker (app/siem/worker.py): claims with SKIP LOCKED and leases,
# outcomes, backoff, health, and the outbox retention.

import random
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select, text

from app.core import retention
from app.core.config import get_settings
from app.models.models import SiemIntegration, SiemOutbox
from app.siem import worker as w
from tests.conftest import default_org, org_session

T0 = datetime(2026, 10, 27, 9, 0, tzinfo=UTC)


class Clock:
    def __init__(self, now=T0):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, **kw):
        self.now += timedelta(**kw)


class FakeTransport:
    """Records what it was sent; `fail` is raised on the next send."""

    instances: list['FakeTransport'] = []

    def __init__(self, integration):
        self.batch_size = integration.config.get('batch_size', 100)
        self.sent: list[list[dict]] = []
        self.deadlines: list[float | None] = []
        self.fail: Exception | None = None
        self.closed = False
        FakeTransport.instances.append(self)

    def send(self, documents, deadline=None):
        self.deadlines.append(deadline)
        if self.fail:
            exc, self.fail = self.fail, None
            raise exc
        self.sent.append(documents)

    def close(self):
        self.closed = True


@pytest.fixture(autouse=True)
def fake_transport(monkeypatch):
    FakeTransport.instances = []
    monkeypatch.setitem(w.TRANSPORTS, 'fake', FakeTransport)


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def worker(clock):
    wk = w.Worker(clock=clock, rng=random.Random(1))
    yield wk
    wk.close()


@pytest.fixture
def integration(db):
    def _make(name='siem', kind='fake', **kw) -> SiemIntegration:
        kw = {'enabled': True, 'config': {}, 'updated_at': T0, **kw}
        integ = SiemIntegration(name=name, kind=kind, **kw)
        db.add(integ)
        db.commit()
        return integ

    return _make


def _queue(db, integ, n=3, created_at=T0, status='pending', **kw) -> list[int]:
    rows = [
        SiemOutbox(
            integration_id=integ.id,
            event_id=uuid.uuid4(),
            payload={'event': {'id': str(i)}},
            status=status,
            created_at=created_at,
            next_attempt_at=created_at,
            **kw,
        )
        for i in range(n)
    ]
    db.add_all(rows)
    db.commit()
    return [r.id for r in rows]


def _row(db, row_id) -> SiemOutbox:
    db.expire_all()
    return db.get(SiemOutbox, row_id)


def _integ(db, integ) -> SiemIntegration:
    db.expire_all()
    return db.get(SiemIntegration, integ.id)


def _transport() -> FakeTransport:
    return FakeTransport.instances[-1]


# ── Delivery ──────────────────────────────────────────────────────


def test_delivers_in_order_and_records_success(db, integration, worker, clock):
    integ = integration()
    ids = _queue(db, integ, 3)
    assert worker.run_once() == 3
    assert [d['event']['id'] for d in _transport().sent[0]] == ['0', '1', '2']
    for row_id in ids:
        row = _row(db, row_id)
        assert row.status == 'delivered' and row.delivered_at == T0
        assert row.attempts == 1 and row.lease_until is None
    i = _integ(db, integ)
    assert i.last_success_at == T0 and i.consecutive_failures == 0
    assert i.updated_at == T0  # health writes keep updated_at
    assert worker.run_once() == 0


@pytest.mark.parametrize('include', [False, True])
def test_url_hash_follows_the_current_setting_at_delivery(db, integration, worker, include):
    """A row queued by an ingest that still saw "include URL hash" on, after the
    API stripped the queue: the worker leaves the hash out when it is off now."""
    integ = integration(include_url_hash=include)
    payload = {'event': {'id': 'a'}, 'antipastar': {'device_hash': 'd', 'url_hash': 'f' * 64}}
    db.add(
        SiemOutbox(integration_id=integ.id, event_id=uuid.uuid4(), payload=payload, created_at=T0, next_attempt_at=T0)
    )
    db.commit()
    assert worker.run_once() == 1
    sent = _transport().sent[0][0]
    assert sent['event'] == {'id': 'a'} and sent['antipastar']['device_hash'] == 'd'
    assert ('url_hash' in sent['antipastar']) is include


def test_batches_by_transport_size(db, integration, worker):
    integ = integration(config={'batch_size': 2})
    _queue(db, integ, 5)
    assert worker.run_once() == 2
    assert worker.run_once() == 2
    assert worker.run_once() == 1
    assert [len(b) for b in _transport().sent] == [2, 2, 1]


def test_disabled_integration_is_left_alone(db, integration, worker):
    integ = integration(enabled=False)
    ids = _queue(db, integ, 1)
    assert worker.run_once() == 0
    assert _row(db, ids[0]).status == 'pending'


def test_future_rows_wait(db, integration, worker, clock):
    integ = integration()
    _queue(db, integ, 1, created_at=T0 + timedelta(seconds=30))
    assert worker.run_once() == 0
    clock.advance(seconds=30)
    assert worker.run_once() == 1


# ── Failures ──────────────────────────────────────────────────────


def test_transient_failure_retries_with_backoff(db, integration, worker, clock):
    integ = integration()
    ids = _queue(db, integ, 2)
    worker.run_once()  # builds the transport
    _queue(db, integ, 1)
    first = _transport()
    first.fail = w.TransientError('connection refused')
    assert worker.run_once() == 1
    assert first.closed  # reconnect next time

    row = _row(db, ids[-1] + 1)
    assert row.status == 'pending' and row.attempts == 1 and row.lease_until is None
    assert row.last_error == 'connection refused'
    assert T0 + timedelta(seconds=5) <= row.next_attempt_at <= T0 + timedelta(seconds=10)
    i = _integ(db, integ)
    assert i.consecutive_failures == 1 and i.last_error == 'connection refused'
    assert T0 + timedelta(seconds=5) <= i.backoff_until <= T0 + timedelta(seconds=10)

    assert worker.run_once() == 0  # destination paused
    clock.advance(seconds=10)
    assert worker.run_once() == 1
    assert _row(db, ids[-1] + 1).status == 'delivered'
    assert _integ(db, integ).consecutive_failures == 0
    assert _integ(db, integ).backoff_until is None


def test_unexpected_exception_counts_as_transient(db, integration, worker):
    integ = integration()
    worker.run_once()
    ids = _queue(db, integ, 1)
    _transport().fail = OSError('network unreachable')
    worker.run_once()
    row = _row(db, ids[0])
    assert row.status == 'pending' and 'OSError: network unreachable' in row.last_error


def test_partial_delivery(db, integration, worker):
    integ = integration()
    worker.run_once()
    ids = _queue(db, integ, 4)
    _transport().fail = w.TransientError('broken pipe', delivered=2)
    worker.run_once()
    assert [_row(db, i).status for i in ids] == ['delivered', 'delivered', 'pending', 'pending']


def test_permanent_failure_after_partial_delivery_is_dead_without_pause(db, integration, worker):
    integ = integration()
    worker.run_once()
    ids = _queue(db, integ, 3)
    _transport().fail = w.PermanentError('HTTP 400: schema mismatch', delivered=1)
    worker.run_once()
    assert [_row(db, i).status for i in ids] == ['delivered', 'dead', 'dead']
    i = _integ(db, integ)
    assert i.consecutive_failures == 1 and i.backoff_until is None


class RefusingTransport(FakeTransport):
    """Refuses every batch as a whole, like Sentinel with a DCR that does not
    match the table (HTTP 400 on the first call)."""

    def send(self, documents, deadline=None):
        raise w.PermanentError('HTTP 400 InvalidStream: columns do not match')


def _drain(worker, passes=50) -> None:
    """Like the lifespan loop: run again at once while rows were handled."""
    for _ in range(passes):
        if not worker.run_once():
            return
    raise AssertionError('worker never went idle')


def test_whole_batch_refusal_pauses_instead_of_draining_the_queue(db, integration, worker, clock, monkeypatch):
    monkeypatch.setitem(w.TRANSPORTS, 'refusing', RefusingTransport)
    integ = integration(kind='refusing')
    ids = _queue(db, integ, 1000)

    _drain(worker)
    assert _count(db, status='dead') == 0 and _count(db, status='pending') == 1000
    i = _integ(db, integ)
    assert i.backoff_until > clock.now and 'HTTP 400' in i.last_error and i.consecutive_failures == 1
    assert _row(db, ids[0]).last_error == i.last_error

    # The same first batch is retried after every pause; after
    # PERMANENT_MAX_ATTEMPTS refusals only that batch is given up
    for attempt in range(2, w.PERMANENT_MAX_ATTEMPTS + 1):
        clock.advance(hours=2)
        _drain(worker)
        assert _count(db, status='dead') == (100 if attempt == w.PERMANENT_MAX_ATTEMPTS else 0)
    dead = db.scalars(select(SiemOutbox.id).where(SiemOutbox.status == 'dead').order_by(SiemOutbox.id)).all()
    assert dead == ids[:100]
    assert _count(db, status='pending') == 900
    assert _integ(db, integ).backoff_until > clock.now


class FlakyThenRefusingTransport(FakeTransport):
    """Fails `transient` times with a network error, then refuses every batch whole."""

    transient = 3

    def send(self, documents, deadline=None):
        if FlakyThenRefusingTransport.transient:
            FlakyThenRefusingTransport.transient -= 1
            raise w.TransientError('connection reset')
        raise w.PermanentError('HTTP 400 InvalidStream: columns do not match')


def test_transient_failures_do_not_count_as_refusals(db, integration, worker, clock, monkeypatch):
    monkeypatch.setitem(w.TRANSPORTS, 'flaky', FlakyThenRefusingTransport)
    FlakyThenRefusingTransport.transient = 3
    integ = integration(kind='flaky')
    ids = _queue(db, integ, 3)

    for _ in range(3):
        assert worker.run_once() == 3
        clock.advance(hours=2)
    assert {_row(db, i).attempts for i in ids} == {3} and _count(db, status='pending') == 3

    # First whole-batch refusal after three transient failures: kept, paused
    assert worker.run_once() == 3
    rows = [_row(db, i) for i in ids]
    assert {r.status for r in rows} == {'pending'} and {r.refusals for r in rows} == {1}
    assert _integ(db, integ).backoff_until > clock.now

    # Only the third refusal of the same rows gives them up
    for refusal in range(2, w.PERMANENT_MAX_ATTEMPTS + 1):
        clock.advance(hours=2)
        assert worker.run_once() == 3
        expected = 'dead' if refusal == w.PERMANENT_MAX_ATTEMPTS else 'pending'
        assert {_row(db, i).status for i in ids} == {expected}
    assert {_row(db, i).refusals for i in ids} == {w.PERMANENT_MAX_ATTEMPTS}


class BudgetTransport(FakeTransport):
    """Every message takes 25 s on a fake monotonic clock; stops at the deadline
    like the syslog transport."""

    now = [1000.0]

    def send(self, documents, deadline=None):
        sent = []
        for i, doc in enumerate(documents):
            if w.deadline_passed(deadline):
                self.sent.append(sent)
                raise w.BudgetExhausted('batch time budget used up', delivered=i)
            BudgetTransport.now[0] += 25
            sent.append(doc)
        self.sent.append(sent)


def test_time_budget_releases_the_rest_without_pause(db, integration, worker, clock, monkeypatch):
    monkeypatch.setitem(w.TRANSPORTS, 'budget', BudgetTransport)
    BudgetTransport.now = [1000.0]
    monkeypatch.setattr(w.time, 'monotonic', lambda: BudgetTransport.now[0])
    integ = integration(kind='budget')
    ids = _queue(db, integ, 5)

    assert worker.run_once() == 5
    rows = [_row(db, i) for i in ids]
    assert [r.status for r in rows] == ['delivered'] * 3 + ['pending'] * 2  # started at 0, 25 and 50 s
    for r in rows[3:]:
        assert r.lease_until is None and r.attempts == 0 and r.last_error is None
        assert r.next_attempt_at <= clock.now
    i = _integ(db, integ)
    assert i.backoff_until is None and i.consecutive_failures == 0 and i.last_success_at == T0
    transport = _transport()
    assert not transport.closed

    # Picked up again at once by the next pass, on the same connection
    assert worker.run_once() == 2
    assert [_row(db, i).status for i in ids] == ['delivered'] * 5
    assert len(FakeTransport.instances) == 1 and not transport.closed


def test_time_budget_without_progress_counts_as_failure(db, integration, worker):
    integ = integration()
    worker.run_once()
    ids = _queue(db, integ, 2)
    _transport().fail = w.BudgetExhausted('batch time budget used up', delivered=0)
    worker.run_once()
    assert _row(db, ids[0]).status == 'pending' and _row(db, ids[0]).next_attempt_at > T0
    i = _integ(db, integ)
    assert i.consecutive_failures == 1 and i.backoff_until > T0


def test_rows_past_max_retry_become_dead(db, integration, worker, clock):
    integ = integration()
    worker.run_once()
    old = _queue(db, integ, 1, created_at=T0 - timedelta(hours=25))
    _transport().fail = w.TransientError('timeout')
    worker.run_once()
    assert _row(db, old[0]).status == 'dead'


def test_retry_after_is_honoured_but_capped(db, integration, worker):
    integ = integration()
    worker.run_once()
    _queue(db, integ, 1)
    _transport().fail = w.TransientError('HTTP 429', retry_after=600)
    worker.run_once()
    assert _integ(db, integ).backoff_until == T0 + timedelta(seconds=600)

    other = integration('other')
    worker.run_once()
    _queue(db, other, 1)
    FakeTransport.instances[-1].fail = w.TransientError('HTTP 429', retry_after=10**9)
    worker.run_once()
    assert _integ(db, other).backoff_until == T0 + timedelta(seconds=w.BACKOFF_CAP)


class DownTransport(FakeTransport):
    def send(self, documents, deadline=None):
        raise w.TransientError('down')


def test_pause_grows_with_consecutive_failures(db, integration, worker, clock, monkeypatch):
    monkeypatch.setitem(w.TRANSPORTS, 'down', DownTransport)
    integ = integration(kind='down')
    pauses = []
    for _ in range(4):
        _queue(db, integ, 1, created_at=clock.now)  # due as soon as the pause ends
        assert worker.run_once() >= 1
        i = _integ(db, integ)
        pauses.append((i.backoff_until - clock.now).total_seconds())
        clock.now = i.backoff_until
    assert _integ(db, integ).consecutive_failures == 4
    assert pauses == sorted(pauses) and pauses[-1] > pauses[0] * 2


def test_backoff_bounds():
    rng = random.Random(7)
    for failures, base in [(1, 10), (2, 20), (3, 40), (9, 2560), (10, 3600), (500, 3600)]:
        for _ in range(20):
            assert base * 0.5 <= w.backoff_seconds(failures, rng) <= base


def test_unknown_kind_pauses_the_destination(db, integration, worker):
    integ = integration(kind='carrier-pigeon')
    ids = _queue(db, integ, 1)
    assert worker.run_once() == 0
    row = _row(db, ids[0])
    assert row.status == 'pending' and row.attempts == 0
    i = _integ(db, integ)
    assert "no transport for kind 'carrier-pigeon'" in i.last_error and i.backoff_until > T0


def test_broken_configuration_pauses_the_destination(db, integration, worker, monkeypatch):
    def broken(integration):
        raise ValueError('INTEGRATIONS_KEY is not set')

    monkeypatch.setitem(w.TRANSPORTS, 'broken', broken)
    integ = integration(kind='broken')
    _queue(db, integ, 1)
    worker.run_once()
    assert 'configuration: ValueError: INTEGRATIONS_KEY is not set' in _integ(db, integ).last_error


# ── Transport lifecycle ───────────────────────────────────────────


def test_transport_is_rebuilt_after_a_config_change(db, integration, worker):
    integ = integration()
    _queue(db, integ, 1)
    worker.run_once()
    first = _transport()
    _queue(db, integ, 1)
    worker.run_once()
    assert len(FakeTransport.instances) == 1

    integ = _integ(db, integ)
    integ.updated_at = T0 + timedelta(minutes=1)
    db.commit()
    _queue(db, integ, 1)
    worker.run_once()
    assert first.closed and len(FakeTransport.instances) == 2


def test_transport_of_a_disabled_integration_is_closed(db, integration, worker):
    integ = integration()
    _queue(db, integ, 1)
    worker.run_once()
    integ = _integ(db, integ)
    integ.enabled = False
    db.commit()
    worker.run_once()
    assert _transport().closed


# ── Claims across workers ─────────────────────────────────────────


def test_concurrent_claims_are_disjoint(db, integration):
    integ = integration()
    ids = _queue(db, integ, 10)
    with org_session(default_org()) as a, org_session(default_org()) as b:
        first = w.claim(a, integ.id, 6, T0)  # a keeps its row locks open
        second = w.claim(b, integ.id, 10, T0)  # SKIP LOCKED: only the rest
        a.commit()
        b.commit()
    assert len(first) == 6 and len(second) == 4
    assert sorted(c.id for c in first + second) == ids


def test_lease_blocks_other_workers_until_it_expires(db, integration):
    integ = integration()
    _queue(db, integ, 3)
    with org_session(default_org()) as s:
        assert len(w.claim(s, integ.id, 10, T0)) == 3
        s.commit()
    with org_session(default_org()) as s:
        assert w.claim(s, integ.id, 10, T0 + timedelta(seconds=w.LEASE_SECONDS - 1)) == []
        # The first worker died: after the lease the rows go out again
        again = w.claim(s, integ.id, 10, T0 + timedelta(seconds=w.LEASE_SECONDS + 1))
        s.commit()
    assert len(again) == 3 and {c.attempts for c in again} == {2}


def test_two_concurrent_workers_deliver_every_row_once(db, integration, clock, monkeypatch):
    """Two workers (threads, own sessions) run a pass at the same time. The
    second one claims only once the first is sending (its claim committed, no
    row locks left, only the lease), and each transport waits until both are
    sending: neither batch is finished while the other worker claims."""
    import threading

    first_sending = threading.Event()
    both_sending = threading.Barrier(2, timeout=10)

    class Meeting(FakeTransport):
        def send(self, documents, deadline=None):
            first_sending.set()
            both_sending.wait()
            super().send(documents, deadline)

    monkeypatch.setitem(w.TRANSPORTS, 'meeting', Meeting)
    integ = integration(kind='meeting', config={'batch_size': 5})
    ids = _queue(db, integ, 10)
    workers = [w.Worker(clock=clock), w.Worker(clock=clock)]
    handled = [0, 0]

    def run(n):
        handled[n] = workers[n].run_once()

    threads = [threading.Thread(target=run, args=(n,)) for n in range(2)]
    threads[0].start()
    assert first_sending.wait(10)
    threads[1].start()
    for t in threads:
        t.join(20)
    for wk in workers:
        wk.close()

    assert not both_sending.broken, 'the workers did not send at the same time'
    assert handled == [5, 5]
    sent = [d['event']['id'] for t in FakeTransport.instances for b in t.sent for d in b]
    assert sorted(sent) == sorted(str(i) for i in range(10))  # each row once
    assert {_row(db, i).status for i in ids} == {'delivered'}


class SlowTransport(FakeTransport):
    """Takes longer than a whole lease (the clock moves on during send)."""

    clock: Clock

    def send(self, documents, deadline=None):
        SlowTransport.clock.advance(seconds=w.LEASE_SECONDS + 10)
        super().send(documents, deadline)


def test_slow_destination_does_not_shorten_the_next_lease(db, integration, clock, monkeypatch):
    """Destination A takes longer than a lease. B's rows must still be leased
    while B sends: another worker cannot take them."""
    monkeypatch.setitem(w.TRANSPORTS, 'slow', SlowTransport)
    monkeypatch.setattr(SlowTransport, 'clock', clock, raising=False)
    seen = []

    class Checking(FakeTransport):
        def send(self, documents, deadline=None):
            with org_session(default_org()) as other:  # a second worker at this moment
                seen.append(len(w.claim(other, b.id, 10, clock.now)))
                other.commit()
            super().send(documents, deadline)

    monkeypatch.setitem(w.TRANSPORTS, 'checking', Checking)
    a = integration('a', kind='slow')
    b = integration('b', kind='checking')
    _queue(db, a, 1)
    _queue(db, b, 2)
    wk = w.Worker(clock=clock, rng=random.Random(1))
    try:
        assert wk.run_once() == 3
    finally:
        wk.close()
    assert seen == [0]
    assert _count(db, status='delivered') == 3


@pytest.mark.parametrize('outcome', ['delivered', 'transient', 'permanent'])
def test_outcome_after_the_lease_expired_is_ignored(db, integration, clock, monkeypatch, outcome):
    """A worker whose lease ran out while sending must not touch rows another
    worker has claimed again."""
    retaken = []

    class Overtaken(FakeTransport):
        def send(self, documents, deadline=None):
            clock.advance(seconds=w.LEASE_SECONDS + 1)
            with org_session(default_org()) as other:
                retaken.extend(w.claim(other, integ.id, 10, clock.now))
                other.commit()
            if outcome == 'transient':
                raise w.TransientError('timeout')
            if outcome == 'permanent':
                raise w.PermanentError('HTTP 400', delivered=1)
            super().send(documents, deadline)

    monkeypatch.setitem(w.TRANSPORTS, 'overtaken', Overtaken)
    integ = integration(kind='overtaken')
    ids = _queue(db, integ, 2)
    wk = w.Worker(clock=clock, rng=random.Random(1))
    try:
        wk.run_once()
    finally:
        wk.close()

    assert len(retaken) == 2
    for c in retaken:
        row = _row(db, c.id)
        assert row.status == 'pending' and row.lease_until == c.lease_until
        assert row.attempts == 2 and row.last_error is None and row.delivered_at is None
    assert sorted(c.id for c in retaken) == ids


def test_batch_gets_a_deadline_inside_its_lease(db, integration, worker):
    import time

    integ = integration()
    _queue(db, integ, 1)
    before = time.monotonic()
    worker.run_once()
    deadline = _transport().deadlines[0]
    assert before + w.BATCH_SECONDS <= deadline <= time.monotonic() + w.BATCH_SECONDS
    assert w.LEASE_SECONDS >= w.BATCH_SECONDS + 60  # margin for the operation running at the deadline


# ── Retention ─────────────────────────────────────────────────────


def _count(db, **where) -> int:
    db.expire_all()
    q = select(func.count()).select_from(SiemOutbox)
    for k, v in where.items():
        q = q.where(getattr(SiemOutbox, k) == v)
    return db.scalar(q)


def test_outbox_retention(db, integration):
    integ = integration()
    now = datetime.now(UTC)
    _queue(db, integ, 2, status='delivered', delivered_at=now - timedelta(hours=25))  # gone
    _queue(db, integ, 1, status='delivered', delivered_at=now - timedelta(hours=1))  # kept
    _queue(db, integ, 1, status='dead', created_at=now - timedelta(days=8))  # gone
    _queue(db, integ, 1, status='dead', created_at=now - timedelta(days=2))  # kept
    _queue(db, integ, 1, created_at=now - timedelta(days=91))  # expired
    _queue(db, integ, 1, created_at=now - timedelta(days=1))  # kept

    result = retention.run_cleanup()
    assert result['siem_outbox'] == {'delivered': 2, 'dead': 1, 'expired': 1, 'dropped': 0}
    assert _count(db) == 3


def test_backlog_limit_drops_the_oldest(db, integration, monkeypatch):
    monkeypatch.setattr(get_settings(), 'siem_max_backlog', 3)
    full, other = integration('full'), integration('other')
    now = datetime.now(UTC)
    ids = _queue(db, full, 5, created_at=now)
    _queue(db, other, 3, created_at=now)

    result = retention.run_cleanup()
    assert result['siem_outbox']['dropped'] == 2
    db.expire_all()
    remaining = db.scalars(
        select(SiemOutbox.id).where(SiemOutbox.integration_id == full.id).order_by(SiemOutbox.id)
    ).all()
    assert remaining == ids[2:]
    assert _count(db, integration_id=other.id) == 3
    i = _integ(db, full)
    assert i.consecutive_failures == 1 and '2 oldest event(s) dropped' in i.last_error


def test_outbox_cleanup_failure_does_not_stop_retention(db, monkeypatch):
    def broken(session, now):
        session.connection().execute(text('SELECT 1 / 0'))

    monkeypatch.setattr(retention.siem_outbox, 'cleanup', broken)
    result = retention.run_cleanup()
    assert result['siem_outbox'] == {} and result['events'] == 0


# ── Event loop stays free ─────────────────────────────────────────


def test_blocking_transport_does_not_block_ingest(db, api_key, monkeypatch):
    """The lifespan loop runs run_once in a worker thread: a destination that
    hangs for 5 s must not delay the ingest endpoint."""
    import threading
    import time

    from fastapi.testclient import TestClient

    from app import main

    entered, release = threading.Event(), threading.Event()

    class HangingTransport(FakeTransport):
        def send(self, documents, deadline=None):
            entered.set()
            release.wait(5)
            super().send(documents, deadline)

    monkeypatch.setitem(w.TRANSPORTS, 'hanging', HangingTransport)
    monkeypatch.setattr(main.settings, 'siem_worker_enabled', True)
    integ = SiemIntegration(name='hanging', kind='hanging', enabled=True)
    db.add(integ)
    db.commit()
    _queue(db, integ, 1, created_at=datetime.now(UTC))

    raw, _ = api_key
    body = {
        'device_id': 'd',
        'events': [
            {
                'ts': datetime.now(UTC).isoformat(),
                'url_hash': 'a' * 64,
                'host': 'x.example',
                'action': 'blocked',
                'findings': [{'rule_id': 'aws_access_key', 'severity': 'high'}],
            }
        ],
    }
    try:
        with TestClient(main.app) as client:
            assert entered.wait(10), 'worker did not start delivering'
            start = time.monotonic()
            r = client.post('/api/v1/events/batch', json=body, headers={'X-API-Key': raw})
            elapsed = time.monotonic() - start
            # A run_once on the event loop would hold the whole app (even the
            # TestClient start) until the transport returns: then the request
            # is fast, but only after the hang. Hence this check first.
            assert not HangingTransport.instances[-1].sent, (
                'ingest was only served after the hanging transport returned'
            )
            assert r.status_code == 202 and r.json() == {'accepted': 1}
            assert elapsed < 1.0, f'ingest took {elapsed:.2f}s while the transport hung'
            release.set()
    finally:
        release.set()


# ── Single documents refused (B4) ─────────────────────────────────


class PickyTransport(FakeTransport):
    """Refuses documents whose id is 'bad', delivers the rest."""

    def send(self, documents, deadline=None):
        super().send(documents, deadline)
        return {i: 'too large' for i, d in enumerate(documents) if d['event']['id'] == 'bad'}


def _queue_ids(db, integ, event_ids) -> list[int]:
    rows = [
        SiemOutbox(
            integration_id=integ.id,
            event_id=uuid.uuid4(),
            payload={'event': {'id': e}},
            created_at=T0,
            next_attempt_at=T0,
        )
        for e in event_ids
    ]
    db.add_all(rows)
    db.commit()
    return [r.id for r in rows]


def test_only_the_refused_document_is_dead(db, integration, worker, monkeypatch):
    monkeypatch.setitem(w.TRANSPORTS, 'picky', PickyTransport)
    integ = integration(kind='picky')
    ids = _queue_ids(db, integ, ['a', 'bad', 'c'])
    assert worker.run_once() == 3
    rows = [_row(db, i) for i in ids]
    assert [r.status for r in rows] == ['delivered', 'dead', 'delivered']
    assert rows[1].last_error == 'too large' and rows[1].delivered_at is None
    i = _integ(db, integ)
    assert i.consecutive_failures == 0 and i.backoff_until is None  # destination is fine
    assert i.last_success_at == T0 and i.last_error == 'too large'


def test_refused_documents_before_a_transient_error(db, integration, worker):
    integ = integration()
    worker.run_once()
    ids = _queue_ids(db, integ, ['a', 'bad', 'c', 'd'])
    _transport().fail = w.TransientError('broken pipe', delivered=3, rejected={1: 'too large'})
    worker.run_once()
    assert [_row(db, i).status for i in ids] == ['delivered', 'dead', 'delivered', 'pending']
    assert _integ(db, integ).consecutive_failures == 1


def test_udp_oversized_message_end_to_end(db, integration, worker):
    """Real syslog transport over UDP, driven by the worker."""
    import json
    import socket

    import app.siem.transports  # noqa: F401

    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.bind(('127.0.0.1', 0))
    rx.settimeout(5)
    integ = integration(kind='syslog', config={'host': '127.0.0.1', 'port': rx.getsockname()[1], 'transport': 'udp'})

    def doc(i, domain='ok.example'):
        return {
            '@timestamp': '2026-10-27T09:14:00Z',
            'event': {'id': i, 'action': 'blocked'},
            'url': {'domain': domain},
            'antipastar': {'severity': 'high', 'findings': []},
        }

    payloads = [doc('a'), doc('huge', 'x' * 3000), doc('c')]
    rows = [
        SiemOutbox(integration_id=integ.id, event_id=uuid.uuid4(), payload=p, created_at=T0, next_attempt_at=T0)
        for p in payloads
    ]
    db.add_all(rows)
    db.commit()

    assert worker.run_once() == 3
    received = [json.loads(rx.recv(65535).split(b' - blocked - ', 1)[1])['event']['id'] for _ in range(2)]
    rx.close()
    assert received == ['a', 'c']
    assert [_row(db, r.id).status for r in rows] == ['delivered', 'dead', 'delivered']
    assert 'exceeds 2048 bytes' in _row(db, rows[1].id).last_error


# ── Health summary for the API ────────────────────────────────────


def test_health_summary_states(db, integration):
    from app.siem.health import summary

    integ = integration()
    assert summary(integ, now=T0)['state'] == 'new'
    integ.last_success_at = T0
    assert summary(integ, now=T0)['state'] == 'ok'
    integ.consecutive_failures = 2
    assert summary(integ, now=T0)['state'] == 'failing'
    integ.backoff_until = T0 + timedelta(seconds=30)
    assert summary(integ, now=T0)['state'] == 'paused'
    assert summary(integ, now=T0 + timedelta(seconds=31))['state'] == 'failing'
    integ.enabled = False
    s = summary(integ, now=T0)
    assert s['state'] == 'disabled' and s['consecutive_failures'] == 2
    assert s['last_success_at'] == T0.isoformat()


@pytest.mark.parametrize(
    'kind,config,insecure',
    [
        ('syslog', {'transport': 'tcp'}, True),
        ('syslog', {'transport': 'udp'}, True),
        ('syslog', {'transport': 'tls'}, False),
        ('file', {'filename': 'tcp.jsonl'}, False),
        ('sentinel', {}, False),
    ],
)
def test_insecure_transport_flag(kind, config, insecure):
    from app.siem.health import summary

    integ = SiemIntegration(name='x', kind=kind, enabled=True, config=config, consecutive_failures=0)
    assert summary(integ)['insecure_transport'] is insecure
