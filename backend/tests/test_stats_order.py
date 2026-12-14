# Ties in the stats lists come out in a fixed order: count descending, then by
# name; severities from critical to low. Without a second key PostgreSQL may
# return tied rows in any order, so the dashboard and reports jumped around.
from datetime import UTC, datetime

import pytest

from app.models.models import Device, EventAction, EventFinding, PasteEvent, Severity, UserRole

# Inserted in an order that differs from the expected one
FINDINGS = [
    ('zeta_rule', Severity.low, 'z.example.com'),
    ('alpha_rule', Severity.medium, 'a.example.com'),
    ('mid_rule', Severity.high, 'm.example.com'),
    ('alpha_rule', Severity.critical, 'a.example.com'),
    ('zeta_rule', Severity.high, 'z.example.com'),
    ('mid_rule', Severity.low, 'm.example.com'),
    ('top_rule', Severity.medium, 'top.example.com'),
    ('top_rule', Severity.critical, 'top.example.com'),
    ('top_rule', Severity.low, 'top.example.com'),
]
RULES = ['top_rule', 'alpha_rule', 'mid_rule', 'zeta_rule']  # 3, then 2, 2, 2
HOSTS = ['top.example.com', 'a.example.com', 'm.example.com', 'z.example.com']


@pytest.fixture
def tied_events(db):
    dev = Device(device_hash='d' * 64)
    db.add(dev)
    db.flush()
    for rule, sev, host in FINDINGS:
        ev = PasteEvent(
            device_id=dev.id, ts=datetime.now(UTC), url_hash='c' * 64, host=host, action=EventAction.blocked
        )
        db.add(ev)
        db.flush()
        db.add(EventFinding(event_id=ev.id, rule_id=rule, severity=sev))
    db.commit()


def test_dashboard_stats_order_ties(client, make_user, login, tied_events):
    stats = client.get('/api/v1/admin/stats', headers=login(make_user(UserRole.itsec).username)).json()
    assert [r['rule_id'] for r in stats['top_rules']] == RULES
    assert [s['severity'] for s in stats['by_severity']] == ['critical', 'high', 'medium', 'low']


def test_reporting_stats_order_ties(client, make_user, login, tied_events):
    stats = client.get('/api/v1/data/stats', headers=login(make_user(UserRole.itsec).username)).json()
    assert [r['rule_id'] for r in stats['top_rules']] == RULES
    assert [h['host'] for h in stats['top_hosts']] == HOSTS


# Event timestamps are rounded to the minute, so many events share one ts.
# Paging must still return every event exactly once.


@pytest.fixture
def same_minute_events(db):
    dev = Device(device_hash='e' * 64)
    db.add(dev)
    db.flush()
    ts = datetime.now(UTC).replace(second=0, microsecond=0)
    events = [PasteEvent(device_id=dev.id, ts=ts, url_hash='c' * 64, action=EventAction.blocked) for _ in range(40)]
    db.add_all(events)
    db.commit()
    return {str(ev.id) for ev in events}


def _pages(client, url, headers, size):
    seen = []
    for offset in range(0, 40, size):
        r = client.get(url, params={'limit': size, 'offset': offset}, headers=headers)
        assert r.status_code == 200, r.text
        seen += [item['id'] for item in r.json()['items']]
    return seen


@pytest.mark.parametrize('url', ['/api/v1/admin/events', '/api/v1/data/events'])
def test_paging_through_events_of_the_same_minute(client, make_user, login, same_minute_events, url):
    headers = login(make_user(UserRole.itsec).username)
    for size in (3, 7, 11):
        seen = _pages(client, url, headers, size)
        assert len(seen) == len(set(seen)) == 40
        assert set(seen) == same_minute_events
