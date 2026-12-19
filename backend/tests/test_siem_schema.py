# SIEM event document v1 (app/siem/schema.py): frozen shape, Sentinel projection.

import json
import pathlib
import uuid
from datetime import UTC, datetime

import pytest

from app import __version__
from app.models.models import EventAction, Severity
from app.siem.schema import SCHEMA_VERSION, EventRecord, Finding, render, to_sentinel

EVENT_ID = uuid.UUID('6f0c2b8e-1d4a-4c6f-9b1e-2a3b4c5d6e7f')


def _record(**kw) -> EventRecord:
    base = dict(
        id=EVENT_ID,
        ts=datetime(2026, 10, 27, 9, 14, tzinfo=UTC),
        received_at=datetime(2026, 10, 27, 9, 14, 7, 250000, tzinfo=UTC),
        action=EventAction.blocked,
        host='claude.ai',
        url_hash='9f86' + '0' * 60,
        device_hash='a1b2' + '0' * 60,
        findings=(
            Finding('email', Severity.medium),
            Finding('aws_access_key', Severity.critical),
            Finding('custom_1a2b3c4d', Severity.critical),
        ),
    )
    return EventRecord(**{**base, **kw})


# The v1 contract. Changing this document needs a new schema version:
# added fields → minor, anything else → major.
GOLDEN_V1 = {
    '@timestamp': '2026-10-27T09:14:00Z',
    'schema_version': '1.0',
    'ecs': {'version': '8.11'},
    'event': {
        'id': '6f0c2b8e-1d4a-4c6f-9b1e-2a3b4c5d6e7f',
        'kind': 'alert',
        'module': 'antipastar',
        'dataset': 'antipastar.paste',
        'category': ['intrusion_detection'],
        'type': ['denied'],
        'action': 'blocked',
        'created': '2026-10-27T09:14:07.250000Z',
        'severity': 4,
    },
    'rule': {'id': 'aws_access_key'},
    'url': {'domain': 'claude.ai'},
    'observer': {
        'vendor': 'Antipastar',
        'product': 'Antipastar',
        'version': __version__,
        'hostname': 'antipastar.example.com',
    },
    'antipastar': {
        'device_hash': 'a1b2' + '0' * 60,
        'severity': 'critical',
        'findings': [
            {'rule_id': 'email', 'severity': 'medium'},
            {'rule_id': 'aws_access_key', 'severity': 'critical'},
            {'rule_id': 'custom_1a2b3c4d', 'severity': 'critical'},
        ],
    },
}


def test_golden_v1():
    assert SCHEMA_VERSION == '1.0'
    assert render(_record()) == GOLDEN_V1


def test_url_hash_only_on_request():
    assert 'url_hash' not in render(_record())['antipastar']
    assert render(_record(), include_url_hash=True)['antipastar']['url_hash'] == '9f86' + '0' * 60


def test_allowed_event_type():
    doc = render(_record(action=EventAction.allowed))
    assert doc['event']['type'] == ['allowed'] and doc['event']['action'] == 'allowed'


def test_blocked_hard_is_denied():
    assert render(_record(action=EventAction.blocked_hard))['event']['type'] == ['denied']


def test_without_host_and_findings():
    doc = render(_record(host=None, findings=()))
    assert 'url' not in doc and 'rule' not in doc and 'severity' not in doc['event']
    assert doc['antipastar']['severity'] is None and doc['antipastar']['findings'] == []


def test_naive_timestamps_are_utc():
    doc = render(_record(ts=datetime(2026, 1, 2, 3, 4)))
    assert doc['@timestamp'] == '2026-01-02T03:04:00Z'


def test_unknown_major_is_refused():
    with pytest.raises(ValueError):
        render(_record(), major=2)


def test_sentinel_projection():
    row = to_sentinel(render(_record(), include_url_hash=True))
    assert row == {
        'TimeGenerated': '2026-10-27T09:14:00Z',
        'EventId': str(EVENT_ID),
        'SchemaVersion': '1.0',
        'Action': 'blocked',
        'Severity': 'critical',
        'SeverityLevel': 4,
        'RuleId': 'aws_access_key',
        'Domain': 'claude.ai',
        'DeviceHash': 'a1b2' + '0' * 60,
        'UrlHash': '9f86' + '0' * 60,
        'Findings': GOLDEN_V1['antipastar']['findings'],
        'ReceivedAt': '2026-10-27T09:14:07.250000Z',
        'AntipastarVersion': __version__,
    }
    assert all('.' not in k and '@' not in k for k in row)


def test_sentinel_projection_of_minimal_event():
    row = to_sentinel(render(_record(host=None, findings=())))
    assert row['Domain'] is None and row['RuleId'] is None and row['UrlHash'] is None


# ── Client values are checked before they leave (L4) ──────────────


@pytest.mark.parametrize(
    'host,expected',
    [
        ('ChatGPT.com', 'chatgpt.com'),
        ('xn--bcher-kva.example', 'xn--bcher-kva.example'),
        ('jira', 'jira'),
        ('Build_Server.corp.local', 'build_server.corp.local'),  # Chrome accepts '_' in intranet names
        ('192.0.2.50', '192.0.2.50'),
        ('[2001:DB8::1]', '[2001:db8::1]'),  # location.hostname of an IPv6 address
        ('evil.example\nX-Injected: 1', None),
        ('a b.example', None),
        ('<script>', None),
        ('host"},{"x":"y', None),
        ('example.com:8443', None),
        ('[::1', None),
        ('x' * 254, None),
        ('', None),
    ],
)
def test_host_is_reduced_to_a_host_name(host, expected):
    doc = render(_record(host=host))
    assert doc.get('url', {}).get('domain') == expected
    assert to_sentinel(doc)['Domain'] == expected


@pytest.mark.parametrize(
    'rule_id,expected',
    [
        ('aws_access_key', 'aws_access_key'),
        ('custom_1a2b3c4d', 'custom_1a2b3c4d'),
        ('vendor:rule-1.2', 'vendor:rule-1.2'),
        ('rule id', 'invalid'),
        ('rule\n<162>1 fake', 'invalid'),
        ('regel_ä', 'invalid'),
        ('', 'invalid'),
    ],
)
def test_rule_id_outside_the_allowed_characters_is_replaced(rule_id, expected):
    doc = render(_record(findings=(Finding(rule_id, Severity.high),)))
    assert doc['rule']['id'] == expected
    assert doc['antipastar']['findings'] == [{'rule_id': expected, 'severity': 'high'}]
    row = to_sentinel(doc)
    assert row['RuleId'] == expected and row['Findings'][0]['rule_id'] == expected


def test_sentinel_projection_checks_documents_queued_before():
    """A row rendered by an older version may still carry unchecked values."""
    doc = render(_record())
    doc['url'] = {'domain': 'bad host'}
    doc['rule'] = {'id': 'bad id'}
    doc['antipastar']['findings'] = [{'rule_id': 'bad id', 'severity': 'high'}]
    row = to_sentinel(doc)
    assert row['Domain'] is None and row['RuleId'] == 'invalid'
    assert row['Findings'] == [{'rule_id': 'invalid', 'severity': 'high'}]


# ── docs/siem/examples match the renderer (L12) ───────────────────

EXAMPLES = pathlib.Path(__file__).resolve().parents[2] / 'docs' / 'siem' / 'examples'
EXAMPLE_DEVICE = 'b5facd81c7ac2efc96d7bf09d33c7aff9e3bea9ebd236db28a074d55437f62cd'
EXAMPLE_RECORDS = {
    'allowed': (
        EventRecord(
            id=uuid.UUID('6f1c2a9e-4b7d-4e2a-9c31-0d8e5f7a1b24'),
            ts=datetime(2026, 12, 11, 9, 41, tzinfo=UTC),
            received_at=datetime(2026, 12, 11, 9, 41, 27, 512000, tzinfo=UTC),
            action=EventAction.allowed,
            host='jira.example.com',
            url_hash='0' * 64,
            device_hash=EXAMPLE_DEVICE,
            findings=(Finding('stripe_test_key', Severity.medium),),
        ),
        False,
    ),
    'blocked': (
        EventRecord(
            id=uuid.UUID('b3e8d0f4-1c6a-4f59-8a27-5e9c4d2b7a10'),
            ts=datetime(2026, 12, 11, 9, 43, tzinfo=UTC),
            received_at=datetime(2026, 12, 11, 9, 43, 5, 104000, tzinfo=UTC),
            action=EventAction.blocked,
            host='gist.github.com',
            url_hash='b7dd251dbffebcfb3cdac7db60777827fc796440394e1ecd5de98714118677dc',
            device_hash=EXAMPLE_DEVICE,
            findings=(
                Finding('custom_3f9a2c1e', Severity.high),
                Finding('aws_access_key', Severity.critical),
                Finding('aws_secret_key', Severity.critical),
            ),
        ),
        True,  # "include URL hash" enabled
    ),
    'blocked_hard': (
        EventRecord(
            id=uuid.UUID('0d4a7c3e-9f21-4b8e-b6d5-7a1e2c9f8b03'),
            ts=datetime(2026, 12, 11, 9, 47, tzinfo=UTC),
            received_at=datetime(2026, 12, 11, 9, 47, 51, 880000, tzinfo=UTC),
            action=EventAction.blocked_hard,
            host='pastebin.com',
            url_hash='0' * 64,
            device_hash=EXAMPLE_DEVICE,
            findings=(Finding('github_token', Severity.critical),),
        ),
        False,
    ),
}


@pytest.fixture
def example_renderer(monkeypatch):
    """As in docs/siem/examples/README.md: SERVER_URL https://antipastar.example.com,
    observer.version 0.2.0."""
    from app.core.config import get_settings
    from app.siem import schema

    monkeypatch.setattr(get_settings(), 'server_url', 'https://antipastar.example.com')
    monkeypatch.setattr(schema, '__version__', '0.2.0')

    def _render(name: str) -> dict:
        record, include_url_hash = EXAMPLE_RECORDS[name]
        return render(record, include_url_hash=include_url_hash)

    return _render


@pytest.mark.parametrize('name', sorted(EXAMPLE_RECORDS))
def test_documented_examples_match_the_renderer(example_renderer, name):
    doc = example_renderer(name)
    assert json.loads((EXAMPLES / f'{name}.ecs.json').read_text()) == doc
    assert json.loads((EXAMPLES / f'{name}.sentinel.json').read_text()) == to_sentinel(doc)


def test_documented_syslog_examples_match_the_renderer(example_renderer):
    from app.siem.transports import syslog as sl

    doc = example_renderer('blocked_hard')
    lf = sl.SyslogConfig(host='siem.example.org', port=514, transport='tcp')
    tls = sl.SyslogConfig(host='siem.example.org', port=6514)  # octet counting preselected
    assert (EXAMPLES / 'blocked_hard.syslog.txt').read_bytes() == sl.frame(sl.format_message(doc, lf), lf.framing)
    assert (EXAMPLES / 'blocked_hard.syslog-octet.txt').read_bytes() == sl.frame(
        sl.format_message(doc, tls), tls.framing
    )


def test_every_documented_example_is_checked():
    checked = {f'{n}.{kind}.json' for n in EXAMPLE_RECORDS for kind in ('ecs', 'sentinel')}
    checked |= {'blocked_hard.syslog.txt', 'blocked_hard.syslog-octet.txt', 'README.md'}
    assert {p.name for p in EXAMPLES.iterdir()} == checked
