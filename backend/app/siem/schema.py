# app/siem/schema.py
# The event document that leaves Antipastar, loosely following ECS 8.x.
#
# Field names and values carry the product name ('antipastar' object,
# event.module/dataset, observer vendor/product, AntipastarVersion): SIEM rules
# and queries of users match on them. Until 0.3 they carried the former name
# Pastegate; migration 0018_siem_names renamed the queued documents.
#
# Only what is listed in EventRecord can end up in a document: the serializer
# never sees the Device row, so the identity (identity_enc) and the manual
# label – often a real name – cannot leak by accident. Custom rule names and
# descriptions are not sent either, only the rule_id.
#
# host and rule_id come from the client unchecked (the dashboard shows them as
# stored). Before they leave for a SIEM they are reduced to safe shapes: a host
# name (letters, digits, '.', '-', '_' – browsers accept it in intranet names –
# or a bracketed IPv6 address as the extension sends it, lower case) and a rule id of [A-Za-z0-9_.:-]. A host of another
# shape is left out, a rule id of another shape becomes 'invalid'.
#
# Versioning (schema_version "MAJOR.MINOR"):
#   minor – fields are only added
#   major – a field is renamed, removed or changes its type
# Every integration is pinned to a major version (schema_major). The document
# is rendered when the event is queued, so it carries its version along.

import re
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import urlparse

from app import __version__
from app.core.config import get_settings
from app.models.models import EventAction, Severity

SCHEMA_VERSION = '1.0'
SCHEMA_MAJORS = (1,)
ECS_VERSION = '8.11'

# Identifiers of the document, written out instead of taken from app.core.brand:
# they are a contract with SIEM rules and change only with a schema version.
PRODUCT_KEY = 'antipastar'  # top-level object of the product fields, event.module
VENDOR = 'Antipastar'  # observer.vendor and observer.product
DATASET_PASTE = 'antipastar.paste'
DATASET_TEST = 'antipastar.test'
VERSION_COLUMN = 'AntipastarVersion'  # Sentinel row

SEVERITY_LEVEL = {Severity.low: 1, Severity.medium: 2, Severity.high: 3, Severity.critical: 4}

_HOST = re.compile(r'[a-z0-9._-]{1,253}|\[[0-9a-f:.]{2,45}\]')
_RULE_ID = re.compile(r'[A-Za-z0-9_.:-]{1,64}')
INVALID_RULE_ID = 'invalid'


def safe_host(host: str | None) -> str | None:
    """Lower-case host name or bracketed IPv6 address, else None."""
    if not isinstance(host, str):
        return None
    host = host.lower()
    return host if _HOST.fullmatch(host) else None


def safe_rule_id(rule_id: str | None) -> str | None:
    if rule_id is None:
        return None
    return rule_id if isinstance(rule_id, str) and _RULE_ID.fullmatch(rule_id) else INVALID_RULE_ID


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity


@dataclass(frozen=True)
class EventRecord:
    """Everything a SIEM document may be built from."""

    id: uuid.UUID
    ts: datetime
    received_at: datetime
    action: EventAction
    host: str | None
    url_hash: str
    device_hash: str
    findings: tuple[Finding, ...] = field(default_factory=tuple)

    @property
    def top_finding(self) -> Finding | None:
        """The finding with the highest severity (first one on a tie)."""
        return max(self.findings, key=lambda f: SEVERITY_LEVEL[f.severity], default=None)


def _iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).isoformat().replace('+00:00', 'Z')


def _observer_hostname() -> str | None:
    return urlparse(get_settings().server_url).hostname


def render(record: EventRecord, *, major: int = 1, include_url_hash: bool = False) -> dict:
    if major not in SCHEMA_MAJORS:
        raise ValueError(f'unknown schema major version {major}')
    return _render_v1(record, include_url_hash)


def _render_v1(record: EventRecord, include_url_hash: bool) -> dict:
    top = record.top_finding
    event = {
        'id': str(record.id),
        'kind': 'alert',
        'module': PRODUCT_KEY,
        'dataset': DATASET_PASTE,
        'category': ['intrusion_detection'],
        'type': ['allowed' if record.action == EventAction.allowed else 'denied'],
        'action': record.action.value,
        'created': _iso(record.received_at),
    }
    if top:
        event['severity'] = SEVERITY_LEVEL[top.severity]

    product = {
        'device_hash': record.device_hash,
        'severity': top.severity.value if top else None,
        'findings': [{'rule_id': safe_rule_id(f.rule_id), 'severity': f.severity.value} for f in record.findings],
    }
    if include_url_hash:
        product['url_hash'] = record.url_hash

    doc = {
        '@timestamp': _iso(record.ts),
        'schema_version': SCHEMA_VERSION,
        'ecs': {'version': ECS_VERSION},
        'event': event,
    }
    if top:
        doc['rule'] = {'id': safe_rule_id(top.rule_id)}
    if host := safe_host(record.host):
        doc['url'] = {'domain': host}
    observer = {'vendor': VENDOR, 'product': VENDOR, 'version': __version__}
    if hostname := _observer_hostname():
        observer['hostname'] = hostname
    doc['observer'] = observer
    doc[PRODUCT_KEY] = product
    return doc


def to_sentinel(doc: dict) -> dict:
    """Flat projection of a v1 document for a Log Analytics custom table
    (column names without '@' or '.'). Deterministic: same document, same row.
    Host and rule ids are checked again: the row may have been queued by an
    older version."""
    event, pg = doc['event'], doc[PRODUCT_KEY]
    findings = [{**f, 'rule_id': safe_rule_id(f.get('rule_id'))} if isinstance(f, dict) else f for f in pg['findings']]
    return {
        'TimeGenerated': doc['@timestamp'],
        'EventId': event['id'],
        'SchemaVersion': doc['schema_version'],
        'Action': event['action'],
        'Severity': pg.get('severity'),
        'SeverityLevel': event.get('severity'),
        'RuleId': safe_rule_id(doc.get('rule', {}).get('id')),
        'Domain': safe_host(doc.get('url', {}).get('domain')),
        'DeviceHash': pg['device_hash'],
        'UrlHash': pg.get('url_hash'),
        'Findings': findings,
        'ReceivedAt': event['created'],
        VERSION_COLUMN: doc['observer']['version'],
    }
