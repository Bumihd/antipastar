# Every query on events, devices and findings of a user request goes through
# the scope helper (app/core/scope.py), so a user never reads devices outside
# the scope of their assignments. Ingest (API key, no user) and the background
# jobs query them directly; nothing else may.

import re
from pathlib import Path

APP = Path(__file__).resolve().parents[1] / 'app'

ALLOWED_FILES = {
    'core/scope.py',  # the helper
    'core/retention.py',  # job: retention per organisation
    'api/events.py',  # ingest by API key: the device of the batch
    'core/keys.py',  # job: identity re-encryption of rotate-org-key (CLI)
}

DIRECT = re.compile(r'\b(?:select|select_from|query|join|get)\(\s*(?:PasteEvent|Device|EventFinding)\b')


def test_events_and_devices_are_queried_through_the_scope_helper():
    found, used = [], set()
    for path in sorted(APP.rglob('*.py')):
        name = path.relative_to(APP).as_posix()
        for number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
            if DIRECT.search(line):
                if name in ALLOWED_FILES:
                    used.add(name)
                else:
                    found.append(f'{name}:{number}: {line.strip()}')
    assert found == [], (
        'query on PasteEvent/Device/EventFinding outside app/core/scope.py: '
        'use scope.events()/scope.devices()/scope.findings()'
    )
    assert used == ALLOWED_FILES, 'allowed file without such a query: remove it from the list'


def test_the_pattern_finds_direct_queries():
    for line in (
        'select(PasteEvent).where(x)',
        'select(Device.id, Device.device_hash)',
        'select(func.count()).select_from(PasteEvent)',
        'db.query(Device).filter_by(device_hash=h)',
        'db.get(Device, device_id)',
        '.join(PasteEvent, PasteEvent.id == EventFinding.event_id)',
        'select(EventFinding).where(EventFinding.event_id.in_(ids))',
        'select(EventFinding.id).where(x).exists()',
        'select(func.count()).select_from(EventFinding)',
        'db.get(EventFinding, finding_id)',
    ):
        assert DIRECT.search(line), line
    for line in (
        'scope.events(s)',
        'scope.devices(s, Device.id)',
        'select(DeviceGroup.device_id)',
        'scope.findings(s, EventFinding.rule_id)',
        'scope.findings_of(db, s, ids)',
    ):
        assert not DIRECT.search(line), line
