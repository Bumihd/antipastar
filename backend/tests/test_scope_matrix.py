# Role/scope matrix: every endpoint with a permission × every role × every
# scope type (org, group, device, none). The expected outcome comes from the
# tables below, written from ADR-0001 §3 and the 0.2 role guards (as
# tests/test_rbac.py), not from app/core/scope.py: the code's tables must
# equal them, so a change of who may do what has to change this file too.
#
# The permission of a route is read from its dependencies (require()), so a
# new route is in the matrix by itself. Assignments are inserted directly,
# also those the API refuses (e.g. admin with group scope): such a grant is
# ignored, and the user is a member without assignments, i.e. a viewer
# without devices. Groups exist only as rows here (no API before block E).
#
# Besides the status, the device lists and statistics must show the devices
# of the scope and nothing else.

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.routing import APIRoute, iter_route_contexts

from app.core import scope
from app.core.security import encrypt_identity
from app.main import app
from app.models.models import (
    Device,
    DeviceGroup,
    EventAction,
    EventFinding,
    Group,
    PasteEvent,
    RoleAssignment,
    Severity,
    UserRole,
)
from tests.conftest import add_user, default_org, org_session

SCOPE_TYPES = ('org', 'group', 'device', 'none')
R = UserRole
ALL = frozenset(R)

# Allowed scope types per role (ADR §3)
ROLE_SCOPES = {
    R.admin: ('org',),
    R.dataprivacy: ('org',),
    R.itsec: ('org', 'group'),
    R.infosec: ('org', 'group'),
    R.management: ('org', 'group'),
    R.viewer: ('group', 'device'),
}

# permission → (roles, needs an org-scoped assignment)
#  - statistics: every role but viewer on the dashboard (0.2), every role in
#    the reporting API (aggregates only)
#  - events and device lists: itsec, infosec, admin; the viewer page and
#    /data/events also for viewers (their devices); management and
#    dataprivacy never see events
#  - identity in cleartext: itsec and infosec only (not admin), in their scope
#  - viewer assignments: admin, itsec, infosec, inside their scope (ADR §3)
#  - audit log: itsec, infosec, admin, dataprivacy; rules: admin, itsec,
#    infosec; SIEM read: itsec, infosec, admin, dataprivacy, change: itsec,
#    infosec; users/settings/keys/SSO: admin (all organisation-wide)
PERMISSIONS = {
    'stats.dashboard': (frozenset({R.itsec, R.infosec, R.admin, R.management, R.dataprivacy}), False),
    'reports.read': (ALL, False),
    'events.read': (frozenset({R.itsec, R.infosec, R.admin}), False),
    'events.own': (frozenset({R.viewer, R.itsec, R.infosec, R.admin}), False),
    'identity.reveal': (frozenset({R.itsec, R.infosec}), False),
    'viewers.manage': (frozenset({R.admin, R.itsec, R.infosec}), False),
    'audit.read': (frozenset({R.itsec, R.infosec, R.admin, R.dataprivacy}), True),
    'rules.manage': (frozenset({R.admin, R.itsec, R.infosec}), True),
    'siem.read': (frozenset({R.itsec, R.infosec, R.admin, R.dataprivacy}), True),
    'siem.manage': (frozenset({R.itsec, R.infosec}), True),
    'org.admin': (frozenset({R.admin}), True),
}


def _permissions(dependant) -> set[str]:
    found = set()
    for dep in dependant.dependencies:
        if (p := getattr(dep.call, 'permission', None)) is not None:
            found.add(p)
        found |= _permissions(dep)
    return found


def permission_routes() -> list[tuple[str, str, str]]:
    routes = []
    for ctx in iter_route_contexts(app.routes):
        if not isinstance(ctx.route, APIRoute):
            continue
        perms = _permissions(ctx.route.dependant)
        assert len(perms) <= 1, (ctx.path, perms)
        for method in ctx.methods:
            if perms:
                routes.append((method, ctx.path, next(iter(perms))))
    return sorted(routes)


ROUTES = permission_routes()


def expected(role: UserRole, scope_type: str, permission: str) -> bool:
    """Allowed? From the tables of this file."""
    roles, org_only = PERMISSIONS[permission]
    if scope_type == 'none' or scope_type not in ROLE_SCOPES[role]:
        # No (valid) assignment: a viewer without devices
        return UserRole.viewer in roles and not org_only
    return role in roles and (scope_type == 'org' or not org_only)


def test_the_code_tables_are_the_pinned_ones():
    assert {name: (p.roles, p.org_only) for name, p in scope.PERMISSIONS.items()} == PERMISSIONS
    assert scope.ROLE_SCOPES == ROLE_SCOPES


def test_every_permission_is_used_and_the_matrix_covers_the_routes():
    used = {perm for _m, _p, perm in ROUTES}
    assert used == set(scope.PERMISSIONS)
    assert len(ROUTES) >= 40


@pytest.fixture
def world():
    """Two devices with one event each: 'in' (in group G, and the device of
    device-scoped grants) and 'out' (outside every scope)."""
    org = default_org()
    now = datetime.now(UTC)
    with org_session(org) as db:
        devices = {}
        for tag in ('in', 'out'):
            d = Device(
                device_hash=(tag[0] * 64),
                identity_enc=encrypt_identity(db, f'{tag}-person@example.com'),
                last_seen=now,
                event_count=1,
            )
            e = PasteEvent(
                ts=now - timedelta(hours=1), url_hash='u' * 64, host=f'{tag}-host.example', action=EventAction.blocked
            )
            e.findings.append(EventFinding(rule_id=f'{tag}_rule', severity=Severity.high))
            d.events.append(e)
            db.add(d)
            devices[tag] = d
        group = Group(name='G', kind='location')
        db.add(group)
        db.flush()
        db.add(DeviceGroup(device_id=devices['in'].id, group_id=group.id, source='manual'))
        db.commit()
        return {'org': org, 'group': group.id, 'in': devices['in'].id, 'out': devices['out'].id}


def _grant(world, user, role: UserRole, scope_type: str) -> None:
    if scope_type == 'none':
        return
    scope_id = {'org': None, 'group': world['group'], 'device': world['in']}[scope_type]
    with org_session(world['org']) as db:
        db.add(RoleAssignment(user_id=user.id, role=role, scope_type=scope_type, scope_id=scope_id))
        db.commit()


def _call(client, method: str, path: str, headers: dict):
    concrete = path
    while '{' in concrete:
        start = concrete.index('{')
        concrete = concrete[:start] + str(uuid.uuid4()) + concrete[concrete.index('}', start) + 1 :]
    return client.request(method, concrete, headers=headers, json=None if method == 'GET' else {})


OUT_MARKERS = ('o' * 64, 'out-host.example', 'out_rule', 'out-person@example.com')

# Lists and statistics of device permissions: (path, permission, count of events seen)
SCOPED_READS = {
    '/api/v1/admin/events': lambda body: body['total'],
    '/api/v1/admin/devices': lambda body: len(body),
    '/api/v1/admin/viewer/events': lambda body: len(body['items']),
    '/api/v1/admin/stats': lambda body: body['total_events'],
    '/api/v1/data/events': lambda body: body['total'],
    '/api/v1/data/stats': lambda body: body['total_events'],
}


@pytest.mark.parametrize('scope_type', SCOPE_TYPES)
@pytest.mark.parametrize('role', list(UserRole))
def test_role_scope_matrix(client, login, world, role, scope_type):
    user = add_user(world['org'], role=None, username=f'm-{role.value}-{scope_type}')
    _grant(world, user, role, scope_type)
    headers = login(user.username)
    valid = scope_type != 'none' and scope_type in ROLE_SCOPES[role]

    wrong, leaks = [], []
    for method, path, permission in ROUTES:
        allowed = expected(role, scope_type, permission)
        if method == 'GET' and path in SCOPED_READS:
            r = client.get(path, headers=headers)
        else:
            r = _call(client, method, path, headers)
        if allowed and (r.status_code in (401, 403) or r.status_code >= 500):
            wrong.append(f'{method} {path}: {r.status_code}, expected allowed')
        if not allowed and r.status_code != 403:
            wrong.append(f'{method} {path}: {r.status_code}, expected 403')
        if allowed and method == 'GET' and path in SCOPED_READS:
            assert r.status_code == 200, (path, r.text)
            seen = SCOPED_READS[path](r.json())
            whole = valid and scope_type == 'org'
            reach = 2 if whole else (1 if valid else 0)
            if seen != reach:
                leaks.append(f'{path}: {seen} event(s)/device(s), expected {reach}')
            if not whole and any(m in r.text for m in OUT_MARKERS):
                leaks.append(f'{path}: shows the device outside the scope')
            # Identities never appear in a list
            if 'person@example.com' in r.text:
                leaks.append(f'{path}: identity in a list')
    assert (wrong, leaks) == ([], [])


@pytest.mark.parametrize('scope_type', ['org', 'group'])
@pytest.mark.parametrize('role', [UserRole.itsec, UserRole.infosec])
def test_identity_only_inside_the_scope(client, db, login, world, role, scope_type):
    from app.models.models import AuditLog

    user = add_user(world['org'], role=None, username=f'id-{role.value}-{scope_type}')
    _grant(world, user, role, scope_type)
    headers = login(user.username)
    r = client.post(f'/api/v1/admin/devices/{world["in"]}/identity', headers=headers)
    assert r.status_code == 200 and r.json()['identity'] == 'in-person@example.com'
    r = client.post(f'/api/v1/admin/devices/{world["out"]}/identity', headers=headers)
    if scope_type == 'org':
        assert r.status_code == 200 and r.json()['identity'] == 'out-person@example.com'
    else:
        assert r.status_code == 404 and 'out-person' not in r.text
    db.expire_all()
    audited = sorted(a.target_hash for a in db.query(AuditLog).filter_by(action='identity_viewed', actor_id=user.id))
    assert audited == sorted(['i' * 64] + (['o' * 64] if scope_type == 'org' else []))


@pytest.mark.parametrize('scope_type', ['group', 'device', 'none'])
def test_viewer_never_sees_an_identity(client, login, world, scope_type):
    user = add_user(world['org'], role=None, username=f'v-{scope_type}')
    _grant(world, user, UserRole.viewer, scope_type)
    headers = login(user.username)
    assert client.post(f'/api/v1/admin/devices/{world["in"]}/identity', headers=headers).status_code == 403
    for path in ('/api/v1/admin/viewer/events', '/api/v1/data/events', '/api/v1/data/stats'):
        r = client.get(path, headers=headers)
        assert r.status_code == 200 and 'person@example.com' not in r.text
