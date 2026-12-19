# Scoped roles (block D): last-admin rule, expiry, viewer without devices,
# viewer assignments inside the own scope, the role assignment API and the
# setup wizard's organisation.

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from app.models.models import (
    AuditLog,
    Device,
    DeviceGroup,
    Group,
    Organization,
    OrgMember,
    RoleAssignment,
    User,
    UserRole,
)
from tests.conftest import default_org
from tests.test_setup import ADMIN, TOKEN, token_file  # noqa: F401

R = UserRole


def _grant(db, user, role, scope_type='org', scope_id=None, expires_at=None) -> RoleAssignment:
    a = RoleAssignment(user_id=user.id, role=role, scope_type=scope_type, scope_id=scope_id, expires_at=expires_at)
    db.add(a)
    db.commit()
    return a


def _admin_assignment(db, user) -> RoleAssignment:
    return db.scalar(select(RoleAssignment).where(RoleAssignment.user_id == user.id, RoleAssignment.role == R.admin))


# ── Last admin ────────────────────────────────────────────────────


def test_the_last_admin_cannot_be_removed_demoted_or_expired(client, db, make_user, login):
    admin = make_user(R.admin)
    headers = login(admin.username)
    a = _admin_assignment(db, admin)
    url = f'/api/v1/admin/role-assignments/{a.id}'
    assert client.delete(url, headers=headers).status_code == 409
    soon = (datetime.now(UTC) + timedelta(days=1)).isoformat()
    assert client.patch(url, json={'expires_at': soon}, headers=headers).status_code == 409
    r = client.put(f'/api/v1/admin/users/{admin.id}/role', json={'role': 'itsec'}, headers=headers)
    assert (
        r.status_code == 409
        and r.json()['detail'] == 'The organisation needs at least one admin without an expiry date.'
    )
    db.expire_all()
    assert _admin_assignment(db, admin).expires_at is None
    assert client.get('/api/v1/auth/me', headers=headers).json()['admin_count'] == 1


def test_the_last_admin_cannot_be_deactivated_by_a_temporary_admin(client, db, make_user, login):
    permanent = make_user(R.admin)
    temporary = make_user(R.admin)
    _admin_assignment(db, temporary).expires_at = datetime.now(UTC) + timedelta(days=1)
    db.commit()
    headers = login(temporary.username)
    r = client.post(f'/api/v1/admin/users/{permanent.id}/deactivate', headers=headers)
    assert r.status_code == 400
    db.expire_all()
    assert db.get(User, permanent.id).is_active is True


def test_with_two_admins_one_can_be_demoted_then_the_other_is_the_last(client, db, make_user, login):
    first, second = make_user(R.admin), make_user(R.admin)
    headers = login(first.username)
    assert client.get('/api/v1/auth/me', headers=headers).json()['admin_count'] == 2
    r = client.put(f'/api/v1/admin/users/{second.id}/role', json={'role': 'management'}, headers=headers)
    assert r.status_code == 200
    users = {u['username']: u for u in client.get('/api/v1/admin/users', headers=headers).json()}
    assert users[second.username]['role'] == 'management'
    assert [a['role'] for a in users[second.username]['assignments']] == ['management']
    assert client.get('/api/v1/auth/me', headers=headers).json()['admin_count'] == 1
    r = client.put(f'/api/v1/admin/users/{first.id}/role', json={'role': 'viewer'}, headers=headers)
    assert r.status_code == 409
    assert [e.reason for e in db.scalars(select(AuditLog).where(AuditLog.action == 'role_changed'))] == [
        f'{second.username}: management'
    ]


def test_admin_count_counts_permanent_admins_only(client, db, make_user, login):
    """The warning counts the admins the last-admin rule protects: an admin
    whose assignment expires is not a second admin."""
    permanent, temporary = make_user(R.admin), make_user(R.admin)
    _admin_assignment(db, temporary).expires_at = datetime.now(UTC) + timedelta(days=1)
    db.commit()
    assert client.get('/api/v1/auth/me', headers=login(permanent.username)).json()['admin_count'] == 1


def test_admin_count_only_for_admins(client, make_user, login):
    assert client.get('/api/v1/auth/me', headers=login(make_user(R.itsec).username)).json()['admin_count'] is None


# ── Expiry ────────────────────────────────────────────────────────


def test_an_expired_assignment_grants_nothing(client, db, make_user, login):
    user = make_user(R.itsec)
    a = db.scalar(select(RoleAssignment).where(RoleAssignment.user_id == user.id))
    headers = login(user.username)
    assert client.get('/api/v1/admin/events', headers=headers).status_code == 200
    a.expires_at = datetime.now(UTC) - timedelta(minutes=1)
    db.commit()
    assert client.get('/api/v1/admin/events', headers=headers).status_code == 403
    me = client.get('/api/v1/auth/me', headers=headers).json()
    assert (me['role'], me['roles'], me['empty_scope']) == ('viewer', [], True)


def test_an_assignment_in_force_until_its_expiry(client, db, make_user, login):
    user = make_user(R.viewer)
    admin = make_user(R.admin)
    device = Device(device_hash='d' * 64)
    db.add(device)
    db.commit()
    soon = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
    body = {
        'user_id': str(user.id),
        'role': 'viewer',
        'scope_type': 'device',
        'scope_id': str(device.id),
        'expires_at': soon,
    }
    r = client.post('/api/v1/admin/role-assignments', json=body, headers=login(admin.username))
    assert r.status_code == 201, r.text
    me = client.get('/api/v1/auth/me', headers=login(user.username)).json()
    assert me['empty_scope'] is False and me['permissions']['events.own'] == 'scoped'


# ── Viewer without devices ────────────────────────────────────────


def test_a_viewer_without_devices_signs_in_and_sees_an_empty_state(client, make_user, login):
    headers = login(make_user(R.viewer).username)
    me = client.get('/api/v1/auth/me', headers=headers).json()
    assert me['role'] == 'viewer' and me['empty_scope'] is True
    assert set(me['permissions']) == {'events.own', 'reports.read'}
    assert me['org']['id'] == str(default_org())
    body = client.get('/api/v1/admin/viewer/events', headers=headers).json()
    assert body['items'] == [] and body['no_devices'] is True and body['note']


def test_me_reports_the_effective_permissions(client, make_user, login):
    me = client.get('/api/v1/auth/me', headers=login(make_user(R.admin).username)).json()
    assert me['role'] == 'admin' and me['roles'] == ['admin']
    assert me['permissions']['org.admin'] == 'org' and 'identity.reveal' not in me['permissions']
    assert me['multi_tenant'] is False


# ── Viewer assignments inside the own scope ───────────────────────


@pytest.fixture
def grouped(db):
    """Devices 'in' (in group G) and 'out'."""
    devices = {tag: Device(device_hash=tag[0] * 64) for tag in ('in', 'out')}
    group = Group(name='G', kind='location')
    db.add_all([*devices.values(), group])
    db.flush()
    db.add(DeviceGroup(device_id=devices['in'].id, group_id=group.id, source='manual'))
    db.commit()
    return {'group': group, **devices}


def test_group_itsec_manages_viewers_inside_its_scope_only(client, db, make_user, login, grouped):
    itsec = make_user(None, username='scoped-itsec')
    _grant(db, itsec, R.itsec, 'group', grouped['group'].id)
    viewer = make_user(R.viewer, username='v1')
    headers = login(itsec.username)
    url = '/api/v1/admin/viewer-assignments'

    r = client.post(url, json={'user_id': str(viewer.id), 'device_id': str(grouped['in'].id)}, headers=headers)
    assert r.status_code == 201, r.text
    # A device outside its scope: as an unknown one
    r = client.post(url, json={'user_id': str(viewer.id), 'device_id': str(grouped['out'].id)}, headers=headers)
    assert r.status_code == 409
    # An admin's assignment outside the scope is neither listed nor removable
    outside = _grant(db, viewer, R.viewer, 'device', grouped['out'].id)
    listed = client.get(url, headers=headers).json()
    assert [a['device_id'] for a in listed] == [str(grouped['in'].id)]
    assert client.delete(f'{url}/{outside.id}', headers=headers).status_code == 204
    db.expire_all()
    assert db.get(RoleAssignment, outside.id) is not None


@pytest.mark.parametrize('role', [R.itsec, R.admin, R.management])
def test_only_viewers_get_device_assignments(client, db, make_user, login, grouped, role):
    """N-2: the target of a viewer assignment must be a viewer."""
    target = make_user(role)
    r = client.post(
        '/api/v1/admin/viewer-assignments',
        json={'user_id': str(target.id), 'device_id': str(grouped['in'].id)},
        headers=login(make_user(R.admin).username),
    )
    assert r.status_code == 422
    assert db.scalar(select(RoleAssignment).where(RoleAssignment.scope_type == 'device')) is None


def test_viewer_candidates_are_the_viewers_of_the_organisation(client, make_user, login):
    viewer = make_user(R.viewer, username='cand-viewer')
    make_user(R.itsec, username='cand-itsec')
    names = [
        v['username']
        for v in client.get(
            '/api/v1/admin/viewer-assignments/viewers', headers=login(make_user(R.admin).username)
        ).json()
    ]
    assert names == [viewer.username]


# ── Role assignment API ───────────────────────────────────────────


@pytest.mark.parametrize(
    'role,scope_type,status',
    [
        ('admin', 'group', 422),
        ('dataprivacy', 'device', 422),
        ('viewer', 'org', 422),
        ('itsec', 'device', 422),
        ('itsec', 'group', 201),
        ('management', 'group', 201),
        ('viewer', 'group', 201),
        ('viewer', 'device', 201),
    ],
)
def test_allowed_scopes_per_role(client, make_user, login, grouped, role, scope_type, status):
    user = make_user(None)
    scope_id = {'group': str(grouped['group'].id), 'device': str(grouped['in'].id), 'org': None}[scope_type]
    body = {'user_id': str(user.id), 'role': role, 'scope_type': scope_type, 'scope_id': scope_id}
    r = client.post('/api/v1/admin/role-assignments', json=body, headers=login(make_user(R.admin).username))
    assert r.status_code == status, r.text


def test_assignment_on_an_unknown_scope_or_user(client, make_user, login):
    headers = login(make_user(R.admin).username)
    user = make_user(None)
    body = {'user_id': str(user.id), 'role': 'viewer', 'scope_type': 'device', 'scope_id': str(uuid.uuid4())}
    assert client.post('/api/v1/admin/role-assignments', json=body, headers=headers).status_code == 422
    body = {'user_id': str(uuid.uuid4()), 'role': 'itsec', 'scope_type': 'org'}
    assert client.post('/api/v1/admin/role-assignments', json=body, headers=headers).status_code == 404
    body = {'user_id': str(user.id), 'role': 'itsec', 'scope_type': 'org'}
    assert client.post('/api/v1/admin/role-assignments', json=body, headers=headers).status_code == 201
    assert client.post('/api/v1/admin/role-assignments', json=body, headers=headers).status_code == 409


def test_created_users_are_members_with_their_role(client, db, make_user, login):
    headers = login(make_user(R.admin).username)
    for name, role in (('new-itsec', 'itsec'), ('new-viewer', 'viewer')):
        body = {'username': name, 'email': f'{name}@example.com', 'password': 'a-long-password', 'role': role}
        assert client.post('/api/v1/admin/users', json=body, headers=headers).status_code == 201
    users = {u['username']: u for u in client.get('/api/v1/admin/users', headers=headers).json()}
    assert users['new-itsec']['role'] == 'itsec' and users['new-viewer']['role'] == 'viewer'
    assert users['new-viewer']['assignments'] == []
    assert (
        client.post(
            '/api/v1/admin/users',
            json={
                'username': 'other',
                'email': 'new-itsec@example.com',
                'password': 'a-long-password',
                'role': 'viewer',
            },
            headers=headers,
        ).status_code
        == 409
    )
    # Both can sign in
    login('new-itsec', 'a-long-password')
    login('new-viewer', 'a-long-password')


# ── Setup wizard: organisation and first admin ────────────────────


@pytest.fixture(autouse=True)
def _default_org_name():
    """The default organisation survives the per-test cleanup: keep its name."""
    yield
    from sqlalchemy import text

    from tests.dbschema import owner_engine

    with owner_engine.begin() as conn:
        conn.execute(text("UPDATE organizations SET name = 'Default' WHERE is_default"))


def test_setup_names_the_organisation_and_grants_the_first_admin(client, db, token_file):  # noqa: F811
    assert client.get('/api/v1/setup/status').json()['org_name'] == 'Default'
    r = client.post('/api/v1/setup/create-admin', json={'token': TOKEN, **ADMIN, 'org_name': ' Example Corp '})
    assert r.status_code == 201 and r.json()['org_name'] == 'Example Corp'
    db.expire_all()
    assert db.get(Organization, default_org()).name == 'Example Corp'
    user = db.scalar(select(User).where(User.username == ADMIN['username']))
    assert db.get(OrgMember, (default_org(), user.id)) is not None
    [grant] = db.scalars(select(RoleAssignment).where(RoleAssignment.user_id == user.id)).all()
    assert (grant.role, grant.scope_type, grant.expires_at) == (R.admin, 'org', None)


def test_setup_without_a_name_keeps_the_organisation(client, db, token_file):  # noqa: F811
    assert client.post('/api/v1/setup/create-admin', json={'token': TOKEN, **ADMIN}).status_code == 201
    db.expire_all()
    assert db.get(Organization, default_org()).name == 'Default'


# ── Last admin under concurrency ──────────────────────────────────


def test_two_admins_demoting_each_other_at_once_leave_one_admin(make_user, monkeypatch):
    """Both transactions read the admins before either commits (the barrier
    holds the first one after its read until the second has read too, or for
    a few seconds). With the per-organisation lock the second one reads only
    after the first committed, so it sees itself as the last admin."""
    import threading

    from app.api.admin import set_org_role
    from app.core import scope
    from tests.conftest import org_session

    first, second = make_user(R.admin), make_user(R.admin)
    barrier = threading.Barrier(2, timeout=3)
    real = scope.permanent_admin_ids

    def read_then_wait(db):
        ids = real(db)
        try:
            barrier.wait()
        except threading.BrokenBarrierError:
            pass  # the other transaction waits for the lock
        return ids

    monkeypatch.setattr(scope, 'permanent_admin_ids', read_then_wait)
    results = {}

    def demote(actor, target):
        with org_session(default_org()) as db:
            results[target.username] = set_org_role(db, target.id, R.itsec, actor.id)
            db.commit()

    threads = [
        threading.Thread(target=demote, args=(first, second)),
        threading.Thread(target=demote, args=(second, first)),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    monkeypatch.setattr(scope, 'permanent_admin_ids', real)
    assert sorted(results.values()) == [False, True]
    with org_session(default_org()) as db:
        assert len(scope.permanent_admin_ids(db)) == 1
