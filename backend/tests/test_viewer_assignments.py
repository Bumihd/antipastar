# Viewer assignments: admin, itsec and infosec assign and remove them; both
# steps are recorded in the audit log with the device hash and the viewer.
import uuid

import pytest

from app.models.models import AuditLog, Device, RoleAssignment, UserRole

URL = '/api/v1/admin/viewer-assignments'
MANAGING = [UserRole.admin, UserRole.itsec, UserRole.infosec]
OTHERS = [UserRole.management, UserRole.dataprivacy, UserRole.viewer]


@pytest.fixture
def device(db):
    d = Device(device_hash=uuid.uuid4().hex * 2)
    db.add(d)
    db.commit()
    return d


@pytest.fixture
def assignment(db, make_user, device):
    viewer = make_user(UserRole.viewer, username='viewer-x')
    a = RoleAssignment(user_id=viewer.id, role=UserRole.viewer, scope_type='device', scope_id=device.id)
    db.add(a)
    db.commit()
    return a


def _audit(db, action):
    db.expire_all()
    return db.query(AuditLog).filter_by(action=action).all()


@pytest.mark.parametrize('role', MANAGING)
def test_managing_roles_assign_with_audit(client, db, make_user, login, device, role):
    actor = make_user(role)
    viewer = make_user(UserRole.viewer, username='viewer-y')
    r = client.post(URL, json={'user_id': str(viewer.id), 'device_id': str(device.id)}, headers=login(actor.username))
    assert r.status_code == 201, r.text
    [entry] = _audit(db, 'viewer_assigned')
    assert (entry.actor_id, entry.target_hash, entry.reason) == (actor.id, device.device_hash, 'viewer: viewer-y')


@pytest.mark.parametrize('role', MANAGING)
def test_managing_roles_remove_with_audit(client, db, make_user, login, device, assignment, role):
    actor = make_user(role)
    aid, device_hash = assignment.id, device.device_hash
    r = client.delete(f'{URL}/{aid}', headers=login(actor.username))
    assert r.status_code == 204, r.text
    db.expunge_all()
    assert db.get(RoleAssignment, aid) is None
    actor_id = db.merge(actor).id
    [entry] = _audit(db, 'viewer_unassigned')
    assert (entry.actor_id, entry.target_hash, entry.reason) == (actor_id, device_hash, 'viewer: viewer-x')


@pytest.mark.parametrize('role', OTHERS)
def test_other_roles_cannot_remove(client, db, make_user, login, assignment, role):
    r = client.delete(f'{URL}/{assignment.id}', headers=login(make_user(role).username))
    assert r.status_code == 403
    db.expire_all()
    assert db.get(RoleAssignment, assignment.id) is not None
    assert _audit(db, 'viewer_unassigned') == []


@pytest.mark.parametrize('role', OTHERS)
def test_other_roles_cannot_assign(client, db, make_user, login, device, role):
    viewer = make_user(UserRole.viewer)
    body = {'user_id': str(viewer.id), 'device_id': str(device.id)}
    assert client.post(URL, json=body, headers=login(make_user(role).username)).status_code == 403
    assert _audit(db, 'viewer_assigned') == []


def test_failed_assignment_leaves_no_audit_entry(client, db, make_user, login, device):
    body = {'user_id': str(uuid.uuid4()), 'device_id': str(device.id)}
    assert client.post(URL, json=body, headers=login(make_user(UserRole.itsec).username)).status_code == 409
    assert _audit(db, 'viewer_assigned') == []


def test_removing_an_unknown_assignment_is_a_no_op(client, db, make_user, login):
    r = client.delete(f'{URL}/{uuid.uuid4()}', headers=login(make_user(UserRole.itsec).username))
    assert r.status_code == 204
    assert _audit(db, 'viewer_unassigned') == []


def test_a_member_whose_other_role_expired_is_a_viewer(client, db, make_user, login, device):
    """Only roles in force count: an expired itsec assignment grants nothing,
    so the member can get device assignments as a viewer; a current one cannot."""
    from datetime import UTC, datetime, timedelta

    actor = make_user(UserRole.admin)
    former = make_user(UserRole.itsec, username='former-itsec')
    a = db.query(RoleAssignment).filter_by(user_id=former.id).one()
    a.expires_at = datetime.now(UTC) - timedelta(minutes=1)
    db.commit()
    headers = login(actor.username)
    current = make_user(UserRole.itsec, username='current-itsec')
    viewers = {v['username'] for v in client.get(f'{URL}/viewers', headers=headers).json()}
    assert 'former-itsec' in viewers and 'current-itsec' not in viewers
    r = client.post(URL, json={'user_id': str(former.id), 'device_id': str(device.id)}, headers=headers)
    assert r.status_code == 201, r.text
    r = client.post(URL, json={'user_id': str(current.id), 'device_id': str(device.id)}, headers=headers)
    assert r.status_code == 422
