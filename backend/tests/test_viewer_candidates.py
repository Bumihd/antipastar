# The viewer assignment page is open to admin, itsec and infosec. It needs the
# viewer accounts to choose from, but /admin/users is for admins only, so the
# page lists them through a narrow endpoint: active viewers, id and username.
import pytest

from app.models.models import UserRole

URL = '/api/v1/admin/viewer-assignments/viewers'


@pytest.mark.parametrize('role', [UserRole.admin, UserRole.itsec, UserRole.infosec])
def test_assigning_roles_list_active_viewers_only(client, db, make_user, login, role):
    b = make_user(UserRole.viewer, username='viewer-b')
    a = make_user(UserRole.viewer, username='viewer-a')
    gone = make_user(UserRole.viewer, username='viewer-gone')
    gone.is_active = False
    db.merge(gone)
    db.commit()
    make_user(UserRole.management)

    r = client.get(URL, headers=login(make_user(role).username))
    assert r.status_code == 200, r.text
    assert r.json() == [{'id': str(a.id), 'username': 'viewer-a'}, {'id': str(b.id), 'username': 'viewer-b'}]


@pytest.mark.parametrize('role', [UserRole.management, UserRole.dataprivacy, UserRole.viewer])
def test_other_roles_get_no_viewer_list(client, make_user, login, role):
    assert client.get(URL, headers=login(make_user(role).username)).status_code == 403


def test_user_list_stays_admin_only(client, make_user, login):
    assert client.get('/api/v1/admin/users', headers=login(make_user(UserRole.itsec).username)).status_code == 403


@pytest.mark.parametrize('role', [UserRole.itsec, UserRole.infosec])
def test_group_scoped_roles_see_viewers_of_their_org_with_id_and_username_only(client, login, role):
    """Group-scoped itsec/infosec need the viewer list to assign devices in
    their group: id and username of the organisation's viewers, never the
    e-mail address or another field, never a viewer of another organisation."""
    from app.models.models import Group, RoleAssignment
    from tests.conftest import add_user, default_org, org_session
    from tests.tenancy.conftest import add_org

    org = default_org()
    viewer = add_user(org, UserRole.viewer, username='viewer-here')
    add_user(add_org('elsewhere'), UserRole.viewer, username='viewer-there')
    user = add_user(org, role=None, username=f'grp-{role.value}')
    with org_session(org) as s:
        group = Group(name='G', kind='location')
        s.add(group)
        s.flush()
        s.add(RoleAssignment(user_id=user.id, role=role, scope_type='group', scope_id=group.id))
        s.commit()

    r = client.get(URL, headers=login(user.username))
    assert r.status_code == 200, r.text
    assert r.json() == [{'id': str(viewer.id), 'username': 'viewer-here'}]
    assert '@example.com' not in r.text
