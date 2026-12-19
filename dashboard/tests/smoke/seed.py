"""Test data for the dashboard smoke test.

    python seed.py users    # before the server starts: users, a second organisation, setup completed
    python seed.py events   # against the running server (BASE_URL): API key, events, a viewer assignment

Run from backend/ (imports the app) with DATABASE_URL = the owner of a throwaway
test database only.

Users (password PASSWORD), all members of the default organisation:
- smoke-admin (the only admin), smoke-itsec, smoke-management, smoke-dataprivacy
- smoke-viewer: no device assigned (empty state)
- smoke-viewer-dev: one device assigned (in `events`)
- smoke-multi: management in the default organisation and admin in a second one
  ("Smoke second org"); with MULTI_TENANT=true the login asks which one
"""
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.getcwd())

import httpx  # noqa: E402
from sqlalchemy import create_engine, func, insert, select, text  # noqa: E402

from app.core import keys  # noqa: E402
from app.core.config import get_settings  # noqa: E402
from app.core.security import hash_password  # noqa: E402
from app.models.models import (  # noqa: E402
    Organization,
    OrgMember,
    OrgSettings,
    RoleAssignment,
    User,
    UserRole,
)

PASSWORD = 'smoke-test-password-1'
SECOND_ORG = 'Smoke second org'
# username → {organisation: org-wide role or None (member without a role)}
DEFAULT, SECOND = 'default', 'second'
USERS = {
    'smoke-admin': {DEFAULT: 'admin'},
    'smoke-itsec': {DEFAULT: 'itsec'},
    'smoke-management': {DEFAULT: 'management'},
    'smoke-dataprivacy': {DEFAULT: 'dataprivacy'},
    'smoke-viewer': {DEFAULT: None},
    'smoke-viewer-dev': {DEFAULT: None},
    'smoke-multi': {DEFAULT: 'management', SECOND: 'admin'},
}
RULES = [('aws_access_key', 'critical'), ('github_token', 'high'), ('iban', 'medium'), ('email', 'low')]
HOSTS = ['chatgpt.com', 'claude.ai', 'gemini.google.com']
ACTIONS = ['blocked', 'allowed', 'blocked_hard']


def seed_users():
    # Owner login; row-level security binds it too, app.maintenance opens it
    engine = create_engine(get_settings().database_url)  # with the psycopg2 driver
    with engine.begin() as conn:
        conn.execute(select(func.set_config('app.maintenance', 'on', True)))
        orgs = {DEFAULT: conn.execute(select(Organization.id).where(Organization.is_default)).scalar_one()}
        orgs[SECOND] = conn.execute(
            insert(Organization)
            .values(name=SECOND_ORG, slug='smoke-second', reporting_level='device')
            .returning(Organization.id)
        ).scalar_one()
        conn.execute(insert(OrgSettings).values(org_id=orgs[SECOND]))
        keys.ensure_org_keys(conn)  # the second organisation gets its data key
        for name, memberships in USERS.items():
            user_id = conn.execute(
                insert(User)
                .values(username=name, email=f'{name}@example.com', password_hash=hash_password(PASSWORD))
                .returning(User.id)
            ).scalar_one()
            for org, role in memberships.items():
                conn.execute(insert(OrgMember).values(org_id=orgs[org], user_id=user_id))
                if role:
                    conn.execute(
                        insert(RoleAssignment).values(
                            org_id=orgs[org], user_id=user_id, role=UserRole(role), scope_type='org'
                        )
                    )
        conn.execute(
            text(
                'INSERT INTO setup_state (id, completed, completed_at) VALUES (1, true, now()) '
                'ON CONFLICT (id) DO UPDATE SET completed = true'
            )
        )


def seed_events(base_url: str):
    now = datetime.now(timezone.utc)
    with httpx.Client(base_url=base_url) as c:
        r = c.post('/api/v1/auth/login', json={'username': 'smoke-admin', 'password': PASSWORD})
        r.raise_for_status()
        headers = {'Authorization': f"Bearer {r.json()['access_token']}"}
        r = c.post('/api/v1/admin/api-keys', headers=headers, json={'name': 'smoke'})
        r.raise_for_status()
        key = r.json()['key']
        for d in range(3):
            events = []
            for i in range(12):
                rule, severity = RULES[(i + d) % 4]
                events.append({'event_id': str(uuid.uuid4()),
                               'ts': (now - timedelta(days=i % 6, minutes=i)).isoformat(),
                               'url_hash': uuid.uuid4().hex * 2, 'host': HOSTS[i % 3],
                               'action': ACTIONS[i % 3],
                               'findings': [{'rule_id': rule, 'severity': severity}]})
            r = c.post('/api/v1/events/batch', headers={'X-API-Key': key},
                       json={'device_id': f'smoke-device-{d}', 'identity': f'user{d}@example.com',
                             'events': events})
            r.raise_for_status()

        # One device for smoke-viewer-dev
        r = c.get('/api/v1/admin/viewer-assignments/viewers', headers=headers)
        r.raise_for_status()
        viewer_id = next(v['id'] for v in r.json() if v['username'] == 'smoke-viewer-dev')
        r = c.get('/api/v1/admin/devices', headers=headers)
        r.raise_for_status()
        r = c.post('/api/v1/admin/viewer-assignments', headers=headers,
                   json={'user_id': viewer_id, 'device_id': r.json()[0]['id']})
        r.raise_for_status()


if __name__ == '__main__':
    if sys.argv[1:] == ['users']:
        seed_users()
    elif sys.argv[1:] == ['events']:
        seed_events(os.environ.get('BASE_URL', 'http://127.0.0.1:8000'))
    else:
        sys.exit(__doc__)
