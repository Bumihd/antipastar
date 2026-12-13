"""Test data for the dashboard smoke test.

    python seed.py users    # before the server starts: one user per role, setup completed
    python seed.py events   # against the running server (BASE_URL): API key and events

Run from backend/ (imports the app), against a throwaway test database only.
"""
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.getcwd())

import httpx  # noqa: E402
from sqlalchemy import text  # noqa: E402

from app.core.database import SessionLocal  # noqa: E402
from app.core.security import hash_password  # noqa: E402
from app.models.models import User, UserRole  # noqa: E402

PASSWORD = 'smoke-test-password-1'
ROLES = ['admin', 'itsec', 'management', 'dataprivacy', 'viewer']
RULES = [('aws_access_key', 'critical'), ('github_token', 'high'), ('iban', 'medium'), ('email', 'low')]
HOSTS = ['chatgpt.com', 'claude.ai', 'gemini.google.com']
ACTIONS = ['blocked', 'allowed', 'blocked_hard']


def seed_users():
    with SessionLocal() as db:
        for role in ROLES:
            db.add(User(username=f'smoke-{role}', email=f'smoke-{role}@example.com',
                        password_hash=hash_password(PASSWORD), role=UserRole(role)))
        db.execute(text('INSERT INTO setup_state (id, completed, completed_at) VALUES (1, true, now()) '
                        'ON CONFLICT (id) DO UPDATE SET completed = true'))
        db.commit()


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


if __name__ == '__main__':
    if sys.argv[1:] == ['users']:
        seed_users()
    elif sys.argv[1:] == ['events']:
        seed_events(os.environ.get('BASE_URL', 'http://127.0.0.1:8000'))
    else:
        sys.exit(__doc__)
