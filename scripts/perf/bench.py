#!/usr/bin/env python3
"""Time the main read paths and one ingest batch in-process (FastAPI TestClient)
against a database filled by seed_large.py. Prints median and p95 per case in
milliseconds as JSON on stdout.

    cd backend
    python ../scripts/perf/bench.py postgresql:///pastegate_test --runs 20
"""

import argparse
import contextlib
import json
import logging
import os
import statistics
import sys
import time
import uuid
from datetime import UTC, datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from seed_large import setup_env  # noqa: E402

PASSWORD = 'perf-password-0123'


def _p95(samples: list[float]) -> float:
    ordered = sorted(samples)
    return ordered[max(0, round(0.95 * len(ordered)) - 1)]


def _fixtures():
    """itsec user, API key and personal token for the bench (created once)."""
    from app.core.database import SessionLocal
    from app.core.security import generate_access_token, generate_api_key, hash_api_key, hash_password
    from app.models.models import AccessToken, ApiKey, User, UserRole
    from sqlalchemy import select

    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.username == 'perf-itsec'))
        if not user:
            user = User(
                username='perf-itsec',
                email='perf-itsec@example.com',
                password_hash=hash_password(PASSWORD),
                role=UserRole.itsec,
            )
            db.add(user)
            db.flush()
        raw_key, raw_token = generate_api_key(), generate_access_token()
        db.add(ApiKey(user_id=user.id, name='perf', key_hash=hash_api_key(raw_key)))
        db.add(AccessToken(user_id=user.id, name='perf', token_hash=hash_api_key(raw_token)))
        db.commit()
    return raw_key, raw_token


def _reset_rate_limits() -> None:
    from app.core.database import engine
    from sqlalchemy import text

    with engine.begin() as conn:
        conn.execute(text('DELETE FROM rate_limit_hits'))


def _batch() -> dict:
    now = datetime.now(UTC).replace(second=0, microsecond=0).isoformat()
    return {
        'device_id': 'perf-bench-device',
        'events': [
            {
                'event_id': str(uuid.uuid4()),
                'ts': now,
                'url_hash': 'f' * 64,
                'host': 'claude.ai',
                'action': 'blocked',
                'findings': [{'rule_id': 'aws_access_key', 'severity': 'critical'}],
            }
            for _ in range(50)
        ],
    }


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('database_url', help='e.g. postgresql:///pastegate_test (name must end in _test)')
    p.add_argument('--runs', type=int, default=20)
    args = p.parse_args()
    setup_env(args.database_url)

    from app.core.database import SessionLocal
    from app.main import app
    from app.models.models import EventFinding, PasteEvent
    from fastapi.testclient import TestClient
    from sqlalchemy import func, select

    with SessionLocal() as db:
        if (db.scalar(select(func.count()).select_from(PasteEvent)) or 0) < 1000:
            sys.exit('the database has (almost) no events: run seed_large.py first')
    raw_key, raw_token = _fixtures()
    # The app logs JSON lines to stdout: send them to stderr, stdout carries the result
    logging.getLogger('httpx').setLevel(logging.WARNING)
    with contextlib.redirect_stdout(sys.stderr), TestClient(app) as client:
        r = client.post('/api/v1/auth/login', json={'username': 'perf-itsec', 'password': PASSWORD})
        r.raise_for_status()
        jwt = {'Authorization': f'Bearer {r.json()["access_token"]}'}
        token = {'Authorization': f'Bearer {raw_token}'}

        def get(path, headers):
            def call():
                resp = client.get(path, headers=headers)
                resp.raise_for_status()
                return resp

            return call

        def ingest():
            _reset_rate_limits()
            body = _batch()
            start = time.perf_counter()
            resp = client.post('/api/v1/events/batch', json=body, headers={'X-API-Key': raw_key})
            elapsed = time.perf_counter() - start
            resp.raise_for_status()
            return elapsed

        cases = {
            'admin_events_page1': get('/api/v1/admin/events?limit=25&offset=0', jwt),
            'admin_events_host_page1': get('/api/v1/admin/events?limit=25&offset=0&host=claude.ai', jwt),
            'overview_admin_stats': get('/api/v1/admin/stats', jwt),
            'overview_recent_events': get('/api/v1/admin/events?limit=8', jwt),
            'data_stats': get('/api/v1/data/stats', token),
            'data_events_page1': get('/api/v1/data/events', token),
        }
        # Does the server apply the host filter? (0.2 has none and ignores the parameter.)
        total = client.get('/api/v1/admin/events?limit=1', headers=jwt).json()['total']
        filtered = client.get('/api/v1/admin/events?limit=1&host=claude.ai', headers=jwt).json()['total']

        results = {}
        for name, call in cases.items():
            call()  # warm-up, not counted
            samples = []
            for _ in range(args.runs):
                start = time.perf_counter()
                call()
                samples.append(time.perf_counter() - start)
            results[name] = samples
        ingest()  # warm-up (creates the bench device)
        results['ingest_batch_50'] = [ingest() for _ in range(args.runs)]

    with SessionLocal() as db:
        events = db.scalar(select(func.count()).select_from(PasteEvent))
        findings = db.scalar(select(func.count()).select_from(EventFinding))

    print(
        json.dumps(
            {
                'runs': args.runs,
                'events': events,
                'findings': findings,
                'host_filter_applied': filtered != total,
                'ms': {
                    name: {
                        'median': round(statistics.median(s) * 1000, 1),
                        'p95': round(_p95(s) * 1000, 1),
                    }
                    for name, s in results.items()
                },
            },
            indent=2,
        )
    )


if __name__ == '__main__':
    main()
