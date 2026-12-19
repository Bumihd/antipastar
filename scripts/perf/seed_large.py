#!/usr/bin/env python3
"""Large data set for performance measurements.

Brings the database to the Alembic head, empties the data tables and fills them
with about 1 M events on 2,000 devices, about half of them with findings. Runs
only against a database whose name ends in "_test".

    cd backend
    python ../scripts/perf/seed_large.py postgresql:///pastegate_test
    python ../scripts/perf/seed_large.py postgresql:///pastegate_test --drop   # empty the database again
"""

import argparse
import os
import sys
import time

BACKEND = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), 'backend')

# Must be set before app.* is imported; the values only matter for the bench
# (API key and token hashes), the seeded rows are plain SQL.
PERF_ENV = {
    'SECRET_KEY': 'perf-secret-' + 'a' * 52,
    'HMAC_SALT': 'perf-salt-' + 'b' * 54,
    'INTEGRATIONS_KEY': 'c' * 64,
    'INTEGRATIONS_KEY_PREVIOUS': '',
    'SIEM_WORKER_ENABLED': 'false',
    'DEBUG': 'false',
    'SETUP_TOKEN_PATH': '',
}

RULES = (
    ('aws_access_key', 'critical'),
    ('github_token', 'high'),
    ('private_key', 'critical'),
    ('jwt', 'medium'),
    ('email_address', 'low'),
    ('iban', 'medium'),
    ('credit_card', 'high'),
    ('slack_token', 'high'),
    ('openai_api_key', 'critical'),
    ('phone_number', 'low'),
    ('password_assignment', 'medium'),
    ('ipv4_private', 'low'),
)
HOSTS = (
    'chat.openai.com',
    'chatgpt.com',
    'claude.ai',
    'gemini.google.com',
    'copilot.microsoft.com',
    'perplexity.ai',
    'mistral.ai',
    'poe.com',
    'deepl.com',
    'translate.google.com',
    'pastebin.com',
    'github.com',
    'gitlab.com',
    'stackoverflow.com',
    'outlook.office.com',
    'teams.microsoft.com',
    'mail.google.com',
    'docs.google.com',
    'notion.so',
    'slack.com',
)

DATA_TABLES = (
    'siem_outbox',
    'siem_integrations',
    'event_findings',
    'paste_events',
    'viewer_device_assignments',
    'devices',
    'audit_log',
    'access_tokens',
    'api_keys',
    'revoked_tokens',
    'rate_limit_hits',
    'custom_rules',
    'domain_rules',
    'app_settings',
    'setup_state',
    'users',
)


def check_url(url: str) -> None:
    name = url.split('?', 1)[0].rsplit('/', 1)[-1]
    if not name.endswith('_test'):
        sys.exit(f'refusing to run: database name "{name}" does not end in "_test"')


def setup_env(url: str) -> None:
    check_url(url)
    os.environ.update(PERF_ENV)
    os.environ['DATABASE_URL'] = url
    if BACKEND not in sys.path:
        sys.path.insert(0, BACKEND)


def _sql_array(values) -> str:
    return 'ARRAY[' + ', '.join(f"'{v}'" for v in values) + ']'


def seed(engine, events: int, devices: int) -> dict:
    from sqlalchemy import text

    rules = _sql_array(r for r, _ in RULES)
    severities = _sql_array(s for _, s in RULES)
    hosts = _sql_array(HOSTS)
    steps = []

    def run(label: str, sql: str, **params) -> None:
        start = time.perf_counter()
        with engine.begin() as conn:
            conn.execute(text(sql), params)
        steps.append((label, round(time.perf_counter() - start, 1)))
        print(f'{label}: {steps[-1][1]} s', file=sys.stderr)

    run('truncate', f'TRUNCATE {", ".join(DATA_TABLES)} CASCADE')
    # Device ids and hashes are derived from the device number, so events can
    # reference them without a lookup. Every 10th device has an identity blob
    # (not decryptable, only its presence matters for the lists).
    run(
        'devices',
        """
        INSERT INTO devices (id, device_hash, first_seen, last_seen, event_count, label, identity_enc)
        SELECT md5('perf-device-' || g)::uuid,
               encode(sha256(('perf-device-' || g)::bytea), 'hex'),
               now() - interval '89 days', now(), 0,
               CASE WHEN g % 50 = 0 THEN 'Device ' || g END,
               CASE WHEN g % 10 = 0 THEN encode(sha256(('perf-identity-' || g)::bytea), 'base64') END
        FROM generate_series(0, :devices - 1) AS g
        """,
        devices=devices,
    )
    # Timestamps spread over the last 89 days (inside the default retention),
    # rounded to the minute like the extension sends them
    run(
        'events',
        f"""
        INSERT INTO paste_events (id, device_id, ts, received_at, url_hash, action, host, client_event_id)
        SELECT md5('perf-event-' || g)::uuid,
               md5('perf-device-' || (g % :devices))::uuid,
               date_trunc('minute', now() - (g % 128160) * interval '1 minute'),
               date_trunc('minute', now() - (g % 128160) * interval '1 minute') + interval '20 seconds',
               encode(sha256(('perf-url-' || (g % 50000))::bytea), 'hex'),
               (ARRAY['blocked', 'blocked', 'blocked_hard', 'allowed'])[g % 4 + 1]::eventaction,
               CASE WHEN g % 7 = 0 THEN NULL ELSE ({hosts})[g % {len(HOSTS)} + 1] END,
               CASE WHEN g % 5 = 0 THEN NULL ELSE gen_random_uuid() END
        FROM generate_series(0, :events - 1) AS g
        """,
        events=events,
        devices=devices,
    )
    # One finding for every even event, a second one for every 10th
    run(
        'findings',
        f"""
        INSERT INTO event_findings (id, event_id, rule_id, severity)
        SELECT gen_random_uuid(), md5('perf-event-' || g)::uuid,
               ({rules})[g % {len(RULES)} + 1], ({severities})[g % {len(RULES)} + 1]::severity
        FROM generate_series(0, :events - 1, 2) AS g
        UNION ALL
        SELECT gen_random_uuid(), md5('perf-event-' || g)::uuid,
               ({rules})[(g / 10) % {len(RULES)} + 1], ({severities})[(g / 10) % {len(RULES)} + 1]::severity
        FROM generate_series(0, :events - 1, 10) AS g
        """,
        events=events,
    )
    run(
        'device counters',
        """
        UPDATE devices d SET event_count = s.cnt, last_seen = s.last
        FROM (SELECT device_id, count(*) AS cnt, max(ts) AS last FROM paste_events GROUP BY device_id) s
        WHERE s.device_id = d.id
        """,
    )
    run('setup state', 'INSERT INTO setup_state (id, completed, completed_at) VALUES (1, true, now())')
    with engine.connect() as conn:
        conn.execution_options(isolation_level='AUTOCOMMIT').execute(text('VACUUM ANALYZE'))
        counts = {
            t: conn.execute(text(f'SELECT count(*) FROM {t}')).scalar_one()
            for t in ('devices', 'paste_events', 'event_findings')
        }
    return {'counts': counts, 'seconds': dict(steps)}


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('database_url', help='e.g. postgresql:///pastegate_test (name must end in _test)')
    p.add_argument('--events', type=int, default=1_000_000)
    p.add_argument('--devices', type=int, default=2_000)
    p.add_argument('--drop', action='store_true', help='drop everything and leave the database empty')
    args = p.parse_args()
    setup_env(args.database_url)

    from alembic import command
    from app.core import migrations
    from app.core.database import engine
    from tests.dbschema import drop_schema  # same drop logic as the test suite (BACKEND is on sys.path)

    if args.drop:
        drop_schema()
        print('database emptied', file=sys.stderr)
        return
    command.upgrade(migrations.alembic_config(), 'head')
    result = seed(engine, args.events, args.devices)
    print(result)


if __name__ == '__main__':
    main()
