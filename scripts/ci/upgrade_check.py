#!/usr/bin/env python3
"""Upgrade test for an installed Pastegate server: seed test data, then verify it.

    upgrade_check.py seed   --base https://localhost --state state.json [--token-file F]
    upgrade_check.py verify --base https://localhost --state state.json --expect-version V

`seed` runs the setup wizard with the setup token (admin with TOTP, first API key),
adds an itsec user, a custom rule, a domain rule and a personal token, ingests events
in the old format (no event_id) for two devices with an identity, and stores what it
sees in the state file. `verify` runs after `install.sh --update` and checks that the
data, the logins, TOTP, the tokens and the old API key still work, that the new
duplicate protection works and that the setup stays locked.

Standard library only: it runs on a fresh host. Throwaway test servers only – it
creates users and keys. For a self-signed test certificate pass it with --cafile
(install.sh writes it to /etc/pastegate/tls/fullchain.pem); TLS is always verified.
"""

import argparse
import base64
import hashlib
import hmac
import json
import ssl
import struct
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone

ADMIN = ('ci-admin', 'ci-admin@example.com', 'ci-admin-password-1')
ITSEC = ('ci-itsec', 'ci-itsec@example.com', 'ci-itsec-password-1')
IDENTITIES = ['alice@example.com', 'bob@example.com']
CTX = ssl.create_default_context()


class Fail(Exception):
    pass


SECRET_KEYS = {'access_token', 'key', 'token', 'secret', 'totp_code', 'password', 'qr_uri', 'qr_image'}


def redact(value):
    """Copy of a response or request body without secrets, for log output."""
    if isinstance(value, dict):
        return {k: '***' if k in SECRET_KEYS else redact(v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v) for v in value]
    if isinstance(value, str) and value.startswith(('pg_', 'pgr_', 'eyJ')):
        return '***'  # API key, personal token, JWT
    return value


def call(base, method, path, body=None, token=None, api_key=None, expect=(200, 201, 202, 204)):
    """JSON request. body may be a function: it is called for every attempt, so a
    TOTP code is computed when the request is sent, not before a retry wait."""
    headers = {'Content-Type': 'application/json'}
    if token:
        headers['Authorization'] = f'Bearer {token}'
    if api_key:
        headers['X-API-Key'] = api_key
    for attempt in range(8):  # nginx limits logins per minute: wait and retry
        payload = body() if callable(body) else body
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, context=CTX, timeout=30) as r:
                status, raw = r.status, r.read()
        except urllib.error.HTTPError as e:
            status, raw = e.code, e.read()
        if status not in (429, 503) or attempt == 7:
            break
        time.sleep(10)
    if expect and status not in expect:
        try:
            shown = redact(json.loads(raw))
        except ValueError:
            shown = raw[:300]
        raise Fail(f'{method} {path}: HTTP {status} {shown!r}')
    try:
        return status, json.loads(raw) if raw else None
    except ValueError:
        return status, raw.decode(errors='replace')


def totp(secret, at=None):
    """RFC 6238 code (SHA-1, 30 s, 6 digits), as pyotp computes it."""
    key = base64.b32decode(secret.upper() + '=' * (-len(secret) % 8))
    counter = int((at or time.time()) // 30)
    digest = hmac.new(key, struct.pack('>Q', counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    return f'{(struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}'


def login(base, user, password, secret=None, expect=(200,)):
    def body():
        b = {'username': user, 'password': password}
        if secret:
            b['totp_code'] = totp(secret)
        return b

    return call(base, 'POST', '/api/v1/auth/login', body, expect=expect)


def old_events(n, host='chat.example.com'):
    # timezone.utc, not datetime.UTC: the script also runs on Python 3.10 hosts
    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)  # noqa: UP017
    return [
        {
            'ts': now.isoformat(),
            'url_hash': hashlib.sha256(f'https://{host}/{i}'.encode()).hexdigest(),
            'host': host,
            'action': ['blocked', 'allowed'][i % 2],
            'findings': [{'rule_id': 'aws_access_key', 'severity': 'critical'}],
        }
        for i in range(n)
    ]


def snapshot(base, admin_token, pgr):
    _, stats = call(base, 'GET', '/api/v1/admin/stats', token=admin_token)
    _, devices = call(base, 'GET', '/api/v1/admin/devices', token=admin_token)
    _, data_stats = call(base, 'GET', '/api/v1/data/stats', token=pgr)
    _, rules = call(base, 'GET', '/api/v1/admin/custom-rules', token=admin_token)
    _, domains = call(base, 'GET', '/api/v1/admin/domain-rules', token=admin_token)
    return {
        'total_events': stats['total_events'],
        'devices': sorted([d['device_hash'], d['event_count'], d['has_identity']] for d in devices),
        'top_rules': stats['top_rules'],
        'data_stats_total': data_stats['total_events'],
        'custom_rules': sorted(r['name'] for r in rules),
        'domain_rules': sorted([r['pattern'], r['mode']] for r in domains),
    }


def seed(args):
    base = args.base
    if not args.token:
        with open(args.token_file) as f:
            args.token = f.read().strip()
    token = args.token
    call(base, 'POST', '/api/v1/setup/verify-token', {'token': token})
    call(
        base,
        'POST',
        '/api/v1/setup/create-admin',
        {'token': token, 'username': ADMIN[0], 'email': ADMIN[1], 'password': ADMIN[2]},
    )
    _, t = call(base, 'POST', '/api/v1/setup/init-totp', {'token': token})
    secret = t['secret']
    call(
        base,
        'POST',
        '/api/v1/setup/confirm-totp',
        lambda: {'token': token, 'totp_code': totp(secret)},
    )
    _, k = call(base, 'POST', '/api/v1/setup/init-apikey', {'token': token, 'name': 'ci'})
    api_key = k['key']
    call(base, 'POST', '/api/v1/setup/settings', {'token': token, 'default_lang': 'en'})
    call(base, 'POST', '/api/v1/setup/complete', {'token': token})

    _, r = login(base, ADMIN[0], ADMIN[2], secret)
    admin = r['access_token']
    call(
        base,
        'POST',
        '/api/v1/admin/users',
        {
            'username': ITSEC[0],
            'email': ITSEC[1],
            'password': ITSEC[2],
            'role': 'itsec',
        },
        token=admin,
    )
    call(
        base,
        'POST',
        '/api/v1/admin/custom-rules',
        {
            'name': 'Customer number',
            'severity': 'high',
            'kind': 'prefix',
            'config': {
                'prefix': 'KD-',
                'charset': 'digits',
                'min_length': 6,
                'max_length': 6,
            },
        },
        token=admin,
    )
    call(
        base,
        'POST',
        '/api/v1/admin/domain-rules',
        {'pattern': '*.chatgpt.com', 'mode': 'hard_block'},
        token=admin,
    )
    _, p = call(base, 'POST', '/api/v1/tokens', {'name': 'ci'}, token=admin)
    pgr = p['token']

    devices = [str(uuid.uuid4()) for _ in IDENTITIES]
    for device, identity in zip(devices, IDENTITIES, strict=True):
        call(
            base,
            'POST',
            '/api/v1/events/batch',
            {'device_id': device, 'identity': identity, 'events': old_events(3)},
            api_key=api_key,
        )

    state = {
        'totp_secret': secret,
        'setup_token': token,
        'api_key': api_key,
        'pgr': pgr,
        'devices': devices,
        'before': snapshot(base, admin, pgr),
    }
    with open(args.state, 'w') as f:
        json.dump(state, f, indent=2)
    print(f'seed ok: {state["before"]["total_events"]} events, {len(devices)} devices')


def verify(args):
    base = args.base
    with open(args.state) as f:
        state = json.load(f)
    checks = []

    def check(name, ok, detail=''):
        checks.append((name, bool(ok)))
        print(f'{"ok  " if ok else "FAIL"} {name}' + ('' if ok else f'  {redact(detail)!r}'))

    _, health = call(base, 'GET', '/api/v1/healthz')
    check(
        'healthz reports the new version',
        health.get('version') == args.expect_version,
        health,
    )

    _, r = login(base, ADMIN[0], ADMIN[2])
    check(
        'admin login still asks for TOTP',
        r.get('totp_required') is True and not r.get('access_token'),
        r,
    )
    _, r = login(base, ADMIN[0], ADMIN[2], state['totp_secret'])
    admin = r['access_token']
    check('admin login with TOTP works', bool(admin))
    _, r = login(base, ITSEC[0], ITSEC[2])
    itsec = r['access_token']
    check('itsec login works', bool(itsec))

    after = snapshot(base, admin, state['pgr'])
    for key in (
        'total_events',
        'devices',
        'top_rules',
        'data_stats_total',
        'custom_rules',
        'domain_rules',
    ):
        check(
            f'unchanged after the update: {key}',
            after[key] == state['before'][key],
            f'before={state["before"][key]!r} after={after[key]!r}',
        )

    for role, tok in (('admin', admin), ('itsec', itsec)):
        _, dev_list = call(base, 'GET', '/api/v1/admin/devices', token=tok)
        _, ev_list = call(base, 'GET', '/api/v1/admin/events?limit=200', token=tok)
        listed = json.dumps([dev_list, ev_list])
        check(
            f'device and event lists never contain an identity ({role})',
            not any(i in listed for i in IDENTITIES),
        )

    def identity_views():
        _, audit = call(base, 'GET', '/api/v1/admin/audit-log', token=itsec)
        return sum(a['action'] == 'identity_viewed' for a in audit)

    views_before = identity_views()
    _, devices = call(base, 'GET', '/api/v1/admin/devices', token=itsec)
    found = []
    for d in devices:
        _, ident = call(base, 'POST', f'/api/v1/admin/devices/{d["id"]}/identity', token=itsec)
        found.append(ident['identity'])
    check('identities still decrypt (itsec)', sorted(found) == sorted(IDENTITIES), found)
    views = identity_views() - views_before
    check('every identity lookup is audited', views == len(devices), f'{views} entries for {len(devices)} lookups')

    # 403 (locked), not 401 (wrong token): with the real token of the wizard if known
    setup_token = state.get('setup_token') or 'x' * 32
    status, _ = call(base, 'POST', '/api/v1/setup/verify-token', {'token': setup_token}, expect=None)
    check('setup stays locked, also with the setup token', status == 403, status)

    _, stats = call(base, 'GET', '/api/v1/admin/stats', token=admin)
    total = stats['total_events']
    device = state['devices'][0]
    call(
        base,
        'POST',
        '/api/v1/events/batch',
        {'device_id': device, 'events': old_events(1)},
        api_key=state['api_key'],
    )
    event = {**old_events(1)[0], 'event_id': str(uuid.uuid4())}
    for _ in range(2):
        call(
            base,
            'POST',
            '/api/v1/events/batch',
            {'device_id': device, 'events': [event]},
            api_key=state['api_key'],
        )
    _, stats = call(base, 'GET', '/api/v1/admin/stats', token=admin)
    check(
        'old API key and old event format accepted, a retried event counts once',
        stats['total_events'] == total + 2,
        f'expected {total + 2}, got {stats["total_events"]}',
    )
    state['before'] = snapshot(base, admin, state['pgr'])  # baseline for a second run
    with open(args.state, 'w') as f:
        json.dump(state, f, indent=2)

    failed = [n for n, ok in checks if not ok]
    print(f'\n{len(checks) - len(failed)} passed, {len(failed)} failed')
    return 1 if failed else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('command', choices=['seed', 'verify'])
    ap.add_argument('--base', default='https://localhost')
    ap.add_argument('--state', required=True)
    ap.add_argument('--token')
    ap.add_argument('--token-file', default='/var/lib/pastegate/SETUP_TOKEN')
    ap.add_argument('--expect-version')
    ap.add_argument('--cafile', help='CA or self-signed certificate to trust')
    args = ap.parse_args()
    if not args.base.startswith('https://'):
        ap.error('--base must be an https:// URL (TLS is always verified)')
    if args.cafile:
        CTX.load_verify_locations(cafile=args.cafile)
    try:
        if args.command == 'seed':
            seed(args)
            return 0
        if not args.expect_version:
            ap.error('verify needs --expect-version')
        return verify(args)
    except Fail as e:
        print(f'FAIL {e}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
