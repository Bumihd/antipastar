# Cross-tenant suite: organisation A (default) must never see or change
# anything of organisation B, through any route or background job.
#
# The suite runs three times (module-scoped parameter `layers`):
#   both             app filter and row-level security
#   app_filter_only  RLS disabled on every RLS table by the owner
#   rls_only         app filter switched off (tenancy.APP_FILTER)
# so each layer is shown to isolate on its own. test_probe_* turns both off
# and shows that every single check then fails, i.e. each one can see a leak.
#
# Both switches are restored in a finally block; tests/tenancy/conftest.py
# re-enables RLS at the end of the session whatever happened, and
# test_zz_guard.py checks it right after this module.

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.routing import APIRoute, iter_route_contexts
from sqlalchemy import text

from app import main
from app.core import retention, tenancy
from app.main import app
from app.siem import worker as w
from tests.conftest import org_session
from tests.dbschema import owner_engine
from tests.tenancy.conftest import owner_count, set_rls

# ── Route classification ──────────────────────────────────────────
# tenant: reads or writes data of the caller's organisation (also its
#         members: users are readable for members only)
# global: deployment-wide data (app settings, own session, own organisations)
# public: no authentication
# setup:  setup wizard (token-gated, writes in the default organisation)

TENANT = {
    ('GET', '/api/v1/config'),
    ('GET', '/api/v1/health'),
    ('POST', '/api/v1/events/batch'),
    ('POST', '/api/v1/auth/change-password'),
    ('GET', '/api/v1/admin/domain-rules'),
    ('POST', '/api/v1/admin/domain-rules'),
    ('DELETE', '/api/v1/admin/domain-rules/{rule_id}'),
    ('GET', '/api/v1/admin/stats'),
    ('GET', '/api/v1/admin/events'),
    ('GET', '/api/v1/admin/devices'),
    ('POST', '/api/v1/admin/devices/{device_id}/identity'),
    ('GET', '/api/v1/admin/api-keys'),
    ('POST', '/api/v1/admin/api-keys'),
    ('DELETE', '/api/v1/admin/api-keys/{key_id}'),
    ('GET', '/api/v1/admin/audit-log'),
    ('POST', '/api/v1/admin/build-extension'),
    ('PUT', '/api/v1/admin/settings'),
    ('GET', '/api/v1/admin/viewer/events'),
    ('GET', '/api/v1/admin/viewer-assignments'),
    ('POST', '/api/v1/admin/viewer-assignments'),
    ('DELETE', '/api/v1/admin/viewer-assignments/{assignment_id}'),
    ('GET', '/api/v1/tokens'),
    ('POST', '/api/v1/tokens'),
    ('DELETE', '/api/v1/tokens/{token_id}'),
    ('GET', '/api/v1/data/stats'),
    ('GET', '/api/v1/data/events'),
    ('GET', '/api/v1/admin/custom-rules'),
    ('POST', '/api/v1/admin/custom-rules/preview'),
    ('POST', '/api/v1/admin/custom-rules'),
    ('PUT', '/api/v1/admin/custom-rules/{rule_id}'),
    ('DELETE', '/api/v1/admin/custom-rules/{rule_id}'),
    ('GET', '/api/v1/admin/siem/kinds'),
    ('GET', '/api/v1/admin/siem/integrations'),
    ('POST', '/api/v1/admin/siem/integrations'),
    ('PUT', '/api/v1/admin/siem/integrations/{integration_id}'),
    ('DELETE', '/api/v1/admin/siem/integrations/{integration_id}'),
    ('POST', '/api/v1/admin/siem/integrations/{integration_id}/test'),
    ('GET', '/api/v1/auth/me'),
    ('GET', '/api/v1/admin/users'),
    ('POST', '/api/v1/admin/users'),
    ('PUT', '/api/v1/admin/users/{user_id}/role'),
    ('POST', '/api/v1/admin/users/{user_id}/deactivate'),
    ('GET', '/api/v1/admin/viewer-assignments/viewers'),
    ('GET', '/api/v1/admin/role-assignments'),
    ('POST', '/api/v1/admin/role-assignments'),
    ('PATCH', '/api/v1/admin/role-assignments/{assignment_id}'),
    ('DELETE', '/api/v1/admin/role-assignments/{assignment_id}'),
    ('GET', '/api/v1/admin/sso'),
    ('PUT', '/api/v1/admin/sso'),
}
GLOBAL = {
    ('POST', '/api/v1/auth/logout'),
    ('POST', '/api/v1/auth/totp/setup'),
    ('POST', '/api/v1/auth/totp/confirm'),
    ('GET', '/api/v1/admin/settings'),
    ('GET', '/api/v1/auth/orgs'),
    ('POST', '/api/v1/auth/switch-org'),
}
PUBLIC = {
    ('POST', '/api/v1/auth/login'),
    ('POST', '/api/v1/auth/select-org'),
    ('GET', '/api/v1/auth/azure/login'),
    ('GET', '/api/v1/auth/azure/callback'),
    ('POST', '/api/v1/auth/ldap/login'),
    ('GET', '/api/v1/meta'),
    ('GET', '/api/v1/ping'),
    ('GET', '/api/v1/healthz'),
    ('GET', '/{full_path:path}'),
}
SETUP = {
    ('GET', '/api/v1/setup/status'),
    ('POST', '/api/v1/setup/verify-token'),
    ('POST', '/api/v1/setup/create-admin'),
    ('POST', '/api/v1/setup/init-totp'),
    ('POST', '/api/v1/setup/confirm-totp'),
    ('POST', '/api/v1/setup/init-apikey'),
    ('POST', '/api/v1/setup/settings'),
    ('POST', '/api/v1/setup/complete'),
}

# Authentication of the GET tenant routes (default: A's admin and itsec user)
_API_KEY_ROUTES = {'/api/v1/config', '/api/v1/health'}
_TOKEN_ROUTES = {'/api/v1/data/stats', '/api/v1/data/events'}


def app_routes() -> set[tuple[str, str]]:
    return {
        (method, ctx.path)
        for ctx in iter_route_contexts(app.routes)
        if isinstance(ctx.route, APIRoute)
        for method in ctx.methods
    }


def test_every_route_is_classified():
    routes = app_routes()
    classified = TENANT | GLOBAL | PUBLIC | SETUP
    assert len(classified) == len(TENANT) + len(GLOBAL) + len(PUBLIC) + len(SETUP), 'route in two classes'
    assert routes - classified == set(), 'unclassified route: decide tenant, global, public or setup'
    assert classified - routes == set(), 'classified route does not exist any more'


# ── Modes ─────────────────────────────────────────────────────────


@pytest.fixture(scope='module', params=['both', 'app_filter_only', 'rls_only'])
def layers(request):
    mode = request.param
    check_database = main.check_database
    try:
        if mode == 'app_filter_only':
            set_rls(False)
            # The app refuses to start without RLS; this mode tests the app filter alone
            main.check_database = lambda log: None
        if mode == 'rls_only':
            tenancy.APP_FILTER = False
        yield mode
    finally:
        tenancy.APP_FILTER = True
        main.check_database = check_database
        if mode == 'app_filter_only':
            set_rls(True)


# ── Checks (also used by the probe below) ─────────────────────────


def _leaks(body: str, markers: set[str]) -> list[str]:
    return sorted(m for m in markers if m in body)


def _get_headers(path: str, orgs) -> list[dict]:
    if path in _API_KEY_ROUTES:
        return [{'X-API-Key': orgs.a.api_key}]
    users = [orgs.admin, orgs.itsec]
    if path in _TOKEN_ROUTES:
        return [*users, {'Authorization': f'Bearer {orgs.a.token}'}]
    return users


def check_get_routes(client, orgs) -> None:
    paths = sorted(path for method, path in TENANT if method == 'GET')
    leaks, answered = {}, set()
    for path in paths:
        for headers in _get_headers(path, orgs):
            r = client.get(path, headers=headers)
            if r.status_code == 200:
                answered.add(path)
            if found := _leaks(r.text, orgs.b.markers):
                leaks[path] = found
    # Answers and leaks together: a failing route must not hide a leak elsewhere
    unanswered = sorted(set(paths) - answered)
    assert (unanswered, leaks) == ([], {}), f'not answered: {unanswered}; leaks: {leaks}'


def _b_rows_changed(orgs) -> list[str]:
    b = orgs.b
    expected = [
        ('api_keys', 'is_active'),
        ('domain_rules', "is_active AND mode = 'hard_block'"),
        ('custom_rules', "name = 'b-leak-custom'"),
        ('siem_integrations', "name = 'b-leak-siem'"),
        ('siem_outbox', 'true'),
        ('role_assignments', "role = 'viewer' AND expires_at IS NULL"),
        ('role_assignments', "role = 'admin' AND expires_at IS NULL"),
        ('org_members', 'true', 2),
        ('access_tokens', 'is_active'),
        ('devices', 'true'),
        ('audit_log', 'true'),
    ]
    changed = [f'{t} ({w})' for t, w, *n in expected if owner_count(t, b.org, w) != (n[0] if n else 1)]
    with owner_engine.connect() as conn:
        if not conn.execute(text("SELECT is_active FROM users WHERE username = 'b-owner'")).scalar():
            changed.append('users (b-owner active)')
    return changed


def check_mutations(client, orgs) -> None:
    """Mutations with B's ids answer exactly as for an id that does not exist
    (404 where the route reports unknown ids, see the table) and change nothing
    of B. Every call is made and B's rows are compared before the assertion,
    so a leak shows up in both the answers and B's rows."""
    b = orgs.b.ids
    admin, itsec = orgs.admin, orgs.itsec
    rule_body = {'name': 'x', 'kind': 'keywords', 'config': {'words': ['x']}, 'severity': 'low'}
    calls = [
        # (method, path template, id key, json, headers, status for an unknown id)
        ('POST', '/api/v1/admin/devices/{}/identity', 'device', None, itsec, 404),
        ('DELETE', '/api/v1/admin/api-keys/{}', 'api_key', None, admin, 204),
        ('DELETE', '/api/v1/admin/domain-rules/{}', 'domain_rule', None, admin, 204),
        ('DELETE', '/api/v1/admin/viewer-assignments/{}', 'assignment', None, admin, 204),
        ('PUT', '/api/v1/admin/custom-rules/{}', 'custom_rule', rule_body, admin, 404),
        ('DELETE', '/api/v1/admin/custom-rules/{}', 'custom_rule', None, admin, 404),
        ('PUT', '/api/v1/admin/siem/integrations/{}', 'integration', {'name': 'x', 'kind': 'file'}, itsec, 404),
        ('POST', '/api/v1/admin/siem/integrations/{}/test', 'integration', None, itsec, 404),
        ('DELETE', '/api/v1/admin/siem/integrations/{}', 'integration', None, itsec, 404),
        ('DELETE', '/api/v1/tokens/{}', 'token', None, admin, 404),
        ('PUT', '/api/v1/admin/users/{}/role', 'owner', {'role': 'viewer'}, admin, 404),
        ('POST', '/api/v1/admin/users/{}/deactivate', 'owner', None, admin, 404),
        (
            'PATCH',
            '/api/v1/admin/role-assignments/{}',
            'assignment',
            {'expires_at': '2000-01-01T00:00:00Z'},
            admin,
            404,
        ),
        ('DELETE', '/api/v1/admin/role-assignments/{}', 'assignment', None, admin, 204),
        ('DELETE', '/api/v1/admin/role-assignments/{}', 'owner_admin', None, admin, 204),
    ]
    answers = []
    for method, template, key, body, headers, unknown in calls:
        missing = client.request(method, template.format(uuid.uuid4()), json=body, headers=headers)
        assert missing.status_code == unknown, (template, missing.status_code, missing.text)
        r = client.request(method, template.format(b[key]), json=body, headers=headers)
        if r.status_code != unknown or _leaks(r.text, orgs.b.markers):
            answers.append(f'status {r.status_code} for {method} {template}')

    # Body references to B's rows
    r = client.post('/api/v1/admin/build-extension', json={'key_id': str(b['api_key'])}, headers=admin)
    if r.status_code != 404:
        answers.append(f'status {r.status_code} for build-extension')
    viewer_id = client.get('/api/v1/admin/viewer-assignments/viewers', headers=admin).json()[0]['id']
    r = client.post(
        '/api/v1/admin/viewer-assignments', json={'user_id': viewer_id, 'device_id': str(b['device'])}, headers=admin
    )
    if r.status_code != 409:  # as for a device that does not exist
        answers.append(f'status {r.status_code} for a viewer assignment')
    # Role assignments for B's account or B's device: as unknown ones
    r = client.post(
        '/api/v1/admin/role-assignments',
        json={'user_id': str(b['owner']), 'role': 'itsec', 'scope_type': 'org'},
        headers=admin,
    )
    if r.status_code != 404:
        answers.append(f"status {r.status_code} for a role of B's user")
    r = client.post(
        '/api/v1/admin/role-assignments',
        json={'user_id': viewer_id, 'role': 'viewer', 'scope_type': 'device', 'scope_id': str(b['device'])},
        headers=admin,
    )
    if r.status_code != 422:
        answers.append(f"status {r.status_code} for a role on B's device")
    # Same pattern as B's domain rule: a new rule of A, B's stays as it was
    r = client.post(
        '/api/v1/admin/domain-rules', json={'pattern': 'b-leak-domain.example', 'mode': 'warn'}, headers=admin
    )
    if not (r.status_code == 201 and r.json().get('created')):
        answers.append(f"status {r.status_code} for a domain rule with B's pattern")
    changed = _b_rows_changed(orgs)
    assert (answers, changed) == ([], []), f'answers: {answers}; B rows changed: {changed}'


def check_b_api_key_ingests_into_b(client, orgs) -> None:
    a_events, b_events = owner_count('paste_events', orgs.a.org), owner_count('paste_events', orgs.b.org)
    body = {
        'device_id': 'b-ingest-device',
        'events': [
            {
                'ts': datetime.now(UTC).isoformat(),
                'url_hash': 'e' * 64,
                'host': 'b-ingest-host.example',
                'action': 'blocked',
                'findings': [{'rule_id': 'b_ingest_rule', 'severity': 'high'}],
            }
        ],
    }
    r = client.post('/api/v1/events/batch', json=body, headers={'X-API-Key': orgs.b.api_key})
    assert r.status_code == 202 and r.json()['accepted'] == 1, r.text
    assert owner_count('paste_events', orgs.a.org) == a_events
    assert owner_count('paste_events', orgs.b.org) == b_events + 1
    assert owner_count('paste_events', orgs.b.org, "host = 'b-ingest-host.example'") == 1
    assert owner_count('event_findings', orgs.b.org, "rule_id = 'b_ingest_rule'") == 1
    assert owner_count('devices', orgs.a.org) == 1
    # Queued for B's destination only
    assert owner_count('siem_outbox', orgs.a.org) == 1
    assert owner_count('siem_outbox', orgs.b.org) == 2

    config = client.get('/api/v1/config', headers={'X-API-Key': orgs.b.api_key})
    assert config.status_code == 200
    assert [d['pattern'] for d in config.json()['domain_rules']] == ['b-leak-domain.example']
    assert not _leaks(config.text, orgs.a.markers)


def check_b_token_reads_b(client, orgs) -> None:
    headers = {'Authorization': f'Bearer {orgs.b.token}'}
    events = client.get('/api/v1/data/events', headers=headers)
    stats = client.get('/api/v1/data/stats', headers=headers)
    statuses = [f'{r.url.path}: {r.status_code}' for r in (events, stats) if r.status_code != 200]
    leaks = [m for r in (events, stats) for m in _leaks(r.text, orgs.a.markers)]
    if events.status_code == 200:
        hosts = [e['host'] for e in events.json()['items']]
        if hosts != ['b-leak-host.example']:
            leaks.append(f'hosts {hosts}')
    if stats.status_code == 200 and stats.json()['total_events'] != 1:
        leaks.append(f'total_events {stats.json()["total_events"]}')
    assert (statuses, leaks) == ([], []), f'statuses: {statuses}; leaks: {leaks}'


def check_retention(orgs) -> None:
    """Retention of A deletes A's old events and never one of B's."""
    with owner_engine.begin() as conn:
        conn.execute(text("UPDATE paste_events SET ts = now() - interval '400 days'"))
    with org_session(orgs.a.org) as db:
        result = retention.cleanup_org(db, datetime.now(UTC))
        db.commit()
    assert result['events'] == 1
    assert owner_count('paste_events', orgs.a.org) == 0
    assert owner_count('paste_events', orgs.b.org) == 1
    assert owner_count('event_findings', orgs.b.org) == 1


class Recorder:
    sent: list[tuple[str, dict]] = []

    def __init__(self, integration):
        self.name = integration.name
        self.batch_size = 100

    def send(self, documents, deadline=None):
        Recorder.sent += [(self.name, d) for d in documents]

    def close(self):
        pass


def check_siem_worker(orgs, monkeypatch) -> None:
    """The worker for A sends A's queued documents to A's destination only."""
    Recorder.sent = []
    monkeypatch.setitem(w.TRANSPORTS, 'fake', Recorder)
    worker = w.Worker(clock=lambda: datetime.now(UTC) + timedelta(minutes=1))
    try:
        assert worker.run_org(orgs.a.org) == 1
    finally:
        worker.close()
    assert [(name, d['event']['id']) for name, d in Recorder.sent] == [('a-leak-siem', str(orgs.a.ids['event']))]
    assert owner_count('siem_outbox', orgs.b.org, "status = 'pending' AND attempts = 0") == 1
    assert owner_count('siem_integrations', orgs.b.org, 'last_success_at IS NULL') == 1


def check_retention_loop(orgs, monkeypatch) -> None:
    """The whole retention run: each organisation's pass deletes its own old events."""
    with owner_engine.begin() as conn:
        conn.execute(text("UPDATE paste_events SET ts = now() - interval '400 days'"))
    real, per_org = retention.cleanup_org, {}

    def recording(db, now):
        result = real(db, now)
        per_org[tenancy.session_org(db)] = result['events']
        return result

    monkeypatch.setattr(retention, 'cleanup_org', recording)
    assert retention.run_cleanup() is not None
    assert per_org == {orgs.a.org: 1, orgs.b.org: 1}
    assert owner_count('paste_events', orgs.a.org) == owner_count('paste_events', orgs.b.org) == 0


def check_worker_loop(orgs, monkeypatch) -> None:
    """A whole worker pass with due rows in both organisations: each pass over
    an organisation finds its own destination only, and each destination gets
    its own organisation's document."""
    Recorder.sent = []
    monkeypatch.setitem(w.TRANSPORTS, 'fake', Recorder)
    real, found = w.Worker._due_integrations, {}

    def recording(self, org):
        integrations = real(self, org)
        found[org] = [i.name for i in integrations]
        return integrations

    monkeypatch.setattr(w.Worker, '_due_integrations', recording)
    worker = w.Worker(clock=lambda: datetime.now(UTC) + timedelta(minutes=1))
    try:
        assert worker.run_once() == 2
    finally:
        worker.close()
    assert found == {orgs.a.org: ['a-leak-siem'], orgs.b.org: ['b-leak-siem']}
    assert sorted((name, d['event']['id']) for name, d in Recorder.sent) == [
        ('a-leak-siem', str(orgs.a.ids['event'])),
        ('b-leak-siem', str(orgs.b.ids['event'])),
    ]
    for org in (orgs.a.org, orgs.b.org):
        assert owner_count('siem_outbox', org, "status = 'pending'") == 0


# ── The suite, in every mode ──────────────────────────────────────


def test_get_routes_show_nothing_of_b(layers, client, orgs):
    check_get_routes(client, orgs)


def test_mutations_with_b_ids_change_nothing(layers, client, orgs):
    check_mutations(client, orgs)


def test_b_api_key_ingests_into_b_only(layers, client, orgs):
    check_b_api_key_ingests_into_b(client, orgs)


def test_b_personal_token_reads_only_b(layers, client, orgs):
    check_b_token_reads_b(client, orgs)


def test_retention_of_a_never_touches_b(layers, orgs):
    check_retention(orgs)


def test_siem_worker_of_a_never_sends_b(layers, orgs, monkeypatch):
    check_siem_worker(orgs, monkeypatch)


def test_retention_run_cleans_each_org_by_itself(layers, orgs, monkeypatch):
    check_retention_loop(orgs, monkeypatch)


def test_worker_run_delivers_each_org_to_its_own_destination(layers, orgs, monkeypatch):
    check_worker_loop(orgs, monkeypatch)


# ── Probe: every check sees a leak when both layers are off ───────

PROBES = {
    'get_routes': lambda client, orgs, mp: check_get_routes(client, orgs),
    'mutations': lambda client, orgs, mp: check_mutations(client, orgs),
    'b_api_key_ingest': lambda client, orgs, mp: check_b_api_key_ingests_into_b(client, orgs),
    'b_token_data': lambda client, orgs, mp: check_b_token_reads_b(client, orgs),
    'retention': lambda client, orgs, mp: check_retention(orgs),
    'siem_worker': lambda client, orgs, mp: check_siem_worker(orgs, mp),
    'retention_loop': lambda client, orgs, mp: check_retention_loop(orgs, mp),
    'worker_loop': lambda client, orgs, mp: check_worker_loop(orgs, mp),
}


@pytest.mark.parametrize('check', PROBES)
def test_probe_check_fails_without_both_layers(check, client, orgs, monkeypatch):
    """Each check on its own must fail with app filter and RLS both off,
    i.e. it can see a leak (the app has started before RLS goes off)."""
    try:
        set_rls(False)
        tenancy.APP_FILTER = False
        with pytest.raises(AssertionError) as failure:
            PROBES[check](client, orgs, monkeypatch)
    finally:
        tenancy.APP_FILTER = True
        set_rls(True)
    message = str(failure.value)
    # The failure must be the leak, not an error answer that stopped the check
    if check == 'mutations':
        # Both halves see the leak: the answers and B's rows
        assert "answers: ['status" in message and "B rows changed: ['" in message, message
    if check == 'get_routes':
        assert 'leaks: {' in message and 'leaks: {}' not in message, message
    if check == 'b_token_data':
        assert 'leaks: [' in message and 'leaks: []' not in message, message
