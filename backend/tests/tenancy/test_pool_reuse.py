# The organisation of one request never reaches the next one on the same
# pooled connection: requests for A and B through the app on an engine with a
# single connection, also after a request that failed half-way.

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, func, select, text
from sqlalchemy.orm import sessionmaker

from app.api import config as config_api
from app.core import tenancy
from app.core.config import get_settings
from app.core.database import get_db
from app.main import app
from app.models.models import Device, DomainRule
from tests.dbschema import owner_engine


@pytest.fixture
def one_connection():
    """App requests use one physical connection (pool size 1); yields the set of
    backend pids that served them and a session factory on the same pool."""
    one = create_engine(get_settings().database_url, pool_size=1, max_overflow=0)
    maker = sessionmaker(bind=one, autoflush=False)
    tenancy.install(maker)
    pids: set[int] = set()

    @event.listens_for(one, 'checkout')
    def _pid(dbapi_conn, record, proxy):
        cur = dbapi_conn.cursor()
        cur.execute('SELECT pg_backend_pid()')
        pids.add(cur.fetchone()[0])
        cur.close()

    def _get_db():
        db = maker()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _get_db
    try:
        yield pids, maker
    finally:
        app.dependency_overrides.pop(get_db, None)
        one.dispose()


def _hosts(client, token) -> list[str]:
    r = client.get('/api/v1/data/events', headers={'Authorization': f'Bearer {token}'})
    assert r.status_code == 200, r.text
    return [e['host'] for e in r.json()['items']]


def _patterns(client, key) -> list[str]:
    r = client.get('/api/v1/config', headers={'X-API-Key': key})
    assert r.status_code == 200, r.text
    return [d['pattern'] for d in r.json()['domain_rules']]


def _sees_nothing(maker) -> None:
    """A session without organisation on the same connection: no tenant row, and
    no app.org_id left over."""
    strict = tenancy.STRICT
    tenancy.STRICT = False  # log instead of raise: the query must run to show RLS
    try:
        with maker() as db:
            assert db.connection().execute(text("SELECT current_setting('app.org_id', true)")).scalar() in (None, '')
            assert db.scalar(select(func.count()).select_from(Device)) == 0
            assert db.scalar(select(func.count()).select_from(DomainRule)) == 0
            # Raw, without the app filter: RLS alone
            assert db.connection().execute(text('SELECT count(*) FROM devices')).scalar() == 0
    finally:
        tenancy.STRICT = strict


def test_a_then_b_then_no_context(orgs, one_connection):
    pids, maker = one_connection
    with TestClient(app) as client:
        assert _hosts(client, orgs.a.token) == ['a-leak-host.example']
        assert _hosts(client, orgs.b.token) == ['b-leak-host.example']
        assert _patterns(client, orgs.b.api_key) == ['b-leak-domain.example']
        assert _patterns(client, orgs.a.api_key) == ['a-leak-domain.example']
    _sees_nothing(maker)
    assert len(pids) == 1


def test_after_a_failed_request(orgs, one_connection, monkeypatch):
    pids, maker = one_connection

    def broken(db):
        raise RuntimeError('fails after the organisation was set')

    with TestClient(app, raise_server_exceptions=False) as client:
        with monkeypatch.context() as m:
            m.setattr(config_api, 'get_default_lang', broken)
            r = client.get('/api/v1/config', headers={'X-API-Key': orgs.b.api_key})
            assert r.status_code == 500
        assert _hosts(client, orgs.a.token) == ['a-leak-host.example']
        assert _patterns(client, orgs.a.api_key) == ['a-leak-domain.example']
    _sees_nothing(maker)
    assert len(pids) == 1


# ── app.user_id (the account that proved who it is) ───────────────

SHARED_UPDATE = text('UPDATE users SET totp_failed_attempts = totp_failed_attempts + 1 WHERE id = :u')
CURRENT_USER = text("SELECT current_setting('app.user_id', true)")


def _viewer_id():
    with owner_engine.connect() as conn:
        return conn.execute(text("SELECT id FROM users WHERE username = 'a-viewer'")).scalar_one()


def _pid(db) -> int:
    return db.connection().execute(text('SELECT pg_backend_pid()')).scalar()


def test_user_does_not_survive_on_the_pooled_connection(orgs, one_connection):
    """a-viewer belongs to A and B. Its user context, committed and returned to
    the pool, is gone for the next session on the same connection: the shared
    users row cannot be changed there."""
    _, maker = one_connection
    viewer = _viewer_id()
    with maker() as db:
        tenancy.set_session_org(db, orgs.b.org)
        tenancy.set_session_user(db, viewer)
        first = _pid(db)
        assert db.connection().execute(SHARED_UPDATE, {'u': viewer}).rowcount == 1
        db.commit()
    with maker() as db:
        tenancy.set_session_org(db, orgs.b.org)
        assert _pid(db) == first
        assert db.connection().execute(CURRENT_USER).scalar() in (None, '')
        assert db.connection().execute(SHARED_UPDATE, {'u': viewer}).rowcount == 0
        db.commit()


def test_user_is_reapplied_from_the_session_only(orgs, one_connection):
    """Across commits the user context comes back from session.info of that
    session, not from the connection; a fresh session has none."""
    _, maker = one_connection
    viewer = _viewer_id()
    with maker() as db:
        tenancy.set_session_org(db, orgs.b.org)
        tenancy.set_session_user(db, viewer)
        first = _pid(db)
        db.commit()
        # New transaction: applied again from session.info
        assert db.connection().execute(CURRENT_USER).scalar() == str(viewer)
        assert db.connection().execute(SHARED_UPDATE, {'u': viewer}).rowcount == 1
        db.commit()
        # Without it in session.info, the next transaction has no user
        del db.info[tenancy.USER_KEY]
        assert db.connection().execute(CURRENT_USER).scalar() in (None, '')
        assert db.connection().execute(SHARED_UPDATE, {'u': viewer}).rowcount == 0
        db.rollback()
    with maker() as db:
        assert _pid(db) == first
        assert db.connection().execute(CURRENT_USER).scalar() in (None, '')
