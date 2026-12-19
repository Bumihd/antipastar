# Test setup: real PostgreSQL database (ON CONFLICT, UUID, enums), with two
# logins as in production:
#
#   TEST_DATABASE_URL=postgresql://owner@localhost/pastegate_test \
#   TEST_APP_DATABASE_URL=postgresql://app@localhost/pastegate_test python -m pytest
#
# TEST_DATABASE_URL is the owner (migrations, schema setup, cleanup);
# TEST_APP_DATABASE_URL is the application login (not the owner, no
# superuser, NOBYPASSRLS), used by the app as DATABASE_URL. Both must point to
# the same database. The database is wiped for every test – hence only
# databases with the suffix "_test".

import os
import uuid

import pytest

TEST_DB = os.environ.get('TEST_DATABASE_URL', '')
TEST_APP_DB = os.environ.get('TEST_APP_DATABASE_URL', '')
if not TEST_DB:
    pytest.exit('TEST_DATABASE_URL is not set.', returncode=2)
if not TEST_APP_DB:
    pytest.exit(
        'TEST_APP_DATABASE_URL is not set: the tests need a second login for the app '
        '(not the owner, NOSUPERUSER, NOBYPASSRLS) on the same database as TEST_DATABASE_URL.',
        returncode=2,
    )
for _url in (TEST_DB, TEST_APP_DB):
    if not _url.rsplit('/', 1)[-1].split('?', 1)[0].endswith('_test'):
        pytest.exit(
            'TEST_DATABASE_URL and TEST_APP_DATABASE_URL must point to a database with the suffix "_test".',
            returncode=2,
        )

os.environ['MIGRATION_DATABASE_URL'] = TEST_DB
os.environ['DATABASE_URL'] = TEST_APP_DB
os.environ.pop('APP_DB_ROLE', None)
os.environ['SECRET_KEY'] = 'test-secret-' + 'a' * 52
os.environ['HMAC_SALT'] = 'test-salt-' + 'b' * 54
os.environ['INTEGRATIONS_KEY'] = 'c' * 64
os.environ['INTEGRATIONS_KEY_PREVIOUS'] = ''
os.environ['DATA_KEK'] = 'e' * 64
# Tests drive the worker themselves (Worker.run_once)
os.environ['SIEM_WORKER_ENABLED'] = 'false'
os.environ['DEBUG'] = 'false'
os.environ['SETUP_TOKEN_PATH'] = ''
# Loaded machines (shared CI runners) exceed the production default of 100 ms
os.environ['CUSTOM_REGEX_BUDGET_MS'] = '500'

from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import text  # noqa: E402

from app.api import setup as setup_api  # noqa: E402
from app.core import keys, tenancy  # noqa: E402
from app.core.database import Base, SessionLocal  # noqa: E402
from app.core.security import generate_api_key, hash_api_key, hash_password  # noqa: E402
from app.main import app  # noqa: E402
from app.models.models import ApiKey, OrgMember, OrgSettings, RoleAssignment, User, UserRole  # noqa: E402
from tests.dbschema import drop_schema, owner_engine, upgrade_head  # noqa: E402

# A tenant query without organisation context raises in tests (as with DEBUG)
tenancy.STRICT = True


def _app_login_can_create_in_public() -> bool:
    from app.core.database import engine

    with engine.connect() as conn:
        return bool(conn.execute(text("SELECT has_schema_privilege(current_user, 'public', 'CREATE')")).scalar())


# Until the test database has `REVOKE CREATE ON SCHEMA public FROM PUBLIC`, the
# database check would refuse every app start: tolerate it for the suite (the
# check still reports it, see tests/tenancy/test_catalog.py).
SCHEMA_CREATE_GRANTED = _app_login_can_create_in_public()
if SCHEMA_CREATE_GRANTED:
    from app.core import dbcheck

    dbcheck.IGNORE_SCHEMA_CREATE = True

PASSWORD = 'correct-horse-battery'

# Kept by the per-test cleanup (only rows of other organisations are deleted)
_KEPT_TABLES = ('organizations', 'org_settings')


@pytest.fixture(scope='session', autouse=True)
def _schema():
    # Schema from the migrations, as on a real install; the database is left empty
    _refuse_objects_of_the_app_login()
    drop_schema()
    upgrade_head()
    yield
    drop_schema()


def _refuse_objects_of_the_app_login() -> None:
    """Objects created by the app login (e.g. create_all() bound to the app engine)
    survive drop_schema() and break the migrations: stop with a clear message."""
    with owner_engine.connect() as conn:
        owned = conn.execute(
            text(
                "SELECT count(*) FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace "
                'AND c.relowner <> (SELECT oid FROM pg_roles WHERE rolname = current_user)'
            )
        ).scalar()
    if owned:
        pytest.exit(
            f'{owned} object(s) in schema public belong to another role than the owner of '
            'TEST_DATABASE_URL (created by the app login?). Drop them as that role first.',
            returncode=2,
        )


@pytest.fixture(autouse=True)
def _setup_token_guard(tmp_path, monkeypatch):
    """Never read or delete the setup token of a real install. A fixture of its
    own, so a module that overrides _clean_db cannot lose it."""
    monkeypatch.setattr(setup_api, '_TOKEN_CANDIDATES', [str(tmp_path / 'SETUP_TOKEN')])
    yield


@pytest.fixture(autouse=True)
def _clean_db():
    # Model tables only: alembic_version stays, and so does the default
    # organisation from the migration (with its settings row). Its data key
    # is created again as `app.cli migrate` does (from HMAC_SALT).
    tables = ', '.join(t.name for t in reversed(Base.metadata.sorted_tables) if t.name not in _KEPT_TABLES)
    with owner_engine.begin() as conn:
        conn.execute(text(f'TRUNCATE {tables} CASCADE'))
        conn.execute(
            text('DELETE FROM org_settings WHERE org_id NOT IN (SELECT id FROM organizations WHERE is_default)')
        )
        conn.execute(text('DELETE FROM organizations WHERE NOT is_default'))
        # The default organisation's settings (SSO etc.) back to their defaults
        columns = [c.name for c in OrgSettings.__table__.columns if c.name != 'org_id']
        conn.execute(text(f'UPDATE org_settings SET {", ".join(f"{c} = DEFAULT" for c in columns)}'))
        keys.ensure_org_keys(conn)
    yield


@pytest.fixture(autouse=True)
def _fixed_rate_limit_window(monkeypatch):
    """Rate limits count per fixed window. A test that sends a burst across a window
    boundary would start counting from zero again: pin the window per test."""
    from app.core import ratelimit

    pinned = {}
    real = ratelimit._window_start
    monkeypatch.setattr(
        ratelimit, '_window_start', lambda window_seconds: pinned.setdefault(window_seconds, real(window_seconds))
    )
    yield


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture
def db():
    """App session (application login) bound to the default organisation."""
    with SessionLocal() as s:
        tenancy.set_session_org(s, default_org())
        yield s


def default_org() -> uuid.UUID:
    with SessionLocal() as s:
        return tenancy.default_org_id(s)


def org_session(org: uuid.UUID):
    """App session bound to `org` (use as a context manager)."""
    s = SessionLocal()
    tenancy.set_session_org(s, org)
    return s


def add_user(org: uuid.UUID, role: UserRole | None = UserRole.admin, username: str | None = None, **kw) -> User:
    """A member of `org` with an org-wide assignment of `role` (viewer, None:
    no assignment), as the dashboard creates it."""
    name = username or f'{(role or UserRole.viewer).value}-{uuid.uuid4().hex[:6]}'
    with org_session(org) as s:
        user = User(username=name, email=f'{name}@example.com', password_hash=hash_password(PASSWORD), **kw)
        s.add(user)
        s.flush()
        s.add(OrgMember(user_id=user.id))
        s.flush()
        if role is not None and role != UserRole.viewer:
            s.add(RoleAssignment(user_id=user.id, role=role, scope_type='org'))
        s.commit()
        s.refresh(user)
        s.expunge(user)
    return user


@pytest.fixture
def make_user(db):
    """A user of the default organisation (see add_user); org= another organisation."""

    def _make(role: UserRole = UserRole.admin, username: str | None = None, org: uuid.UUID | None = None, **kw):
        user = add_user(org or default_org(), role, username, **kw)
        return db.merge(user, load=False) if org is None else user

    return _make


@pytest.fixture
def login(client):
    def _login(username: str, password: str = PASSWORD, **extra) -> dict:
        r = client.post('/api/v1/auth/login', json={'username': username, 'password': password, **extra})
        assert r.status_code == 200, r.text
        return {'Authorization': f'Bearer {r.json()["access_token"]}'}

    return _login


@pytest.fixture
def api_key(db, make_user):
    admin = make_user(UserRole.admin)
    raw = generate_api_key()
    key = ApiKey(user_id=admin.id, name='Test', key_hash=hash_api_key(raw))
    db.add(key)
    db.commit()
    return raw, key
