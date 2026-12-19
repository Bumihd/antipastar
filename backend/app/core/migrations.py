# app/core/migrations.py
# Alembic is the only source of the schema. The app no longer runs create_all()
# at startup; the schema is brought to head by `python -m app.cli migrate`
# (installer, before the app starts) or `alembic upgrade head`.
#
# After Alembic, migrate() gives every organisation without one its data key
# (app/core/keys.py); the application does not start without them.
#
# Migrations log in as the owner: MIGRATION_DATABASE_URL, or DATABASE_URL when
# it is not set (development with one login). The application's own engine
# (app.core.database) is never used here.
#
# Unstamped databases: container installations before 0.1.0-alpha.4 never ran
# Alembic – their schema came from create_all() of whatever version was running.
# adopt_unstamped() derives the revision from the schema itself and stamps it,
# so that `upgrade head` only runs what is actually missing.

import os
import time

from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import create_engine, inspect
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.pool import NullPool

from alembic import command
from app.core.config import explicit_driver, get_settings

_ALEMBIC_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), 'alembic')


def _has_column(conn: Connection, table: str, column: str) -> bool:
    insp = inspect(conn)
    return insp.has_table(table) and column in {c['name'] for c in insp.get_columns(table)}


# Migrations that cannot run twice (add_column, create_table without
# if_not_exists), in order, each with a check whether its change is present.
# All other migrations up to 0012 are idempotent and may simply run again.
# Unstamped schemas date from before 0010, so the adoption never re-runs the
# tenancy revisions (0013 and 0015 are not idempotent; 0014 is).
_NON_IDEMPOTENT = [
    ('0004_event_host', lambda c: _has_column(c, 'paste_events', 'host')),
    ('0005_shared_state', lambda c: _has_column(c, 'users', 'totp_failed_attempts')),
    ('0008_device_identity', lambda c: _has_column(c, 'devices', 'identity_enc')),
    ('0009_access_tokens', lambda c: inspect(c).has_table('access_tokens')),
]


_engine: Engine | None = None
_url: str | None = None


def use_migration_url(url: str) -> None:
    """Owner login for this process only (`app.cli migrate --url-stdin`): kept in
    memory, never written to os.environ, where other processes of the same user
    could read it from /proc/<pid>/environ."""
    global _url, _engine
    _url = explicit_driver(url)
    _engine = None


def migration_url() -> str:
    """The owner login: set by use_migration_url, else MIGRATION_DATABASE_URL,
    else DATABASE_URL."""
    return _url or get_settings().migration_url


def migration_engine() -> Engine:
    """Engine of the migrating (owner) login, created on first use."""
    global _engine
    if _engine is None:
        _engine = create_engine(migration_url(), poolclass=NullPool)
    return _engine


def alembic_config() -> Config:
    # No ini file: env.py then leaves logging alone; the URL comes from the settings.
    cfg = Config()
    cfg.set_main_option('script_location', _ALEMBIC_DIR)
    return cfg


def head_revision() -> str:
    return ScriptDirectory.from_config(alembic_config()).get_current_head()


def current_revision() -> str | None:
    with migration_engine().connect() as conn:
        return MigrationContext.configure(conn).get_current_revision()


def detect_revision(conn: Connection) -> str:
    """Revision of an unstamped schema: the last non-idempotent migration whose
    change is present, as long as all earlier ones are present too. Everything
    after it runs again on upgrade (idempotent) or for the first time."""
    revision = '0001_baseline'
    for rev, present in _NON_IDEMPOTENT:
        if not present(conn):
            break
        revision = rev
    return revision


def adopt_unstamped() -> str | None:
    """Stamp an unstamped database that already has tables. Returns the stamped
    revision, or None if nothing was to do (stamped already, or empty)."""
    with migration_engine().connect() as conn:
        if MigrationContext.configure(conn).get_current_revision() is not None:
            return None
        if not set(inspect(conn).get_table_names()) - {'alembic_version'}:
            return None  # empty database: 0001 builds the schema
        revision = detect_revision(conn)
    command.stamp(alembic_config(), revision)
    return revision


def migrate(wait_seconds: int = 60) -> tuple[str | None, str, list]:
    """Adopt an unstamped schema if needed, upgrade to head, then the data keys
    (app.core.keys.ensure_org_keys: needs DATA_KEK, so it is no Alembic
    revision). Waits for the database (container start: the DB container may
    still be starting). DATA_KEK is checked before anything is changed: when it
    is missing, invalid or does not open the data keys already stored,
    KeyConfigError is raised and the database stays as it was.
    Returns (adopted revision or None, revision before the upgrade,
    organisations that got a data key)."""
    from app.core import keys

    keys.provider()  # DATA_KEK set and valid
    deadline = time.monotonic() + wait_seconds
    while True:
        try:
            with migration_engine().begin() as conn:
                keys.verify_stored_keys(conn)
            break
        except OperationalError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(2)
    adopted = adopt_unstamped()
    before = current_revision()
    command.upgrade(alembic_config(), 'head')
    with migration_engine().begin() as conn:
        created = keys.ensure_org_keys(conn)
    return adopted, before, created
