# app/core/tenancy.py
# Organisation context of a database session, and the application layer of
# the tenant isolation (the database layer is row-level security, 0016_rls).
#
# Context: the organisation lives on the Session (session.info['org_id']),
# never in a ContextVar. FastAPI runs sync dependencies and sync endpoints in
# separate threadpool calls with copied contexts; the request's Session is the
# one object they all share. set_session_org() stores the organisation and
# applies it at once if a transaction is open; the after_begin hook applies it
# to every later transaction (the code commits in the middle of requests).
# set_config(..., true) is transaction-local, so a pooled connection never
# carries it into the next transaction.
#
# Fail-closed: there is no fallback. A session without an organisation sees
# no tenant row (RLS), and the app filter below turns such a query into an
# error in DEBUG and tests (otherwise it logs an error and returns nothing).
#
# App filter (second layer, independent of RLS): every ORM statement on a
# tenant model gets org_id = <context> (with_loader_criteria); new objects get
# org_id from the context on flush, and an object of another organisation
# makes the flush fail. org_id in the values of an INSERT or UPDATE statement
# (also multi-row and executemany parameters) must be the context's.
# Delegations: both organisations read them, only the customer writes them
# (as the RLS policies).
#
# Raw SQL: text() through an application Session raises in DEBUG and tests
# unless the statement is in ALLOWED_SQL (otherwise it is logged); tenant
# tables are reached through the ORM only. Raw SQL on tenant tables belongs
# into migrations.
#
# Lookups before the organisation is known go through narrow SECURITY DEFINER
# functions (0016_rls, 0017_auth) that return ids only.
#
# users is global but readable only for members of the context's organisation
# (org_members; row-level security of 0017_auth, and the same criterion in
# the app filter). A row of an account that also belongs to another
# organisation changes only for the account itself: the authenticated user
# is bound to the session like the organisation (set_session_user,
# app.user_id).

import functools
import logging
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from sqlalchemy import event, inspect, text
from sqlalchemy.orm import ORMExecuteState, Session, sessionmaker, with_loader_criteria
from sqlalchemy.sql.elements import BindParameter, ClauseElement, TextClause
from sqlalchemy.sql.selectable import TextualSelect
from sqlalchemy.sql.util import find_tables

from app.core.brand import PRODUCT_SLUG

log = logging.getLogger(PRODUCT_SLUG)

ORG_KEY = 'org_id'
USER_KEY = 'user_id'

# Test-only switches: module attributes, deliberately not settings or
# environment variables, so no request and no deployment can change them.
# APP_FILTER=False turns the app filter off (the cross-tenant probes prove the
# RLS layer alone); STRICT overrides DEBUG for "tenant query without context".
APP_FILTER = True
STRICT: bool | None = None

# Matches no organisation (filter of a session without context)
_NO_ORG = uuid.UUID(int=0)

# Id of the default organisation, cached per process once read
_default_org_id: uuid.UUID | None = None


class TenantContextError(RuntimeError):
    """A tenant query or write without (or with the wrong) organisation context."""


class OrgScoped:
    """Marker of the tenant models (tables with org_id)."""

    org_id: Any


# ── Raw SQL the application runs through a Session ────────────────

SET_ORG_SQL = "SELECT set_config('app.org_id', :org, true)"
SET_USER_SQL = "SELECT set_config('app.user_id', :user, true)"
DEFAULT_ORG_SQL = 'SELECT tenancy_default_org_id()'
ACTIVE_ORGS_SQL = 'SELECT org_id FROM tenancy_active_org_ids() AS t(org_id)'
API_KEY_ORG_SQL = 'SELECT id, org_id FROM tenancy_api_key_org(:h)'
ACCESS_TOKEN_ORG_SQL = 'SELECT id, org_id FROM tenancy_access_token_org(:h)'
USER_BY_NAME_SQL = 'SELECT tenancy_user_by_name(:name)'
USER_BY_EMAIL_SQL = 'SELECT tenancy_user_by_email(:email)'
USER_ORGS_SQL = 'SELECT org_id FROM tenancy_user_org_ids(:user_id) AS t(org_id)'
USER_ALL_ORGS_SQL = 'SELECT org_id FROM tenancy_user_all_org_ids(:user_id) AS t(org_id)'
ALL_ORGS_SQL = 'SELECT org_id FROM tenancy_all_org_ids() AS t(org_id)'
SCHEMA_REVISION_SQL = 'SELECT schema_revision()'
ADVISORY_LOCK_SQL = 'SELECT pg_try_advisory_xact_lock(:id)'  # retention: one run at a time
# Per-organisation locks (last-admin rule, key rotation); two-key form, so they
# never meet the one-key retention lock
ORG_LOCK_SQL = 'SELECT pg_advisory_xact_lock(hashtext(:name), hashtext(:org))'
ORG_TRY_LOCK_SQL = 'SELECT pg_try_advisory_xact_lock(hashtext(:name), hashtext(:org))'
# Session-level form of the same lock, for long runs outside a transaction
ORG_TRY_SESSION_LOCK_SQL = 'SELECT pg_try_advisory_lock(hashtext(:name), hashtext(:org))'
ORG_UNLOCK_SQL = 'SELECT pg_advisory_unlock(hashtext(:name), hashtext(:org))'
PING_SQL = 'SELECT 1'  # health check

# Compared after collapsing whitespace; nothing here reads or writes a table.
# SET_ORG_SQL and SET_USER_SQL are not in it: only _apply sets the context,
# on the Connection, so the database context and session.info never differ.
ALLOWED_SQL = frozenset(
    {
        DEFAULT_ORG_SQL,
        ACTIVE_ORGS_SQL,
        API_KEY_ORG_SQL,
        ACCESS_TOKEN_ORG_SQL,
        USER_BY_NAME_SQL,
        USER_BY_EMAIL_SQL,
        USER_ORGS_SQL,
        USER_ALL_ORGS_SQL,
        ALL_ORGS_SQL,
        SCHEMA_REVISION_SQL,
        ADVISORY_LOCK_SQL,
        ORG_LOCK_SQL,
        ORG_TRY_LOCK_SQL,
        PING_SQL,
    }
)


# ── Context ───────────────────────────────────────────────────────


def _apply(connection, org: uuid.UUID | None, user: uuid.UUID | None = None) -> None:
    if org is not None:
        connection.execute(text(SET_ORG_SQL), {'org': str(org)})
    if user is not None:
        connection.execute(text(SET_USER_SQL), {'user': str(user)})


def session_org(session: Session) -> uuid.UUID | None:
    return session.info.get(ORG_KEY)


def set_session_org(session: Session, org: uuid.UUID) -> None:
    """Bind the session to an organisation, for the open transaction (if any)
    and every later one. A session never changes its organisation."""
    org = uuid.UUID(str(org))
    current = session.info.get(ORG_KEY)
    if current is not None and current != org:
        raise TenantContextError('session is already bound to another organisation')
    session.info[ORG_KEY] = org
    if session.in_transaction():
        _apply(session.connection(), org)


def set_session_user(session: Session, user_id: uuid.UUID) -> None:
    """Bind the session to the authenticated account (app.user_id): it may
    change its own users row even when it belongs to other organisations
    too. Only for the account that proved who it is (password, token, SSO)."""
    user_id = uuid.UUID(str(user_id))
    current = session.info.get(USER_KEY)
    if current is not None and current != user_id:
        raise TenantContextError('session is already bound to another user')
    session.info[USER_KEY] = user_id
    if session.in_transaction():
        _apply(session.connection(), None, user_id)


def _after_begin(session: Session, transaction, connection) -> None:
    org, user = session.info.get(ORG_KEY), session.info.get(USER_KEY)
    if org is not None or user is not None:
        _apply(connection, org, user)


# ── Lookups through SECURITY DEFINER functions (ids only) ─────────


def default_org_id(db) -> uuid.UUID:
    """Id of the default organisation."""
    global _default_org_id
    if _default_org_id is None:
        _default_org_id = db.execute(text(DEFAULT_ORG_SQL)).scalar_one()
    return _default_org_id


def reset_default_org_cache() -> None:
    """Forget the cached default organisation (tests that rebuild the schema)."""
    global _default_org_id
    _default_org_id = None


def active_org_ids(db) -> list[uuid.UUID]:
    return list(db.execute(text(ACTIVE_ORGS_SQL)).scalars())


def api_key_org(db, key_hash: str) -> tuple[uuid.UUID, uuid.UUID] | None:
    """(id, org_id) of the active API key with this hash."""
    row = db.execute(text(API_KEY_ORG_SQL), {'h': key_hash}).first()
    return (row.id, row.org_id) if row else None


def access_token_org(db, token_hash: str) -> tuple[uuid.UUID, uuid.UUID] | None:
    """(id, org_id) of the active, unexpired personal token with this hash."""
    row = db.execute(text(ACCESS_TOKEN_ORG_SQL), {'h': token_hash}).first()
    return (row.id, row.org_id) if row else None


def ping(db) -> None:
    """Health check: the database answers."""
    db.execute(text(PING_SQL))


def try_advisory_lock(db, lock_id: int) -> bool:
    """Transaction-scoped advisory lock (one retention run at a time)."""
    return bool(db.scalar(text(ADVISORY_LOCK_SQL), {'id': lock_id}))


def lock_org(db, name: str, org: uuid.UUID) -> None:
    """Transaction-scoped lock `name` of an organisation (waits for it)."""
    db.execute(text(ORG_LOCK_SQL), {'name': f'{PRODUCT_SLUG}.{name}', 'org': str(org)})


def try_lock_org(db, name: str, org: uuid.UUID) -> bool:
    """As lock_org, without waiting: False when another transaction holds it."""
    return bool(db.scalar(text(ORG_TRY_LOCK_SQL), {'name': f'{PRODUCT_SLUG}.{name}', 'org': str(org)}))


@contextmanager
def hold_org_lock(engine, name: str, org: uuid.UUID) -> Iterator[bool]:
    """Session-level form of try_lock_org for a long run: held on a connection
    of its own in autocommit (no open transaction that a timeout could end),
    released at the end, also after an exception. A process that dies releases
    it with its connection. Yields False when it is held elsewhere (also by a
    transaction through try_lock_org or lock_org)."""
    params = {'name': f'{PRODUCT_SLUG}.{name}', 'org': str(org)}
    with engine.connect().execution_options(isolation_level='AUTOCOMMIT') as conn:
        held = bool(conn.execute(text(ORG_TRY_SESSION_LOCK_SQL), params).scalar())
        try:
            yield held
        finally:
            if held:
                try:
                    conn.execute(text(ORG_UNLOCK_SQL), params)
                except Exception:
                    # Never hand a connection that may still hold the lock back to the pool
                    conn.invalidate()
                    raise


def user_id_by_name(db, username: str) -> uuid.UUID | None:
    """Id of the account with this username (any organisation)."""
    return db.execute(text(USER_BY_NAME_SQL), {'name': username}).scalar()


def user_id_by_email(db, email: str) -> uuid.UUID | None:
    """Id of the account with this e-mail address (any organisation)."""
    return db.execute(text(USER_BY_EMAIL_SQL), {'email': email}).scalar()


def user_org_ids(db, user_id: uuid.UUID) -> list[uuid.UUID]:
    """Active organisations the account is a member of, the default one first."""
    return list(db.execute(text(USER_ORGS_SQL), {'user_id': user_id}).scalars())


def user_all_org_ids(db, user_id: uuid.UUID) -> list[uuid.UUID]:
    """Every organisation the account is a member of, suspended ones included
    (guards: is the account shared; CLI), the default one first."""
    return list(db.execute(text(USER_ALL_ORGS_SQL), {'user_id': user_id}).scalars())


def all_org_ids(db) -> list[uuid.UUID]:
    """Every organisation, suspended ones included (CLI), the default one first."""
    return list(db.execute(text(ALL_ORGS_SQL)).scalars())


def org_sessions(factory: sessionmaker) -> Iterator[tuple[uuid.UUID, Session]]:
    """Background work: one session (and transaction) per active organisation."""
    with factory() as db:
        orgs = active_org_ids(db)
    for org in orgs:
        with factory() as session:
            set_session_org(session, org)
            yield org, session


# ── App filter ────────────────────────────────────────────────────


def _strict() -> bool:
    if STRICT is not None:
        return STRICT
    from app.core.config import get_settings

    return get_settings().debug


@functools.cache
def _tenant_models() -> dict:
    """table name → model, for the tenant models, the two organisation tables
    and users (first called on the first query, when every model is imported)."""
    from app.models.models import Delegation, Organization, User

    return {cls.__table__.name: cls for cls in (*OrgScoped.__subclasses__(), Organization, Delegation, User)}


def tenant_tables() -> frozenset[str]:
    """Tables with org_id (the OrgScoped models)."""
    return frozenset(cls.__table__.name for cls in OrgScoped.__subclasses__())


def _touched_models(statement) -> list:
    models = _tenant_models()
    found = {
        models[name]
        for t in find_tables(statement, include_aliases=True, include_joins=True, include_crud=True)
        if (name := getattr(t, 'name', None)) in models
    }
    return sorted(found, key=lambda cls: cls.__table__.name)


def _criterion(cls, org: uuid.UUID, write: bool = False):
    if cls.__table__.name == 'organizations':
        return cls.id == org
    if cls.__table__.name == 'users':  # members of the organisation only
        from sqlalchemy import select

        from app.models.models import OrgMember

        return cls.id.in_(select(OrgMember.user_id).where(OrgMember.org_id == org))
    if cls.__table__.name == 'delegations':
        if write:  # only the customer changes a delegation
            return cls.customer_org_id == org
        return (cls.customer_org_id == org) | (cls.provider_org_id == org)
    return cls.org_id == org


# Column that ties a written row to the context: tenant tables and delegations
_OWNER_COLUMN = {'delegations': 'customer_org_id'}


def _value(value):
    if isinstance(value, BindParameter):
        return value.effective_value
    if isinstance(value, ClauseElement):
        raise TenantContextError('organisation column set by an SQL expression (cannot be checked)')
    return value


def _same_org(value, org: uuid.UUID) -> bool:
    try:
        return value is not None and uuid.UUID(str(value)) == org
    except ValueError:
        return False


def _check_written_org(state: ORMExecuteState, org: uuid.UUID) -> None:
    """org_id (delegations: customer_org_id) in the values of an INSERT or
    UPDATE statement, and in its parameters, must be the context's."""
    table = getattr(state.statement, 'table', None)
    name = getattr(table, 'name', None)
    if name not in _tenant_models() or name in ('organizations', 'users'):
        return
    column = _OWNER_COLUMN.get(name, ORG_KEY)
    statement = state.statement
    rows: list = []
    if getattr(statement, '_values', None):
        rows.append(statement._values)
    if ordered := getattr(statement, '_ordered_values', None):  # update().ordered_values()
        rows.append(dict(ordered))
    for multi in getattr(statement, '_multi_values', ()) or ():
        rows.extend(multi)
    conflict = getattr(statement, '_post_values_clause', None)
    if (on_update := getattr(conflict, 'update_values_to_set', None)) is not None:  # on_conflict_do_update(set_=)
        rows.append(on_update if isinstance(on_update, dict) else dict(on_update))
    params = state.parameters
    rows.extend(params if isinstance(params, list | tuple) else [params] if params else [])
    for row in rows:
        if not isinstance(row, dict):
            raise TenantContextError(f'{name}: positional row values (cannot be checked)')
        for key, value in row.items():
            if getattr(key, 'key', key) == column and not _same_org(_value(value), org):
                raise TenantContextError(f'{name}: {column} is not the organisation of the context')


def _raw_text(statement) -> TextClause | None:
    """The SQL text of a raw statement: text(), text().columns() and
    select(...).from_statement(text(...))."""
    for candidate in (statement, getattr(statement, 'element', None)):
        if isinstance(candidate, TextualSelect):
            candidate = candidate.element
        if isinstance(candidate, TextClause):
            return candidate
    return None


def _raw_sql(statement: TextClause) -> None:
    sql = ' '.join(statement.text.split())
    if sql in ALLOWED_SQL:
        return
    message = f'raw SQL through an application session: {sql[:80]}'
    if _strict():
        raise TenantContextError(message)
    log.warning(message, extra={'event': 'raw_sql_in_session'})


def _no_context(what: str) -> None:
    message = f'tenant {what} without organisation context'
    if _strict():
        raise TenantContextError(message)
    log.error(message, extra={'event': 'tenant_query_without_context'})


def _on_execute(state: ORMExecuteState) -> None:
    if not APP_FILTER:
        return
    if (raw := _raw_text(state.statement)) is not None:
        _raw_sql(raw)
        return
    if not (state.is_select or state.is_update or state.is_delete or state.is_insert):
        return
    models = _touched_models(state.statement)
    if not models:
        return
    org = state.session.info.get(ORG_KEY)
    if org is None:
        _no_context('query')
    elif state.is_insert or state.is_update:
        _check_written_org(state, org)
    if state.is_insert:
        return  # org_id comes from the context default (checked above and by RLS)
    org = org or _NO_ORG
    write = state.is_update or state.is_delete
    state.statement = state.statement.options(
        *(with_loader_criteria(cls, _criterion(cls, org, write), include_aliases=True) for cls in models)
    )


def _values_of(obj, attr: str) -> set:
    """Loaded values of an attribute, before and after the change (no load)."""
    history = inspect(obj).attrs[attr].history
    return {v for v in (*history.deleted, *history.unchanged, *history.added) if v is not None}


def _before_flush(session: Session, flush_context, instances) -> None:
    if not APP_FILTER:
        return
    org = session.info.get(ORG_KEY)
    for obj in session.new:
        if isinstance(obj, OrgScoped):
            if org is None:
                raise TenantContextError(f'new {type(obj).__name__} without organisation context')
            if obj.org_id is None:
                obj.org_id = org
            elif obj.org_id != org:
                raise TenantContextError(f'new {type(obj).__name__} belongs to another organisation')
        elif getattr(obj, '__tablename__', None) == 'delegations' and obj.customer_org_id != org:
            raise TenantContextError('only the customer organisation creates a delegation')
    for obj in session.dirty | session.deleted:
        if isinstance(obj, OrgScoped):
            if _values_of(obj, 'org_id') - {org}:
                raise TenantContextError(f'{type(obj).__name__} of another organisation changed')
        elif getattr(obj, '__tablename__', None) == 'delegations':
            if _values_of(obj, 'customer_org_id') - {org}:
                raise TenantContextError('only the customer organisation changes a delegation')


def install(maker: sessionmaker) -> None:
    """Context hook and app filter for every session of this factory."""
    event.listen(maker, 'after_begin', _after_begin)
    event.listen(maker, 'do_orm_execute', _on_execute)
    event.listen(maker, 'before_flush', _before_flush)
