# app/core/dbcheck.py
# Check of the application's database login and schema (ADR amendment A1):
#   - the login is no superuser, has no BYPASSRLS, no CREATEROLE and owns no
#     table, view or sequence in public
#   - no role the login is a member of (it could SET ROLE to it) is a
#     superuser, has BYPASSRLS or CREATEROLE, owns such an object or is the
#     migration owner (owner of alembic_version), and the login is no member
#     of pg_execute_server_program, pg_write_server_files or
#     pg_read_server_files (COPY ... PROGRAM, server file access)
#   - no tenant table (nor organizations/delegations) and no SECURITY DEFINER
#     function in public is owned by a superuser or a role with BYPASSRLS:
#     RLS does not bind such an owner, and a definer function runs with its
#     rights (installations move ownership to a plain owner role)
#   - the schema is at the Alembic head (read through schema_revision(); the
#     application has no rights on alembic_version)
#   - row-level security is enabled and forced, with a policy, on every table
#     with org_id and on organizations, delegations and users
#   - the login cannot create objects in schema public (PostgreSQL before 15
#     grants CREATE to PUBLIC; fix: GRANT CREATE to the migration owner, then
#     REVOKE CREATE ON SCHEMA public FROM PUBLIC, both
#     run as the database superuser)
# Used at startup (app.main) and by `python -m app.cli check-db`.

from sqlalchemy import text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import DBAPIError

from app.core import tenancy

SCHEMA_CREATE_FIX = (
    'GRANT USAGE, CREATE ON SCHEMA public TO <migration owner>, then '
    'REVOKE CREATE ON SCHEMA public FROM PUBLIC (both as the database superuser)'
)

# Test-only switch (module attribute, never from settings or requests): a test
# database that still grants CREATE on public to PUBLIC can run the suite
# until the revoke is done. The report shows the privilege either way.
IGNORE_SCHEMA_CREATE = False

_SCHEMA_CREATE = text("SELECT has_schema_privilege(current_user, 'public', 'CREATE')")

_ROLE = text(
    'SELECT current_user AS name, rolsuper, rolbypassrls, rolcreaterole FROM pg_roles WHERE rolname = current_user'
)

# Owned by the login itself (roles it is a member of: _MEMBER_OF)
_OWNED = text("""
    SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'S')
       AND c.relowner = (SELECT oid FROM pg_roles WHERE rolname = current_user)
     ORDER BY c.relname
""")

# Every other role the login is a member of, directly or indirectly
_MEMBER_OF = text("""
    SELECT r.rolname AS name, r.rolsuper, r.rolbypassrls, r.rolcreaterole,
           EXISTS (SELECT 1 FROM pg_class c
                    WHERE c.relnamespace = 'public'::regnamespace
                      AND c.relkind IN ('r', 'p', 'v', 'm', 'S') AND c.relowner = r.oid) AS owns_objects,
           r.oid IS NOT DISTINCT FROM (SELECT c.relowner FROM pg_class c
                                        WHERE c.relnamespace = 'public'::regnamespace
                                          AND c.relname = 'alembic_version') AS migration_owner
      FROM pg_roles r
     WHERE r.rolname <> current_user AND pg_has_role(current_user, r.oid, 'MEMBER')
     ORDER BY r.rolname
""")

# Predefined roles for COPY ... PROGRAM and server-side file access
SERVER_ACCESS_ROLES = frozenset({'pg_execute_server_program', 'pg_write_server_files', 'pg_read_server_files'})

_MEMBER_PROBLEMS = (
    ('rolsuper', 'is a superuser'),
    ('rolbypassrls', 'has BYPASSRLS'),
    ('rolcreaterole', 'has CREATEROLE'),
    ('owns_objects', 'owns database objects'),
    ('migration_owner', 'is the migration owner'),
)

# Tenant tables and SECURITY DEFINER functions whose owner bypasses RLS
_PRIVILEGED_OWNERS = text("""
    SELECT o.kind, o.name, r.rolname AS owner
      FROM (SELECT 'table' AS kind, c.relname AS name, c.relowner AS owner
              FROM pg_class c
             WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p')
               AND (c.relname IN ('organizations', 'delegations', 'users')
                    OR EXISTS (SELECT 1 FROM pg_attribute a
                                WHERE a.attrelid = c.oid AND a.attname = 'org_id' AND NOT a.attisdropped))
            UNION ALL
            SELECT 'function', p.proname, p.proowner
              FROM pg_proc p
             WHERE p.pronamespace = 'public'::regnamespace AND p.prosecdef) o
      JOIN pg_roles r ON r.oid = o.owner
     WHERE r.rolsuper OR r.rolbypassrls
     ORDER BY r.rolname, o.kind, o.name
""")

_RLS = text("""
    SELECT c.relname, c.relrowsecurity AND c.relforcerowsecurity
           AND EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid) AS protected
      FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
       AND (c.relname IN ('organizations', 'delegations', 'users')
            OR EXISTS (SELECT 1 FROM pg_attribute a
                        WHERE a.attrelid = c.oid AND a.attname = 'org_id' AND NOT a.attisdropped))
     ORDER BY c.relname
""")


def check(engine: Engine) -> dict:
    """Report as a dict; 'ok' is True only when everything is right."""
    from app.core.migrations import head_revision

    with engine.connect() as conn:
        role = conn.execute(_ROLE).one()
        owned = list(conn.execute(_OWNED).scalars())
        member_of = conn.execute(_MEMBER_OF).all()
        privileged = conn.execute(_PRIVILEGED_OWNERS).all()
        schema_create = bool(conn.execute(_SCHEMA_CREATE).scalar())
        rls = conn.execute(_RLS).all()
        try:
            with conn.begin_nested():
                revision = conn.execute(text(tenancy.SCHEMA_REVISION_SQL)).scalar()
        except DBAPIError:
            revision = None  # before 0016_rls, or no EXECUTE right
        conn.rollback()

    head = head_revision()
    unprotected = [r.relname for r in rls if not r.protected]
    problems = []
    if role.rolsuper:
        problems.append('login is a superuser')
    if role.rolbypassrls:
        problems.append('login has BYPASSRLS')
    if role.rolcreaterole:
        problems.append('login has CREATEROLE')
    for member in member_of:
        reasons = [label for attr, label in _MEMBER_PROBLEMS if getattr(member, attr)]
        if member.name in SERVER_ACCESS_ROLES:
            reasons.append('gives access to server files or programs')
        if reasons:
            problems.append(f'login is a member of role {member.name}, which ' + ', '.join(reasons))
    if owned:
        problems.append('login owns database objects')
    by_owner: dict[str, list[str]] = {}
    for row in privileged:
        by_owner.setdefault(row.owner, []).append(f'{row.kind} {row.name}')
    for owner, objects in by_owner.items():
        problems.append(
            f'owner {owner} is a superuser or has BYPASSRLS and owns: {", ".join(objects)} '
            '– fix: transfer ownership to a plain owner role (NOSUPERUSER, NOBYPASSRLS)'
        )
    if schema_create and not IGNORE_SCHEMA_CREATE:
        problems.append(f'login can create objects in schema public – fix: {SCHEMA_CREATE_FIX}')
    if revision != head:
        problems.append('schema is not at head')
    if unprotected or not rls:
        problems.append('row-level security missing')
    return {
        'ok': not problems,
        'user': role.name,
        'superuser': role.rolsuper,
        'bypassrls': role.rolbypassrls,
        'createrole': role.rolcreaterole,
        'member_of': [m.name for m in member_of],
        'owned_objects': owned,
        'privileged_owners': [{'kind': r.kind, 'name': r.name, 'owner': r.owner} for r in privileged],
        'schema_create': schema_create,
        'revision': revision,
        'head': head,
        'rls_tables': len(rls),
        'rls_missing': unprotected,
        'problems': problems,
    }
