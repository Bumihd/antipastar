"""Multi-tenancy: row-level security, application grants, id lookups

Revision ID: 0016_rls
Revises: 0015_tenancy_constraints
Create Date: 2026-12-14 00:00:00

- Row-level security, enabled and forced, on every tenant table, on
  organizations and on delegations. Policy tenant_isolation (USING and WITH
  CHECK): the row belongs to the organisation of the transaction context
  (app.org_id); without a context no row is visible or writable.
  organizations: id = context. delegations: both organisations of a
  delegation see it (policy tenant_read, SELECT: customer or provider =
  context), only the customer creates, changes or ends it (tenant_insert,
  tenant_update, tenant_delete: customer = context; ADR §4).
- Policy owner_maintenance for the migrating role (the owner) only, and only
  while app.maintenance = 'on' in its transaction: FORCE also binds the owner,
  so migrations (env.py sets the flag) and the lookup functions below (which
  set it for their own call) need it to see rows of every organisation. The
  application login is never this role (the startup check refuses it; with
  DEBUG it only warns), and the flag does nothing for other roles.
- SECURITY DEFINER functions for lookups before the organisation is known.
  They return ids and nothing else (schema_revision(): the Alembic revision,
  for the startup check of the app, which has no rights on alembic_version),
  run with a fixed search_path, and only the application role may execute them.
- Grants for the application role (the user of DATABASE_URL, or APP_DB_ROLE)
  when it differs from the migrating role: DML on every table except
  alembic_version, sequence usage, no TRUNCATE, no DDL; the same for future
  tables of the owner (default privileges). The same role (development with
  one URL) gets nothing and a log line says so.

Downgrade: refused with more than one organisation, otherwise removes all of it.
"""

import logging
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = '0016_rls'
down_revision: str | None = '0015_tenancy_constraints'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

log = logging.getLogger('antipastar.migrations')

# Same list as in 0013 plus its new tenant tables (revisions are frozen, so no import)
TENANT_TABLES = (
    'api_keys',
    'access_tokens',
    'devices',
    'paste_events',
    'event_findings',
    'audit_log',
    'domain_rules',
    'viewer_device_assignments',
    'custom_rules',
    'siem_integrations',
    'siem_outbox',
    'groups',
    'device_groups',
    'role_assignments',
    'enrollment_tokens',
    'device_tokens',
    'org_keys',
    'org_settings',
)

CTX = "NULLIF(current_setting('app.org_id', true), '')::uuid"
MAINTENANCE = "current_setting('app.maintenance', true) = 'on'"

# (table, policy, command, condition): USING and WITH CHECK where the command has them
POLICIES = (
    *((t, 'tenant_isolation', 'ALL', f'org_id = {CTX}') for t in TENANT_TABLES),
    ('organizations', 'tenant_isolation', 'ALL', f'id = {CTX}'),
    # Both organisations see a delegation; only the customer writes it
    ('delegations', 'tenant_read', 'SELECT', f'customer_org_id = {CTX} OR provider_org_id = {CTX}'),
    ('delegations', 'tenant_insert', 'INSERT', f'customer_org_id = {CTX}'),
    ('delegations', 'tenant_update', 'UPDATE', f'customer_org_id = {CTX}'),
    ('delegations', 'tenant_delete', 'DELETE', f'customer_org_id = {CTX}'),
)
RLS_TABLES = (*TENANT_TABLES, 'organizations', 'delegations')


def _create_policy(table: str, name: str, command: str, condition: str) -> str:
    using = '' if command == 'INSERT' else f' USING ({condition})'
    check = '' if command in ('SELECT', 'DELETE') else f' WITH CHECK ({condition})'
    return f'CREATE POLICY {name} ON {table} FOR {command}{using}{check}'


# signature → (returns, query). The query runs with app.maintenance = 'on'
# (policy owner_maintenance), restored right after: PostgreSQL 14 does not
# let a non-superuser owner put a custom setting into the function's SET clause.
FUNCTIONS = {
    'tenancy_default_org_id()': (
        'uuid',
        'SELECT o.id FROM public.organizations o WHERE o.is_default',
    ),
    'tenancy_active_org_ids()': (
        'SETOF uuid',
        "SELECT o.id FROM public.organizations o WHERE o.status = 'active' ORDER BY o.created_at, o.id",
    ),
    'tenancy_api_key_org(key_hash text)': (
        'TABLE (id uuid, org_id uuid)',
        'SELECT k.id, k.org_id FROM public.api_keys k WHERE k.key_hash = $1 AND k.is_active',
    ),
    'tenancy_access_token_org(token_hash text)': (
        'TABLE (id uuid, org_id uuid)',
        'SELECT t.id, t.org_id FROM public.access_tokens t '
        'WHERE t.token_hash = $1 AND t.is_active AND (t.expires_at IS NULL OR t.expires_at > now())',
    ),
    # Startup check of the application: alembic_version itself is not granted
    'schema_revision()': (
        'text',
        'SELECT v.version_num::text FROM public.alembic_version v LIMIT 1',
    ),
}


def _create_function(sig: str, returns: str, query: str) -> str:
    many = returns.startswith(('SETOF', 'TABLE'))
    declare = "previous text := current_setting('app.maintenance', true);" + ('' if many else f' result {returns};')
    run = f'RETURN QUERY {query};' if many else f'{query.replace(" FROM ", " INTO result FROM ", 1)};'
    finish = 'RETURN;' if many else 'RETURN result;'
    return (
        f'CREATE FUNCTION {sig} RETURNS {returns} LANGUAGE plpgsql VOLATILE SECURITY DEFINER '
        f'SET search_path = pg_catalog, public AS $fn$ DECLARE {declare} BEGIN '
        f"PERFORM set_config('app.maintenance', 'on', true); {run} "
        f"PERFORM set_config('app.maintenance', COALESCE(previous, ''), true); {finish} END $fn$"
    )


def _signature(sig: str) -> str:
    """'f(key_hash text)' → 'f(text)' for GRANT/DROP."""
    name, args = sig[:-1].split('(', 1)
    return f'{name}({", ".join(a.split()[-1] for a in args.split(",") if a.strip())})'


def _app_role(conn, required: bool = True) -> str | None:
    """Role to grant to, or None when it is the migrating role itself (or,
    with required=False, when it does not exist)."""
    from app.core.config import get_settings

    role = get_settings().app_role
    me = conn.execute(sa.text('SELECT current_user')).scalar_one()
    if role == me:
        log.warning(
            'Application role %s is the migrating role: no grants (development setup with one database login).',
            role,
        )
        return None
    if not conn.execute(sa.text('SELECT 1 FROM pg_roles WHERE rolname = :r'), {'r': role}).scalar():
        if not required:
            return None
        raise RuntimeError(
            f'Database role "{role}" of DATABASE_URL does not exist. Create it (LOGIN, NOSUPERUSER, '
            'NOBYPASSRLS) before migrating, or set APP_DB_ROLE.'
        )
    return role


def upgrade() -> None:
    conn = op.get_bind()
    quote = conn.dialect.identifier_preparer.quote

    for table in RLS_TABLES:
        op.execute(f'ALTER TABLE {table} ENABLE ROW LEVEL SECURITY')
        op.execute(f'ALTER TABLE {table} FORCE ROW LEVEL SECURITY')
        op.execute(
            f'CREATE POLICY owner_maintenance ON {table} TO CURRENT_USER '
            f'USING ({MAINTENANCE}) WITH CHECK ({MAINTENANCE})'
        )
    for policy in POLICIES:
        op.execute(_create_policy(*policy))

    for sig, (returns, query) in FUNCTIONS.items():
        op.execute(_create_function(sig, returns, query))
        op.execute(f'REVOKE ALL ON FUNCTION {_signature(sig)} FROM PUBLIC')

    role = _app_role(conn)
    if role is None:
        return
    r = quote(role)
    op.execute(f'GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {r}')
    op.execute(f'REVOKE ALL ON alembic_version FROM {r}')
    op.execute(f'GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {r}')
    op.execute(f'ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {r}')
    op.execute(f'ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO {r}')
    for sig in FUNCTIONS:
        op.execute(f'GRANT EXECUTE ON FUNCTION {_signature(sig)} TO {r}')


def downgrade() -> None:
    conn = op.get_bind()
    quote = conn.dialect.identifier_preparer.quote
    # FORCE binds the owner as well: count every organisation
    conn.execute(sa.text("SELECT set_config('app.maintenance', 'on', true)"))
    orgs = conn.execute(sa.text('SELECT count(*) FROM organizations')).scalar()
    if orgs > 1:
        raise RuntimeError(
            f'Downgrade refused: {orgs} organisations exist; revisions before 0.3 can hold only one. '
            'Restore the dump taken before the update instead.'
        )

    role = _app_role(conn, required=False)
    if role is not None:
        r = quote(role)
        op.execute(f'ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON SEQUENCES FROM {r}')
        op.execute(f'ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM {r}')
        op.execute(f'REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM {r}')
        op.execute(f'REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {r}')

    for sig in FUNCTIONS:
        op.execute(f'DROP FUNCTION {_signature(sig)}')

    for table, name, _command, _condition in POLICIES:
        op.execute(f'DROP POLICY {name} ON {table}')
    for table in RLS_TABLES:
        op.execute(f'DROP POLICY owner_maintenance ON {table}')
        op.execute(f'ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY')
        op.execute(f'ALTER TABLE {table} DISABLE ROW LEVEL SECURITY')
