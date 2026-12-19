"""Scoped roles: memberships, re-derived role assignments, SSO per organisation, users readable by members only

Revision ID: 0017_auth
Revises: 0016_rls
Create Date: 2026-12-14 00:00:00

- org_members (tenant table, row-level security like 0016): which accounts
  belong to an organisation. Membership grants nothing (access comes only from
  role_assignments); it lists the account in the organisation, lets a viewer
  without devices log in, and decides who may read a users row.
  role_assignments (org_id, user_id) references it (ON DELETE CASCADE).
- role_assignments.note (the note of a viewer device assignment).
- org_settings: SSO settings per organisation (D5). The non-secret values of
  .env (AZURE_TENANT_ID, AZURE_CLIENT_ID, LDAP_*) are copied once into the
  default organisation; secrets stay in .env and remain the fallback of the
  default organisation (app/core/sso_config.py).
- Full re-derivation of role_assignments: until this revision the application
  wrote only users.role and viewer_device_assignments, and every assignment
  without a delegation came from 0014. They are deleted and derived again:
  one org-scoped assignment of users.role per non-viewer user in the default
  organisation, one device-scoped viewer assignment per row of
  viewer_device_assignments whose user is a viewer. So a changed role, a
  removed assignment or a device deleted by retention leaves no stale grant.
  From here on the application writes role_assignments only.
- Every user becomes a member of the default organisation (and of the
  organisation of each of their assignments).
- users: row-level security, forced. A row is visible only for members of
  the organisation of the transaction context; a new row needs a context.
  Accounts are global, so a member organisation changes or deletes a row
  only while the account belongs to no other organisation
  (tenancy_user_member_elsewhere); the account itself (app.user_id, set by
  the app for the authenticated user: login, TOTP, password) may change its
  own row in any of its organisations. Lookups before the organisation is
  known (login, SSO, CLI) go through SECURITY DEFINER functions that return
  ids only; tenancy_user_all_org_ids and tenancy_all_org_ids ignore the
  status of an organisation (guards and CLI must see suspended ones too).

Downgrade: refused with more than one organisation, otherwise removes all of
it (the derived assignments stay; 0014's downgrade removes them). It is not a
supported rollback for data written by 0.3: from here on the application
maintains role_assignments only, so users.role of accounts created or changed
under 0.3 is stale (new accounts keep the column default). Roll back by
restoring the dump taken before the update (decision D7).
"""

import logging
from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = '0017_auth'
down_revision: str | None = '0016_rls'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

log = logging.getLogger('antipastar.migrations')

UUID = postgresql.UUID(as_uuid=True)
TS = sa.DateTime(timezone=True)
CTX = "NULLIF(current_setting('app.org_id', true), '')::uuid"
MAINTENANCE = "current_setting('app.maintenance', true) = 'on'"
MEMBER = f'EXISTS (SELECT 1 FROM org_members m WHERE m.user_id = users.id AND m.org_id = {CTX})'
# The authenticated account itself (set by the app for its own row only)
SELF = "users.id = NULLIF(current_setting('app.user_id', true), '')::uuid"
# Not shared: the account belongs to no organisation but the context's
ONLY_HERE = 'NOT tenancy_user_member_elsewhere(users.id)'

# (policy, command, condition) on users; USING and WITH CHECK where the command has them
USER_POLICIES = (
    ('member_read', 'SELECT', MEMBER),
    ('member_update', 'UPDATE', f'{MEMBER} AND ({SELF} OR {ONLY_HERE})'),
    ('member_delete', 'DELETE', f'{MEMBER} AND {ONLY_HERE}'),
    ('tenant_insert', 'INSERT', f'{CTX} IS NOT NULL'),
)

SSO_COLUMNS = (
    ('sso_azure_tenant_id', sa.String(128)),
    ('sso_azure_client_id', sa.String(128)),
    ('sso_azure_client_secret_enc', sa.Text()),
    ('sso_ldap_host', sa.String(255)),
    ('sso_ldap_port', sa.Integer()),
    ('sso_ldap_base_dn', sa.String(512)),
    ('sso_ldap_bind_dn', sa.String(512)),
    ('sso_ldap_bind_password_enc', sa.Text()),
    ('sso_ldap_user_attr', sa.String(64)),
)

# signature → (returns, query), built like the functions of 0016_rls
FUNCTIONS = {
    'tenancy_user_by_name(name text)': (
        'uuid',
        'SELECT u.id FROM public.users u WHERE u.username = $1',
    ),
    'tenancy_user_by_email(email text)': (
        'uuid',
        'SELECT u.id FROM public.users u WHERE u.email = $1',
    ),
    'tenancy_user_org_ids(user_id uuid)': (
        'SETOF uuid',
        'SELECT o.id FROM public.org_members m JOIN public.organizations o ON o.id = m.org_id '
        "WHERE m.user_id = $1 AND o.status = 'active' ORDER BY o.is_default DESC, o.created_at, o.id",
    ),
    # Every organisation of the account, whatever its status (takeover and
    # deactivation guards, CLI)
    'tenancy_user_all_org_ids(user_id uuid)': (
        'SETOF uuid',
        'SELECT o.id FROM public.org_members m JOIN public.organizations o ON o.id = m.org_id '
        'WHERE m.user_id = $1 ORDER BY o.is_default DESC, o.created_at, o.id',
    ),
    # Every organisation, whatever its status (CLI: find a suspended one)
    'tenancy_all_org_ids()': (
        'SETOF uuid',
        'SELECT o.id FROM public.organizations o ORDER BY o.is_default DESC, o.created_at, o.id',
    ),
    # The account belongs to an organisation other than the context's (policies on users)
    'tenancy_user_member_elsewhere(user_id uuid)': (
        'boolean',
        f'SELECT count(*) > 0 FROM public.org_members m WHERE m.user_id = $1 AND m.org_id IS DISTINCT FROM {CTX}',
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


def _create_policy(table: str, name: str, command: str, condition: str) -> str:
    using = '' if command == 'INSERT' else f' USING ({condition})'
    check = '' if command in ('SELECT', 'DELETE') else f' WITH CHECK ({condition})'
    return f'CREATE POLICY {name} ON {table} FOR {command}{using}{check}'


def _app_role(conn) -> str | None:
    """Role to grant to, or None when it is the migrating role itself or does
    not exist (0016_rls already refused a missing role)."""
    from app.core.config import get_settings

    role = get_settings().app_role
    me = conn.execute(sa.text('SELECT current_user')).scalar_one()
    if role == me or not conn.execute(sa.text('SELECT 1 FROM pg_roles WHERE rolname = :r'), {'r': role}).scalar():
        return None
    return role


def _default_org(conn) -> str:
    return str(conn.execute(sa.text('SELECT id FROM organizations WHERE is_default')).scalar_one())


def _import_sso_from_env(conn, org: str) -> None:
    """Copy the non-secret SSO values of .env into the default organisation, once
    (only while it has no SSO value of its own)."""
    from app.core.config import get_settings

    s = get_settings()
    values = {
        'sso_azure_tenant_id': s.azure_tenant_id or None,
        'sso_azure_client_id': s.azure_client_id or None,
    }
    if s.ldap_host:
        values |= {
            'sso_ldap_host': s.ldap_host,
            'sso_ldap_port': s.ldap_port,
            'sso_ldap_base_dn': s.ldap_base_dn or None,
            'sso_ldap_bind_dn': s.ldap_bind_dn or None,
            'sso_ldap_user_attr': s.ldap_user_attr or None,
        }
    values = {k: v for k, v in values.items() if v is not None}
    if not values:
        return
    unset = ' AND '.join(f'{name} IS NULL' for name, _type in SSO_COLUMNS)
    assignments = ', '.join(f'{k} = :{k}' for k in values)
    conn.execute(
        sa.text(f'UPDATE org_settings SET {assignments} WHERE org_id = :org AND {unset}'), {**values, 'org': org}
    )


def rederive_role_assignments(conn) -> None:
    """Delete every assignment without a delegation and derive them again from
    users.role and viewer_device_assignments (see the module docstring)."""
    org = _default_org(conn)
    conn.execute(sa.text('DELETE FROM role_assignments WHERE delegation_id IS NULL'))
    conn.execute(
        sa.text("""
            INSERT INTO org_members (org_id, user_id, created_at)
            SELECT :org, u.id, u.created_at FROM users u
            ON CONFLICT DO NOTHING
        """),
        {'org': org},
    )
    conn.execute(
        sa.text("""
            INSERT INTO org_members (org_id, user_id, created_at)
            SELECT DISTINCT v.org_id, v.user_id, now() FROM viewer_device_assignments v
            ON CONFLICT DO NOTHING
        """)
    )
    conn.execute(
        sa.text("""
            INSERT INTO role_assignments (id, user_id, org_id, role, scope_type, scope_id, granted_at)
            SELECT gen_random_uuid(), u.id, :org, u.role, 'org', NULL, u.created_at
              FROM users u
             WHERE u.role <> 'viewer'
        """),
        {'org': org},
    )
    conn.execute(
        sa.text("""
            INSERT INTO role_assignments
                   (id, user_id, org_id, role, scope_type, scope_id, granted_by, granted_at, note)
            SELECT gen_random_uuid(), v.user_id, v.org_id, 'viewer', 'device', v.device_id,
                   v.assigned_by, v.assigned_at, v.note
              FROM viewer_device_assignments v JOIN users u ON u.id = v.user_id
             WHERE u.role = 'viewer'
            ON CONFLICT DO NOTHING
        """)
    )
    # Members of the organisation of every remaining (delegated) assignment
    conn.execute(
        sa.text("""
            INSERT INTO org_members (org_id, user_id, created_at)
            SELECT DISTINCT r.org_id, r.user_id, now() FROM role_assignments r
            ON CONFLICT DO NOTHING
        """)
    )


def upgrade() -> None:
    conn = op.get_bind()
    quote = conn.dialect.identifier_preparer.quote

    op.create_table(
        'org_members',
        sa.Column(
            'org_id',
            UUID,
            sa.ForeignKey('organizations.id', name='fk_org_members_org'),
            nullable=False,
            server_default=sa.text(CTX),
        ),
        sa.Column(
            'user_id', UUID, sa.ForeignKey('users.id', name='fk_org_members_user', ondelete='CASCADE'), nullable=False
        ),
        sa.Column('created_at', TS, nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('org_id', 'user_id', name='pk_org_members'),
    )
    op.create_index('ix_org_members_user', 'org_members', ['user_id'])
    op.add_column('role_assignments', sa.Column('note', sa.String(256), nullable=True))
    for name, type_ in SSO_COLUMNS:
        op.add_column('org_settings', sa.Column(name, type_, nullable=True))

    rederive_role_assignments(conn)
    op.create_foreign_key(
        'fk_role_assignments_member',
        'role_assignments',
        'org_members',
        ['org_id', 'user_id'],
        ['org_id', 'user_id'],
        ondelete='CASCADE',
    )
    _import_sso_from_env(conn, _default_org(conn))

    # Row-level security on org_members (as every tenant table) and users
    op.execute('ALTER TABLE org_members ENABLE ROW LEVEL SECURITY')
    op.execute('ALTER TABLE org_members FORCE ROW LEVEL SECURITY')
    op.execute(
        f'CREATE POLICY tenant_isolation ON org_members FOR ALL USING (org_id = {CTX}) WITH CHECK (org_id = {CTX})'
    )
    op.execute('ALTER TABLE users ENABLE ROW LEVEL SECURITY')
    op.execute('ALTER TABLE users FORCE ROW LEVEL SECURITY')
    for table in ('org_members', 'users'):
        op.execute(
            f'CREATE POLICY owner_maintenance ON {table} TO CURRENT_USER '
            f'USING ({MAINTENANCE}) WITH CHECK ({MAINTENANCE})'
        )
    # The functions first: the policies on users call one
    for sig, (returns, query) in FUNCTIONS.items():
        op.execute(_create_function(sig, returns, query))
        op.execute(f'REVOKE ALL ON FUNCTION {_signature(sig)} FROM PUBLIC')
    for policy in USER_POLICIES:
        op.execute(_create_policy('users', *policy))

    role = _app_role(conn)
    if role is None:
        return
    r = quote(role)
    op.execute(f'GRANT SELECT, INSERT, UPDATE, DELETE ON org_members TO {r}')
    for sig in FUNCTIONS:
        op.execute(f'GRANT EXECUTE ON FUNCTION {_signature(sig)} TO {r}')


def downgrade() -> None:
    conn = op.get_bind()
    orgs = conn.execute(sa.text('SELECT count(*) FROM organizations')).scalar()
    if orgs > 1:
        raise RuntimeError(
            f'Downgrade refused: {orgs} organisations exist; revisions before 0.3 can hold only one. '
            'Restore the dump taken before the update instead.'
        )
    for name, _command, _condition in USER_POLICIES:
        op.execute(f'DROP POLICY {name} ON users')
    for sig in FUNCTIONS:
        op.execute(f'DROP FUNCTION {_signature(sig)}')
    op.execute('DROP POLICY owner_maintenance ON users')
    op.execute('ALTER TABLE users NO FORCE ROW LEVEL SECURITY')
    op.execute('ALTER TABLE users DISABLE ROW LEVEL SECURITY')
    op.drop_constraint('fk_role_assignments_member', 'role_assignments', type_='foreignkey')
    for name, _type in SSO_COLUMNS:
        op.drop_column('org_settings', name)
    op.drop_column('role_assignments', 'note')
    op.drop_table('org_members')
