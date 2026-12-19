"""Multi-tenancy: organisations and the new tenant tables

Revision ID: 0013_tenancy_tables
Revises: 0012_siem
Create Date: 2026-12-14 00:00:00

Creates the default organisation and adds org_id to every existing tenant
table. The column gets the id of the default organisation as a constant
default: in PostgreSQL >= 11 ADD COLUMN with a constant default only changes
the catalog (no table rewrite), so existing rows of large tables get their
org_id without a backfill. 0014 replaces this default with the organisation
of the transaction context.

New tables (empty, used by later blocks): groups, device_groups,
role_assignments, delegations, enrollment_tokens, device_tokens, org_keys,
org_settings and the global security_log. Composite foreign keys between
tenant tables and the per-organisation unique constraints follow in 0015.

Not idempotent: never re-run by the adoption of unstamped schemas
(app.core.migrations), which only exist from before 0010.
"""

import uuid
from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = '0013_tenancy_tables'
down_revision: str | None = '0012_siem'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

UUID = postgresql.UUID(as_uuid=True)
TS = sa.DateTime(timezone=True)

# Existing tables that belong to an organisation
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
)

# New tenant tables, dropped in this order on downgrade
NEW_TENANT_TABLES = (
    'device_groups',
    'role_assignments',
    'enrollment_tokens',
    'device_tokens',
    'org_keys',
    'org_settings',
    'groups',
)

ORG_CONTEXT_DEFAULT = "NULLIF(current_setting('app.org_id', true), '')::uuid"


def _org_id(table: str) -> sa.Column:
    """org_id of a new tenant table: taken from the transaction context."""
    return sa.Column(
        'org_id',
        UUID,
        sa.ForeignKey('organizations.id', name=f'fk_{table}_org'),
        nullable=False,
        server_default=sa.text(ORG_CONTEXT_DEFAULT),
    )


def upgrade() -> None:
    conn = op.get_bind()
    userrole = postgresql.ENUM(name='userrole', create_type=False)

    op.create_table(
        'organizations',
        sa.Column('id', UUID, primary_key=True),
        sa.Column('name', sa.String(128), nullable=False),
        sa.Column('slug', sa.String(64), nullable=False),
        sa.Column('kind', sa.String(16), nullable=False, server_default='customer'),
        sa.Column('status', sa.String(16), nullable=False, server_default='active'),
        sa.Column('reporting_level', sa.String(16), nullable=False),
        sa.Column('is_default', sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column('created_at', TS, nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint('slug', name='uq_organizations_slug'),
        sa.CheckConstraint("kind IN ('customer', 'provider')", name='ck_organizations_kind'),
        sa.CheckConstraint("status IN ('active', 'suspended', 'deleting')", name='ck_organizations_status'),
        sa.CheckConstraint(
            "reporting_level IN ('off', 'aggregate', 'device', 'identity')", name='ck_organizations_reporting_level'
        ),
    )
    # At most one default organisation
    op.create_index(
        'uq_organizations_default', 'organizations', ['is_default'], unique=True, postgresql_where=sa.text('is_default')
    )

    # Default organisation. 0.2 stored identities only when the extension sent
    # them; keep that behaviour: 'identity' if any exist, otherwise 'device'.
    org_id = uuid.uuid4()
    has_identity = conn.execute(
        sa.text('SELECT EXISTS (SELECT 1 FROM devices WHERE identity_enc IS NOT NULL)')
    ).scalar()
    conn.execute(
        sa.text(
            'INSERT INTO organizations (id, name, slug, kind, status, reporting_level, is_default) '
            "VALUES (:id, 'Default', 'default', 'customer', 'active', :level, true)"
        ),
        {'id': org_id, 'level': 'identity' if has_identity else 'device'},
    )

    # Constant default: catalog-only change, no rewrite (PostgreSQL >= 11)
    for table in TENANT_TABLES:
        op.execute(
            f"ALTER TABLE {table} ADD COLUMN org_id UUID NOT NULL DEFAULT '{org_id}'::uuid "
            f'CONSTRAINT fk_{table}_org REFERENCES organizations (id)'
        )

    op.create_table(
        'groups',
        sa.Column('id', UUID, primary_key=True),
        _org_id('groups'),
        sa.Column('name', sa.String(128), nullable=False),
        # Free label such as 'location', 'department' or 'auto'
        sa.Column('kind', sa.String(32), nullable=False),
        sa.Column('created_at', TS, nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint('org_id', 'name', name='uq_groups_org_name'),
    )
    op.create_table(
        'device_groups',
        _org_id('device_groups'),
        sa.Column('device_id', UUID, nullable=False),
        sa.Column('group_id', UUID, nullable=False),
        sa.Column('source', sa.String(16), nullable=False),
        sa.Column('created_at', TS, nullable=False, server_default=sa.func.now()),
        sa.PrimaryKeyConstraint('org_id', 'device_id', 'group_id', 'source', name='pk_device_groups'),
        sa.CheckConstraint("source IN ('policy', 'enrollment', 'directory', 'manual')", name='ck_device_groups_source'),
    )
    # Supports ON DELETE CASCADE from groups (0015); the primary key covers devices
    op.create_index('ix_device_groups_group', 'device_groups', ['org_id', 'group_id'])
    op.create_table(
        'delegations',
        sa.Column('id', UUID, primary_key=True),
        sa.Column(
            'customer_org_id',
            UUID,
            sa.ForeignKey('organizations.id', name='fk_delegations_customer_org'),
            nullable=False,
        ),
        sa.Column(
            'provider_org_id',
            UUID,
            sa.ForeignKey('organizations.id', name='fk_delegations_provider_org'),
            nullable=False,
        ),
        sa.Column('max_role', userrole, nullable=False),
        sa.Column('scope_type', sa.String(8), nullable=False),
        sa.Column('scope_id', UUID, nullable=True),
        sa.Column('allow_overview', sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column(
            'created_by',
            UUID,
            sa.ForeignKey('users.id', name='fk_delegations_created_by', ondelete='SET NULL'),
            nullable=True,
        ),
        sa.Column('created_at', TS, nullable=False, server_default=sa.func.now()),
        sa.Column('revoked_at', TS, nullable=True),
        sa.CheckConstraint('customer_org_id <> provider_org_id', name='ck_delegations_different_orgs'),
        sa.CheckConstraint("scope_type IN ('org', 'group', 'device')", name='ck_delegations_scope_type'),
        sa.CheckConstraint("(scope_type = 'org') = (scope_id IS NULL)", name='ck_delegations_scope_id'),
    )
    op.create_table(
        'role_assignments',
        sa.Column('id', UUID, primary_key=True),
        sa.Column(
            'user_id',
            UUID,
            sa.ForeignKey('users.id', name='fk_role_assignments_user', ondelete='CASCADE'),
            nullable=False,
        ),
        _org_id('role_assignments'),
        sa.Column('role', userrole, nullable=False),
        sa.Column('scope_type', sa.String(8), nullable=False),
        sa.Column('scope_id', UUID, nullable=True),
        sa.Column(
            'delegation_id',
            UUID,
            sa.ForeignKey('delegations.id', name='fk_role_assignments_delegation'),
            nullable=True,
        ),
        sa.Column(
            'granted_by',
            UUID,
            sa.ForeignKey('users.id', name='fk_role_assignments_granted_by', ondelete='SET NULL'),
            nullable=True,
        ),
        sa.Column('granted_at', TS, nullable=False, server_default=sa.func.now()),
        sa.Column('expires_at', TS, nullable=True),
        sa.CheckConstraint("scope_type IN ('org', 'group', 'device')", name='ck_role_assignments_scope_type'),
        sa.CheckConstraint("(scope_type = 'org') = (scope_id IS NULL)", name='ck_role_assignments_scope_id'),
    )
    # One assignment per user, role and scope; the org scope has no scope_id
    # (PostgreSQL 14 has no NULLS NOT DISTINCT, hence COALESCE)
    op.execute(
        'CREATE UNIQUE INDEX uq_role_assignments_scope ON role_assignments '
        "(org_id, user_id, role, scope_type, COALESCE(scope_id, '00000000-0000-0000-0000-000000000000'::uuid))"
    )
    op.create_table(
        'enrollment_tokens',
        sa.Column('id', UUID, primary_key=True),
        _org_id('enrollment_tokens'),
        sa.Column('token_hash', sa.String(64), nullable=False),
        sa.Column('groups', postgresql.JSONB(), nullable=True),
        sa.Column('expires_at', TS, nullable=True),
        sa.Column('max_uses', sa.Integer(), nullable=False, server_default='1000'),
        sa.Column('uses', sa.Integer(), nullable=False, server_default='0'),
        sa.Column(
            'created_by',
            UUID,
            sa.ForeignKey('users.id', name='fk_enrollment_tokens_created_by', ondelete='SET NULL'),
            nullable=True,
        ),
        sa.Column('created_at', TS, nullable=False, server_default=sa.func.now()),
        sa.Column('revoked_at', TS, nullable=True),
        sa.UniqueConstraint('token_hash', name='uq_enrollment_tokens_hash'),
        sa.CheckConstraint('max_uses > 0', name='ck_enrollment_tokens_max_uses'),
        sa.CheckConstraint('uses >= 0', name='ck_enrollment_tokens_uses'),
    )
    op.create_table(
        'device_tokens',
        sa.Column('id', UUID, primary_key=True),
        _org_id('device_tokens'),
        sa.Column('device_id', UUID, nullable=False),
        sa.Column('token_hash', sa.String(64), nullable=False),
        sa.Column('created_at', TS, nullable=False, server_default=sa.func.now()),
        sa.Column('last_used', TS, nullable=True),
        sa.Column('revoked_at', TS, nullable=True),
        sa.UniqueConstraint('token_hash', name='uq_device_tokens_hash'),
    )
    # Supports ON DELETE CASCADE from devices (0015, retention)
    op.create_index('ix_device_tokens_device', 'device_tokens', ['org_id', 'device_id'])
    op.create_table(
        'org_keys',
        _org_id('org_keys'),
        sa.Column('version', sa.Integer(), nullable=False),
        sa.Column('wrapped_key', sa.Text(), nullable=False),
        sa.Column('provider', sa.String(32), nullable=False),
        sa.Column('created_at', TS, nullable=False, server_default=sa.func.now()),
        sa.Column('retired_at', TS, nullable=True),
        sa.PrimaryKeyConstraint('org_id', 'version', name='pk_org_keys'),
        sa.CheckConstraint('version > 0', name='ck_org_keys_version'),
    )
    op.create_table(
        'org_settings',
        _org_id('org_settings'),
        # NULL = the deployment value (EVENT_RETENTION_DAYS etc.)
        sa.Column('event_retention_days', sa.Integer(), nullable=True),
        sa.Column('device_retention_days', sa.Integer(), nullable=True),
        sa.Column('audit_retention_days', sa.Integer(), nullable=True),
        sa.Column('auto_create_groups', sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.PrimaryKeyConstraint('org_id', name='pk_org_settings'),
        sa.CheckConstraint('event_retention_days > 0', name='ck_org_settings_event_retention'),
        # 0 = never remove inactive devices (as DEVICE_RETENTION_DAYS)
        sa.CheckConstraint('device_retention_days >= 0', name='ck_org_settings_device_retention'),
        sa.CheckConstraint('audit_retention_days > 0', name='ck_org_settings_audit_retention'),
    )
    # Global: security events without an organisation. No tenant data here
    # (no device hashes, hosts, rule ids or organisation names).
    op.create_table(
        'security_log',
        sa.Column('id', sa.BigInteger(), sa.Identity(always=False), primary_key=True),
        sa.Column('ts', TS, nullable=False, server_default=sa.func.now()),
        sa.Column(
            'user_id',
            UUID,
            sa.ForeignKey('users.id', name='fk_security_log_user', ondelete='SET NULL'),
            nullable=True,
        ),
        sa.Column('ip_address', sa.String(45), nullable=True),
        sa.Column('action', sa.String(64), nullable=False),
        sa.Column('reason_code', sa.String(64), nullable=True),
    )


def _refuse_with_several_orgs(conn) -> None:
    orgs = conn.execute(sa.text('SELECT count(*) FROM organizations')).scalar()
    if orgs > 1:
        raise RuntimeError(
            f'Downgrade refused: {orgs} organisations exist; revisions before 0.3 can hold only one. '
            'Restore the dump taken before the update instead.'
        )


def downgrade() -> None:
    conn = op.get_bind()
    _refuse_with_several_orgs(conn)
    op.drop_table('security_log')
    for table in NEW_TENANT_TABLES:
        op.drop_table(table)
    op.drop_table('delegations')
    # Dropping the column drops its foreign key; no rewrite
    for table in TENANT_TABLES:
        op.drop_column(table, 'org_id')
    op.drop_table('organizations')
