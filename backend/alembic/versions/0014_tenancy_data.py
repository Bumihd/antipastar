"""Multi-tenancy: role assignments and settings of the default organisation

Revision ID: 0014_tenancy_data
Revises: 0013_tenancy_tables
Create Date: 2026-12-14 00:00:00

- Every user except viewers gets one org-scoped assignment of users.role in
  the default organisation (inactive users too). Viewers get no org-wide
  assignment (ADR section 3: viewer only with group or device scope); every
  viewer_device_assignments row becomes a device-scoped viewer assignment.
- org_settings row of the default organisation (NULL = deployment values).
- The org_id default of the existing tenant tables changes from the literal
  id of the default organisation to the organisation of the transaction
  context (app.org_id). An insert without context fails (NOT NULL).

users.role and viewer_device_assignments stay the source of truth until the
roles block; nothing is deleted. Idempotent: a second run adds nothing.
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = '0014_tenancy_data'
down_revision: str | None = '0013_tenancy_tables'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Same list as in 0013 (revisions are frozen, so no import)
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

ORG_CONTEXT_DEFAULT = "NULLIF(current_setting('app.org_id', true), '')::uuid"


def _default_org(conn) -> str:
    return str(conn.execute(sa.text('SELECT id FROM organizations WHERE is_default')).scalar_one())


def upgrade() -> None:
    conn = op.get_bind()
    org = _default_org(conn)

    # One org-wide assignment per non-viewer user; a user who already has one
    # (second run) is skipped, even if users.role changed in between
    conn.execute(
        sa.text("""
            INSERT INTO role_assignments (id, user_id, org_id, role, scope_type, scope_id, granted_at)
            SELECT gen_random_uuid(), u.id, :org, u.role, 'org', NULL, u.created_at
              FROM users u
             WHERE u.role <> 'viewer'
               AND NOT EXISTS (SELECT 1 FROM role_assignments ra
                                WHERE ra.org_id = :org AND ra.user_id = u.id AND ra.scope_type = 'org')
        """),
        {'org': org},
    )
    conn.execute(
        sa.text("""
            INSERT INTO role_assignments (id, user_id, org_id, role, scope_type, scope_id, granted_by, granted_at)
            SELECT gen_random_uuid(), v.user_id, v.org_id, 'viewer', 'device', v.device_id,
                   v.assigned_by, v.assigned_at
              FROM viewer_device_assignments v
            ON CONFLICT DO NOTHING
        """)
    )
    conn.execute(sa.text('INSERT INTO org_settings (org_id) VALUES (:org) ON CONFLICT DO NOTHING'), {'org': org})

    for table in TENANT_TABLES:
        op.execute(f'ALTER TABLE {table} ALTER COLUMN org_id SET DEFAULT {ORG_CONTEXT_DEFAULT}')


def downgrade() -> None:
    conn = op.get_bind()
    orgs = conn.execute(sa.text('SELECT count(*) FROM organizations')).scalar()
    if orgs > 1:
        raise RuntimeError(
            f'Downgrade refused: {orgs} organisations exist; revisions before 0.3 can hold only one. '
            'Restore the dump taken before the update instead.'
        )
    org = _default_org(conn)
    # Derived rows only: users.role and viewer_device_assignments are unchanged
    conn.execute(sa.text('DELETE FROM role_assignments WHERE org_id = :org'), {'org': org})
    conn.execute(sa.text('DELETE FROM org_settings WHERE org_id = :org'), {'org': org})
    for table in TENANT_TABLES:
        op.execute(f"ALTER TABLE {table} ALTER COLUMN org_id SET DEFAULT '{org}'::uuid")
