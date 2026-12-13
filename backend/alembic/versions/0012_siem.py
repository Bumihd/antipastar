"""SIEM integrations and outbox

Revision ID: 0012_siem
Revises: 0011_event_client_id
Create Date: 2026-10-27 00:00:00

siem_integrations holds the destinations (syslog, sentinel, file) with their
secrets encrypted by INTEGRATIONS_KEY. siem_outbox is the transactional outbox:
one row per event and destination, written in the ingest transaction and
delivered by the worker. No FK to paste_events (retention deletes events
independently of delivery). The "severity" enum type already exists.

audit_log gets actor_kind ('user' | 'system'): system actions (CLI, worker)
have no actor_id. A 'user' entry still requires one.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = '0012_siem'
down_revision: str | None = '0011_event_client_id'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    severity = postgresql.ENUM('critical', 'high', 'medium', 'low', name='severity', create_type=False)
    op.create_table(
        'siem_integrations',
        sa.Column('id', postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column('name', sa.String(length=80), nullable=False),
        sa.Column('kind', sa.String(length=16), nullable=False),
        sa.Column('enabled', sa.Boolean(), nullable=False, server_default='false'),
        sa.Column('config', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.Column('secrets_enc', postgresql.JSONB(), nullable=False, server_default='{}'),
        sa.Column('min_severity', severity, nullable=False, server_default='low'),
        sa.Column('actions', postgresql.JSONB(), nullable=False),
        sa.Column('include_url_hash', sa.Boolean(), nullable=False, server_default='false'),
        sa.Column('schema_major', sa.Integer(), nullable=False, server_default='1'),
        sa.Column('last_success_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_error_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_error', sa.String(length=512), nullable=True),
        sa.Column('consecutive_failures', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('backoff_until', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column(
            'created_by', postgresql.UUID(as_uuid=True), sa.ForeignKey('users.id', ondelete='SET NULL'), nullable=True
        ),
        sa.UniqueConstraint('name', name='uq_siem_integrations_name'),
        if_not_exists=True,
    )
    op.create_table(
        'siem_outbox',
        sa.Column('id', sa.BigInteger(), primary_key=True),
        sa.Column(
            'integration_id',
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey('siem_integrations.id', ondelete='CASCADE'),
            nullable=False,
        ),
        sa.Column('event_id', postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column('payload', postgresql.JSONB(), nullable=False),
        sa.Column('status', sa.String(length=16), nullable=False, server_default='pending'),
        sa.Column('attempts', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('refusals', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('next_attempt_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('lease_until', sa.DateTime(timezone=True), nullable=True),
        sa.Column('last_error', sa.String(length=512), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('delivered_at', sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint('integration_id', 'event_id', name='uq_siem_outbox_integration_event'),
        sa.CheckConstraint("status IN ('pending', 'delivered', 'dead')", name='ck_siem_outbox_status'),
        if_not_exists=True,
    )
    op.create_index(
        'ix_siem_outbox_due',
        'siem_outbox',
        ['integration_id', 'next_attempt_at'],
        postgresql_where=sa.text("status = 'pending'"),
        if_not_exists=True,
    )
    op.create_index('ix_siem_outbox_status_created', 'siem_outbox', ['status', 'created_at'], if_not_exists=True)

    # Idempotent like the tables above (app.core.migrations may run it again on
    # an adopted schema). Existing rows get 'user' through the server default.
    op.execute("ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS actor_kind VARCHAR(16) NOT NULL DEFAULT 'user'")
    op.alter_column('audit_log', 'actor_id', existing_type=postgresql.UUID(as_uuid=True), nullable=True)
    for name, check in (
        ('ck_audit_log_actor_kind', "actor_kind IN ('user', 'system')"),
        ('ck_audit_log_user_actor', "actor_kind <> 'user' OR actor_id IS NOT NULL"),
    ):
        op.execute(f'ALTER TABLE audit_log DROP CONSTRAINT IF EXISTS {name}')
        op.create_check_constraint(name, 'audit_log', check)


def downgrade() -> None:
    # Before 0012 every entry needed a user. Audit entries are never deleted
    # to make a downgrade possible – refuse instead.
    system_entries = op.get_bind().execute(sa.text('SELECT count(*) FROM audit_log WHERE actor_id IS NULL')).scalar()
    if system_entries:
        raise RuntimeError(
            f'audit_log has {system_entries} system entr(y/ies) without a user; revisions '
            'before 0012_siem cannot store them. Downgrade refused – audit entries are not deleted.'
        )
    op.drop_constraint('ck_audit_log_user_actor', 'audit_log', type_='check')
    op.drop_constraint('ck_audit_log_actor_kind', 'audit_log', type_='check')
    op.alter_column('audit_log', 'actor_id', existing_type=postgresql.UUID(as_uuid=True), nullable=False)
    op.drop_column('audit_log', 'actor_kind')
    op.drop_table('siem_outbox')
    op.drop_table('siem_integrations')
