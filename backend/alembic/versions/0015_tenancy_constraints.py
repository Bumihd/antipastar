"""Multi-tenancy: composite foreign keys and per-organisation uniques

Revision ID: 0015_tenancy_constraints
Revises: 0014_tenancy_data
Create Date: 2026-12-14 00:00:00

- Unique (org_id, id) on the referenced tenant tables, and foreign keys that
  include org_id instead of the single-column ones: a row can never point
  into another organisation. The on-delete behaviour stays as before.
- api_keys.parent_id stays a single-column foreign key: a composite key with
  ON DELETE SET NULL would also set org_id to NULL (PostgreSQL 14 has no
  column list for SET NULL).
- Uniques per organisation instead of global ones: devices.device_hash,
  domain_rules.pattern, siem_integrations.name. api_keys.key_hash and
  access_tokens.token_hash stay global: they are looked up before the
  organisation is known.
- Indexes with org_id first for the lists that filter by organisation.

Not idempotent: never re-run by the adoption of unstamped schemas.
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = '0015_tenancy_constraints'
down_revision: str | None = '0014_tenancy_data'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

PARENTS = ('devices', 'paste_events', 'siem_integrations', 'groups')

# (name, table, column, parent, ondelete): the column and the parent's id,
# both together with org_id
COMPOSITE_FKS = (
    ('fk_paste_events_device', 'paste_events', 'device_id', 'devices', None),
    ('fk_event_findings_event', 'event_findings', 'event_id', 'paste_events', None),
    ('fk_viewer_device_assignments_device', 'viewer_device_assignments', 'device_id', 'devices', None),
    ('fk_siem_outbox_integration', 'siem_outbox', 'integration_id', 'siem_integrations', 'CASCADE'),
    ('fk_device_groups_device', 'device_groups', 'device_id', 'devices', 'CASCADE'),
    ('fk_device_groups_group', 'device_groups', 'group_id', 'groups', 'CASCADE'),
    ('fk_device_tokens_device', 'device_tokens', 'device_id', 'devices', 'CASCADE'),
)

# Single-column foreign keys of 0.2 replaced above (name in 0.2, table, column, parent, ondelete)
OLD_FKS = (
    ('paste_events_device_id_fkey', 'paste_events', 'device_id', 'devices', None),
    ('event_findings_event_id_fkey', 'event_findings', 'event_id', 'paste_events', None),
    ('viewer_device_assignments_device_id_fkey', 'viewer_device_assignments', 'device_id', 'devices', None),
    ('siem_outbox_integration_id_fkey', 'siem_outbox', 'integration_id', 'siem_integrations', 'CASCADE'),
)

# (per-org name, table, column, global name in 0.2)
UNIQUES = (
    ('uq_devices_org_hash', 'devices', 'device_hash', 'devices_device_hash_key'),
    ('uq_domain_rules_org_pattern', 'domain_rules', 'pattern', 'uq_domain_rules_pattern'),
    ('uq_siem_integrations_org_name', 'siem_integrations', 'name', 'uq_siem_integrations_name'),
)

INDEXES = (
    ('ix_paste_events_org_ts', 'paste_events', ['org_id', 'ts']),
    ('ix_devices_org_last_seen', 'devices', ['org_id', 'last_seen']),
)


def _drop_fk(table: str, column: str, parent: str) -> None:
    """Drop the single-column foreign key whatever its name: schemas created by
    create_all() of an old container may name it differently."""
    for fk in sa.inspect(op.get_bind()).get_foreign_keys(table):
        if fk['constrained_columns'] == [column] and fk['referred_table'] == parent:
            op.drop_constraint(fk['name'], table, type_='foreignkey')


def _drop_unique(table: str, column: str) -> None:
    for uq in sa.inspect(op.get_bind()).get_unique_constraints(table):
        if uq['column_names'] == [column]:
            op.drop_constraint(uq['name'], table, type_='unique')


def upgrade() -> None:
    for parent in PARENTS:
        op.create_unique_constraint(f'uq_{parent}_org_id_id', parent, ['org_id', 'id'])

    for _, table, column, parent, _ in OLD_FKS:
        _drop_fk(table, column, parent)
    for name, table, column, parent, ondelete in COMPOSITE_FKS:
        op.create_foreign_key(name, table, parent, ['org_id', column], ['org_id', 'id'], ondelete=ondelete)

    for name, table, column, _ in UNIQUES:
        _drop_unique(table, column)
        op.create_unique_constraint(name, table, ['org_id', column])

    for name, table, columns in INDEXES:
        op.create_index(name, table, columns)


def downgrade() -> None:
    orgs = op.get_bind().execute(sa.text('SELECT count(*) FROM organizations')).scalar()
    if orgs > 1:
        raise RuntimeError(
            f'Downgrade refused: {orgs} organisations exist; revisions before 0.3 can hold only one. '
            'Restore the dump taken before the update instead.'
        )
    for name, table, _ in INDEXES:
        op.drop_index(name, table_name=table)

    for name, table, column, old_name in UNIQUES:
        op.drop_constraint(name, table, type_='unique')
        op.create_unique_constraint(old_name, table, [column])

    for name, table, *_ in COMPOSITE_FKS:
        op.drop_constraint(name, table, type_='foreignkey')
    for old_name, table, column, parent, ondelete in OLD_FKS:
        op.create_foreign_key(old_name, table, parent, [column], ['id'], ondelete=ondelete)

    for parent in PARENTS:
        op.drop_constraint(f'uq_{parent}_org_id_id', parent, type_='unique')
