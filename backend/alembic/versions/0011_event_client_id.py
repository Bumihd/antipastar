"""Client event ID for idempotent ingest

Revision ID: 0011_event_client_id
Revises: 0010_setup_state
Create Date: 2026-12-12 00:00:00

The extension sends a random UUID (event_id) with every event. It is stored in
paste_events.client_event_id with a unique index per device, so a batch that
is retried after a lost response is not stored or counted twice. Events of
older extensions have no ID (NULL) and are never treated as duplicates.
Idempotent (IF NOT EXISTS), so it may run again on an adopted schema.
"""

from collections.abc import Sequence

from alembic import op

revision: str = '0011_event_client_id'
down_revision: str | None = '0010_setup_state'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute('ALTER TABLE paste_events ADD COLUMN IF NOT EXISTS client_event_id UUID')
    op.execute(
        'CREATE UNIQUE INDEX IF NOT EXISTS uq_paste_events_device_client_event '
        'ON paste_events (device_id, client_event_id)'
    )


def downgrade() -> None:
    op.execute('DROP INDEX IF EXISTS uq_paste_events_device_client_event')
    op.execute('ALTER TABLE paste_events DROP COLUMN IF EXISTS client_event_id')
