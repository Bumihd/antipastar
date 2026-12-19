"""SIEM documents with the new product name

Revision ID: 0018_siem_names
Revises: 0017_auth
Create Date: 2026-12-19 00:00:00

The SIEM document carries the product name (app/siem/schema.py). Until here
it was the former name Pastegate; the application now renders the new one.
Data only, no schema change:

- siem_outbox.payload (every status): top-level key 'pastegate' →
  'antipastar', event.module, event.dataset ('pastegate.paste' / '.test'),
  observer.vendor and observer.product, and the fields of the test event
  (message, tags, device hash 'pastegate-test'). Queued rows are delivered
  with the new names.
- siem_integrations.config: a stored value equal to the former default
  (syslog app_name 'pastegate', Sentinel stream_name 'Custom-PastegateEvents')
  becomes the new default. Other values are left alone.

Idempotent (every update matches only rows that still carry the old value).
Runs as the owner with app.maintenance on (env.py), so row-level security
lets it see the rows of every organisation. Downgrade reverses both.
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = '0018_siem_names'
down_revision: str | None = '0017_auth'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

OLD_KEY, NEW_KEY = 'pastegate', 'antipastar'
# (path in the payload, old value, new value); the product key is renamed first
PAYLOAD_VALUES = [
    ('{event,module}', 'pastegate', 'antipastar'),
    ('{event,dataset}', 'pastegate.paste', 'antipastar.paste'),
    ('{event,dataset}', 'pastegate.test', 'antipastar.test'),
    ('{observer,vendor}', 'Pastegate', 'Antipastar'),
    ('{observer,product}', 'Pastegate', 'Antipastar'),
    ('{message}', 'Pastegate test event (no real data)', 'Antipastar test event (no real data)'),
    ('{%s,device_hash}', 'pastegate-test', 'antipastar-test'),
]
TEST_TAGS = ('["pastegate-test"]', '["antipastar-test"]')
# (kind, config field, old default, new default)
CONFIG_VALUES = [
    ('syslog', 'app_name', 'pastegate', 'antipastar'),
    ('sentinel', 'stream_name', 'Custom-PastegateEvents', 'Custom-AntipastarEvents'),
]


def _rename(conn, old_key: str, new_key: str, forward: bool) -> None:
    conn.execute(
        sa.text(
            'UPDATE siem_outbox SET payload = (payload - CAST(:old AS text)) '
            '|| jsonb_build_object(CAST(:new AS text), payload -> CAST(:old AS text)) '
            'WHERE payload ? :old AND NOT payload ? :new'
        ),
        {'old': old_key, 'new': new_key},
    )
    for path, old, new in PAYLOAD_VALUES:
        path = path % new_key if '%s' in path else path
        before, after = (old, new) if forward else (new, old)
        conn.execute(
            sa.text(
                'UPDATE siem_outbox '
                'SET payload = jsonb_set(payload, CAST(:path AS text[]), to_jsonb(CAST(:after AS text))) '
                'WHERE payload #>> CAST(:path AS text[]) = :before'
            ),
            {'path': path, 'before': before, 'after': after},
        )
    before, after = TEST_TAGS if forward else TEST_TAGS[::-1]
    conn.execute(
        sa.text(
            "UPDATE siem_outbox SET payload = jsonb_set(payload, '{tags}', CAST(:after AS jsonb)) "
            "WHERE payload -> 'tags' = CAST(:before AS jsonb)"
        ),
        {'before': before, 'after': after},
    )
    for kind, field, old, new in CONFIG_VALUES:
        before, after = (old, new) if forward else (new, old)
        conn.execute(
            sa.text(
                'UPDATE siem_integrations SET config = jsonb_set(config, ARRAY[CAST(:field AS text)], '
                'to_jsonb(CAST(:after AS text))) WHERE kind = :kind AND config ->> :field = :before'
            ),
            {'kind': kind, 'field': field, 'before': before, 'after': after},
        )


def upgrade() -> None:
    _rename(op.get_bind(), OLD_KEY, NEW_KEY, forward=True)


def downgrade() -> None:
    _rename(op.get_bind(), NEW_KEY, OLD_KEY, forward=False)
