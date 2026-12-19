# Schema helpers for the test database. The schema comes from the Alembic
# migrations (like a real install), not from Base.metadata.create_all():
# row-level security, policies, functions and grants exist only there.
#
# owner_engine is the owner login (TEST_DATABASE_URL): schema setup, cleanup
# and checks that must see every organisation. Its transactions run with
# app.maintenance = 'on' (policy owner_maintenance of 0016_rls), like the
# migrations. The app itself uses the application login.
#
# Import only after conftest has set the URLs.

from sqlalchemy import create_engine, event, text

from alembic import command
from app.core import keys, migrations, tenancy
from app.core.config import get_settings

owner_engine = create_engine(get_settings().migration_url, pool_size=2)


@event.listens_for(owner_engine, 'begin')
def _maintenance(conn) -> None:
    conn.execute(text("SELECT set_config('app.maintenance', 'on', true)"))


# Objects in schema public owned by the connected role (the schema itself
# belongs to postgres and is never dropped).
_OWNED = "n.nspname = 'public' AND pg_get_userbyid({owner}) = current_user"


def drop_schema() -> None:
    """Drop every table (incl. alembic_version), view, sequence, function and type
    of the current role in schema public."""
    with owner_engine.begin() as conn:
        for kind, query in (
            (
                'TABLE',
                'SELECT quote_ident(c.relname) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace '
                f"WHERE c.relkind IN ('r', 'p') AND {_OWNED.format(owner='c.relowner')}",
            ),
            (
                'VIEW',
                'SELECT quote_ident(c.relname) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace '
                f"WHERE c.relkind = 'v' AND {_OWNED.format(owner='c.relowner')}",
            ),
            (
                'SEQUENCE',
                'SELECT quote_ident(c.relname) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace '
                f"WHERE c.relkind = 'S' AND {_OWNED.format(owner='c.relowner')}",
            ),
            (
                'ROUTINE',
                'SELECT p.oid::regprocedure::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace '
                f"WHERE p.prokind IN ('f', 'p') AND {_OWNED.format(owner='p.proowner')}",
            ),
            (
                'TYPE',
                'SELECT quote_ident(t.typname) FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace '
                # Enums, domains and standalone composite types (their typrelid is a
                # relation of kind 'c'; row types of tables are dropped with the table)
                "WHERE (t.typtype IN ('e', 'd') OR (t.typtype = 'c' AND EXISTS ("
                "SELECT 1 FROM pg_class r WHERE r.oid = t.typrelid AND r.relkind = 'c'))) "
                f'AND {_OWNED.format(owner="t.typowner")}',
            ),
        ):
            # Re-read per kind: CASCADE of an earlier statement may have dropped some
            for (name,) in conn.execute(text(query)).all():
                conn.execute(text(f'DROP {kind} IF EXISTS {name} CASCADE'))
    # The next schema gets a new default organisation
    tenancy.reset_default_org_cache()


def upgrade_head() -> None:
    """Schema at head plus the data keys, as `app.cli migrate` leaves it."""
    command.upgrade(migrations.alembic_config(), 'head')
    tenancy.reset_default_org_cache()
    with owner_engine.begin() as conn:
        keys.ensure_org_keys(conn)
