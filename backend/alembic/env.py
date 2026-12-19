import os
import sys
from logging.config import fileConfig

from sqlalchemy import create_engine, pool, text

from alembic import context

# Add the backend directory to sys.path so "app.*" is importable
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.core.database import Base
from app.core.migrations import migration_url

# Import models so Base.metadata is complete
from app.models.models import *  # noqa: F401, F403

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# The owner login: from `app.cli migrate --url-stdin`, else MIGRATION_DATABASE_URL,
# else DATABASE_URL (app.core.migrations.migration_url). Not through
# set_main_option: '%' in a password would be read as interpolation.
URL = migration_url()

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    context.configure(
        url=URL,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={'paramstyle': 'named'},
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    connectable = create_engine(URL, poolclass=pool.NullPool)
    with connectable.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            # Row-level security is forced for the owner too (0016_rls): the
            # owner_maintenance policy lets migrations see every organisation
            connection.execute(text("SELECT set_config('app.maintenance', 'on', true)"))
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
