"""
Alembic environment for ScanMark.

Run through `python migrate.py ...` (preferred) or `alembic -c alembic.ini ...`.
Imports only models.py — never app.py — so migrating a database never boots
the web application, starts a background thread or opens a Redis connection.
"""
import os
import sys

from alembic import context
from sqlalchemy import create_engine

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import schema_version  # noqa: E402
from models import db  # noqa: E402

config = context.config
target_metadata = db.metadata


def _url():
    return config.attributes.get('scanmark_url') or schema_version.database_url()


def _configure(connection):
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        # SQLite cannot ALTER most things in place; batch mode rebuilds the
        # table when a future revision needs to.
        render_as_batch=connection.dialect.name == 'sqlite',
        compare_type=True,
        # Each revision commits on its own, so a failure in revision N leaves
        # the database cleanly at N-1 (recorded in alembic_version) rather
        # than somewhere undocumented in between.
        transaction_per_migration=True,
    )


def run_migrations_offline():
    """`--sql` mode: emit the SQL for review instead of executing it."""
    context.configure(url=_url(), target_metadata=target_metadata,
                      literal_binds=True, dialect_opts={'paramstyle': 'named'})
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online():
    connection = config.attributes.get('connection')
    if connection is not None:
        _configure(connection)
        with context.begin_transaction():
            context.run_migrations()
        return

    engine = create_engine(_url(), future=True)
    try:
        with engine.connect() as connection:
            _configure(connection)
            with context.begin_transaction():
                context.run_migrations()
    finally:
        engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
