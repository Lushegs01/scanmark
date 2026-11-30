"""
Versioned schema management for ScanMark.

Schema changes are Alembic revisions under ``migrations/versions``. They are
applied by an explicit deployment step (``python migrate.py upgrade``), never
by importing the application. The web process only *checks* the version at
boot and refuses to serve against a schema it was not written for.

Why the split matters here. The application used to run ~650 lines of DDL,
table rebuilds and data backfills on every import: every gunicorn boot, every
CI step, every management shell. That meant

  * a schema change happened whenever any process started, not when an
    operator decided to deploy;
  * two instances booting together raced each other through the same ALTERs;
  * a full-table duplicate-attendance scan ran on every restart, growing with
    the attendance table;
  * nothing recorded which schema a database was actually on, so "has this
    database been upgraded?" could only be answered by reading it.

This module is deliberately free of Flask and of ``app.py``: the migration
CLI, the Alembic environment, the test suite and the web process all import
it, and none of them should have to construct the application to learn what
schema a database is on.
"""
from __future__ import annotations

import contextlib
import os
from dataclasses import dataclass

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import Connection, Engine, make_url

APP_ROOT = os.path.dirname(os.path.abspath(__file__))
ALEMBIC_INI = os.path.join(APP_ROOT, 'alembic.ini')

#: Arbitrary, fixed key for pg_advisory_lock. Two `migrate.py upgrade` runs
#: (two instances' pre-deploy hooks, or an operator and a pipeline) queue on
#: it instead of interleaving DDL.
MIGRATION_ADVISORY_LOCK_KEY = 7_302_411_920_118


class SchemaVersionError(RuntimeError):
    """The database is not on the schema this release of the code expects."""


def database_url(raw=None):
    """
    The SQLAlchemy URL for this deployment, resolved exactly as app.py does.

    * ``postgres://`` (Heroku/Render spelling) becomes ``postgresql://``.
    * No DATABASE_URL means the development SQLite file, which
      Flask-SQLAlchemy places in the app's ``instance/`` folder — so a
      relative SQLite path is resolved against that folder here too.
      Otherwise the migration CLI and the web process would quietly be
      looking at two different files.
    """
    url = (raw if raw is not None else os.environ.get('DATABASE_URL')) or ''
    url = url.strip()
    if url.startswith('postgres://'):
        url = url.replace('postgres://', 'postgresql://', 1)
    if not url:
        url = 'sqlite:///scanmark_v2.db'
    parsed = make_url(url)
    if parsed.get_backend_name() == 'sqlite':
        database = parsed.database
        if database and database != ':memory:' and not os.path.isabs(database):
            instance = os.path.join(APP_ROOT, 'instance')
            os.makedirs(instance, exist_ok=True)
            parsed = parsed.set(database=os.path.join(instance, database))
            url = parsed.render_as_string(hide_password=False)
    return url


def alembic_config(url=None, connection=None):
    """An Alembic Config pointed at this repository's migrations."""
    from alembic.config import Config

    config = Config(ALEMBIC_INI)
    config.set_main_option('script_location', os.path.join(APP_ROOT, 'migrations'))
    # Stored as an attribute rather than in the ini, so a password containing
    # '%' is not run through ConfigParser interpolation.
    config.attributes['scanmark_url'] = database_url(url)
    if connection is not None:
        config.attributes['connection'] = connection
    return config


def script_heads():
    """The head revision(s) this checkout of the code expects."""
    from alembic.script import ScriptDirectory
    return tuple(sorted(ScriptDirectory.from_config(alembic_config()).get_heads()))


def known_revisions():
    from alembic.script import ScriptDirectory
    script = ScriptDirectory.from_config(alembic_config())
    return {revision.revision for revision in script.walk_revisions()}


def database_heads(connection: Connection):
    """The revision(s) recorded in the database; () for an unversioned one."""
    from alembic.runtime.migration import MigrationContext
    return tuple(sorted(MigrationContext.configure(connection).get_current_heads()))


#: Tables whose presence means "a ScanMark database", versioned or not.
_CORE_TABLES = ('user', 'course', 'attendance')


@dataclass(frozen=True)
class SchemaStatus:
    state: str           # 'current' | 'pending' | 'unversioned' | 'empty' | 'unknown'
    database: tuple
    expected: tuple

    @property
    def ok(self):
        return self.state == 'current'

    def describe(self):
        db = ', '.join(self.database) or 'none'
        want = ', '.join(self.expected) or 'none'
        hint = ('Run `python migrate.py upgrade` (from the ScanMark directory, '
                'with the same DATABASE_URL) before starting the web process.')
        if self.state == 'current':
            return f'Database schema is at {db} (current).'
        if self.state == 'empty':
            return f'The database has no ScanMark schema yet. {hint}'
        if self.state == 'unversioned':
            return ('The database holds ScanMark tables but predates versioned '
                    'migrations, so its schema cannot be trusted to match this '
                    f'release. {hint} The first upgrade adopts it in place and '
                    'keeps every existing row.')
        if self.state == 'pending':
            return (f'The database schema is at {db} but this release expects '
                    f'{want}: migrations are pending. {hint}')
        return (f'The database schema is at {db}, which this release of the '
                f'code does not know (expected {want}). It was probably '
                'migrated by a NEWER release; deploy that release, or downgrade '
                'the database deliberately. Set SCANMARK_ALLOW_NEWER_SCHEMA=true '
                'only for a planned rollback across expand-only migrations.')


def schema_status(engine_or_connection):
    """
    Read-only: compare the database's recorded revision with the code's.

    Issues only SELECTs. Safe to call from every web worker at boot.
    """
    expected = script_heads()

    def _inspect(connection):
        present = database_heads(connection)
        if present:
            if present == expected:
                return SchemaStatus('current', present, expected)
            known = known_revisions()
            if all(revision in known for revision in present):
                return SchemaStatus('pending', present, expected)
            return SchemaStatus('unknown', present, expected)
        tables = set(inspect(connection).get_table_names())
        if any(table in tables for table in _CORE_TABLES):
            return SchemaStatus('unversioned', (), expected)
        return SchemaStatus('empty', (), expected)

    if isinstance(engine_or_connection, Connection):
        return _inspect(engine_or_connection)
    with engine_or_connection.connect() as connection:
        return _inspect(connection)


def _truthy(name):
    return (os.environ.get(name) or '').strip().lower() in ('1', 'true', 'yes', 'on')


def require_current_schema(engine: Engine):
    """
    Raise SchemaVersionError unless the database is on this release's head.

    The one permitted exception is a database AHEAD of the code, and only
    with SCANMARK_ALLOW_NEWER_SCHEMA=true: that is the window of a planned
    rollback across expand-only migrations, which an operator chooses.
    """
    status = schema_status(engine)
    if status.ok:
        return status
    if status.state == 'unknown' and _truthy('SCANMARK_ALLOW_NEWER_SCHEMA'):
        return status
    raise SchemaVersionError(status.describe())


@contextlib.contextmanager
def _migration_connection(url):
    """
    One connection for the whole run, holding the migration advisory lock on
    PostgreSQL so concurrent runs queue rather than interleave.
    """
    engine = create_engine(url, future=True)
    try:
        with engine.connect() as connection:
            if connection.dialect.name == 'sqlite':
                # A table rebuild renames the original; with foreign keys
                # enforced SQLite rewrites every child table's REFERENCES to
                # the temporary name, whatever legacy_alter_table says. The
                # pragma only takes effect outside a transaction, so it is set
                # here, before Alembic begins one. (A process that also
                # imported app.py has it ON for every SQLite engine.) The
                # rebuild verifies integrity itself with foreign_key_check.
                connection.exec_driver_sql('PRAGMA foreign_keys=OFF')
                connection.commit()
            if connection.dialect.name == 'postgresql':
                connection.execute(text('SELECT pg_advisory_lock(:key)'),
                                   {'key': MIGRATION_ADVISORY_LOCK_KEY})
                connection.commit()
                # DDL takes ACCESS EXCLUSIVE locks. If a long transaction is
                # holding the table, an ALTER that waits forever also blocks
                # every query queued behind it — the whole class's scans. Give
                # up instead, roll back cleanly, and let the operator retry.
                connection.execute(text("SELECT set_config('lock_timeout', :v, false)"),
                                   {'v': os.environ.get('MIGRATION_LOCK_TIMEOUT', '15s')})
                connection.commit()
            try:
                yield connection
            finally:
                if connection.dialect.name == 'postgresql':
                    with contextlib.suppress(Exception):
                        connection.rollback()
                    connection.execute(text('SELECT pg_advisory_unlock(:key)'),
                                       {'key': MIGRATION_ADVISORY_LOCK_KEY})
                    connection.commit()
    finally:
        engine.dispose()


def upgrade(url=None, revision='head'):
    from alembic import command
    url = database_url(url)
    with _migration_connection(url) as connection:
        command.upgrade(alembic_config(url, connection), revision)
        connection.commit()


def downgrade(revision, url=None):
    from alembic import command
    url = database_url(url)
    with _migration_connection(url) as connection:
        command.downgrade(alembic_config(url, connection), revision)
        connection.commit()
