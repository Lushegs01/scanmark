#!/usr/bin/env python
"""
ScanMark database migrations — the explicit deployment step.

    python migrate.py upgrade            apply every pending revision
    python migrate.py upgrade <rev>      ...up to a specific revision
    python migrate.py check              exit 0 if current, 1 if not (no writes)
    python migrate.py current            print the database's revision
    python migrate.py history            list revisions, newest first
    python migrate.py downgrade <rev>    step back (only where a revision allows it)
    python migrate.py sql                print the upgrade SQL without running it
    python migrate.py revision -m "..."  create a new revision file

Run it with the same DATABASE_URL as the web process, BEFORE that process
starts serving the new release (Render: Pre-Deploy Command; Heroku: the
Procfile `release:` line; elsewhere: the deploy pipeline). See MIGRATIONS.md.

It never imports app.py, so it starts no background threads and needs no
SECRET_KEY, Redis or mail configuration.
"""
import argparse
import sys

import schema_version


def main(argv=None):
    parser = argparse.ArgumentParser(prog='migrate.py', description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest='command', required=True)
    up = sub.add_parser('upgrade')
    up.add_argument('revision', nargs='?', default='head')
    down = sub.add_parser('downgrade')
    down.add_argument('revision')
    sub.add_parser('check')
    sub.add_parser('current')
    sub.add_parser('history')
    sub.add_parser('sql')
    rev = sub.add_parser('revision')
    rev.add_argument('-m', '--message', required=True)
    rev.add_argument('--autogenerate', action='store_true')
    args = parser.parse_args(argv)

    from alembic import command
    from sqlalchemy import create_engine

    url = schema_version.database_url()
    redacted = url.split('@')[-1] if '@' in url else url

    if args.command == 'upgrade':
        before = _status(url)
        print(f'[migrate] database: {redacted}')
        print(f'[migrate] before: {before.state} {", ".join(before.database) or "-"}')
        try:
            schema_version.upgrade(url, args.revision)
        except Exception as error:   # noqa: BLE001 — reported, then non-zero exit
            after = _status(url)
            print(f'[migrate] FAILED: {type(error).__name__}: {error}', file=sys.stderr)
            print(f'[migrate] the database is at: {", ".join(after.database) or "no version"} '
                  f'({after.state}). PostgreSQL rolled the failed revision back; '
                  'fix the cause and run upgrade again.', file=sys.stderr)
            return 1
        after = _status(url)
        print(f'[migrate] after: {after.state} {", ".join(after.database)}')
        return 0

    if args.command == 'downgrade':
        try:
            schema_version.downgrade(args.revision, url)
        except Exception as error:   # noqa: BLE001
            print(f'[migrate] downgrade refused/failed: {error}', file=sys.stderr)
            return 1
        print(f'[migrate] now at: {", ".join(_status(url).database) or "base"}')
        return 0

    if args.command == 'check':
        status = _status(url)
        print(status.describe())
        return 0 if status.ok else 1

    if args.command == 'current':
        status = _status(url)
        print(f'{", ".join(status.database) or "(no version)"}  [{status.state}; '
              f'code expects {", ".join(status.expected)}]')
        return 0

    config = schema_version.alembic_config(url)
    if args.command == 'history':
        command.history(config, verbose=False)
        return 0
    if args.command == 'sql':
        # Offline: print SQL without running it. Only what can be decided
        # without reading the database: a fresh install, or the revisions
        # after the one recorded. Adopting a pre-versioning database inspects
        # it step by step, so it cannot be previewed — back up and run
        # `upgrade`, which reports every change it makes.
        status = _status(url)
        if status.state == 'unversioned':
            print('[migrate] this database predates versioned migrations; its '
                  'adoption depends on what it contains and cannot be rendered '
                  'as SQL. Back it up and run `python migrate.py upgrade`.',
                  file=sys.stderr)
            return 1
        if status.state == 'unknown':
            print(f'[migrate] {status.describe()}', file=sys.stderr)
            return 1
        if status.state == 'current':
            print('-- nothing to do: the database is at '
                  f'{", ".join(status.database)}')
            return 0
        start = f'{status.database[0]}:' if status.database else ''
        command.upgrade(config, f'{start}head', sql=True)
        return 0
    if args.command == 'revision':
        if args.autogenerate:
            engine = create_engine(url)
            try:
                with engine.connect() as connection:
                    config.attributes['connection'] = connection
                    command.revision(config, message=args.message, autogenerate=True)
            finally:
                engine.dispose()
        else:
            command.revision(config, message=args.message)
        return 0
    return 2


def _status(url):
    from sqlalchemy import create_engine
    engine = create_engine(url)
    try:
        return schema_version.schema_status(engine)
    finally:
        engine.dispose()


if __name__ == '__main__':
    sys.exit(main())
