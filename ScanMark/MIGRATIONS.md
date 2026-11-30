# Database migrations

ScanMark's schema is versioned with [Alembic](https://alembic.sqlalchemy.org/).
Every schema change is a revision file in `migrations/versions/`, applied by an
explicit deployment step. **Importing or starting the application never changes
the schema**: the web process only *reads* the database's recorded revision at
boot and refuses to start if it is not the revision the code expects.

| Piece | What it is |
|---|---|
| `migrate.py` | The command you run. Wraps Alembic with the app's own `DATABASE_URL` rules, a PostgreSQL advisory lock and a lock timeout. |
| `schema_version.py` | Framework-free helpers: resolve the URL, read the database's revision, compare with the code's, upgrade/downgrade. Used by the CLI, the boot check and the tests. |
| `migrations/env.py` | Alembic environment. Imports `models.py` only — never `app.py`. |
| `migrations/versions/0001_baseline.py` | The schema as it stood when versioning began, **frozen**, plus the one-time adoption of pre-versioning databases. |
| `migrations/versions/0002_outbox_claim_token.py` | First ordinary revision (outbox claim token). |
| `migrations/versions/0003_repair_course_indexes.py` | Replaces a four-column `uq_course_offering` index (no institution) that the baseline could not see past — `IF NOT EXISTS` matched its name — and adds model-declared indexes adoption missed. Found on the first production adoption. |
| `alembic.ini` | Alembic configuration. Contains no URL and no credentials. |

## Everyday commands

Run from the `ScanMark/` directory with the same `DATABASE_URL` the web process uses.

```bash
python migrate.py check
```
Exit 0 when the database is current, 1 otherwise. Makes no changes. Use it in a
readiness gate or a pipeline.

```bash
python migrate.py current
```
Prints the database's revision, its state (`current`, `pending`, `unversioned`,
`empty`, `unknown`) and the revision the code expects.

```bash
python migrate.py history
```
Lists revisions, newest first.

```bash
python migrate.py upgrade
```
Applies every pending revision. Safe to run repeatedly: a current database is a
no-op. Run it **before** the new release takes traffic (see "Deploying").

```bash
python migrate.py sql
```
Prints the SQL an upgrade would run, without running it — for review by a DBA,
or for a change window. For an empty database that is the full fresh-install
DDL; for a versioned one, only the pending revisions. A pre-versioning database
is refused with an explanation: its adoption inspects what is actually there
step by step, so it cannot be rendered in advance — back it up and run
`upgrade`, which prints every change it makes.

```bash
python migrate.py downgrade 0001_baseline
```
Steps back to a revision. Only revisions whose `downgrade()` is safe allow it;
the baseline refuses (reversing it would drop every table).

## What the web process does at boot

`app.py` calls `schema_version.require_current_schema()` and raises a
`CRITICAL` startup error, naming the command to run, when the database is:

| State | Meaning | Boot |
|---|---|---|
| `current` | at this release's head | starts |
| `empty` | no ScanMark tables | refuses — run `migrate.py upgrade` |
| `unversioned` | ScanMark tables but no `alembic_version` (a database from before versioning) | refuses — the first upgrade adopts it in place |
| `pending` | an older known revision | refuses — run `migrate.py upgrade` |
| `unknown` | a revision this code does not know (migrated by a NEWER release) | refuses, unless `SCANMARK_ALLOW_NEWER_SCHEMA=true` |

`SCANMARK_ALLOW_NEWER_SCHEMA=true` exists for one situation only: rolling the
code back across an *expand-only* revision (one that adds and never removes),
where the old code is known to work against the newer schema. Set it for the
rollback, then remove it.

## Adopting an existing (pre-versioning) database

Databases created before versioning were changed by the old import-time code
and record no revision. The first `migrate.py upgrade` runs
`0001_baseline`, which:

1. creates any table that does not exist yet;
2. adds every column earlier releases added at boot, if missing;
3. replaces the old instance-wide UNIQUE on `course.code` and `user.matric_no`
   with their per-institution keys (SQLite: a table rebuild that keeps every
   row and checks foreign keys afterwards; PostgreSQL: named-constraint swaps);
4. backfills the institution of users (from their address) and courses (from
   their coordinator), and NULLs left by older column additions;
5. adopts scans saved before class sessions existed into one closed session per
   course per local day;
6. removes duplicate attendance rows **only if** the unique
   `(student_id, session_id)` index does not exist yet (keeping the earliest
   scan), then creates the indexes;
7. freezes a roster snapshot for sessions that have none;
8. prints row counts before it finishes.

Nothing else is deleted. Every step detects whether it is still needed, so the
revision is correct for every intermediate shape older releases left behind.
`test_migrations.py` runs this against today's production schema, against an
older one, and against a database built by the previous release's own code,
on SQLite and PostgreSQL.

**Large tables.** On a database that the previous release already booted, every
step finds nothing to do except recording the version: the indexes exist, the
columns exist, the backfills match no rows. The expensive steps (duplicate
removal, index creation) only run on databases that genuinely lack them. The
old boot code ran the duplicate scan on *every* start; that cost is gone.

## Writing a new migration

```bash
python migrate.py revision -m "add attendance.note" --autogenerate
```

Autogenerate compares `models.py` with a database at head; **review the file it
writes** — it is a draft, not a decision. Then:

1. **Keep it expand-only** if the previous release must keep running during the
   deploy (it always does on a rolling deploy): add nullable columns or columns
   with a constant default; add tables and indexes. Removing or renaming a
   column is a two-release change — stop using it in one release, drop it in
   the next.
2. **Large tables** (`attendance`, `session_roster`, `audit_log`): no full-table
   rewrites. A constant `DEFAULT` on PostgreSQL 11+ is catalogue-only. For an
   index on a big table, use `op.create_index(..., postgresql_concurrently=True)`
   inside `with op.get_context().autocommit_block():`, and make backfills batched
   and idempotent (`UPDATE ... WHERE id IN (SELECT id ... LIMIT 5000)` in a loop).
3. **`downgrade()`** either reverses the change exactly, or raises with the
   reason (an irreversible data transformation must say so).
4. **SQLite** is a test/dev store. Plain `op.add_column` / `op.drop_column` work
   in place on SQLite 3.35+; anything else needs `op.batch_alter_table`.
5. **Test it**: `python -m pytest test_migrations.py` must stay green — in
   particular `test_an_empty_database_reaches_head_and_matches_the_models`,
   which fails if `models.py` and the migrations disagree in any way. A model
   change without a revision fails the build.

## Deploying

The order is always: **back up → migrate → start the new release → verify**.

1. **Back up.** `pg_dump --format=custom "$DATABASE_URL" > scanmark-$(date +%F).dump`
   (or take a managed snapshot). A migration is a change to the institution's
   records; have a way back that does not depend on `downgrade()`.
2. **Migrate, before traffic.** Pick the mechanism your platform has:
   - *Render*: set **Pre-Deploy Command** to `python migrate.py upgrade`. On a
     plan without it, set the **Start Command** to
     `python migrate.py upgrade && gunicorn --config gunicorn.conf.py app:app`
     — the migration still runs before gunicorn binds, and a failure stops the
     start.
   - *Heroku and compatible*: the `release:` line in `Procfile` already runs it.
   - *Anything else*: run it in the pipeline, against production, before
     switching traffic.

   Concurrent runs are safe: they queue on a PostgreSQL advisory lock and the
   later ones find nothing to do.
3. **Start the release.** It refuses to boot unless step 2 succeeded.
4. **Verify.** `python migrate.py check` exits 0; `/healthz` answers 204.

### When a migration fails

`migrate.py upgrade` exits non-zero and prints where the database is now.

- **PostgreSQL**: each revision runs in its own transaction, so the failed
  revision is rolled back completely and the database is at the previous
  revision (recorded in `alembic_version`). Fix the cause and run upgrade again.
- **Lock timeout** (`MIGRATION_LOCK_TIMEOUT`, default `15s`): a long transaction
  held a table the migration needed. Rather than queue behind it — which would
  block every scan queued behind the migration's lock — the migration gave up.
  Retry when the database is quieter.
- **SQLite**: a table rebuild commits DDL as it goes; restore the file from its
  copy if a rebuild failed half-way. (SQLite is development/test only.)
- The web process will keep refusing to boot until the database is current, so
  a failed migration never results in a release serving against a half-changed
  schema.

### Rolling back a release

- Code-only rollback across **expand-only** revisions: deploy the previous
  release with `SCANMARK_ALLOW_NEWER_SCHEMA=true`; remove it once you roll
  forward again.
- Schema rollback: `python migrate.py downgrade <revision>` where every revision
  in between allows it (0002 does; it drops a transient coordination column).
- Anything else: restore the backup from step 1.
