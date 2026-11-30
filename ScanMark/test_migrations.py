"""
The versioned-migration lifecycle, against real databases.

Every test gets its own throwaway database: a SQLite file always, and a
scratch PostgreSQL database too when the suite runs against PostgreSQL
(DATABASE_URL=postgresql://...; CI's postgres job). SQLite and PostgreSQL take
different code paths through the baseline's adoption steps (table rebuilds
versus named-constraint swaps), so the PostgreSQL half is not a formality —
it is the only place the production DDL runs before production.

What is covered:

* a fresh database reaches head, and head matches models.py exactly;
* the schema production runs today (built by the old import-time code, with
  no version recorded) is adopted in place with every row intact;
* an OLDER production schema (globally unique course codes and matric
  numbers, scans saved before sessions existed) is upgraded;
* upgrading again changes nothing and duplicates nothing;
* pending, unversioned, empty and unknown (newer) schemas are detected, and
  the web process refuses to boot on them WITHOUT creating anything;
* reversible revisions downgrade and re-upgrade without losing attendance;
  the baseline refuses to downgrade;
* a migration that fails part-way leaves PostgreSQL exactly as it was;
* two concurrent `migrate.py upgrade` runs serialise instead of interleaving.
"""
import os
import subprocess
import sys
import threading
import uuid

import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import make_url

import schema_version

HERE = os.path.dirname(os.path.abspath(__file__))
HEAD = schema_version.script_heads()


def _postgres_base_url():
    url = schema_version.database_url(os.environ.get('DATABASE_URL', ''))
    return url if url.startswith('postgresql') else None


BACKENDS = ['sqlite', pytest.param('postgresql', marks=pytest.mark.skipif(
    _postgres_base_url() is None,
    reason='PostgreSQL migration tests run when the suite runs against PostgreSQL'))]


@pytest.fixture(params=BACKENDS)
def scratch_url(request, tmp_path):
    """A brand-new, empty database of the parametrised kind."""
    if request.param == 'sqlite':
        yield f'sqlite:///{tmp_path}/scratch.db'
        return
    base = make_url(_postgres_base_url())
    name = f'scanmark_mig_{uuid.uuid4().hex[:10]}'
    admin = create_engine(base.set(database='postgres'), isolation_level='AUTOCOMMIT')
    with admin.connect() as connection:
        connection.execute(text(f'CREATE DATABASE {name}'))
    try:
        yield base.set(database=name).render_as_string(hide_password=False)
    finally:
        with admin.connect() as connection:
            connection.execute(text(
                'SELECT pg_terminate_backend(pid) FROM pg_stat_activity '
                'WHERE datname = :n AND pid <> pg_backend_pid()'), {'n': name})
            connection.execute(text(f'DROP DATABASE IF EXISTS {name}'))
        admin.dispose()


def _engine(url):
    return create_engine(url)


def _scalar(url, sql, **params):
    engine = _engine(url)
    try:
        with engine.connect() as connection:
            return connection.execute(text(sql), params).scalar()
    finally:
        engine.dispose()


def _execute(url, *statements):
    engine = _engine(url)
    try:
        with engine.begin() as connection:
            for statement in statements:
                if isinstance(statement, tuple):
                    connection.execute(text(statement[0]), statement[1])
                else:
                    connection.execute(text(statement))
    finally:
        engine.dispose()


def _status(url):
    engine = _engine(url)
    try:
        return schema_version.schema_status(engine)
    finally:
        engine.dispose()


def _model_diffs(url):
    from alembic.autogenerate import compare_metadata
    from alembic.migration import MigrationContext
    from models import db

    engine = _engine(url)
    try:
        with engine.connect() as connection:
            context = MigrationContext.configure(connection, opts={'compare_type': True})
            return compare_metadata(context, db.metadata)
    finally:
        engine.dispose()


def _counts(url):
    tables = ('user', 'course', 'class_session', 'attendance', 'enrollments',
              'course_instructors', 'session_roster', 'audit_log', 'classroom')
    engine = _engine(url)
    try:
        with engine.connect() as connection:
            present = set(inspect(connection).get_table_names())
            return {table: connection.execute(text(f'SELECT count(*) FROM "{table}"')).scalar()
                    for table in tables if table in present}
    finally:
        engine.dispose()


def _run(args, url, **extra_env):
    env = {k: v for k, v in os.environ.items()
           if k not in ('REDIS_URL', 'SCANMARK_TEST_REDIS_URL')}
    env.update(DATABASE_URL=url, SECRET_KEY='migration-tests', FLASK_ENV='testing',
               SCANMARK_DISABLE_SCHEDULER='1', **extra_env)
    return subprocess.run([sys.executable, *args], cwd=HERE, env=env,
                          capture_output=True, text=True, timeout=180)


SEED_ROWS = (
    """INSERT INTO "user" (id, full_name, email, password, role, institution,
         matric_no, email_verified)
       VALUES (1, 'Ada', 'ada@staff.funaab.edu.ng', 'h', 'Course Coordinator',
               'funaab.edu.ng', NULL, TRUE),
              (2, 'Kemi', 'kemi@student.funaab.edu.ng', 'h', 'student',
               'funaab.edu.ng', '20200001', TRUE)""",
    """INSERT INTO course (id, code, title, academic_year, semester, section,
         archived, institution, coordinator_id)
       VALUES (1, 'CSC201', 'Data Structures', '2025/2026', 'First', '', FALSE,
               'funaab.edu.ng', 1)""",
    "INSERT INTO enrollments (user_id, course_id) VALUES (2, 1)",
    """INSERT INTO class_session (id, course_id, title, active, kind, sequence,
         date_created)
       VALUES (1, 1, 'Week 1', FALSE, 'Lecture', 1, '2026-03-01 09:00:00')""",
    "INSERT INTO session_roster (session_id, student_id, course_id) VALUES (1, 2, 1)",
    """INSERT INTO attendance (id, student_id, course_id, session_id, timestamp,
         device_id, campos_state, campos_attempts, campos_next_attempt_at,
         submission_method)
       VALUES (7, 2, 1, 1, '2026-03-01 09:05:00', 'phone', 'pending', 2,
               '2026-03-01 10:00:00', 'manual_code')""",
    """INSERT INTO audit_log (id, created_at, action, course_id, details)
       VALUES (1, '2026-03-01 09:00:00', 'session_started', 1, '{}')""",
)


def _bump_sequences(url):
    """Explicit ids above do not advance PostgreSQL's serial sequences."""
    if not url.startswith('postgresql'):
        return
    engine = _engine(url)
    try:
        present = set(inspect(engine).get_table_names())
    finally:
        engine.dispose()
    _execute(url, *[
        f"SELECT setval(pg_get_serial_sequence('\"{t}\"', 'id'), "
        f"(SELECT max(id) FROM \"{t}\"))"
        for t in ('user', 'course', 'class_session', 'attendance', 'audit_log')
        if t in present])


# ---------------------------------------------------------------------------
# Fresh installs and the definition of "current"
# ---------------------------------------------------------------------------

class TestFreshInstall:

    def test_an_empty_database_reaches_head_and_matches_the_models(self, scratch_url):
        assert _status(scratch_url).state == 'empty'
        schema_version.upgrade(scratch_url)
        status = _status(scratch_url)
        assert status.state == 'current' and status.database == HEAD
        # The guarantee "every schema change has a migration": a model edited
        # without a revision shows up here as a diff and fails the build.
        assert _model_diffs(scratch_url) == []

    def test_the_head_schema_keeps_the_attendance_invariants(self, scratch_url):
        schema_version.upgrade(scratch_url)
        engine = _engine(scratch_url)
        try:
            indexes = {i['name']: i for i in inspect(engine).get_indexes('attendance')}
        finally:
            engine.dispose()
        assert indexes['uq_attendance_student_session']['unique']
        assert indexes['uq_attendance_student_session']['column_names'] == [
            'student_id', 'session_id']
        _execute(scratch_url, *SEED_ROWS)
        with pytest.raises(Exception):
            _execute(scratch_url,
                     "INSERT INTO attendance (student_id, course_id, session_id) "
                     "VALUES (2, 1, 1)")
        assert _scalar(scratch_url, 'SELECT count(*) FROM attendance') == 1

    def test_upgrading_again_is_a_no_op(self, scratch_url):
        schema_version.upgrade(scratch_url)
        _execute(scratch_url, *SEED_ROWS)
        before = _counts(scratch_url)
        for _ in range(2):
            result = _run(['migrate.py', 'upgrade'], scratch_url)
            assert result.returncode == 0, result.stdout + result.stderr
            assert '[MIGRATION]' not in result.stdout
        assert _counts(scratch_url) == before
        assert _status(scratch_url).database == HEAD


# ---------------------------------------------------------------------------
# Adopting the schema production runs today
# ---------------------------------------------------------------------------

class TestAdoptingTodaysProductionSchema:
    """
    Today's production database: built by the import-time code, so it has
    exactly the baseline's shape and NO alembic_version table.
    """

    def _production_database(self, url):
        schema_version.upgrade(url, '0001_baseline')
        _execute(url, *SEED_ROWS)
        _bump_sequences(url)
        _execute(url, 'DROP TABLE alembic_version')
        assert _status(url).state == 'unversioned'

    def test_it_is_adopted_in_place_with_every_row_intact(self, scratch_url):
        self._production_database(scratch_url)
        before = _counts(scratch_url)
        result = _run(['migrate.py', 'upgrade'], scratch_url)
        assert result.returncode == 0, result.stdout + result.stderr
        assert 'Adopting an existing' in result.stdout
        assert _counts(scratch_url) == before
        assert _status(scratch_url).database == HEAD
        assert _model_diffs(scratch_url) == []
        engine = _engine(scratch_url)
        try:
            with engine.connect() as connection:
                row = connection.execute(text(
                    'SELECT a.student_id, a.session_id, a.device_id, a.campos_state, '
                    'a.campos_attempts, a.submission_method, u.email, c.code '
                    'FROM attendance a JOIN "user" u ON u.id = a.student_id '
                    'JOIN course c ON c.id = a.course_id WHERE a.id = 7')).one()
        finally:
            engine.dispose()
        # The pending outbox delivery survives the upgrade, still pending.
        assert tuple(row) == (2, 1, 'phone', 'pending', 2, 'manual_code',
                              'kemi@student.funaab.edu.ng', 'CSC201')

    def test_the_web_process_starts_against_the_migrated_schema(self, scratch_url):
        self._production_database(scratch_url)
        assert _run(['migrate.py', 'upgrade'], scratch_url).returncode == 0
        boot = _run(['-c', 'import app; print("BOOT-OK")'], scratch_url)
        assert boot.returncode == 0, boot.stdout[-3000:] + boot.stderr[-3000:]
        assert 'BOOT-OK' in boot.stdout


# ---------------------------------------------------------------------------
# An older production schema, on both engines
# ---------------------------------------------------------------------------

OLDER_SCHEMA = (
    """CREATE TABLE "user" (id SERIAL PRIMARY KEY, campos_user_id VARCHAR(100) UNIQUE,
         campos_institution_id VARCHAR(100), full_name VARCHAR(100) NOT NULL,
         email VARCHAR(120) NOT NULL UNIQUE, password VARCHAR(200) NOT NULL,
         email_verified BOOLEAN, role VARCHAR(20) NOT NULL, department VARCHAR(50),
         matric_no VARCHAR(20) UNIQUE, level VARCHAR(10), faculty VARCHAR(50))""",
    """CREATE TABLE course (id SERIAL PRIMARY KEY, code VARCHAR(10) NOT NULL UNIQUE,
         title VARCHAR(100) NOT NULL, department VARCHAR(50),
         coordinator_id INTEGER NOT NULL REFERENCES "user"(id), faculty VARCHAR(50))""",
    """CREATE TABLE class_session (id SERIAL PRIMARY KEY,
         course_id INTEGER NOT NULL REFERENCES course(id),
         title VARCHAR(100) NOT NULL, date_created TIMESTAMP)""",
    """CREATE TABLE attendance (id SERIAL PRIMARY KEY,
         student_id INTEGER NOT NULL REFERENCES "user"(id),
         course_id INTEGER NOT NULL REFERENCES course(id),
         session_id INTEGER REFERENCES class_session(id), timestamp TIMESTAMP,
         device_id VARCHAR(200))""",
    """CREATE TABLE enrollments (user_id INTEGER NOT NULL REFERENCES "user"(id),
         course_id INTEGER NOT NULL REFERENCES course(id), PRIMARY KEY (user_id, course_id))""",
    """CREATE TABLE course_instructors (user_id INTEGER NOT NULL REFERENCES "user"(id),
         course_id INTEGER NOT NULL REFERENCES course(id), PRIMARY KEY (user_id, course_id))""",
    """INSERT INTO "user" (id, full_name, email, password, email_verified, role, matric_no)
       VALUES (1, 'Ada', 'ada@staff.funaab.edu.ng', 'h', TRUE, 'Course Coordinator', NULL),
              (2, 'Kemi', 'kemi@student.funaab.edu.ng', 'h', TRUE, 'student', '20200001'),
              (3, 'Tayo', 'tayo@gmail.com', 'h', TRUE, 'student', '20200002')""",
    "INSERT INTO course (id, code, title, coordinator_id) VALUES (1, 'CSC201', 'DS', 1)",
    "INSERT INTO enrollments VALUES (2, 1)",
    "INSERT INTO enrollments VALUES (3, 1)",
    "INSERT INTO class_session (id, course_id, title, date_created) "
    "VALUES (1, 1, 'Week 1', '2026-03-01 09:00:00')",
    # Two scans from before sessions existed (session_id NULL) on another day,
    # and one ordinary scan.
    "INSERT INTO attendance (id, student_id, course_id, session_id, timestamp, device_id) "
    "VALUES (1, 2, 1, 1, '2026-03-01 09:05:00', 'a'), "
    "(2, 2, 1, NULL, '2026-02-20 10:00:00', 'b'), "
    "(3, 3, 1, NULL, '2026-02-20 10:01:00', 'c')",
)


def _older_database(url):
    statements = OLDER_SCHEMA
    if url.startswith('sqlite'):
        statements = tuple(s.replace('SERIAL PRIMARY KEY', 'INTEGER PRIMARY KEY')
                           for s in statements)
    _execute(url, *statements)
    _bump_sequences(url)


class TestUpgradingAnOlderSchema:

    def test_it_reaches_head_without_losing_a_row(self, scratch_url):
        _older_database(scratch_url)
        before = _counts(scratch_url)
        result = _run(['migrate.py', 'upgrade'], scratch_url)
        assert result.returncode == 0, result.stdout + result.stderr
        assert _status(scratch_url).database == HEAD
        after = _counts(scratch_url)
        for table in ('user', 'course', 'attendance', 'enrollments', 'course_instructors'):
            assert after[table] == before[table], table
        # The two session-less scans were adopted into ONE closed daily session.
        assert after['class_session'] == 2
        assert _scalar(scratch_url,
                       'SELECT count(*) FROM attendance WHERE session_id IS NULL') == 0
        assert _scalar(scratch_url,
                       'SELECT count(*) FROM class_session WHERE active = TRUE') == 0
        # Institutions derived from addresses; personal mail stays unassigned.
        assert _scalar(scratch_url,
                       """SELECT institution FROM "user" WHERE id = 2""") == 'funaab.edu.ng'
        assert _scalar(scratch_url, """SELECT institution FROM "user" WHERE id = 3""") == ''
        assert _scalar(scratch_url, 'SELECT institution FROM course') == 'funaab.edu.ng'
        # Rosters frozen for both sessions.
        assert after['session_roster'] == 4
        if scratch_url.startswith('sqlite'):
            assert _scalar(scratch_url, 'SELECT count(*) FROM pragma_foreign_key_check') == 0

    def test_the_global_unique_keys_become_per_institution(self, scratch_url):
        _older_database(scratch_url)
        assert _run(['migrate.py', 'upgrade'], scratch_url).returncode == 0
        # The same code next year, and the same matric at another university.
        _execute(scratch_url,
                 "INSERT INTO course (code, title, academic_year, semester, section, "
                 "archived, institution, coordinator_id) VALUES "
                 "('CSC201', 'DS', '2099/2100', 'First', '', FALSE, 'funaab.edu.ng', 1)",
                 """INSERT INTO "user" (full_name, email, password, role, matric_no,
                    institution, email_verified) VALUES ('Ngozi', 'n@student.unilag.edu.ng',
                    'h', 'student', '20200001', 'unilag.edu.ng', TRUE)""")
        # ...but never twice within one offering / one university.
        with pytest.raises(Exception):
            _execute(scratch_url,
                     "INSERT INTO course (code, title, academic_year, semester, section, "
                     "archived, institution, coordinator_id) VALUES "
                     "('CSC201', 'Dup', '2099/2100', 'First', '', FALSE, 'funaab.edu.ng', 1)")
        with pytest.raises(Exception):
            _execute(scratch_url,
                     """INSERT INTO "user" (full_name, email, password, role, matric_no,
                        institution, email_verified) VALUES ('X', 'x@student.unilag.edu.ng',
                        'h', 'student', '20200001', 'unilag.edu.ng', TRUE)""")

    def test_a_second_upgrade_creates_no_second_backfill(self, scratch_url):
        _older_database(scratch_url)
        assert _run(['migrate.py', 'upgrade'], scratch_url).returncode == 0
        first = _counts(scratch_url)
        again = _run(['migrate.py', 'upgrade'], scratch_url)
        assert again.returncode == 0
        assert '[MIGRATION]' not in again.stdout
        assert _counts(scratch_url) == first


# ---------------------------------------------------------------------------
# Detection, and the boot refusing a schema it was not written for
# ---------------------------------------------------------------------------

class TestTheWebProcessOnlyChecks:

    def _tables(self, url):
        engine = _engine(url)
        try:
            return sorted(inspect(engine).get_table_names())
        finally:
            engine.dispose()

    def test_it_refuses_an_empty_database_and_creates_nothing(self, scratch_url):
        boot = _run(['-c', 'import app'], scratch_url)
        assert boot.returncode != 0
        assert 'CRITICAL' in boot.stderr + boot.stdout
        assert 'migrate.py upgrade' in boot.stderr + boot.stdout
        assert self._tables(scratch_url) == []

    def test_it_refuses_an_unversioned_database_and_changes_nothing(self, scratch_url):
        _older_database(scratch_url)
        tables, counts = self._tables(scratch_url), _counts(scratch_url)
        boot = _run(['-c', 'import app'], scratch_url)
        assert boot.returncode != 0
        assert 'predates versioned migrations' in boot.stderr + boot.stdout
        assert self._tables(scratch_url) == tables
        assert _counts(scratch_url) == counts

    def test_it_refuses_a_database_with_pending_migrations(self, scratch_url):
        schema_version.upgrade(scratch_url, '0001_baseline')
        assert _status(scratch_url).state == 'pending'
        boot = _run(['-c', 'import app'], scratch_url)
        assert boot.returncode != 0
        assert 'migrations are pending' in boot.stderr + boot.stdout
        check = _run(['migrate.py', 'check'], scratch_url)
        assert check.returncode == 1
        # And nothing was applied by the boot attempt.
        assert _status(scratch_url).database == ('0001_baseline',)

    def test_it_refuses_a_schema_from_a_newer_release_unless_told(self, scratch_url):
        schema_version.upgrade(scratch_url)
        _execute(scratch_url, "UPDATE alembic_version SET version_num = '9999_future'")
        assert _status(scratch_url).state == 'unknown'
        refused = _run(['-c', 'import app'], scratch_url)
        assert refused.returncode != 0
        assert 'does not know' in refused.stderr + refused.stdout
        allowed = _run(['-c', 'import app; print("BOOT-OK")'], scratch_url,
                       SCANMARK_ALLOW_NEWER_SCHEMA='true')
        assert allowed.returncode == 0, allowed.stderr[-2000:]

    def test_check_passes_on_a_current_database(self, scratch_url):
        schema_version.upgrade(scratch_url)
        check = _run(['migrate.py', 'check'], scratch_url)
        assert check.returncode == 0 and '(current)' in check.stdout


# ---------------------------------------------------------------------------
# Downgrades
# ---------------------------------------------------------------------------

class TestDowngrades:

    def test_the_claim_token_revision_reverses_without_touching_attendance(
            self, scratch_url):
        schema_version.upgrade(scratch_url)
        _execute(scratch_url, *SEED_ROWS)
        before = _counts(scratch_url)
        schema_version.downgrade('0001_baseline', scratch_url)
        assert _status(scratch_url).database == ('0001_baseline',)
        engine = _engine(scratch_url)
        try:
            columns = {c['name'] for c in inspect(engine).get_columns('attendance')}
        finally:
            engine.dispose()
        assert 'campos_claim_token' not in columns
        assert _counts(scratch_url) == before
        schema_version.upgrade(scratch_url)
        assert _model_diffs(scratch_url) == []
        assert _counts(scratch_url) == before

    def test_the_baseline_refuses_to_downgrade(self, scratch_url):
        schema_version.upgrade(scratch_url)
        _execute(scratch_url, *SEED_ROWS)
        result = _run(['migrate.py', 'downgrade', 'base'], scratch_url)
        assert result.returncode == 1
        assert 'cannot be downgraded' in result.stderr
        assert _counts(scratch_url)['attendance'] == 1
        assert _status(scratch_url).database == ('0001_baseline',)


# ---------------------------------------------------------------------------
# PostgreSQL-only: failure atomicity and concurrency
# ---------------------------------------------------------------------------

def _require_postgres(url):
    if not url.startswith('postgresql'):
        pytest.skip('transactional DDL and advisory locks are PostgreSQL behaviour')


class TestPostgresFailureAndConcurrency:

    def test_a_migration_that_fails_part_way_leaves_nothing_behind(self, scratch_url):
        """
        A long transaction holds `attendance` while the adoption needs to
        ALTER it. With a lock timeout the migration gives up rather than
        stalling every query queued behind its lock — and because the
        revision is one transaction, every earlier step is rolled back too.
        """
        _require_postgres(scratch_url)
        _older_database(scratch_url)
        before_counts = _counts(scratch_url)
        engine = _engine(scratch_url)
        try:
            blocker = engine.connect()
            blocker.execute(text('LOCK TABLE attendance IN ACCESS SHARE MODE'))
            result = _run(['migrate.py', 'upgrade'], scratch_url,
                          MIGRATION_LOCK_TIMEOUT='1s')
            blocker.rollback()
            blocker.close()
        finally:
            engine.dispose()
        assert result.returncode == 1
        assert 'FAILED' in result.stderr
        status = _status(scratch_url)
        assert status.state == 'unversioned', status
        # Not even the steps that succeeded before the lock wait survive:
        # the columns, the new tables and the institution backfill are gone.
        engine = _engine(scratch_url)
        try:
            insp = inspect(engine)
            assert 'institution' not in {c['name'] for c in insp.get_columns('user')}
            assert 'session_roster' not in insp.get_table_names()
        finally:
            engine.dispose()
        assert _counts(scratch_url) == before_counts
        # ...and the retry, once the blocker is gone, succeeds.
        retry = _run(['migrate.py', 'upgrade'], scratch_url)
        assert retry.returncode == 0, retry.stderr
        assert _status(scratch_url).database == HEAD

    def test_concurrent_upgrades_serialise_on_the_advisory_lock(self, scratch_url):
        _require_postgres(scratch_url)
        _older_database(scratch_url)
        results = []

        def _go():
            results.append(_run(['migrate.py', 'upgrade'], scratch_url))

        threads = [threading.Thread(target=_go) for _ in range(3)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(180)
        assert [r.returncode for r in results] == [0, 0, 0], \
            [r.stderr[-500:] for r in results]
        assert sum('Adopting an existing' in r.stdout for r in results) == 1
        assert _status(scratch_url).database == HEAD
        # Exactly one adopted daily session, not one per run.
        assert _scalar(scratch_url, 'SELECT count(*) FROM class_session') == 2


# ---------------------------------------------------------------------------
# `migrate.py sql`: the offline preview
# ---------------------------------------------------------------------------

class TestSqlPreview:
    """It used to crash: the baseline inspects the database, offline has none."""

    def test_an_empty_database_previews_the_fresh_install(self, scratch_url):
        result = _run(['migrate.py', 'sql'], scratch_url)
        assert result.returncode == 0, result.stderr[-2000:]
        assert result.stdout.count('CREATE TABLE') == 12
        assert 'uq_attendance_student_session' in result.stdout
        assert _status(scratch_url).state == 'empty', 'a preview must write nothing'

    def test_a_pending_database_previews_only_what_is_pending(self, scratch_url):
        schema_version.upgrade(scratch_url, '0001_baseline')
        result = _run(['migrate.py', 'sql'], scratch_url)
        assert result.returncode == 0, result.stderr[-2000:]
        assert 'campos_claim_token' in result.stdout
        assert 'CREATE TABLE' not in result.stdout
        assert _status(scratch_url).database == ('0001_baseline',)

    def test_an_unversioned_database_is_refused_with_the_reason(self, scratch_url):
        _older_database(scratch_url)
        result = _run(['migrate.py', 'sql'], scratch_url)
        assert result.returncode == 1
        assert 'cannot be rendered' in result.stderr


# ---------------------------------------------------------------------------
# 0003: the production shape found on the first real adoption
# ---------------------------------------------------------------------------

class TestRepairingTheCourseOfferingKey:
    """
    Production carried an index NAMED uq_course_offering over the four
    pre-institution columns. `CREATE UNIQUE INDEX IF NOT EXISTS` matched the
    name, did nothing, and the log said "Added". Revision 0003 judges by the
    columns.
    """

    OFFERING = ("INSERT INTO course (code, title, academic_year, semester, section, "
                "archived, institution, coordinator_id) VALUES "
                "('CSC201', :t, '2026/2027', 'First', '', FALSE, :i, :c)")

    def _production_shape(self, url):
        schema_version.upgrade(url, '0002_outbox_claim_token')
        drop = ('ALTER TABLE course DROP CONSTRAINT uq_course_offering'
                if url.startswith('postgresql') else None)
        statements = [s for s in (
            drop,
            'CREATE UNIQUE INDEX uq_course_offering ON course '
            '(code, academic_year, semester, section)',
            'DROP INDEX ix_course_code', 'DROP INDEX ix_course_institution',
            """INSERT INTO "user" (id, full_name, email, password, role, institution)
               VALUES (1, 'A', 'a@staff.funaab.edu.ng', 'h', 'Course Coordinator',
                       'funaab.edu.ng'),
                      (2, 'B', 'b@staff.unilag.edu.ng', 'h', 'Course Coordinator',
                       'unilag.edu.ng')""",
        ) if s]
        if not url.startswith('postgresql'):
            # SQLite's constraint lives in the table; rebuild without it the
            # simple way: the four-column index is then the only key.
            statements.insert(0, 'DROP INDEX IF EXISTS uq_course_offering')
        _execute(url, *statements)
        _execute(url, (self.OFFERING, {'t': 'A', 'i': 'funaab.edu.ng', 'c': 1}))

    def test_a_second_university_can_run_the_same_code_after_the_repair(self, scratch_url):
        if not scratch_url.startswith('postgresql'):
            pytest.skip('SQLite keeps the model constraint inside the table definition')
        self._production_shape(scratch_url)
        with pytest.raises(Exception):      # the bug, before the repair
            _execute(scratch_url, (self.OFFERING, {'t': 'B', 'i': 'unilag.edu.ng', 'c': 2}))
        result = _run(['migrate.py', 'upgrade'], scratch_url)
        assert result.returncode == 0, result.stderr[-2000:]
        assert 'Dropped the four-column course offering key' in result.stdout
        _execute(scratch_url, (self.OFFERING, {'t': 'B', 'i': 'unilag.edu.ng', 'c': 2}))
        with pytest.raises(Exception):      # still one offering per university
            _execute(scratch_url, (self.OFFERING, {'t': 'Dup', 'i': 'funaab.edu.ng', 'c': 1}))
        assert _scalar(scratch_url, 'SELECT count(*) FROM course') == 2
        assert _model_diffs(scratch_url) == []
        again = _run(['migrate.py', 'upgrade'], scratch_url)
        assert again.returncode == 0 and '[MIGRATION]' not in again.stdout

    def test_a_correct_database_is_left_alone(self, scratch_url):
        schema_version.upgrade(scratch_url, '0002_outbox_claim_token')
        result = _run(['migrate.py', 'upgrade'], scratch_url)
        assert result.returncode == 0, result.stderr[-2000:]
        assert '[MIGRATION]' not in result.stdout
        assert _model_diffs(scratch_url) == []

    def test_the_baseline_no_longer_claims_an_index_it_did_not_create(self, scratch_url):
        if not scratch_url.startswith('postgresql'):
            pytest.skip('PostgreSQL named-index behaviour')
        schema_version.upgrade(scratch_url, '0001_baseline')
        _execute(scratch_url,
                 'ALTER TABLE course DROP CONSTRAINT uq_course_offering',
                 'CREATE UNIQUE INDEX uq_course_offering ON course '
                 '(code, academic_year, semester, section)',
                 'DROP TABLE alembic_version')
        result = _run(['migrate.py', 'upgrade'], scratch_url)
        assert result.returncode == 0, result.stderr[-2000:]
        assert 'Added the per-offering unique index' not in result.stdout
        assert 'revision 0003 replaces it' in result.stdout
        assert _model_diffs(scratch_url) == []
