"""Baseline: create the ScanMark schema, or adopt a pre-Alembic database.

Revision ID: 0001_baseline
Revises:
Create Date: 2026-11-29

This revision is the schema exactly as models.py declared it when versioned
migrations were introduced, FROZEN here as plain Table objects. It does not
import the live models: a baseline that follows models.py would silently
change what it creates every time a model changed, and the first later
revision to add a column would then fail on a fresh database ("column already
exists"). test_migrations.py checks that this snapshot plus every later
revision still produces exactly what models.py declares.

Two databases arrive here:

1. An EMPTY database. Every table is created from the snapshot and every
   adoption step below finds nothing to do.

2. A database created by an earlier release, which ran its schema changes at
   import time and recorded no version. Those releases left databases in many
   intermediate shapes, so this revision runs the same idempotent steps the
   old boot code ran, in the same order, each one detecting whether it is
   still needed. Nothing is dropped except what the old boot also removed:
   the instance-wide UNIQUE on course.code and on user.matric_no (each
   replaced by its per-institution key), and duplicate attendance rows that
   predate the unique index (the earliest scan of each pair is kept).

   The old boot also re-ran a full-table duplicate scan of `attendance` on
   EVERY start. Here it runs once, and only when the unique index that makes
   duplicates impossible does not exist yet.

On PostgreSQL the whole revision runs in one transaction: a failure leaves
the database exactly as it was, with no version recorded. SQLite cannot
make every step transactional (a table rebuild needs DDL that commits), which
is acceptable because SQLite is a development and test store only.

downgrade() is refused. Reversing a baseline means dropping every table, which
is not a rollback but deletion of the institution's attendance history.
"""
import json
import os

import sqlalchemy as sa
from alembic import op

revision = '0001_baseline'
down_revision = None
branch_labels = None
depends_on = None


# ---------------------------------------------------------------------------
# The frozen schema
# ---------------------------------------------------------------------------

def _frozen_metadata():
    m = sa.MetaData()

    sa.Table(
        'user', m,
        sa.Column('id', sa.Integer, primary_key=True),
        sa.Column('campos_user_id', sa.String(100), unique=True, nullable=True, index=True),
        sa.Column('campos_institution_id', sa.String(100), nullable=True, index=True),
        sa.Column('institution', sa.String(120), nullable=False, server_default='', index=True),
        sa.Column('full_name', sa.String(100), nullable=False),
        sa.Column('email', sa.String(120), unique=True, nullable=False),
        sa.Column('password', sa.String(200), nullable=False),
        sa.Column('email_verified', sa.Boolean, nullable=True),
        sa.Column('security_stamp', sa.String(32), nullable=True),
        sa.Column('role', sa.String(20), nullable=False),
        sa.Column('department', sa.String(50), nullable=True),
        sa.Column('matric_no', sa.String(20), nullable=True),
        sa.Column('level', sa.String(10), nullable=True),
        sa.Column('faculty', sa.String(50), nullable=True),
        sa.UniqueConstraint('institution', 'matric_no', name='uq_user_matric_per_institution'),
    )

    sa.Table(
        'course', m,
        sa.Column('id', sa.Integer, primary_key=True),
        sa.Column('code', sa.String(10), nullable=False, index=True),
        sa.Column('title', sa.String(100), nullable=False),
        sa.Column('academic_year', sa.String(9), nullable=False),
        sa.Column('semester', sa.String(20), nullable=False),
        sa.Column('section', sa.String(20), nullable=False),
        sa.Column('archived', sa.Boolean, nullable=False),
        sa.Column('archived_at', sa.DateTime, nullable=True),
        sa.Column('institution', sa.String(120), nullable=False, server_default='', index=True),
        sa.Column('department', sa.String(50), nullable=True),
        sa.Column('coordinator_id', sa.Integer, sa.ForeignKey('user.id'), nullable=False),
        sa.Column('faculty', sa.String(50), nullable=True),
        sa.UniqueConstraint('code', 'institution', 'academic_year', 'semester', 'section',
                            name='uq_course_offering'),
        sa.Index('ix_course_term', 'academic_year', 'semester'),
    )

    sa.Table(
        'enrollments', m,
        sa.Column('user_id', sa.Integer, sa.ForeignKey('user.id'), primary_key=True),
        sa.Column('course_id', sa.Integer, sa.ForeignKey('course.id'), primary_key=True),
        sa.Column('enrolled_at', sa.DateTime, nullable=True),
        sa.Index('ix_enrollments_course_id', 'course_id'),
    )

    sa.Table(
        'course_instructors', m,
        sa.Column('user_id', sa.Integer, sa.ForeignKey('user.id'), primary_key=True),
        sa.Column('course_id', sa.Integer, sa.ForeignKey('course.id'), primary_key=True),
        sa.Index('ix_course_instructors_course_id', 'course_id'),
    )

    sa.Table(
        'classroom', m,
        sa.Column('id', sa.Integer, primary_key=True),
        sa.Column('institution', sa.String(120), nullable=False, server_default='', index=True),
        sa.Column('name', sa.String(80), nullable=False),
        sa.Column('latitude', sa.Float, nullable=False),
        sa.Column('longitude', sa.Float, nullable=False),
        sa.Column('accuracy_m', sa.Float, nullable=True),
        sa.Column('radius_m', sa.Float, nullable=True),
        sa.Column('created_by_id', sa.Integer, sa.ForeignKey('user.id'), nullable=True),
        sa.Column('created_at', sa.DateTime, nullable=False),
        sa.UniqueConstraint('institution', 'name', name='uq_classroom_name_per_institution'),
    )

    sa.Table(
        'class_session', m,
        sa.Column('id', sa.Integer, primary_key=True),
        sa.Column('course_id', sa.Integer, sa.ForeignKey('course.id'), nullable=False),
        sa.Column('classroom_id', sa.Integer, sa.ForeignKey('classroom.id'), nullable=True),
        sa.Column('title', sa.String(100), nullable=False),
        sa.Column('date_created', sa.DateTime, nullable=True),
        sa.Column('active', sa.Boolean, nullable=False),
        sa.Column('ended_at', sa.DateTime, nullable=True),
        sa.Column('ended_by_id', sa.Integer, nullable=True),
        sa.Column('kind', sa.String(20), nullable=False),
        sa.Column('sequence', sa.Integer, nullable=False),
        sa.Index('ix_class_session_course_id', 'course_id'),
        sa.Index('ix_class_session_course_active', 'course_id', 'active'),
    )

    sa.Table(
        'session_roster', m,
        sa.Column('session_id', sa.Integer, sa.ForeignKey('class_session.id'), primary_key=True),
        sa.Column('student_id', sa.Integer, sa.ForeignKey('user.id'), primary_key=True),
        sa.Column('course_id', sa.Integer, sa.ForeignKey('course.id'), nullable=False),
        sa.Index('ix_session_roster_student_course', 'student_id', 'course_id'),
        sa.Index('ix_session_roster_course', 'course_id'),
    )

    sa.Table(
        'attendance', m,
        sa.Column('id', sa.Integer, primary_key=True),
        sa.Column('student_id', sa.Integer, sa.ForeignKey('user.id'), nullable=False),
        sa.Column('course_id', sa.Integer, sa.ForeignKey('course.id'), nullable=False),
        sa.Column('session_id', sa.Integer, sa.ForeignKey('class_session.id'), nullable=True),
        sa.Column('timestamp', sa.DateTime, nullable=True),
        sa.Column('device_id', sa.String(200), nullable=True),
        sa.Column('campos_state', sa.String(10), nullable=False, server_default='skipped'),
        sa.Column('campos_attempts', sa.Integer, nullable=False, server_default='0'),
        sa.Column('campos_next_attempt_at', sa.DateTime, nullable=True),
        sa.Column('submission_method', sa.String(20), nullable=False, server_default='qr'),
        sa.Index('uq_attendance_student_session', 'student_id', 'session_id', unique=True),
        sa.Index('ix_attendance_campos_outbox', 'campos_next_attempt_at',
                 postgresql_where=sa.text("campos_state = 'pending'"),
                 sqlite_where=sa.text("campos_state = 'pending'")),
        sa.Index('ix_attendance_session_id', 'session_id'),
        sa.Index('ix_attendance_session_cursor', 'session_id', 'id'),
        sa.Index('ix_attendance_course_student', 'course_id', 'student_id'),
    )

    sa.Table(
        'audit_log', m,
        sa.Column('id', sa.Integer, primary_key=True),
        sa.Column('created_at', sa.DateTime, nullable=False),
        sa.Column('actor_id', sa.Integer, nullable=True),
        sa.Column('actor_email', sa.String(120), nullable=True),
        sa.Column('actor_role', sa.String(20), nullable=True),
        sa.Column('action', sa.String(50), nullable=False),
        sa.Column('target_type', sa.String(50), nullable=True),
        sa.Column('target_id', sa.Integer, nullable=True),
        sa.Column('course_id', sa.Integer, nullable=True),
        sa.Column('target_label', sa.String(200), nullable=True),
        sa.Column('details', sa.Text, nullable=True),
        sa.Column('ip_address', sa.String(45), nullable=True),
        sa.Column('user_agent', sa.String(200), nullable=True),
        sa.Index('ix_audit_log_created_at', 'created_at'),
        sa.Index('ix_audit_log_target', 'target_type', 'target_id'),
        sa.Index('ix_audit_log_actor', 'actor_id'),
        sa.Index('ix_audit_log_course', 'course_id', 'created_at'),
    )

    sa.Table(
        'event_session', m,
        sa.Column('id', sa.Integer, primary_key=True),
        sa.Column('public_token', sa.String(64), nullable=False, unique=True),
        sa.Column('title', sa.String(120), nullable=False),
        sa.Column('subtitle', sa.String(160), nullable=False),
        sa.Column('venue', sa.String(120), nullable=False),
        sa.Column('starts_at', sa.DateTime, nullable=True),
        sa.Column('ends_at', sa.DateTime, nullable=True),
        sa.Column('active', sa.Boolean, nullable=False),
        sa.Column('closed_at', sa.DateTime, nullable=True),
        sa.Column('department_options', sa.Text, nullable=False),
        sa.Column('schedule_url', sa.String(500), nullable=False),
        sa.Column('info_url', sa.String(500), nullable=False),
        sa.Column('links_url', sa.String(500), nullable=False),
        sa.Column('community_url', sa.String(500), nullable=False),
        sa.Column('extra_links', sa.Text, nullable=False),
        sa.Column('created_by_id', sa.Integer, sa.ForeignKey('user.id'), nullable=False),
        sa.Column('created_at', sa.DateTime, nullable=False),
        sa.Index('ix_event_session_created_by', 'created_by_id'),
    )

    sa.Table(
        'event_checkin', m,
        sa.Column('id', sa.Integer, primary_key=True),
        sa.Column('event_id', sa.Integer, sa.ForeignKey('event_session.id'), nullable=False),
        sa.Column('device_token', sa.String(64), nullable=False),
        sa.Column('name', sa.String(100), nullable=False),
        sa.Column('department', sa.String(100), nullable=False),
        sa.Column('checked_in_at', sa.DateTime, nullable=False),
        sa.UniqueConstraint('event_id', 'device_token', name='uq_event_checkin_device'),
        sa.Index('ix_event_checkin_event_id', 'event_id', 'id'),
    )
    return m


# ---------------------------------------------------------------------------
# Helpers (frozen copies of what the old boot code used)
# ---------------------------------------------------------------------------

def _say(message):
    # Same prefix the boot code printed, so operators' log searches keep working.
    print(f'[MIGRATION] {message}', flush=True)


def _domain_list(name, default=''):
    raw = os.environ.get(name)
    raw = default if raw is None or not raw.strip() else raw
    return tuple(part.strip().lower().lstrip('@').strip('.')
                 for part in raw.split(',') if part.strip())


def _institution_for_email(email):
    """Frozen copy of app.institution_for_email, reading the same settings."""
    personal = _domain_list('PERSONAL_EMAIL_DOMAINS', 'gmail.com')
    staff = (os.environ.get('STAFF_SUBDOMAIN') or 'staff').strip().lower()
    domain = (email or '').lower().strip().rsplit('@', 1)[-1]
    if not domain or domain in personal:
        return None
    label, _, rest = domain.partition('.')
    if rest and label in (staff, 'student'):
        return rest
    return domain


def _columns(bind, table):
    return {column['name'] for column in sa.inspect(bind).get_columns(table)}


def _sqlite_unique_index_columns(bind, table):
    quoted = bind.dialect.identifier_preparer.quote(table)
    found = []
    for index in bind.execute(sa.text(f'PRAGMA index_list({quoted})')).mappings():
        if not index['unique']:
            continue
        columns = [row['name'] for row in bind.execute(
            sa.text(f"PRAGMA index_info('{index['name']}')")).mappings()]
        found.append((index['origin'], columns))
    return found


def _sqlite_rebuild(bind, table, frozen, columns_sql):
    """
    Rebuild a SQLite table from its frozen definition, keeping every row.

    SQLite writes a column-level UNIQUE into the CREATE TABLE text, where
    ALTER cannot reach it; a rebuild is the only way to drop one. Uses the
    migration's own connection (a second connection would deadlock on the
    open write transaction). legacy_alter_table stops the RENAME from
    rewriting child tables' FOREIGN KEYs to point at the temporary name —
    but only while foreign-key enforcement is OFF on the connection, which
    schema_version guarantees for every SQLite migration connection.
    """
    quoted = bind.dialect.identifier_preparer.quote(table)
    backup = f'{table}_pre_alembic_rebuild'
    bind.execute(sa.text('PRAGMA legacy_alter_table=ON'))
    bind.execute(sa.text(f'ALTER TABLE {quoted} RENAME TO {backup}'))
    # Named indexes follow the renamed table and would collide with the ones
    # the new definition creates.
    for index in list(bind.execute(sa.text(f"PRAGMA index_list('{backup}')")).mappings()):
        if index['origin'] == 'c':
            bind.execute(sa.text(f'DROP INDEX IF EXISTS "{index["name"]}"'))
    frozen.tables[table].create(bind=bind)
    bind.execute(sa.text(
        f'INSERT INTO {quoted} ({columns_sql}) SELECT {columns_sql} FROM {backup}'))
    bind.execute(sa.text(f'DROP TABLE {backup}'))
    bind.execute(sa.text('PRAGMA legacy_alter_table=OFF'))
    orphans = bind.execute(sa.text('PRAGMA foreign_key_check')).fetchall()
    if orphans:
        raise RuntimeError(f'foreign keys broken by the {table} rebuild: {orphans[:5]}')


# ---------------------------------------------------------------------------
# upgrade
# ---------------------------------------------------------------------------

def upgrade():
    from academic import academic_term_of
    from localtime import local_date, local_day_bounds_utc, utcnow_naive

    bind = op.get_bind()
    dialect = bind.dialect.name
    quote = bind.dialect.identifier_preparer.quote
    frozen = _frozen_metadata()
    if op.get_context().as_sql:
        # `migrate.py sql` (offline mode): there is no database to inspect, so
        # only the fresh-install path can be rendered. Adopting an existing
        # database depends on what it contains and must run online.
        frozen.create_all(bind=bind, checkfirst=False)
        return
    existing_tables = set(sa.inspect(bind).get_table_names())
    adopting = 'user' in existing_tables
    if adopting:
        _say('Adopting an existing (pre-versioning) database in place')

    # 1. Tables that do not exist yet. On an empty database: all of them.
    frozen.create_all(bind=bind, checkfirst=True)

    # 2. Columns earlier releases added to tables that already existed.
    default_year, default_semester = academic_term_of()
    added_columns = [
        ('attendance', 'course_id', 'INTEGER REFERENCES course(id)'),
        ('attendance', 'session_id', 'INTEGER'),
        ('attendance', 'device_id', 'VARCHAR(200)'),
        ('user', 'campos_user_id', 'VARCHAR(100)'),
        ('user', 'campos_institution_id', 'VARCHAR(100)'),
        ('user', 'institution', "VARCHAR(120) DEFAULT ''"),
        ('course', 'institution', "VARCHAR(120) DEFAULT ''"),
        # TRUE for rows that existed before verification did: nobody who
        # could sign in yesterday is locked out today.
        ('user', 'email_verified', 'BOOLEAN DEFAULT TRUE'),
        ('user', 'security_stamp', 'VARCHAR(32)'),
        ('course', 'academic_year', f"VARCHAR(9) DEFAULT '{default_year}'"),
        ('course', 'semester', f"VARCHAR(20) DEFAULT '{default_semester}'"),
        ('course', 'section', "VARCHAR(20) DEFAULT ''"),
        ('course', 'archived', 'BOOLEAN DEFAULT FALSE'),
        ('course', 'archived_at', 'TIMESTAMP'),
        # Sessions that predate the lifecycle are history: closed.
        ('class_session', 'active', 'BOOLEAN DEFAULT FALSE'),
        ('class_session', 'ended_at', 'TIMESTAMP'),
        ('class_session', 'ended_by_id', 'INTEGER'),
        ('class_session', 'kind', "VARCHAR(20) DEFAULT 'Lecture'"),
        ('class_session', 'sequence', 'INTEGER DEFAULT 1'),
        ('class_session', 'classroom_id', 'INTEGER'),
        ('enrollments', 'enrolled_at', 'TIMESTAMP'),
        ('classroom', 'radius_m', 'FLOAT'),
        # 'skipped', not 'pending': adopting history as owed would replay the
        # deployment's whole past at CampOS on the first sweep.
        ('attendance', 'campos_state', "VARCHAR(10) DEFAULT 'skipped'"),
        ('attendance', 'campos_attempts', 'INTEGER DEFAULT 0'),
        ('attendance', 'campos_next_attempt_at', 'TIMESTAMP'),
        # Constant default: catalogue-only on PostgreSQL 11+, no rewrite.
        ('attendance', 'submission_method', "VARCHAR(20) NOT NULL DEFAULT 'qr'"),
    ]
    present = {table: _columns(bind, table) for table, _c, _t in added_columns}
    add = 'ADD COLUMN IF NOT EXISTS' if dialect == 'postgresql' else 'ADD COLUMN'
    for table, column, ddl in added_columns:
        if column in present[table]:
            continue
        bind.execute(sa.text(f'ALTER TABLE {quote(table)} {add} {quote(column)} {ddl}'))
        present[table].add(column)
        _say(f'Added {table}.{column}')

    # 3. The instance-wide UNIQUE on course.code stopped a course recurring.
    if dialect == 'postgresql':
        bind.execute(sa.text('ALTER TABLE course DROP CONSTRAINT IF EXISTS course_code_key'))

    inspector = sa.inspect(bind)
    offering = sorted(['code', 'institution', 'academic_year', 'semester', 'section'])
    has_offering = any(sorted(c.get('column_names') or []) == offering
                       for c in inspector.get_unique_constraints('course')) or any(
        i.get('unique') and sorted(i.get('column_names') or []) == offering
        for i in inspector.get_indexes('course'))
    if not has_offering:
        # Dropping the old key without adding this one would leave offerings
        # with no uniqueness at all.
        name_taken = any(i['name'] == 'uq_course_offering'
                         for i in inspector.get_indexes('course'))
        bind.execute(sa.text(
            'CREATE UNIQUE INDEX IF NOT EXISTS uq_course_offering '
            'ON course (code, institution, academic_year, semester, section)'))
        if name_taken:
            # IF NOT EXISTS matches the NAME: an older four-column index of
            # this name stays as it is. Revision 0003 replaces it by columns.
            _say('An older uq_course_offering index exists without the '
                 'institution; revision 0003 replaces it')
        else:
            _say('Added the per-offering unique index on course')

    # 4. One ScanMark account per CampOS subject.
    user_indexes = inspector.get_indexes('user')
    has_campos_unique = any(
        i.get('unique') and i.get('column_names') == ['campos_user_id'] for i in user_indexes
    ) or any(c.get('column_names') == ['campos_user_id']
             for c in inspector.get_unique_constraints('user'))
    if not has_campos_unique:
        bind.execute(sa.text(
            'CREATE UNIQUE INDEX IF NOT EXISTS "user_campos_user_id_key" '
            'ON "user" (campos_user_id) WHERE campos_user_id IS NOT NULL'))
    if not any(i.get('column_names') == ['campos_institution_id'] for i in user_indexes):
        bind.execute(sa.text(
            'CREATE INDEX IF NOT EXISTS "user_campos_institution_id_idx" '
            'ON "user" (campos_institution_id)'))

    # 5. NULLs left by columns added without defaults in older releases.
    for statement, params in (
        ("UPDATE course SET academic_year = :v WHERE academic_year IS NULL OR academic_year = ''",
         {'v': default_year}),
        ("UPDATE course SET semester = :v WHERE semester IS NULL OR semester = ''",
         {'v': default_semester}),
        ("UPDATE course SET section = '' WHERE section IS NULL", {}),
        ('UPDATE course SET archived = FALSE WHERE archived IS NULL', {}),
        ('UPDATE class_session SET active = FALSE WHERE active IS NULL', {}),
        ("UPDATE class_session SET kind = 'Lecture' WHERE kind IS NULL", {}),
        ('UPDATE class_session SET sequence = 1 WHERE sequence IS NULL', {}),
        ("UPDATE course SET institution = '' WHERE institution IS NULL", {}),
        ('UPDATE "user" SET institution = \'\' WHERE institution IS NULL', {}),
        ("UPDATE attendance SET campos_state = 'skipped' WHERE campos_state IS NULL", {}),
        ('UPDATE attendance SET campos_attempts = 0 WHERE campos_attempts IS NULL', {}),
    ):
        bind.execute(sa.text(statement), params)

    # Which university each row belongs to: users from their address (the
    # derivation signup uses), courses from their coordinator.
    pending = bind.execute(sa.text(
        'SELECT id, email FROM "user" WHERE institution IS NULL OR institution = \'\'')).fetchall()
    assigned = 0
    for user_id, email in pending:
        derived = _institution_for_email(email or '')
        if derived:
            bind.execute(sa.text('UPDATE "user" SET institution = :i WHERE id = :id'),
                         {'i': derived, 'id': user_id})
            assigned += 1
    if assigned:
        _say(f'Recorded the institution for {assigned} account(s)')
    adopted = bind.execute(sa.text(
        'UPDATE course SET institution = COALESCE('
        '  (SELECT u.institution FROM "user" u WHERE u.id = course.coordinator_id),'
        "  '') WHERE institution IS NULL OR institution = ''")).rowcount
    if adopted:
        _say(f"Adopted {adopted} course(s) into their coordinator's institution")

    # 6. Course offering key: per (code, institution, year, semester, section).
    if dialect == 'sqlite':
        rebuild = any(
            origin == 'u' and (columns == ['code']
                               or set(columns) == {'code', 'academic_year', 'semester', 'section'})
            for origin, columns in _sqlite_unique_index_columns(bind, 'course'))
        if rebuild:
            _say('Rebuilding `course` so its offering key carries the institution '
                 '(two universities can run the same code)')
            _sqlite_rebuild(bind, 'course', frozen,
                            ', '.join(c.name for c in frozen.tables['course'].columns))
            _say('`course` rebuilt; offerings are now unique per '
                 '(code, institution, year, semester, section)')
    else:
        existing = next((c for c in sa.inspect(bind).get_unique_constraints('course')
                         if c.get('name') == 'uq_course_offering'), None)
        if existing and 'institution' not in (existing.get('column_names') or []):
            _say('Widening the offering key to include the institution')
            bind.execute(sa.text('ALTER TABLE course DROP CONSTRAINT uq_course_offering'))
            bind.execute(sa.text(
                'ALTER TABLE course ADD CONSTRAINT uq_course_offering '
                'UNIQUE (code, institution, academic_year, semester, section)'))

    # 7. Matric numbers are unique within a university, not the instance.
    def _matric_keys():
        i = sa.inspect(bind)
        return [sorted(e.get('column_names') or [])
                for e in (i.get_unique_constraints('user')
                          + [x for x in i.get_indexes('user') if x.get('unique')])
                if 'matric_no' in (e.get('column_names') or [])]

    if dialect == 'sqlite':
        if any(columns == ['matric_no']
               for _origin, columns in _sqlite_unique_index_columns(bind, 'user')):
            _say('Rebuilding `user` so a matric number is unique within a '
                 'university rather than across the instance')
            _sqlite_rebuild(bind, 'user', frozen,
                            ', '.join(f'"{c.name}"' for c in frozen.tables['user'].columns))
            _say('`user` rebuilt; matric numbers are unique per (institution, matric_no)')
    else:
        keys = _matric_keys()
        is_global, is_scoped = ['matric_no'] in keys, ['institution', 'matric_no'] in keys
        if is_global or not is_scoped:
            if any(c['name'] == 'institution' and c['nullable']
                   for c in sa.inspect(bind).get_columns('user')):
                bind.execute(sa.text('ALTER TABLE "user" ALTER COLUMN institution SET NOT NULL'))
            if is_global:
                name = next((e['name'] for e in sa.inspect(bind).get_unique_constraints('user')
                             if sorted(e.get('column_names') or []) == ['matric_no']),
                            'user_matric_no_key')
                _say('Dropping the instance-wide unique on matric_no')
                bind.execute(sa.text(f'ALTER TABLE "user" DROP CONSTRAINT "{name}"'))
            if not is_scoped:
                bind.execute(sa.text(
                    'ALTER TABLE "user" ADD CONSTRAINT uq_user_matric_per_institution '
                    'UNIQUE (institution, matric_no)'))

    # 8. Legacy scans saved before sessions existed: adopt them into one
    #    closed session per (course, local calendar day).
    orphans = bind.execute(sa.text(
        'SELECT id, course_id, timestamp FROM attendance WHERE session_id IS NULL')).fetchall()
    if orphans:
        def _ts(value):
            if value is None or hasattr(value, 'year'):
                return value
            from datetime import datetime
            return datetime.fromisoformat(str(value))

        groups = {}
        for row_id, course_id, stamp in orphans:
            stamp = _ts(stamp)
            groups.setdefault((course_id, local_date(stamp or utcnow_naive())), []).append(
                (row_id, stamp))
        class_session = frozen.tables['class_session']
        for (course_id, day), rows in sorted(groups.items()):
            start, end = local_day_bounds_utc(day)
            session_id = bind.execute(sa.text(
                'SELECT id FROM class_session WHERE course_id = :c '
                'AND date_created >= :s AND date_created < :e ORDER BY id LIMIT 1'),
                {'c': course_id, 's': start, 'e': end}).scalar()
            if session_id is None:
                stamps = [s for _id, s in rows if s]
                first = min(stamps, default=utcnow_naive())
                session_id = bind.execute(class_session.insert().values(
                    course_id=course_id, title=f"Lecture on {day.strftime('%b %d, %Y')}",
                    active=False, ended_at=max(stamps, default=first), date_created=first,
                    kind='Lecture', sequence=1)).inserted_primary_key[0]
            ids = [row_id for row_id, _s in rows]
            bind.execute(sa.text('UPDATE attendance SET session_id = :s WHERE id IN :ids')
                         .bindparams(sa.bindparam('ids', expanding=True)),
                         {'s': session_id, 'ids': ids})
        _say(f'Linked {len(orphans)} legacy attendance rows to daily class sessions')

    # 9. Duplicate scans from before the unique index existed. Only when the
    #    index is missing: with it in place there cannot be any, and the old
    #    boot paid for this full-table scan on every start.
    attendance_indexes = {i['name'] for i in sa.inspect(bind).get_indexes('attendance')}
    if 'uq_attendance_student_session' not in attendance_indexes:
        removed = bind.execute(sa.text(
            'DELETE FROM attendance WHERE session_id IS NOT NULL AND id NOT IN ('
            ' SELECT MIN(id) FROM attendance WHERE session_id IS NOT NULL'
            ' GROUP BY student_id, session_id)')).rowcount
        if removed:
            _say(f'Removed {removed} duplicate attendance rows (kept the earliest of each)')

    for index_sql in (
        'CREATE UNIQUE INDEX IF NOT EXISTS uq_attendance_student_session'
        ' ON attendance (student_id, session_id)',
        'CREATE INDEX IF NOT EXISTS ix_attendance_session_id ON attendance (session_id)',
        'CREATE INDEX IF NOT EXISTS ix_attendance_session_cursor ON attendance (session_id, id)',
        'CREATE INDEX IF NOT EXISTS ix_attendance_course_student'
        ' ON attendance (course_id, student_id)',
        'CREATE INDEX IF NOT EXISTS ix_attendance_campos_outbox'
        " ON attendance (campos_next_attempt_at) WHERE campos_state = 'pending'",
        'CREATE INDEX IF NOT EXISTS ix_enrollments_course_id ON enrollments (course_id)',
        'CREATE INDEX IF NOT EXISTS ix_course_instructors_course_id'
        ' ON course_instructors (course_id)',
        'CREATE INDEX IF NOT EXISTS ix_class_session_course_id ON class_session (course_id)',
        'CREATE INDEX IF NOT EXISTS ix_class_session_course_active'
        ' ON class_session (course_id, active)',
        'CREATE INDEX IF NOT EXISTS ix_session_roster_student_course'
        ' ON session_roster (student_id, course_id)',
        'CREATE INDEX IF NOT EXISTS ix_session_roster_course ON session_roster (course_id)',
        'CREATE INDEX IF NOT EXISTS ix_course_term ON course (academic_year, semester)',
    ):
        bind.execute(sa.text(index_sql))

    # 10. A frozen roster for sessions that predate snapshots: today's
    #     enrolment is the closest honest approximation, frozen from now on.
    unsnapshotted = bind.execute(sa.text(
        'SELECT cs.id, cs.course_id FROM class_session cs '
        'WHERE NOT EXISTS (SELECT 1 FROM session_roster r WHERE r.session_id = cs.id)'
    )).fetchall()
    captured = 0
    for session_id, course_id in unsnapshotted:
        captured += bind.execute(sa.text(
            'INSERT INTO session_roster (session_id, student_id, course_id) '
            'SELECT :s, e.user_id, :c FROM enrollments e WHERE e.course_id = :c'),
            {'s': session_id, 'c': course_id}).rowcount or 0
    if captured:
        _say(f'Captured a roster snapshot for {len(unsnapshotted)} existing class session(s)')

    if adopting:
        _say('Adoption complete: ' + json.dumps({
            t: bind.execute(sa.text(f'SELECT count(*) FROM {quote(t)}')).scalar()
            for t in ('user', 'course', 'class_session', 'attendance', 'enrollments')
        }))


def downgrade():
    raise RuntimeError(
        'The baseline revision cannot be downgraded: reversing it would drop '
        "every table, which deletes the institution's attendance history. "
        'Restore from a backup instead.')
