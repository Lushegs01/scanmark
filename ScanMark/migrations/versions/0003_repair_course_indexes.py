"""Repair the course offering key and the indexes adoption could miss.

Revision ID: 0003_repair_course_indexes
Revises: 0002_outbox_claim_token
Create Date: 2026-11-30

Found on the first production adoption. The baseline (and, before it, the
import-time boot code) tested "is there a unique key over the five offering
columns?" and, when there was not, ran

    CREATE UNIQUE INDEX IF NOT EXISTS uq_course_offering ON course (code,
        institution, academic_year, semester, section)

An older release had already created an index of exactly that NAME over the
four pre-institution columns (code, academic_year, semester, section). `IF NOT
EXISTS` matches on the name, so the statement did nothing, the log said
"Added", and the database kept the four-column key: two universities could
not run the same course code in the same term. The widening step only looked
at unique CONSTRAINTS, never at a bare unique INDEX of that name.

This revision decides from the columns, never the name:

1. Any unique index or constraint on `course` over exactly the legacy four
   columns is replaced by the five-column `uq_course_offering`. The new key is
   strictly weaker (every row unique on four columns is unique on five), so
   adding it can never fail on existing data, and nothing else changes.
2. The plain indexes models.py declares on `course`, `user` and `classroom`
   are created where no index over those columns exists yet, under the names
   the models use. Small tables; on PostgreSQL CREATE INDEX briefly blocks
   writes to the table, which on these sizes is milliseconds.

Idempotent: on a database that is already correct it changes nothing.

downgrade() is deliberately a no-op: putting the four-column key back would
re-break multi-institution offerings, and revision 0002 runs correctly against
the repaired schema. The indexes are harmless to keep.
"""
from alembic import op
import sqlalchemy as sa

revision = '0003_repair_course_indexes'
down_revision = '0002_outbox_claim_token'
branch_labels = None
depends_on = None

LEGACY_OFFERING = ['academic_year', 'code', 'section', 'semester']
OFFERING = ['code', 'institution', 'academic_year', 'semester', 'section']

#: (index name, table, columns) for every plain, non-unique index models.py
#: declares with index=True that an adopted database may lack.
PLAIN_INDEXES = (
    ('ix_course_code', 'course', ['code']),
    ('ix_course_institution', 'course', ['institution']),
    ('ix_user_institution', 'user', ['institution']),
    ('ix_user_campos_institution_id', 'user', ['campos_institution_id']),
    ('ix_classroom_institution', 'classroom', ['institution']),
)


def _say(message):
    print(f'[MIGRATION] {message}', flush=True)


def _unique_keys(inspector, table):
    """[(kind, name, sorted columns)] for every unique key on `table`."""
    keys = [('constraint', c['name'], sorted(c.get('column_names') or []))
            for c in inspector.get_unique_constraints(table)]
    constraint_names = {name for _kind, name, _cols in keys}
    keys += [('index', i['name'], sorted(i.get('column_names') or []))
             for i in inspector.get_indexes(table)
             if i.get('unique') and i['name'] not in constraint_names]
    return keys


def upgrade():
    if op.get_context().as_sql:
        # Offline (`migrate.py sql`): nothing to inspect. A fresh install from
        # 0001 already has the correct key and indexes, so there is nothing to
        # render for it either.
        return
    bind = op.get_bind()
    dialect = bind.dialect.name
    quote = bind.dialect.identifier_preparer.quote
    inspector = sa.inspect(bind)

    # 1. The offering key, judged by its columns.
    keys = _unique_keys(inspector, 'course')
    has_offering = any(cols == sorted(OFFERING) for _k, _n, cols in keys)
    for kind, name, cols in keys:
        if cols != LEGACY_OFFERING:
            continue
        if kind == 'constraint' and dialect != 'sqlite':
            bind.execute(sa.text(f'ALTER TABLE course DROP CONSTRAINT {quote(name)}'))
        else:
            bind.execute(sa.text(f'DROP INDEX {quote(name)}'))
        _say(f'Dropped the four-column course offering key {name!r} '
             '(it left out the institution)')
    if not has_offering:
        if dialect == 'sqlite':
            bind.execute(sa.text(
                'CREATE UNIQUE INDEX uq_course_offering ON course '
                '(code, institution, academic_year, semester, section)'))
        else:
            bind.execute(sa.text(
                'ALTER TABLE course ADD CONSTRAINT uq_course_offering '
                'UNIQUE (code, institution, academic_year, semester, section)'))
        _say('Course offerings are now unique per '
             '(code, institution, academic_year, semester, section)')

    # 2. Plain indexes the models declare, where none covers the columns.
    for name, table, columns in PLAIN_INDEXES:
        existing = sa.inspect(bind).get_indexes(table)
        if any(i.get('column_names') == columns for i in existing):
            continue
        if any(i['name'] == name for i in existing):
            continue        # the name is taken by something else; leave it be
        column_sql = ', '.join(quote(c) for c in columns)
        bind.execute(sa.text(
            f'CREATE INDEX {quote(name)} ON {quote(table)} ({column_sql})'))
        _say(f'Added index {name} on {table} ({", ".join(columns)})')


def downgrade():
    # See the module docstring: restoring the four-column key would re-break
    # multi-institution offerings, and 0002 runs correctly on this schema.
    pass
