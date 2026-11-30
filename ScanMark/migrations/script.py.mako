"""${message}

Revision ID: ${up_revision}
Revises: ${down_revision | comma,n}
Create Date: ${create_date}

Checklist before merging (see MIGRATIONS.md):
  * Expand-only if the previous release must keep running against it.
  * Safe on a large attendance table: no full rewrite, no long lock.
  * Data backfills are idempotent and batched where the table is large.
  * downgrade() either reverses this exactly or raises with a reason.
"""
from alembic import op
import sqlalchemy as sa
${imports if imports else ""}

revision = ${repr(up_revision)}
down_revision = ${repr(down_revision)}
branch_labels = ${repr(branch_labels)}
depends_on = ${repr(depends_on)}


def upgrade():
    ${upgrades if upgrades else "pass"}


def downgrade():
    ${downgrades if downgrades else "pass"}
