"""Outbox: a per-row claim token so two sweepers cannot deliver one row.

Revision ID: 0002_outbox_claim_token
Revises: 0001_baseline
Create Date: 2026-11-29

The sweeper used to "claim" rows with SELECT ... FOR UPDATE SKIP LOCKED and
then deliver them one by one, committing each outcome. The first commit
released the locks on the WHOLE batch while the rest of it was still being
delivered, so a second sweeper (elected when the first one's short Redis
lease lapsed during a slow batch) could select and deliver the same rows
again. It also held a transaction — and a pooled connection — open across
outbound HTTP calls.

The fix is a lease with a fencing token: the claim writes a random token and
a short lease deadline, then COMMITS, so no lock is held during delivery.
Every later write about that row (renew, sent, retry, dead-letter) is
conditional on the token still being ours, so a sweeper that lost its lease
can never overwrite the winner's outcome. A worker killed mid-delivery
simply lets its lease expire; any other instance then picks the row up.

Expand-only: a nullable column, no rewrite, no backfill. The previous
release ignores it, so it is safe to apply before or during a rolling
deploy. downgrade() drops the column; it holds only transient coordination
state, never attendance data.
"""
from alembic import op
import sqlalchemy as sa

revision = '0002_outbox_claim_token'
down_revision = '0001_baseline'
branch_labels = None
depends_on = None


# Plain ADD/DROP COLUMN rather than batch mode: both PostgreSQL and SQLite
# (3.35+) do these in place, and a batch "move and copy" of the attendance
# table on SQLite would have to recreate its partial outbox index by hand.

def upgrade():
    op.add_column('attendance', sa.Column('campos_claim_token', sa.String(32), nullable=True))


def downgrade():
    op.drop_column('attendance', 'campos_claim_token')
