"""back-channel outbox: family-changed notices (backchannel_outbox.family_id)

Revision ID: 0007
Revises: 0006
Create Date: 2026-12-08
"""

import sqlalchemy as sa
from alembic import op

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("backchannel_outbox", schema=None) as batch_op:
        batch_op.add_column(sa.Column("family_id", sa.String(length=40), nullable=True))


def downgrade() -> None:
    op.execute("DELETE FROM backchannel_outbox WHERE family_id IS NOT NULL")  # not logout notices: no meaning before
    with op.batch_alter_table("backchannel_outbox", schema=None) as batch_op:
        batch_op.drop_column("family_id")
