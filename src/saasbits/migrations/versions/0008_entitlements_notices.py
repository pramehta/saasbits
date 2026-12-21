"""entitlements-changed notices (backchannel_outbox.event), a client's start URI (oidc_clients.initiate_login_uri)

Revision ID: 0008
Revises: 0007
Create Date: 2026-12-08
"""

import sqlalchemy as sa
from alembic import op

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("backchannel_outbox", schema=None) as batch_op:
        batch_op.add_column(sa.Column("event", sa.String(length=40), nullable=True))
    with op.batch_alter_table("oidc_clients", schema=None) as batch_op:
        batch_op.add_column(sa.Column("initiate_login_uri", sa.String(length=500), nullable=True))


def downgrade() -> None:
    op.execute("DELETE FROM backchannel_outbox WHERE event IS NOT NULL")  # not logout notices: no meaning before
    with op.batch_alter_table("oidc_clients", schema=None) as batch_op:
        batch_op.drop_column("initiate_login_uri")
    with op.batch_alter_table("backchannel_outbox", schema=None) as batch_op:
        batch_op.drop_column("event")
