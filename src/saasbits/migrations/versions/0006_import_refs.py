"""the account importer's (source, ref) -> id table, and a parent's guardian note

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-08
"""

import sqlalchemy as sa
from alembic import op

from saasbits.db import UTCDateTime

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "import_refs",
        sa.Column("source", sa.String(length=64), nullable=False),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("ref", sa.String(length=255), nullable=False),
        sa.Column("target_id", sa.String(length=40), nullable=False),
        sa.Column("imported_at", UTCDateTime(), nullable=False),
        sa.PrimaryKeyConstraint("source", "kind", "ref", name=op.f("pk_import_refs")),
    )
    op.create_index(op.f("ix_import_refs_target_id"), "import_refs", ["target_id"], unique=False)
    with op.batch_alter_table("family_members", schema=None) as batch_op:
        batch_op.add_column(sa.Column("attested_note", sa.String(length=255), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("family_members", schema=None) as batch_op:
        batch_op.drop_column("attested_note")
    op.drop_index(op.f("ix_import_refs_target_id"), table_name="import_refs")
    op.drop_table("import_refs")
