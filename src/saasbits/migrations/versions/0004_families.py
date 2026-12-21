"""families

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-08
"""

import sqlalchemy as sa
from alembic import op

from saasbits.db import UTCDateTime

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # A child's account has no email: users.email may be NULL (still unique), and users get a kind and a username.
    with op.batch_alter_table("users", schema=None) as batch_op:
        batch_op.alter_column("email", existing_type=sa.String(length=254), nullable=True)
        batch_op.add_column(sa.Column("kind", sa.String(length=16), server_default="adult", nullable=False))
        batch_op.add_column(sa.Column("username", sa.String(length=40), nullable=True))
        batch_op.create_unique_constraint(batch_op.f("uq_users_username"), ["username"])

    op.create_table(
        "families",
        sa.Column("id", sa.String(length=40), nullable=False),
        sa.Column("name", sa.String(length=80), nullable=False),
        sa.Column("created_at", UTCDateTime(), nullable=False),
        sa.Column("created_by", sa.String(length=40), nullable=True),
        sa.ForeignKeyConstraint(
            ["created_by"], ["users.id"], name=op.f("fk_families_created_by_users"), ondelete="SET NULL"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_families")),
    )
    op.create_table(
        "family_members",
        sa.Column("user_id", sa.String(length=40), nullable=False),
        sa.Column("family_id", sa.String(length=40), nullable=False),
        sa.Column("role", sa.String(length=16), nullable=False),
        sa.Column("age_group", sa.String(length=32), nullable=True),
        sa.Column("birth_year", sa.Integer(), nullable=True),
        sa.Column("login_enabled", sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column("attested_at", UTCDateTime(), nullable=True),
        sa.Column("attested_ip", sa.String(length=64), nullable=True),
        sa.Column("added_by", sa.String(length=40), nullable=True),
        sa.Column("joined_at", UTCDateTime(), nullable=False),
        sa.ForeignKeyConstraint(
            ["family_id"], ["families.id"], name=op.f("fk_family_members_family_id_families"), ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name=op.f("fk_family_members_user_id_users"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("user_id", name=op.f("pk_family_members")),
    )
    with op.batch_alter_table("family_members", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_family_members_family_id"), ["family_id"], unique=False)

    op.create_table(
        "family_invites",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("family_id", sa.String(length=40), nullable=False),
        sa.Column("email", sa.String(length=254), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("invited_by", sa.String(length=40), nullable=True),
        sa.Column("created_at", UTCDateTime(), nullable=False),
        sa.Column("expires_at", UTCDateTime(), nullable=False),
        sa.Column("accepted_at", UTCDateTime(), nullable=True),
        sa.Column("revoked_at", UTCDateTime(), nullable=True),
        sa.ForeignKeyConstraint(
            ["family_id"], ["families.id"], name=op.f("fk_family_invites_family_id_families"), ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["invited_by"], ["users.id"], name=op.f("fk_family_invites_invited_by_users"), ondelete="SET NULL"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_family_invites")),
        sa.UniqueConstraint("token_hash", name=op.f("uq_family_invites_token_hash")),
    )
    with op.batch_alter_table("family_invites", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_family_invites_email"), ["email"], unique=False)
        batch_op.create_index(batch_op.f("ix_family_invites_family_id"), ["family_id"], unique=False)

    op.create_table(
        "family_approvals",
        sa.Column("child_id", sa.String(length=40), nullable=False),
        sa.Column("client_id", sa.String(length=64), nullable=False),
        sa.Column("approved_by", sa.String(length=40), nullable=True),
        sa.Column("approved_at", UTCDateTime(), nullable=False),
        sa.ForeignKeyConstraint(
            ["child_id"], ["users.id"], name=op.f("fk_family_approvals_child_id_users"), ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["client_id"],
            ["oidc_clients.id"],
            name=op.f("fk_family_approvals_client_id_oidc_clients"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("child_id", "client_id", name=op.f("pk_family_approvals")),
    )


def downgrade() -> None:
    op.drop_table("family_approvals")
    with op.batch_alter_table("family_invites", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_family_invites_family_id"))
        batch_op.drop_index(batch_op.f("ix_family_invites_email"))
    op.drop_table("family_invites")
    with op.batch_alter_table("family_members", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_family_members_family_id"))
    op.drop_table("family_members")
    op.drop_table("families")
    # children's accounts cannot exist without an email: they go (with everything of theirs)
    # (foreign keys may be off while migrating, so what points at them is removed here, not by a cascade)
    kids = "SELECT id FROM users WHERE email IS NULL"
    for table in (
        "org_members",
        "auth_tokens",
        "plan_assignments",
        "product_roles",
        "oidc_codes",
        "oidc_tokens",
        "oidc_consents",
        "oidc_sessions",
    ):
        op.execute(sa.text(f"DELETE FROM {table} WHERE user_id IN ({kids})"))  # noqa: S608 (fixed names)
    op.execute(sa.text(f"UPDATE organizations SET created_by = NULL WHERE created_by IN ({kids})"))  # noqa: S608
    op.execute(sa.text(f"UPDATE invitations SET invited_by = NULL WHERE invited_by IN ({kids})"))  # noqa: S608
    op.execute(sa.text("DELETE FROM users WHERE email IS NULL"))
    with op.batch_alter_table("users", schema=None) as batch_op:
        batch_op.drop_constraint(batch_op.f("uq_users_username"), type_="unique")
        batch_op.drop_column("username")
        batch_op.drop_column("kind")
        batch_op.alter_column("email", existing_type=sa.String(length=254), nullable=False)
