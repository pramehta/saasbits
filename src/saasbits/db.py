"""The schema, in SQLAlchemy 2 Core. The same tables on SQLite and PostgreSQL; changes go through Alembic migrations
(src/saasbits/migrations). Times are kept in UTC.

users           one account; `id` is a stable opaque public id (usr_...), suitable as an OpenID Connect subject.
organizations   a company, a school, a team (org_...); `seats` caps members plus open invitations (NULL: no cap).
org_groups      groups inside an organization (a class, a department).
org_members     who belongs to an organization, their role (owner, admin, group_admin, member) and group.
invitations     email-bound invitations; org_id NULL is an invitation to sign up at all (invite-only mode).
auth_tokens     one-time links sent by mail (password reset, email check); only their SHA-256 is kept.
audit_log       security events and who did them; never a password or a token.
products        product manifests (JSON), from the manifests folder or registered in the admin console.
plans           plans that may span products; `doc` is the normalized plan (JSON, see plans.py), `version` counts saves.
plan_versions   every saved version of every plan (the newest HISTORY are kept), for Restore.
plan_assignments  the plan of one user (their personal plan) or one organization, with its billing state.
product_roles   a product role (from the product's manifest) granted to one user or to every member of an organization.
oidc_clients    OpenID Connect clients (relying parties): redirect URIs, the product whose entitlements they receive,
                a SHA-256 of the secret (NULL: a public client, PKCE only), first party (no consent screen).
oidc_keys       token signing keys; the private key is encrypted (oidc/keys.py). Retired keys stay in the JWKS until
                `expires_at`.
oidc_codes      authorization codes (only their SHA-256), single use, at most 60 seconds.
oidc_tokens     access and refresh tokens (only their SHA-256); `family` links rotated refresh tokens, for reuse
                detection.
oidc_consents   what a member agreed to share with a third-party client.
oidc_sessions   which clients each provider session (`sid`) signed in to, for back-channel logout.
families        a household (fam_...): parents or guardians (adult accounts) and children.
family_members  who belongs to a family: a parent (with the guardian attestation: when, from which address) or a
                child (age group, optional birth year, whether their own login is on). One family per account.
family_invites  email-bound invitations of another adult as a co-parent (only the token's SHA-256 is kept).
family_approvals  a parent's approval for one child to sign in to one third-party client.
user_sessions   one row per browser sign-in (`sid`): ended on sign-out, sign out everywhere and the like; a session
                cookie whose `sid` is ended, unknown, idle too long or older than SAASBITS_SESSION_DAYS is refused.
backchannel_outbox  back-channel notices (logout, or a family changed) waiting to be delivered (or retried) by the
                    delivery worker.
rate_limit_hits the shared rate limiter's tries (only a SHA-256 of each key), for several worker processes.
import_refs     the account importer's map: (source app, kind, the app's own id) -> the saasbits id, so importing the
                same file again updates instead of duplicating (accounts_import.py).

A child is a `users` row of kind "child": no email, no password until a parent gives them a login (a site-wide
unique `username`).
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    MetaData,
    String,
    Table,
    Text,
    UniqueConstraint,
    create_engine,
    event,
    false,
)
from sqlalchemy.engine import Engine
from sqlalchemy.types import TypeDecorator

NAMING = {
    "ix": "ix_%(table_name)s_%(column_0_N_name)s",
    "uq": "uq_%(table_name)s_%(column_0_N_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}
metadata = MetaData(naming_convention=NAMING)


class UTCDateTime(TypeDecorator):
    """A moment in time: stored as UTC without a zone, returned as an aware UTC datetime on every database."""

    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Any) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("naive datetime")
        return value.astimezone(UTC).replace(tzinfo=None)

    def process_result_value(self, value: datetime | None, dialect: Any) -> datetime | None:
        return value.replace(tzinfo=UTC) if value is not None else None


def utcnow() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


ID = 40

users = Table(
    "users",
    metadata,
    Column("id", String(ID), primary_key=True),
    Column("email", String(254), unique=True),  # NULL only for a child (kind "child")
    Column("name", String(80), nullable=False, server_default=""),
    Column("password_hash", String(255)),
    Column("google_sub", String(255), unique=True),
    Column("email_verified_at", UTCDateTime()),
    Column("status", String(16), nullable=False, server_default="active"),
    Column("is_super_admin", Boolean(), nullable=False, server_default=false()),
    Column("session_epoch", Integer(), nullable=False, server_default="0"),
    Column("locale", String(16)),
    Column("created_at", UTCDateTime(), nullable=False),
    Column("last_login_at", UTCDateTime()),
    Column("password_changed_at", UTCDateTime()),
    Column("kind", String(16), nullable=False, server_default="adult"),  # adult | child
    Column("username", String(40), unique=True),  # a child's own login name (lower case); NULL for adults
)

organizations = Table(
    "organizations",
    metadata,
    Column("id", String(ID), primary_key=True),
    Column("name", String(120), nullable=False),
    Column("seats", Integer()),
    Column("status", String(16), nullable=False, server_default="active"),
    Column("created_at", UTCDateTime(), nullable=False),
    Column("created_by", String(ID), ForeignKey("users.id", ondelete="SET NULL")),
)

org_groups = Table(
    "org_groups",
    metadata,
    Column("id", String(ID), primary_key=True),
    Column("org_id", String(ID), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True),
    Column("name", String(60), nullable=False),
    Column("created_at", UTCDateTime(), nullable=False),
)

org_members = Table(
    "org_members",
    metadata,
    Column("org_id", String(ID), ForeignKey("organizations.id", ondelete="CASCADE"), primary_key=True),
    Column("user_id", String(ID), ForeignKey("users.id", ondelete="CASCADE"), primary_key=True, index=True),
    Column("role", String(16), nullable=False, server_default="member"),
    Column("group_id", String(ID), ForeignKey("org_groups.id", ondelete="SET NULL")),
    Column("joined_at", UTCDateTime(), nullable=False),
)

invitations = Table(
    "invitations",
    metadata,
    Column("id", Integer(), primary_key=True, autoincrement=True),
    Column("org_id", String(ID), ForeignKey("organizations.id", ondelete="CASCADE"), index=True),
    Column("email", String(254), nullable=False),
    Column("role", String(16), nullable=False, server_default="member"),
    Column("group_id", String(ID), ForeignKey("org_groups.id", ondelete="SET NULL")),
    Column("token_hash", String(64), nullable=False, unique=True),
    Column("invited_by", String(ID), ForeignKey("users.id", ondelete="SET NULL")),
    Column("created_at", UTCDateTime(), nullable=False),
    Column("expires_at", UTCDateTime(), nullable=False),
    Column("accepted_at", UTCDateTime()),
    Column("revoked_at", UTCDateTime()),
)

auth_tokens = Table(
    "auth_tokens",
    metadata,
    Column("id", Integer(), primary_key=True, autoincrement=True),
    Column("user_id", String(ID), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True),
    Column("purpose", String(20), nullable=False),
    Column("token_hash", String(64), nullable=False, unique=True),
    Column("created_at", UTCDateTime(), nullable=False),
    Column("expires_at", UTCDateTime(), nullable=False),
    Column("used_at", UTCDateTime()),
    Column("ip", String(64)),
)

audit_log = Table(
    "audit_log",
    metadata,
    Column("id", Integer(), primary_key=True, autoincrement=True),
    Column("at", UTCDateTime(), nullable=False, index=True),
    Column("event", String(40), nullable=False),
    Column("actor_id", String(ID)),
    Column("user_id", String(ID), index=True),
    Column("org_id", String(ID), index=True),
    Column("detail", String(500)),
    Column("ip", String(64)),
)
Index("ix_invitations_email", invitations.c.email)

products = Table(
    "products",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("name", String(120), nullable=False),
    Column("manifest", Text(), nullable=False),
    Column("source", String(16), nullable=False, server_default="admin"),
    Column("path", String(500)),
    Column("updated_at", UTCDateTime(), nullable=False),
    Column("updated_by", String(ID)),
)

plans = Table(
    "plans",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("name", String(120), nullable=False),
    Column("doc", Text(), nullable=False),
    Column("version", Integer(), nullable=False, server_default="1"),
    Column("updated_at", UTCDateTime(), nullable=False),
    Column("updated_by", String(ID)),
)

plan_versions = Table(
    "plan_versions",
    metadata,
    Column("id", Integer(), primary_key=True, autoincrement=True),
    Column("plan_id", String(64), ForeignKey("plans.id", ondelete="CASCADE"), nullable=False, index=True),
    Column("version", Integer(), nullable=False),
    Column("doc", Text(), nullable=False),
    Column("action", String(16), nullable=False, server_default="saved"),
    Column("saved_at", UTCDateTime(), nullable=False),
    Column("saved_by", String(ID)),
    UniqueConstraint("plan_id", "version"),
)

plan_assignments = Table(
    "plan_assignments",
    metadata,
    Column("id", Integer(), primary_key=True, autoincrement=True),
    Column("user_id", String(ID), ForeignKey("users.id", ondelete="CASCADE"), unique=True),
    Column("org_id", String(ID), ForeignKey("organizations.id", ondelete="CASCADE"), unique=True),
    Column("plan_id", String(64), ForeignKey("plans.id"), nullable=False, index=True),
    Column("plan_renews_at", UTCDateTime()),
    Column("cancel_at_period_end", Boolean(), nullable=False, server_default=false()),
    Column("billing", String(16)),
    Column("billing_ref", String(255)),
    Column("assigned_at", UTCDateTime(), nullable=False),
    Column("assigned_by", String(ID)),
)

product_roles = Table(
    "product_roles",
    metadata,
    Column("id", Integer(), primary_key=True, autoincrement=True),
    Column("product_id", String(64), ForeignKey("products.id", ondelete="CASCADE"), nullable=False, index=True),
    Column("role", String(64), nullable=False),
    Column("user_id", String(ID), ForeignKey("users.id", ondelete="CASCADE"), index=True),
    Column("org_id", String(ID), ForeignKey("organizations.id", ondelete="CASCADE"), index=True),
    Column("granted_at", UTCDateTime(), nullable=False),
    Column("granted_by", String(ID)),
)

oidc_clients = Table(
    "oidc_clients",
    metadata,
    Column("id", String(64), primary_key=True),
    Column("name", String(120), nullable=False),
    Column("secret_hash", String(64)),
    Column("redirect_uris", Text(), nullable=False),
    Column("post_logout_redirect_uris", Text(), nullable=False),
    Column("backchannel_logout_uri", String(500)),
    # OpenID Connect's initiate_login_uri: where a sign-in to this client starts (its own login page)
    Column("initiate_login_uri", String(500)),
    Column("product_id", String(64)),
    Column("first_party", Boolean(), nullable=False, server_default=false()),
    Column("created_at", UTCDateTime(), nullable=False),
    Column("created_by", String(ID)),
    Column("updated_at", UTCDateTime(), nullable=False),
    Column("secret_rotated_at", UTCDateTime()),
)

oidc_keys = Table(
    "oidc_keys",
    metadata,
    Column("kid", String(64), primary_key=True),
    Column("alg", String(10), nullable=False),
    Column("public_jwk", Text(), nullable=False),
    Column("private_key", Text(), nullable=False),
    Column("created_at", UTCDateTime(), nullable=False),
    Column("retired_at", UTCDateTime()),
    Column("expires_at", UTCDateTime()),
)

oidc_codes = Table(
    "oidc_codes",
    metadata,
    Column("code_hash", String(64), primary_key=True),
    Column("client_id", String(64), ForeignKey("oidc_clients.id", ondelete="CASCADE"), nullable=False),
    Column("user_id", String(ID), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True),
    Column("sid", String(64), nullable=False),
    Column("redirect_uri", String(500), nullable=False),
    Column("scope", String(255), nullable=False),
    Column("nonce", String(255)),
    Column("code_challenge", String(128), nullable=False),
    Column("code_challenge_method", String(8), nullable=False),
    Column("auth_time", Integer(), nullable=False),
    Column("epoch", Integer(), nullable=False),
    Column("created_at", UTCDateTime(), nullable=False),
    Column("expires_at", UTCDateTime(), nullable=False),
    Column("used_at", UTCDateTime()),
)

oidc_tokens = Table(
    "oidc_tokens",
    metadata,
    Column("id", Integer(), primary_key=True, autoincrement=True),
    Column("client_id", String(64), ForeignKey("oidc_clients.id", ondelete="CASCADE"), nullable=False, index=True),
    Column("user_id", String(ID), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True),
    Column("sid", String(64), index=True),
    Column("scope", String(255), nullable=False),
    Column("access_hash", String(64), nullable=False, unique=True),
    Column("access_expires_at", UTCDateTime(), nullable=False),
    Column("refresh_hash", String(64), unique=True),
    Column("refresh_expires_at", UTCDateTime()),
    Column("family", String(64), nullable=False, index=True),
    Column("code_hash", String(64)),
    Column("created_at", UTCDateTime(), nullable=False),
    Column("rotated_at", UTCDateTime()),
    Column("revoked_at", UTCDateTime()),
    # the encrypted answer this refresh token's rotation gave, kept for a few seconds (the refresh grace window)
    Column("successor", Text()),
)

oidc_consents = Table(
    "oidc_consents",
    metadata,
    Column("user_id", String(ID), ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
    Column("client_id", String(64), ForeignKey("oidc_clients.id", ondelete="CASCADE"), primary_key=True),
    Column("scope", String(255), nullable=False),
    Column("granted_at", UTCDateTime(), nullable=False),
)

oidc_sessions = Table(
    "oidc_sessions",
    metadata,
    Column("id", Integer(), primary_key=True, autoincrement=True),
    Column("sid", String(64), nullable=False, index=True),
    Column("user_id", String(ID), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True),
    Column("client_id", String(64), ForeignKey("oidc_clients.id", ondelete="CASCADE"), nullable=False),
    Column("created_at", UTCDateTime(), nullable=False),
    Column("ended_at", UTCDateTime()),
    UniqueConstraint("sid", "client_id"),
)

families = Table(
    "families",
    metadata,
    Column("id", String(ID), primary_key=True),
    Column("name", String(80), nullable=False),
    Column("created_at", UTCDateTime(), nullable=False),
    Column("created_by", String(ID), ForeignKey("users.id", ondelete="SET NULL")),
)

family_members = Table(
    "family_members",
    metadata,
    Column("user_id", String(ID), ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
    Column("family_id", String(ID), ForeignKey("families.id", ondelete="CASCADE"), nullable=False, index=True),
    Column("role", String(16), nullable=False),  # parent | child
    Column("age_group", String(32)),  # children only
    Column("birth_year", Integer()),  # children only, optional
    Column("login_enabled", Boolean(), nullable=False, server_default=false()),  # children only
    Column("attested_at", UTCDateTime()),  # parents only: "I am the parent or legal guardian, 18 or older"
    Column("attested_ip", String(64)),
    Column("attested_note", String(255)),  # parents only: a note brought over by the account importer
    Column("added_by", String(ID)),
    Column("joined_at", UTCDateTime(), nullable=False),
)

family_invites = Table(
    "family_invites",
    metadata,
    Column("id", Integer(), primary_key=True, autoincrement=True),
    Column("family_id", String(ID), ForeignKey("families.id", ondelete="CASCADE"), nullable=False, index=True),
    Column("email", String(254), nullable=False, index=True),
    Column("token_hash", String(64), nullable=False, unique=True),
    Column("invited_by", String(ID), ForeignKey("users.id", ondelete="SET NULL")),
    Column("created_at", UTCDateTime(), nullable=False),
    Column("expires_at", UTCDateTime(), nullable=False),
    Column("accepted_at", UTCDateTime()),
    Column("revoked_at", UTCDateTime()),
)

family_approvals = Table(
    "family_approvals",
    metadata,
    Column("child_id", String(ID), ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
    Column("client_id", String(64), ForeignKey("oidc_clients.id", ondelete="CASCADE"), primary_key=True),
    Column("approved_by", String(ID)),
    Column("approved_at", UTCDateTime(), nullable=False),
)

user_sessions = Table(
    "user_sessions",
    metadata,
    Column("sid", String(64), primary_key=True),
    Column("user_id", String(ID), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True),
    Column("created_at", UTCDateTime(), nullable=False),
    Column("last_seen_at", UTCDateTime(), nullable=False),
    Column("ended_at", UTCDateTime()),
    Column("ip", String(64)),
)

backchannel_outbox = Table(
    "backchannel_outbox",
    metadata,
    Column("id", Integer(), primary_key=True, autoincrement=True),
    Column("client_id", String(64), ForeignKey("oidc_clients.id", ondelete="CASCADE"), nullable=False, index=True),
    Column("sub", String(ID), nullable=False),  # no foreign key: the notice outlives a deleted account
    Column("sid", String(64)),
    Column("deleted", Boolean(), nullable=False, server_default=false()),
    Column("reason", String(40)),
    # set: not a logout but a "family changed" notice for this family (the parent `sub` stays signed in)
    Column("family_id", String(ID)),
    # set ("entitlements"): not a logout but an "entitlements changed" notice (the `sub` stays signed in)
    Column("event", String(40)),
    Column("created_at", UTCDateTime(), nullable=False),
    Column("attempts", Integer(), nullable=False, server_default="0"),
    Column("next_attempt_at", UTCDateTime(), nullable=False, index=True),
    Column("locked_until", UTCDateTime()),
    Column("sent_at", UTCDateTime()),
    Column("failed_at", UTCDateTime()),
    Column("last_status", Integer()),
)

import_refs = Table(
    "import_refs",
    metadata,
    Column("source", String(64), primary_key=True),
    Column("kind", String(16), primary_key=True),  # user | child | family | org | group
    Column("ref", String(255), primary_key=True),
    Column("target_id", String(ID), nullable=False, index=True),  # no foreign key: users, families or orgs
    Column("imported_at", UTCDateTime(), nullable=False),
)

rate_limit_hits = Table(
    "rate_limit_hits",
    metadata,
    Column("id", Integer(), primary_key=True, autoincrement=True),
    Column("name", String(40), nullable=False),
    Column("key_hash", String(64), nullable=False),
    Column("at", UTCDateTime(), nullable=False),
    Index("ix_rate_limit_hits_name_key_at", "name", "key_hash", "at"),
)

# Children before parents: the order in which rows are deleted when a database is emptied (tests).
TABLES = [
    import_refs,
    rate_limit_hits,
    backchannel_outbox,
    user_sessions,
    family_approvals,
    family_invites,
    family_members,
    families,
    oidc_sessions,
    oidc_consents,
    oidc_tokens,
    oidc_codes,
    oidc_keys,
    oidc_clients,
    product_roles,
    plan_assignments,
    plan_versions,
    plans,
    products,
    audit_log,
    auth_tokens,
    invitations,
    org_members,
    org_groups,
    organizations,
    users,
]


def make_engine(url: str) -> Engine:
    """An engine for DATABASE_URL. SQLite: the folder is made, and foreign keys are switched on for every connection."""
    if url.startswith("sqlite:///") and not url.startswith("sqlite:///:memory:"):
        path = url[len("sqlite:///") :].split("?", 1)[0]
        if path:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
    engine = create_engine(url, future=True, pool_pre_ping=not url.startswith("sqlite"))
    if engine.dialect.name == "sqlite":

        @event.listens_for(engine, "connect")
        def _fk_on(dbapi_conn: Any, _record: Any) -> None:
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys = ON")
            cur.close()

    return engine


def migrations_config(engine: Engine) -> Any:
    from alembic.config import Config

    cfg = Config()
    cfg.set_main_option("script_location", str(Path(__file__).parent / "migrations"))
    cfg.attributes["engine"] = engine
    return cfg


def upgrade(engine: Engine, revision: str = "head") -> None:
    """Bring the database's schema up to `revision` (the newest by default)."""
    from alembic import command

    command.upgrade(migrations_config(engine), revision)


def downgrade(engine: Engine, revision: str) -> None:
    from alembic import command

    command.downgrade(migrations_config(engine), revision)
