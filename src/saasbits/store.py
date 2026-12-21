"""Every read and write of the accounts database, through SQLAlchemy Core. Rows come back as plain dicts.

The store never decides who may do what: that is the views' job (views/*.py, roles.py). It keeps the data rules
that must hold whatever calls it: emails in lower case, a newer one-time link replaces an older one of the same
kind, a link or an invitation is used at most once, and deleting an account removes everything that is theirs.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Iterable
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import case, delete, func, insert, or_, select, update
from sqlalchemy.engine import Engine

from .db import (
    TABLES,
    audit_log,
    auth_tokens,
    families,
    family_members,
    import_refs,
    invitations,
    oidc_clients,
    oidc_consents,
    oidc_sessions,
    org_groups,
    org_members,
    organizations,
    plan_assignments,
    plan_versions,
    plans,
    product_roles,
    products,
    user_sessions,
    users,
    utcnow,
)
from .families import Families
from .security import new_id

Row = dict[str, Any]
log = logging.getLogger(__name__)
USER_FIELDS = (
    "name",
    "password_hash",
    "google_sub",
    "email_verified_at",
    "status",
    "is_super_admin",
    "locale",
    "last_login_at",
    "password_changed_at",
)
ORG_FIELDS = ("name", "seats", "status")
ASSIGNMENT_FIELDS = ("plan_id", "plan_renews_at", "cancel_at_period_end", "billing", "billing_ref")
HISTORY = 50  # plan versions kept per plan
ROLE_ORDER = case(
    (org_members.c.role == "owner", 0),
    (org_members.c.role == "admin", 1),
    (org_members.c.role == "group_admin", 2),
    else_=3,
)


def _one(result: Any) -> Row | None:
    r = result.first()
    return dict(r._mapping) if r else None


def _all(result: Any) -> list[Row]:
    return [dict(r._mapping) for r in result]


def _like(q: str) -> str:
    return "%" + q.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


class Store:
    """Listeners (`on`) hear "sessions_ended" (an account's session epoch was raised: sign out everywhere, a new
    password, an account switched off) and "user_deleting" (just before an account is deleted), with the user id;
    the OpenID Connect provider uses them to sign the account out of every product (back-channel logout).

    Entitlements listeners (`on_entitlements`) hear (user ids, reason) after a change that alters what members may
    use: joining, leaving or being removed from an organization, a new organization role or group, an
    organization's status or name, an organization's or a member's plan (and a parent's plan reaches their
    children), a product role granted or revoked, the super-admin flag. For an organization-wide change every member
    is named. The provider tells the products where they are signed in (an entitlements-changed notice)."""

    def __init__(self, engine: Engine) -> None:
        self.engine = engine
        self.families = Families(engine)
        self._listeners: dict[str, list[Callable[[str], None]]] = {}
        self._ent_listeners: list[Callable[[list[str], str], None]] = []

    def on(self, event: str, listener: Callable[[str], None]) -> None:
        self._listeners.setdefault(event, []).append(listener)

    def on_entitlements(self, listener: Callable[[list[str], str], None]) -> None:
        self._ent_listeners.append(listener)

    def _ent_changed(self, user_ids: Iterable[str | None], reason: str) -> None:
        ids = list(dict.fromkeys(u for u in user_ids if u))
        if not ids:
            return
        for listener in self._ent_listeners:
            try:
                listener(ids, reason)
            except Exception:  # a listener must never stop the change that called it
                log.exception("entitlements listener failed")

    def _org_member_ids(self, org_id: str | None, group_id: str | None = None) -> list[str]:
        if not org_id:
            return []
        stmt = select(org_members.c.user_id).where(org_members.c.org_id == org_id)
        if group_id:
            stmt = stmt.where(org_members.c.group_id == group_id)
        with self.engine.connect() as c:
            return [r.user_id for r in c.execute(stmt)]

    def _plan_holders(self, user_id: str | None, org_id: str | None) -> list[str]:
        """Whose entitlements a plan assignment touches: the organization's members, or the member and (a parent)
        their family's children (a child holds the family's plan)."""
        if org_id:
            return self._org_member_ids(org_id)
        if not user_id:
            return []
        m = self.families.membership(user_id)
        kids = [ch["id"] for ch in self.families.children(m["family_id"])] if m and m["role"] == "parent" else []
        return [user_id, *kids]

    def _emit(self, event: str, user_id: str) -> None:
        for listener in self._listeners.get(event, []):
            try:
                listener(user_id)
            except Exception:  # a listener must never stop the change that called it
                log.exception("listener for %s failed", event)

    # ------------------------------------------------------------------ users
    def create_user(self, email: str, name: str, password_hash: str | None, **fields: Any) -> str:
        uid, now = new_id("usr"), utcnow()
        values = {k: v for k, v in fields.items() if k in USER_FIELDS}
        if password_hash:  # when the password was set: a configured super admin needs it set after confirmation
            values.setdefault("password_changed_at", now)
        with self.engine.begin() as c:
            c.execute(
                insert(users).values(
                    id=uid,
                    email=email.strip().lower(),
                    name=name,
                    password_hash=password_hash,
                    created_at=now,
                    **values,
                )
            )
        return uid

    def user(self, user_id: str | None) -> Row | None:
        if not user_id:
            return None
        with self.engine.connect() as c:
            return _one(c.execute(select(users).where(users.c.id == user_id)))

    def user_by_email(self, email: str | None) -> Row | None:
        if not email:
            return None
        with self.engine.connect() as c:
            return _one(c.execute(select(users).where(users.c.email == email.strip().lower())))

    def user_by_google(self, sub: str) -> Row | None:
        with self.engine.connect() as c:
            return _one(c.execute(select(users).where(users.c.google_sub == sub)))

    def user_update(self, user_id: str, **fields: Any) -> None:
        values = {k: v for k, v in fields.items() if k in USER_FIELDS}
        if not values:
            return
        before = self.user(user_id) if "is_super_admin" in values else None
        with self.engine.begin() as c:
            c.execute(update(users).where(users.c.id == user_id).values(**values))
        if before is not None and bool(before["is_super_admin"]) != bool(values["is_super_admin"]):
            self._ent_changed([user_id], "super_admin_changed")

    def end_sessions(self, user_id: str) -> None:
        """Every session of this account stops working (each carries the number this raises, and its record on the
        server is ended)."""
        with self.engine.begin() as c:
            c.execute(update(users).where(users.c.id == user_id).values(session_epoch=users.c.session_epoch + 1))
            c.execute(
                update(user_sessions)
                .where(user_sessions.c.user_id == user_id, user_sessions.c.ended_at.is_(None))
                .values(ended_at=utcnow())
            )
        self._emit("sessions_ended", user_id)

    # ------------------------------------------------------------------ browser sessions (server-side records)
    def session_start(self, sid: str, user_id: str, ip: str | None = None) -> None:
        now = utcnow()
        with self.engine.begin() as c:
            c.execute(insert(user_sessions).values(sid=sid, user_id=user_id, created_at=now, last_seen_at=now, ip=ip))

    def session(self, sid: str | None) -> Row | None:
        if not sid:
            return None
        with self.engine.connect() as c:
            return _one(c.execute(select(user_sessions).where(user_sessions.c.sid == sid)))

    def session_touch(self, sid: str) -> None:
        with self.engine.begin() as c:
            c.execute(update(user_sessions).where(user_sessions.c.sid == sid).values(last_seen_at=utcnow()))

    def session_end(self, sid: str) -> None:
        with self.engine.begin() as c:
            c.execute(
                update(user_sessions)
                .where(user_sessions.c.sid == sid, user_sessions.c.ended_at.is_(None))
                .values(ended_at=utcnow())
            )

    def session_open(self, sid: str | None) -> bool:
        """The browser session `sid` exists and has not ended (lifetimes are checked by the caller)."""
        row = self.session(sid)
        return bool(row) and row["ended_at"] is None  # type: ignore[index]

    def sessions_prune(self, before: datetime) -> int:
        """Deletes session records that ended, or were last seen, before `before`."""
        with self.engine.begin() as c:
            return int(
                c.execute(
                    delete(user_sessions).where(
                        or_(user_sessions.c.ended_at < before, user_sessions.c.last_seen_at < before)
                    )
                ).rowcount
                or 0
            )

    def users_find(self, q: str = "", limit: int = 100) -> list[Row]:
        stmt = select(users).order_by(users.c.created_at.desc(), users.c.email).limit(limit)
        if q.strip():
            pat = _like(q.strip())
            stmt = stmt.where(
                or_(func.lower(users.c.email).like(pat, escape="\\"), func.lower(users.c.name).like(pat, escape="\\"))
            )
        with self.engine.connect() as c:
            return _all(c.execute(stmt))

    def users_count(self) -> int:
        with self.engine.connect() as c:
            return int(c.execute(select(func.count()).select_from(users)).scalar_one())

    def super_admins_flagged(self) -> list[Row]:
        with self.engine.connect() as c:
            return _all(c.execute(select(users).where(users.c.is_super_admin.is_(True))))

    # ------------------------------------------------------------------ one-time links (reset, verify)
    def token_add(self, user_id: str, purpose: str, token_hash: str, minutes: int, ip: str | None = None) -> None:
        now = utcnow()
        with self.engine.begin() as c:
            c.execute(  # an older link of the same kind stops working
                update(auth_tokens)
                .where(
                    auth_tokens.c.user_id == user_id, auth_tokens.c.purpose == purpose, auth_tokens.c.used_at.is_(None)
                )
                .values(used_at=now)
            )
            c.execute(
                insert(auth_tokens).values(
                    user_id=user_id,
                    purpose=purpose,
                    token_hash=token_hash,
                    created_at=now,
                    expires_at=now + timedelta(minutes=minutes),
                    ip=ip,
                )
            )

    def token(self, purpose: str, token_hash: str) -> Row | None:
        """The link's row while it can still be used, else None."""
        with self.engine.connect() as c:
            r = _one(
                c.execute(
                    select(auth_tokens).where(
                        auth_tokens.c.purpose == purpose,
                        auth_tokens.c.token_hash == token_hash,
                        auth_tokens.c.used_at.is_(None),
                    )
                )
            )
        return r if r and r["expires_at"] > utcnow() else None

    def token_use(self, token_id: int) -> bool:
        """Marks the link used; False when it already was (two clicks at once: only one wins)."""
        with self.engine.begin() as c:
            res = c.execute(
                update(auth_tokens)
                .where(auth_tokens.c.id == token_id, auth_tokens.c.used_at.is_(None))
                .values(used_at=utcnow())
            )
            return res.rowcount > 0

    # ------------------------------------------------------------------ audit log
    def audit_last(self, event: str, detail_prefix: str) -> str | None:
        """The detail of the newest audit row of `event` whose detail starts with `detail_prefix`, or None."""
        stmt = (
            select(audit_log.c.detail)
            .where(audit_log.c.event == event, audit_log.c.detail.startswith(detail_prefix, autoescape=True))
            .order_by(audit_log.c.id.desc())
            .limit(1)
        )
        with self.engine.connect() as c:
            return c.execute(stmt).scalar()

    def audit(
        self,
        event: str,
        actor_id: str | None = None,
        user_id: str | None = None,
        org_id: str | None = None,
        detail: str | None = None,
        ip: str | None = None,
    ) -> None:
        with self.engine.begin() as c:
            c.execute(
                insert(audit_log).values(
                    at=utcnow(),
                    event=event,
                    actor_id=actor_id,
                    user_id=user_id,
                    org_id=org_id,
                    detail=(detail or None) and str(detail)[:500],
                    ip=ip,
                )
            )

    def audit_rows(self, limit: int = 200, org_id: str | None = None, user_id: str | None = None) -> list[Row]:
        u, a, o = users.alias("u"), users.alias("a"), organizations.alias("o")
        stmt = (
            select(audit_log, u.c.email.label("user_email"), a.c.email.label("actor_email"), o.c.name.label("org_name"))
            .select_from(
                audit_log.outerjoin(u, u.c.id == audit_log.c.user_id)
                .outerjoin(a, a.c.id == audit_log.c.actor_id)
                .outerjoin(o, o.c.id == audit_log.c.org_id)
            )
            .order_by(audit_log.c.id.desc())
            .limit(limit)
        )
        if org_id:
            stmt = stmt.where(audit_log.c.org_id == org_id)
        if user_id:
            stmt = stmt.where(or_(audit_log.c.user_id == user_id, audit_log.c.actor_id == user_id))
        with self.engine.connect() as c:
            return _all(c.execute(stmt))

    # ------------------------------------------------------------------ organizations
    def org_create(self, name: str, seats: int | None, created_by: str | None) -> str:
        oid = new_id("org")
        with self.engine.begin() as c:
            c.execute(
                insert(organizations).values(id=oid, name=name, seats=seats, created_at=utcnow(), created_by=created_by)
            )
        return oid

    def org(self, org_id: str | None) -> Row | None:
        if not org_id:
            return None
        with self.engine.connect() as c:
            return _one(c.execute(select(organizations).where(organizations.c.id == org_id)))

    def orgs(self, q: str = "", limit: int = 200) -> list[Row]:
        count = select(func.count()).where(org_members.c.org_id == organizations.c.id).scalar_subquery()
        stmt = select(organizations, count.label("members")).order_by(func.lower(organizations.c.name)).limit(limit)
        if q.strip():
            stmt = stmt.where(func.lower(organizations.c.name).like(_like(q.strip()), escape="\\"))
        with self.engine.connect() as c:
            return _all(c.execute(stmt))

    def org_update(self, org_id: str, **fields: Any) -> None:
        values = {k: v for k, v in fields.items() if k in ORG_FIELDS}
        if not values:
            return
        before = self.org(org_id) or {}
        with self.engine.begin() as c:
            c.execute(update(organizations).where(organizations.c.id == org_id).values(**values))
        changed = [k for k in ("status", "name") if k in values and values[k] != before.get(k)]
        if before and changed:  # the status decides whether it counts; the name is in the entitlements (`orgs`)
            self._ent_changed(self._org_member_ids(org_id), f"org_{changed[0]}_changed")

    def orgs_of(self, user_id: str) -> list[Row]:
        """The organizations this account belongs to, with its role and group in each."""
        stmt = (
            select(organizations, org_members.c.role, org_members.c.group_id, org_groups.c.name.label("group_name"))
            .select_from(
                org_members.join(organizations, organizations.c.id == org_members.c.org_id).outerjoin(
                    org_groups, org_groups.c.id == org_members.c.group_id
                )
            )
            .where(org_members.c.user_id == user_id)
            .order_by(func.lower(organizations.c.name))
        )
        with self.engine.connect() as c:
            return _all(c.execute(stmt))

    def org_members(self, org_id: str) -> list[Row]:
        stmt = (
            select(
                users.c.id,
                users.c.email,
                users.c.name,
                users.c.status,
                users.c.last_login_at,
                users.c.email_verified_at,
                org_members.c.role,
                org_members.c.group_id,
                org_members.c.joined_at,
                org_groups.c.name.label("group_name"),
            )
            .select_from(
                org_members.join(users, users.c.id == org_members.c.user_id).outerjoin(
                    org_groups, org_groups.c.id == org_members.c.group_id
                )
            )
            .where(org_members.c.org_id == org_id)
            .order_by(ROLE_ORDER, func.lower(users.c.name), users.c.email)
        )
        with self.engine.connect() as c:
            return _all(c.execute(stmt))

    def org_member(self, org_id: str, user_id: str) -> Row | None:
        with self.engine.connect() as c:
            return _one(
                c.execute(select(org_members).where(org_members.c.org_id == org_id, org_members.c.user_id == user_id))
            )

    def org_join(self, org_id: str, user_id: str, role: str = "member", group_id: str | None = None) -> None:
        """Adds the member, or gives an existing member the new role (and the group, when one is given)."""
        with self.engine.begin() as c:
            have = c.execute(
                select(org_members.c.role, org_members.c.group_id).where(
                    org_members.c.org_id == org_id, org_members.c.user_id == user_id
                )
            ).first()
            if have:
                values: dict[str, Any] = {"role": role}
                if group_id:
                    values["group_id"] = group_id
                c.execute(
                    update(org_members)
                    .where(org_members.c.org_id == org_id, org_members.c.user_id == user_id)
                    .values(**values)
                )
            else:
                c.execute(
                    insert(org_members).values(
                        org_id=org_id, user_id=user_id, role=role, group_id=group_id, joined_at=utcnow()
                    )
                )
        if not have:
            self._ent_changed([user_id], "org_joined")
        elif have.role != role or (group_id and have.group_id != group_id):
            self._ent_changed([user_id], "org_role_changed")

    def org_member_set(self, org_id: str, user_id: str, **fields: Any) -> None:
        values = {k: v for k, v in fields.items() if k in ("role", "group_id")}
        if values:
            with self.engine.begin() as c:
                done = c.execute(
                    update(org_members)
                    .where(org_members.c.org_id == org_id, org_members.c.user_id == user_id)
                    .values(**values)
                ).rowcount
            if done:
                self._ent_changed([user_id], "org_role_changed" if "role" in values else "org_group_changed")

    def org_leave(self, org_id: str, user_id: str) -> None:
        with self.engine.begin() as c:
            done = c.execute(
                delete(org_members).where(org_members.c.org_id == org_id, org_members.c.user_id == user_id)
            ).rowcount
        if done:
            self._ent_changed([user_id], "org_left")

    def org_owner_count(self, org_id: str) -> int:
        with self.engine.connect() as c:
            return int(
                c.execute(
                    select(func.count()).where(org_members.c.org_id == org_id, org_members.c.role == "owner")
                ).scalar_one()
            )

    def org_roles_of(self, user_ids: Iterable[str]) -> dict[str, list[str]]:
        """{user_id: [their role in each organization they belong to]}"""
        ids = list(user_ids)
        out: dict[str, list[str]] = {}
        if not ids:
            return out
        with self.engine.connect() as c:
            for r in c.execute(select(org_members.c.user_id, org_members.c.role).where(org_members.c.user_id.in_(ids))):
                out.setdefault(r.user_id, []).append(r.role)
        return out

    # ------------------------------------------------------------------ groups
    def org_groups(self, org_id: str) -> list[Row]:
        count = select(func.count()).where(org_members.c.group_id == org_groups.c.id).scalar_subquery()
        stmt = (
            select(org_groups, count.label("members"))
            .where(org_groups.c.org_id == org_id)
            .order_by(func.lower(org_groups.c.name))
        )
        with self.engine.connect() as c:
            return _all(c.execute(stmt))

    def org_group(self, org_id: str, group_id: str | None) -> Row | None:
        if not group_id:
            return None
        with self.engine.connect() as c:
            return _one(c.execute(select(org_groups).where(org_groups.c.id == group_id, org_groups.c.org_id == org_id)))

    def org_group_add(self, org_id: str, name: str) -> str:
        gid = new_id("grp")
        with self.engine.begin() as c:
            c.execute(insert(org_groups).values(id=gid, org_id=org_id, name=name, created_at=utcnow()))
        return gid

    def org_group_drop(self, org_id: str, group_id: str) -> bool:
        members = self._org_member_ids(org_id, group_id)  # their group goes (set to none)
        with self.engine.begin() as c:
            done = (
                c.execute(delete(org_groups).where(org_groups.c.id == group_id, org_groups.c.org_id == org_id)).rowcount
                > 0
            )
        if done:
            self._ent_changed(members, "org_group_changed")
        return done

    # ------------------------------------------------------------------ invitations
    def invite_add(
        self,
        org_id: str | None,
        email: str,
        role: str,
        group_id: str | None,
        token_hash: str,
        invited_by: str | None,
        days: int,
    ) -> int:
        """A new invitation; an open one to the same address for the same organization stops working."""
        now, email = utcnow(), email.strip().lower()
        same_org = invitations.c.org_id.is_(None) if org_id is None else invitations.c.org_id == org_id
        with self.engine.begin() as c:
            c.execute(
                update(invitations)
                .where(
                    same_org,
                    invitations.c.email == email,
                    invitations.c.accepted_at.is_(None),
                    invitations.c.revoked_at.is_(None),
                )
                .values(revoked_at=now)
            )
            res = c.execute(
                insert(invitations).values(
                    org_id=org_id,
                    email=email,
                    role=role,
                    group_id=group_id,
                    token_hash=token_hash,
                    invited_by=invited_by,
                    created_at=now,
                    expires_at=now + timedelta(days=days),
                )
            )
            return int(res.inserted_primary_key[0])

    def invites_open(self, org_id: str | None) -> list[Row]:
        """Open invitations of an organization, or (org_id None) to sign up at all; newest first."""
        by = users.alias("by")
        same_org = invitations.c.org_id.is_(None) if org_id is None else invitations.c.org_id == org_id
        stmt = (
            select(invitations, org_groups.c.name.label("group_name"), by.c.email.label("invited_by_email"))
            .select_from(
                invitations.outerjoin(org_groups, org_groups.c.id == invitations.c.group_id).outerjoin(
                    by, by.c.id == invitations.c.invited_by
                )
            )
            .where(
                same_org,
                invitations.c.accepted_at.is_(None),
                invitations.c.revoked_at.is_(None),
                invitations.c.expires_at > utcnow(),
            )
            .order_by(invitations.c.id.desc())
        )
        with self.engine.connect() as c:
            return _all(c.execute(stmt))

    def invite_by_token(self, token_hash: str) -> Row | None:
        with self.engine.connect() as c:
            r = _one(
                c.execute(
                    select(invitations).where(
                        invitations.c.token_hash == token_hash,
                        invitations.c.accepted_at.is_(None),
                        invitations.c.revoked_at.is_(None),
                    )
                )
            )
        return r if r and r["expires_at"] > utcnow() else None

    def invite_close(self, invite_id: int, accepted: bool) -> bool:
        """Accepts or revokes an open invitation; False when it was not open any more."""
        col = "accepted_at" if accepted else "revoked_at"
        with self.engine.begin() as c:
            res = c.execute(
                update(invitations)
                .where(
                    invitations.c.id == invite_id,
                    invitations.c.accepted_at.is_(None),
                    invitations.c.revoked_at.is_(None),
                )
                .values(**{col: utcnow()})
            )
            return res.rowcount > 0

    # ------------------------------------------------------------------ products (manifests)
    def products(self) -> list[Row]:
        with self.engine.connect() as c:
            rows = _all(c.execute(select(products).order_by(products.c.id)))
        for r in rows:
            r["manifest"] = json.loads(r["manifest"])
        return rows

    def product(self, product_id: str) -> Row | None:
        with self.engine.connect() as c:
            r = _one(c.execute(select(products).where(products.c.id == product_id)))
        if r:
            r["manifest"] = json.loads(r["manifest"])
        return r

    def product_put(self, manifest: Row, source: str, path: str | None = None, actor_id: str | None = None) -> bool:
        """Adds or replaces a product's manifest; False when it was already exactly this."""
        text = json.dumps(manifest, sort_keys=True)
        values = {"name": manifest["name"], "manifest": text, "source": source, "path": path}
        with self.engine.begin() as c:
            have = _one(c.execute(select(products).where(products.c.id == manifest["id"])))
            if have and all(have[k] == v for k, v in values.items()):
                return False
            values.update(updated_at=utcnow(), updated_by=actor_id)
            if have:
                c.execute(update(products).where(products.c.id == manifest["id"]).values(**values))
            else:
                c.execute(insert(products).values(id=manifest["id"], **values))
        return True

    def product_drop(self, product_id: str) -> bool:
        with self.engine.begin() as c:
            return c.execute(delete(products).where(products.c.id == product_id)).rowcount > 0

    # ------------------------------------------------------------------ plans and their history
    def plans(self) -> dict[str, Row]:
        """{plan id: the row, with `doc` decoded}"""
        with self.engine.connect() as c:
            rows = _all(c.execute(select(plans).order_by(plans.c.id)))
        out = {}
        for r in rows:
            r["doc"] = json.loads(r["doc"])
            out[r["id"]] = r
        return out

    def plan(self, plan_id: str) -> Row | None:
        with self.engine.connect() as c:
            r = _one(c.execute(select(plans).where(plans.c.id == plan_id)))
        if r:
            r["doc"] = json.loads(r["doc"])
        return r

    def plan_put(self, doc: Row, actor_id: str | None, action: str = "saved") -> int | None:
        """Saves a plan as a new version (kept in the history, the newest HISTORY of them). Returns the version, or
        None when the plan was already exactly this."""
        text = json.dumps(doc, sort_keys=True)
        now = utcnow()
        with self.engine.begin() as c:
            have = _one(c.execute(select(plans).where(plans.c.id == doc["id"])))
            if have and have["doc"] == text and have["name"] == doc["name"]:
                return None
            version = (have["version"] + 1) if have else 1
            values = {"name": doc["name"], "doc": text, "version": version, "updated_at": now, "updated_by": actor_id}
            if have:
                c.execute(update(plans).where(plans.c.id == doc["id"]).values(**values))
            else:
                c.execute(insert(plans).values(id=doc["id"], **values))
            c.execute(
                insert(plan_versions).values(
                    plan_id=doc["id"], version=version, doc=text, action=action, saved_at=now, saved_by=actor_id
                )
            )
            c.execute(
                delete(plan_versions).where(
                    plan_versions.c.plan_id == doc["id"], plan_versions.c.version <= version - HISTORY
                )
            )
        return version

    def plan_history(self, plan_id: str) -> list[Row]:
        """The kept versions of a plan, newest first, with who saved them."""
        stmt = (
            select(plan_versions, users.c.email.label("saved_by_email"))
            .select_from(plan_versions.outerjoin(users, users.c.id == plan_versions.c.saved_by))
            .where(plan_versions.c.plan_id == plan_id)
            .order_by(plan_versions.c.version.desc())
        )
        with self.engine.connect() as c:
            rows = _all(c.execute(stmt))
        for r in rows:
            r["doc"] = json.loads(r["doc"])
        return rows

    def plan_version(self, plan_id: str, version: int) -> Row | None:
        with self.engine.connect() as c:
            r = _one(
                c.execute(
                    select(plan_versions).where(plan_versions.c.plan_id == plan_id, plan_versions.c.version == version)
                )
            )
        if r:
            r["doc"] = json.loads(r["doc"])
        return r

    def plan_drop(self, plan_id: str) -> bool:
        with self.engine.begin() as c:
            return c.execute(delete(plans).where(plans.c.id == plan_id)).rowcount > 0

    # ------------------------------------------------------------------ plan assignments
    def assignment(self, user_id: str | None = None, org_id: str | None = None) -> Row | None:
        """The plan of one user (personal) or of one organization."""
        col = plan_assignments.c.user_id if user_id else plan_assignments.c.org_id
        with self.engine.connect() as c:
            return _one(c.execute(select(plan_assignments).where(col == (user_id or org_id))))

    def assignment_set(
        self,
        plan_id: str,
        user_id: str | None = None,
        org_id: str | None = None,
        actor_id: str | None = None,
        **fields: Any,
    ) -> None:
        """Gives a user or an organization this plan (replacing the one it had, and its billing state)."""
        assert bool(user_id) != bool(org_id)
        values: dict[str, Any] = {k: None for k in ASSIGNMENT_FIELDS}
        values.update(cancel_at_period_end=False)
        values.update({k: v for k, v in fields.items() if k in ASSIGNMENT_FIELDS})
        values.update(plan_id=plan_id, assigned_at=utcnow(), assigned_by=actor_id)
        col = plan_assignments.c.user_id if user_id else plan_assignments.c.org_id
        with self.engine.begin() as c:
            c.execute(delete(plan_assignments).where(col == (user_id or org_id)))
            c.execute(insert(plan_assignments).values(user_id=user_id, org_id=org_id, **values))
        self._ent_changed(self._plan_holders(user_id, org_id), "org_plan_changed" if org_id else "plan_changed")

    def assignment_update(self, assignment_id: int, **fields: Any) -> None:
        values = {k: v for k, v in fields.items() if k in ASSIGNMENT_FIELDS}
        if values:
            with self.engine.begin() as c:
                c.execute(update(plan_assignments).where(plan_assignments.c.id == assignment_id).values(**values))
                a = _one(c.execute(select(plan_assignments).where(plan_assignments.c.id == assignment_id)))
            if a:
                holders = self._plan_holders(a["user_id"], a["org_id"])
                self._ent_changed(holders, "org_plan_changed" if a["org_id"] else "plan_changed")

    def assignment_drop(self, user_id: str | None = None, org_id: str | None = None) -> bool:
        col = plan_assignments.c.user_id if user_id else plan_assignments.c.org_id
        with self.engine.begin() as c:
            done = c.execute(delete(plan_assignments).where(col == (user_id or org_id))).rowcount > 0
        if done:
            self._ent_changed(self._plan_holders(user_id, org_id), "org_plan_changed" if org_id else "plan_changed")
        return done

    def assignments(self, plan_id: str | None = None) -> list[Row]:
        """Every assignment (or a plan's), with the user's email or the organization's name."""
        stmt = (
            select(plan_assignments, users.c.email, organizations.c.name.label("org_name"))
            .select_from(
                plan_assignments.outerjoin(users, users.c.id == plan_assignments.c.user_id).outerjoin(
                    organizations, organizations.c.id == plan_assignments.c.org_id
                )
            )
            .order_by(plan_assignments.c.plan_id, plan_assignments.c.id)
        )
        if plan_id:
            stmt = stmt.where(plan_assignments.c.plan_id == plan_id)
        with self.engine.connect() as c:
            return _all(c.execute(stmt))

    def assignments_due(self, now: datetime) -> list[Row]:
        """Assignments whose period has ended (plan_renews_at at or before `now`)."""
        with self.engine.connect() as c:
            return _all(
                c.execute(
                    select(plan_assignments).where(
                        plan_assignments.c.plan_renews_at.is_not(None), plan_assignments.c.plan_renews_at <= now
                    )
                )
            )

    # ------------------------------------------------------------------ product roles
    def role_grant(
        self,
        product_id: str,
        role: str,
        user_id: str | None = None,
        org_id: str | None = None,
        actor_id: str | None = None,
    ) -> bool:
        """Grants a product role to a user or to every member of an organization; False when it already was."""
        assert bool(user_id) != bool(org_id)
        col = product_roles.c.user_id if user_id else product_roles.c.org_id
        with self.engine.begin() as c:
            have = c.execute(
                select(product_roles.c.id).where(
                    product_roles.c.product_id == product_id, product_roles.c.role == role, col == (user_id or org_id)
                )
            ).first()
            if have:
                return False
            c.execute(
                insert(product_roles).values(
                    product_id=product_id,
                    role=role,
                    user_id=user_id,
                    org_id=org_id,
                    granted_at=utcnow(),
                    granted_by=actor_id,
                )
            )
        self._ent_changed([user_id] if user_id else self._org_member_ids(org_id), "product_role_changed")
        return True

    def role_revoke(self, grant_id: int) -> Row | None:
        with self.engine.begin() as c:
            r = _one(c.execute(select(product_roles).where(product_roles.c.id == grant_id)))
            if r:
                c.execute(delete(product_roles).where(product_roles.c.id == grant_id))
        if r:
            who = [r["user_id"]] if r["user_id"] else self._org_member_ids(r["org_id"])
            self._ent_changed(who, "product_role_changed")
        return r

    def role_grants(self, product_id: str | None = None) -> list[Row]:
        stmt = (
            select(product_roles, users.c.email, organizations.c.name.label("org_name"))
            .select_from(
                product_roles.outerjoin(users, users.c.id == product_roles.c.user_id).outerjoin(
                    organizations, organizations.c.id == product_roles.c.org_id
                )
            )
            .order_by(product_roles.c.product_id, product_roles.c.role, product_roles.c.id)
        )
        if product_id:
            stmt = stmt.where(product_roles.c.product_id == product_id)
        with self.engine.connect() as c:
            return _all(c.execute(stmt))

    def roles_of(self, product_id: str, user_id: str, org_ids: Iterable[str]) -> list[str]:
        """The product roles a user has: their own, and those granted to the organizations given."""
        ids = list(org_ids)
        cond = product_roles.c.user_id == user_id
        if ids:
            cond = or_(cond, product_roles.c.org_id.in_(ids))
        with self.engine.connect() as c:
            found = c.execute(
                select(product_roles.c.role).where(product_roles.c.product_id == product_id, cond).distinct()
            )
            return sorted(r.role for r in found)

    # ------------------------------------------------------------------ the member's own data
    def user_export(self, user_id: str) -> Row | None:
        """Everything kept about one member: the account without its password hash, memberships, invitations to their
        address, their one-time links (without the hashes) and the audit events about them."""
        u = self.user(user_id)
        if not u:
            return None
        account = {k: v for k, v in u.items() if k != "password_hash" and not (k == "username" and v is None)}
        account["has_password"] = bool(u["password_hash"])
        with self.engine.connect() as c:
            tokens = _all(
                c.execute(
                    select(
                        auth_tokens.c.purpose,
                        auth_tokens.c.created_at,
                        auth_tokens.c.expires_at,
                        auth_tokens.c.used_at,
                        auth_tokens.c.ip,
                    ).where(auth_tokens.c.user_id == user_id)
                )
            )
            invites = _all(
                c.execute(
                    select(
                        invitations.c.org_id,
                        invitations.c.role,
                        invitations.c.created_at,
                        invitations.c.expires_at,
                        invitations.c.accepted_at,
                        invitations.c.revoked_at,
                    ).where(invitations.c.email == u["email"])
                )
            )
        memberships = [
            {"org_id": o["id"], "org_name": o["name"], "role": o["role"], "group": o["group_name"]}
            for o in self.orgs_of(user_id)
        ]
        events = [
            {k: r[k] for k in ("at", "event", "detail", "ip", "org_id")}
            for r in self.audit_rows(10000, user_id=user_id)
        ]
        plan = self.assignment(user_id=user_id)
        with self.engine.connect() as c:
            granted = _all(
                c.execute(
                    select(product_roles.c.product_id, product_roles.c.role, product_roles.c.granted_at).where(
                        product_roles.c.user_id == user_id
                    )
                )
            )
        with self.engine.connect() as c:
            apps = _all(
                c.execute(
                    select(oidc_clients.c.name, oidc_consents.c.scope, oidc_consents.c.granted_at)
                    .join(oidc_clients, oidc_clients.c.id == oidc_consents.c.client_id)
                    .where(oidc_consents.c.user_id == user_id)
                )
            )
            sign_ins = _all(
                c.execute(
                    select(oidc_clients.c.name, oidc_sessions.c.created_at, oidc_sessions.c.ended_at)
                    .join(oidc_clients, oidc_clients.c.id == oidc_sessions.c.client_id)
                    .where(oidc_sessions.c.user_id == user_id)
                )
            )
        return {
            "account": account,
            "family": self.families.export(user_id),
            "connected_apps": apps,
            "app_sign_ins": sign_ins,
            "plan": {k: plan[k] for k in ("plan_id", "plan_renews_at", "cancel_at_period_end")} if plan else None,
            "product_roles": granted,
            "organizations": memberships,
            "invitations": invites,
            "links": tokens,
            "audit_log": events,
        }

    def user_delete_blocked(self, user_id: str) -> list[str]:
        """Organizations this member is the only owner of while others belong to them -> [names]. The account
        cannot be deleted until someone else owns them."""
        out = []
        for o in self.orgs_of(user_id):
            if o["role"] != "owner":
                continue
            members = self.org_members(o["id"])
            others = [m for m in members if m["id"] != user_id]
            if others and not any(m["role"] == "owner" for m in others):
                out.append(o["name"])
        return out

    def user_delete(self, user_id: str) -> bool:
        """Deletes the member and everything that is theirs: memberships, links, invitations to their address,
        organizations only they belonged to, and a family nobody else is left in (a child's whole account goes the
        same way). Security records stay, without who it was or their address."""
        u = self.user(user_id)
        if not u:
            return False
        self._emit("user_deleting", user_id)
        alone = [o["id"] for o in self.orgs_of(user_id) if o["role"] == "owner" and len(self.org_members(o["id"])) == 1]
        with self.engine.begin() as c:
            if alone:
                c.execute(delete(organizations).where(organizations.c.id.in_(alone)))
            c.execute(delete(invitations).where(invitations.c.email == u["email"]))
            c.execute(update(audit_log).where(audit_log.c.user_id == user_id).values(user_id=None, ip=None))
            c.execute(update(audit_log).where(audit_log.c.actor_id == user_id).values(actor_id=None, ip=None))
            fam = c.execute(select(family_members.c.family_id).where(family_members.c.user_id == user_id)).scalar()
            c.execute(delete(import_refs).where(import_refs.c.target_id == user_id))
            c.execute(delete(users).where(users.c.id == user_id))
            if fam and not c.execute(select(func.count()).where(family_members.c.family_id == fam)).scalar_one():
                c.execute(delete(families).where(families.c.id == fam))  # nobody left in it
                c.execute(delete(import_refs).where(import_refs.c.target_id == fam))
        return True

    # ------------------------------------------------------------------ maintenance
    def empty(self) -> None:
        """Deletes every row (tests)."""
        with self.engine.begin() as c:
            for t in TABLES:
                c.execute(delete(t))

    def seats_used(self, org_id: str) -> int:
        with self.engine.connect() as c:
            members = c.execute(select(func.count()).where(org_members.c.org_id == org_id)).scalar_one()
        return int(members) + len(self.invites_open(org_id))
