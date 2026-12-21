"""Families: the reads and writes of families, their parents and children, co-parent invitations and the approvals
parents give for third-party apps (db.py: families, family_*). Rows come back as plain dicts.

Like the store, this module keeps the data rules and never decides who may do what (views/families.py does):
an account belongs to at most one family; a child is a `users` row of kind "child" with no email, made here and
only here; a username is unique site-wide (lower case); an invitation is email-bound, used at most once and only its
SHA-256 is kept; a family with nobody left in it is deleted.

Deleting a child goes through Store.user_delete (everything of theirs goes, and products are told).
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from sqlalchemy import delete, func, insert, select, update
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError

from .db import families, family_approvals, family_invites, family_members, oidc_clients, users, utcnow
from .security import new_id

Row = dict[str, Any]
CHILD_FIELDS = ("age_group", "birth_year")


def _one(result: Any) -> Row | None:
    r = result.first()
    return dict(r._mapping) if r else None


def _all(result: Any) -> list[Row]:
    return [dict(r._mapping) for r in result]


MEMBER_COLUMNS = (
    users.c.id,
    users.c.name,
    users.c.email,
    users.c.username,
    users.c.status,
    users.c.kind,
    users.c.password_hash,
    family_members.c.family_id,
    family_members.c.role,
    family_members.c.age_group,
    family_members.c.birth_year,
    family_members.c.login_enabled,
    family_members.c.attested_at,
    family_members.c.joined_at,
)


class Families:
    def __init__(self, engine: Engine) -> None:
        self.engine = engine

    # ------------------------------------------------------------------ families and their members
    def family(self, family_id: str | None) -> Row | None:
        if not family_id:
            return None
        with self.engine.connect() as c:
            return _one(c.execute(select(families).where(families.c.id == family_id)))

    def membership(self, user_id: str | None) -> Row | None:
        """{family_id, family_name, role, age_group, birth_year, login_enabled, attested_at, ...} or None."""
        if not user_id:
            return None
        stmt = (
            select(family_members, families.c.name.label("family_name"))
            .select_from(family_members.join(families, families.c.id == family_members.c.family_id))
            .where(family_members.c.user_id == user_id)
        )
        with self.engine.connect() as c:
            return _one(c.execute(stmt))

    def create(self, name: str, user_id: str, ip: str | None) -> str:
        """A new family with this adult as its first parent; the guardian attestation is recorded (time, address)."""
        fid, now = new_id("fam"), utcnow()
        with self.engine.begin() as c:
            c.execute(insert(families).values(id=fid, name=name, created_at=now, created_by=user_id))
            c.execute(
                insert(family_members).values(
                    user_id=user_id, family_id=fid, role="parent", attested_at=now, attested_ip=ip, joined_at=now
                )
            )
        return fid

    def rename(self, family_id: str, name: str) -> None:
        with self.engine.begin() as c:
            c.execute(update(families).where(families.c.id == family_id).values(name=name))

    def members(self, family_id: str, role: str | None = None) -> list[Row]:
        stmt = (
            select(*MEMBER_COLUMNS)
            .select_from(family_members.join(users, users.c.id == family_members.c.user_id))
            .where(family_members.c.family_id == family_id)
            .order_by(family_members.c.joined_at, func.lower(users.c.name))
        )
        if role:
            stmt = stmt.where(family_members.c.role == role)
        with self.engine.connect() as c:
            rows = _all(c.execute(stmt))
        for r in rows:
            r["has_login"] = bool(r["username"] and r.pop("password_hash") and r["login_enabled"])
        return rows

    def parents(self, family_id: str) -> list[Row]:
        return self.members(family_id, "parent")

    def children(self, family_id: str) -> list[Row]:
        return self.members(family_id, "child")

    def member(self, family_id: str, user_id: str, role: str | None = None) -> Row | None:
        for m in self.members(family_id, role):
            if m["id"] == user_id:
                return m
        return None

    def add_parent(self, family_id: str, user_id: str, ip: str | None, added_by: str | None) -> bool:
        """False when the account already belongs to a family."""
        now = utcnow()
        try:
            with self.engine.begin() as c:
                c.execute(
                    insert(family_members).values(
                        user_id=user_id,
                        family_id=family_id,
                        role="parent",
                        attested_at=now,
                        attested_ip=ip,
                        added_by=added_by,
                        joined_at=now,
                    )
                )
        except IntegrityError:
            return False
        return True

    def leave(self, user_id: str) -> None:
        """Takes a parent out of their family; a family with nobody left is deleted."""
        m = self.membership(user_id)
        if not m:
            return
        with self.engine.begin() as c:
            c.execute(delete(family_members).where(family_members.c.user_id == user_id))
            left = c.execute(select(func.count()).where(family_members.c.family_id == m["family_id"])).scalar_one()
            if not left:
                c.execute(delete(families).where(families.c.id == m["family_id"]))

    def delete_blocked(self, user_id: str) -> str | None:
        """The family's name when this account is its only parent and children are in it (they would be left
        without anyone to look after their accounts), else None."""
        m = self.membership(user_id)
        if not m or m["role"] != "parent":
            return None
        if len(self.parents(m["family_id"])) == 1 and self.children(m["family_id"]):
            return m["family_name"]
        return None

    # ------------------------------------------------------------------ children
    def add_child(self, family_id: str, name: str, age_group: str, birth_year: int | None, added_by: str | None) -> str:
        """A child's account: a users row of kind "child", with only a first name or nickname; no email, no
        password, no username until a parent gives them a login."""
        uid, now = new_id("usr"), utcnow()
        with self.engine.begin() as c:
            c.execute(insert(users).values(id=uid, email=None, name=name, kind="child", created_at=now))
            c.execute(
                insert(family_members).values(
                    user_id=uid,
                    family_id=family_id,
                    role="child",
                    age_group=age_group,
                    birth_year=birth_year,
                    added_by=added_by,
                    joined_at=now,
                )
            )
        return uid

    def child_update(self, child_id: str, name: str | None = None, **fields: Any) -> None:
        values = {k: v for k, v in fields.items() if k in CHILD_FIELDS}
        with self.engine.begin() as c:
            if name is not None:
                c.execute(update(users).where(users.c.id == child_id, users.c.kind == "child").values(name=name))
            if values:
                c.execute(update(family_members).where(family_members.c.user_id == child_id).values(**values))

    def user_by_username(self, username: str | None) -> Row | None:
        if not username:
            return None
        with self.engine.connect() as c:
            return _one(c.execute(select(users).where(users.c.username == username.strip().lower())))

    def set_login(self, child_id: str, username: str, password_hash: str) -> bool:
        """Gives a child a login, or a new username and password; switched on. False when the username is taken."""
        try:
            with self.engine.begin() as c:
                c.execute(
                    update(users)
                    .where(users.c.id == child_id, users.c.kind == "child")
                    .values(username=username.lower(), password_hash=password_hash, password_changed_at=utcnow())
                )
                c.execute(update(family_members).where(family_members.c.user_id == child_id).values(login_enabled=True))
        except IntegrityError:
            return False
        return True

    def set_password(self, child_id: str, password_hash: str) -> None:
        with self.engine.begin() as c:
            c.execute(
                update(users)
                .where(users.c.id == child_id, users.c.kind == "child")
                .values(password_hash=password_hash, password_changed_at=utcnow())
            )

    def login_switch(self, child_id: str, on: bool) -> None:
        with self.engine.begin() as c:
            c.execute(update(family_members).where(family_members.c.user_id == child_id).values(login_enabled=on))

    def remove_login(self, child_id: str) -> None:
        with self.engine.begin() as c:
            c.execute(
                update(users)
                .where(users.c.id == child_id, users.c.kind == "child")
                .values(username=None, password_hash=None)
            )
            c.execute(update(family_members).where(family_members.c.user_id == child_id).values(login_enabled=False))

    def login_on(self, child_id: str) -> bool:
        """The child has a username and password and their parent has the login switched on."""
        m = self.membership(child_id)
        u = None
        with self.engine.connect() as c:
            u = _one(c.execute(select(users.c.username, users.c.password_hash).where(users.c.id == child_id)))
        return bool(m and m["login_enabled"] and u and u["username"] and u["password_hash"])

    def parent_ids(self, child_id: str) -> list[str]:
        """The parents of the family this child belongs to."""
        m = self.membership(child_id)
        if not m:
            return []
        with self.engine.connect() as c:
            return [
                r.user_id
                for r in c.execute(
                    select(family_members.c.user_id).where(
                        family_members.c.family_id == m["family_id"], family_members.c.role == "parent"
                    )
                )
            ]

    # ------------------------------------------------------------------ co-parent invitations
    def invite_add(self, family_id: str, email: str, token_hash: str, invited_by: str, days: int) -> int:
        """An open invitation to the same address for the same family stops working."""
        now, email = utcnow(), email.strip().lower()
        with self.engine.begin() as c:
            c.execute(
                update(family_invites)
                .where(
                    family_invites.c.family_id == family_id,
                    family_invites.c.email == email,
                    family_invites.c.accepted_at.is_(None),
                    family_invites.c.revoked_at.is_(None),
                )
                .values(revoked_at=now)
            )
            res = c.execute(
                insert(family_invites).values(
                    family_id=family_id,
                    email=email,
                    token_hash=token_hash,
                    invited_by=invited_by,
                    created_at=now,
                    expires_at=now + timedelta(days=days),
                )
            )
            return int(res.inserted_primary_key[0])

    def invites_open(self, family_id: str) -> list[Row]:
        stmt = (
            select(family_invites)
            .where(
                family_invites.c.family_id == family_id,
                family_invites.c.accepted_at.is_(None),
                family_invites.c.revoked_at.is_(None),
                family_invites.c.expires_at > utcnow(),
            )
            .order_by(family_invites.c.id.desc())
        )
        with self.engine.connect() as c:
            return _all(c.execute(stmt))

    def invite_by_token(self, token_hash: str) -> Row | None:
        with self.engine.connect() as c:
            r = _one(
                c.execute(
                    select(family_invites).where(
                        family_invites.c.token_hash == token_hash,
                        family_invites.c.accepted_at.is_(None),
                        family_invites.c.revoked_at.is_(None),
                    )
                )
            )
        return r if r and r["expires_at"] > utcnow() else None

    def invite_close(self, invite_id: int, accepted: bool) -> bool:
        col = "accepted_at" if accepted else "revoked_at"
        with self.engine.begin() as c:
            res = c.execute(
                update(family_invites)
                .where(
                    family_invites.c.id == invite_id,
                    family_invites.c.accepted_at.is_(None),
                    family_invites.c.revoked_at.is_(None),
                )
                .values(**{col: utcnow()})
            )
            return res.rowcount > 0

    # ------------------------------------------------------------------ approvals for third-party apps
    def approved(self, child_id: str, client_id: str) -> bool:
        with self.engine.connect() as c:
            hit = c.execute(
                select(family_approvals.c.child_id).where(
                    family_approvals.c.child_id == child_id, family_approvals.c.client_id == client_id
                )
            ).first()
        return hit is not None

    def approvals(self, child_id: str) -> list[Row]:
        stmt = (
            select(family_approvals, oidc_clients.c.name.label("client_name"))
            .join(oidc_clients, oidc_clients.c.id == family_approvals.c.client_id)
            .where(family_approvals.c.child_id == child_id)
            .order_by(oidc_clients.c.name)
        )
        with self.engine.connect() as c:
            return _all(c.execute(stmt))

    def approve(self, child_id: str, client_id: str, by: str) -> bool:
        """False when it already was approved."""
        try:
            with self.engine.begin() as c:
                c.execute(
                    insert(family_approvals).values(
                        child_id=child_id, client_id=client_id, approved_by=by, approved_at=utcnow()
                    )
                )
        except IntegrityError:
            return False
        return True

    def unapprove(self, child_id: str, client_id: str) -> bool:
        with self.engine.begin() as c:
            return (
                c.execute(
                    delete(family_approvals).where(
                        family_approvals.c.child_id == child_id, family_approvals.c.client_id == client_id
                    )
                ).rowcount
                > 0
            )

    # ------------------------------------------------------------------ the member's own data
    def export(self, user_id: str) -> Row | None:
        """The family part of an account's data export."""
        m = self.membership(user_id)
        if not m:
            return None
        out: Row = {
            "family_id": m["family_id"],
            "family_name": m["family_name"],
            "role": m["role"],
            "joined_at": m["joined_at"],
        }
        if m["role"] == "parent":
            out["guardian_attested_at"] = m["attested_at"]
            out["guardian_attested_ip"] = m["attested_ip"]
            if m.get("attested_note"):
                out["guardian_note"] = m["attested_note"]
            out["children"] = [{"id": ch["id"], "name": ch["name"]} for ch in self.children(m["family_id"])]
        else:
            out.update(age_group=m["age_group"], birth_year=m["birth_year"], login_enabled=m["login_enabled"])
            out["approved_apps"] = [
                {"client": a["client_name"], "approved_at": a["approved_at"]} for a in self.approvals(user_id)
            ]
        return out
