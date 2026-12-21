"""Write accounts out (`saasbits export-accounts OUT.json`) in the format `saasbits import-accounts` reads
("saasbits-accounts/1"): users with their password hashes, organizations with their groups, members, plans and open
invitations, families with their parents, children (and children's logins) and third-party approvals, and product
roles. Works the same on an accounts server and in library mode (`flask --app <product> saasbits
export-accounts`), so accounts can move between the two in either direction, or from one database to another.

The file holds password hashes: it is as sensitive as the database. It is written readable by its owner only.

Filters (any combination; none = everything):

- `products`: members who use one of these products, that is, signed in to one of its OpenID Connect clients (a
  consent, session or token on record) or hold one of its product roles. Product roles are limited to these
  products. In library mode every member is the product's own, so only the roles are limited.
- `families`: the parents (and so the children) of these families.
- `emails`: these members.

`families` and `emails` add up; `products` narrows them. A selected parent brings their family along (with its
children, and the family's other parents when they are selected too); an organization comes along when one of its
members does, with the selected members only.

What the format cannot carry is reported (the importer has no place for it): product roles given to an organization
instead of a member, plans assigned to a child's own account.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.engine import Connection

from .accounts_import import FORMAT, SOURCE_RE
from .db import (
    families,
    family_approvals,
    family_members,
    invitations,
    oidc_clients,
    oidc_consents,
    oidc_sessions,
    oidc_tokens,
    org_groups,
    org_members,
    organizations,
    plan_assignments,
    product_roles,
    users,
    utcnow,
)

SENSITIVE = (
    "This file holds password hashes and personal data: keep it as safe as the database, move it over an encrypted "
    "channel, and delete it once it is imported."
)


@dataclass
class Export:
    doc: dict[str, Any]
    notes: list[str] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        d = self.doc
        return {
            "users": len(d["users"]),
            "organizations": len(d["organizations"]),
            "families": len(d["families"]),
            "children": sum(len(f["children"]) for f in d["families"]),
            "product_roles": len(d["product_roles"]),
        }


def _t(x: datetime | None) -> str | None:
    return x.isoformat() if x is not None else None


def _rows(c: Connection, stmt: Any) -> list[dict[str, Any]]:
    return [dict(r._mapping) for r in c.execute(stmt)]


def _users_of_products(c: Connection, products: list[str]) -> set[str]:
    clients = select(oidc_clients.c.id).where(oidc_clients.c.product_id.in_(products))
    out: set[str] = set()
    for table in (oidc_consents, oidc_sessions, oidc_tokens):
        out |= {r[0] for r in c.execute(select(table.c.user_id).where(table.c.client_id.in_(clients)))}
    out |= {
        r[0]
        for r in c.execute(
            select(product_roles.c.user_id).where(
                product_roles.c.product_id.in_(products), product_roles.c.user_id.is_not(None)
            )
        )
    }
    return out


def export(
    engine: Any,
    *,
    source: str = "saasbits",
    products: Iterable[str] = (),
    families_: Iterable[str] = (),
    emails: Iterable[str] = (),
    library: bool = False,
    approvals: bool = True,
) -> Export:
    """The accounts as a saasbits-accounts/1 document (see the module's notes for the filters). `library`: the
    database is a library-mode install's (every member is the product's). `approvals` false leaves the children's
    third-party approvals out (an install without those OpenID Connect clients refuses a file that names them)."""
    if not SOURCE_RE.match(source):
        raise ValueError("the source must be a short id (lower case letters, digits, . _ -)")
    products, fam_ids = list(products), list(families_)
    wanted_emails = [e.strip().lower() for e in emails if e.strip()]
    notes: list[str] = []
    now = utcnow()
    with engine.connect() as c:
        adults = {
            r["id"]: r for r in _rows(c, select(users).where(users.c.kind == "adult").order_by(users.c.created_at))
        }
        memberships = {r["user_id"]: r for r in _rows(c, select(family_members))}

        # who is in the file
        if fam_ids or wanted_emails:
            chosen = {uid for uid, u in adults.items() if u["email"] in wanted_emails}
            missing = set(wanted_emails) - {adults[u]["email"] for u in chosen}
            notes += [f"no account with the email {e}" for e in sorted(missing)]
            for fid in fam_ids:
                parents = [
                    m["user_id"] for m in memberships.values() if m["family_id"] == fid and m["role"] == "parent"
                ]
                if not parents:
                    notes.append(f"no family {fid} (or it has no parent)")
                chosen |= set(parents)
        else:
            chosen = set(adults)
        if products and not library:
            chosen &= _users_of_products(c, products)
        chosen &= set(adults)

        plans = {
            r["user_id"]: r for r in _rows(c, select(plan_assignments).where(plan_assignments.c.user_id.is_not(None)))
        }
        org_plans = {
            r["org_id"]: r for r in _rows(c, select(plan_assignments).where(plan_assignments.c.org_id.is_not(None)))
        }

        # users (adults only: children travel inside their families)
        out_users = []
        for uid, u in adults.items():
            if uid not in chosen:
                continue
            item: dict[str, Any] = {
                "ref": uid,
                "email": u["email"],
                "name": u["name"] or "",
                "password_hash": u["password_hash"],
                "google_sub": u["google_sub"],
                "email_verified_at": _t(u["email_verified_at"]),
                "status": u["status"],
                "super_admin": bool(u["is_super_admin"]),
                "created_at": _t(u["created_at"]),
                "last_login_at": _t(u["last_login_at"]),
            }
            pa = plans.get(uid)
            if pa:
                item.update(
                    plan=pa["plan_id"],
                    plan_renews_at=_t(pa["plan_renews_at"]),
                    cancel_at_period_end=bool(pa["cancel_at_period_end"]),
                )
            out_users.append(item)

        # organizations, with the selected members only
        members = _rows(c, select(org_members).order_by(org_members.c.joined_at))
        out_orgs = []
        everyone = not (fam_ids or wanted_emails or (products and not library))
        for o in _rows(c, select(organizations).order_by(organizations.c.created_at)):
            mine = [m for m in members if m["org_id"] == o["id"] and m["user_id"] in chosen]
            if not mine and not everyone:
                continue
            groups = _rows(
                c, select(org_groups).where(org_groups.c.org_id == o["id"]).order_by(org_groups.c.created_at)
            )
            open_invites = _rows(
                c,
                select(invitations).where(
                    invitations.c.org_id == o["id"],
                    invitations.c.accepted_at.is_(None),
                    invitations.c.revoked_at.is_(None),
                    invitations.c.expires_at > now,
                ),
            )
            org: dict[str, Any] = {
                "ref": o["id"],
                "name": o["name"],
                "status": o["status"],
                "seats": o["seats"],
                "groups": [{"ref": g["id"], "name": g["name"]} for g in groups],
                "members": [
                    {
                        "user_ref": m["user_id"],
                        "role": m["role"],
                        **({"group_ref": m["group_id"]} if m["group_id"] else {}),
                    }
                    for m in mine
                ],
                "invitations": [{"email": i["email"], "role": i["role"]} for i in open_invites],
            }
            if o["id"] in org_plans:
                org["plan"] = org_plans[o["id"]]["plan_id"]
            out_orgs.append(org)

        # families of the selected parents, with every child
        fam_rows = {r["id"]: r for r in _rows(c, select(families).order_by(families.c.created_at))}
        kids = {r["id"]: r for r in _rows(c, select(users).where(users.c.kind == "child"))}
        out_fams = []
        for fid, f in fam_rows.items():
            parents = [
                m
                for m in memberships.values()
                if m["family_id"] == fid and m["role"] == "parent" and m["user_id"] in chosen
            ]
            if not parents:
                continue
            parent_refs = {m["user_id"] for m in parents}
            children = []
            child_ids = []
            for m in sorted(
                (m for m in memberships.values() if m["family_id"] == fid and m["role"] == "child"),
                key=lambda m: m["joined_at"],
            ):
                k = kids.get(m["user_id"])
                if not k:
                    continue
                child_ids.append(k["id"])
                children.append(
                    {
                        "ref": k["id"],
                        "name": k["name"] or "",
                        "age_group": m["age_group"],
                        "birth_year": m["birth_year"],
                        "username": k["username"],
                        "password_hash": k["password_hash"],
                        "login_enabled": bool(m["login_enabled"]),
                        "paused": k["status"] != "active",
                        "created_at": _t(k["created_at"]),
                    }
                )
                if k["id"] in plans:
                    notes.append(
                        f"child {k['id']}: has a plan of their own ({plans[k['id']]['plan_id']}); not exported"
                    )
            fam: dict[str, Any] = {
                "ref": fid,
                "name": f["name"],
                "parents": [
                    {
                        "user_ref": m["user_id"],
                        "guardian_confirmed_at": _t(m["attested_at"]),
                        **({"guardian_note": m["attested_note"]} if m["attested_note"] else {}),
                    }
                    for m in parents
                ],
                "children": children,
                "approvals": [],
            }
            if approvals and child_ids:
                for a in _rows(c, select(family_approvals).where(family_approvals.c.child_id.in_(child_ids))):
                    fam["approvals"].append(
                        {
                            "child_ref": a["child_id"],
                            "client_id": a["client_id"],
                            "approved_by": a["approved_by"] if a["approved_by"] in parent_refs else None,
                            "approved_at": _t(a["approved_at"]),
                        }
                    )
            out_fams.append(fam)

        # product roles (a member's; an organization's cannot be carried by the format)
        q = select(product_roles)
        if products:
            q = q.where(product_roles.c.product_id.in_(products))
        out_roles = []
        for r in _rows(c, q.order_by(product_roles.c.id)):
            if r["user_id"] is None:
                notes.append(f"product role {r['product_id']}:{r['role']} of organization {r['org_id']}: not exported")
            elif r["user_id"] in chosen:
                out_roles.append({"product": r["product_id"], "role": r["role"], "user_ref": r["user_id"]})

    doc = {
        "format": FORMAT,
        "source": source,
        "users": out_users,
        "organizations": out_orgs,
        "families": out_fams,
        "product_roles": out_roles,
    }
    return Export(doc=doc, notes=notes)


def write_file(path: str, doc: dict[str, Any]) -> None:
    """Writes the file readable by its owner only (it holds password hashes)."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.chmod(path, 0o600)  # an existing file keeps its old mode on open(): set it


__all__ = ["SENSITIVE", "Export", "export", "write_file"]
