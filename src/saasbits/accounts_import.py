"""Move an existing app's accounts into saasbits (`saasbits import-accounts FILE.json`).

The file (format "saasbits-accounts/1"; README: "Moving an existing app's accounts in") lists the app's users,
organizations, families and product roles, each under the app's own id (`ref`). The import:

- **merges by email**: an account that already has the address (from another app's import, or a sign-up) is kept
  and completed: its password stays unless it has none, it is verified if either side is, a super admin if either
  is, the earlier creation and the later sign-in are kept, and of two personal plans the higher tier stays (the
  conflict is reported). A Google account already linked to another account (or a different Google account already
  linked to this one) refuses that user.
- **is idempotent**: every (source, kind, ref) is mapped to the saasbits id it became (`import_refs`), so importing
  the same file again updates instead of duplicating.
- **refuses the whole file** when it is malformed or names a plan, product role or client that saasbits does not
  have yet (load the manifests and run `import-plans` first). Problems with one item (an unsupported password
  hash, a username already taken, a Google account conflict) are reported and the rest is imported.
- runs in **one transaction**; a dry run does the same work and rolls it back, so its summary is exactly what a
  real run would do.

Open invitations are not importable (only their hashes are kept anywhere): they are listed to be sent again.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import and_, insert, select, update
from sqlalchemy.engine import Connection

from . import plans as rules
from .catalog import Catalog
from .db import (
    audit_log,
    families,
    family_approvals,
    family_members,
    import_refs,
    oidc_clients,
    org_groups,
    org_members,
    organizations,
    plan_assignments,
    product_roles,
    user_sessions,
    users,
    utcnow,
)
from .roles import ORG_ROLES
from .security import clean_username, new_id, valid_username

FORMAT = "saasbits-accounts/1"
SOURCE_RE = re.compile(r"^[a-z0-9](?:[a-z0-9_.\-]{0,62}[a-z0-9])?$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]+\.[^@\s]+$")
USER_STATUS = ("active", "disabled")
ORG_STATUS = ("active", "suspended")
SECTIONS = ("users", "organizations", "families", "product_roles")


class AccountsFileError(ValueError):
    """The file is refused as a whole: every reason in `problems`."""

    def __init__(self, problems: list[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems = problems


def supported_hash(h: str) -> bool:
    """A password hash saasbits can check (security.verify_password): Argon2id, Werkzeug scrypt or pbkdf2."""
    if h.startswith("$argon2id$"):
        return len(h.split("$")) == 6
    if h.startswith(("scrypt:", "pbkdf2:")):
        parts = h.split("$")
        return len(parts) == 3 and all(parts)
    return False


def _time(x: Any) -> datetime | None:
    """An ISO 8601 time (a time without a zone is UTC). Raises ValueError."""
    if x is None:
        return None
    if not isinstance(x, str):
        raise ValueError
    t = datetime.fromisoformat(x)
    return (t if t.tzinfo else t.replace(tzinfo=UTC)).astimezone(UTC).replace(microsecond=0)


@dataclass
class Report:
    source: str
    dry_run: bool
    counts: Counter[str] = field(default_factory=Counter)
    problems: list[str] = field(default_factory=list)
    resend: list[str] = field(default_factory=list)  # open invitations to send again: "org REF: email (role)"
    users: dict[str, str] = field(default_factory=dict)
    children: dict[str, str] = field(default_factory=dict)
    families: dict[str, str] = field(default_factory=dict)
    organizations: dict[str, str] = field(default_factory=dict)

    def map_doc(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "users": self.users,
            "children": self.children,
            "families": self.families,
            "organizations": self.organizations,
        }

    def lines(self) -> list[str]:
        out = [f"{'dry run, nothing saved' if self.dry_run else 'imported'}: source {self.source}"]
        out += [f"  {k}: {v}" for k, v in sorted(self.counts.items()) if v]
        out += [f"problem: {p}" for p in self.problems]
        out += [f"re-send invitation: {r}" for r in self.resend]
        return out

    def audit_detail(self) -> str:
        counts = ", ".join(f"{k} {v}" for k, v in sorted(self.counts.items()) if v)
        return f"source {self.source}: {counts or 'nothing'}; {len(self.problems)} problems"[:500]


# ---------------------------------------------------------------------- checking the file
class _Checker:
    """Checks the whole file before anything is written; collects every reason it is refused."""

    def __init__(self, catalog: Catalog, age_groups: list[str], clients: set[str]) -> None:
        self.errors: list[str] = []
        self.missing: list[str] = []
        self.products = catalog.products()
        self.plans = catalog.plan_docs()
        self.age_groups = age_groups
        self.clients = clients

    def need(self, cond: Any, what: str) -> bool:
        if not cond:
            self.errors.append(what)
        return bool(cond)

    def time(self, item: dict[str, Any], key: str, where: str) -> None:
        try:
            item[key] = _time(item.get(key))
        except (TypeError, ValueError):
            self.errors.append(f"{where}: {key} is not an ISO 8601 time")
            item[key] = None

    def flag(self, item: dict[str, Any], key: str, where: str) -> None:
        v = item.get(key, False)
        if self.need(isinstance(v, bool), f"{where}: {key} must be true or false"):
            item[key] = v

    def text(self, item: dict[str, Any], key: str, where: str, longest: int, required: bool = True) -> None:
        v = item.get(key)
        if v is None and not required:
            return
        self.need(isinstance(v, str) and (v.strip() or not required), f"{where}: {key} is missing")
        if isinstance(v, str):
            self.need(len(v.strip()) <= longest, f"{where}: {key} is longer than {longest} characters")
            item[key] = v.strip()

    def plan(self, pid: Any, kind: str, where: str) -> None:
        if pid is None:
            return
        if not self.need(isinstance(pid, str), f"{where}: plan must be a plan id"):
            return
        doc = self.plans.get(pid)
        if not doc:
            self.missing.append(f"plan {pid}")
        else:
            self.need(doc["for"] == kind, f"{where}: plan {pid} is not a plan for a {kind}")

    def items(self, doc: dict[str, Any], key: str) -> list[dict[str, Any]]:
        v = doc.get(key, [])
        if not self.need(isinstance(v, list), f'"{key}" must be a list'):
            return []
        good = [x for x in v if isinstance(x, dict)]
        self.need(len(good) == len(v), f'every item of "{key}" must be an object')
        return good

    def refs(self, items: list[dict[str, Any]], what: str) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for i, x in enumerate(items):
            ref = x.get("ref")
            if isinstance(ref, int) and not isinstance(ref, bool):
                ref = x["ref"] = str(ref)
            if not self.need(isinstance(ref, str) and 0 < len(ref) <= 200, f"{what} #{i + 1}: ref is missing"):
                continue
            if self.need(ref not in out, f"{what} {ref}: the ref is used twice"):
                out[ref] = x
        return out


def check(doc: Any, catalog: Catalog, age_groups: list[str], clients: set[str], source: str | None) -> dict[str, Any]:
    """The file, checked and with its times parsed: {source, users, organizations, families, product_roles} keyed by
    ref (product_roles a list). Raises AccountsFileError with every reason it is refused."""
    if not isinstance(doc, dict):
        raise AccountsFileError(["the file must be a JSON object"])
    k = _Checker(catalog, age_groups, clients)
    k.need(doc.get("format") == FORMAT, f'"format" must be "{FORMAT}"')
    src = source or doc.get("source")
    k.need(isinstance(src, str) and SOURCE_RE.match(src), 'the source (--source or "source") must be a short id')

    users_ = k.refs(k.items(doc, "users"), "user")
    emails: dict[str, str] = {}
    googles: dict[str, str] = {}
    for ref, u in users_.items():
        w = f"user {ref}"
        e = u.get("email")
        if k.need(isinstance(e, str) and len(e) <= 254 and EMAIL_RE.match(e.strip()), f"{w}: email is not valid"):
            e = u["email"] = e.strip().lower()
            k.need(e not in emails, f"{w}: the same email as user {emails.get(e)}")
            emails.setdefault(e, ref)
        k.text(u, "name", w, 80, required=False)
        u["name"] = u.get("name") or ""
        for t in ("email_verified_at", "created_at", "last_login_at", "plan_renews_at"):
            k.time(u, t, w)
        u.setdefault("status", "active")
        k.need(u["status"] in USER_STATUS, f"{w}: status must be active or disabled")
        k.flag(u, "super_admin", w)
        k.flag(u, "cancel_at_period_end", w)
        for key in ("password_hash", "google_sub"):
            k.need(u.get(key) is None or isinstance(u[key], str), f"{w}: {key} must be text or null")
        g = u.get("google_sub")
        if isinstance(g, str) and g:
            k.need(g not in googles, f"{w}: the same google_sub as user {googles.get(g)}")
            googles.setdefault(g, ref)
        k.plan(u.get("plan"), "person", w)

    orgs = k.refs(k.items(doc, "organizations"), "organization")
    for ref, o in orgs.items():
        w = f"organization {ref}"
        k.text(o, "name", w, 120)
        o.setdefault("status", "active")
        k.need(o["status"] in ORG_STATUS, f"{w}: status must be active or suspended")
        seats = o.get("seats")
        k.need(seats is None or (isinstance(seats, int) and seats >= 0), f"{w}: seats must be a number or null")
        k.plan(o.get("plan"), "organization", w)
        groups = k.refs(k.items(o, "groups"), f"{w} group")
        for gref, gr in groups.items():
            k.text(gr, "name", f"{w} group {gref}", 60)
        o["groups"] = groups
        seen: set[str] = set()
        o["members"] = k.items(o, "members")
        for m in o["members"]:
            ur = m.get("user_ref")
            if k.need(ur in users_, f"{w}: member {ur} is not in users"):
                k.need(ur not in seen, f"{w}: member {ur} is listed twice")
                seen.add(ur)
            m.setdefault("role", "member")
            k.need(m["role"] in ORG_ROLES, f"{w}: member {ur}: role must be one of {', '.join(ORG_ROLES)}")
            k.need(m.get("group_ref") in (None, *groups), f"{w}: member {ur}: group {m.get('group_ref')} is not there")
        o["invitations"] = k.items(o, "invitations")

    fams = k.refs(k.items(doc, "families"), "family")
    parent_of: dict[str, str] = {}
    child_refs: set[str] = set()
    for ref, f in fams.items():
        w = f"family {ref}"
        k.text(f, "name", w, 80, required=False)
        parents = k.items(f, "parents")
        k.need(parents, f"{w}: a family needs at least one parent")
        for p in parents:
            ur = p.get("user_ref")
            if k.need(ur in users_, f"{w}: parent {ur} is not in users"):
                k.need(ur not in parent_of, f"{w}: parent {ur} is also in family {parent_of.get(ur)}")
                parent_of.setdefault(ur, ref)
            k.time(p, "guardian_confirmed_at", f"{w} parent {ur}")
            k.text(p, "guardian_note", f"{w} parent {ur}", 255, required=False)
        f["parents"] = parents
        kids = k.refs(k.items(f, "children"), f"{w} child")
        for cref, ch in kids.items():
            cw = f"child {cref}"
            k.need(cref not in child_refs, f"{cw}: the ref is used in two families")
            child_refs.add(cref)
            k.text(ch, "name", cw, 80)
            k.need(ch.get("age_group") in age_groups, f"{cw}: age_group must be one of {', '.join(age_groups)}")
            by = ch.get("birth_year")
            k.need(by is None or (isinstance(by, int) and 1900 < by < 2200), f"{cw}: birth_year must be a year")
            for key in ("username", "password_hash"):
                k.need(ch.get(key) is None or isinstance(ch[key], str), f"{cw}: {key} must be text or null")
            k.flag(ch, "login_enabled", cw)
            k.flag(ch, "paused", cw)
            k.time(ch, "created_at", cw)
        f["children"] = kids
        approvals = k.items(f, "approvals")
        for a in approvals:
            aw = f"{w} approval for child {a.get('child_ref')}"
            k.need(a.get("child_ref") in kids, f"{aw}: the child is not in this family")
            if a.get("client_id") not in clients:
                k.missing.append(f"client {a.get('client_id')}")
            by_ref = a.get("approved_by")
            k.need(
                by_ref is None or any(p.get("user_ref") == by_ref for p in parents), f"{aw}: approved_by is no parent"
            )
            k.time(a, "approved_at", aw)
        f["approvals"] = approvals

    roles = k.items(doc, "product_roles")
    for r in roles:
        w = f"product role {r.get('product')}:{r.get('role')} for {r.get('user_ref')}"
        k.need(r.get("user_ref") in users_, f"{w}: the user is not in users")
        m = k.products.get(r.get("product")) if isinstance(r.get("product"), str) else None
        if not m:
            k.missing.append(f"product {r.get('product')}")
        elif r.get("role") not in m.roles:
            k.missing.append(f"product role {r.get('product')}:{r.get('role')}")

    extra = set(doc) - {"format", "source", *SECTIONS}
    k.need(not extra, f"unknown keys: {', '.join(sorted(extra))}")
    problems = list(k.errors)
    missing = list(dict.fromkeys(k.missing))
    if missing:
        problems.append(
            "not in saasbits yet (load the manifests, run import-plans, register the clients first): "
            + ", ".join(missing)
        )
    if problems:
        raise AccountsFileError(problems)
    return {"source": src, "users": users_, "organizations": orgs, "families": fams, "product_roles": roles}


# ---------------------------------------------------------------------- importing
class _Importer:
    def __init__(self, c: Connection, catalog: Catalog, report: Report, rename_collisions: bool, now: datetime) -> None:
        self.c, self.catalog, self.r = c, catalog, report
        self.source = report.source
        self.rename = rename_collisions
        self.now = now
        self.plan_docs = catalog.plan_docs()
        self.tiers = list(catalog.tiers)

    # -------------------------------------------------------------- the (source, kind, ref) -> id map
    def mapped(self, kind: str, ref: str, table: Any) -> str | None:
        tid = self.c.execute(
            select(import_refs.c.target_id).where(
                import_refs.c.source == self.source, import_refs.c.kind == kind, import_refs.c.ref == ref
            )
        ).scalar()
        if tid and self.c.execute(select(table.c.id).where(table.c.id == tid)).first():
            return str(tid)
        return None  # never imported, or what it became is gone

    def remember(self, kind: str, ref: str, target: str) -> None:
        key = and_(import_refs.c.source == self.source, import_refs.c.kind == kind, import_refs.c.ref == ref)
        if self.c.execute(select(import_refs.c.target_id).where(key)).first():
            self.c.execute(update(import_refs).where(key).values(target_id=target, imported_at=self.now))
        else:
            self.c.execute(
                insert(import_refs).values(
                    source=self.source, kind=kind, ref=ref, target_id=target, imported_at=self.now
                )
            )

    def row(self, table: Any, **where: Any) -> dict[str, Any] | None:
        cond = and_(*(table.c[k] == v for k, v in where.items()))
        r = self.c.execute(select(table).where(cond)).first()
        return dict(r._mapping) if r else None

    def problem(self, text: str, count: str | None = None) -> None:
        self.r.problems.append(text)
        if count:
            self.r.counts[count] += 1

    def tier_rank(self, plan_id: str) -> int:
        tier = rules.resolve(plan_id, self.plan_docs)["tier"]
        return self.tiers.index(tier) if tier in self.tiers else -1

    # -------------------------------------------------------------- users
    def password(self, h: str | None, where: str) -> str | None:
        if not h:
            return None
        if supported_hash(h):
            return h
        self.problem(
            f"{where}: password hash of an unsupported kind; imported without a password", "passwords_left_out"
        )
        return None

    def user(self, ref: str, u: dict[str, Any]) -> None:
        w = f"user {ref}"
        sub = self.mapped("user", ref, users)
        how = "users_updated" if sub else "users_created"
        acct = self.row(users, id=sub) if sub else None
        if acct and acct["email"] != u["email"]:
            self.problem(f"{w}: the email differs from the account it was imported as; the account's is kept")
        if not acct:
            acct = self.row(users, email=u["email"])
            if acct:
                sub, how = acct["id"], "users_merged"
        g = u.get("google_sub") or None
        if g:
            other = self.row(users, google_sub=g)
            if other and other["id"] != sub:
                self.problem(
                    f"{w}: the Google account is linked to another saasbits account; user refused", "users_refused"
                )
                return
            if acct and acct["google_sub"] and acct["google_sub"] != g:
                self.problem(f"{w}: the account has a different Google account linked; user refused", "users_refused")
                return
        pw = self.password(u.get("password_hash"), w)
        if acct is None:
            sub = new_id("usr")
            self.c.execute(
                insert(users).values(
                    id=sub,
                    email=u["email"],
                    name=u["name"],
                    password_hash=pw,
                    password_changed_at=self.now if pw else None,
                    google_sub=g,
                    email_verified_at=u.get("email_verified_at"),
                    status=u["status"],
                    is_super_admin=u["super_admin"],
                    created_at=u.get("created_at") or self.now,
                    last_login_at=u.get("last_login_at"),
                    kind="adult",
                )
            )
        else:
            assert sub
            if acct["kind"] != "adult":  # an email never belongs to a child; kept for safety
                self.problem(f"{w}: the email belongs to a child's account; user refused", "users_refused")
                return
            values: dict[str, Any] = {}
            if not acct["name"] and u["name"]:
                values["name"] = u["name"]
            if how == "users_merged" and not acct["email_verified_at"] and u.get("email_verified_at"):
                # The account here never proved the address; the app's did. Whoever chose this account's password
                # may not own the address, so the app's password (or none) replaces it and its sessions end.
                values.update(
                    password_hash=pw,
                    password_changed_at=self.now if pw else None,
                    session_epoch=users.c.session_epoch + 1,
                    is_super_admin=False,
                )
                self.c.execute(
                    update(user_sessions)
                    .where(user_sessions.c.user_id == sub, user_sessions.c.ended_at.is_(None))
                    .values(ended_at=self.now)
                )
                self.problem(f"{w}: merged into an unconfirmed account; its password was replaced, its sessions ended")
            elif not acct["password_hash"] and pw:
                values.update(password_hash=pw, password_changed_at=self.now)
            if not acct["google_sub"] and g:
                values["google_sub"] = g
            if not acct["email_verified_at"] and u.get("email_verified_at"):
                values["email_verified_at"] = u["email_verified_at"]
            if u["super_admin"] and not acct["is_super_admin"]:
                values["is_super_admin"] = True
            if u.get("created_at") and u["created_at"] < acct["created_at"]:
                values["created_at"] = u["created_at"]
            if u.get("last_login_at") and (acct["last_login_at"] is None or u["last_login_at"] > acct["last_login_at"]):
                values["last_login_at"] = u["last_login_at"]
            if how == "users_merged" and acct["status"] != u["status"]:
                self.problem(f"{w}: merged into an account whose status is {acct['status']}; kept")
            elif how == "users_updated" and acct["status"] != u["status"]:
                values["status"] = u["status"]
            if values:
                self.c.execute(update(users).where(users.c.id == sub).values(**values))
        self.r.counts[how] += 1
        self.remember("user", ref, sub)
        self.r.users[ref] = sub
        if u.get("plan"):
            self.personal_plan(sub, u, w)

    def personal_plan(self, sub: str, u: dict[str, Any], w: str) -> None:
        plan = u["plan"]
        billing = {"plan_renews_at": u.get("plan_renews_at"), "cancel_at_period_end": u["cancel_at_period_end"]}
        have = self.row(plan_assignments, user_id=sub)
        if have and have["plan_id"] == plan:
            self.c.execute(update(plan_assignments).where(plan_assignments.c.id == have["id"]).values(**billing))
            return
        if have:
            self.r.counts["plan_conflicts"] += 1
            if self.tier_rank(plan) <= self.tier_rank(have["plan_id"]):
                self.problem(f"{w}: has plan {have['plan_id']}, the file says {plan}; kept {have['plan_id']}")
                return
            self.problem(f"{w}: had plan {have['plan_id']}, the file says {plan}; the higher {plan} is kept")
            self.c.execute(plan_assignments.delete().where(plan_assignments.c.id == have["id"]))
        self.c.execute(
            insert(plan_assignments).values(
                user_id=sub, plan_id=plan, billing="import", assigned_at=self.now, **billing
            )
        )
        self.r.counts["plans_assigned"] += 1

    # -------------------------------------------------------------- organizations
    def organization(self, ref: str, o: dict[str, Any]) -> None:
        w = f"organization {ref}"
        oid = self.mapped("org", ref, organizations)
        seats = o.get("seats")
        if o.get("plan"):
            seats = rules.resolve(o["plan"], self.plan_docs)["seats"] or seats  # as Catalog.assign does
        if oid:
            self.c.execute(
                update(organizations)
                .where(organizations.c.id == oid)
                .values(name=o["name"], seats=seats, status=o["status"])
            )
            self.r.counts["organizations_updated"] += 1
        else:
            oid = new_id("org")
            self.c.execute(
                insert(organizations).values(
                    id=oid, name=o["name"], seats=seats, status=o["status"], created_at=self.now
                )
            )
            self.r.counts["organizations_created"] += 1
        self.remember("org", ref, oid)
        self.r.organizations[ref] = oid
        if o.get("plan"):
            have = self.row(plan_assignments, org_id=oid)
            if not have or have["plan_id"] != o["plan"]:
                if have:
                    self.c.execute(plan_assignments.delete().where(plan_assignments.c.id == have["id"]))
                self.c.execute(
                    insert(plan_assignments).values(
                        org_id=oid, plan_id=o["plan"], billing="import", assigned_at=self.now
                    )
                )
                self.r.counts["plans_assigned"] += 1
        groups: dict[str, str] = {}
        for gref, gr in o["groups"].items():
            key = f"{ref}/{gref}"
            gid = self.mapped("group", key, org_groups)
            if gid:
                self.c.execute(update(org_groups).where(org_groups.c.id == gid).values(name=gr["name"]))
            else:
                gid = new_id("grp")
                self.c.execute(insert(org_groups).values(id=gid, org_id=oid, name=gr["name"], created_at=self.now))
                self.r.counts["groups_created"] += 1
            self.remember("group", key, gid)
            groups[gref] = gid
        for m in o["members"]:
            sub = self.r.users.get(m["user_ref"])
            if not sub:
                self.problem(f"{w}: member {m['user_ref']} was refused; left out", "memberships_left_out")
                continue
            gid = groups.get(m.get("group_ref")) if m.get("group_ref") else None
            have = self.row(org_members, org_id=oid, user_id=sub)
            if have:
                values: dict[str, Any] = {}
                if ORG_ROLES.index(m["role"]) < ORG_ROLES.index(have["role"]):
                    values["role"] = m["role"]
                if gid and have["group_id"] != gid:
                    values["group_id"] = gid
                if values:
                    self.c.execute(
                        update(org_members)
                        .where(org_members.c.org_id == oid, org_members.c.user_id == sub)
                        .values(**values)
                    )
            else:
                self.c.execute(
                    insert(org_members).values(
                        org_id=oid, user_id=sub, role=m["role"], group_id=gid, joined_at=self.now
                    )
                )
                self.r.counts["memberships_added"] += 1
        for inv in o["invitations"]:
            self.r.resend.append(f"organization {ref}: {inv.get('email')} ({inv.get('role') or 'member'})")
            self.r.counts["invitations_to_resend"] += 1

    # -------------------------------------------------------------- families
    def family(self, ref: str, f: dict[str, Any]) -> None:
        w = f"family {ref}"
        parents = [(p, self.r.users.get(p["user_ref"])) for p in f["parents"]]
        for p, sub in parents:
            if not sub:
                self.problem(f"{w}: parent {p['user_ref']} was refused; left out")
        parents = [(p, sub) for p, sub in parents if sub]
        in_fams = {}
        for _p, sub in parents:
            m = self.row(family_members, user_id=sub)
            if m:
                in_fams[sub] = m["family_id"]
        fid = self.mapped("family", ref, families)
        if fid:
            how = "families_updated"
        else:
            found = set(in_fams.values())
            if len(found) > 1:
                self.problem(f"{w}: its parents are already in different families; family refused", "families_refused")
                return
            if not parents:
                self.problem(f"{w}: no parent could be imported; family refused", "families_refused")
                return
            if found:
                fid, how = found.pop(), "families_merged"
            else:
                fid, how = new_id("fam"), "families_created"
                name = (
                    f.get("name")
                    or self.c.execute(select(users.c.name).where(users.c.id == parents[0][1])).scalar()
                    or ref
                )
                self.c.execute(
                    insert(families).values(id=fid, name=name[:80], created_at=self.now, created_by=parents[0][1])
                )
        if f.get("name") and how == "families_updated":
            self.c.execute(update(families).where(families.c.id == fid).values(name=f["name"]))
        self.r.counts[how] += 1
        self.remember("family", ref, fid)
        self.r.families[ref] = fid
        for p, sub in parents:
            m = self.row(family_members, user_id=sub)
            if m and m["family_id"] != fid:
                self.problem(f"{w}: parent {p['user_ref']} already belongs to another family; left out")
                continue
            if m and m["role"] != "parent":
                self.problem(f"{w}: parent {p['user_ref']} is a child in this family; left out")
                continue
            if not p.get("guardian_confirmed_at") and not (m and m["attested_at"]):
                self.problem(f"{w}: parent {p['user_ref']} has no guardian confirmation; imported without one")
            if m:
                values = {}
                if not m["attested_at"] and p.get("guardian_confirmed_at"):
                    values["attested_at"] = p["guardian_confirmed_at"]
                if not m["attested_note"] and p.get("guardian_note"):
                    values["attested_note"] = p["guardian_note"]
                if values:
                    self.c.execute(update(family_members).where(family_members.c.user_id == sub).values(**values))
            else:
                self.c.execute(
                    insert(family_members).values(
                        user_id=sub,
                        family_id=fid,
                        role="parent",
                        attested_at=p.get("guardian_confirmed_at"),
                        attested_note=p.get("guardian_note"),
                        joined_at=self.now,
                    )
                )
                self.r.counts["parents_added"] += 1
        for cref, ch in f["children"].items():
            self.child(cref, ch, fid, parents[0][1] if parents else None)
        for a in f["approvals"]:
            kid = self.r.children.get(a["child_ref"])
            if not kid or self.row(family_approvals, child_id=kid, client_id=a["client_id"]):
                continue
            self.c.execute(
                insert(family_approvals).values(
                    child_id=kid,
                    client_id=a["client_id"],
                    approved_by=self.r.users.get(a.get("approved_by") or ""),
                    approved_at=a.get("approved_at") or self.now,
                )
            )
            self.r.counts["approvals_added"] += 1

    def username(self, cref: str, wanted: str | None, kid: str | None) -> str | None:
        """The username this child gets: the wanted one when it fits the rule and is free, else (with
        --rename-collisions) the wanted one with digits added, else None (no login). Reported."""
        w = f"child {cref}"
        if not wanted:
            return None
        name = clean_username(wanted)
        if not valid_username(name):
            self.problem(f"{w}: the username does not fit the rule; imported without a login", "child_logins_left_out")
            return None

        def free(n: str) -> bool:
            other = self.c.execute(select(users.c.id).where(users.c.username == n)).scalar()
            return other is None or other == kid

        if free(name):
            return name
        current = self.c.execute(select(users.c.username).where(users.c.id == kid)).scalar() if kid else None
        if current and self.rename and current.startswith(name[:20]):
            return str(current)  # renamed on an earlier run
        if self.rename:
            for i in range(2, 1000):
                cand = f"{name[: 24 - len(str(i))]}{i}"
                if valid_username(cand) and free(cand):
                    self.problem(f"{w}: the username is taken; renamed to {cand}", "usernames_renamed")
                    return cand
        self.problem(f"{w}: the username is taken; imported without a login", "child_logins_left_out")
        return None

    def child(self, cref: str, ch: dict[str, Any], fid: str, parent: str | None) -> None:
        w = f"child {cref}"
        kid = self.mapped("child", cref, users)
        if kid:
            m = self.row(family_members, user_id=kid)
            if not m or m["family_id"] != fid:
                self.problem(f"{w}: imported before into another family; left as it is", "children_skipped")
                return
        acct = self.row(users, id=kid) if kid else None
        username = self.username(cref, ch.get("username"), kid)
        pw = self.password(ch.get("password_hash"), w)
        if acct and acct["password_hash"]:
            pw = acct["password_hash"]  # a password a parent set in saasbits stays
        if username and not pw:
            self.problem(f"{w}: a username but no usable password; imported without a login", "child_logins_left_out")
            username = None
        status = "disabled" if ch["paused"] else "active"
        login_on = bool(ch["login_enabled"] and username and pw)
        if acct:
            values: dict[str, Any] = {"name": ch["name"], "status": status}
            if username and username != acct["username"]:
                values["username"] = username
            if pw and pw != acct["password_hash"]:
                values.update(password_hash=pw, password_changed_at=self.now)
            self.c.execute(update(users).where(users.c.id == kid).values(**values))
            self.c.execute(
                update(family_members)
                .where(family_members.c.user_id == kid)
                .values(
                    age_group=ch["age_group"],
                    birth_year=ch.get("birth_year"),
                    login_enabled=bool(ch["login_enabled"] and (username or acct["username"]) and pw),
                )
            )
            self.r.counts["children_updated"] += 1
        else:
            kid = new_id("usr")
            self.c.execute(
                insert(users).values(
                    id=kid,
                    email=None,
                    name=ch["name"],
                    kind="child",
                    username=username,
                    password_hash=pw if username else None,
                    password_changed_at=self.now if username and pw else None,
                    status=status,
                    created_at=ch.get("created_at") or self.now,
                )
            )
            self.c.execute(
                insert(family_members).values(
                    user_id=kid,
                    family_id=fid,
                    role="child",
                    age_group=ch["age_group"],
                    birth_year=ch.get("birth_year"),
                    login_enabled=login_on,
                    added_by=parent,
                    joined_at=self.now,
                )
            )
            self.r.counts["children_created"] += 1
        self.remember("child", cref, kid)
        self.r.children[cref] = kid

    # -------------------------------------------------------------- product roles
    def product_role(self, r: dict[str, Any]) -> None:
        sub = self.r.users.get(r["user_ref"])
        if not sub:
            self.problem(f"product role {r['product']}:{r['role']}: user {r['user_ref']} was refused; left out")
            return
        if self.row(product_roles, product_id=r["product"], role=r["role"], user_id=sub):
            return
        self.c.execute(
            insert(product_roles).values(product_id=r["product"], role=r["role"], user_id=sub, granted_at=self.now)
        )
        self.r.counts["product_roles_granted"] += 1


def run(
    catalog: Catalog,
    doc: Any,
    *,
    source: str | None = None,
    age_groups: list[str] | None = None,
    dry_run: bool = False,
    rename_collisions: bool = False,
    actor_id: str | None = None,
) -> Report:
    """Checks the file, then imports it in one transaction (rolled back for a dry run). Raises AccountsFileError
    when the file is refused as a whole."""
    store = catalog.store
    with store.engine.connect() as c:
        clients = {r.id for r in c.execute(select(oidc_clients.c.id))}
    data = check(doc, catalog, list(age_groups or ["under_13", "13_17"]), clients, source)
    report = Report(source=data["source"], dry_run=dry_run)
    now = utcnow()
    with store.engine.connect() as c:
        tx = c.begin()
        try:
            imp = _Importer(c, catalog, report, rename_collisions, now)
            for ref, u in data["users"].items():
                imp.user(ref, u)
            for ref, o in data["organizations"].items():
                imp.organization(ref, o)
            for ref, f in data["families"].items():
                imp.family(ref, f)
            for r in data["product_roles"]:
                imp.product_role(r)
            c.execute(
                insert(audit_log).values(
                    at=now, event="accounts_imported", actor_id=actor_id, detail=report.audit_detail()
                )
            )
        except BaseException:
            tx.rollback()
            raise
        if dry_run:
            tx.rollback()
        else:
            tx.commit()
    return report


def load_file(path: str) -> Any:
    with open(path, encoding="utf-8") as f:
        return json.load(f)
