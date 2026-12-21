"""The catalog: product manifests, plans, plan assignments and product roles, kept in the database and checked by the
rules in plans.py. Every change is written to the audit log.

Manifests come from two places. Files: every *.json in SAASBITS_MANIFESTS (read again when a file changes; a file
that is refused leaves the last good version in force, and the refusal is shown in the admin console and logged).
Admin: a super admin registers a manifest in the console (or the importer does). A product that comes from a file
can only be changed through its file.
"""

from __future__ import annotations

import hashlib
import json
import logging
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

from sqlalchemy.exc import SQLAlchemyError

from . import plans as rules
from .db import utcnow
from .plans import CatalogError, Manifest
from .store import Store

log = logging.getLogger(__name__)


class Catalog:
    def __init__(
        self,
        store: Store,
        tiers: Sequence[str] = rules.DEFAULT_TIERS,
        default_plan: str | None = "free",
        folder: str | Path | None = None,
    ) -> None:
        self.store = store
        self.tiers = tuple(tiers)
        self.default_plan = default_plan or None
        self.folder = Path(folder) if folder else None
        self.folder_errors: dict[str, CatalogError] = {}  # file name -> why it was refused
        self._stamps: dict[str, int] = {}

    # ------------------------------------------------------------------ products
    def products(self) -> dict[str, Manifest]:
        out = {}
        for r in self.store.products():
            try:
                out[r["id"]] = rules.parse_manifest(r["manifest"])
            except CatalogError:  # stored manifests were checked when saved; never fail a request over one
                log.exception("stored manifest %s does not parse", r["id"])
        return out

    def product(self, product_id: str) -> Manifest | None:
        return self.products().get(product_id)

    def product_rows(self) -> list[dict[str, Any]]:
        return self.store.products()

    def register(self, doc: Any, actor_id: str | None = None, ip: str | None = None) -> Manifest:
        """Adds or replaces a product's manifest from the admin console or the importer."""
        if isinstance(doc, str):
            try:
                doc = json.loads(doc)
            except ValueError as e:
                raise CatalogError("json") from e
        m = rules.parse_manifest(doc)
        have = self.store.product(m.id)
        if have and have["source"] in ("folder", "file"):
            raise CatalogError("product_from_folder", product=m.id)
        self._check_still_valid(m)
        if self.store.product_put(m.doc(), "admin", None, actor_id):
            self.store.audit("product_saved", actor_id=actor_id, detail=m.id, ip=ip)
        return m

    def remove_product(self, product_id: str, actor_id: str | None = None, ip: str | None = None) -> None:
        have = self.store.product(product_id)
        if not have:
            raise CatalogError("unknown_product", product=product_id)
        if have["source"] in ("folder", "file"):
            raise CatalogError("product_from_folder", product=product_id)
        users = [p for p, row in self.store.plans().items() if product_id in _products_of(row["doc"])]
        if users:
            raise CatalogError("product_in_use", product=product_id, plans=", ".join(users))
        self.store.product_drop(product_id)
        self.store.audit("product_removed", actor_id=actor_id, detail=product_id, ip=ip)

    def _check_still_valid(self, m: Manifest) -> None:
        """A new version of a manifest must still hold every plan that uses it."""
        products = {**self.products(), m.id: m}
        plans = self.plan_docs()
        for pid, doc in plans.items():
            if m.id in _products_of(doc):
                try:
                    rules.parse_plan(doc, products, plans, self.tiers)
                except CatalogError as e:
                    raise CatalogError("manifest_breaks_plan", plan=pid, why=str(e)) from e

    def sync_folder(self, force: bool = False) -> bool:
        """Reads the manifests folder again when a file in it changed. Returns True when it looked at the files."""
        if not self.folder or not self.folder.is_dir():
            return False
        files = sorted(self.folder.glob("*.json"))
        stamps = {f.name: f.stat().st_mtime_ns for f in files}
        if not force and stamps == self._stamps:
            return False
        try:
            current = {r["id"]: r for r in self.store.products()}
        except SQLAlchemyError:  # the schema is not there yet (before `saasbits db upgrade`)
            return False
        errors: dict[str, CatalogError] = {}
        for f in files:
            try:
                try:
                    doc = json.loads(f.read_text(encoding="utf-8"))
                except (OSError, ValueError) as e:
                    raise CatalogError("json") from e
                m = rules.parse_manifest(doc)
                have = current.get(m.id)
                if have and have["source"] == "folder" and have["path"] != f.name:
                    raise CatalogError("duplicate", id=m.id)
                self._check_still_valid(m)
                if self.store.product_put(m.doc(), "folder", f.name):
                    self.store.audit("product_saved", detail=f"{m.id} ({f.name})")
            except CatalogError as e:
                if self.folder_errors.get(f.name, None) is None or str(self.folder_errors[f.name]) != str(e):
                    self.store.audit("product_refused", detail=f"{f.name}: {e}")
                    log.warning("manifest %s refused: %s", f.name, e)
                errors[f.name] = e
        self.folder_errors = errors
        self._stamps = stamps
        return True

    # ------------------------------------------------------------------ the product file
    def load_product_file(self, path: str | Path, force: bool = False) -> bool:
        """Applies a product file (saasbits.product.json: {"product": manifest, "plans": [plan, ...]}) when its
        contents changed since it was last applied (or `force`). Returns True when it applied it.

        The file is the deployed source: commit a new one and the next start applies it (the product's manifest
        and every plan in it, each a new plan version when it differs). Between changes of the file, edits made in
        the console stay; export the product file from the console to keep them in the repository."""
        raw = Path(path).read_bytes()
        try:
            doc = json.loads(raw)
        except ValueError as e:
            raise CatalogError("json") from e
        if not isinstance(doc, dict) or set(doc) - {"product", "plans"} or not isinstance(doc.get("plans", []), list):
            raise CatalogError("product_file")
        m = rules.parse_manifest(doc.get("product"))
        stamp = f"{m.id}:{hashlib.sha256(raw).hexdigest()[:16]}"
        if not force and self.store.audit_last("product_file_applied", m.id + ":") == stamp:
            return False
        if self.store.product_put(m.doc(), "file", Path(path).name):
            self.store.audit("product_saved", detail=f"{m.id} ({Path(path).name})")
        pending = list(doc.get("plans") or [])
        while pending:  # a plan after the plans it includes
            ready = [p for p in pending if not (p.get("includes") and p["includes"] in {q.get("id") for q in pending})]
            if not ready:
                raise CatalogError("plan_cycle", plan=pending[0].get("id"))
            for p in ready:
                self.save_plan(p, action="file")
                pending.remove(p)
        self.store.audit("product_file_applied", detail=stamp)
        return True

    def product_file(self, product_id: str) -> dict[str, Any]:
        """The product file for a product, from what is in force now: its manifest, and every plan that gives
        anything in it with every plan those include, included plans first."""
        m = self.product(product_id)
        if not m:
            raise CatalogError("unknown_product", product=product_id)
        docs = self.plan_docs()
        wanted: list[str] = []

        def add(pid: str) -> None:
            inc = docs[pid].get("includes")
            if inc and inc in docs:
                add(inc)
            if pid not in wanted:
                wanted.append(pid)

        for pid in docs:
            eff = rules.resolve(pid, docs)
            if product_id in eff["features"] or product_id in eff["limits"] or pid == self.default_plan:
                add(pid)
        return {"product": m.doc(), "plans": [docs[p] for p in wanted]}

    # ------------------------------------------------------------------ plans
    def plan_docs(self) -> dict[str, dict[str, Any]]:
        return {pid: row["doc"] for pid, row in self.store.plans().items()}

    def save_plan(
        self, doc: Any, actor_id: str | None = None, ip: str | None = None, action: str = "saved"
    ) -> dict[str, Any]:
        """Checks and saves a plan (a new version when it changed). Returns the normalized plan."""
        if isinstance(doc, str):
            try:
                doc = json.loads(doc)
            except ValueError as e:
                raise CatalogError("json") from e
        plans = self.plan_docs()
        plan = rules.parse_plan(doc, self.products(), plans, self.tiers)
        old = plans.get(plan["id"])
        if old and old["for"] != plan["for"] and self.store.assignments(plan["id"]):
            raise CatalogError("plan_for_in_use", plan=plan["id"])
        version = self.store.plan_put(plan, actor_id, action)
        if version is not None:
            self.store.audit(f"plan_{action}", actor_id=actor_id, detail=f"{plan['id']} v{version}", ip=ip)
            self._sync_seats(plan["id"])
        return plan

    def restore_plan(self, plan_id: str, version: int, actor_id: str | None = None, ip: str | None = None) -> None:
        old = self.store.plan_version(plan_id, version)
        if not old:
            raise CatalogError("no_version", plan=plan_id, version=version)
        self.save_plan(old["doc"], actor_id, ip, action="restored")

    def delete_plan(self, plan_id: str, actor_id: str | None = None, ip: str | None = None) -> None:
        plans = self.plan_docs()
        if plan_id not in plans:
            raise CatalogError("plan_includes", plan=plan_id)
        if self.store.assignments(plan_id):
            raise CatalogError("plan_in_use", plan=plan_id)
        by = [p for p, d in plans.items() if d.get("includes") == plan_id]
        if by:
            raise CatalogError("plan_included_by", plan=plan_id, plans=", ".join(by))
        self.store.plan_drop(plan_id)
        self.store.audit("plan_deleted", actor_id=actor_id, detail=plan_id, ip=ip)

    def history(self, plan_id: str) -> list[dict[str, Any]]:
        return self.store.plan_history(plan_id)

    # ------------------------------------------------------------------ assignments
    def assign(
        self,
        plan_id: str | None,
        user_id: str | None = None,
        org_id: str | None = None,
        actor_id: str | None = None,
        ip: str | None = None,
        **billing: Any,
    ) -> None:
        """Gives a user (personal plan) or an organization a plan; None takes it away (a user then has the default
        plan). An organization plan's seats become the organization's seat cap."""
        if bool(user_id) == bool(org_id):
            raise ValueError("a user or an organization")
        if plan_id is None:
            if self.store.assignment_drop(user_id=user_id, org_id=org_id):
                self.store.audit("plan_unassigned", actor_id=actor_id, user_id=user_id, org_id=org_id, ip=ip)
            return
        plan = self.plan_docs().get(plan_id)
        if not plan:
            raise CatalogError("plan_includes", plan=plan_id)
        if plan["for"] != ("person" if user_id else "organization"):
            raise CatalogError("plan_wrong_for", plan=plan_id)
        self.store.assignment_set(plan_id, user_id=user_id, org_id=org_id, actor_id=actor_id, **billing)
        self.store.audit("plan_assigned", actor_id=actor_id, user_id=user_id, org_id=org_id, detail=plan_id, ip=ip)
        if org_id:
            self._sync_seats(plan_id, org_id)

    def _sync_seats(self, plan_id: str, org_id: str | None = None) -> None:
        seats = rules.resolve(plan_id, self.plan_docs())["seats"]
        if not seats:
            return
        for a in self.store.assignments(plan_id):
            if a["org_id"] and (org_id is None or a["org_id"] == org_id):
                self.store.org_update(a["org_id"], seats=seats)

    def plans_held(self, user_id: str, now: datetime | None = None) -> list[str]:
        """The plans a member holds: their personal plan (or the default plan) and the plan of every active
        organization they belong to. A plan cancelled at the end of a period that has passed no longer counts.

        A child holds the family's plan: the personal plans (or the default plan) of the family's parents. Their
        parents' organization plans are not passed down, and a child holds no plan of their own."""
        now = now or utcnow()
        live = self._live(now)

        def personal(uid: str) -> list[str]:
            return self._own_plan(uid, now)

        user = self.store.user(user_id)
        if user and user.get("kind") == "child":
            held = [p for parent in self.store.families.parent_ids(user_id) for p in personal(parent)]
            return list(dict.fromkeys(held or ([self.default_plan] if self.default_plan else [])))
        held = personal(user_id)
        for o in self.store.orgs_of(user_id):
            if o["status"] != "active":
                continue
            a = self.store.assignment(org_id=o["id"])
            if live(a):
                held.append(a["plan_id"])  # type: ignore[index]
        return list(dict.fromkeys(held))

    @staticmethod
    def _live(now: datetime) -> Any:
        def live(a: dict[str, Any] | None) -> bool:
            return bool(a) and not (
                a["cancel_at_period_end"] and a["plan_renews_at"] is not None and a["plan_renews_at"] <= now  # type: ignore[index]
            )

        return live

    def _own_plan(self, user_id: str, now: datetime) -> list[str]:
        """[the member's own plan] (their assignment while it counts, else the default plan), or []."""
        mine = self.store.assignment(user_id=user_id)
        if self._live(now)(mine):
            return [mine["plan_id"]]  # type: ignore[index]
        return [self.default_plan] if self.default_plan else []

    def personal_plan(self, user: dict[str, Any], now: datetime | None = None) -> tuple[str | None, str | None]:
        """(plan id, tier) of the member's OWN plan, organizations' plans left out: their assignment (a plan
        cancelled at the end of a period that has passed no longer counts), else the default plan, else (None,
        None). A child's own plan is the family's: the highest-tier personal plan of their parents (else the
        default plan)."""
        now = now or utcnow()
        if user.get("kind") == "child":
            ids = list(dict.fromkeys(p for parent in self.store.families.parent_ids(user["id"])
                                     for p in self._own_plan(parent, now)))  # fmt: skip
            ids = ids or ([self.default_plan] if self.default_plan else [])
        else:
            ids = self._own_plan(user["id"], now)
        docs = self.plan_docs()
        ranked = []
        for pid in ids:
            tier = rules.resolve(pid, docs)["tier"] if pid in docs else None
            rank = self.tiers.index(tier) if tier in self.tiers else -1
            ranked.append((rank, pid, tier))
        if not ranked:
            return None, None
        _rank, pid, tier = max(ranked, key=lambda r: r[0])
        return pid, tier

    # ------------------------------------------------------------------ product roles
    def grant(
        self,
        product_id: str,
        role: str,
        user_id: str | None = None,
        org_id: str | None = None,
        actor_id: str | None = None,
        ip: str | None = None,
    ) -> bool:
        m = self.product(product_id)
        if not m:
            raise CatalogError("unknown_product", product=product_id)
        if role not in m.roles:
            raise CatalogError("unknown_role", product=product_id, role=role)
        done = self.store.role_grant(product_id, role, user_id=user_id, org_id=org_id, actor_id=actor_id)
        if done:
            self.store.audit(
                "product_role_granted",
                actor_id=actor_id,
                user_id=user_id,
                org_id=org_id,
                detail=f"{product_id}:{role}",
                ip=ip,
            )
        return done

    def revoke(self, grant_id: int, actor_id: str | None = None, ip: str | None = None) -> None:
        r = self.store.role_revoke(grant_id)
        if r:
            self.store.audit(
                "product_role_taken",
                actor_id=actor_id,
                user_id=r["user_id"],
                org_id=r["org_id"],
                detail=f"{r['product_id']}:{r['role']}",
                ip=ip,
            )

    # ------------------------------------------------------------------ entitlements
    def entitlements(
        self, user: dict[str, Any], product_id: str, staff: bool = False, now: datetime | None = None
    ) -> dict[str, Any] | None:
        """What this member may use in this product (see plans.entitlements), None for an unknown product.

        roles = {"platform": ["super_admin"] or [], "org": {org id: org role} (active organizations),
                 "product": [product roles: the member's own and their active organizations']}
        orgs  = {org id: {"name", "role", "group_id", "group_name"}} for the same active organizations (names for
                 the products' pages; `roles.org` stays as it was)
        personal_plan, personal_tier = the member's own plan and its tier (personal_plan()); `tier` stays the
                 highest across every plan held, organizations' included"""
        product = self.product(product_id)
        if not product:
            return None
        if user.get("kind") == "child":
            staff = False  # a child never has staff powers, whatever happens to their row
        orgs = [o for o in self.store.orgs_of(user["id"]) if o["status"] == "active"]
        roles = {
            "platform": ["super_admin"] if staff else [],
            "org": {o["id"]: o["role"] for o in orgs},
            "product": [
                r for r in self.store.roles_of(product_id, user["id"], [o["id"] for o in orgs]) if r in product.roles
            ],
        }
        ent = rules.entitlements(
            product,
            self.plan_docs(),
            self.plans_held(user["id"], now),
            staff=staff,
            roles=roles,
            tiers=self.tiers,
        )
        ent["orgs"] = {
            o["id"]: {
                "name": o["name"],
                "role": o["role"],
                "group_id": o["group_id"],
                "group_name": o["group_name"] if o["group_id"] else None,
            }
            for o in orgs
        }
        ent["personal_plan"], ent["personal_tier"] = self.personal_plan(user, now)
        return ent

    def preview(self, product_id: str, plan_id: str | None, product_roles: list[str]) -> dict[str, Any] | None:
        """Entitlements as one plan alone gives them (View as a role): no platform or organization roles, only the
        product roles named. None for an unknown product."""
        product = self.product(product_id)
        if not product:
            return None
        plans = self.plan_docs()
        held = [plan_id] if plan_id and plan_id in plans else []
        ent = rules.entitlements(
            product,
            plans,
            held,
            roles={"platform": [], "org": {}, "product": [r for r in product_roles if r in product.roles]},
            tiers=self.tiers,
        )
        ent["orgs"] = {}
        plan = plans.get(held[0]) if held else None
        ent["personal_plan"] = plan["id"] if plan and plan["for"] == "person" else None
        ent["personal_tier"] = rules.resolve(plan["id"], plans)["tier"] if ent["personal_plan"] else None
        return ent


def _products_of(plan: dict[str, Any]) -> set[str]:
    return set(plan.get("features") or {}) | set(plan.get("limits") or {})
