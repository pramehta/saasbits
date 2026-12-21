"""View as: a super admin sees a product the way another role, or another member, sees it.

Two modes, chosen on saasbits' page /admin/view-as and kept in saasbits' session:

    role    act = "guest" | "plan:<plan id>" | "role:<product role>"
            The admin's own account, with only that plan's features and limits (a product role adds that role on
            the default plan; "guest" is signed out). Platform and organization roles are dropped, so the product's
            own admin tools switch off until the admin goes back.
    person  act_user = <member id>
            That member's own claims: their plan, organizations, family and data, read-only. The product's own
            routes refuse every change (403); saasbits never shows their account pages. Never another super admin,
            never yourself.

Only a super admin's session is ever read this way; anyone else's `act` keys are ignored. Every switch is in the
audit log under the real admin's id: view_as, view_as_person, view_as_stop.

Library mode applies it in embed.py, where the product's claims are made. (Server mode, through OpenID Connect, will
need the provider to do the same; not yet.)
"""

from __future__ import annotations

from typing import Any

from . import roles
from .catalog import Catalog
from .store import Store

GUEST = "guest"


def options(catalog: Catalog, product_id: str | None) -> list[dict[str, str]]:
    """What an admin may view as, for a product: guest, every plan, every product role. [{"key", "label", "kind"}]"""
    out = [{"key": GUEST, "label": "", "kind": "guest"}]
    for plan in catalog.plan_docs().values():
        out.append({"key": f"plan:{plan['id']}", "label": plan["name"], "kind": "plan"})
    product = catalog.product(product_id) if product_id else None
    if product:
        for rid, label in product.roles.items():
            out.append({"key": f"role:{rid}", "label": label or rid, "kind": "role"})
    return out


def valid_role(catalog: Catalog, key: str) -> bool:
    if key == GUEST:
        return True
    kind, _sep, ident = key.partition(":")
    if kind == "plan":
        return ident in catalog.plan_docs()
    if kind == "role":
        return any(ident in m.roles for m in catalog.products().values())
    return False


def target_ok(store: Store, admin: dict[str, Any], target_id: str, super_admin_emails: list[str]) -> bool:
    """A member an admin may view as: active, not themselves, and not a super admin."""
    target = store.user(target_id)
    return bool(
        target
        and target["id"] != admin["id"]
        and target["status"] == "active"
        and not roles.is_super_admin(target, super_admin_emails)
    )


def preview_entitlements(catalog: Catalog, product_id: str, key: str) -> dict[str, Any] | None:
    """The entitlements a role would have in a product: the plan's (or the default plan plus a product role), with no
    platform or organization roles. None for "guest" (signed out)."""
    if key == GUEST:
        return None
    kind, _sep, ident = key.partition(":")
    plan = ident if kind == "plan" else catalog.default_plan
    product_roles = [ident] if kind == "role" else []
    return catalog.preview(product_id, plan, product_roles)
