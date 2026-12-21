"""A member's claims: what a product learns about the member signed in to it. The OpenID Connect provider puts them
in ID tokens and userinfo (oidc/provider.py); library mode (embed.py) hands the same claims to the product's own app
in-process. One function, so both modes give a product exactly the same shape."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from . import roles
from .catalog import Catalog
from .store import Store

CLAIMS_VERSIONED = ("user", "entitlements", "family")  # what a product sees; not the session's times or tokens
ORG_CLAIM_LIMIT = 50  # organizations listed in an ID token's entitlements; userinfo lists them all


def entitlements(
    catalog: Catalog, super_admin_emails: list[str], user: dict[str, Any], product_id: str | None
) -> dict[str, Any] | None:
    """The member's entitlements in `product_id` (None without a product, or for an unknown one)."""
    if not product_id:
        return None
    return catalog.entitlements(user, product_id, staff=roles.is_super_admin(user, super_admin_emails))


def member_claims(
    store: Store,
    catalog: Catalog,
    super_admin_emails: list[str],
    user: dict[str, Any],
    scope: str,
    product_id: str | None,
    sid: str | None = None,
    for_id_token: bool = False,
    org_limit: int = ORG_CLAIM_LIMIT,
) -> dict[str, Any]:
    """The member's claims for these scopes. `entitlements` is the stage 2 object for `product_id` (left out
    without a product); for an ID token its organization map lists at most `org_limit` organizations, with
    "org_truncated": true when there were more (userinfo lists them all)."""
    scopes = set((scope or "").split())
    out: dict[str, Any] = {"sub": user["id"]}
    if sid:
        out["sid"] = sid
    child = user.get("kind") == "child"
    family = store.families.membership(user["id"]) if child or "family" in scopes else None
    if child:  # always, whatever the scopes: a product must know it is talking to a child; never an email
        out["account_type"] = "child"
        out["age_group"] = (family or {}).get("age_group")
        if "family" in scopes and family:
            out["family"] = {"id": family["family_id"], "role": "child"}
    elif "family" in scopes:
        out["account_type"] = "adult"
        if family and family["role"] == "parent":
            out["family"] = {
                "id": family["family_id"],
                "role": "parent",
                "children": [
                    {
                        "sub": ch["id"],
                        "name": ch["name"],
                        "age_group": ch["age_group"],
                        "has_login": ch["has_login"],
                        "paused": ch["status"] != "active",
                    }
                    for ch in store.families.children(family["family_id"])
                ],
            }
    if "email" in scopes and not child:
        out["email"] = user["email"]
        out["email_verified"] = user["email_verified_at"] is not None
    if "profile" in scopes:
        out["name"] = user["name"] or ""
    if "entitlements" in scopes:
        ent = entitlements(catalog, super_admin_emails, user, product_id)
        if ent is not None:
            orgs = ent.get("roles", {}).get("org") or {}
            if for_id_token and len(orgs) > org_limit:
                keep = list(orgs)[:org_limit]
                ent = {
                    **ent,
                    "roles": {**ent["roles"], "org": {k: orgs[k] for k in keep}},
                    "orgs": {k: ent["orgs"][k] for k in keep if k in (ent.get("orgs") or {})},
                }
                ent["org_truncated"] = True
            out["entitlements"] = ent
    return out


def claims_version(record: dict[str, Any]) -> str:
    """A short fingerprint of a member's claims as a product sees them (the session record's "user",
    "entitlements" and "family"): it changes when, and only when, those claims change. saasbits_flask computes the
    same value (its claims_version()) in server mode, so a product can compare it across requests to spot a plan,
    role, organization or family change."""
    doc = {k: record.get(k) for k in CLAIMS_VERSIONED}
    raw = json.dumps(doc, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(raw.encode()).hexdigest()[:16]
