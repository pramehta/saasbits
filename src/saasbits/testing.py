"""Helpers for a product's own test suite (library mode). A stable, documented API: saasbits' CI tests it, and a
release changes it only as docs/VERSIONING.md allows, so a product's tests keep working across upgrades.

    from saasbits.testing import check_product, member, sign_in

    def test_saasbits_upgrade_is_safe(app):          # one test catches most upgrade problems early
        assert check_product(app) == []

    def test_pro_members_can_share(app):
        member(app, "ann@example.com", plan="pro")
        browser = sign_in(app.test_client(), app, "ann@example.com")
        assert browser.get("/share").status_code == 200

`app` is the product's Flask app built for tests (TESTING on, SaasbitsEmbedded mounted, a throwaway
SAASBITS_DATABASE_URL). Members sign in through saasbits' real sign-in page, as people do, so these tests exercise
the same path production does.
"""

from __future__ import annotations

import re
from typing import Any

from flask import Flask

from . import check, security
from .db import upgrade, utcnow

PASSWORD = "correct horse battery"  # noqa: S105 (only for test members, never a real account)


def _ext(app: Flask) -> Any:
    ext = app.extensions.get("saasbits_embedded")
    if ext is None:
        raise RuntimeError("saasbits.testing needs the product's app with SaasbitsEmbedded (library mode)")
    return ext


def ready(app: Flask) -> None:
    """Creates or upgrades the accounts schema (call once per test database)."""
    upgrade(_ext(app).store.engine)


def member(
    app: Flask,
    email: str,
    *,
    name: str = "",
    password: str = PASSWORD,
    plan: str | None = None,
    super_admin: bool = False,
    verified: bool = True,
    product_roles: tuple[str, ...] = (),
) -> str:
    """Creates a member (or returns the existing one's id) with this personal plan, product roles and super admin
    flag. Returns their id (`sub` in the product)."""
    ext = _ext(app)
    store, catalog = ext.store, ext.catalog
    found = store.user_by_email(email)
    uid = (
        found["id"]
        if found
        else store.create_user(
            email,
            name or email.split("@")[0].title(),
            security.hash_password(password),
            email_verified_at=utcnow() if verified else None,
        )
    )
    if super_admin:
        store.user_update(uid, is_super_admin=True)
    if plan:
        catalog.assign(plan, user_id=uid)
    for r in product_roles:
        catalog.grant(ext.product, r, user_id=uid)
    return uid


def sign_in(client: Any, app: Flask, email: str, password: str = PASSWORD) -> Any:
    """Signs a test client in through saasbits' own sign-in page and returns it."""
    accounts = _ext(app).accounts_path
    page = client.get(accounts + "/login").get_data(as_text=True)
    token = re.search(r'name="csrf" content="([^"]+)"', page)
    if not token:
        raise RuntimeError("saasbits' sign-in page has no CSRF token")
    r = client.post(accounts + "/login", data={"csrf": token.group(1), "email": email, "password": password})
    if r.status_code != 302:
        raise AssertionError(f"sign-in for {email} failed ({r.status_code})")
    return client


def check_product(app: Flask) -> list[str]:
    """What would break this product on the installed saasbits version, as plain sentences ([] when nothing):
    the schema migrates, the product's manifest is there, every plan gives entitlements, the product's settings
    are known, and the View as picker is available to its templates."""
    ext = _ext(app)
    problems: list[str] = []
    try:
        ready(app)
    except Exception as e:  # noqa: BLE001 (any failure to migrate is the finding)
        return [f"the accounts schema does not migrate: {e}"]
    for f in [check.schema(ext.store.engine), *check.settings(app.config)]:
        if f.level == "error":
            problems.append(f.text)
    path = ext.accounts.config.get("SAASBITS_PRODUCT_FILE")
    if path:
        ext.catalog.load_product_file(path, force=True)
    if not ext.catalog.product(ext.product):
        problems.append(f"product {ext.product!r} has no manifest (SAASBITS_PRODUCT_FILE or SAASBITS_MANIFESTS)")
        return problems
    for plan_id in ext.catalog.plan_docs():
        try:
            ext.catalog.preview(ext.product, plan_id, [])
        except Exception as e:  # noqa: BLE001
            problems.append(f"plan {plan_id!r} gives no entitlements: {e}")
    if "saasbits_view_as" not in app.jinja_env.globals:
        problems.append("the saasbits_view_as() template global is missing")
    return problems
