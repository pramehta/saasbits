"""The catalog: manifests (registered and from a folder), plan versions and Restore, assignments, product roles,
entitlements and the JSON endpoint."""

import json
from datetime import timedelta

import pytest

from conftest import CHAT, NOTES, with_plans
from saasbits.db import utcnow
from saasbits.plans import CatalogError
from saasbits.store import HISTORY


def test_register_replace_and_remove_products(env):
    cat = env.svc.catalog
    cat.register(json.dumps(NOTES))
    assert list(cat.products()) == ["notes"] and cat.product_rows()[0]["source"] == "admin"
    cat.register({**NOTES, "name": "Acme Notes 2"})
    assert cat.product("notes").name == "Acme Notes 2"
    with pytest.raises(CatalogError) as e:
        cat.register("{not json")
    assert e.value.key == "json"
    with_plans(env)
    with pytest.raises(CatalogError) as e:  # a new manifest may not break a plan that uses it
        cat.register({**NOTES, "features": ["notes.basic"], "limits": {}})
    assert e.value.key == "manifest_breaks_plan"
    with pytest.raises(CatalogError) as e:
        cat.remove_product("notes")
    assert e.value.key == "product_in_use"
    cat.register({"id": "spare", "name": "Spare", "features": ["x"]})
    cat.remove_product("spare")
    assert "spare" not in cat.products()
    assert {"product_saved", "product_removed"} <= set(env.events())


def test_manifests_folder(make, tmp_path):
    folder = tmp_path / "manifests"
    folder.mkdir()
    (folder / "notes.json").write_text(json.dumps(NOTES))
    env = make(SAASBITS_MANIFESTS=str(folder))
    env.client().get("/login")  # every request looks at the folder
    cat = env.svc.catalog
    assert cat.product("notes").name == "Acme Notes"
    assert cat.product_rows()[0]["source"] == "folder"
    with pytest.raises(CatalogError) as e:
        cat.register({**NOTES, "name": "Changed here"})
    assert e.value.key == "product_from_folder"
    (folder / "notes.json").write_text(json.dumps({**NOTES, "features": "broken"}))
    (folder / "chat.json").write_text(json.dumps(CHAT))
    cat.sync_folder(force=True)
    assert cat.product("notes").name == "Acme Notes"  # the last good version stays
    assert cat.product("chat") is not None
    assert list(cat.folder_errors) == ["notes.json"] and cat.folder_errors["notes.json"].key == "manifest_features"
    (folder / "notes.json").write_text(json.dumps({**NOTES, "name": "Acme Notes Fixed"}))
    cat.sync_folder(force=True)
    assert cat.product("notes").name == "Acme Notes Fixed" and not cat.folder_errors
    assert "product_refused" in env.events()
    (folder / "copy.json").write_text(json.dumps(CHAT))  # a second file may not claim the same product
    cat.sync_folder(force=True)
    assert cat.folder_errors["copy.json"].key == "duplicate"


def test_plan_versions_history_and_restore(env):
    with_plans(env)
    cat = env.svc.catalog
    pro = cat.plan_docs()["pro"]
    assert cat.save_plan(pro) == pro and env.store.plan("pro")["version"] == 1  # unchanged: no new version
    cat.save_plan({**pro, "name": "Pro 2"})
    cat.save_plan({**pro, "name": "Pro 3", "limits": {"notes": {"notes.per_month": 7}}})
    hist = cat.history("pro")
    assert [h["version"] for h in hist] == [3, 2, 1] and hist[0]["action"] == "saved"
    cat.restore_plan("pro", 1)
    now = env.store.plan("pro")
    assert now["version"] == 4 and now["doc"] == pro and cat.history("pro")[0]["action"] == "restored"
    with pytest.raises(CatalogError):
        cat.restore_plan("pro", 99)
    for i in range(HISTORY + 5):
        cat.save_plan({**pro, "name": f"Pro v{i}"})
    hist = cat.history("pro")
    assert len(hist) == HISTORY >= 30 and hist[0]["version"] == 4 + HISTORY + 5
    assert {"plan_saved", "plan_restored"} <= set(env.events())


def test_plan_rules_on_change_and_delete(env):
    with_plans(env)
    cat = env.svc.catalog
    uid = env.user("a@example.com")
    cat.assign("pro", user_id=uid)
    with pytest.raises(CatalogError) as e:
        cat.save_plan({**cat.plan_docs()["pro"], "for": "organization"})
    assert e.value.key == "plan_for_in_use"
    with pytest.raises(CatalogError) as e:
        cat.delete_plan("pro")
    assert e.value.key == "plan_in_use"
    cat.assign(None, user_id=uid)
    with pytest.raises(CatalogError) as e:
        cat.delete_plan("pro")
    assert e.value.key == "plan_included_by"
    cat.delete_plan("team")
    cat.delete_plan("pro")
    assert set(cat.plan_docs()) == {"free"} and not cat.history("pro")
    assert "plan_deleted" in env.events()


def test_assignments_and_held_plans(env):
    with_plans(env)
    cat, store = env.svc.catalog, env.store
    uid = env.user("a@example.com")
    assert cat.plans_held(uid) == ["free"]  # the default plan
    with pytest.raises(CatalogError) as e:
        cat.assign("team", user_id=uid)
    assert e.value.key == "plan_wrong_for"
    with pytest.raises(CatalogError):
        cat.assign("ghost", user_id=uid)
    cat.assign("pro", user_id=uid)
    oid = store.org_create("Acme", None, None)
    store.org_join(oid, uid)
    with pytest.raises(CatalogError):
        cat.assign("pro", org_id=oid)
    cat.assign("team", org_id=oid)
    assert store.org(oid)["seats"] == 10  # the plan's seats become the organization's cap
    assert cat.plans_held(uid) == ["pro", "team"]
    store.org_update(oid, status="suspended")
    assert cat.plans_held(uid) == ["pro"]  # only active organizations count
    store.org_update(oid, status="active")
    store.assignment_update(
        store.assignment(user_id=uid)["id"], cancel_at_period_end=True, plan_renews_at=utcnow() - timedelta(minutes=1)
    )
    assert cat.plans_held(uid) == ["free", "team"]  # cancelled and over: the default plan again
    cat.save_plan({**cat.plan_docs()["team"], "seats": 25})
    assert store.org(oid)["seats"] == 25
    assert {"plan_assigned"} <= set(env.events())


def test_no_default_plan(make):
    env = with_plans(make(SAASBITS_DEFAULT_PLAN=""))
    uid = env.user("a@example.com")
    assert env.svc.catalog.plans_held(uid) == []
    assert env.svc.catalog.entitlements(env.store.user(uid), "notes")["features"] == []


def test_product_roles_for_users_and_organizations(env):
    with_plans(env)
    cat, store = env.svc.catalog, env.store
    uid, other = env.user("a@example.com"), env.user("b@example.com")
    oid = store.org_create("Acme", None, None)
    store.org_join(oid, other)
    with pytest.raises(CatalogError) as e:
        cat.grant("notes", "admin", user_id=uid)
    assert e.value.key == "unknown_role"
    with pytest.raises(CatalogError):
        cat.grant("ghost", "editor", user_id=uid)
    assert cat.grant("notes", "editor", user_id=uid) and not cat.grant("notes", "editor", user_id=uid)
    cat.grant("notes", "editor", org_id=oid)
    assert cat.entitlements(store.user(uid), "notes")["roles"]["product"] == ["editor"]
    assert cat.entitlements(store.user(other), "notes")["roles"] == {
        "platform": [],
        "org": {oid: "member"},
        "product": ["editor"],
    }
    assert cat.entitlements(store.user(uid), "chat")["roles"]["product"] == []
    store.org_update(oid, status="suspended")
    assert cat.entitlements(store.user(other), "notes")["roles"]["product"] == []
    grant = [g for g in store.role_grants("notes") if g["user_id"] == uid][0]
    cat.revoke(grant["id"])
    assert cat.entitlements(store.user(uid), "notes")["roles"]["product"] == []
    assert {"product_role_granted", "product_role_taken"} <= set(env.events())


def test_entitlements(env):
    with_plans(env)
    cat, store = env.svc.catalog, env.store
    uid = env.user("a@example.com")
    e = cat.entitlements(store.user(uid), "notes")
    assert e["features"] == ["notes.basic"] and e["tier"] == "free"
    assert e["limits"] == {"notes.per_month": 10, "regions": ["EU"]}
    oid = store.org_create("Acme", None, None)
    store.org_join(oid, uid, "admin")
    cat.assign("team", org_id=oid)
    e = cat.entitlements(store.user(uid), "notes")
    assert e["features"] == ["notes.basic", "notes.share", "notes.export"] and e["tier"] == "pro"
    assert e["limits"] == {"notes.per_month": 100, "regions": ["EU", "US"]}
    assert e["roles"]["org"] == {oid: "admin"}
    assert cat.entitlements(store.user(uid), "chat")["features"] == ["chat"]
    assert cat.entitlements(store.user(uid), "ghost") is None
    staff = cat.entitlements(store.user(uid), "notes", staff=True)
    assert (
        staff["unlimited"]
        and staff["limits"]["notes.per_month"] is None
        and staff["roles"]["platform"] == ["super_admin"]
    )


def test_entitlements_endpoint(env):
    with_plans(env)
    assert env.client().get("/api/me/entitlements?product=notes").status_code == 401
    env.user("a@example.com")
    c = env.login("a@example.com")
    r = c.get("/api/me/entitlements?product=notes")
    assert r.status_code == 200 and r.headers["Cache-Control"] == "no-store"
    assert r.get_json()["features"] == ["notes.basic"] and r.get_json()["unlimited"] is False
    assert c.get("/api/me/entitlements?product=ghost").status_code == 404
    assert c.get("/api/me/entitlements").status_code == 404
    env.user("boss@example.com")
    boss = env.login("boss@example.com").get("/api/me/entitlements?product=notes").get_json()
    assert boss["unlimited"] and boss["features"] == ["notes.basic", "notes.share", "notes.export"]


def test_deleting_an_account_or_organization_removes_its_plan_and_roles(env):
    with_plans(env)
    cat, store = env.svc.catalog, env.store
    uid = env.user("a@example.com")
    cat.assign("pro", user_id=uid)
    cat.grant("notes", "editor", user_id=uid)
    data = store.user_export(uid)
    assert data["plan"]["plan_id"] == "pro" and data["product_roles"][0]["role"] == "editor"
    store.user_delete(uid)
    assert store.assignments() == [] and store.role_grants() == []
