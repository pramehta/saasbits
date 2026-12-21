"""The admin console's Products and Plans tabs: super admins only; manifests, product roles, plans with inherited
entries, history and Restore, and giving plans to accounts and organizations."""

import json

from conftest import NOTES, with_plans


def boss(env):
    env.user("boss@example.com")
    return env.login("boss@example.com")


def test_only_super_admins(env):
    env.user("x@example.com")
    x = env.login("x@example.com")
    for path in ("/admin?tab=products", "/admin?tab=plans"):
        assert x.get(path).status_code == 404
    for path in ("/admin/products", "/admin/plans", "/admin/assign"):
        assert x.post(path, action="register").status_code == 404


def test_products_tab(env, tmp_path):
    b = boss(env)
    assert "No products yet" in b.text("/admin?tab=products")
    r = b.post("/admin/products", action="register", manifest=json.dumps(NOTES), follow=True)
    page = r.get_data(as_text=True)
    assert "Acme Notes is saved." in page and "notes.share" in page and "Share notes" in page
    assert "Registered here" in page
    page = b.post("/admin/products", action="register", manifest='{"id": "x"}', follow=True).get_data(as_text=True)
    assert "A product needs a name" in page
    page = b.post("/admin/products", action="register", manifest="nope", follow=True).get_data(as_text=True)
    assert "not valid JSON" in page
    b.post(
        "/admin/products", action="register", manifest=json.dumps({"id": "spare", "name": "Spare", "features": ["a"]})
    )
    b.post("/admin/products", action="remove", id="spare")
    assert set(env.svc.catalog.products()) == {"notes"}
    assert b.post("/admin/products", action="fly").status_code == 400


def test_wording_files_name_features(make, tmp_path):
    (tmp_path / "en").mkdir()
    (tmp_path / "en" / "products.json").write_text(json.dumps({"notes.feature.notes.basic": "Writing notes"}))
    env = make(SAASBITS_CONTENT_DIR=str(tmp_path))
    with_plans(env)
    page = boss(env).text("/admin?tab=products")
    assert "Writing notes" in page and "Share notes" in page


def test_product_roles(env):
    with_plans(env)
    b = boss(env)
    uid = env.user("ed@example.com")
    oid = env.store.org_create("Acme", None, None)
    b.post("/admin/products", action="grant", role="notes:editor", email="ed@example.com")
    b.post("/admin/products", action="grant", role="notes:editor", org_id=oid)
    page = b.post("/admin/products", action="grant", role="notes:editor", email="nobody@example.com", follow=True)
    assert "No account with that email" in page.get_data(as_text=True)
    page = b.post("/admin/products", action="grant", role="notes:boss", email="ed@example.com", follow=True)
    assert "has no role" in page.get_data(as_text=True)
    grants = env.store.role_grants()
    assert {(g["user_id"], g["org_id"]) for g in grants} == {(uid, None), (None, oid)}
    page = b.text("/admin?tab=products")
    assert "ed@example.com" in page and "every member of Acme" in page
    b.post("/admin/products", action="revoke", id=str(grants[0]["id"]))
    assert len(env.store.role_grants()) == 1


def test_plans_tab_create_edit_restore_delete(env):
    with_plans(env)
    b = boss(env)
    page = b.text("/admin?tab=plans")
    assert "Free" in page and "Team" in page and "Default" in page
    page = b.text("/admin?tab=plans&plan=pro")
    assert 'name="f:notes:notes.basic" value="1" checked disabled' in page  # included from free: greyed
    assert 'name="f:notes:notes.share" value="1" checked >' in page
    assert 'value="100" placeholder="10"' in page  # its own limit, with the included one shown greyed
    assert "History" in page
    form = {
        "action": "save",
        "id": "plus",
        "name": "Plus",
        "for": "person",
        "tier": "pro",
        "includes": "free",
        "f:notes:notes.export": "1",
        "l:notes:notes.per_month": "25",
        "l:notes:regions": ["EU", "US"],
    }
    r = b.post("/admin/plans", **form)
    assert r.headers["Location"].endswith("plan=plus")
    plus = env.svc.catalog.plan_docs()["plus"]
    assert plus["features"] == {"notes": ["notes.export"]}
    assert plus["limits"] == {"notes": {"notes.per_month": 25, "regions": ["EU", "US"]}}
    page = b.text("/admin?tab=plans&plan=plus")
    assert 'value="25" placeholder="10"' in page and 'name="f:notes:notes.basic" value="1" checked disabled' in page
    b.post("/admin/plans", **{**form, "name": "Plus 2", "l:notes:notes.per_month": ""})
    assert env.svc.catalog.plan_docs()["plus"]["limits"]["notes"] == {"regions": ["EU", "US"]}
    page = b.post("/admin/plans", **{**form, "l:notes:notes.per_month": "lots"}, follow=True).get_data(as_text=True)
    assert "must be a number" in page
    page = b.post("/admin/plans", **{**form, "id": "new one"}, follow=True).get_data(as_text=True)
    assert "is not a valid id" in page
    b.post("/admin/plans", action="restore", id="plus", version="1")
    assert env.svc.catalog.plan_docs()["plus"]["name"] == "Plus"
    assert "Restored" in b.text("/admin?tab=plans&plan=plus")
    doc = {**env.svc.catalog.plan_docs()["plus"], "name": "Plus JSON"}
    b.post("/admin/plans", action="save_json", id="plus", doc=json.dumps(doc))
    assert env.svc.catalog.plan_docs()["plus"]["name"] == "Plus JSON"
    page = b.post("/admin/plans", action="save_json", id="plus", doc="{", follow=True).get_data(as_text=True)
    assert "not valid JSON" in page
    b.post("/admin/plans", action="delete", id="plus")
    assert "plus" not in env.svc.catalog.plan_docs()
    page = b.post("/admin/plans", action="delete", id="free", follow=True).get_data(as_text=True)
    assert "is included by" in page
    assert b.post("/admin/plans", action="fly").status_code == 400
    assert "Restore" not in b.text("/admin?tab=plans&new=1")


def test_assign_plans(env):
    with_plans(env)
    b = boss(env)
    uid = env.user("a@example.com")
    oid = env.store.org_create("Acme", None, None)
    b.post("/admin/assign", plan="pro", email="a@example.com", back="pro")
    b.post("/admin/assign", plan="team", org_id=oid, back="team")
    assert env.store.assignment(user_id=uid)["plan_id"] == "pro"
    assert env.store.assignment(org_id=oid)["plan_id"] == "team"
    assert "a@example.com" in b.text("/admin?tab=plans&plan=pro")
    assert "Acme" in b.text("/admin?tab=plans&plan=team")
    page = b.post("/admin/assign", plan="team", email="a@example.com", follow=True).get_data(as_text=True)
    assert "not for this kind of holder" in page
    page = b.post("/admin/assign", plan="pro", email="ghost@example.com", follow=True).get_data(as_text=True)
    assert "No account with that email" in page
    b.post("/admin/assign", email="a@example.com", back="pro")  # no plan: taken away
    assert env.store.assignment(user_id=uid) is None
    assert {"plan_assigned", "plan_unassigned"} <= set(env.events())


def test_the_plan_editor_sets_prices_trial_and_offering(env):
    from conftest import with_plans

    with_plans(env)
    env.user("boss@example.com")
    boss = env.login("boss@example.com")
    form = {"action": "save", "id": "pro", "name": "Pro", "for": "person", "tier": "pro", "includes": "free"}
    form.update({"f:notes:notes.share": "1", "currency": "usd", "price_month": "9.99", "price_year": "99"})
    form.update({"trial_days": "14", "public": "1"})
    boss.post("/admin/plans", **form)
    doc = env.svc.catalog.plan_docs()["pro"]
    assert doc["prices"] == {"currency": "usd", "month": 999, "year": 9900}
    assert doc["trial_days"] == 14 and doc["public"] is True
    page = boss.text("/admin?tab=plans&plan=pro")
    assert 'value="9.99"' in page and 'value="99"' in page and "$9.99 a month · $99 a year" in page
    form.update({"price_month": "", "price_year": "", "trial_days": "", "public": ""})
    boss.post("/admin/plans", **form)
    assert "prices" not in env.svc.catalog.plan_docs()["pro"]
    form.update({"price_month": "9.999"})
    assert "whole number of cents" in boss.post("/admin/plans", follow=True, **form).get_data(as_text=True)
