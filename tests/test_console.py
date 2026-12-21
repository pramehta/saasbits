"""The product console: one product's plans and prices, roles, features and limits, payments, members, install."""

from conftest import with_plans


def _boss(env):
    env.user("boss@example.com")
    return env.login("boss@example.com")


def test_each_view_of_a_product(env):
    with_plans(env)
    cat = env.svc.catalog
    doc = dict(cat.plan_docs()["pro"])
    cat.save_plan({**doc, "prices": {"currency": "usd", "month": 1000}, "trial_days": 7, "public": True})
    boss = _boss(env)
    plans = boss.text("/admin/product/notes")
    assert "Pro" in plans and "$10 a month" in plans and "offered" in plans and "Free" in plans
    roles = boss.text("/admin/product/notes?view=roles")
    assert "super_admin" in roles and "group_admin" in roles and "editor" in roles
    features = boss.text("/admin/product/notes?view=features")
    assert "notes.share" in features and "notes.per_month" in features and "100" in features
    payments = boss.text("/admin/product/notes?view=payments")
    assert "/billing/webhook" in payments and "USD" in payments and "SAASBITS_BILLING=stripe" in payments
    install = boss.text("/admin/product/notes?view=install")
    assert "SAASBITS_PRODUCT&#34;] = &#34;notes&#34;" in install or 'SAASBITS_PRODUCT"] = "notes"' in install
    members = boss.text("/admin/product/notes?view=members&q=boss")
    assert "boss@example.com" in members
    # the accounts server is not library mode: View as is explained, not offered
    assert "View as (read-only)" not in members and "library mode" in members


def test_the_console_is_for_super_admins_only(env):
    with_plans(env)
    env.user("a@example.com")
    member = env.login("a@example.com")
    assert member.get("/admin/product/notes").status_code == 404
    assert _boss(env).get("/admin/product/ghost").status_code == 404


def test_products_link_to_their_console(env):
    with_plans(env)
    assert "/admin/product/notes" in _boss(env).text("/admin?tab=products")
