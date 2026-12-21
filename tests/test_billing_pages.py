"""Members' plan and billing pages: what's offered, buying, cancelling, resuming, and who pays for an organization."""

from conftest import with_plans


def _sell(env, plan_id, **selling):
    cat = env.svc.catalog
    doc = dict(cat.plan_docs()[plan_id])
    doc.update(selling)
    cat.save_plan(doc)


def test_only_public_priced_plans_are_offered(env):
    with_plans(env)
    _sell(env, "pro", prices={"currency": "usd", "month": 1000, "year": 10000}, trial_days=14, public=True)
    env.user("a@example.com")
    c = env.login("a@example.com")
    page = c.text("/billing")
    assert "Pro" in page and "$10 a month" in page and "14-day free trial" in page
    assert "Team" not in page  # an organization plan, and the member manages no organization
    assert "$100 a year" in c.text("/billing?interval=year")
    _sell(env, "pro", public=False)
    assert "$10 a month" not in c.text("/billing")


def test_buy_cancel_and_resume_a_person_plan(env):
    with_plans(env)
    _sell(env, "pro", prices={"currency": "usd", "month": 1000}, public=True)
    uid = env.user("a@example.com")
    c = env.login("a@example.com")
    r = c.post("/billing/checkout", plan="pro", interval="month")
    assert r.status_code == 302
    a = env.store.assignment(user_id=uid)
    assert a["plan_id"] == "pro" and a["billing"] == "mock"
    assert "Your current plan" in c.text("/billing")
    c.post("/billing/cancel")
    assert env.store.assignment(user_id=uid)["cancel_at_period_end"] is True
    assert "ends on" in c.text("/billing")
    c.post("/billing/resume")
    assert env.store.assignment(user_id=uid)["cancel_at_period_end"] is False


def test_plans_that_are_not_offered_cannot_be_bought(env):
    with_plans(env)
    _sell(env, "pro", prices={"currency": "usd", "month": 1000}, public=True)
    uid = env.user("a@example.com")
    c = env.login("a@example.com")
    for form in (
        {"plan": "pro", "interval": "year"},  # no yearly price
        {"plan": "free", "interval": "month"},  # not sold
        {"plan": "team", "interval": "month"},  # an organization plan, for the member themselves
        {"plan": "ghost", "interval": "month"},
    ):
        c.post("/billing/checkout", **form)
    assert env.store.assignment(user_id=uid) is None


def test_only_owners_and_admins_pay_for_an_organization(env):
    with_plans(env)
    _sell(env, "team", prices={"currency": "usd", "month": 5000}, public=True)
    boss, member = env.user("boss@example.com"), env.user("m@example.com")
    oid = env.store.org_create("Acme", None, boss)
    env.store.org_join(oid, boss, "owner")
    env.store.org_join(oid, member, "member")
    assert (
        env.login("m@example.com").post("/billing/checkout", plan="team", interval="month", org_id=oid).status_code
        == 404
    )
    assert env.store.assignment(org_id=oid) is None
    c = env.login("boss@example.com")
    assert "Acme" in c.text("/billing") and "$50 a month" in c.text("/billing")
    c.post("/billing/checkout", plan="team", interval="month", org_id=oid)
    assert env.store.assignment(org_id=oid)["plan_id"] == "team"


def test_the_mock_has_no_portal_and_signed_out_visitors_are_sent_to_sign_in(env):
    with_plans(env)
    env.user("a@example.com")
    c = env.login("a@example.com")
    assert "managed online here" in c.post("/billing/manage", follow=True).get_data(as_text=True)
    assert env.client().get("/billing").status_code == 302


def test_money_is_written_the_way_people_read_it():
    from saasbits.views.billing import money

    assert money(1000, "usd") == "$10"
    assert money(1050, "usd") == "$10.50"
    assert money(99900, "inr") == "₹999"
    assert money(500, "jpy") == "¥500"
    assert money(1234, "chf") == "12.34 CHF"
