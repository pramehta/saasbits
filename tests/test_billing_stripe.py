"""Stripe billing against a fake Stripe: checkout, webhooks (signed), plan changes, cancel/resume, the portal."""

import hashlib
import hmac
import json
import time

import pytest

from conftest import with_plans
from saasbits.billing import BillingError
from saasbits.billing_stripe import StripeBilling, encode, verify_signature

SECRET = "whsec_test"
PERIOD_END = int(time.time()) + 30 * 86400


class FakeStripe:
    """Records every call and answers like Stripe for the few endpoints saasbits uses."""

    def __init__(self):
        self.calls, self.subs = [], {}

    def __call__(self, method, path, params):
        self.calls.append((method, path, params))
        if path == "/v1/checkout/sessions":
            return {"id": "cs_1", "url": "https://checkout.stripe.test/cs_1"}
        if path == "/v1/billing_portal/sessions":
            return {"url": "https://billing.stripe.test/p_1"}
        if path.startswith("/v1/subscriptions/"):
            sid = path.rsplit("/", 1)[1]
            sub = self.subs[sid]
            if method == "POST":
                if "metadata" in params:
                    sub["metadata"] = params["metadata"]
                if "cancel_at_period_end" in params:
                    sub["cancel_at_period_end"] = params["cancel_at_period_end"]
            return sub
        raise AssertionError(path)

    def subscription(self, sid, subject, plan, **kw):
        self.subs[sid] = {
            "id": sid,
            "customer": "cus_1",
            "status": "active",
            "cancel_at_period_end": False,
            "metadata": {"subject": subject, "plan": plan},
            "items": {"data": [{"id": "si_1", "current_period_end": PERIOD_END}]},
            **kw,
        }
        return self.subs[sid]


def signed(event, secret=SECRET, at=None):
    payload = json.dumps(event).encode()
    t = str(int(at or time.time()))
    sig = hmac.new(secret.encode(), f"{t}.".encode() + payload, hashlib.sha256).hexdigest()
    return payload, f"t={t},v1={sig}"


@pytest.fixture
def stripe(env):
    with_plans(env)
    cat = env.svc.catalog
    for pid, amount in (("pro", 1000), ("team", 5000)):
        doc = dict(cat.plan_docs()[pid])
        doc.update(prices={"currency": "usd", "month": amount, "year": amount * 10}, public=True)
        cat.save_plan(doc)
    fake = FakeStripe()
    env.svc.billing = StripeBilling(cat, "sk_test", SECRET, transport=fake)
    return fake


def test_form_encoding_matches_stripes():
    assert encode({"a": {"b": 1}, "l": [{"x": 2}], "t": True, "n": None}) == [
        ("a[b]", "1"),
        ("l[0][x]", "2"),
        ("t", "true"),
    ]


def test_signatures_are_checked(env):
    payload, header = signed({"type": "x"})
    assert verify_signature(payload, header, SECRET)
    assert not verify_signature(payload + b" ", header, SECRET)  # altered
    assert not verify_signature(payload, header, "whsec_other")  # someone else's secret
    old_payload, old_header = signed({"type": "x"}, at=time.time() - 3600)
    assert not verify_signature(old_payload, old_header, SECRET)  # replayed long after


def test_checkout_then_webhook_gives_the_plan(env, stripe):
    uid = env.user("a@example.com")
    c = env.login("a@example.com")
    r = c.post("/billing/checkout", plan="pro", interval="year")
    assert r.status_code == 303 and r.headers["Location"] == "https://checkout.stripe.test/cs_1"
    _, path, params = stripe.calls[-1]
    assert path == "/v1/checkout/sessions" and params["mode"] == "subscription"
    price = params["line_items"][0]["price_data"]
    assert price["unit_amount"] == 10000 and price["recurring"] == {"interval": "year"} and price["currency"] == "usd"
    assert params["subscription_data"]["metadata"] == {"subject": f"user:{uid}", "plan": "pro"}
    assert params["customer_email"] == "a@example.com" and "billing=done" in params["success_url"]
    assert env.store.assignment(user_id=uid) is None  # nothing until Stripe says it's paid

    stripe.subscription("sub_1", f"user:{uid}", "pro")
    payload, header = signed(
        {"type": "checkout.session.completed", "data": {"object": {"mode": "subscription", "subscription": "sub_1"}}}
    )
    assert (
        env.client().c.post("/billing/webhook", data=payload, headers={"Stripe-Signature": header}).status_code == 200
    )
    a = env.store.assignment(user_id=uid)
    assert a["plan_id"] == "pro" and a["billing"] == "stripe" and a["billing_ref"] == "sub_1"
    assert int(a["plan_renews_at"].timestamp()) == PERIOD_END


def test_forged_webhooks_are_refused(env, stripe):
    uid = env.user("a@example.com")
    stripe.subscription("sub_1", f"user:{uid}", "pro")
    payload, header = signed(
        {"type": "checkout.session.completed", "data": {"object": {"mode": "subscription", "subscription": "sub_1"}}},
        secret="whsec_forged",
    )
    assert (
        env.client().c.post("/billing/webhook", data=payload, headers={"Stripe-Signature": header}).status_code == 400
    )
    assert env.store.assignment(user_id=uid) is None


def _paying(env, stripe, email="a@example.com"):
    uid = env.user(email)
    sub = stripe.subscription("sub_1", f"user:{uid}", "pro")
    env.svc.billing.webhook(*signed({"type": "customer.subscription.updated", "data": {"object": sub}}))
    # an update for a subscription saasbits never created is ignored; the checkout event creates it
    assert env.store.assignment(user_id=uid) is None
    env.svc.billing._apply_subscription(sub, new=True)
    return uid, sub


def test_cancel_resume_and_portal_call_stripe(env, stripe):
    uid, _sub = _paying(env, stripe)
    c = env.login("a@example.com")
    c.post("/billing/cancel")
    assert stripe.calls[-1] == ("POST", "/v1/subscriptions/sub_1", {"cancel_at_period_end": True})
    assert env.store.assignment(user_id=uid)["cancel_at_period_end"] is True
    c.post("/billing/resume")
    assert env.store.assignment(user_id=uid)["cancel_at_period_end"] is False
    r = c.post("/billing/manage")
    assert r.status_code == 303 and r.headers["Location"] == "https://billing.stripe.test/p_1"
    assert stripe.calls[-1][2]["customer"] == "cus_1"


def test_subscription_events_update_renew_and_end_the_plan(env, stripe):
    uid, sub = _paying(env, stripe)
    hook = env.svc.billing.webhook
    renewed = {**sub, "items": {"data": [{"id": "si_1", "current_period_end": PERIOD_END + 86400 * 30}]}}
    hook(*signed({"type": "customer.subscription.updated", "data": {"object": renewed}}))
    assert int(env.store.assignment(user_id=uid)["plan_renews_at"].timestamp()) == PERIOD_END + 86400 * 30
    hook(
        *signed(
            {"type": "customer.subscription.updated", "data": {"object": {**renewed, "cancel_at_period_end": True}}}
        )
    )
    assert env.store.assignment(user_id=uid)["cancel_at_period_end"] is True
    hook(*signed({"type": "customer.subscription.deleted", "data": {"object": renewed}}))
    assert env.store.assignment(user_id=uid) is None and env.svc.catalog.plans_held(uid) == ["free"]


def test_events_for_another_subscription_never_touch_the_current_plan(env, stripe):
    uid, sub = _paying(env, stripe)
    old = stripe.subscription("sub_old", f"user:{uid}", "pro")
    env.svc.billing.webhook(*signed({"type": "customer.subscription.deleted", "data": {"object": old}}))
    assert env.store.assignment(user_id=uid)["billing_ref"] == "sub_1"


def test_changing_plan_while_paying_updates_the_subscription_in_place(env, stripe):
    uid, sub = _paying(env, stripe)
    doc = dict(env.svc.catalog.plan_docs()["pro"])
    env.svc.catalog.save_plan({**doc, "id": "max", "name": "Max", "prices": {"currency": "usd", "month": 3000}})
    env.svc.billing.checkout({"user": uid}, "max", interval="month", return_url="https://x.test/billing")
    _, path, params = stripe.calls[-1]
    assert path == "/v1/subscriptions/sub_1" and params["items"][0]["id"] == "si_1"
    assert params["items"][0]["price_data"]["unit_amount"] == 3000
    assert env.store.assignment(user_id=uid)["plan_id"] == "max"


def test_stripe_needs_both_secrets(env):
    with pytest.raises(RuntimeError):
        StripeBilling(env.svc.catalog, "sk_test", "")


def test_a_failing_stripe_is_reported_not_crashed(env, stripe):
    env.user("a@example.com")

    def down(*_a):
        raise BillingError("provider")

    env.svc.billing.call = down
    page = env.login("a@example.com").post("/billing/checkout", plan="pro", interval="month", follow=True)
    assert "Nothing was charged" in page.get_data(as_text=True)
