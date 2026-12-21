"""Billing behind one interface: the mock provider, the shared event handling and a plugged-in provider."""

from datetime import timedelta

import pytest

from conftest import with_plans
from saasbits.billing import BillingBase, BillingError, Checkout, MockBilling
from saasbits.db import utcnow


def test_mock_checkout_cancel_resume_and_renewal(env):
    with_plans(env)
    billing, store, cat = env.svc.billing, env.store, env.svc.catalog
    assert isinstance(billing, MockBilling)
    uid = env.user("a@example.com")
    me = {"user": uid}
    assert billing.renewal(me) is None
    with pytest.raises(BillingError):
        billing.cancel(me)  # nothing billed yet
    out = billing.checkout(me, "pro", actor_id=uid)
    assert isinstance(out, Checkout) and out.done and out.ref.startswith("sub_")
    a = store.assignment(user_id=uid)
    assert a["plan_id"] == "pro" and a["billing"] == "mock" and a["billing_ref"] == out.ref
    renews = billing.renewal(me)
    assert timedelta(days=29) < renews - utcnow() <= timedelta(days=30)
    billing.cancel(me)
    assert store.assignment(user_id=uid)["cancel_at_period_end"] is True
    assert cat.plans_held(uid) == ["pro"]  # until the period ends
    billing.resume(me)
    assert store.assignment(user_id=uid)["cancel_at_period_end"] is False
    assert billing.advance(renews - timedelta(days=1)) == 0
    assert billing.advance(renews + timedelta(days=1)) == 1  # renewed for another period
    assert billing.renewal(me) == renews + timedelta(days=30)
    billing.cancel(me)
    assert cat.plans_held(uid, now=renews + timedelta(days=31)) == ["free"]  # over, even before advance() runs
    billing.advance(renews + timedelta(days=31))
    assert store.assignment(user_id=uid) is None and cat.plans_held(uid) == ["free"]
    events = set(env.events())
    assert {
        "plan_assigned",
        "billing_cancel_scheduled",
        "billing_resumed",
        "billing_renewed",
        "billing_ended",
    } <= events


def test_mock_checkout_for_an_organization(env):
    with_plans(env)
    billing, store = env.svc.billing, env.store
    oid = store.org_create("Acme", None, None)
    with pytest.raises(BillingError):
        billing.checkout({"org": oid}, "pro")  # a person's plan
    with pytest.raises(BillingError):
        billing.checkout({"org": oid}, "ghost")
    billing.checkout({"org": oid}, "team")
    assert store.assignment(org_id=oid)["plan_id"] == "team" and store.org(oid)["seats"] == 10
    with pytest.raises(BillingError):
        billing.checkout({"team": oid}, "team")
    with pytest.raises(BillingError):
        billing.handle_event({"type": "subscription.paused", "subject": {"org": oid}})


def test_an_admin_given_plan_is_not_billed(env):
    with_plans(env)
    uid = env.user("a@example.com")
    env.svc.catalog.assign("pro", user_id=uid)
    with pytest.raises(BillingError):
        env.svc.billing.cancel({"user": uid})
    assert env.svc.billing.renewal({"user": uid}) is None
    assert env.svc.billing.advance() == 0


class FakeProvider(BillingBase):
    """What a payment provider's implementation looks like: checkout returns a page; webhooks arrive later."""

    name = "fake"

    def checkout(self, subject, plan_id, actor_id=None):
        return Checkout(done=False, url=f"https://pay.example.com/{plan_id}", ref="cs_1")

    def cancel(self, subject, actor_id=None):
        self.handle_event({"type": "subscription.cancel_scheduled", "subject": subject})

    def resume(self, subject, actor_id=None):
        self.handle_event({"type": "subscription.resumed", "subject": subject})


def test_a_provider_plugs_in(make):
    env = with_plans(make(SAASBITS_BILLING=FakeProvider))
    billing = env.svc.billing
    assert isinstance(billing, FakeProvider)
    uid = env.user("a@example.com")
    out = billing.checkout({"user": uid}, "pro")
    assert not out.done and out.url.startswith("https://pay.example.com/")
    assert env.store.assignment(user_id=uid) is None  # nothing until the provider says it is paid
    renews = utcnow() + timedelta(days=365)
    billing.handle_event(
        {"type": "subscription.activated", "subject": {"user": uid}, "plan": "pro", "renews_at": renews, "ref": "s_9"}
    )
    assert billing.renewal({"user": uid}) == renews
    billing.cancel({"user": uid})
    assert env.store.assignment(user_id=uid)["cancel_at_period_end"] is True
    billing.handle_event({"type": "subscription.ended", "subject": {"user": uid}})
    assert env.store.assignment(user_id=uid) is None


def test_unknown_billing_setting_is_refused(make):
    with pytest.raises(RuntimeError):
        make(SAASBITS_BILLING="stripe")
