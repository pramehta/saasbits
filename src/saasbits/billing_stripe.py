"""Stripe billing: Stripe Checkout for buying, the customer portal for cards and invoices, and Stripe's webhooks turned
into saasbits' own billing events (billing.BillingBase.handle_event).

    SAASBITS_BILLING=stripe
    SAASBITS_STRIPE_SECRET_KEY=sk_test_...       (a restricted key is enough: Checkout, Subscriptions, Portal)
    SAASBITS_STRIPE_WEBHOOK_SECRET=whsec_...     the endpoint's signing secret
    webhook endpoint: <site>/billing/webhook     events: checkout.session.completed, customer.subscription.updated,
                                                 customer.subscription.deleted

No Stripe library: the REST API with the standard library, so saasbits adds no dependency and tests can replace the
transport. Prices come from the plan itself (`price_data` at checkout), so there is nothing to keep in step on
Stripe's side: change a plan's price and the next checkout charges the new one; existing subscriptions keep theirs.

Who a subscription is for and which plan it is travel in the subscription's metadata ("subject": "user:<id>" or
"org:<id>", "plan": <plan id>). A webhook only changes the plan assignment whose billing_ref is that subscription
(or, on checkout.session.completed, creates it), so a late or replayed event cannot touch someone else's plan.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from .billing import BillingBase, BillingError, Checkout, Subject
from .catalog import Catalog

API = "https://api.stripe.com"
TOLERANCE = 300  # seconds a webhook's signature timestamp may be off
ENDED = {"canceled", "incomplete_expired", "unpaid"}

# (method, path, form params) -> the decoded JSON reply; raises BillingError on any failure
Transport = Callable[[str, str, dict[str, Any] | None], dict[str, Any]]


def encode(params: dict[str, Any], prefix: str = "") -> list[tuple[str, str]]:
    """Stripe's form encoding: {"a": {"b": 1}, "l": [{"x": 2}]} -> a[b]=1, l[0][x]=2; True -> "true"."""
    out: list[tuple[str, str]] = []
    for k, v in params.items():
        key = f"{prefix}[{k}]" if prefix else str(k)
        if v is None:
            continue
        if isinstance(v, dict):
            out += encode(v, key)
        elif isinstance(v, list):
            for i, item in enumerate(v):
                out += encode(item, f"{key}[{i}]") if isinstance(item, dict) else [(f"{key}[{i}]", str(item))]
        elif isinstance(v, bool):
            out.append((key, "true" if v else "false"))
        else:
            out.append((key, str(v)))
    return out


def http_transport(secret_key: str, timeout: float = 20) -> Transport:
    def call(method: str, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        if not path.startswith("/v1/"):
            raise BillingError("provider")
        data = urllib.parse.urlencode(encode(params or {})).encode() if method == "POST" else None
        req = urllib.request.Request(API + path, data=data, method=method)  # noqa: S310 (always Stripe's https API)
        req.add_header("Authorization", f"Bearer {secret_key}")
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (a fixed https address)
                return json.loads(r.read())
        except (urllib.error.URLError, TimeoutError, ValueError) as e:
            raise BillingError("provider") from e

    return call


def verify_signature(payload: bytes, header: str, secret: str, now: float | None = None) -> bool:
    """Stripe-Signature: t=<unix time>,v1=<hex HMAC-SHA256 of "<t>.<payload>">; any v1 may match."""
    parts = [p.split("=", 1) for p in (header or "").split(",") if "=" in p]
    stamp = next((v for k, v in parts if k == "t"), None)
    sigs = [v for k, v in parts if k == "v1"]
    if not stamp or not sigs or not secret or not stamp.isdigit():
        return False
    if abs((now or time.time()) - int(stamp)) > TOLERANCE:
        return False
    want = hmac.new(secret.encode(), f"{stamp}.".encode() + payload, hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(want, s) for s in sigs)


def _subject_text(subject: Subject) -> str:
    return f"user:{subject['user']}" if "user" in subject else f"org:{subject['org']}"


def _subject_of(text: str | None) -> Subject | None:
    kind, _sep, ident = (text or "").partition(":")
    return {kind: ident} if kind in ("user", "org") and ident else None


def _period_end(sub: dict[str, Any]) -> datetime | None:
    """The end of the paid period: on the subscription in older API versions, on its item in newer ones."""
    end = sub.get("current_period_end")
    if end is None:
        items = ((sub.get("items") or {}).get("data")) or []
        end = items[0].get("current_period_end") if items else None
    return datetime.fromtimestamp(int(end), UTC) if end else None


def _with_query(url: str, **params: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qsl(parsed.query) + list(params.items())
    return urllib.parse.urlunsplit(parsed._replace(query=urllib.parse.urlencode(query)))


class StripeBilling(BillingBase):
    name = "stripe"

    def __init__(
        self, catalog: Catalog, secret_key: str, webhook_secret: str, transport: Transport | None = None
    ) -> None:
        super().__init__(catalog)
        if not secret_key or not webhook_secret:
            raise RuntimeError("SAASBITS_BILLING=stripe needs SAASBITS_STRIPE_SECRET_KEY and ..._WEBHOOK_SECRET")
        self.webhook_secret = webhook_secret
        self.call = transport or http_transport(secret_key)

    # ------------------------------------------------------------------ buying
    def checkout(
        self,
        subject: Subject,
        plan_id: str,
        actor_id: str | None = None,
        interval: str = "month",
        return_url: str | None = None,
    ) -> Checkout:
        plan = self.catalog.plan_docs().get(plan_id)
        prices = (plan or {}).get("prices") or {}
        if not plan or interval not in prices or not return_url:
            raise BillingError("plan")
        price = {
            "currency": prices["currency"],
            "unit_amount": prices[interval],
            "recurring": {"interval": interval},
            "product_data": {"name": plan["name"]},
        }
        meta = {"subject": _subject_text(subject), "plan": plan_id}
        current = self.store.assignment(user_id=subject.get("user"), org_id=subject.get("org"))
        if current and current["billing"] == self.name and current["billing_ref"]:
            # Already paying: change the subscription's price in place (Stripe prorates); the webhook that follows
            # moves the plan. Apply it now as well, so the member sees the change at once.
            sub = self.call("GET", f"/v1/subscriptions/{current['billing_ref']}", None)
            item = sub["items"]["data"][0]["id"]
            sub = self.call(
                "POST",
                f"/v1/subscriptions/{current['billing_ref']}",
                {"items": [{"id": item, "price_data": price}], "metadata": meta, "cancel_at_period_end": False},
            )
            self._apply_subscription(sub, actor_id=actor_id)
            return Checkout(done=True, ref=sub.get("id"))
        params: dict[str, Any] = {
            "mode": "subscription",
            "line_items": [{"price_data": price, "quantity": 1}],
            "success_url": _with_query(return_url, billing="done"),
            "cancel_url": _with_query(return_url, billing="cancelled"),
            "client_reference_id": meta["subject"],
            "metadata": meta,
            "subscription_data": {"metadata": meta, "trial_period_days": plan.get("trial_days")},
        }
        if "user" in subject:
            user = self.store.user(subject["user"])
            if user and user.get("email"):
                params["customer_email"] = user["email"]
        session = self.call("POST", "/v1/checkout/sessions", params)
        if not session.get("url"):
            raise BillingError("provider")
        self.store.audit("billing_checkout", actor_id=actor_id, detail=plan_id, **_ids(subject))
        return Checkout(done=False, url=session["url"], ref=session.get("id"))

    def portal(self, subject: Subject, return_url: str) -> str | None:
        a = self._billed(subject)
        sub = self.call("GET", f"/v1/subscriptions/{a['billing_ref']}", None)
        out = self.call("POST", "/v1/billing_portal/sessions", {"customer": sub["customer"], "return_url": return_url})
        return out.get("url")

    def cancel(self, subject: Subject, actor_id: str | None = None) -> None:
        self._set_cancel(subject, True, actor_id)

    def resume(self, subject: Subject, actor_id: str | None = None) -> None:
        self._set_cancel(subject, False, actor_id)

    def _set_cancel(self, subject: Subject, cancel: bool, actor_id: str | None) -> None:
        a = self._billed(subject)
        self.call("POST", f"/v1/subscriptions/{a['billing_ref']}", {"cancel_at_period_end": cancel})
        kind = "subscription.cancel_scheduled" if cancel else "subscription.resumed"
        self.handle_event({"type": kind, "subject": subject, "actor_id": actor_id})

    # ------------------------------------------------------------------ webhooks
    def webhook(self, payload: bytes, signature: str) -> bool:
        """Apply one Stripe webhook. False when its signature is not Stripe's (the caller answers 400)."""
        if not verify_signature(payload, signature, self.webhook_secret):
            return False
        try:
            event = json.loads(payload)
        except ValueError:
            return False
        kind, obj = event.get("type"), (event.get("data") or {}).get("object") or {}
        if kind == "checkout.session.completed" and obj.get("mode") == "subscription" and obj.get("subscription"):
            sub = self.call("GET", f"/v1/subscriptions/{obj['subscription']}", None)
            self._apply_subscription(sub, new=True)
        elif kind in ("customer.subscription.updated", "customer.subscription.deleted"):
            self._apply_subscription(obj, deleted=kind.endswith("deleted"))
        return True

    def _apply_subscription(
        self, sub: dict[str, Any], new: bool = False, deleted: bool = False, actor_id: str | None = None
    ) -> None:
        meta = sub.get("metadata") or {}
        subject = _subject_of(meta.get("subject"))
        if not subject:
            return
        current = self.store.assignment(user_id=subject.get("user"), org_id=subject.get("org"))
        ours = bool(current and current["billing"] == self.name and current["billing_ref"] == sub.get("id"))
        if not ours and not new:
            return  # an old subscription of theirs, or someone else's: never touch the plan they have now
        if deleted or sub.get("status") in ENDED:
            if ours:
                self.handle_event({"type": "subscription.ended", "subject": subject, "actor_id": actor_id})
            return
        plan, renews = meta.get("plan"), _period_end(sub)
        if not plan:
            return
        if not ours or plan != current["plan_id"]:
            self.handle_event(
                {
                    "type": "subscription.activated",
                    "subject": subject,
                    "plan": plan,
                    "renews_at": renews,
                    "ref": sub.get("id"),
                    "actor_id": actor_id,
                }
            )
            current = self.store.assignment(user_id=subject.get("user"), org_id=subject.get("org"))
        if bool(sub.get("cancel_at_period_end")) != bool(current["cancel_at_period_end"]):
            kind = "subscription.cancel_scheduled" if sub.get("cancel_at_period_end") else "subscription.resumed"
            self.handle_event({"type": kind, "subject": subject, "actor_id": actor_id})
        if renews and renews != current["plan_renews_at"]:
            self.handle_event({"type": "subscription.renewed", "subject": subject, "renews_at": renews})


def _ids(subject: Subject) -> dict[str, str | None]:
    return {"user_id": subject.get("user"), "org_id": subject.get("org")}
