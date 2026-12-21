"""Billing behind one interface. `MockBilling` is the only implementation so far; a Stripe one plugs in the same way.

The shape follows a payment provider's: `checkout()` starts buying a plan (a real provider returns a page to send the
buyer to; the mock completes at once), and what happens afterwards arrives as **events**, the way webhooks do:

    {"type": "subscription.activated", "subject": {"user": id} | {"org": id}, "plan": id, "renews_at": datetime,
     "ref": the provider's subscription id}
    {"type": "subscription.renewed",   "subject": ..., "renews_at": datetime}
    {"type": "subscription.cancel_scheduled" | "subscription.resumed", "subject": ...}
    {"type": "subscription.ended",     "subject": ...}     the plan is taken away (a user falls back to the default)

`BillingBase.handle_event()` applies an event to the plan assignment (plan_renews_at, cancel_at_period_end,
billing, billing_ref) and the audit log. A Stripe implementation verifies the webhook's signature, turns the Stripe
event into one of these, and calls handle_event(); `cancel()`/`resume()` call Stripe, then apply the same events.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Protocol

from .catalog import Catalog
from .db import utcnow
from .plans import CatalogError
from .security import new_id

Subject = dict[str, str]  # {"user": id} or {"org": id}
EVENTS = (
    "subscription.activated",
    "subscription.renewed",
    "subscription.cancel_scheduled",
    "subscription.resumed",
    "subscription.ended",
)


class BillingError(ValueError):
    def __init__(self, key: str) -> None:
        self.key = key
        super().__init__(key)


@dataclass
class Checkout:
    """What checkout() gives back: a page to send the buyer to (url), or done=True when the plan is already theirs."""

    done: bool
    url: str | None = None
    ref: str | None = None


class Billing(Protocol):
    name: str

    def checkout(
        self,
        subject: Subject,
        plan_id: str,
        actor_id: str | None = None,
        interval: str = "month",
        return_url: str | None = None,
    ) -> Checkout:
        """Start buying `plan_id` at its `interval` price. A provider sends the buyer to its own page and back to
        `return_url` (?billing=done or ?billing=cancelled is added)."""

    def portal(self, subject: Subject, return_url: str) -> str | None:
        """The provider's own page where the payer changes card or sees invoices; None when there is none."""

    def cancel(self, subject: Subject, actor_id: str | None = None) -> None:
        """The plan stays until the end of the period it is paid for, then ends."""

    def resume(self, subject: Subject, actor_id: str | None = None) -> None:
        """Undo cancel() before the period ends."""

    def renewal(self, subject: Subject) -> datetime | None:
        """When the plan renews (or, when cancelled, ends); None when it is not billed."""

    def handle_event(self, event: dict[str, Any]) -> None:
        """Apply one event (a webhook, already verified)."""


def _ids(subject: Subject) -> dict[str, str | None]:
    if not isinstance(subject, dict) or len(subject) != 1 or not ({"user", "org"} & set(subject)):
        raise BillingError("subject")
    return {"user_id": subject.get("user"), "org_id": subject.get("org")}


class BillingBase:
    """The part every provider shares: events -> the plan assignment."""

    name = "base"

    def __init__(self, catalog: Catalog) -> None:
        self.catalog = catalog
        self.store = catalog.store

    def renewal(self, subject: Subject) -> datetime | None:
        a = self.store.assignment(**_ids(subject))
        return a["plan_renews_at"] if a and a["billing"] == self.name else None

    def _billed(self, subject: Subject) -> dict[str, Any]:
        a = self.store.assignment(**_ids(subject))
        if not a or a["billing"] != self.name:
            raise BillingError("not_billed")
        return a

    def handle_event(self, event: dict[str, Any]) -> None:
        kind = event.get("type")
        if kind not in EVENTS:
            raise BillingError("event")
        ids = _ids(event.get("subject"))  # type: ignore[arg-type]
        actor = event.get("actor_id")
        if kind == "subscription.activated":
            try:
                self.catalog.assign(
                    event["plan"],
                    **ids,
                    actor_id=actor,
                    plan_renews_at=event.get("renews_at"),
                    billing=self.name,
                    billing_ref=event.get("ref"),
                )
            except CatalogError as e:
                raise BillingError("plan") from e
            return
        a = self._billed(event["subject"])
        if kind == "subscription.ended":
            self.catalog.assign(None, **ids, actor_id=actor)
            self.store.audit("billing_ended", actor_id=actor, detail=a["plan_id"], **ids)
            return
        if kind == "subscription.renewed":
            self.store.assignment_update(a["id"], plan_renews_at=event["renews_at"])
        else:
            self.store.assignment_update(a["id"], cancel_at_period_end=kind == "subscription.cancel_scheduled")
        self.store.audit("billing_" + kind.split(".")[1], actor_id=actor, detail=a["plan_id"], **ids)


class MockBilling(BillingBase):
    """Billing without a provider (development, tests): checkout succeeds at once; periods last `period_days`.
    `advance(now)` plays the provider's part at the end of each period: renew, or end what was cancelled."""

    name = "mock"

    def __init__(self, catalog: Catalog, period_days: int = 30) -> None:
        super().__init__(catalog)
        self.period = timedelta(days=period_days)

    def checkout(
        self,
        subject: Subject,
        plan_id: str,
        actor_id: str | None = None,
        interval: str = "month",
        return_url: str | None = None,
    ) -> Checkout:
        ref = new_id("sub")
        self.handle_event(
            {
                "type": "subscription.activated",
                "subject": subject,
                "plan": plan_id,
                "renews_at": utcnow() + (timedelta(days=365) if interval == "year" else self.period),
                "ref": ref,
                "actor_id": actor_id,
            }
        )
        return Checkout(done=True, ref=ref)

    def portal(self, subject: Subject, return_url: str) -> str | None:
        return None

    def cancel(self, subject: Subject, actor_id: str | None = None) -> None:
        self._billed(subject)
        self.handle_event({"type": "subscription.cancel_scheduled", "subject": subject, "actor_id": actor_id})

    def resume(self, subject: Subject, actor_id: str | None = None) -> None:
        self._billed(subject)
        self.handle_event({"type": "subscription.resumed", "subject": subject, "actor_id": actor_id})

    def advance(self, now: datetime | None = None) -> int:
        """Ends or renews every billed plan whose period is over; returns how many changed."""
        now = now or utcnow()
        n = 0
        for a in self.store.assignments_due(now):
            if a["billing"] != self.name:
                continue
            subject = {"user": a["user_id"]} if a["user_id"] else {"org": a["org_id"]}
            if a["cancel_at_period_end"]:
                self.handle_event({"type": "subscription.ended", "subject": subject})
            else:
                renews = a["plan_renews_at"]
                while renews <= now:
                    renews += self.period
                self.handle_event({"type": "subscription.renewed", "subject": subject, "renews_at": renews})
            n += 1
        return n


def from_config(name: Any, catalog: Catalog, cfg: Any = None) -> Billing:
    """SAASBITS_BILLING: "mock" (default), "stripe" (billing_stripe.py, with SAASBITS_STRIPE_SECRET_KEY and
    SAASBITS_STRIPE_WEBHOOK_SECRET), or an object / a factory taking the catalog (a provider's class)."""
    if name in (None, "", "mock"):
        return MockBilling(catalog)
    if name == "stripe":
        from .billing_stripe import StripeBilling

        cfg = cfg or {}
        return StripeBilling(
            catalog, cfg.get("SAASBITS_STRIPE_SECRET_KEY", ""), cfg.get("SAASBITS_STRIPE_WEBHOOK_SECRET", "")
        )
    if isinstance(name, str):
        raise RuntimeError(f"unknown SAASBITS_BILLING: {name}")
    return name(catalog) if isinstance(name, type) else name
