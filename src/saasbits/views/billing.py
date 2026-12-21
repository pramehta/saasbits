"""Plans and billing for members: the plans on offer, buying one, and cancelling, resuming or managing what they pay.

A member buys a person plan for themselves; an owner or admin of an organization buys an organization plan for it.
Only plans marked "public" with a price for the chosen interval can be bought here. Payment happens with the billing
provider (SAASBITS_BILLING); what the provider reports back (a webhook, or the mock at once) is what changes the plan.
"""

from __future__ import annotations

from typing import Any

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from ..billing import BillingError
from ..plans import INTERVALS
from ..web import _, csrf_exempt, login_required, svc

bp = Blueprint("billing", __name__, url_prefix="/billing")

PAYERS = ("owner", "admin")  # organization roles that may buy, cancel or manage the organization's plan
ZERO_DECIMAL = {"jpy", "krw", "vnd", "clp", "isk", "ugx", "xaf", "xof"}
SYMBOLS = {"usd": "$", "eur": "€", "gbp": "£", "inr": "₹", "jpy": "¥", "aud": "A$", "cad": "CA$"}


def money(amount: int, currency: str) -> str:
    """1000, "usd" -> "$10"; 1050 -> "$10.50"; a currency without a symbol shows its code."""
    whole = currency in ZERO_DECIMAL
    value = amount if whole else amount / 100
    text = f"{value:,.0f}" if whole or float(value).is_integer() else f"{value:,.2f}"
    sym = SYMBOLS.get(currency)
    return f"{sym}{text}" if sym else f"{text} {currency.upper()}"


def _payable_orgs() -> list[Any]:
    return [o for o in svc().store.orgs_of(g.user["id"]) if o["role"] in PAYERS and o["status"] == "active"]


def _subject() -> dict[str, str]:
    """Who the request is for: the member, or an organization they may pay for (else 404)."""
    org_id = request.values.get("org_id")
    if not org_id:
        return {"user": g.user["id"]}
    if not any(o["id"] == org_id for o in _payable_orgs()):
        abort(404)
    return {"org": org_id}


def _plan_view(plan_id: str | None) -> dict[str, Any] | None:
    plan = svc().catalog.plan_docs().get(plan_id or "")
    return {"id": plan["id"], "name": plan["name"]} if plan else None


def _current(subject: dict[str, str]) -> dict[str, Any]:
    store = svc().store
    a = store.assignment(user_id=subject.get("user"), org_id=subject.get("org"))
    billing = svc().billing
    return {
        "plan": _plan_view(a["plan_id"])
        if a
        else _plan_view(svc().catalog.default_plan if "user" in subject else None),
        "billed": bool(a and a["billing"] and a["billing"] == getattr(billing, "name", None)),
        "renews_at": a["plan_renews_at"] if a else None,
        "ending": bool(a and a["cancel_at_period_end"]),
        "plan_id": a["plan_id"] if a else None,
    }


def _offer(interval: str) -> dict[str, list[dict[str, Any]]]:
    """Public plans with a price for `interval`, for people and for organizations, cheapest first."""
    catalog = svc().catalog
    products = catalog.products()
    out: dict[str, list[dict[str, Any]]] = {"person": [], "organization": []}
    for plan in catalog.plan_docs().values():
        prices = plan.get("prices") or {}
        if not plan.get("public") or interval not in prices:
            continue
        features = []
        for prod, fs in (plan.get("features") or {}).items():
            m = products.get(prod)
            features += [(m.features.get(f) if m else None) or f for f in fs]
        out[plan["for"]].append(
            {
                "id": plan["id"],
                "name": plan["name"],
                "amount": prices[interval],
                "price": money(prices[interval], prices["currency"]),
                "trial_days": plan.get("trial_days"),
                "includes": _plan_view(plan.get("includes")),
                "features": features,
            }
        )
    for plans in out.values():
        plans.sort(key=lambda p: p["amount"])
    return out


@bp.get("")
@login_required
def page() -> Any:
    interval = request.args.get("interval") if request.args.get("interval") in INTERVALS else "month"
    if request.args.get("billing") == "done":
        flash(_("billing.done"), "ok")
    elif request.args.get("billing") == "cancelled":
        flash(_("billing.checkout_cancelled"), "info")
    orgs = [{"id": o["id"], "name": o["name"], "current": _current({"org": o["id"]})} for o in _payable_orgs()]
    return render_template(
        "billing.html",
        interval=interval,
        intervals=INTERVALS,
        me=_current({"user": g.user["id"]}),
        orgs=orgs,
        offer=_offer(interval),
    )


def _back() -> Any:
    return redirect(url_for("billing.page", interval=request.form.get("interval") or None))


@bp.post("/checkout")
@login_required
def checkout() -> Any:
    subject = _subject()
    interval = request.form.get("interval")
    plan = svc().catalog.plan_docs().get(request.form.get("plan") or "")
    wanted_for = "person" if "user" in subject else "organization"
    if (
        interval not in INTERVALS
        or not plan
        or not plan.get("public")
        or plan["for"] != wanted_for
        or interval not in (plan.get("prices") or {})
    ):
        flash(_("billing.not_offered"), "error")
        return _back()
    try:
        out = svc().billing.checkout(
            subject,
            plan["id"],
            actor_id=g.user["id"],
            interval=interval,
            return_url=url_for("billing.page", interval=interval, _external=True),
        )
    except BillingError:
        flash(_("billing.failed"), "error")
        return _back()
    if out.url:
        return redirect(out.url, code=303)
    flash(_("billing.done"), "ok")
    return _back()


@bp.post("/cancel")
@login_required
def cancel() -> Any:
    try:
        svc().billing.cancel(_subject(), actor_id=g.user["id"])
        flash(_("billing.cancelled"), "ok")
    except BillingError:
        flash(_("billing.failed"), "error")
    return _back()


@bp.post("/resume")
@login_required
def resume() -> Any:
    try:
        svc().billing.resume(_subject(), actor_id=g.user["id"])
        flash(_("billing.resumed"), "ok")
    except BillingError:
        flash(_("billing.failed"), "error")
    return _back()


@bp.post("/manage")
@login_required
def manage() -> Any:
    """The provider's own page for cards and invoices."""
    url = svc().billing.portal(_subject(), url_for("billing.page", _external=True))
    if not url:
        flash(_("billing.no_portal"), "info")
        return _back()
    return redirect(url, code=303)


@bp.post("/webhook")
@csrf_exempt
def webhook() -> Any:
    """The payment provider's events (Stripe). Signed by the provider, so no session or CSRF token."""
    hook = getattr(svc().billing, "webhook", None)
    if hook is None:
        abort(404)
    try:
        ok = hook(request.get_data(), request.headers.get("Stripe-Signature", ""))
    except BillingError:
        return "", 502  # the provider will retry
    return ("", 200) if ok else ("", 400)
