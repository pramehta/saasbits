"""The admin page (super admins only; for everyone else it does not exist): accounts, organizations, sign-up
invitations (invite-only mode), products (manifests and product roles), plans (with history and Restore, and who has
them) and the audit log."""

from __future__ import annotations

import json
from typing import Any

from flask import Blueprint, abort, current_app, flash, g, redirect, render_template, request, url_for

from .. import plans as rules
from .. import security
from ..oidc.clients import ClientError
from ..plans import CatalogError, Manifest
from ..roles import access_type
from ..web import _, audit, ip, is_super_admin, link, send_mail, super_admin_required, svc
from .auth import clean_email, valid_email
from .orgs import send_invite

bp = Blueprint("admin", __name__, url_prefix="/admin")
TABS = ("users", "orgs", "invites", "products", "plans", "clients", "log")


def _seats(value: str | None) -> int | None:
    """Seats from a form: blank for no cap, else 1 to 1,000,000."""
    if not (value or "").strip():
        return None
    try:
        return max(1, min(1_000_000, int(value)))  # type: ignore[arg-type]
    except ValueError:
        return None


def tabs() -> tuple[str, ...]:
    """The console's tabs; library mode has no Connected apps (no OpenID Connect provider)."""
    return TABS if svc().oidc else tuple(t for t in TABS if t != "clients")


@bp.get("")
@super_admin_required
def page() -> Any:
    store = svc().store
    tab = request.args.get("tab") if request.args.get("tab") in tabs() else "users"
    q = (request.args.get("q") or "").strip()[:80]
    users = store.users_find(q) if tab == "users" else []
    roles = store.org_roles_of(u["id"] for u in users)
    for u in users:
        u["super"] = is_super_admin(u)
        u["from_config"] = u["super"] and not u["is_super_admin"]
        u["access"] = access_type(u["super"], [{"role": r} for r in roles.get(u["id"], [])])
    return render_template(
        "admin.html",
        tabs=tabs(),
        tab=tab,
        q=q,
        users=users,
        total=store.users_count(),
        orgs=store.orgs(q) if tab == "orgs" else [],
        invites=store.invites_open(None) if tab == "invites" else [],
        log=store.audit_rows(300) if tab == "log" else [],
        invite_only=current_app.config["SAASBITS_INVITE_ONLY"],
        **(_products_tab() if tab == "products" else {}),
        **(_plans_tab() if tab == "plans" else {}),
        **(_clients_tab() if tab == "clients" else {}),
    )


def catalog_error(e: CatalogError) -> str:
    return _(f"catalog.err_{e.key}", **{k: str(v) for k, v in e.places.items()})


def labels(m: Manifest) -> dict[str, dict[str, str]]:
    """Feature, role and limit labels: the wording files (products.<product>.feature.<id> ...) win over the
    manifest's own labels, which win over the ids."""
    words, lang = svc().words, g.get("lang") or "en"

    def word(kind: str, ident: str, default: str | None) -> str:
        key = f"products.{m.id}.{kind}.{ident}"
        return words.get(lang, key) if words.has(key, lang) or words.has(key) else (default or ident)

    return {
        "feature": {f: word("feature", f, lb) for f, lb in m.features.items()},
        "role": {r: word("role", r, lb) for r, lb in m.roles.items()},
        "limit": {n: word("limit", n, lim.label) for n, lim in m.limits.items()},
    }


def _products_tab() -> dict[str, Any]:
    catalog = svc().catalog
    products = catalog.products()
    rows = []
    for r in catalog.product_rows():
        m = products.get(r["id"])
        if m:
            rows.append({"row": r, "m": m, "labels": labels(m)})
    return {
        "products": rows,
        "folder": str(catalog.folder) if catalog.folder else "",
        "folder_errors": {f: catalog_error(e) for f, e in catalog.folder_errors.items()},
        "grants": catalog.store.role_grants(),
        "all_orgs": catalog.store.orgs(),
    }


def _plans_tab() -> dict[str, Any]:
    catalog = svc().catalog
    store = catalog.store
    rows = store.plans()
    docs = {pid: r["doc"] for pid, r in rows.items()}
    counts: dict[str, int] = {}
    for a in store.assignments():
        counts[a["plan_id"]] = counts.get(a["plan_id"], 0) + 1
    pid = request.args.get("plan") or ""
    plan = docs.get(pid)
    if request.args.get("new"):
        plan = {"id": "", "name": "", "for": "person", "tier": None, "includes": None, "features": {}, "limits": {}}
    products = catalog.products()
    return {
        "plans": rows,
        "counts": counts,
        "plan": plan,
        "plan_json": json.dumps(plan, indent=2) if plan else "",
        "inherited": rules.inherited(plan, docs) if plan else None,
        "history": catalog.history(pid) if plan and pid else [],
        "holders": store.assignments(pid) if plan and pid else [],
        "catalog_products": [{"m": m, "labels": labels(m)} for m in products.values()],
        "tiers": catalog.tiers,
        "default_plan": catalog.default_plan,
        "price_input": price_input,
        "price_label": price_label,
        "all_orgs": store.orgs(),
    }


def _clients_tab(**extra: Any) -> dict[str, Any]:
    p = svc().oidc
    cid = request.values.get("client") or ""
    return {
        "clients": p.ostore.clients(),
        "client": p.ostore.client(cid) if cid else None,
        "client_products": svc().catalog.products(),
        "issuer": p.issuer(),
        "discovery": p.issuer() + "/.well-known/openid-configuration",
        **extra,
    }


def _clients_page(**extra: Any) -> str:
    """The Connected apps tab, answered directly (a new secret must not travel in a redirect or the session)."""
    return render_template(
        "admin.html",
        tabs=tabs(),
        tab="clients",
        invite_only=current_app.config["SAASBITS_INVITE_ONLY"],
        **_clients_tab(**extra),
    )


def client_error(e: ClientError) -> str:
    return _(f"oidc.err_{e.key}", **{k: str(v) for k, v in e.places.items()})


@bp.post("/clients")
@super_admin_required
def clients() -> Any:
    """Add, change, rotate the secret of, or remove an OpenID Connect client. A new secret is shown on the page this
    answers with, once (never put in a redirect or the session)."""
    p = svc().oidc
    if not p:
        abort(404)  # library mode: no OpenID Connect clients
    act = request.form.get("action")
    cid = request.form.get("id") or ""
    form = request.form.to_dict()
    form["public"] = request.form.get("public")
    try:
        if act == "add":
            client, secret = p.clients.add(form, g.user["id"], ip())
            flash(_("oidc.client_saved", client=client["name"]), "ok")
            return _clients_page(new_secret=secret, secret_for=client, client=None)
        if act == "change":
            p.clients.change(cid, form, g.user["id"], ip())
            flash(_("msg.saved"), "ok")
        elif act == "rotate":
            secret = p.clients.rotate_secret(cid, g.user["id"], ip())
            return _clients_page(new_secret=secret, secret_for=p.ostore.client(cid))
        elif act == "remove":
            p.clients.remove(cid, g.user["id"], ip())
            flash(_("msg.saved"), "ok")
            return redirect(url_for("admin.page", tab="clients"))
        else:
            abort(400)
    except ClientError as e:
        flash(client_error(e), "error")
        return _clients_page(draft=form), 400
    return redirect(url_for("admin.page", tab="clients", client=cid or None))


def _number(raw: str, product: str, name: str) -> float | int:
    try:
        v = float(raw)
    except ValueError:
        raise CatalogError("limit_number", product=product, name=name) from None
    return int(v) if v.is_integer() else v


def _minor_units(raw: str, currency: str, interval: str) -> int:
    """ "10", "9.99", "1,200" -> whole minor units (cents), for a currency with or without them."""
    from decimal import Decimal, InvalidOperation

    from .billing import ZERO_DECIMAL

    try:
        value = Decimal(raw.replace(",", ""))
    except InvalidOperation:
        raise CatalogError("plan_amount", interval=interval) from None
    minor = value if currency in ZERO_DECIMAL else value * 100
    if minor != minor.to_integral_value() or minor < 0:
        raise CatalogError("plan_amount", interval=interval)
    return int(minor)


def price_text(plan: dict[str, Any], interval: str) -> str:
    """A plan's price for one interval as people read it, or ""."""
    from .billing import money

    prices = plan.get("prices") or {}
    return money(prices[interval], prices["currency"]) if interval in prices else ""


def price_input(prices: dict[str, Any], interval: str) -> str:
    """The price for the editor's box: 1000 -> "10", 999 -> "9.99" (a currency without cents: as is)."""
    from .billing import ZERO_DECIMAL

    if interval not in prices:
        return ""
    amount = prices[interval]
    if prices.get("currency") in ZERO_DECIMAL:
        return str(amount)
    return str(amount // 100) if amount % 100 == 0 else f"{amount / 100:.2f}"


def price_label(plan: dict[str, Any]) -> str:
    """ "$10 a month · $100 a year" for the plans table, or ""."""
    return " · ".join(
        _(f"billing.price_{iv}", price=price_text(plan, iv)) for iv in rules.INTERVALS if price_text(plan, iv)
    )


def plan_from_form(form: Any) -> dict[str, Any]:
    """The plan the form describes (checked afterwards by the catalog, like any other)."""
    seats = (form.get("seats") or "").strip()
    doc: dict[str, Any] = {
        "id": (form.get("id") or "").strip(),
        "name": (form.get("name") or "").strip(),
        "for": form.get("for"),
        "tier": form.get("tier") or None,
        "includes": form.get("includes") or None,
        "features": {},
        "limits": {},
    }
    if seats:
        if not seats.isdigit():
            raise CatalogError("plan_seats")
        doc["seats"] = int(seats)
    currency = (form.get("currency") or "").strip().lower()
    prices: dict[str, Any] = {}
    for iv in rules.INTERVALS:
        raw = (form.get(f"price_{iv}") or "").strip()
        if raw:
            prices[iv] = _minor_units(raw, currency, iv)
    if prices:
        doc["prices"] = {"currency": currency, **prices}
    trial = (form.get("trial_days") or "").strip()
    if trial:
        if not trial.isdigit():
            raise CatalogError("plan_trial")
        doc["trial_days"] = int(trial)
    if form.get("public"):
        doc["public"] = True
    for p, m in svc().catalog.products().items():
        fs = [f for f in m.features if form.get(f"f:{p}:{f}")]
        if fs:
            doc["features"][p] = fs
        mine: dict[str, Any] = {}
        for n, lim in m.limits.items():
            key = f"l:{p}:{n}"
            if lim.kind == "number":
                raw = (form.get(key) or "").strip()
                if raw:
                    mine[n] = _number(raw, p, n)
            elif lim.values is not None:
                if form.getlist(key):
                    mine[n] = form.getlist(key)
            else:
                items = [x.strip() for x in (form.get(key) or "").split(",") if x.strip()]
                if items:
                    mine[n] = items
        if mine:
            doc["limits"][p] = mine
    return doc


def _subject(form: Any) -> dict[str, str] | None:
    """{"user_id": ...} from an email, or {"org_id": ...}; None when neither names someone (with the reason
    flashed). Only an account whose address is confirmed is found by email: whoever signed up with an address they
    do not own must not receive what was meant for its owner."""
    store = svc().store
    if form.get("org_id"):
        org = store.org(form.get("org_id"))
        if not org:
            flash(_("admin.no_such_subject"), "error")
        return {"org_id": org["id"]} if org else None
    u = store.user_by_email(clean_email(form.get("email")))
    if not u:
        flash(_("admin.no_such_subject"), "error")
        return None
    if not u["email_verified_at"]:
        flash(_("admin.subject_unverified"), "error")
        return None
    return {"user_id": u["id"]}


@bp.post("/products")
@super_admin_required
def products() -> Any:
    catalog = svc().catalog
    act = request.form.get("action")
    try:
        if act == "register":
            m = catalog.register(request.form.get("manifest") or "", g.user["id"], ip())
            flash(_("admin.product_saved", product=m.name), "ok")
        elif act == "remove":
            catalog.remove_product(request.form.get("id") or "", g.user["id"], ip())
            flash(_("msg.saved"), "ok")
        elif act == "reload":
            catalog.sync_folder(force=True)
            flash(_("admin.products_reloaded"), "ok")
        elif act == "grant":
            who = _subject(request.form)
            product, _sep, role = (request.form.get("role") or "").partition(":")
            if who:
                catalog.grant(product, role, actor_id=g.user["id"], ip=ip(), **who)
                flash(_("msg.saved"), "ok")
        elif act == "revoke":
            catalog.revoke(request.form.get("id", type=int) or 0, g.user["id"], ip())
            flash(_("msg.saved"), "ok")
        else:
            abort(400)
    except CatalogError as e:
        flash(catalog_error(e), "error")
    return redirect(url_for("admin.page", tab="products"))


@bp.post("/plans")
@super_admin_required
def plans() -> Any:
    catalog = svc().catalog
    act = request.form.get("action")
    pid = request.form.get("id") or ""
    try:
        if act == "save":
            pid = catalog.save_plan(plan_from_form(request.form), g.user["id"], ip())["id"]
        elif act == "save_json":
            pid = catalog.save_plan(request.form.get("doc") or "", g.user["id"], ip())["id"]
        elif act == "restore":
            catalog.restore_plan(pid, request.form.get("version", type=int) or 0, g.user["id"], ip())
        elif act == "delete":
            catalog.delete_plan(pid, g.user["id"], ip())
            flash(_("msg.saved"), "ok")
            return redirect(url_for("admin.page", tab="plans"))
        else:
            abort(400)
        flash(_("msg.saved"), "ok")
    except CatalogError as e:
        flash(catalog_error(e), "error")
        if act in ("save", "save_json") and pid not in catalog.plan_docs():
            return redirect(url_for("admin.page", tab="plans", new=1))
    return redirect(url_for("admin.page", tab="plans", plan=pid or None))


@bp.post("/assign")
@super_admin_required
def assign() -> Any:
    """Give a user (personal plan) or an organization a plan, or take it away."""
    who = _subject(request.form)
    plan = request.form.get("plan") or None
    if who:
        try:
            svc().catalog.assign(plan, actor_id=g.user["id"], ip=ip(), **who)
            flash(_("msg.saved"), "ok")
        except CatalogError as e:
            flash(catalog_error(e), "error")
    back = request.form.get("back") or ""
    return redirect(url_for("admin.page", tab="plans", plan=back or None))


@bp.post("/user/<user_id>")
@super_admin_required
def user(user_id: str) -> Any:
    store = svc().store
    u = store.user(user_id) or abort(404)
    act = request.form.get("action")
    me = user_id == g.user["id"]
    if act in ("disable", "enable") and not me:
        store.user_update(user_id, status="disabled" if act == "disable" else "active")
        store.end_sessions(user_id)
        audit(f"account_{act}d", actor_id=g.user["id"], user_id=user_id)
    elif act in ("super", "unsuper") and not me and u["kind"] != "child":
        store.user_update(user_id, is_super_admin=act == "super")
        audit("super_admin_" + ("given" if act == "super" else "taken"), actor_id=g.user["id"], user_id=user_id)
    elif act == "reset" and u["status"] == "active" and u["email"]:  # a child has no email: their parent resets
        raw, h = security.new_token()
        store.token_add(user_id, "reset", h, security.RESET_MINUTES)
        send_mail(u["email"], "reset", link=link("auth.reset", token=raw), minutes=security.RESET_MINUTES)
        audit("reset_sent_by_admin", actor_id=g.user["id"], user_id=user_id)
    else:
        abort(400)
    flash(_("msg.saved"), "ok")
    return redirect(url_for("admin.page", tab="users", q=request.form.get("q") or ""))


@bp.post("/org")
@super_admin_required
def org() -> Any:
    """Create an organization for an owner (by email), or change one: name, seats, suspended."""
    store = svc().store
    oid = request.form.get("id") or None
    name = (request.form.get("name") or "").strip()[:120]
    seats = _seats(request.form.get("seats"))
    if not name:
        flash(_("msg.org_needs_name"), "error")
    elif oid:
        store.org(oid) or abort(404)
        status = "suspended" if request.form.get("suspended") else "active"
        store.org_update(oid, name=name, seats=seats, status=status)
        audit("org_changed", actor_id=g.user["id"], org_id=oid, detail=f"{status}, seats {seats or '-'}")
        flash(_("msg.saved"), "ok")
    else:
        owner = clean_email(request.form.get("owner"))
        if not valid_email(owner):
            flash(_("msg.email_invalid"), "error")
        else:
            oid = store.org_create(name, seats, g.user["id"])
            audit("org_created", actor_id=g.user["id"], org_id=oid, detail=f"seats {seats or '-'}")
            have = store.user_by_email(owner)
            if have and have["email_verified_at"]:  # a confirmed account: the owner from the start, and told so
                store.org_join(oid, have["id"], "owner")
                send_mail(owner, "org_owner", org=name, link=link("orgs.console", org_id=oid))
            else:  # no account, or one whose address is not confirmed: an invitation to that inbox
                send_invite(store.org(oid), owner, "owner", None)  # type: ignore[arg-type]
            flash(_("msg.org_created", org=name), "ok")
    return redirect(url_for("admin.page", tab="orgs"))


@bp.post("/invites")
@super_admin_required
def invites() -> Any:
    """An invitation to sign up (invite-only mode), bound to one email address and sent to it."""
    store = svc().store
    action = request.form.get("action") or "send"
    if action == "revoke":
        inv_id = request.form.get("id", type=int)
        if inv_id and any(i["id"] == inv_id for i in store.invites_open(None)):
            store.invite_close(inv_id, accepted=False)
            audit("invite_revoked", actor_id=g.user["id"])
        flash(_("msg.invite_revoked"), "ok")
        return redirect(url_for("admin.page", tab="invites"))
    email = clean_email(request.form.get("email"))
    if not valid_email(email):
        flash(_("msg.email_invalid"), "error")
        return redirect(url_for("admin.page", tab="invites"))
    raw, h = security.new_token()
    store.invite_add(None, email, "member", None, h, g.user["id"], security.INVITE_DAYS)
    send_mail(email, "site_invite", link=link("auth.join", token=raw), days=security.INVITE_DAYS)
    audit("site_invite_sent", actor_id=g.user["id"], detail=email)
    flash(_("msg.invited", count=1), "ok")
    return redirect(url_for("admin.page", tab="invites"))


@bp.post("/view-as")
@super_admin_required
def view_as() -> Any:
    """Start or stop seeing a product as another role (`as`) or member (`user`); see viewas.py. Audited."""
    from flask import session

    from .. import viewas
    from ..security import safe_next

    store, catalog = svc().store, svc().catalog
    back = safe_next(request.form.get("next")) or url_for("admin.page")
    if request.form.get("stop"):
        if session.pop("act", None) or session.pop("act_user", None):
            audit("view_as_stop", actor_id=g.user["id"], ip=ip())
        session.pop("act_user", None)
        return redirect(back)
    target = request.form.get("user")
    if target:
        if not viewas.target_ok(store, g.user, target, current_app.config["SAASBITS_SUPER_ADMIN_EMAILS"]):
            abort(400)
        session.pop("act", None)
        session["act_user"] = target
        audit("view_as_person", actor_id=g.user["id"], user_id=target, ip=ip())
        return redirect(back)
    key = request.form.get("as") or ""
    if not viewas.valid_role(catalog, key):
        abort(400)
    session.pop("act_user", None)
    session["act"] = key
    audit("view_as", actor_id=g.user["id"], detail=key, ip=ip())
    return redirect(back)


PRODUCT_VIEWS = ("plans", "roles", "features", "payments", "members", "install")
WEBHOOK_EVENTS = ("checkout.session.completed", "customer.subscription.updated", "customer.subscription.deleted")


def _covers(plan_id: str, product_id: str, docs: dict[str, Any]) -> bool:
    eff = rules.resolve(plan_id, docs)
    return product_id in eff["features"] or product_id in eff["limits"]


@bp.get("/product/<product_id>")
@super_admin_required
def product(product_id: str) -> Any:
    """One product's console: its plans and prices, roles, features and limits, payments, members with View as,
    and how to install it."""
    from .. import __version__, viewas

    catalog, store = svc().catalog, svc().store
    m = catalog.product(product_id)
    if not m:
        abort(404)
    view = request.args.get("view") if request.args.get("view") in PRODUCT_VIEWS else "plans"
    docs = catalog.plan_docs()
    plans = [p for pid, p in docs.items() if _covers(pid, m.id, docs) or pid == catalog.default_plan]
    resolved = {p["id"]: rules.resolve(p["id"], docs) for p in plans}
    rank = {t: i for i, t in enumerate(catalog.tiers)}
    plans.sort(  # people's plans first, then organizations'; lowest tier and price first
        key=lambda p: (
            p["for"] != "person",
            rank.get(resolved[p["id"]]["tier"], -1),
            min((p.get("prices") or {}).get(iv, 0) for iv in rules.INTERVALS),
        )
    )
    library = svc().oidc is None  # View as works where saasbits makes the product's claims: library mode
    q = (request.args.get("q") or "").strip()[:80]
    members = []
    if view == "members":
        for u in store.users_find(q, limit=50):
            plan_id, _tier = catalog.personal_plan(u)
            members.append(
                {
                    "u": u,
                    "plan": docs.get(plan_id or "", {}).get("name", ""),
                    "super": is_super_admin(u),
                    "can_view": library
                    and u["id"] != g.user["id"]
                    and not is_super_admin(u)
                    and u["status"] == "active",
                }
            )
    billing = svc().billing
    return render_template(
        "admin_product.html",
        m=m,
        labels=labels(m),
        view=view,
        views=PRODUCT_VIEWS,
        plans=plans,
        resolved=resolved,
        price_label=price_label,
        default_plan=catalog.default_plan,
        tiers=catalog.tiers,
        grants=store.role_grants(m.id),
        library=library,
        view_as_options=viewas.options(catalog, m.id) if library else [],
        members=members,
        q=q,
        billing_name=getattr(billing, "name", ""),
        webhook_url=url_for("billing.webhook", _external=True),
        currencies=sorted({(p.get("prices") or {}).get("currency") for p in plans} - {None}),
        version=__version__,
        webhook_events=WEBHOOK_EVENTS,
        install_requirements=(
            f"saasbits @ git+https://github.com/pramehta/saasbits.git@v{__version__}\n"
            f"saasbits-flask @ git+https://github.com/pramehta/saasbits.git@v{__version__}#subdirectory=clients/flask"
        ),
        install_code=(
            "from saasbits.embed import SaasbitsEmbedded\n"
            "from saasbits_flask import has, role, limit, current_user, viewing_as\n\n"
            f'app.config["SAASBITS_PRODUCT"] = "{m.id}"\n'
            "SaasbitsEmbedded(app)\n\n"
            "# in the layout, under the header:  {{ saasbits_view_as() }}"
        ),
    )


@bp.get("/product/<product_id>/file")
@super_admin_required
def product_file(product_id: str) -> Any:
    """saasbits.product.json for this product, as it is now (to commit in the product's repository)."""
    try:
        doc = svc().catalog.product_file(product_id)
    except CatalogError:
        abort(404)
    body = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    return current_app.response_class(
        body,
        mimetype="application/json",
        headers={"Content-Disposition": 'attachment; filename="saasbits.product.json"'},
    )
