"""The member's own account: profile, email check, password, sessions, organizations, export and delete."""

from __future__ import annotations

import json
from typing import Any

from flask import Blueprint, abort, current_app, flash, g, redirect, render_template, request, session, url_for

from .. import security
from ..db import utcnow
from ..web import (
    _,
    audit,
    check_new_password,
    limiter,
    login_required,
    send_mail,
    start_session,
    svc,
)
from .auth import send_verify

bp = Blueprint("account", __name__, url_prefix="/account")


def _back(anchor: str = "") -> Any:
    return redirect(url_for("account.page") + (f"#{anchor}" if anchor else ""))


@bp.get("")
@login_required
def page() -> Any:
    store = svc().store
    return render_template(
        "account.html",
        orgs=store.orgs_of(g.user["id"]),
        family=store.families.membership(g.user["id"]),
        min_pw=security.MIN_PASSWORD,
        has_password=bool(g.user["password_hash"]),
        can_create_org=current_app.config["SAASBITS_ALLOW_ORG_CREATE"],
        delete_word=_("account.delete_word"),
    )


@bp.post("/profile")
@login_required
def profile() -> Any:
    svc().store.user_update(g.user["id"], name=(request.form.get("name") or "").strip()[:80])
    audit("profile_changed", actor_id=g.user["id"], user_id=g.user["id"])
    flash(_("msg.saved"), "ok")
    return _back("profile")


@bp.post("/verify")
@login_required
def verify() -> Any:
    if not g.user["email_verified_at"]:
        if limiter("verify_user").blocked(g.user["id"]):
            flash(_("msg.too_many_attempts"), "error")
        else:
            limiter("verify_user").add(g.user["id"])
            send_verify(g.user, request.form.get("next"))  # from a product's sign-in: back there after confirming
            flash(_("msg.verify_sent", email=g.user["email"]), "ok")
    return _back("profile")


@bp.post("/password")
@login_required
def password() -> Any:
    """A new password. An account made with Google has none yet: it sets one without a current password."""
    store, user = svc().store, g.user
    if user["password_hash"]:
        ok, _again = security.verify_password(user["password_hash"], request.form.get("current") or "")
        if not ok:
            flash(_("msg.current_password_wrong"), "error")
            return _back("security")
    pw = request.form.get("password") or ""
    err = check_new_password(pw, request.form.get("again") or "", user["email"])
    if err:
        flash(err, "error")
        return _back("security")
    store.user_update(user["id"], password_hash=security.hash_password(pw), password_changed_at=utcnow())
    store.end_sessions(user["id"])  # every other browser is signed out; this one carries on
    start_session(store.user(user["id"]))  # type: ignore[arg-type]
    audit("password_changed", actor_id=user["id"], user_id=user["id"])
    send_mail(user["email"], "password_changed")
    flash(_("msg.password_changed"), "ok")
    return _back("security")


@bp.post("/sessions")
@login_required
def sessions() -> Any:
    store = svc().store
    store.end_sessions(g.user["id"])
    start_session(store.user(g.user["id"]))  # type: ignore[arg-type]
    audit("sessions_ended", actor_id=g.user["id"], user_id=g.user["id"])
    flash(_("msg.signed_out_elsewhere"), "ok")
    return _back("security")


@bp.post("/leave/<org_id>")
@login_required
def leave(org_id: str) -> Any:
    store = svc().store
    m = store.org_member(org_id, g.user["id"]) or abort(404)
    if m["role"] == "owner" and store.org_owner_count(org_id) < 2:
        flash(_("msg.last_owner"), "error")
    else:
        store.org_leave(org_id, g.user["id"])
        audit("member_left", actor_id=g.user["id"], user_id=g.user["id"], org_id=org_id)
        flash(_("msg.left_org"), "ok")
    return _back("organizations")


@bp.get("/export")
@login_required
def export() -> Any:
    """Download my data: everything kept about the member, as one JSON file."""
    doc = svc().store.user_export(g.user["id"]) or abort(404)
    audit("data_exported", actor_id=g.user["id"], user_id=g.user["id"])
    body = json.dumps({"exported_at": utcnow().isoformat(), "data": doc}, indent=1, default=str)
    resp = current_app.response_class(body, mimetype="application/json")
    resp.headers["Content-Disposition"] = 'attachment; filename="my-account-data.json"'
    return resp


@bp.post("/delete")
@login_required
def delete() -> Any:
    """Delete my account: the password again (when it has one) and the word typed, because it cannot be undone."""
    store, user = svc().store, g.user
    if user["password_hash"]:
        ok, _again = security.verify_password(user["password_hash"], request.form.get("current") or "")
        if not ok:
            flash(_("msg.current_password_wrong"), "error")
            return _back("delete")
    if (request.form.get("confirm") or "").strip().upper() != _("account.delete_word").upper():
        flash(_("msg.delete_confirm", word=_("account.delete_word")), "error")
        return _back("delete")
    blocked = store.user_delete_blocked(user["id"])
    if blocked:
        flash(_("msg.delete_owner", orgs=", ".join(blocked)), "error")
        return _back("delete")
    family = store.families.delete_blocked(user["id"])
    if family:
        flash(_("families.delete_last_parent", family=family), "error")
        return _back("delete")
    store.user_delete(user["id"])  # no mail afterwards: nothing of theirs may stay
    audit("account_deleted", ip=None)
    session.clear()
    flash(_("msg.account_deleted"), "ok")
    return redirect(url_for("auth.login"))
