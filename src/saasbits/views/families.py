"""Families: a parent's page (parents, co-parent invitations, children, their logins, the apps they may use, their
data), the page an invited co-parent opens, and a child's own small page.

Who may do what. A family is made by an adult whose email is confirmed and who states that they are the parent or
legal guardian and 18 or older (recorded with the time and address). Every parent of a family has the same rights:
invite another adult as a co-parent, remove a co-parent, add, change, pause and remove children, give them a login
and take it away, approve third-party apps for them, download their data. A family keeps at least one parent while
it has children. A child never reaches these pages (web.CHILD_ENDPOINTS); an adult who is not a parent of the family
gets 404 for its children.

Every change to a child's login, a pause, a removal of their approval for an app, and the removal of the child end
the child's sessions (the session epoch), which tells the products through back-channel logout. A change the family
claim shows (a child added, removed, renamed, paused or resumed, their login changed) also sends the first-party
products where a parent is signed in a family-changed notice (no one is signed out), so they read it again at once.
Every parent action is written to the audit log, with the parent as the actor and the child as the account it was about.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from flask import Blueprint, abort, current_app, flash, g, redirect, render_template, request, session, url_for

from .. import security
from ..db import utcnow
from ..web import _, audit, ip, limiter, link, login_required, send_mail, svc
from .auth import clean_email, valid_email

bp = Blueprint("families", __name__)
CHILD_ACTIONS = (
    "profile",
    "login",
    "password",
    "login_off",
    "login_on",
    "login_remove",
    "pause",
    "resume",
    "approve",
    "unapprove",
    "remove",
)


@bp.before_request
def _families_on() -> None:
    if not current_app.config["SAASBITS_FAMILIES"]:
        abort(404)


def fam() -> Any:
    return svc().store.families


def age_groups() -> list[str]:
    return list(current_app.config["SAASBITS_CHILD_AGE_GROUPS"])


def age_label(group: str | None) -> str:
    key = f"families.age_{group}"
    return _(key) if group and svc().words.has(key) else (group or "")


def child_min_password() -> int:
    return max(security.CHILD_MIN_PASSWORD_FLOOR, int(current_app.config["SAASBITS_CHILD_MIN_PASSWORD"]))


def my_family() -> dict[str, Any]:
    """This parent's membership (with family_id and family_name); 404 for anyone who is not a parent."""
    m = fam().membership(g.user["id"])
    if not m or m["role"] != "parent":
        abort(404)
    return m


def my_child(child_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """(this parent's membership, one of their children), or 404."""
    m = my_family()
    child = fam().member(m["family_id"], child_id, role="child") or abort(404)
    return m, child


def third_party_clients() -> list[dict[str, Any]] | None:
    """The third-party apps a parent may approve for a child; None in library mode (no other apps sign in here)."""
    if not svc().oidc:
        return None
    return [c for c in svc().oidc.ostore.clients() if not c["first_party"]]


def embedded_return(raw: str | None) -> str | None:
    """Library mode: `return_to` is a page of the app saasbits runs inside (the same site): a path outside the
    accounts pages, or a full address on the app's own origin (SAASBITS_BASE_URL). None for anything else."""
    from urllib.parse import urlsplit

    if not raw or not current_app.config.get("SAASBITS_EMBEDDED"):
        return None
    base = urlsplit(current_app.config["SAASBITS_BASE_URL"])
    p = urlsplit(raw)
    if p.scheme or p.netloc:
        if (p.scheme, p.netloc) != (base.scheme, base.netloc):
            return None
        raw = p.path + (f"?{p.query}" if p.query else "")
    path = security.safe_next(raw)
    prefix = request.script_root
    if not path or (prefix and (path == prefix or path.startswith(prefix + "/") or path.startswith(prefix + "?"))):
        return None
    return path


RETURN_TO = "family_return_to"  # in the session: the app page the family page offers a way back to


def remember_return_to() -> None:
    """`?return_to=` on /family and /family/me: an address of a first-party app (its origin exactly that of one of
    the app's registered redirect, post-logout or initiate-login URIs) that the page links back to ("Back to <app>").
    Kept in the session so the link stays through the page's own forms; anything else is dropped."""
    if "return_to" not in request.args:
        return
    raw = request.args.get("return_to") or ""
    if embedded_return(raw):
        session[RETURN_TO] = embedded_return(raw)
    elif svc().oidc and svc().oidc.clients.return_client(raw):
        session[RETURN_TO] = raw
    else:
        session.pop(RETURN_TO, None)


def back_to() -> dict[str, str] | None:
    """{"url", "name"} for the "Back to <app>" link, checked again on every page (the app may have been removed)."""
    raw = session.get(RETURN_TO)
    if embedded_return(raw):
        cfg = current_app.config
        return {"url": raw, "name": cfg.get("SAASBITS_APP_NAME") or cfg["SAASBITS_BRAND_NAME"]}
    client = svc().oidc.clients.return_client(raw) if raw and svc().oidc else None
    return {"url": raw, "name": client["name"]} if client else None


def _back(anchor: str = "") -> Any:
    return redirect(url_for("families.page") + (f"#{anchor}" if anchor else ""))


def family_changed(family_id: str, reason: str) -> None:
    """Tells the first-party products where the family's parents are signed in that the family changed (a
    back-channel family-changed notice: nobody is signed out), so they read it again at once. In library mode the
    app saasbits runs inside hears of it in-process (Services.family_listeners)."""
    if svc().oidc:
        svc().oidc.family_changed(family_id, reason)
    for listener in svc().family_listeners:
        try:
            listener(family_id, reason)
        except Exception:  # a listener must never stop the change that called it
            current_app.logger.exception("family listener failed")


# What the family claim shows of a child (name, age group, login, paused) changed: the parents' products hear of it.
FAMILY_VISIBLE = {"profile", "login", "password", "login_off", "login_on", "login_remove", "pause", "resume"}


def _say(err: security.PasswordError, minimum: int) -> str:
    return {
        "short": _("msg.password_short", n=minimum),
        "long": _("msg.password_long", n=security.MAX_PASSWORD),
        "common": _("families.password_common"),
        "again": _("msg.password_again"),
    }[err.key]


# ---------------------------------------------------------------------- the parent's page
@bp.get("/family")
@login_required
def page() -> Any:
    remember_return_to()
    m = fam().membership(g.user["id"])
    if not m:
        return render_template("family_new.html", verified=bool(g.user["email_verified_at"]), back_to=back_to())
    if m["role"] != "parent":
        abort(404)
    children = fam().children(m["family_id"])
    for ch in children:
        ch["approvals"] = fam().approvals(ch["id"])
        ch["age_label"] = age_label(ch["age_group"])
    return render_template(
        "family.html",
        family=fam().family(m["family_id"]),
        parents=fam().parents(m["family_id"]),
        children=children,
        invites=fam().invites_open(m["family_id"]),
        age_groups=[(a, age_label(a)) for a in age_groups()],
        apps=third_party_clients(),
        min_child_pw=child_min_password(),
        this_year=datetime.now(UTC).year,
        delete_word=_("account.delete_word"),
        back_to=back_to(),
    )


@bp.post("/family/create")
@login_required
def create() -> Any:
    if fam().membership(g.user["id"]):
        flash(_("families.already_in_family"), "error")
        return _back()
    if not g.user["email_verified_at"]:
        flash(_("families.verify_first"), "error")
        return _back()
    if request.form.get("attest") != "1":
        flash(_("families.attest_needed"), "error")
        return _back()
    name = (request.form.get("name") or "").strip()[:80]
    if not name:
        flash(_("families.name_needed"), "error")
        return _back()
    fid = fam().create(name, g.user["id"], ip())
    audit("family_created", actor_id=g.user["id"], user_id=g.user["id"], detail=f"{fid} guardian attested")
    flash(_("families.created", family=name), "ok")
    return _back()


@bp.post("/family/rename")
@login_required
def rename() -> Any:
    m = my_family()
    name = (request.form.get("name") or "").strip()[:80]
    if not name:
        flash(_("families.name_needed"), "error")
    else:
        fam().rename(m["family_id"], name)
        audit("family_renamed", actor_id=g.user["id"], detail=m["family_id"])
        flash(_("msg.saved"), "ok")
    return _back("settings")


# ---------------------------------------------------------------------- co-parents
@bp.post("/family/invite")
@login_required
def invite() -> Any:
    m = my_family()
    email = clean_email(request.form.get("email"))
    if not valid_email(email):
        flash(_("msg.email_invalid"), "error")
        return _back("parents")
    if any((p["email"] or "").lower() == email for p in fam().parents(m["family_id"])):
        flash(_("families.already_parent"), "error")
        return _back("parents")
    if not g.user["email_verified_at"]:
        flash(_("msg.verify_first"), "error")
        return _back("parents")
    if limiter("family_invite").blocked(g.user["id"]) or limiter("invite_day").blocked(g.user["id"]):
        flash(_("msg.too_many_attempts"), "error")
        return _back("parents")
    raw, h = security.new_token()
    fam().invite_add(m["family_id"], email, h, g.user["id"], security.INVITE_DAYS)
    limiter("family_invite").add(g.user["id"])
    limiter("invite_day").add(g.user["id"])
    send_mail(  # the subject carries only the product's name; typed names are quoted as plain words
        email,
        "family_invite",
        family=security.plain_text(m["family_name"]),
        by=security.plain_text(g.user["name"]) or g.user["email"],
        link=link("families.join", token=raw),
        days=security.INVITE_DAYS,
    )
    audit("family_invited", actor_id=g.user["id"], detail=m["family_id"])
    flash(_("families.invited", email=email), "ok")
    return _back("parents")


@bp.post("/family/invite/<int:invite_id>/cancel")
@login_required
def invite_cancel(invite_id: int) -> Any:
    m = my_family()
    if not any(i["id"] == invite_id for i in fam().invites_open(m["family_id"])):
        abort(404)
    fam().invite_close(invite_id, accepted=False)
    audit("family_invite_cancelled", actor_id=g.user["id"], detail=m["family_id"])
    flash(_("families.invite_cancelled"), "ok")
    return _back("parents")


@bp.route("/family/join/<token>", methods=["GET", "POST"])
def join(token: str) -> Any:
    """The co-parent invitation's page. Only the adult signed in with the invited address can accept, after the same
    guardian statement as the family's founder; an account already in a family cannot join another."""
    inv = fam().invite_by_token(security.digest(token))
    family = fam().family(inv["family_id"]) if inv else None
    if not inv or not family:
        return render_template("family_join.html", bad=True), 410
    user = g.user
    mine = bool(user) and security.same((user["email"] or "").lower(), inv["email"].lower())
    taken = bool(user) and fam().membership(user["id"]) is not None
    if request.method == "POST":
        if not mine or taken:
            abort(403)
        if request.form.get("attest") != "1":
            flash(_("families.attest_needed"), "error")
            return redirect(url_for("families.join", token=token))
        if not fam().invite_close(inv["id"], accepted=True):
            return render_template("family_join.html", bad=True), 410
        if not fam().add_parent(family["id"], user["id"], ip(), inv["invited_by"]):
            abort(403)
        if not user["email_verified_at"]:  # the invitation reached their inbox: the address is theirs
            svc().store.user_update(user["id"], email_verified_at=utcnow())
        audit("family_joined", actor_id=user["id"], user_id=user["id"], detail=f"{family['id']} guardian attested")
        flash(_("families.joined", family=family["name"]), "ok")
        return _back()
    return render_template("family_join.html", bad=False, family=family, inv=inv, mine=mine, taken=taken, token=token)


@bp.post("/family/parent/<user_id>/remove")
@login_required
def parent_remove(user_id: str) -> Any:
    m = my_family()
    if user_id == g.user["id"]:
        abort(400)  # leaving is its own action
    fam().member(m["family_id"], user_id, role="parent") or abort(404)
    fam().leave(user_id)
    audit("family_parent_removed", actor_id=g.user["id"], user_id=user_id, detail=m["family_id"])
    flash(_("families.parent_removed"), "ok")
    return _back("parents")


@bp.post("/family/leave")
@login_required
def leave() -> Any:
    m = my_family()
    if len(fam().parents(m["family_id"])) == 1 and fam().children(m["family_id"]):
        flash(_("families.last_parent"), "error")
        return _back("parents")
    fam().leave(g.user["id"])
    audit("family_left", actor_id=g.user["id"], user_id=g.user["id"], detail=m["family_id"])
    flash(_("families.left"), "ok")
    return redirect(url_for("account.page"))


# ---------------------------------------------------------------------- children
def _child_fields(form: Any) -> tuple[dict[str, Any] | None, str | None]:
    """({name, age_group, birth_year}, None) from a form, or (None, the words that say what is wrong)."""
    name = " ".join((form.get("name") or "").split())[:40]
    if not name or "@" in name:
        return None, _("families.child_name_needed")
    group = form.get("age_group") or ""
    if group not in age_groups():
        return None, _("families.age_group_needed")
    year_raw = (form.get("birth_year") or "").strip()
    year = None
    if year_raw:
        this_year = datetime.now(UTC).year
        if not year_raw.isdigit() or not this_year - 18 <= int(year_raw) <= this_year:
            return None, _("families.birth_year_bad", low=this_year - 18, high=this_year)
        year = int(year_raw)
    return {"name": name, "age_group": group, "birth_year": year}, None


@bp.post("/family/child")
@login_required
def child_add() -> Any:
    m = my_family()
    fields, err = _child_fields(request.form)
    if err or not fields:
        flash(err or "", "error")
        return _back("children")
    cid = fam().add_child(m["family_id"], fields["name"], fields["age_group"], fields["birth_year"], g.user["id"])
    audit("child_added", actor_id=g.user["id"], user_id=cid, detail=m["family_id"])
    family_changed(m["family_id"], "child_added")
    flash(_("families.child_added", name=fields["name"]), "ok")
    return _back(f"child-{cid}")


@bp.post("/family/child/<child_id>")
@login_required
def child_action(child_id: str) -> Any:
    m, child = my_child(child_id)
    act = request.form.get("action")
    if act not in CHILD_ACTIONS:
        abort(404)
    store, actor, anchor = svc().store, g.user["id"], f"child-{child_id}"

    def done(event: str, words: str, detail: str = "", end: bool = False) -> Any:
        if end:
            store.end_sessions(child_id)  # their sessions end; the products hear of it (back-channel logout)
        if act in FAMILY_VISIBLE:
            family_changed(m["family_id"], event)
        audit(event, actor_id=actor, user_id=child_id, detail=(m["family_id"] + (f" {detail}" if detail else "")))
        flash(words, "ok")
        return _back(anchor)

    def refuse(words: str) -> Any:
        flash(words, "error")
        return _back(anchor)

    if act == "profile":
        fields, err = _child_fields(request.form)
        if err or not fields:
            return refuse(err or "")
        fam().child_update(child_id, fields["name"], age_group=fields["age_group"], birth_year=fields["birth_year"])
        return done("child_changed", _("msg.saved"))
    if act in ("login", "password"):
        username = child["username"] if act == "password" else security.clean_username(request.form.get("username"))
        if act == "password" and not username:
            abort(400)
        if not security.valid_username(username or ""):
            return refuse(_("families.username_rule"))
        pw, minimum = request.form.get("password") or "", child_min_password()
        try:
            if not security.same(pw, request.form.get("again") or ""):
                raise security.PasswordError("again")
            security.check_child_password(pw, username or "", minimum)
        except security.PasswordError as e:
            return refuse(_say(e, minimum))
        if act == "password":
            fam().set_password(child_id, security.hash_password(pw))
            return done("child_password_reset", _("families.password_reset", name=child["name"]), end=True)
        other = fam().user_by_username(username)
        if (other and other["id"] != child_id) or not fam().set_login(child_id, username, security.hash_password(pw)):
            return refuse(_("families.username_taken"))
        return done("child_login_set", _("families.login_set", name=child["name"], username=username), end=True)
    if act == "login_off":
        fam().login_switch(child_id, False)
        return done("child_login_off", _("families.login_off_done", name=child["name"]), end=True)
    if act == "login_on":
        if not child["username"]:
            abort(400)
        fam().login_switch(child_id, True)
        return done("child_login_on", _("families.login_on_done", name=child["name"]))
    if act == "login_remove":
        fam().remove_login(child_id)
        return done("child_login_removed", _("families.login_removed", name=child["name"]), end=True)
    if act == "pause":
        store.user_update(child_id, status="disabled")
        return done("child_paused", _("families.paused", name=child["name"]), end=True)
    if act == "resume":
        store.user_update(child_id, status="active")
        return done("child_resumed", _("families.resumed", name=child["name"]))
    if act in ("approve", "unapprove"):
        client_id = request.form.get("client_id") or ""
        if not any(c["id"] == client_id for c in third_party_clients() or []):
            abort(404)
        if act == "approve":
            fam().approve(child_id, client_id, actor)
            return done("child_app_approved", _("families.app_approved"), detail=client_id)
        fam().unapprove(child_id, client_id)
        return done("child_app_unapproved", _("families.app_unapproved"), detail=client_id, end=True)
    # remove: the child's account and everything of theirs; the products are told (back-channel logout)
    if (request.form.get("confirm") or "").strip().upper() != _("account.delete_word").upper():
        return refuse(_("msg.delete_confirm", word=_("account.delete_word")))
    audit("child_removing", actor_id=actor, user_id=child_id, detail=m["family_id"])
    store.user_delete(child_id)
    audit("child_removed", actor_id=actor, detail=m["family_id"])
    family_changed(m["family_id"], "child_removed")
    flash(_("families.child_removed", name=child["name"]), "ok")
    return _back("children")


@bp.get("/family/child/<child_id>/export")
@login_required
def child_export(child_id: str) -> Any:
    """Everything saasbits keeps about one child, as one JSON file, for their parent."""
    m, _child = my_child(child_id)
    doc = svc().store.user_export(child_id) or abort(404)
    audit("child_exported", actor_id=g.user["id"], user_id=child_id, detail=m["family_id"])
    body = json.dumps({"exported_at": utcnow().isoformat(), "data": doc}, indent=1, default=str)
    resp = current_app.response_class(body, mimetype="application/json")
    resp.headers["Content-Disposition"] = 'attachment; filename="child-account-data.json"'
    return resp


# ---------------------------------------------------------------------- the child's own page
@bp.get("/family/me")
@login_required
def child_home() -> Any:
    remember_return_to()
    if g.user.get("kind") != "child":
        return redirect(url_for("families.page"))
    m = fam().membership(g.user["id"])
    return render_template("child_home.html", family_name=m["family_name"] if m else "", back_to=back_to())
