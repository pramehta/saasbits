"""Signing up, signing in and out, a forgotten password, and the email check.

No user enumeration: sign-up without an invitation always answers "check your email" (a new address gets the
confirmation link, a known one a note that it already has an account); a failed sign-in and a reset request answer
the same whether or not the address has an account, and take as long.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

from flask import Blueprint, abort, current_app, flash, g, redirect, render_template, request, session, url_for

from .. import security
from ..db import utcnow
from ..web import (
    _,
    audit,
    captcha_ok,
    check_new_password,
    ip,
    limiter,
    link,
    send_mail,
    sign_out,
    start_session,
    svc,
)

bp = Blueprint("auth", __name__)
EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def clean_email(value: str | None) -> str:
    return (value or "").strip().lower()[:254]


def valid_email(email: str) -> bool:
    return bool(EMAIL.match(email)) and len(email) <= 254


def pending_invite() -> tuple[str, dict[str, Any] | None]:
    """(the invitation's token hash, the invitation) this browser came with: a link's ?invite=, remembered in the
    session as its SHA-256 only (the raw token never sits in the cookie), while it is still open."""
    raw = request.values.get("invite") or ""
    h = security.digest(raw) if raw else str(session.get("invite_h") or "")
    inv = svc().store.invite_by_token(h) if h else None
    if inv:
        session["invite_h"] = h
    elif h:
        session.pop("invite_h", None)
    return h, inv


def home() -> str:
    """Where someone lands after signing in, confirming or resetting with no `next`: SAASBITS_HOME_URL (a path on
    this site, e.g. the product's own sign-in hand-over in library mode), else their account page."""
    go = security.safe_next(current_app.config.get("SAASBITS_HOME_URL") or "")
    return go or url_for("account.page")


def after_invite(inv: dict[str, Any]) -> str:
    """Where a new invitee goes: the organization's invitation page (by the session's reference), or (a sign-up
    invitation) home(): SAASBITS_HOME_URL when set (in library mode, the product), else their account."""
    if inv["org_id"]:
        return url_for("orgs.invite_continue")
    session.pop("invite_h", None)
    return home()


PENDING_SIGNUP = "signup_pending"  # in the session: the accounts whose confirmation mail this browser asked for


def send_verify(user: dict[str, Any], nxt: str | None = None) -> None:
    """The email check's mail. `nxt` (a path on this site, e.g. the product sign-in the member started from) rides
    in the link. This browser is remembered as the one that asked (PENDING_SIGNUP): confirming here continues
    straight to `nxt`; confirming in another browser does not replay a product's sign-in (see after_confirm)."""
    ids = [i for i in session.get(PENDING_SIGNUP) or [] if i != user["id"]][-4:]
    session[PENDING_SIGNUP] = [*ids, user["id"]]
    raw, h = security.new_token()
    svc().store.token_add(user["id"], "verify", h, security.VERIFY_MINUTES, ip())
    target = link("auth.verify", token=raw, next=security.safe_next(nxt) or None)
    send_mail(user["email"], "verify", link=target, days=security.VERIFY_MINUTES // 1440)


FAMILY_JOIN = re.compile(r"^/family/join/([A-Za-z0-9_-]{16,128})$")


def family_invite_for(nxt: str) -> dict[str, Any] | None:
    """The open co-parent invitation when someone signs up on the way to its page (next=/family/join/<token>)."""
    nxt = nxt or ""
    if request.script_root and nxt.startswith(request.script_root + "/"):
        nxt = nxt[len(request.script_root) :]  # library mode: the accounts pages' prefix
    m = FAMILY_JOIN.match(nxt)
    if not m or not current_app.config["SAASBITS_FAMILIES"]:
        return None
    return svc().store.families.invite_by_token(security.digest(m.group(1)))


@bp.route("/signup", methods=["GET", "POST"])
def signup() -> Any:
    if g.user:
        return redirect(home())
    store, cfg = svc().store, current_app.config
    _h, inv = pending_invite()
    invite_only = cfg["SAASBITS_INVITE_ONLY"]
    nxt = security.safe_next(request.values.get("next")) or ""
    fam_inv = None if inv else family_invite_for(nxt)  # a co-parent invitation's page sent them here
    form = {"email": inv["email"] if inv else fam_inv["email"] if fam_inv else "", "name": ""}
    if request.method == "POST":
        email, name = clean_email(request.form.get("email")), (request.form.get("name") or "").strip()[:80]
        pw = request.form.get("password") or ""
        form = {"email": inv["email"] if inv else fam_inv["email"] if fam_inv else email, "name": name}
        err = None
        if limiter("signup_ip").blocked(ip() or ""):
            err = _("msg.too_many_attempts")
        elif invite_only and not inv:
            err = _("msg.invite_needed")
        elif inv and not security.same(email, inv["email"]):
            err = _("msg.invite_email_mismatch")
        elif not captcha_ok():
            err = _("msg.captcha_failed")
        elif not valid_email(email):
            err = _("msg.email_invalid")
        elif not (inv or fam_inv) and security.blocked_email(email, current_app.extensions["saasbits_blocked_domains"]):
            err = _("msg.email_blocked")  # a throwaway inbox; an invitation's address is the inviter's choice
        else:
            err = check_new_password(pw, pw, email)
        if err:
            flash(err, "error")
            return render_template(
                "signup.html", form=form, invite=inv, family_invite=fam_inv, invite_only=invite_only, next=nxt
            ), 400
        limiter("signup_ip").add(ip() or "")
        have = store.user_by_email(email)
        if inv:  # the invitation reached this inbox: the address is proven, and the invitee already knows it
            if have:
                flash(_("msg.invite_have_account"), "ok")
                return redirect(url_for("auth.login", email=email, next=after_invite(inv)))
            uid = store.create_user(email, name, security.hash_password(pw), email_verified_at=utcnow())
            if inv["org_id"] is None:
                store.invite_close(inv["id"], accepted=True)
            audit("signed_up", user_id=uid, detail="invitation")
            start_session(store.user(uid))  # type: ignore[arg-type]
            return redirect(nxt or after_invite(inv))
        if fam_inv and security.same(email, fam_inv["email"].lower()):
            # the co-parent invitation reached this inbox: proven, as with an organization's invitation
            if have:
                flash(_("msg.invite_have_account"), "ok")
                return redirect(url_for("auth.login", email=email, next=nxt))
            uid = store.create_user(email, name, security.hash_password(pw), email_verified_at=utcnow())
            audit("signed_up", user_id=uid, detail="family invitation")
            start_session(store.user(uid))  # type: ignore[arg-type]
            return redirect(nxt)
        if have:  # same answer as a new address; the owner is told by mail
            security.hash_password(pw)
            login_link = link("auth.login", email=email, next=nxt or None)
            send_mail(email, "account_exists", login=login_link, forgot=link("auth.forgot"))
            audit("signup_existing", user_id=have["id"])
        else:
            uid = store.create_user(email, name, security.hash_password(pw))
            audit("signed_up", user_id=uid)
            send_verify(store.user(uid), nxt)  # type: ignore[arg-type]
        return render_template("signup_sent.html", email=email, next=nxt)
    if invite_only and not inv:
        return render_template("signup.html", form=form, invite=None, invite_only=True, next=nxt, closed=True)
    return render_template(
        "signup.html", form=form, invite=inv, family_invite=fam_inv, invite_only=invite_only, next=nxt
    )


def child_login(nxt: str) -> Any:
    """The "player" sign-in: a child's username and password, set by a parent. The same rules as the adults'
    sign-in: a rate limit per username and address and per address, one answer whatever was wrong, as slow when
    there is no such username. Only a child account with its login switched on gets in. A child whose parent paused
    them (or switched their login off) and who gives the RIGHT password is told so, kindly: only someone who knows
    the password learns it. An adult signed in on this browser (a parent's device) is signed out first: the
    browser's session becomes the child's."""
    fam = svc().store.families
    username = security.clean_username(request.form.get("username"))
    key, ip_key = f"child:{username}|{ip()}", ip() or ""
    page = {"mode": "child", "username": username, "next": nxt, **adult_here(nxt)}
    name_key = f"child:{username}"
    if any(limiter(n).blocked(k) for n, k in (("child_login", key), ("login_ip", ip_key), ("login_email", name_key))):
        flash(_("msg.too_many_attempts"), "error")
        return render_template("login.html", email="", **page), 429
    user, pw = fam.user_by_username(username), request.form.get("password") or ""
    if user and user["kind"] != "child":
        user = None
    ok, again = check_password(user, pw)  # no such child, or no password: as slow as a real check
    if ok and user and (user["status"] != "active" or not fam.login_on(user["id"])):
        limiter("child_login").clear(key)
        audit("login_refused_paused", user_id=user["id"], detail="child")
        return render_template("login.html", email="", paused=True, **page), 403
    if ok and user:
        limiter("child_login").clear(key)
        if g.user:
            sign_out()  # the adult signed in on this browser: their session ends here, the child's begins
        fresh: dict[str, Any] = {"last_login_at": utcnow()}
        if again:
            fresh["password_hash"] = security.hash_password(pw)
        svc().store.user_update(user["id"], **fresh)
        audit("logged_in", user_id=user["id"], detail="child")
        start_session(user)
        return redirect(nxt or url_for("families.child_home"))
    limiter("child_login").add(key)
    limiter("login_ip").add(ip_key)
    limiter("login_email").add(name_key)
    audit("login_failed", user_id=user["id"] if user else None, detail="child")
    flash(_("families.login_mismatch"), "error")
    return render_template("login.html", email="", **page), 400


def password_limited(email: str) -> bool:
    """Too many wrong passwords for this address from this internet address, from this internet address for any
    account, or for this account from anywhere (login_email: a slow, distributed guesser)."""
    return (
        limiter("login").blocked(f"{email}|{ip()}")
        or limiter("login_ip").blocked(ip() or "")
        or limiter("login_email").blocked(email)
    )


def password_failed(email: str) -> None:
    limiter("login").add(f"{email}|{ip()}")
    limiter("login_ip").add(ip() or "")
    limiter("login_email").add(email)


def check_password(user: dict[str, Any] | None, pw: str) -> tuple[bool, bool]:
    """(right, should be hashed again). An account without a password (Google only) or no account at all costs the
    same time as a real check, so the answer's timing says nothing."""
    if user and user["password_hash"]:
        return security.verify_password(user["password_hash"], pw)
    security.burn(pw)
    return False, False


def adult_here(nxt: str) -> dict[str, Any]:
    """On the player (child) sign-in, an adult already signed in on this browser: their name, and where they would
    go on as themselves (`next` without login_hint=child)."""
    if not g.user or g.user.get("kind") == "child":
        return {}
    go_on = nxt
    if nxt.startswith("/oauth/authorize?"):
        q = [(k, v) for k, v in parse_qsl(urlsplit(nxt).query, keep_blank_values=True) if k != "login_hint"]
        go_on = "/oauth/authorize?" + urlencode(q)
    return {"adult_name": g.user["name"] or g.user["email"], "continue_as": go_on or url_for("account.page")}


@bp.route("/login", methods=["GET", "POST"])
def login() -> Any:
    mode = "child" if request.values.get("mode") == "child" and current_app.config["SAASBITS_FAMILIES"] else ""
    nxt = security.safe_next(request.values.get("next")) or ""
    if g.user and not (mode == "child" and g.user.get("kind") != "child"):
        return redirect(security.safe_next(request.args.get("next")) or url_for("home"))
    # here: nobody signed in, or an adult opening the player sign-in (a child on a parent's device)
    store = svc().store
    email = clean_email(request.args.get("email"))
    if request.method == "POST" and mode == "child":
        return child_login(nxt)
    if request.method == "POST":
        email = clean_email(request.form.get("email"))
        if password_limited(email):
            flash(_("msg.too_many_attempts"), "error")
            return render_template("login.html", email=email, next=nxt, mode=""), 429
        user, pw = store.user_by_email(email), request.form.get("password") or ""
        if user and user["kind"] == "child":  # never: a child has no email; kept as a guard
            user = None
        ok, again = check_password(user, pw)
        if ok and user and user["status"] == "active":
            limiter("login").clear(f"{email}|{ip()}")
            fresh: dict[str, Any] = {"last_login_at": utcnow()}
            if again:  # made with an older scheme or older settings: kept with today's from now on
                fresh["password_hash"] = security.hash_password(pw)
            store.user_update(user["id"], **fresh)
            audit("logged_in", user_id=user["id"])
            start_session(user)
            return redirect(nxt or home())
        password_failed(email)
        audit("login_failed", user_id=user["id"] if user else None)
        flash(_("msg.login_mismatch"), "error")  # the same words whatever the reason
        return render_template("login.html", email=email, next=nxt, mode=""), 400
    return render_template("login.html", email=email, next=nxt, mode=mode, username="", **adult_here(nxt))


@bp.post("/logout")
def logout() -> Any:
    sign_out()
    flash(_("msg.signed_out"), "ok")
    return redirect(url_for("auth.login"))


@bp.route("/forgot", methods=["GET", "POST"])
def forgot() -> Any:
    store = svc().store
    nxt = security.safe_next(request.values.get("next")) or ""  # kept on the links back to the sign-in
    if request.method == "POST":
        email = clean_email(request.form.get("email"))
        if not captcha_ok():
            flash(_("msg.captcha_failed"), "error")
            return render_template("forgot.html", sent=False, next=nxt), 400
        # Past a limit: the same answer, nothing sent, and no new link (so the newest link mailed still works).
        # Per address, per address + email, and an overall cap per email: someone else asking for the victim's
        # address from one place cannot stop the victim's own request from another.
        keys = (("reset_ip", ip() or ""), ("reset_email_ip", f"{email}|{ip()}"), ("reset_email", email))
        if not any(limiter(name).blocked(key) for name, key in keys):
            for name, key in keys:
                limiter(name).add(key)
            user = store.user_by_email(email) if valid_email(email) else None
            if user and user["status"] == "active":
                raw, h = security.new_token()
                store.token_add(user["id"], "reset", h, security.RESET_MINUTES, ip())
                send_mail(user["email"], "reset", link=link("auth.reset", token=raw), minutes=security.RESET_MINUTES)
                audit("reset_asked", user_id=user["id"])
            else:
                security.burn(email)
        return render_template("forgot.html", sent=True, next=nxt)
    return render_template("forgot.html", sent=False, next=nxt)


@bp.route("/reset/<token>", methods=["GET", "POST"])
def reset(token: str) -> Any:
    store = svc().store
    row = store.token("reset", security.digest(token))
    user = store.user(row["user_id"]) if row else None
    if not row or not user or user["status"] != "active":
        return render_template("reset.html", bad=True), 410
    if request.method == "POST":
        pw = request.form.get("password") or ""
        err = check_new_password(pw, request.form.get("again") or "", user["email"])
        if err:
            flash(err, "error")
            return render_template("reset.html", bad=False, email=user["email"], min_pw=security.MIN_PASSWORD), 400
        if not store.token_use(row["id"]):
            return render_template("reset.html", bad=True), 410
        now = utcnow()
        store.user_update(
            user["id"],
            password_hash=security.hash_password(pw),
            password_changed_at=now,
            email_verified_at=user["email_verified_at"] or now,  # the link reached their inbox: the address is theirs
        )
        store.end_sessions(user["id"])
        limiter("login_email").clear(user["email"])
        audit("password_reset", user_id=user["id"])
        send_mail(user["email"], "password_changed")
        session.clear()
        flash(_("msg.password_reset_done"), "ok")
        return redirect(url_for("auth.login", email=user["email"]))
    return render_template("reset.html", bad=False, email=user["email"], min_pw=security.MIN_PASSWORD)


def authorize_client(nxt: str) -> str | None:
    """The client_id of a product's sign-in request (`next` = /oauth/authorize?...), else None."""
    if not nxt.startswith("/oauth/authorize?"):
        return None
    return dict(parse_qsl(urlsplit(nxt).query)).get("client_id") or None


def after_confirm(user_id: str, nxt: str) -> str:
    """Where a member goes once their address is confirmed. In the browser that signed up (PENDING_SIGNUP holds
    the account): straight on to `nxt`. Elsewhere, a product's sign-in request is not continued: the product's
    callback would carry a state this browser never started, and the product would refuse it. The member sees
    "Your email is confirmed" with a button to the product's own sign-in page instead (auth.confirmed)."""
    pending = list(session.get(PENDING_SIGNUP) or [])
    here = user_id in pending
    if here:
        session[PENDING_SIGNUP] = [i for i in pending if i != user_id]
    cid = authorize_client(nxt)
    if cid and not here:
        return url_for("auth.confirmed", client=cid)
    return nxt


@bp.get("/confirmed")
def confirmed() -> Any:
    """The page "Your email is confirmed. Continue to <app>": the button goes to the app's own sign-in page (its
    initiate_login_uri, else its first post-logout URI, else its redirect URI's site)."""
    from ..oidc.clients import start_uri

    p = svc().oidc
    client = p.ostore.client(request.args.get("client")) if p else None
    target = start_uri(client) if client else None
    if not client or not target:
        return redirect(url_for("account.page") if g.user else url_for("auth.login"))
    return render_template("confirmed.html", client=client, target=target)


@bp.route("/verify/<token>", methods=["GET", "POST"])
def verify(token: str) -> Any:
    """The email check's link. It confirms the address only for someone who also holds the account's password:
    the browser already signed in to that account, or a sign-in on this page. Anyone else holding the link proves
    the inbox but not the password, so they set a new password here: the old one stops working and every session
    of the account ends. A password chosen by someone who signed up with another person's address therefore never
    becomes a confirmed account. Opening the link (GET) changes nothing unless this browser is that account's."""
    store = svc().store
    nxt = security.safe_next(request.args.get("next")) or ""  # where the member started (the link carries it)
    row = store.token("verify", security.digest(token))
    user = store.user(row["user_id"]) if row else None
    if not row or not user or user["status"] != "active":
        return render_template("verify.html", bad=True, next=nxt), 410
    if g.user and g.user["id"] == user["id"]:
        if store.token_use(row["id"]):
            store.user_update(user["id"], email_verified_at=utcnow())
            audit("email_verified", user_id=user["id"])
            flash(_("msg.email_verified"), "ok")
        return redirect(after_confirm(user["id"], nxt) or home())
    page = {"bad": False, "email": user["email"], "has_password": bool(user["password_hash"]), "next": nxt}
    if request.method == "GET":
        return render_template("verify.html", **page)
    action, pw, email = request.form.get("action"), request.form.get("password") or "", user["email"]
    if action == "signin":
        if password_limited(email):
            flash(_("msg.too_many_attempts"), "error")
            return render_template("verify.html", **page), 429
        ok, again = check_password(user, pw)
        if not ok:
            password_failed(email)
            audit("login_failed", user_id=user["id"], detail="email check")
            flash(_("msg.login_mismatch"), "error")
            return render_template("verify.html", **page), 400
        if not store.token_use(row["id"]):
            return render_template("verify.html", bad=True, next=nxt), 410
        fresh: dict[str, Any] = {"email_verified_at": utcnow(), "last_login_at": utcnow()}
        if again:
            fresh["password_hash"] = security.hash_password(pw)
        store.user_update(user["id"], **fresh)
        audit("email_verified", user_id=user["id"], detail="signed in")
        audit("logged_in", user_id=user["id"])
        go = after_confirm(user["id"], nxt)  # before start_session: it may renew the session
        start_session(user)
        flash(_("msg.email_verified"), "ok")
        return redirect(go or home())
    if action != "new":
        abort(400)
    err = check_new_password(pw, request.form.get("again") or "", email)
    if err:
        flash(err, "error")
        return render_template("verify.html", **page), 400
    if not store.token_use(row["id"]):
        return render_template("verify.html", bad=True, next=nxt), 410
    now = utcnow()
    store.user_update(
        user["id"], password_hash=security.hash_password(pw), password_changed_at=now, email_verified_at=now
    )
    store.end_sessions(user["id"])  # whoever chose the old password is signed out everywhere
    limiter("login_email").clear(email)
    audit("email_verified", user_id=user["id"], detail="new password")
    send_mail(email, "password_changed")
    go = after_confirm(user["id"], nxt)  # before the session is cleared
    session.clear()
    flash(_("msg.verified_new_password"), "ok")
    return redirect(url_for("auth.login", email=email, next=go or None))


@bp.get("/join/<token>")
def join(token: str) -> Any:
    """A sign-up invitation's link (invite-only mode): on to the sign-up page with it."""
    inv = svc().store.invite_by_token(security.digest(token))
    if not inv or inv["org_id"]:
        abort(410)
    return redirect(url_for("auth.signup", invite=token))
