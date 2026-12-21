"""Sign in with Google: OpenID Connect, the authorization-code flow with state and nonce.

kept      only the Google account's stable id (users.google_sub), the email and the display name. Google saying the
          email is verified counts as our own verification, so no check mail is sent.
not kept  Google's access and refresh tokens: no Google API is called after the sign-in, so they are never stored.
checks    state (ties the callback to the browser that started it), nonce (ties the id_token to this sign-in), iss,
          aud, exp and email_verified. The id_token comes straight from Google's token endpoint over TLS in a
          server-to-server call, which is why its signature need not be checked again (OpenID Connect Core 3.1.3.7).

Setup: SAASBITS_GOOGLE_CLIENT_ID and SAASBITS_GOOGLE_CLIENT_SECRET, from an OAuth client of type "Web application"
whose authorized redirect URI is <SAASBITS_BASE_URL>/auth/google. Without them the button does not show and the
routes answer 404. Tests put a claims function in SAASBITS_GOOGLE_CLAIMS (code -> the id_token's claims).
"""

from __future__ import annotations

import base64
import json
import secrets
import time
import urllib.parse
import urllib.request
from typing import Any

from flask import Blueprint, abort, current_app, flash, g, redirect, session, url_for
from flask import request as req

from .. import security
from ..db import utcnow
from ..web import _, audit, google_ready, start_session, svc

bp = Blueprint("google", __name__)
AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"  # noqa: S105 (an address, not a secret)
ISSUERS = ("https://accounts.google.com", "accounts.google.com")


def _redirect_uri() -> str:
    return current_app.config["SAASBITS_BASE_URL"].rstrip("/") + url_for("google.callback")


def _exchange(code: str) -> dict[str, Any]:
    """The code, exchanged at Google's token endpoint -> the id_token's claims."""
    cfg = current_app.config
    data = urllib.parse.urlencode(
        {
            "code": code,
            "client_id": cfg["SAASBITS_GOOGLE_CLIENT_ID"],
            "client_secret": cfg["SAASBITS_GOOGLE_CLIENT_SECRET"],
            "redirect_uri": _redirect_uri(),
            "grant_type": "authorization_code",
        }
    ).encode()
    request = urllib.request.Request(
        TOKEN_URL, data=data, headers={"Content-Type": "application/x-www-form-urlencoded"}
    )  # noqa: S310
    with urllib.request.urlopen(request, timeout=10) as r:  # noqa: S310 (a fixed https address)
        body = json.load(r)
    part = str(body["id_token"]).split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


@bp.get("/login/google")
def start() -> Any:
    if not google_ready():
        abort(404)
    if g.user:
        return redirect(url_for("account.page"))
    state, nonce = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    session["google"] = {"state": state, "nonce": nonce, "next": security.safe_next(req.args.get("next")) or ""}
    query = urllib.parse.urlencode(
        {
            "client_id": current_app.config["SAASBITS_GOOGLE_CLIENT_ID"],
            "redirect_uri": _redirect_uri(),
            "response_type": "code",
            "scope": "openid email profile",
            "state": state,
            "nonce": nonce,
            "prompt": "select_account",
        }
    )
    return redirect(f"{AUTH_URL}?{query}")


@bp.get("/auth/google")
def callback() -> Any:
    if not google_ready():
        abort(404)
    cfg, store = current_app.config, svc().store
    back = redirect(url_for("auth.login"))
    want = session.pop("google", None)
    if (
        not want
        or req.args.get("error")
        or not req.args.get("code")
        or not security.same(req.args.get("state"), want["state"])
    ):
        flash(_("msg.google_failed"), "error")
        return back
    try:
        fake = cfg.get("SAASBITS_GOOGLE_CLAIMS")
        c = fake(req.args["code"]) if fake else _exchange(req.args["code"])
    except Exception:
        flash(_("msg.google_failed"), "error")
        return back
    if (
        c.get("iss") not in ISSUERS
        or c.get("aud") != cfg["SAASBITS_GOOGLE_CLIENT_ID"]
        or float(c.get("exp") or 0) < time.time()
        or not security.same(str(c.get("nonce") or ""), want["nonce"])
        or not c.get("sub")
    ):
        flash(_("msg.google_failed"), "error")
        return back
    email = (c.get("email") or "").strip().lower()[:254]
    if not email or c.get("email_verified") is not True:
        flash(_("msg.google_no_email"), "error")
        return back
    sub = str(c["sub"])
    user = store.user_by_google(sub)
    if not user:
        user = store.user_by_email(email)
        if user:  # the same address, proven by Google now: joined to the account that owns it
            fields: dict[str, Any] = {"google_sub": sub}
            if not user["email_verified_at"]:
                # never proven before: whoever set that password may not own the address (account pre-hijacking),
                # so the password and every session go; the owner can set a password through "forgot"
                fields.update(email_verified_at=utcnow(), password_hash=None)
                store.end_sessions(user["id"])
            store.user_update(user["id"], **fields)
            user = store.user(user["id"])
            audit("google_linked", user_id=user["id"])
        else:
            h = str(session.get("invite_h") or "")
            inv = store.invite_by_token(h) if h else None
            if cfg["SAASBITS_INVITE_ONLY"] and not inv:
                flash(_("msg.invite_needed"), "error")
                return redirect(url_for("auth.signup"))
            if inv and not security.same(inv["email"], email):  # the invitation is for one person's address
                flash(_("msg.invite_email_mismatch"), "error")
                return redirect(url_for("auth.signup"))
            uid = store.create_user(
                email, (c.get("name") or "").strip()[:80], None, google_sub=sub, email_verified_at=utcnow()
            )
            if inv and inv["org_id"] is None:
                store.invite_close(inv["id"], accepted=True)
                session.pop("invite_h", None)
            audit("signed_up", user_id=uid, detail="google")
            if inv and inv["org_id"] and not want["next"]:
                want["next"] = url_for("orgs.invite_continue")
        user = store.user_by_google(sub)
    if not user or user["status"] != "active":
        flash(_("msg.login_mismatch"), "error")
        return back
    store.user_update(user["id"], last_login_at=utcnow())
    audit("logged_in", user_id=user["id"], detail="google")
    start_session(user)
    return redirect(want["next"] or url_for("account.page"))
