"""Library mode only (saasbits.embed): the product's own sign-in address sends the browser here.

`/start?next=<a page of the product>&hint=child&prompt=login` does what the OpenID Connect provider's authorization
endpoint does for a product in server mode, on the same site and with no tokens: a fresh sign-in when one was asked
for (prompt=login), the player (child) sign-in for login_hint=child (an adult already signed in is asked first), the
sign-in page for anyone not signed in, the "confirm your email first" page for an adult whose address nobody proved
(SAASBITS_OIDC_REQUIRE_VERIFIED_EMAIL), and then on to `next`. The product's app reads the session itself
(embed.py), with the same rules.
"""

from __future__ import annotations

import time
from typing import Any

from flask import Blueprint, current_app, g, redirect, render_template, request, session, url_for

from .. import security
from ..web import audit, here, sign_out

bp = Blueprint("embedded", __name__)
FRESH_SECONDS = 10  # prompt=login: a sign-in younger than this counts as fresh (the same as the provider's)


def needs_verified_email(user: dict[str, Any] | None) -> bool:
    """An adult whose address nobody proved, while the product may only have confirmed addresses."""
    return (
        bool(user)
        and bool(current_app.config["SAASBITS_OIDC_REQUIRE_VERIFIED_EMAIL"])
        and user.get("kind") != "child"  # type: ignore[union-attr]
        and not user["email_verified_at"]  # type: ignore[index]
    )


@bp.get("/start")
def start() -> Any:
    nxt = security.safe_next(request.args.get("next")) or "/"
    user = g.user
    child_hint = request.args.get("hint") == "child" and bool(current_app.config["SAASBITS_FAMILIES"])
    if user and request.args.get("prompt") == "login" and time.time() - int(session.get("at") or 0) > FRESH_SECONDS:
        sign_out()  # a fresh sign-in was asked for: this session ends, and the next one starts
        user = None
    if user and child_hint and user.get("kind") != "child":
        return redirect(url_for("auth.login", mode="child", next=here()))
    if not user:
        return redirect(url_for("auth.login", next=here(), mode="child" if child_hint else None))
    if needs_verified_email(user):
        audit("embedded_unverified_refused", user_id=user["id"])
        name = current_app.config.get("SAASBITS_APP_NAME") or current_app.config["SAASBITS_BRAND_NAME"]
        return render_template("verify_first.html", client={"name": name}), 403
    return redirect(nxt)
