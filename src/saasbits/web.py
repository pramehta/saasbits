"""What every request shares: the signed-in member, the session, CSRF, the language, mail, limits and headers."""

from __future__ import annotations

import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import timedelta
from functools import wraps
from typing import Any, TypeVar
from urllib.parse import quote

from flask import Flask, Response, abort, current_app, g, redirect, request, session, url_for

from . import roles, security
from .catalog import Catalog
from .db import utcnow
from .i18n import Translations, from_header
from .mail import Mailer
from .store import Store

F = TypeVar("F", bound=Callable[..., Any])


@dataclass
class Services:
    store: Store
    mailer: Mailer
    words: Translations
    limiters: dict[str, security.RateLimiter] = field(default_factory=dict)
    captcha: Any = None
    catalog: Catalog = None  # type: ignore[assignment]
    billing: Any = None  # a billing.Billing
    oidc: Any = None  # the OpenID Connect provider (oidc.Provider); None in library mode (embed.py)
    # (family id, reason) -> None, told when a family changed (views/families.py: family_changed); library mode's
    # in-process events listen here
    family_listeners: list[Callable[[str, str], None]] = field(default_factory=list)


def svc() -> Services:
    return current_app.extensions["saasbits"]


def _(key: str, **places: Any) -> str:
    """The words for a key, in this request's language, with {brand} filled in."""
    places.setdefault("brand", current_app.config["SAASBITS_BRAND_NAME"])
    return svc().words.get(g.get("lang") or current_app.config["SAASBITS_LANGUAGE"], key, **places)


def limiter(name: str) -> security.RateLimiter:
    return svc().limiters[name]


def ip() -> str | None:
    return request.remote_addr


def csrf_token() -> str:
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def start_session(user: dict[str, Any]) -> None:
    """A fresh session for a member who just signed in (no fixation). It carries the account's session epoch:
    "sign out everywhere" raises the epoch, and every older session stops working. `sid` names this session to the
    products it signs in to (OpenID Connect) and to its record on the server (user_sessions), which signing out
    ends: a copy of the cookie stops working too. `at` is when the member signed in."""
    invite = session.get("invite_h")  # an invitation's reference (a hash) survives signing in
    pending = session.get("signup_pending")  # so does "this browser signed up" (views/auth.py: after_confirm)
    session.clear()
    if invite:
        session["invite_h"] = invite
    if pending:
        session["signup_pending"] = pending
    session.permanent = True
    sid = secrets.token_urlsafe(24)
    svc().store.session_start(sid, user["id"], ip())
    session["uid"], session["ep"] = user["id"], user.get("session_epoch") or 0
    session["sid"], session["at"] = sid, int(time.time())
    csrf_token()


def sign_out() -> None:
    """Ends this browser's session, on the server too, and tells the products it signed in to (back-channel
    logout)."""
    user, sid = g.get("user"), session.get("sid")
    if sid:
        svc().store.session_end(sid)
    if user:
        audit("logged_out", user_id=user["id"])
        if sid and svc().oidc:
            svc().oidc.sign_out(user["id"], sid, reason="logged_out")
    session.clear()


SESSION_TOUCH_SECONDS = 300  # a session's last_seen_at is written at most this often


def session_alive(row: dict[str, Any] | None, user_id: str, cfg: Any = None) -> bool:
    """The server's record of a browser session allows it: it belongs to this account, has not ended, is younger
    than SAASBITS_SESSION_DAYS and was used within SAASBITS_SESSION_IDLE_DAYS (default: the same). `cfg`: the
    saasbits app's config (default: the current app's)."""
    if not row or row["user_id"] != user_id or row["ended_at"] is not None:
        return False
    cfg, now = cfg if cfg is not None else current_app.config, utcnow()
    days = int(cfg["SAASBITS_SESSION_DAYS"])
    idle = int(cfg["SAASBITS_SESSION_IDLE_DAYS"]) or days
    return row["created_at"] > now - timedelta(days=days) and row["last_seen_at"] > now - timedelta(days=idle)


def csrf_exempt(f: F) -> F:
    """For endpoints that other programs call with their own credentials (the OAuth token endpoint and the like):
    no browser session, so no CSRF token."""
    f.csrf_exempt = True  # type: ignore[attr-defined]
    return f


def allow_form_target(url: str | None) -> None:
    """Lets a form on this page end, through redirects, at `url`'s origin (CSP form-action): the sign-in and
    consent pages send the browser on to a registered client."""
    from urllib.parse import urlsplit

    p = urlsplit(url or "")
    if p.scheme in ("http", "https") and p.netloc:
        g.setdefault("form_targets", set()).add(f"{p.scheme}://{p.netloc}")


def site_url() -> str:
    """The address used in links sent by mail: the configured SAASBITS_BASE_URL, never the request's own Host (or
    X-Forwarded-Host) header. create_app() refuses to start without it outside tests and debug mode."""
    return current_app.config["SAASBITS_BASE_URL"].rstrip("/")


def link(endpoint: str, **values: Any) -> str:
    return site_url() + url_for(endpoint, **values)


def send_mail(to: str, key: str, **places: Any) -> None:
    """A message from content/<lang>/mail.json: <key>_subject and <key>_body, then the footer."""
    places.setdefault("support", current_app.config["SAASBITS_SUPPORT_EMAIL"] or "")
    body = _(f"mail.{key}_body", **places) + "\n\n" + _("mail.footer", **places)
    svc().mailer.send(to, _(f"mail.{key}_subject", **places), body)


def audit(event: str, **kw: Any) -> None:
    kw.setdefault("ip", ip())
    svc().store.audit(event, **kw)


def password_error(e: security.PasswordError) -> str:
    return {
        "short": _("msg.password_short", n=security.MIN_PASSWORD),
        "long": _("msg.password_long", n=security.MAX_PASSWORD),
        "common": _("msg.password_common"),
        "again": _("msg.password_again"),
    }[e.key]


def check_new_password(pw: str, again: str, email: str) -> str | None:
    """None when the new password is fine, else the words that say why not."""
    try:
        if not security.same(pw, again):
            raise security.PasswordError("again")
        security.check_password(pw, email, current_app.config["SAASBITS_BRAND_NAME"])
    except security.PasswordError as e:
        return password_error(e)
    return None


def is_super_admin(user: dict[str, Any] | None = None) -> bool:
    return roles.is_super_admin(
        user if user is not None else g.get("user"), current_app.config["SAASBITS_SUPER_ADMIN_EMAILS"]
    )


def captcha_ok() -> bool:
    c = svc().captcha
    return c is None or bool(c.verify(request.form, ip()))


def here() -> str:
    """This request's path and query as the browser sees it, for a `next`: with the prefix saasbits is mounted
    under in library mode (the script root; empty for the accounts server)."""
    return request.script_root + request.full_path.rstrip("?")


def login_required(f: F) -> F:
    @wraps(f)
    def wrapper(*a: Any, **kw: Any) -> Any:
        if not g.user:
            return redirect(url_for("auth.login", next=here()))
        return f(*a, **kw)

    return wrapper  # type: ignore[return-value]


def super_admin_required(f: F) -> F:
    @wraps(f)
    def wrapper(*a: Any, **kw: Any) -> Any:
        if not g.user:
            return redirect(url_for("auth.login", next=here()))
        if not is_super_admin():
            abort(404)  # the admin page does not exist for anyone else
        return f(*a, **kw)

    return wrapper  # type: ignore[return-value]


NO_STORE = {"auth", "account", "billing", "orgs", "admin", "google", "api", "oidc", "families", "embedded"}
# The only pages a child's own sign-in reaches: their own small page, signing out, and signing in to products.
# Every other page (account settings, organizations, families, the admin console) sends them to their own page.
CHILD_ENDPOINTS = {
    "static",
    "brand_css",
    "theme_static",
    "healthz",
    "home",
    "auth.login",
    "auth.logout",
    "families.child_home",
    "embedded.start",
    "oidc.authorize",
    "oidc.token",
    "oidc.revoke",
    "oidc.userinfo",
    "oidc.entitlements",
    "oidc.end_session",
    "oidc.end_session_confirm",
    "oidc_public.discovery",
    "oidc_public.jwks",
}


def is_child(user: dict[str, Any] | None = None) -> bool:
    u = user if user is not None else g.get("user")
    return bool(u) and u.get("kind") == "child"  # type: ignore[union-attr]


def install(app: Flask) -> None:
    @app.before_request
    def load_user() -> Response | None:
        svc().catalog.sync_folder()  # cheap unless a manifest file changed
        store = svc().store
        uid = session.get("uid")
        user = store.user(uid) if uid else None
        if user and (user["status"] != "active" or (user["session_epoch"] or 0) != session.get("ep", 0)):
            user = None  # the account was switched off, or signed out everywhere
        row = store.session(session.get("sid")) if user else None
        if user and not session_alive(row, user["id"]):
            user = None  # signed out (a copy of the cookie), unknown, idle too long or too old
        if uid and not user:
            session.clear()
        if user and row and row["last_seen_at"] < utcnow() - timedelta(seconds=SESSION_TOUCH_SECONDS):
            store.session_touch(row["sid"])
        g.user = user
        words = svc().words
        g.lang = words.pick(
            (user or {}).get("locale"),
            *from_header(request.headers.get("Accept-Language")),
            default=app.config["SAASBITS_LANGUAGE"],
        )
        view = app.view_functions.get(request.endpoint or "")
        if request.method in ("POST", "PUT", "PATCH", "DELETE") and not getattr(view, "csrf_exempt", False):
            sent = request.form.get("csrf") or request.headers.get("X-CSRF-Token")
            if not sent or not security.same(sent, session.get("csrf", "")):
                abort(400, _("msg.form_expired"))
        if is_child(user) and request.endpoint not in CHILD_ENDPOINTS:
            back = request.args.get("return_to") if request.endpoint == "families.page" else None  # kept: checked there
            return redirect(url_for("families.child_home", return_to=back or None))  # type: ignore[return-value]
        return None

    @app.after_request
    def headers(resp: Response) -> Response:
        h = resp.headers
        h.setdefault("X-Content-Type-Options", "nosniff")
        h.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        h.setdefault("X-Frame-Options", "DENY")
        h.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        h.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
        csp = app.config["SAASBITS_CSP"]
        if g.get("form_targets"):
            csp = csp.replace("form-action 'self'", "form-action 'self' " + " ".join(sorted(g.form_targets)))
        h.setdefault("Content-Security-Policy", csp)
        if app.config["SESSION_COOKIE_SECURE"]:
            h.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        if request.blueprints and request.blueprints[-1] in NO_STORE:
            h["Cache-Control"] = "no-store"  # pages with account details are not kept by the browser or a proxy
        return resp

    @app.context_processor
    def inject() -> dict[str, Any]:
        cfg = app.config
        user = g.get("user")
        su = is_super_admin(user) if user else False
        orgs = svc().store.orgs_of(user["id"]) if user and not is_child(user) else []
        lang = g.get("lang") or cfg["SAASBITS_LANGUAGE"]
        hook = app.extensions.get("saasbits_theme_context")
        host = dict(hook(lang=lang) or {}) if hook else {}  # a host product's template variables (theme.py)
        static = bool(cfg.get("SAASBITS_STATIC_DIR"))
        return host | {
            "_": _,
            "user": user,
            "csrf_token": csrf_token,
            "is_super_admin": su,
            "access_type": roles.access_type(su, orgs) if user else None,
            "brand": {
                "name": cfg["SAASBITS_BRAND_NAME"],
                "logo": cfg["SAASBITS_LOGO_URL"],
                "support": cfg["SAASBITS_SUPPORT_EMAIL"],
                "privacy": cfg["SAASBITS_PRIVACY_URL"],
                "terms": cfg["SAASBITS_TERMS_URL"],
            },
            "lang": lang,
            "google_on": google_ready(),
            "captcha_html": svc().captcha.html() if svc().captcha else "",
            "quote": quote,
            "min_pw": security.MIN_PASSWORD,
            "is_child": is_child(user) if user else False,
            "families_on": bool(cfg["SAASBITS_FAMILIES"]),
            "app_name": cfg.get("SAASBITS_APP_NAME") or cfg["SAASBITS_BRAND_NAME"],
            "stylesheet_urls": list(cfg.get("SAASBITS_STYLESHEET_URLS") or []),
            "script_urls": list(cfg.get("SAASBITS_SCRIPT_URLS") or []),
            "theme_url": (lambda filename: url_for("theme_static", filename=filename)) if static else None,
        }


def google_ready() -> bool:
    cfg = current_app.config
    return bool(
        cfg["SAASBITS_GOOGLE_CLIENT_ID"] and (cfg["SAASBITS_GOOGLE_CLIENT_SECRET"] or cfg.get("SAASBITS_GOOGLE_CLAIMS"))
    )
