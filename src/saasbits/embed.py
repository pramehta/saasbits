"""Library mode: saasbits inside a product's own Flask app, with its own accounts database and no accounts server.

    from saasbits.embed import SaasbitsEmbedded
    from saasbits_flask import has, current_user, login_required   # the same helpers as in server mode

    SaasbitsEmbedded(app, on_account_deleted=forget)   # SAASBITS_PRODUCT, SAASBITS_EXTERNAL_URL in app.config

(or `saasbits_flask.connect(app, ...)` with SAASBITS_MODE=library: the same line serves both modes.)

Pages    saasbits' own app (create_app, library mode: no OpenID Connect provider) is mounted at SAASBITS_ACCOUNTS_PATH
         (/accounts) on the product's origin with werkzeug's DispatcherMiddleware: sign-in, sign-up, confirmation,
         password reset, the account page, families and children, organizations, invitations and the admin console,
         with their own templates, CSRF, rate limits, security headers, wording and branding.
Session  saasbits' session cookie (SAASBITS_COOKIE_NAME, default saasbits_<product>_session; path /) is signed with
         saasbits' own key. A cookie of that name that this install did not sign is ignored, never deleted. The
         product's app opens it with saasbits' own session interface (a forged or altered cookie opens empty) and
         applies saasbits' own rules on every request: the account is active, the cookie carries the
         account's current session epoch ("sign out everywhere" raises it), and the server-side session record is
         open, younger than SAASBITS_SESSION_DAYS and used within SAASBITS_SESSION_IDLE_DAYS. Nothing is cached
         across requests, so a sign-out, a paused child or a deleted account takes effect on the next request.
Claims   computed in-process by claims.member_claims, the function the provider uses for ID tokens and userinfo,
         for SAASBITS_PRODUCT and SAASBITS_SCOPES: current_user(), entitlements(), family() and the other helpers of
         saasbits_flask see exactly the shape they see in server mode. Computed once per request, when first asked.
Routes   the product keeps the same addresses as in server mode: SAASBITS_LOGIN_PATH (/auth/login) sends the
         browser to <accounts>/start (sign-in, player mode, prompt=login, confirmed email; then back to `next`);
         SAASBITS_LOGOUT_PATH (/auth/logout): GET asks, POST with the library's CSRF token ends the session.
Events   in-process, inside the product's app context: on_account_deleted(sub) before an account is deleted,
         on_family_changed(parent sub, family id) for each parent of a family that changed,
         on_entitlements_changed(sub) when what a member may use changed. A failing hook is logged; it does not stop
         the change (there is no retry queue in library mode).
CLI      `flask --app <product> saasbits db upgrade | make-super-admin | import-plans | import-accounts |
         export-accounts | products load | billing advance | prune`: saasbits' own commands against the product's
         accounts database.

Copyright (C) 2026 Avina Trading, Inc. Licensed under the GNU Affero General Public License v3.0 or later.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import time
from collections.abc import Callable
from html import escape
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlsplit

import click
from flask import Blueprint, Flask, Response, abort, g, has_request_context, redirect, request, session
from itsdangerous import BadSignature
from markupsafe import Markup
from werkzeug.middleware.dispatcher import DispatcherMiddleware

from . import claims as claims_mod
from . import config as config_mod
from . import roles as roles_mod
from . import security, viewas
from .web import SESSION_TOUCH_SECONDS, session_alive

DEFAULT_SCOPES = "openid email profile entitlements offline_access"  # the same default as saasbits_flask
CSRF = "saasbits_csrf"  # in the product's session and the sign-out form: the same name as saasbits_flask's
DEFAULT_PATH = "/accounts"
# Product-side settings (saasbits_flask's names where they mean the same) and settings that make no sense here:
OWN = {
    "SAASBITS_MODE",
    "SAASBITS_PRODUCT",
    "SAASBITS_ACCOUNTS_PATH",
    "SAASBITS_DATABASE_URL",
    "SAASBITS_EXTERNAL_URL",
    "SAASBITS_SCOPES",
    "SAASBITS_REQUIRE_VERIFIED_EMAIL",
    "SAASBITS_LOGIN_PATH",
    "SAASBITS_LOGOUT_PATH",
    "SAASBITS_AFTER_LOGOUT_PATH",
    "SAASBITS_AUTO_MIGRATE",
    "SAASBITS_APP_NAME",
    "SAASBITS_ACCOUNTS_CONFIG",
    "SAASBITS_COOKIE_NAME",
}
NOT_HERE = {"DATABASE_URL", "SAASBITS_BASE_URL", "SAASBITS_OIDC_ISSUER", "SAASBITS_KEY_ENCRYPTION_KEY"}
_MISSING = object()


def _flag(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() not in ("", "0", "false", "no", "off")
    return bool(value)


def safe_next(target: str | None) -> str | None:
    """A path on this site, never another host (the same rule as saasbits_flask's)."""
    return security.safe_next(target)


def default_cookie_name(product: str) -> str:
    """Library mode's cookie: saasbits_<product>_session. Never the accounts server's `saasbits_session`, and one per
    product, because browsers share a host's cookies across its ports: a server and products on one host must not
    read (and sign out) each other's."""
    return "saasbits_" + re.sub(r"[^a-z0-9_]", "_", product.lower()) + "_session"


def csrf_token() -> str:
    """The CSRF token of the product's sign-out form (`saasbits_csrf()` in templates; the same as saasbits_flask's)."""
    if not session.get(CSRF):
        session[CSRF] = secrets.token_urlsafe(32)
    return str(session[CSRF])


class SaasbitsEmbedded:
    """saasbits in library mode. Settings come from the keyword arguments or else from app.config (an environment
    variable of the same name is read for the accounts settings too, as the accounts server does):

    SAASBITS_PRODUCT                  the product id whose features, limits and roles the members get (required)
    SAASBITS_EXTERNAL_URL             the product's public address, e.g. https://notes.example.com (required outside
                                      tests): mailed links and the trusted host come from it, never from a request
    SAASBITS_ACCOUNTS_PATH            where saasbits' pages are mounted (default /accounts)
    SAASBITS_DATABASE_URL             the accounts database (default: sqlite:///<instance folder>/saasbits.db). Its
                                      own database, or a schema of its own: never the product's tables' schema
    SAASBITS_AUTO_MIGRATE             run the migrations when the app starts (default off: `flask saasbits db upgrade`)
    SAASBITS_SECRET_KEY               signs saasbits' cookie (default: derived from the product's SECRET_KEY)
    SAASBITS_COOKIE_NAME              saasbits' session cookie (default saasbits_<product>_session: never the
                                      accounts server's saasbits_session, nor the product's own cookie)
    SAASBITS_SCOPES                   which claims the product gets, as in server mode (add `family` for families)
    SAASBITS_REQUIRE_VERIFIED_EMAIL   default on: an adult whose address is not confirmed is not signed in here
    SAASBITS_LOGIN_PATH, SAASBITS_LOGOUT_PATH, SAASBITS_AFTER_LOGOUT_PATH   as in saasbits_flask
    SAASBITS_APP_NAME                 the product's name on saasbits' pages ("Back to ..."; default the brand name)
    SAASBITS_ACCOUNTS_CONFIG          a dict of more settings for the accounts app (objects: a mailer, a captcha...)
    SAASBITS_* (accounts settings)    every setting of the accounts server (config.py): brand, mail, Google, tiers,
                                      manifests, families, super admins, session days... passed on unchanged.

    Hooks: on_account_deleted(sub), on_family_changed(sub, family_id), on_entitlements_changed(sub), also from
    app.config (SAASBITS_ON_ACCOUNT_DELETED, SAASBITS_ON_FAMILY_CHANGED, SAASBITS_ON_ENTITLEMENTS_CHANGED).
    `transport`, `session_store` and `leeway` (server mode's) are accepted and ignored, so one call fits both modes.
    """

    def __init__(
        self,
        app: Flask | None = None,
        *,
        on_account_deleted: Callable[[str], Any] | None = None,
        on_family_changed: Callable[[str, str], Any] | None = None,
        on_entitlements_changed: Callable[[str], Any] | None = None,
        transport: Any = None,
        session_store: Any = None,
        leeway: Any = None,
        **settings: Any,
    ) -> None:
        del transport, session_store, leeway  # server mode only
        self.on_account_deleted = on_account_deleted
        self.on_family_changed = on_family_changed
        self.on_entitlements_changed = on_entitlements_changed
        self._given = {k.upper(): v for k, v in settings.items()}
        if app is not None:
            self.init_app(app)

    # ------------------------------------------------------------------ setup
    def _setting(self, app: Flask, name: str, default: Any = None) -> Any:
        short = name.removeprefix("SAASBITS_")
        for value in (self._given.get(short), self._given.get(name), app.config.get(name)):
            if value not in (None, ""):
                return value
        return default

    def _accounts_config(self, app: Flask) -> dict[str, Any]:
        """The accounts app's settings: the SAASBITS_* names of config.py found in the arguments or app.config,
        then SAASBITS_ACCOUNTS_CONFIG; the address, database and key from the product's side."""
        s = self._setting
        out: dict[str, Any] = {}
        for name in config_mod.SETTINGS:
            if name in NOT_HERE or name in OWN:
                continue
            value = s(app, name)
            if value is not None:
                out[name] = value
        testing = bool(app.testing or app.config.get("TESTING"))
        out["TESTING"] = testing
        db = s(app, "SAASBITS_DATABASE_URL") or os.environ.get("SAASBITS_DATABASE_URL")
        env_file = s(app, "SAASBITS_ENV_FILE") or os.environ.get("SAASBITS_ENV_FILE")
        if not db and env_file:  # only an env file named on purpose: never a stray .env in the working folder
            db = config_mod.read_env_file(env_file).get("SAASBITS_DATABASE_URL")
        out["DATABASE_URL"] = db or "sqlite:///" + str(Path(app.instance_path) / "saasbits.db")
        out["SAASBITS_BASE_URL"] = self.external_url
        out["SAASBITS_OIDC_ISSUER"] = ""
        out["SAASBITS_OIDC_REQUIRE_VERIFIED_EMAIL"] = self.require_verified_email
        out["SAASBITS_EMBEDDED"] = True
        out["SAASBITS_EMBED_PREFIX"] = self.accounts_path
        out["SAASBITS_APP_NAME"] = s(app, "SAASBITS_APP_NAME", "")
        if env_file:  # read by create_app (config.load), not a setting of config.py
            out["SAASBITS_ENV_FILE"] = env_file
        out["SAASBITS_COOKIE_NAME"] = s(app, "SAASBITS_COOKIE_NAME") or default_cookie_name(self.product)
        if not out.get("SAASBITS_SECRET_KEY") and not os.environ.get("SAASBITS_SECRET_KEY"):
            host = app.config.get("SECRET_KEY")
            if host:  # a key of its own, derived: saasbits' cookie and the product's cannot stand in for each other
                key = host.encode() if isinstance(host, str) else bytes(host)
                out["SAASBITS_SECRET_KEY"] = hmac.new(key, b"saasbits library mode session", hashlib.sha256).hexdigest()
            elif not testing:
                raise RuntimeError("saasbits library mode needs SAASBITS_SECRET_KEY or the app's SECRET_KEY")
        out.update(s(app, "SAASBITS_ACCOUNTS_CONFIG") or {})
        return out

    def init_app(self, app: Flask) -> None:
        from .app import create_app

        s = self._setting
        self.app = app
        self.product = str(s(app, "SAASBITS_PRODUCT", ""))
        if not self.product:
            raise RuntimeError("saasbits library mode needs SAASBITS_PRODUCT (the product id of this app)")
        path = "/" + str(s(app, "SAASBITS_ACCOUNTS_PATH", DEFAULT_PATH)).strip("/")
        if path == "/":
            raise RuntimeError("SAASBITS_ACCOUNTS_PATH must be a path of its own, such as /accounts")
        self.accounts_path = path
        self.external_url = str(s(app, "SAASBITS_EXTERNAL_URL", "")).rstrip("/")
        if not self.external_url:
            if not (app.testing or app.config.get("TESTING")):
                raise RuntimeError("saasbits library mode needs SAASBITS_EXTERNAL_URL, e.g. https://notes.example.com")
            self.external_url = "http://localhost"
        if urlsplit(self.external_url).path not in ("", "/"):
            raise RuntimeError("SAASBITS_EXTERNAL_URL is the app's origin only, e.g. https://notes.example.com")
        self.scopes = str(s(app, "SAASBITS_SCOPES", DEFAULT_SCOPES))
        self.require_verified_email = _flag(s(app, "SAASBITS_REQUIRE_VERIFIED_EMAIL", True))
        self.login_path = s(app, "SAASBITS_LOGIN_PATH", "/auth/login")
        self.logout_path = s(app, "SAASBITS_LOGOUT_PATH", "/auth/logout")
        self.after_logout_path = s(app, "SAASBITS_AFTER_LOGOUT_PATH", "/")
        for p in (self.login_path, self.logout_path):
            if p == path or p.startswith(path + "/"):
                raise RuntimeError(f"{p} is inside SAASBITS_ACCOUNTS_PATH ({path})")
        self.on_account_deleted = self.on_account_deleted or app.config.get("SAASBITS_ON_ACCOUNT_DELETED")
        self.on_family_changed = self.on_family_changed or app.config.get("SAASBITS_ON_FAMILY_CHANGED")
        self.on_entitlements_changed = self.on_entitlements_changed or app.config.get(
            "SAASBITS_ON_ENTITLEMENTS_CHANGED"
        )

        accounts = create_app(self._accounts_config(app))
        self.accounts = accounts
        self.services = accounts.extensions["saasbits"]
        self.store, self.catalog = self.services.store, self.services.catalog
        self.cookie_name = accounts.config["SESSION_COOKIE_NAME"]
        if self.cookie_name == app.config.get("SESSION_COOKIE_NAME", "session"):
            raise RuntimeError("SAASBITS_COOKIE_NAME must differ from the app's own SESSION_COOKIE_NAME")
        if _flag(s(app, "SAASBITS_AUTO_MIGRATE", False)):
            from .db import upgrade

            upgrade(self.store.engine)
            if accounts.config.get("SAASBITS_PRODUCT_FILE"):  # the tables exist only now: apply the file at once
                self.catalog.load_product_file(accounts.config["SAASBITS_PRODUCT_FILE"])

        # saasbits' pages, on the same origin under the accounts path
        app.wsgi_app = DispatcherMiddleware(app.wsgi_app, {path: accounts})  # type: ignore[method-assign]

        # the product's own routes: the same addresses as saasbits_flask's
        bp = Blueprint("saasbits", __name__)
        bp.add_url_rule(self.login_path, "login", self._login_view)
        bp.add_url_rule(self.logout_path, "logout", self._logout_view, methods=["GET", "POST"])
        app.register_blueprint(bp)
        app.after_request(self._end)
        app.jinja_env.globals["saasbits_csrf"] = csrf_token
        app.jinja_env.globals["saasbits_login_url"] = self.login_url
        app.jinja_env.globals["saasbits_family_page_url"] = self.family_page_url
        app.jinja_env.globals["saasbits_accounts_url"] = self.accounts_url
        app.jinja_env.globals["saasbits_view_as"] = self.view_as_html
        app.before_request(self._read_only)
        app.extensions["saasbits_flask"] = self  # saasbits_flask's helpers (has, current_user...) find it here
        app.extensions["saasbits_embedded"] = self

        # events, in-process
        if accounts.config["SAASBITS_ACCOUNT_DELETED_EVENT"]:
            self.store.on("user_deleting", lambda uid: self._hook(self.on_account_deleted, uid))
        self.store.on_entitlements(self._entitlements_changed)
        self.services.family_listeners.append(self._family_changed)

        app.cli.add_command(_AccountsCommands(self))

    # ------------------------------------------------------------------ events
    def _hook(self, fn: Callable[..., Any] | None, *args: Any) -> None:
        """Calls a product's hook inside the product's own app context (current_app is the product's app)."""
        if fn is None:
            return
        with self.app.app_context():
            try:
                fn(*args)
            except Exception:  # the change that called it goes on; the product logs and repairs its own side
                self.app.logger.exception("saasbits hook %s failed", getattr(fn, "__name__", fn))

    def _entitlements_changed(self, user_ids: list[str], _reason: str) -> None:
        for uid in user_ids:
            self._hook(self.on_entitlements_changed, uid)

    def _family_changed(self, family_id: str, _reason: str) -> None:
        if self.on_family_changed is None:
            return
        for parent in self.store.families.parents(family_id):
            self._hook(self.on_family_changed, parent["id"], family_id)

    # ------------------------------------------------------------------ addresses
    def accounts_url(self, page: str = "") -> str:
        """A saasbits page's path, e.g. accounts_url("account") -> /accounts/account."""
        return self.accounts_path + ("/" + page.lstrip("/") if page else "/")

    def url(self, path: str) -> str:
        return self.external_url + path

    def login_url(self, next: str = "/", login_hint: str | None = None, prompt: str | None = None) -> str:  # noqa: A002
        """This app's sign-in address (a path) that comes back to `next`, as in saasbits_flask."""
        q = {"next": safe_next(next) or "/"}
        if login_hint:
            q["hint"] = login_hint
        if prompt:
            q["prompt"] = prompt
        return self.login_path + "?" + urlencode(q)

    def family_page_url(self, return_to: str | None = None) -> str:
        """saasbits' family page with a "Back to <this app>" link to `return_to` (a path of this app; default the
        current request's)."""
        if return_to is None:
            path = safe_next(request.full_path.rstrip("?")) if has_request_context() else None
        else:
            path = safe_next(return_to)
        return self.accounts_url("family") + "?" + urlencode({"return_to": path or "/"})

    # ------------------------------------------------------------------ sign-up invitations (invite-only mode)
    def _mail_context(self) -> Any:
        """A request context of the accounts app at the product's public address: mailed links come out as
        <SAASBITS_EXTERNAL_URL><accounts path>/..., whatever request (or none) the product is serving."""
        return self.accounts.test_request_context("/", base_url=self.external_url + self.accounts_path)

    def invite_signup(self, email: str, invited_by: str | None = None) -> dict[str, Any]:
        """Invites `email` to sign up (what the admin console's Invitations tab does, for a product's own admin
        page): an invitation bound to that address, mailed with its one-time link (<accounts>/join/<token>). An open
        invitation to the same address stops working. `invited_by` is the inviting account's email (optional, for
        the audit). -> {"id", "email", "expires_at"}; ValueError for an address that is not valid."""
        from .views.auth import clean_email, valid_email
        from .web import audit, link, send_mail

        email = clean_email(email)
        if not valid_email(email):
            raise ValueError("not a valid email address")
        by = self.store.user_by_email(clean_email(invited_by)) if invited_by else None
        raw, h = security.new_token()
        with self._mail_context():
            inv_id = self.store.invite_add(
                None, email, "member", None, h, by["id"] if by else None, security.INVITE_DAYS
            )
            send_mail(email, "site_invite", link=link("auth.join", token=raw), days=security.INVITE_DAYS)
            audit("site_invite_sent", actor_id=by["id"] if by else None, detail=email, ip=None)
        inv = next((i for i in self.store.invites_open(None) if i["id"] == inv_id), None)
        return {"id": inv_id, "email": email, "expires_at": inv["expires_at"] if inv else None}

    def signup_invites(self) -> list[dict[str, Any]]:
        """The open sign-up invitations, newest first, each {"id", "email", "created_at", "expires_at",
        "invited_by_email"}."""
        keep = ("id", "email", "created_at", "expires_at", "invited_by_email")
        return [{k: i.get(k) for k in keep} for i in self.store.invites_open(None)]

    def revoke_signup_invite(self, invite_id: int, revoked_by: str | None = None) -> bool:
        """Stops an open sign-up invitation's link. -> False when it was not open (or is not a sign-up invitation)."""
        if not any(i["id"] == invite_id for i in self.store.invites_open(None)):
            return False
        done = self.store.invite_close(invite_id, accepted=False)
        if done:
            by = self.store.user_by_email(revoked_by.strip().lower()) if revoked_by else None
            self.store.audit("invite_revoked", actor_id=by["id"] if by else None)
        return done

    # ------------------------------------------------------------------ the routes
    def _login_view(self) -> Any:
        q = {"next": safe_next(request.args.get("next")) or "/"}
        hint = str(request.args.get("hint") or request.args.get("login_hint") or "").strip()
        if hint == "child":
            q["hint"] = "child"
        if request.args.get("prompt") in ("login", "consent"):
            q["prompt"] = request.args["prompt"]
        return redirect(self.accounts_url("start") + "?" + urlencode(q))

    def _logout_view(self) -> Any:
        """GET: a page asking to confirm. POST, with this library's CSRF token: the session ends (here and on
        saasbits' pages: it is the same session)."""
        rec = self.record()
        after = self.after_logout_path
        if request.method == "GET":
            if not rec:
                return redirect(after)
            page = (
                '<!doctype html><html><head><meta charset="utf-8"><title>Sign out</title></head><body>'
                f'<form method="post" action="{escape(self.logout_path)}">'
                f'<input type="hidden" name="{CSRF}" value="{escape(csrf_token())}">'
                '<p>Sign out?</p><button type="submit">Sign out</button></form></body></html>'
            )
            return Response(page, mimetype="text/html", headers={"Cache-Control": "no-store"})
        if not session.get(CSRF) or not security.same(request.form.get(CSRF) or "", session.get(CSRF) or ""):
            abort(400, description="The form expired. Please try again.")
        return self.logout_response()

    def logout_response(self, next: str | None = None) -> Response:  # noqa: A002
        """Signs the browser out and returns the redirect to `next` (a path of this app; default
        SAASBITS_AFTER_LOGOUT_PATH). saasbits_flask.logout_response() in either mode; call it from a POST view that
        checks a CSRF token."""
        self.end_local_session()
        return redirect(safe_next(next) or self.after_logout_path)

    # ------------------------------------------------------------------ the session
    def _end(self, resp: Response) -> Response:
        if g.get("_saasbits_drop_cookie"):
            cfg = self.accounts.config
            resp.delete_cookie(
                self.cookie_name,
                path="/",
                domain=cfg.get("SESSION_COOKIE_DOMAIN") or None,
                secure=bool(cfg["SESSION_COOKIE_SECURE"]),
                httponly=True,
                samesite=cfg["SESSION_COOKIE_SAMESITE"],
            )
        return resp

    def _signed_here(self, raw: str) -> bool:
        """The cookie carries this install's signature (old or not). A cookie of the same name that another app on
        the host signed (an accounts server, another product) is not ours: it is ignored, never deleted."""
        try:
            self.accounts.session_interface.get_signing_serializer(self.accounts).loads(raw)  # type: ignore[union-attr]
        except BadSignature:
            return False
        return True

    def _open(self) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]] | None:
        """(the saasbits session, the member, the session's server record) when the cookie is good, else None."""
        raw = request.cookies.get(self.cookie_name)
        if not raw or not self._signed_here(raw):
            return None
        sess = self.accounts.session_interface.open_session(self.accounts, request)  # checks signature and age
        uid = (sess or {}).get("uid")
        if not uid:
            # nobody signed in: the cookie holds saasbits' own state from before a sign-in (the CSRF token of an open
            # sign-in form, an invitation); a request to the product's own pages must not delete it
            return None
        user = self.store.user(uid)
        if not user or user["status"] != "active" or (user["session_epoch"] or 0) != sess.get("ep", 0):
            g._saasbits_drop_cookie = True  # switched off, deleted, or signed out everywhere
            return None
        row = self.store.session(sess.get("sid"))
        if not session_alive(row, user["id"], self.accounts.config):
            g._saasbits_drop_cookie = True  # signed out (a copy of the cookie), unknown, idle too long or too old
            return None
        return dict(sess), user, row  # type: ignore[return-value]

    def _read(self) -> tuple[str, dict[str, Any]] | None:
        opened = self._open()
        if not opened:
            return None
        sess, user, row = opened
        self.catalog.sync_folder()  # cheap unless a manifest file changed (as on saasbits' own pages)
        if self.require_verified_email and user.get("kind") != "child" and not user["email_verified_at"]:
            return None  # signed in on saasbits' pages, but this app only takes confirmed addresses
        from .db import utcnow

        if row["last_seen_at"] < utcnow() - _seconds(SESSION_TOUCH_SECONDS):
            self.store.session_touch(row["sid"])
        acting = self._acting(user, sess)
        g._saasbits_acting = acting
        g._saasbits_admin_csrf = sess.get("csrf") if self._super_admin(user) else None
        if not acting:
            return row["sid"], self._record(user, row["sid"], sess)
        if acting["mode"] == "person":
            rec = self._record(self.store.user(acting["user"]), row["sid"], sess)  # type: ignore[arg-type]
        elif acting["key"] == viewas.GUEST:
            return None  # signed out, as a visitor sees it
        else:
            rec = self._record(user, row["sid"], sess)
            rec["entitlements"] = viewas.preview_entitlements(self.catalog, self.product, acting["key"])
            rec["claims_version"] = claims_mod.claims_version(rec)
        rec["acting"] = acting
        return row["sid"], rec

    def _super_admin(self, user: dict[str, Any]) -> bool:
        return roles_mod.is_super_admin(user, self.accounts.config["SAASBITS_SUPER_ADMIN_EMAILS"])

    def _acting(self, user: dict[str, Any], sess: dict[str, Any]) -> dict[str, Any] | None:
        """The View as in force for this session (viewas.py), or None. Only ever a super admin's."""
        if not (sess.get("act") or sess.get("act_user")) or not self._super_admin(user):
            return None
        emails = self.accounts.config["SAASBITS_SUPER_ADMIN_EMAILS"]
        if sess.get("act_user"):
            if not viewas.target_ok(self.store, user, sess["act_user"], emails):
                return None
            target = self.store.user(sess["act_user"])
            return {"mode": "person", "user": target["id"], "label": target["name"] or target["email"] or ""}  # type: ignore[index]
        key = sess["act"]
        if not viewas.valid_role(self.catalog, key):
            return None
        label = next((o["label"] for o in viewas.options(self.catalog, self.product) if o["key"] == key), "")
        return {"mode": "role", "key": key, "label": label or self._word("viewas.guest")}

    def viewing_as(self) -> dict[str, Any] | None:
        """{"mode": "role", "key", "label"} or {"mode": "person", "user", "label"} while a super admin views as
        someone else, else None."""
        if not has_request_context():
            return None
        self.record()
        return g.get("_saasbits_acting")

    def _read_only(self) -> Any:
        """Viewing as a member is read-only: the product's own routes refuse every change (sign-out excepted)."""
        if request.method in ("GET", "HEAD", "OPTIONS") or request.path == self.logout_path:
            return None
        acting = self.viewing_as()
        if acting and acting["mode"] == "person":
            return self._word("viewas.read_only"), 403
        return None

    def _word(self, key: str, **places: Any) -> str:
        places.setdefault(
            "brand", self.accounts.config.get("SAASBITS_APP_NAME") or self.accounts.config["SAASBITS_BRAND_NAME"]
        )
        return self.services.words.get(self.accounts.config["SAASBITS_LANGUAGE"], key, **places)

    def view_as_html(self) -> Markup:
        """For the product's layout, under its header: `{{ saasbits_view_as() }}`. While viewing as someone, a banner
        with "Back to super admin"; for a super admin otherwise, a small "View as" picker; for anyone else, nothing."""
        self.record()
        token = g.get("_saasbits_admin_csrf")
        if not token:
            return Markup("")
        action = escape(self.accounts_url("admin/view-as"))
        here = escape(request.full_path.rstrip("?") if request.method == "GET" else "/")
        hidden = (
            f'<input type="hidden" name="csrf" value="{escape(token)}"><input type="hidden" name="next" value="{here}">'
        )
        acting = g.get("_saasbits_acting")
        if acting:
            key = "viewas.banner_person" if acting["mode"] == "person" else "viewas.banner_role"
            return Markup(  # noqa: S704 (every value in it is escaped)
                '<div class="saasbits-view-as" role="status">'
                f"<span>{escape(self._word(key, label=acting['label']))}</span>"
                f'<form method="post" action="{action}">{hidden}<input type="hidden" name="stop" value="1">'
                f'<button type="submit">{escape(self._word("viewas.back"))}</button></form></div>'
            )
        opts = "".join(
            f'<option value="{escape(o["key"])}">{escape(self._option_label(o))}</option>'
            for o in viewas.options(self.catalog, self.product)
        )
        return Markup(  # noqa: S704 (every value in it is escaped)
            f'<form class="saasbits-view-as-pick" method="post" action="{action}">{hidden}'
            f'<label>{escape(self._word("viewas.picker_label"))} <select name="as">{opts}</select></label>'
            f'<button type="submit">{escape(self._word("viewas.go"))}</button></form>'
        )

    def _option_label(self, o: dict[str, str]) -> str:
        if o["kind"] == "guest":
            return self._word("viewas.guest")
        return self._word("viewas.option_" + o["kind"], name=o["label"])

    def _record(self, user: dict[str, Any], sid: str, sess: dict[str, Any]) -> dict[str, Any]:
        """The shape saasbits_flask keeps for a session, from the same claims the provider would give."""
        claims = claims_mod.member_claims(
            self.store,
            self.catalog,
            self.accounts.config["SAASBITS_SUPER_ADMIN_EMAILS"],
            user,
            self.scopes,
            self.product,
            sid=sid,
        )
        now = time.time()
        rec = {
            "sub": claims["sub"],
            "sid": sid,
            "user": {k: claims.get(k) for k in ("sub", "email", "email_verified", "name", "account_type", "age_group")},
            "entitlements": claims.get("entitlements"),
            "family": claims.get("family"),
            "signed_in_at": float(sess.get("at") or now),
            "last_seen_at": now,
            "checked_at": now,
        }
        rec["claims_version"] = claims_mod.claims_version(rec)
        return rec

    def record(self) -> dict[str, Any] | None:
        """The signed-in member's record ({"sub", "user", "entitlements", "family", ...}), or None."""
        if not has_request_context():
            return None
        found = g.get("_saasbits", _MISSING)
        if found is _MISSING:
            found = self._read()
            g._saasbits = found
        return found[1] if found else None

    def end_local_session(self) -> None:
        """Signs the browser out: the session's record on the server ends (so does every copy of the cookie)."""
        opened = self._open()
        if opened:
            sess, user, _row = opened
            self.store.session_end(sess["sid"])
            self.store.audit("logged_out", user_id=user["id"], ip=request.remote_addr)
        g._saasbits = None
        g._saasbits_drop_cookie = True

    def refresh_entitlements(self) -> dict[str, Any] | None:
        """The member's current entitlements, read again (library mode always reads them fresh on each request)."""
        g._saasbits = _MISSING
        rec = self.record()
        return rec["entitlements"] if rec else None

    def mark_stale(self, sub: str) -> int:
        """Nothing to mark: library mode reads every request's claims fresh. -> 0."""
        return 0


def _seconds(n: int) -> Any:
    from datetime import timedelta

    return timedelta(seconds=n)


class _AccountsCommands(click.Group):
    """`flask --app <product> saasbits ...`: saasbits' own commands, run in the accounts app's context."""

    def __init__(self, ext: SaasbitsEmbedded) -> None:
        super().__init__("saasbits", help="Accounts (saasbits, library mode): db upgrade, make-super-admin, ...")
        self.ext = ext

    def list_commands(self, ctx: click.Context) -> list[str]:
        return self.ext.accounts.cli.list_commands(ctx)

    def get_command(self, ctx: click.Context, cmd_name: str) -> click.Command | None:
        return self.ext.accounts.cli.get_command(ctx, cmd_name)

    def invoke(self, ctx: click.Context) -> Any:
        ctx.with_resource(self.ext.accounts.app_context())
        return super().invoke(ctx)


__all__ = ["SaasbitsEmbedded", "csrf_token"]
