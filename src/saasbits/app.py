"""The app factory."""

from __future__ import annotations

import re
from datetime import timedelta
from pathlib import Path
from typing import Any

from flask import Flask, Response, abort, g, redirect, render_template, request, send_from_directory, url_for
from flask.globals import request_ctx
from flask.sessions import SecureCookieSession, SecureCookieSessionInterface
from itsdangerous import BadSignature
from werkzeug.exceptions import HTTPException

from . import billing as billing_mod
from . import config as config_mod
from . import mail as mail_mod
from . import security
from . import theme as theme_mod
from .catalog import Catalog
from .db import make_engine
from .i18n import Translations
from .plans import ID_RE
from .store import Store
from .web import Services, _, install

DEFAULT_CSP = (
    "default-src 'self'; img-src 'self' data: https:; style-src 'self'; script-src 'self'; "
    "form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'"
)
HEX = re.compile(r"^#[0-9a-fA-F]{3,8}$")


# Tests and debug mode only, when SAASBITS_BASE_URL is not set: the address used, and the local names served.
DEV_BASE_URL = {"testing": "http://localhost", "debug": "http://127.0.0.1:5000"}
DEV_HOSTS = ["localhost", "127.0.0.1", "::1"]


def _check_addresses(app: Flask, cfg: dict[str, Any], production: bool) -> None:
    """SAASBITS_BASE_URL is required in production: every mailed link and the OpenID Connect issuer come from it,
    never from the request's Host header. Requests for any other host are refused (Flask's TRUSTED_HOSTS: the
    base URL's host, the issuer's, and SAASBITS_TRUSTED_HOSTS)."""
    from urllib.parse import urlsplit

    base = (cfg["SAASBITS_BASE_URL"] or "").rstrip("/")
    hosts: list[str] = []
    if not base:
        if production:
            raise RuntimeError("SAASBITS_BASE_URL is not set, e.g. https://accounts.example.com (see README)")
        base = DEV_BASE_URL["testing" if cfg.get("TESTING") else "debug"]
        hosts += DEV_HOSTS
    for url in (base, cfg["SAASBITS_OIDC_ISSUER"]):
        p = urlsplit(url or "")
        if url and (p.scheme not in ("http", "https") or not p.hostname):
            raise RuntimeError(f"not a full http(s) address: {url}")
        if p.hostname:
            hosts.append(p.hostname)
    app.config["SAASBITS_BASE_URL"] = base
    app.config["TRUSTED_HOSTS"] = list(dict.fromkeys(hosts + list(cfg["SAASBITS_TRUSTED_HOSTS"])))


class _OwnCookieOnly(SecureCookieSessionInterface):
    """Library mode's session cookie: one that this install did not sign (an accounts server or another product on
    the same host, whose cookies the browser shares across ports) is never deleted. Only a sign-in here, or a page
    that must keep its own state, writes the cookie."""

    def open_session(self, app: Flask, request: Any) -> SecureCookieSession | None:
        sess = super().open_session(app, request)
        raw = request.cookies.get(self.get_cookie_name(app))
        if sess is not None and raw and not sess:
            serializer = self.get_signing_serializer(app)
            try:
                if serializer is not None:
                    serializer.loads(raw)
            except BadSignature:
                sess.foreign = True  # type: ignore[attr-defined]
        return sess

    def save_session(self, app: Flask, session: Any, response: Response) -> None:
        if getattr(session, "foreign", False) and not session:
            return  # not ours and nothing to keep: leave the other app's cookie alone
        super().save_session(app, session, response)


def create_app(config: dict[str, Any] | None = None) -> Flask:
    """A saasbits app. `config` overrides settings from the environment (config.py); it may also carry objects:
    SAASBITS_MAILER (a mailer), SAASBITS_CAPTCHA (an object with html() and verify(form, ip)),
    SAASBITS_GOOGLE_CLAIMS (tests: code -> the id_token's claims), SAASBITS_RATE_LIMITS ({name: (limit, seconds)}),
    SAASBITS_LIMITER_FACTORY ((limit, seconds) -> RateLimiter; else SAASBITS_RATE_LIMITER "db" or "memory"),
    SAASBITS_CONTENT_DIR (a folder of extra wording),
    SAASBITS_BILLING ("mock", or a billing provider: an object, or a class taking the catalog),
    SAASBITS_BACKCHANNEL_SENDER (a callable (url, logout_token) -> HTTP status, for back-channel logout).

    Library mode (saasbits.embed builds the app this way, to mount it inside a product's own app): SAASBITS_EMBEDDED
    true, SAASBITS_EMBED_PREFIX the path it is mounted under (e.g. /accounts), SAASBITS_APP_NAME the product's name.
    There is no OpenID Connect provider then (no /oauth endpoints, clients, signing keys or back-channel notices)."""
    cfg = config_mod.load(config)
    embedded = bool(cfg.get("SAASBITS_EMBEDDED"))
    app = Flask(__name__, instance_relative_config=True)
    app.config.update(cfg)
    app.config.setdefault("SAASBITS_CSP", DEFAULT_CSP)
    theme_mod.install(app, cfg)  # a host product's templates, files, stylesheets and template variables (theme.py)
    captcha = cfg.get("SAASBITS_CAPTCHA")
    if captcha is None and cfg.get("SAASBITS_TURNSTILE_SITE_KEY") and cfg.get("SAASBITS_TURNSTILE_SECRET"):
        from . import turnstile

        captcha = turnstile.Turnstile(cfg["SAASBITS_TURNSTILE_SITE_KEY"], cfg["SAASBITS_TURNSTILE_SECRET"])
        app.config["SAASBITS_CSP"] = theme_mod.extend_csp(app.config["SAASBITS_CSP"], turnstile.CSP)
    app.extensions["saasbits_blocked_domains"] = security.load_blocked_domains(
        cfg.get("SAASBITS_BLOCKED_EMAIL_DOMAINS"), cfg.get("SAASBITS_BLOCKED_EMAIL_DOMAINS_FILE")
    )
    secret = cfg["SAASBITS_SECRET_KEY"]
    if not secret:
        if not cfg.get("TESTING"):
            raise RuntimeError("SAASBITS_SECRET_KEY is not set (see README: Configuration)")
        secret = "testing-only"  # noqa: S105 (tests only; a real app refuses to start without one)
    if not HEX.match(cfg["SAASBITS_BRAND_COLOR"]):
        raise RuntimeError("SAASBITS_BRAND_COLOR must be a hex colour such as #3559e0")
    production = not cfg.get("TESTING") and not app.debug
    _check_addresses(app, cfg, production)
    kek = cfg["SAASBITS_KEY_ENCRYPTION_KEY"]
    if production and not embedded and (not kek or kek == secret):  # the key encrypts OpenID Connect signing keys
        raise RuntimeError(
            "SAASBITS_KEY_ENCRYPTION_KEY must be set, and differ from SAASBITS_SECRET_KEY (see README: Configuration)"
        )
    if embedded:
        app.session_interface = _OwnCookieOnly()
    app.config.update(
        SECRET_KEY=secret,
        SESSION_COOKIE_NAME=cfg.get("SAASBITS_COOKIE_NAME", "saasbits_session"),
        SESSION_COOKIE_PATH="/",  # library mode: the product's app reads it too (see embed.py)
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=bool(cfg["SAASBITS_COOKIE_SECURE"]),
        PERMANENT_SESSION_LIFETIME=timedelta(days=int(cfg["SAASBITS_SESSION_DAYS"])),
        MAX_CONTENT_LENGTH=256 * 1024,
    )
    if int(cfg["SAASBITS_TRUST_PROXY"]):
        from werkzeug.middleware.proxy_fix import ProxyFix

        n = int(cfg["SAASBITS_TRUST_PROXY"])
        # X-Forwarded-Host is never trusted: links and the issuer come from SAASBITS_BASE_URL only
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=n, x_proto=n, x_host=0)  # type: ignore[method-assign]

    tiers = cfg["SAASBITS_TIERS"]
    if not tiers or len(set(tiers)) != len(tiers) or not all(ID_RE.match(t) for t in tiers):
        raise RuntimeError("SAASBITS_TIERS must be distinct names, lowest first, such as free,pro,elite")
    engine = make_engine(cfg["DATABASE_URL"])
    store = Store(engine)
    catalog = Catalog(store, tiers, cfg["SAASBITS_DEFAULT_PLAN"], cfg["SAASBITS_MANIFESTS"] or None)
    if cfg.get("SAASBITS_PRODUCT_FILE"):
        import contextlib

        from sqlalchemy.exc import SQLAlchemyError

        # no schema yet (before `saasbits db upgrade`): the next start applies the file
        with contextlib.suppress(SQLAlchemyError):
            catalog.load_product_file(cfg["SAASBITS_PRODUCT_FILE"])
    limits = {
        **security.DEFAULT_LIMITS,
        "invite_day": (max(1, int(cfg["SAASBITS_INVITES_PER_DAY"])), 24 * 3600),  # invitations per member per day
        **(cfg.get("SAASBITS_RATE_LIMITS") or {}),
    }
    factory = cfg.get("SAASBITS_LIMITER_FACTORY")
    kind = (cfg["SAASBITS_RATE_LIMITER"] or ("memory" if cfg.get("TESTING") else "db")).lower()
    if kind not in ("db", "memory"):
        raise RuntimeError("SAASBITS_RATE_LIMITER must be db or memory")

    def limiter(name: str, n: int, w: int) -> security.RateLimiter:
        if factory:
            return factory(n, w)
        if kind == "db":
            return security.DbRateLimiter(engine, name, n, w)
        return security.MemoryRateLimiter(n, w)

    extra = cfg.get("SAASBITS_CONTENT_DIR")
    app.extensions["saasbits"] = Services(
        store=store,
        mailer=mail_mod.from_config(cfg),
        words=Translations(extra=Path(extra) if extra else None),
        limiters={name: limiter(name, n, w) for name, (n, w) in limits.items()},
        captcha=captcha,
        catalog=catalog,
        billing=billing_mod.from_config(cfg["SAASBITS_BILLING"], catalog, cfg),
    )
    if embedded:
        app.config["APPLICATION_ROOT"] = str(cfg.get("SAASBITS_EMBED_PREFIX") or "/")
    else:
        from .oidc import Provider

        app.extensions["saasbits"].oidc = Provider(app, store, catalog)
    install(app)

    from .views import account, admin, api, auth, billing, families, google, orgs

    blueprints = [auth.bp, google.bp, account.bp, billing.bp, orgs.bp, families.bp, admin.bp, api.bp]
    if embedded:
        from .views import embedded as embedded_views

        blueprints.append(embedded_views.bp)
    else:
        from .views import oidc

        blueprints += [oidc.bp, oidc.public]
    for bp in blueprints:
        app.register_blueprint(bp)

    from .cli import register as register_cli

    register_cli(app, oidc=not embedded)

    @app.get("/")
    def home() -> Response:
        if not g.user:
            return redirect(url_for("auth.login"))
        return redirect(url_for("families.child_home") if g.user.get("kind") == "child" else url_for("account.page"))

    @app.get("/brand.css")
    def brand_css() -> Response:
        css = f":root{{--brand:{app.config['SAASBITS_BRAND_COLOR']};}}\n"
        resp = Response(css, mimetype="text/css")
        resp.headers["Cache-Control"] = "public, max-age=300"
        return resp

    @app.get(theme_mod.STATIC_PATH + "/<path:filename>")
    def theme_static(filename: str) -> Response:
        """The theme's own files (SAASBITS_STATIC_DIR): on saasbits' origin, so the CSP's 'self' covers them."""
        folder = app.config.get("SAASBITS_STATIC_DIR")
        if not folder:
            abort(404)
        return send_from_directory(Path(folder).resolve(), filename, max_age=300)

    @app.get("/healthz")
    def healthz() -> Response:
        return Response("ok", mimetype="text/plain")

    @app.errorhandler(HTTPException)
    def http_error(e: HTTPException) -> Any:
        code = e.code or 500
        if request_ctx.url_adapter is None:  # an untrusted Host header: no page can be built for it
            return Response(e.name, code, mimetype="text/plain")
        if request.accept_mimetypes.best == "application/json":
            return {"error": e.name}, code
        message = _(f"msg.error_{code}") if code in (400, 403, 404, 405, 410, 429) else _("msg.error_other")
        if code == 400 and e.description and not e.description.startswith("The browser"):
            message = e.description
        return render_template("error.html", code=code, message=message), code

    return app
