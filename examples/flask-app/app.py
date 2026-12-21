"""Acme Notes: an example product whose members sign in with saasbits, through saasbits-flask.

The same product code runs both ways (SAASBITS_MODE): "server" (the default) signs members in through a saasbits
accounts server with OpenID Connect; "library" runs saasbits inside this app, with its pages under /accounts and its
own accounts database. Only the settings differ.

Pages: / (anyone), /share (needs the feature notes.share), /editor (needs the product role editor), /refresh (asks
saasbits for the member's current entitlements, then goes back), /family (a parent's children, with "play as"),
/kids (children only: a child signed in with their own login, or a parent playing as one of their children).

The app asks for the `family` scope. Its data (a pretend "notes" store) is keyed by the saasbits `sub`: a child's
data under the child's sub, also when a parent plays as the child on a shared device. When saasbits says an account
was deleted, the app deletes that sub's data (on_account_deleted).

Settings, from the environment (Flask's FLASK_ prefix) or create_app(config):
    FLASK_SECRET_KEY               signs this app's session cookie
    FLASK_SAASBITS_EXTERNAL_URL    this app's address, e.g. https://notes.example.com
  server mode (the default):
    FLASK_SAASBITS_ISSUER          e.g. https://accounts.example.com
    FLASK_SAASBITS_CLIENT_ID       from `saasbits clients add`
    FLASK_SAASBITS_CLIENT_SECRET
  library mode:
    FLASK_SAASBITS_MODE=library
    FLASK_SAASBITS_PRODUCT=notes   the product whose features the members get
    FLASK_SAASBITS_MANIFESTS       a folder of product manifests (tests/fixtures/manifests has notes.json)
    FLASK_SAASBITS_DATABASE_URL    the accounts database (default: instance/saasbits.db)

Run: flask --app app:create_app run --port 8001
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from flask import Flask, abort, redirect, render_template, request, session

from saasbits_flask import (
    child,
    children,
    connect,
    current_user,
    entitlements,
    family,
    feature_required,
    has,
    is_child,
    limit,
    login_required,
    refresh_entitlements,
    role,
    role_required,
)
from saasbits_flask.auth import safe_next


def create_app(config: dict[str, Any] | None = None) -> Flask:
    app = Flask(__name__, root_path=str(Path(__file__).resolve().parent))
    app.config.update(SESSION_COOKIE_NAME="acme_notes_session", SESSION_COOKIE_SAMESITE="Lax")
    app.config.from_prefixed_env()
    app.config.update(config or {})
    app.config.setdefault("SAASBITS_SCOPES", "openid email profile entitlements family offline_access")
    notes: dict[str, list[str]] = {}  # the app's own data, keyed by the saasbits sub (a database in a real app)
    app.extensions["acme_notes"] = notes
    auth = connect(  # SAASBITS_MODE picks the accounts server (default) or library mode
        app, transport=app.config.get("SAASBITS_TRANSPORT"), on_account_deleted=lambda sub: notes.pop(sub, None)
    )
    app.extensions["acme_auth"] = auth

    def player() -> dict[str, Any] | None:
        """Who is playing: a child signed in with their own login, or the child a parent chose to play as."""
        u = current_user()
        if is_child(u):
            return {"sub": u["sub"], "name": u["name"], "age_group": u.get("age_group")}  # type: ignore[index]
        return child(session.get("playing_as"))  # checked against the parent's own token on every request

    @app.context_processor
    def helpers() -> dict[str, Any]:
        return {
            "user": current_user(),
            "has": has,
            "role": role,
            "limit": limit,
            "ent": entitlements(),
            "is_child": is_child(),
            "family": family(),
            "children": children(),
            "player": player(),
        }

    @app.get("/")
    def home() -> str:
        return render_template("home.html")

    @app.get("/share")
    @feature_required("notes.share")
    def share() -> str:
        return render_template("share.html")

    @app.get("/editor")
    @role_required("editor")
    def editor() -> str:
        return render_template("editor.html")

    @app.get("/refresh")
    def refresh() -> Any:
        refresh_entitlements()
        return redirect(safe_next(request.args.get("next")) or "/")

    @app.get("/family")
    @login_required
    def family_page() -> Any:
        if is_child():
            return redirect("/kids")
        return render_template("family.html")

    @app.post("/play/<sub>")
    @login_required
    def play_as(sub: str) -> Any:
        if not child(sub):  # only one of this parent's own children
            abort(404)
        session["playing_as"] = sub
        return redirect("/kids")

    @app.post("/play/stop")
    def play_stop() -> Any:
        session.pop("playing_as", None)
        return redirect("/family")

    @app.route("/kids", methods=["GET", "POST"])
    @login_required
    def kids() -> Any:
        p = player()
        if not p:
            abort(403, description="children only")
        if request.method == "POST" and (request.form.get("note") or "").strip():
            notes.setdefault(p["sub"], []).append(request.form["note"].strip()[:200])
        return render_template("kids.html", notes=notes.get(p["sub"], []))

    @app.errorhandler(403)
    def forbidden(e: Any) -> tuple[str, int]:
        return render_template("forbidden.html", why=str(e.description or "")), 403

    return app
