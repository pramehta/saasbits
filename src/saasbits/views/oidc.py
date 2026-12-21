"""The OpenID Connect endpoints. Discovery and the JWKS are public and cacheable; the rest are no-store.

GET  /.well-known/openid-configuration   discovery
GET  /oauth/jwks.json                    the public signing keys (with retired ones until they expire)
GET  /oauth/authorize                    authorization code flow only; PKCE S256 required; consent for third parties
POST /oauth/token                        authorization_code and refresh_token (client_secret_basic / _post, or none)
GET  /oauth/userinfo                     claims for a bearer access token, with FRESH entitlements
POST /oauth/revoke                       RFC 7009
GET  /oauth/logout                       RP-initiated logout (id_token_hint + registered post_logout_redirect_uri)
GET  /api/entitlements                   the entitlements of a bearer access token's member, for its client's product
"""

from __future__ import annotations

import time
from typing import Any
from urllib.parse import parse_qs, urlsplit

from authlib.oauth2 import OAuth2Error
from authlib.oauth2.rfc6749 import InvalidScopeError, scope_to_list
from authlib.oidc.core.errors import ConsentRequiredError
from flask import (
    Blueprint,
    Response,
    abort,
    current_app,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from ..oidc.provider import Provider
from ..oidc.server import SCOPES, AuthUser
from ..web import _, allow_form_target, audit, csrf_exempt, sign_out, svc

bp = Blueprint("oidc", __name__)
public = Blueprint("oidc_public", __name__)
# prompt=login and max_age=0 ask for a new sign-in: only one made in the last few seconds (on the way here) counts.
# A larger max_age is honoured as given.
FRESH_SECONDS = 10


def provider() -> Provider:
    return svc().oidc


def _public_json(data: dict[str, Any]) -> Response:
    resp = jsonify(data)
    resp.headers["Cache-Control"] = "public, max-age=300"
    resp.headers["Access-Control-Allow-Origin"] = "*"
    return resp


@public.get("/.well-known/openid-configuration")
def discovery() -> Response:
    return _public_json(provider().metadata())


@public.get("/oauth/jwks.json")
def jwks() -> Response:
    return _public_json(provider().keys.jwks())


def _refused(error: OAuth2Error) -> Any:
    """A request that cannot be answered at a client's address (no valid redirect_uri): an error page here."""
    return render_template("oidc_error.html", error=error.error), 400


@bp.before_app_request
def _form_targets() -> None:
    """The sign-in and sign-up pages on the way to /oauth/authorize may end at the client's redirect_uri."""
    if request.endpoint not in ("auth.login", "auth.signup", "auth.verify"):
        return
    nxt = request.values.get("next") or ""
    if not nxt.startswith("/oauth/authorize?"):
        return
    q = parse_qs(urlsplit(nxt).query)
    client = provider().ostore.client((q.get("client_id") or [""])[0])
    uri = (q.get("redirect_uri") or [""])[0]
    if client and uri in client["redirect_uris"]:
        allow_form_target(uri)


def _scope_words(scopes: list[str], client: dict[str, Any]) -> list[str]:
    product = provider().catalog.product(client["product_id"]) if client.get("product_id") else None
    out = []
    for s in scopes:
        if s == "entitlements" and not product:
            continue
        out.append(_(f"oidc.scope_{s}", product=product.name if product else ""))
    return out


@bp.route("/oauth/authorize", methods=["GET", "POST"])
def authorize() -> Any:
    p, user = provider(), g.user
    now = int(time.time())
    end_user = AuthUser(user, session.get("sid") or "", session.get("at") or now) if user else None
    try:
        grant = p.server.get_consent_grant(end_user=end_user)
    except OAuth2Error as e:
        return p.server.handle_error_response(None, e) if e.redirect_uri else _refused(e)
    req = grant.request
    state = req.payload.state
    scopes = scope_to_list(req.scope) or []
    if "openid" not in scopes:
        err = InvalidScopeError("The openid scope is required.", redirect_uri=grant.redirect_uri, state=state)
        return p.server.handle_error_response(None, err)
    prompts = (req.payload.data.get("prompt") or "").split()
    max_age = str(req.payload.data.get("max_age") or "")
    if user:
        age = now - int(session.get("at") or 0)
        stale = ("login" in prompts and age > FRESH_SECONDS) or (
            max_age.isdigit() and age > max(int(max_age), FRESH_SECONDS)
        )
        if stale and request.method == "GET":
            sign_out()  # a fresh sign-in was asked for: this session ends, and the next one starts
            user = None
    # login_hint=child (OpenID Connect's login_hint): the product expects a child, e.g. a player on a parent's device.
    # The sign-in opens in player mode; an adult already signed in here is not used silently.
    child_hint = req.payload.data.get("login_hint") == "child" and bool(current_app.config["SAASBITS_FAMILIES"])
    if user and child_hint and user.get("kind") != "child" and request.method == "GET":
        if "none" in prompts:  # no page may be shown: the product hears that a sign-in is needed
            err = OAuth2Error(error="login_required", redirect_uri=grant.redirect_uri, state=state)
            return p.server.handle_error_response(None, err)
        return redirect(url_for("auth.login", mode="child", next=request.full_path))
    if not user:
        if request.method != "GET":
            return _refused(OAuth2Error(error="login_required"))
        return redirect(url_for("auth.login", next=request.full_path, mode="child" if child_hint else None))
    client = grant.client.row
    if p.require_verified and user.get("kind") != "child" and not user["email_verified_at"]:
        # SAASBITS_OIDC_REQUIRE_VERIFIED_EMAIL: a product never gets an adult whose address nobody proved
        audit("oidc_unverified_refused", user_id=user["id"], detail=client["id"])
        if "none" in prompts:
            err = OAuth2Error(error="access_denied", redirect_uri=grant.redirect_uri, state=state)
            return p.server.handle_error_response(None, err)
        return render_template("verify_first.html", client=client), 403
    if not p.child_may_use(user, client):  # a child, a third-party app, no parent's approval yet
        audit("oidc_child_needs_approval", user_id=user["id"], detail=client["id"])
        if "none" in prompts:
            err = OAuth2Error(error="access_denied", redirect_uri=grant.redirect_uri, state=state)
            return p.server.handle_error_response(None, err)
        return render_template("ask_parent.html", client=client), 403
    if request.method == "POST" and user.get("kind") == "child":
        abort(403)  # a child never answers a consent screen: their parent's approval stands for it
    if request.method == "POST":
        if request.form.get("decision") != "allow":
            audit("oidc_consent_refused", user_id=user["id"], detail=client["id"])
            return p.server.create_authorization_response(grant=grant, grant_user=None)
        p.ostore.consent_put(user["id"], client["id"], req.scope)
        audit("oidc_consent_given", user_id=user["id"], detail=f"{client['id']}: {req.scope}")
    elif not client["first_party"] and user.get("kind") != "child":
        have = p.ostore.consent(user["id"], client["id"])
        covered = bool(have) and set(scopes) <= set(have["scope"].split())  # type: ignore[index]
        if not covered or "consent" in prompts:
            if "none" in prompts:
                err = ConsentRequiredError(redirect_uri=grant.redirect_uri, state=state)
                return p.server.handle_error_response(None, err)
            allow_form_target(grant.redirect_uri)
            return render_template(
                "consent.html", client=client, items=_scope_words(scopes, client), action=request.full_path
            )
    resp = p.server.create_authorization_response(grant=grant, grant_user=end_user)
    if "code=" in (resp.headers.get("Location") or ""):
        audit("oidc_signed_in", user_id=user["id"], detail=client["id"])
    return resp


@bp.post("/oauth/token")
@csrf_exempt
def token() -> Any:
    return provider().server.create_token_response()


@bp.post("/oauth/revoke")
@csrf_exempt
def revoke() -> Any:
    return provider().server.create_endpoint_response("revocation")


def _bearer(scopes: list[str]) -> tuple[Any, dict[str, Any] | None, Any]:
    """(the access token, its member, None) or (None, None, the error response)."""
    p = provider()
    try:
        tok = p.protector.acquire_token(scopes)
    except OAuth2Error as e:
        return None, None, p.server.handle_error_response(None, e)
    user = p.store.user(tok.row["user_id"])
    if not user or user["status"] != "active":
        resp = jsonify(error="invalid_token")
        resp.status_code = 401
        resp.headers["WWW-Authenticate"] = 'Bearer error="invalid_token"'
        return None, None, resp
    return tok, user, None


@bp.route("/oauth/userinfo", methods=["GET", "POST"])
@csrf_exempt
def userinfo() -> Any:
    tok, user, err = _bearer(["openid"])
    if err is not None:
        return err
    return jsonify(provider().claims(user, tok.scope, provider().ostore.client(tok.row["client_id"])))  # type: ignore[arg-type]


@bp.get("/api/entitlements")
def entitlements() -> Any:
    """The member's entitlements in the product of the client the access token was given to."""
    tok, user, err = _bearer(["entitlements"])
    if err is not None:
        return err
    ent = provider().entitlements(user, provider().ostore.client(tok.row["client_id"]))  # type: ignore[arg-type]
    if ent is None:
        return jsonify(error="no_product"), 404
    return jsonify(ent)


def _after_logout(target: str | None) -> Any:
    return redirect(target) if target else render_template("logged_out.html")


@bp.route("/oauth/logout", methods=["GET", "POST"])
@csrf_exempt
def end_session() -> Any:
    """RP-initiated logout. Redirects only to a post_logout_redirect_uri registered for the client named by a valid
    id_token_hint. Without a hint for the member signed in here, the member is asked first."""
    p = provider()
    try:
        req = p.server.validate_endpoint_request("end_session")
    except OAuth2Error as e:
        return _refused(e)
    claims = req.id_token_claims
    if claims is not None and claims.get("iss") != p.issuer():
        return _refused(OAuth2Error(error="invalid_request"))
    target = req.redirect_uri
    user = g.user
    if user and (claims is None or claims.get("sub") != user["id"]):
        session["logout_to"] = target
        allow_form_target(target)
        client = req.client.row if req.client else None
        return render_template("logout_confirm.html", client=client)
    if user:
        sign_out()
    return _after_logout(target)


@bp.post("/oauth/logout/confirm")
def end_session_confirm() -> Any:
    target = session.pop("logout_to", None)
    if request.form.get("decision") != "yes":
        return redirect(url_for("home"))
    sign_out()
    return _after_logout(target)


__all__ = ["bp", "public", "SCOPES"]
