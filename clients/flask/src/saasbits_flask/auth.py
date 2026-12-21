"""The relying party: signs a Flask app's members in through saasbits with OpenID Connect.

Flow      /auth/login sends the browser to the provider with state, nonce and PKCE (S256); /auth/callback checks the
          state, exchanges the code (client_secret_basic, or PKCE alone for a public client) and checks the ID
          token: signature by the provider's JWKS (cached; fetched again when an unknown kid appears), alg RS256 or
          ES256, iss, aud (and azp), exp, iat and nonce.
Sessions  kept on the server (sessions.py) under a random key in the Flask session cookie; each record has the
          provider's sid and the member's sub, and is looked up on every request. A session ends after
          SAASBITS_SESSION_IDLE_SECONDS without a request (12 hours) and SAASBITS_SESSION_MAX_SECONDS after the
          sign-in (14 days), and is checked with the provider every SAASBITS_REVALIDATE_SECONDS (10 minutes):
          userinfo, refreshing the tokens when needed; an account switched off or deleted ends it. Expired records
          are purged hourly.
Refresh   new tokens are saved at once (before anything else is asked), under a per-session lock in this process
          and a compare-and-swap on the record's version `v` across processes: a worker that lost the race takes the
          winner's tokens instead of using a rotated refresh token (which the provider would treat as stolen).
Logout    /auth/logout: GET shows a confirmation page, POST (with this library's CSRF token) ends the local session
          and sends the browser to the provider's end_session_endpoint with id_token_hint;
          /auth/backchannel-logout receives the provider's logout tokens (signature, iss, aud, iat, jti not seen
          before, the back-channel event, no nonce) and ends the matching sessions.
Family    the same endpoint receives family-changed notices: a token shaped like a logout token whose events hold only
          "urn:saasbits:event:family-changed": {"family_id": ...}, for a parent `sub`. Nobody is signed out: that
          parent's sessions are marked stale (mark_stale: the next request reads userinfo again, so entitlements
          and the family claim are fresh), then on_family_changed(sub, family_id) is called when given.
Rights    and entitlements-changed notices: the same shape, events {"urn:saasbits:event:entitlements-changed": {}},
          for a member `sub` whose organizations, organization role or group, plans, product roles or super-admin
          flag changed. Nobody is signed out: that member's sessions are marked stale (the next request reads
          userinfo again), then on_entitlements_changed(sub) is called when given.
Family    family_page_url(return_to=None): the provider's family page, with a "Back to <app>" link to this app.
Hint      login_url(next, login_hint="child") or /auth/login?hint=child: the provider's sign-in opens in player
          (child) mode, and an adult already signed in there is asked first (a child on a parent's device).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from collections.abc import Callable
from functools import wraps
from html import escape
from typing import Any, TypeVar
from urllib.parse import quote, urlencode, urlsplit

from flask import Blueprint, Flask, Response, abort, current_app, g, has_request_context, redirect, request, session
from joserfc import jwt
from joserfc.errors import InvalidKeyIdError, JoseError
from joserfc.jwk import KeySet

from .sessions import MemorySessionStore, SessionStore, SQLiteSessionStore
from .transport import Transport, UrllibTransport

F = TypeVar("F", bound=Callable[..., Any])
EVENT = "http://schemas.openid.net/event/backchannel-logout"
ACCOUNT_DELETED = "urn:saasbits:event:account-deleted"  # also in a logout token's events: the account was deleted
FAMILY_CHANGED = "urn:saasbits:event:family-changed"  # alone in a notice's events: a parent's family changed
ENTITLEMENTS_CHANGED = "urn:saasbits:event:entitlements-changed"  # alone in a notice's events: what `sub` may use
ALGORITHMS = ["RS256", "ES256"]
DEFAULT_SCOPES = "openid email profile entitlements offline_access"
DISCOVERY_SECONDS = 3600
JWKS_SECONDS = 3600
JWKS_REFETCH_SECONDS = 30  # an unknown kid fetches the JWKS again, at most this often
LOGOUT_TOKEN_MAX_AGE = 600
KEY = "saasbits_key"  # in the Flask session: the server-side record's key
LOGIN = "saasbits_login"  # in the Flask session: state, nonce, PKCE verifier and where to go, during a sign-in
CSRF = "saasbits_csrf"  # in the Flask session and the logout form: this library's CSRF token
AFTER_LOGOUT = "saasbits_after_logout"  # in the Flask session: where logout_response(next) goes once signed out
IDLE_SECONDS = 12 * 3600
MAX_SECONDS = 14 * 86400
REVALIDATE_SECONDS = 600
RETRY_SECONDS = 60  # the provider could not be reached: the check is tried again after this
SEEN_WRITE_SECONDS = 60  # last_seen_at is written at most this often
PURGE_SECONDS = 3600
LOCK_STRIPES = 64


class SaasbitsError(Exception):
    """A response from the provider, or a token, that cannot be trusted. `status` is the provider's HTTP status when
    it answered (None when it could not be reached)."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


def _flag(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() not in ("", "0", "false", "no", "off")
    return bool(value)


def _v(record: dict[str, Any] | None) -> int:
    return int((record or {}).get("v") or 0)


def _same(a: Any, b: Any) -> bool:
    return hmac.compare_digest(str(a or "").encode(), str(b or "").encode())


def claims_fingerprint(rec: dict[str, Any]) -> str:
    """A short fingerprint of the claims a product sees ("user", "entitlements", "family"); the same function as
    saasbits.claims.claims_version, so both modes agree."""
    doc = {k: rec.get(k) for k in ("user", "entitlements", "family")}
    raw = json.dumps(doc, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def safe_next(target: str | None) -> str | None:
    """A path on this site, never another host."""
    if not target or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return None
    if any(ord(ch) < 32 for ch in target):
        return None
    p = urlsplit(target)
    return target if not p.scheme and not p.netloc else None


class SaasbitsAuth:
    """Settings come from the arguments or else from app.config:

    SAASBITS_ISSUER                   the provider's address (its discovery document must name the same issuer)
    SAASBITS_CLIENT_ID                the client id registered at the provider
    SAASBITS_CLIENT_SECRET            its secret (leave out for a public client)
    SAASBITS_SCOPES                   default "openid email profile entitlements offline_access"
    SAASBITS_EXTERNAL_URL             this app's public address, required (outside tests); the redirect URI is
                                      <external URL><redirect path> and must be registered exactly. Never taken
                                      from the request's Host header.
    SAASBITS_REDIRECT_PATH            default /auth/callback
    SAASBITS_LOGIN_PATH               default /auth/login
    SAASBITS_LOGOUT_PATH              default /auth/logout
    SAASBITS_BACKCHANNEL_PATH         default /auth/backchannel-logout (register <external URL><this> as the
                                      client's back-channel logout URI)
    SAASBITS_AFTER_LOGOUT_PATH        default / (register <external URL><this> as a post-logout redirect URI)
    SAASBITS_SESSION_DB               a SQLite file for the session store (default: in memory, one process)
    SAASBITS_REQUIRE_VERIFIED_EMAIL   default on: refuse a sign-in whose ID token has an `email` that is not
                                      `email_verified` (children have no email and are not refused)
    SAASBITS_SESSION_IDLE_SECONDS     default 43200 (12 hours without a request ends the session)
    SAASBITS_SESSION_MAX_SECONDS      default 1209600 (14 days after the sign-in the session ends)
    SAASBITS_REVALIDATE_SECONDS       default 600: how often a session is checked with the provider

    on_account_deleted                a callable (sub) -> None, called when saasbits says an account was deleted
                                      (a child removed by a parent, or anyone deleting their account): delete what
                                      the app keeps under that sub. Also SAASBITS_ON_ACCOUNT_DELETED in app.config.
    on_family_changed                 a callable (sub, family_id) -> None, called when saasbits says the family of
                                      the parent `sub` changed (a child paused or resumed, added or removed, renamed,
                                      their login changed). Before it runs, that parent's sessions here are already
                                      marked stale (mark_stale), so their next request reads the provider again.
                                      Also SAASBITS_ON_FAMILY_CHANGED in app.config.
    on_entitlements_changed           a callable (sub) -> None, called when saasbits says what the member `sub` may
                                      use changed (organizations, roles, plans, product roles, super-admin flag).
                                      Their sessions here are already marked stale before it runs. Also
                                      SAASBITS_ON_ENTITLEMENTS_CHANGED in app.config.
    """

    def __init__(
        self,
        app: Flask | None = None,
        *,
        transport: Transport | None = None,
        session_store: SessionStore | None = None,
        leeway: int = 60,
        on_account_deleted: Callable[[str], Any] | None = None,
        on_family_changed: Callable[[str, str], Any] | None = None,
        on_entitlements_changed: Callable[[str], Any] | None = None,
        **settings: Any,
    ) -> None:
        self.on_account_deleted = on_account_deleted
        self.on_family_changed = on_family_changed
        self.on_entitlements_changed = on_entitlements_changed
        self._stale: dict[str, float] = {}  # sub -> when it was marked stale (stores without mark_stale)
        self._given = {k.upper(): v for k, v in settings.items()}
        self.transport: Transport = transport or UrllibTransport()
        self.sessions: SessionStore | None = session_store
        self.leeway = leeway
        self._lock = threading.Lock()
        self._discovery: dict[str, Any] | None = None
        self._discovery_at = 0.0
        self._keys: KeySet | None = None
        self._keys_at = 0.0
        self._seen_jti: dict[str, float] = {}
        self._stripes = [threading.Lock() for _ in range(LOCK_STRIPES)]
        self._purged_at = 0.0
        if app is not None:
            self.init_app(app)

    # ------------------------------------------------------------------ setup
    def _setting(self, app: Flask, name: str, default: Any = None) -> Any:
        short = name.removeprefix("SAASBITS_")
        for value in (self._given.get(short), self._given.get(name), app.config.get(name)):
            if value not in (None, ""):
                return value
        return default

    def init_app(self, app: Flask) -> None:
        s = self._setting
        self.issuer = str(s(app, "SAASBITS_ISSUER", "")).rstrip("/")
        self.client_id = str(s(app, "SAASBITS_CLIENT_ID", ""))
        if not self.issuer or not self.client_id:
            raise RuntimeError("saasbits-flask needs SAASBITS_ISSUER and SAASBITS_CLIENT_ID")
        self.client_secret = s(app, "SAASBITS_CLIENT_SECRET") or None
        self.scopes = s(app, "SAASBITS_SCOPES", DEFAULT_SCOPES)
        self.external_url = str(s(app, "SAASBITS_EXTERNAL_URL", "")).rstrip("/")
        if not self.external_url:
            if not (app.testing or app.config.get("TESTING")):
                raise RuntimeError("saasbits-flask needs SAASBITS_EXTERNAL_URL, e.g. https://notes.example.com")
            self.external_url = "http://localhost"
        self.require_verified_email = _flag(s(app, "SAASBITS_REQUIRE_VERIFIED_EMAIL", True))
        self.idle_seconds = float(s(app, "SAASBITS_SESSION_IDLE_SECONDS", IDLE_SECONDS))
        self.max_seconds = float(s(app, "SAASBITS_SESSION_MAX_SECONDS", MAX_SECONDS))
        self.revalidate_seconds = float(s(app, "SAASBITS_REVALIDATE_SECONDS", REVALIDATE_SECONDS))
        self.redirect_path = s(app, "SAASBITS_REDIRECT_PATH", "/auth/callback")
        self.login_path = s(app, "SAASBITS_LOGIN_PATH", "/auth/login")
        self.logout_path = s(app, "SAASBITS_LOGOUT_PATH", "/auth/logout")
        self.backchannel_path = s(app, "SAASBITS_BACKCHANNEL_PATH", "/auth/backchannel-logout")
        self.after_logout_path = s(app, "SAASBITS_AFTER_LOGOUT_PATH", "/")
        self.on_account_deleted = self.on_account_deleted or app.config.get("SAASBITS_ON_ACCOUNT_DELETED")
        self.on_family_changed = self.on_family_changed or app.config.get("SAASBITS_ON_FAMILY_CHANGED")
        self.on_entitlements_changed = self.on_entitlements_changed or app.config.get(
            "SAASBITS_ON_ENTITLEMENTS_CHANGED"
        )
        if self.sessions is None:
            db = s(app, "SAASBITS_SESSION_DB")
            self.sessions = SQLiteSessionStore(db) if db else MemorySessionStore()
        bp = Blueprint("saasbits", __name__)
        bp.add_url_rule(self.login_path, "login", self._login_view)
        bp.add_url_rule(self.redirect_path, "callback", self._callback_view)
        bp.add_url_rule(self.logout_path, "logout", self._logout_view, methods=["GET", "POST"])
        backchannel = self._backchannel_view
        backchannel.__func__.csrf_exempt = True  # type: ignore[attr-defined]
        bp.add_url_rule(self.backchannel_path, "backchannel_logout", backchannel, methods=["POST"])
        app.register_blueprint(bp)
        app.before_request(self._load)
        app.jinja_env.globals["saasbits_csrf"] = csrf_token
        app.jinja_env.globals["saasbits_login_url"] = self.login_url
        app.jinja_env.globals["saasbits_family_page_url"] = self.family_page_url
        app.extensions["saasbits_flask"] = self

    def url(self, path: str) -> str:
        """An address of this app, always from SAASBITS_EXTERNAL_URL (never the request's Host header)."""
        return self.external_url + path

    # ------------------------------------------------------------------ the provider's documents
    def _request(self, method: str, url: str, **kw: Any) -> Any:
        try:
            return self.transport.request(method, url, **kw)
        except OSError as e:  # the provider cannot be reached
            raise SaasbitsError(f"{method} {url}: {e}") from e

    def _get_json(self, url: str) -> dict[str, Any]:
        r = self._request("GET", url)
        if r.status != 200:
            raise SaasbitsError(f"GET {url}: {r.status}", r.status)
        doc = r.json()
        if not isinstance(doc, dict):
            raise SaasbitsError(f"GET {url}: not a JSON object")
        return doc

    def discovery(self) -> dict[str, Any]:
        with self._lock:
            if self._discovery is None or time.monotonic() - self._discovery_at > DISCOVERY_SECONDS:
                doc = self._get_json(self.issuer + "/.well-known/openid-configuration")
                if doc.get("issuer") != self.issuer:
                    raise SaasbitsError("the discovery document names another issuer")
                self._discovery, self._discovery_at = doc, time.monotonic()
            return self._discovery

    def keyset(self, refresh: bool = False) -> KeySet:
        """The provider's public keys; fetched again when asked (an unknown kid), at most every 30 seconds."""
        jwks_uri = self.discovery()["jwks_uri"]
        with self._lock:
            age = time.monotonic() - self._keys_at
            if self._keys is None or age > JWKS_SECONDS or (refresh and age > JWKS_REFETCH_SECONDS):
                self._keys = KeySet.import_key_set(self._get_json(jwks_uri))
                self._keys_at = time.monotonic()
            return self._keys

    def _decode(self, token: str) -> Any:
        try:
            try:
                return jwt.decode(token, self.keyset(), algorithms=ALGORITHMS)
            except InvalidKeyIdError:
                return jwt.decode(token, self.keyset(refresh=True), algorithms=ALGORITHMS)
        except (JoseError, ValueError) as e:
            raise SaasbitsError(f"token refused: {e}") from e

    def _check(self, claims: dict[str, Any], **essential: Any) -> None:
        reg = jwt.JWTClaimsRegistry(
            leeway=self.leeway,
            iss={"essential": True, "value": self.issuer},
            aud={"essential": True, "value": self.client_id},
            iat={"essential": True},
            **{k: {"essential": True} for k in essential},
        )
        try:
            reg.validate(claims)
        except JoseError as e:
            raise SaasbitsError(f"token refused: {e}") from e
        aud = claims["aud"]
        if isinstance(aud, list) and len(aud) > 1 and claims.get("azp") != self.client_id:
            raise SaasbitsError("token refused: azp")

    def verify_id_token(self, token: str, nonce: str | None) -> dict[str, Any]:
        claims = dict(self._decode(token).claims)
        self._check(claims, sub=True, exp=True)
        if nonce is not None and not _same(claims.get("nonce"), nonce):
            raise SaasbitsError("token refused: nonce")
        return claims

    def verify_logout_token(self, token: str) -> dict[str, Any]:
        """A back-channel logout token's claims (its events have the back-channel logout event)."""
        claims = self.verify_backchannel_token(token)
        if not isinstance(claims["events"].get(EVENT), dict):
            raise SaasbitsError("logout token refused: events")
        return claims

    def verify_backchannel_token(self, token: str) -> dict[str, Any]:
        """A logout token, a family-changed or an entitlements-changed notice, checked the same way: signature, iss,
        aud, iat, a jti not seen before, no nonce, not too old; a logout token names a sid or sub, a family-changed
        notice a sub and a family_id, an entitlements-changed notice a sub."""
        claims = dict(self._decode(token).claims)
        self._check(claims, jti=True)
        events = claims.get("events")
        logout = isinstance(events, dict) and isinstance(events.get(EVENT), dict)
        family = isinstance(events, dict) and isinstance(events.get(FAMILY_CHANGED), dict)
        rights = isinstance(events, dict) and isinstance(events.get(ENTITLEMENTS_CHANGED), dict)
        if not (logout or family or rights):
            raise SaasbitsError("logout token refused: events")
        if family and not logout and not (claims.get("sub") and events[FAMILY_CHANGED].get("family_id")):
            raise SaasbitsError("family notice refused: sub or family_id")
        if rights and not logout and not claims.get("sub"):
            raise SaasbitsError("entitlements notice refused: sub")
        if "nonce" in claims or not (claims.get("sid") or claims.get("sub")):
            raise SaasbitsError("logout token refused: nonce, sid or sub")
        now = time.time()
        if now - float(claims["iat"]) > LOGOUT_TOKEN_MAX_AGE + self.leeway:
            raise SaasbitsError("logout token refused: too old")
        with self._lock:
            self._seen_jti = {j: t for j, t in self._seen_jti.items() if t > now}
            jti = str(claims["jti"])
            if jti in self._seen_jti:
                raise SaasbitsError("logout token refused: seen before")
            self._seen_jti[jti] = now + LOGOUT_TOKEN_MAX_AGE + 2 * self.leeway
        return claims

    def _token_request(self, data: dict[str, str]) -> dict[str, Any]:
        headers = {"Accept": "application/json"}
        if self.client_secret:
            pair = f"{quote(self.client_id, safe='')}:{quote(self.client_secret, safe='')}"
            headers["Authorization"] = "Basic " + base64.b64encode(pair.encode()).decode()
        else:
            data = {**data, "client_id": self.client_id}
        r = self._request("POST", self.discovery()["token_endpoint"], data=data, headers=headers)
        try:
            body = r.json() if r.body else {}
        except ValueError:
            body = {}
        if r.status != 200 or not isinstance(body, dict) or "access_token" not in body:
            err = body.get("error") if isinstance(body, dict) else None
            raise SaasbitsError(f"token endpoint answered {r.status} {err or ''}".strip(), r.status)
        return body

    # ------------------------------------------------------------------ the routes
    def login_url(self, next: str = "/", login_hint: str | None = None, prompt: str | None = None) -> str:  # noqa: A002
        """This app's sign-in address (a path) that comes back to `next`. login_hint="child": the provider's
        sign-in opens in player (child) mode, and an adult already signed in there is asked first."""
        q = {"next": safe_next(next) or "/"}
        if login_hint:
            q["hint"] = login_hint
        if prompt:
            q["prompt"] = prompt
        return self.login_path + "?" + urlencode(q)

    def family_page_url(self, return_to: str | None = None) -> str:
        """The provider's family page with a "Back to <this app>" link: <issuer>/family?return_to=<this app's
        external URL + path>. `return_to` is a path on this app (default: the current request's path and query,
        or "/" outside a request). saasbits shows the link only when this app is a first-party client whose
        registered redirect, post-logout or initiate-login URI has the same origin as SAASBITS_EXTERNAL_URL."""
        if return_to is None:
            path = safe_next(request.full_path.rstrip("?")) if has_request_context() else None
        else:
            path = safe_next(return_to)
        return self.issuer + "/family?" + urlencode({"return_to": self.url(path or "/")})

    def _login_view(self) -> Any:
        nxt = safe_next(request.args.get("next")) or "/"
        hint = str(request.args.get("hint") or request.args.get("login_hint") or "").strip()
        state, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(3))
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        session[LOGIN] = {"state": state, "nonce": nonce, "verifier": verifier, "next": nxt}
        params = {
            "response_type": "code",
            "client_id": self.client_id,
            "redirect_uri": self.url(self.redirect_path),
            "scope": self.scopes,
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        if request.args.get("prompt") in ("login", "consent"):
            params["prompt"] = request.args["prompt"]
        if hint and len(hint) <= 254 and hint.isprintable():
            params["login_hint"] = hint  # OpenID Connect's login_hint; saasbits acts on "child"
        return redirect(self.discovery()["authorization_endpoint"] + "?" + urlencode(params))

    def _callback_view(self) -> Any:
        want = session.pop(LOGIN, None)
        if not want or not _same(request.args.get("state"), want.get("state")):
            abort(400, description="The sign-in could not be matched to this browser. Please try again.")
        if request.args.get("error"):
            abort(403, description=f"Sign-in did not complete ({request.args['error']}).")
        code = request.args.get("code") or abort(400)
        try:
            tokens = self._token_request(
                {
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": self.url(self.redirect_path),
                    "code_verifier": want["verifier"],
                }
            )
            claims = self.verify_id_token(str(tokens.get("id_token") or ""), want["nonce"])
        except SaasbitsError as e:
            current_app.logger.warning("saasbits sign-in refused: %s", e)
            abort(400, description="The sign-in could not be completed. Please try again.")
        if self.require_verified_email and claims.get("email") and claims.get("email_verified") is not True:
            current_app.logger.warning("saasbits sign-in refused: the email address is not confirmed")
            abort(403, description="Please confirm your email address with the sign-in service, then try again.")
        now = time.time()
        record = {
            "sub": claims["sub"],
            "sid": claims.get("sid"),
            "user": {k: claims.get(k) for k in ("sub", "email", "email_verified", "name", "account_type", "age_group")},
            "entitlements": claims.get("entitlements"),
            "family": claims.get("family"),
            "id_token": tokens["id_token"],
            "access_token": tokens["access_token"],
            "access_expires_at": time.time() + float(tokens.get("expires_in") or 0),
            "refresh_token": tokens.get("refresh_token"),
            "signed_in_at": now,
            "last_seen_at": now,
            "checked_at": now,
            "v": 1,
        }
        record["claims_version"] = claims_fingerprint(record)
        old = session.pop(KEY, None)
        if old:
            self.sessions.delete(old)  # type: ignore[union-attr]
        key = secrets.token_urlsafe(32)
        self.sessions.put(key, record)  # type: ignore[union-attr]
        session[KEY] = key
        return redirect(want["next"])

    def _logout_view(self) -> Any:
        """GET: a page asking to confirm (a link or an image elsewhere cannot sign the member out). POST, with this
        library's CSRF token: the local session ends, then the provider's."""
        rec = self.record()
        after = self.url(self.after_logout_path)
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
        if not _same(request.form.get(CSRF), session.get(CSRF)) or not session.get(CSRF):
            abort(400, description="The form expired. Please try again.")
        return self.logout_response()

    def logout_response(self, next: str | None = None) -> Response:  # noqa: A002
        """Signs the browser out here and returns the redirect that also ends the provider's session (its
        end_session_endpoint with id_token_hint); the browser then comes back to SAASBITS_AFTER_LOGOUT_PATH (the
        registered post-logout address) and on to `next` (a path of this app) when given. The same call works in
        library mode (saasbits.embed). Call it from a POST view that checks a CSRF token."""
        rec = self.record()
        target = safe_next(next)
        after = self.url(self.after_logout_path)
        self.end_local_session()
        try:
            end = self.discovery().get("end_session_endpoint") if rec else None
        except SaasbitsError as e:  # signed out here; the provider's session ends on its own
            current_app.logger.warning("saasbits end-session address unavailable: %s", e)
            end = None
        if not rec or not end:
            return redirect(self.url(target) if target else after)
        if target and target != self.after_logout_path:
            session[AFTER_LOGOUT] = target  # picked up when the provider sends the browser back
        params = {"id_token_hint": rec["id_token"], "post_logout_redirect_uri": after, "client_id": self.client_id}
        return redirect(end + "?" + urlencode(params))

    def _backchannel_view(self) -> Any:
        headers = {"Cache-Control": "no-store"}
        try:
            claims = self.verify_backchannel_token(request.form.get("logout_token") or "")
        except SaasbitsError as e:
            current_app.logger.warning("back-channel logout refused: %s", e)
            return {"error": "invalid_request"}, 400, headers
        events = claims["events"]
        if not isinstance(events.get(EVENT), dict) and not isinstance(events.get(FAMILY_CHANGED), dict):
            sub = str(claims["sub"])  # an entitlements-changed notice: nobody is signed out
            self.mark_stale(sub)
            if self.on_entitlements_changed:
                try:
                    self.on_entitlements_changed(sub)
                except Exception:
                    current_app.logger.exception("on_entitlements_changed failed")
                    return {"error": "server_error"}, 500, headers
            return "", 200, headers
        if not isinstance(events.get(EVENT), dict):  # a family-changed notice: nobody is signed out
            sub, family_id = str(claims["sub"]), str(events[FAMILY_CHANGED]["family_id"])
            self.mark_stale(sub)
            if self.on_family_changed:
                try:
                    self.on_family_changed(sub, family_id)
                except Exception:
                    current_app.logger.exception("on_family_changed failed")
                    return {"error": "server_error"}, 500, headers
            return "", 200, headers
        if claims.get("sid"):
            self.sessions.delete_sid(str(claims["sid"]))  # type: ignore[union-attr]
        else:
            self.sessions.delete_sub(str(claims["sub"]))  # type: ignore[union-attr]
        if ACCOUNT_DELETED in claims["events"] and claims.get("sub"):
            self.sessions.delete_sub(str(claims["sub"]))  # type: ignore[union-attr]
            if self.on_account_deleted:
                try:
                    self.on_account_deleted(str(claims["sub"]))
                except Exception:  # the sessions are ended either way; the app logs its own failure
                    current_app.logger.exception("on_account_deleted failed")
                    return {"error": "server_error"}, 500, headers
        return "", 200, headers

    # ------------------------------------------------------------------ the session
    def mark_stale(self, sub: str) -> int:
        """Marks the member's sessions here stale: on their next request this app reads userinfo again (fresh
        entitlements and family claim), as refresh_entitlements() would. The session store's own mark_stale is used
        when it has one (every process sees it); otherwise this process remembers it. -> sessions marked (-1 when
        the store cannot say)."""
        mark = getattr(self.sessions, "mark_stale", None)
        if mark is not None:
            return int(mark(sub))
        with self._lock:
            self._stale[sub] = time.time()
        return -1

    def _lock_for(self, key: str) -> threading.Lock:
        """A lock for one session in this process (striped: a fixed number of locks)."""
        return self._stripes[int(hashlib.sha256(key.encode()).hexdigest()[:8], 16) % LOCK_STRIPES]

    def _expired(self, rec: dict[str, Any], now: float) -> bool:
        signed_in = float(rec.get("signed_in_at") or 0)
        seen = float(rec.get("last_seen_at") or signed_in)
        return now - seen > self.idle_seconds or now - signed_in > self.max_seconds

    def _save(self, key: str, rec: dict[str, Any], expected: int | None = None) -> bool:
        """Writes the record; with `expected`, only while the stored one still has that version (compare-and-swap,
        when the store can)."""
        replace = getattr(self.sessions, "replace", None)
        if replace is None:
            self.sessions.put(key, rec)  # type: ignore[union-attr]
            return True
        return bool(replace(key, rec, _v(rec) if expected is None else expected))

    def _load(self) -> Any:
        g._saasbits = None
        if AFTER_LOGOUT in session and request.path == self.after_logout_path and not session.get(KEY):
            target = safe_next(session.pop(AFTER_LOGOUT))
            if target and target != self.after_logout_path:
                return redirect(self.url(target))
        now = time.time()
        self._purge(now)
        key = session.get(KEY)
        if not key:
            return
        rec = self.sessions.get(key)  # type: ignore[union-attr]
        if rec is None:
            session.pop(KEY, None)  # ended: signed out here, at the provider, or everywhere
            return
        if self._expired(rec, now):
            self.sessions.delete(key)  # type: ignore[union-attr]
            session.pop(KEY, None)
            return
        g._saasbits = (key, rec)
        checked = float(rec.get("checked_at") or 0)
        due = now - checked > self.revalidate_seconds
        if self._stale and self._stale.get(str(rec.get("sub")), -1.0) >= checked:
            with self._lock:
                self._stale.pop(str(rec.get("sub")), None)
            due = True
        if due and self._revalidate(key, rec, now) == "ended":
            current_app.logger.info("saasbits session ended: the provider no longer accepts it")
            self.end_local_session()
            return
        if now - float(rec.get("last_seen_at") or 0) > SEEN_WRITE_SECONDS:
            rec["last_seen_at"] = now
            self._save(key, rec)

    def _purge(self, now: float) -> None:
        purge = getattr(self.sessions, "purge", None)
        if purge is None or now - self._purged_at < PURGE_SECONDS:
            return
        self._purged_at = now
        try:
            purge(now - self.idle_seconds, now - self.max_seconds)
        except Exception:  # a purge that fails must not stop the request
            current_app.logger.exception("saasbits session purge failed")

    def record(self) -> dict[str, Any] | None:
        found = g.get("_saasbits")
        return found[1] if found else None

    def end_local_session(self) -> None:
        found = g.get("_saasbits")
        if found:
            self.sessions.delete(found[0])  # type: ignore[union-attr]
        session.pop(KEY, None)
        g._saasbits = None

    def _refresh(self, key: str, rec: dict[str, Any]) -> str:
        """New tokens with the refresh token -> "ok", "ended" (the provider refused it: signed out, switched off,
        deleted) or "error" (no refresh token, or the provider could not answer). The new tokens are saved at once.
        `rec` is updated in place, also when another worker refreshed first (its tokens are taken)."""
        with self._lock_for(key):
            cur = self.sessions.get(key)  # type: ignore[union-attr]
            if cur is None:
                return "ended"
            if _v(cur) != _v(rec):  # another request or worker refreshed meanwhile: take its tokens
                rec.clear()
                rec.update(cur)
                return "ok"
            if not rec.get("refresh_token"):
                return "error"
            try:
                tokens = self._token_request({"grant_type": "refresh_token", "refresh_token": rec["refresh_token"]})
            except SaasbitsError as e:
                return "ended" if e.status in (400, 401) else "error"
            new = {
                **rec,
                "access_token": tokens["access_token"],
                "access_expires_at": time.time() + float(tokens.get("expires_in") or 0),
                "refresh_token": tokens.get("refresh_token") or rec["refresh_token"],
                "v": _v(rec) + 1,
            }
            if not self._save(key, new, expected=_v(rec)):
                cur = self.sessions.get(key)  # type: ignore[union-attr]
                if cur is None:
                    return "ended"
                new = cur
            rec.clear()
            rec.update(new)
            return "ok"

    def _userinfo(self, key: str, rec: dict[str, Any]) -> tuple[str, dict[str, Any] | None]:
        """("ok", claims), ("ended", None) or ("error", None): userinfo with the access token, refreshed first when
        it has run out, and once more after a 401."""
        if rec.get("access_expires_at", 0) < time.time() + 15:
            state = self._refresh(key, rec)
            if state == "ended":
                return "ended", None
        url = self.discovery()["userinfo_endpoint"]
        r = self._request("GET", url, headers={"Authorization": f"Bearer {rec['access_token']}"})
        if r.status == 401:
            state = self._refresh(key, rec)
            if state != "ok":
                return ("ended" if state == "ended" or not rec.get("refresh_token") else "error"), None
            r = self._request("GET", url, headers={"Authorization": f"Bearer {rec['access_token']}"})
            if r.status == 401:
                return "ended", None
        try:
            body = r.json() if r.status == 200 else None
        except ValueError:
            body = None
        if not isinstance(body, dict) or body.get("sub") != rec["sub"]:
            return "error", None
        return "ok", body

    def _apply(self, rec: dict[str, Any], body: dict[str, Any]) -> None:
        rec["entitlements"] = body.get("entitlements")
        rec["user"].update({k: body[k] for k in ("email", "email_verified", "name", "age_group") if k in body})
        if "family" in body:
            rec["family"] = body["family"]
        rec["claims_version"] = claims_fingerprint(rec)

    def _revalidate(self, key: str, rec: dict[str, Any], now: float) -> str:
        """The periodic check with the provider. "ended" ends the local session; when the provider cannot be
        reached the session carries on and is checked again a minute later."""
        try:
            state, body = self._userinfo(key, rec)
        except SaasbitsError as e:
            current_app.logger.warning("saasbits session check failed: %s", e)
            state, body = "error", None
        if state == "ended":
            return state
        if state == "ok" and body is not None:
            self._apply(rec, body)
            rec["checked_at"] = now
        elif rec.get("access_expires_at", 0) < now and not rec.get("refresh_token"):
            rec["checked_at"] = now  # nothing to check with (no offline_access): back-channel logout still ends it
        else:
            rec["checked_at"] = now - self.revalidate_seconds + RETRY_SECONDS
        self._save(key, rec)
        return state

    def refresh_entitlements(self) -> dict[str, Any] | None:
        """Asks the provider's userinfo endpoint for the member's current entitlements (refreshing the access token
        when it has expired). None when nobody is signed in, or the provider no longer accepts the session (it is
        then ended here too). SaasbitsError when the provider could not answer."""
        found = g.get("_saasbits")
        if not found:
            return None
        key, rec = found
        state, body = self._userinfo(key, rec)
        if state == "ended":
            self.end_local_session()
            return None
        if state != "ok" or body is None:
            raise SaasbitsError("userinfo could not be read")
        self._apply(rec, body)
        rec["checked_at"] = time.time()
        if not self._save(key, rec):
            cur = self.sessions.get(key)  # type: ignore[union-attr]
            if cur is not None:  # the tokens changed meanwhile: keep them, with the fresh claims
                self._apply(cur, body)
                cur["checked_at"] = rec["checked_at"]
                self.sessions.put(key, cur)  # type: ignore[union-attr]
                rec = cur
        g._saasbits = (key, rec)
        return rec["entitlements"]


def claims_version() -> str | None:
    """A fingerprint of the signed-in member's claims (user, entitlements, family) that changes only when they
    change: keep it with your own data and compare on a later request. None when nobody is signed in. Both modes."""
    rec = _ext().record()
    if not rec:
        return None
    return str(rec.get("claims_version") or claims_fingerprint(rec))


def sign_out() -> None:
    """Ends the member's session in this app (both modes). In server mode the accounts server's own session stays:
    use logout_response() to end that too."""
    _ext().end_local_session()


def logout_response(next: str | None = None) -> Response:  # noqa: A002
    """Signs the member out (in server mode also at the accounts server) and returns the redirect to send; the
    browser ends up at `next` (a path of this app) or SAASBITS_AFTER_LOGOUT_PATH. Both modes; call it from a POST
    view that checks a CSRF token (`saasbits_csrf()` in the form is checked by /auth/logout, not by your view)."""
    return _ext().logout_response(next)


def csrf_token() -> str:
    """This library's CSRF token for the sign-out form (also `saasbits_csrf()` in templates):
    <input type="hidden" name="saasbits_csrf" value="{{ saasbits_csrf() }}">."""
    if not session.get(CSRF):
        session[CSRF] = secrets.token_urlsafe(32)
    return str(session[CSRF])


# ---------------------------------------------------------------------- helpers for views and templates
def _ext() -> SaasbitsAuth:
    return current_app.extensions["saasbits_flask"]


def current_user() -> dict[str, Any] | None:
    """{"sub", "email", "email_verified", "name"} of the signed-in member, or None."""
    rec = _ext().record()
    return rec["user"] if rec else None


def entitlements() -> dict[str, Any] | None:
    rec = _ext().record()
    return rec.get("entitlements") if rec else None


def has(feature: str) -> bool:
    """The member's plans give this feature in this app's product."""
    return feature in ((entitlements() or {}).get("features") or [])


def role(name: str) -> bool:
    """The member holds this product role (or, for "super_admin", is a saasbits super admin)."""
    roles = (entitlements() or {}).get("roles") or {}
    return name in (roles.get("product") or []) or name in (roles.get("platform") or [])


def limit(name: str, default: Any = None) -> Any:
    """A limit's value: a number, or a list. None for "no limit" (super admins) or when the plans set none."""
    return ((entitlements() or {}).get("limits") or {}).get(name, default)


def viewing_as() -> dict[str, Any] | None:
    """While a super admin views the app as someone else (library mode): {"mode": "role", "key", "label"} or
    {"mode": "person", "user", "label"}; else None. The other helpers already answer as that role or member."""
    fn = getattr(_ext(), "viewing_as", None)
    return fn() if fn else None


def is_child(user: dict[str, Any] | None = None) -> bool:
    """The signed-in member (or `user`) signed in with a child's own login."""
    u = user if user is not None else current_user()
    return bool(u) and u.get("account_type") == "child"  # type: ignore[union-attr]


def family() -> dict[str, Any] | None:
    """The member's family, when the app asked for the `family` scope: {"id", "role": "parent", "children": [...]}
    for a parent, {"id", "role": "child"} for a child; None otherwise."""
    rec = _ext().record()
    return rec.get("family") if rec else None


def children() -> list[dict[str, Any]]:
    """A parent's children ({"sub", "name", "age_group", "has_login", "paused"}); [] for anyone else."""
    fam = family() or {}
    return list(fam.get("children") or []) if fam.get("role") == "parent" else []


def child(sub: str | None) -> dict[str, Any] | None:
    """One of the signed-in parent's children by `sub`, or None: check a "play as" choice with it, never trust a
    sub sent by the browser on its own."""
    return next((c for c in children() if sub and c.get("sub") == sub), None)


def refresh_entitlements() -> dict[str, Any] | None:
    return _ext().refresh_entitlements()


def orgs() -> dict[str, dict[str, Any]]:
    """The member's active organizations: {org id: {"name", "role", "group_id", "group_name"}} ({} when none, or
    when the provider is older than 0.7)."""
    return dict((entitlements() or {}).get("orgs") or {})


def personal_plan() -> str | None:
    """The member's OWN plan id (their own assignment or the default plan; organizations' plans left out), or None."""
    return (entitlements() or {}).get("personal_plan")


def personal_tier() -> str | None:
    """The tier of the member's own plan, or None (`entitlements()["tier"]` is the highest across every plan)."""
    return (entitlements() or {}).get("personal_tier")


def mark_stale(sub: str) -> int:
    """See SaasbitsAuth.mark_stale: that member's next request reads the provider again."""
    return _ext().mark_stale(sub)


def family_page_url(return_to: str | None = None) -> str:
    """See SaasbitsAuth.family_page_url; also a template global (`saasbits_family_page_url`)."""
    return _ext().family_page_url(return_to)


def login_url(next: str = "/", login_hint: str | None = None, prompt: str | None = None) -> str:  # noqa: A002
    """See SaasbitsAuth.login_url; also a template global (`saasbits_login_url`)."""
    return _ext().login_url(next, login_hint=login_hint, prompt=prompt)


def login_required(f: F) -> F:
    @wraps(f)
    def wrapper(*a: Any, **kw: Any) -> Any:
        if not current_user():
            return redirect(_ext().login_path + "?" + urlencode({"next": request.full_path.rstrip("?")}))
        return f(*a, **kw)

    return wrapper  # type: ignore[return-value]


def feature_required(feature: str) -> Callable[[F], F]:
    """Sign-in, then the feature; without it the answer is 403 (handle it with app.errorhandler(403))."""

    def deco(f: F) -> F:
        @wraps(f)
        @login_required
        def wrapper(*a: Any, **kw: Any) -> Any:
            if not has(feature):
                abort(403, description=f"feature:{feature}")
            return f(*a, **kw)

        return wrapper  # type: ignore[return-value]

    return deco


def role_required(name: str) -> Callable[[F], F]:
    def deco(f: F) -> F:
        @wraps(f)
        @login_required
        def wrapper(*a: Any, **kw: Any) -> Any:
            if not role(name):
                abort(403, description=f"role:{name}")
            return f(*a, **kw)

        return wrapper  # type: ignore[return-value]

    return deco
