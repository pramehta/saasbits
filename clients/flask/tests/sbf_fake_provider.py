"""A tiny OpenID Connect provider for the client library's tests: discovery, JWKS, token and userinfo, answering
whatever the test sets. The tokens are really signed (joserfc), so the library's checks run for real."""

from __future__ import annotations

import base64
import hashlib
import time
from typing import Any
from urllib.parse import parse_qs, urlsplit

from flask import Flask, jsonify, request
from joserfc import jwt
from joserfc.jwk import RSAKey

from saasbits_flask import FlaskTransport, SaasbitsAuth

ISSUER = "https://id.example.com"
APP = "https://app.example.com"
EVENT = "http://schemas.openid.net/event/backchannel-logout"


def new_key(kid: str) -> RSAKey:
    return RSAKey.generate_key(2048, parameters={"kid": kid, "alg": "RS256", "use": "sig"}, private=True)


class Provider:
    def __init__(self) -> None:
        self.keys = [new_key("k1")]
        self.issuer_in_discovery = ISSUER
        self.codes: dict[str, dict[str, Any]] = {}
        self.extra_claims: dict[str, Any] = {}
        self.entitlements: dict[str, Any] = {"product": "notes", "features": ["notes.basic"], "roles": {}, "limits": {}}
        self.access_ok: set[str] = set()
        self.refresh_ok: set[str] = set()
        self.jwks_fetches = 0
        self.token_requests: list[dict[str, Any]] = []
        self.down = False  # every answer is 503
        self.userinfo_status: int | None = None  # userinfo answers this instead
        self.app = self._app()

    def sign(self, claims: dict[str, Any], key: RSAKey | None = None, typ: str = "JWT", alg: str = "RS256") -> str:
        key = key or self.keys[0]
        return jwt.encode({"alg": alg, "kid": key.kid, "typ": typ}, claims, key)  # type: ignore[dict-item]

    def id_claims(self, nonce: str | None = None, **over: Any) -> dict[str, Any]:
        now = int(time.time())
        c = {
            "iss": ISSUER,
            "aud": "notes",
            "sub": "usr_1",
            "sid": "sid-1",
            "iat": now,
            "exp": now + 3600,
            "auth_time": now,
            "email": "ann@example.com",
            "email_verified": True,
            "name": "Ann",
            "entitlements": self.entitlements,
        }
        if nonce:
            c["nonce"] = nonce
        c.update(self.extra_claims)
        c.update(over)
        return {k: v for k, v in c.items() if v is not None}

    def logout_token(self, **over: Any) -> str:
        now = int(time.time())
        c = {"iss": ISSUER, "aud": "notes", "iat": now, "exp": now + 120, "jti": f"j{time.monotonic_ns()}",
             "sub": "usr_1", "sid": "sid-1", "events": {EVENT: {}}}  # fmt: skip
        c.update(over)
        return self.sign({k: v for k, v in c.items() if v is not None}, typ="logout+jwt")

    def _app(self) -> Flask:
        app = Flask("fake_provider")

        @app.before_request
        def outage() -> Any:
            if self.down and request.path != "/.well-known/openid-configuration":
                return jsonify(error="temporarily_unavailable"), 503
            return None

        @app.get("/.well-known/openid-configuration")
        def discovery() -> Any:
            return jsonify(
                issuer=self.issuer_in_discovery,
                authorization_endpoint=ISSUER + "/authorize",
                token_endpoint=ISSUER + "/token",
                userinfo_endpoint=ISSUER + "/userinfo",
                jwks_uri=ISSUER + "/jwks",
                end_session_endpoint=ISSUER + "/logout",
            )

        @app.get("/jwks")
        def jwks() -> Any:
            self.jwks_fetches += 1
            return jsonify(keys=[k.as_dict(private=False) for k in self.keys])

        @app.post("/token")
        def token() -> Any:
            form = request.form.to_dict()
            self.token_requests.append({**form, "auth": request.headers.get("Authorization")})
            if form.get("grant_type") == "refresh_token":
                if form.get("refresh_token") not in self.refresh_ok:
                    return jsonify(error="invalid_grant"), 400
                self.refresh_ok.discard(form["refresh_token"])
                n = len(self.token_requests)
                self.access_ok.add(f"at{n}")
                self.refresh_ok.add(f"rt{n}")
                return jsonify(access_token=f"at{n}", token_type="Bearer", expires_in=600, refresh_token=f"rt{n}")
            want = self.codes.pop(form.get("code", ""), None)
            if not want:
                return jsonify(error="invalid_grant"), 400
            challenge = base64.urlsafe_b64encode(hashlib.sha256(form["code_verifier"].encode()).digest()).rstrip(b"=")
            assert challenge.decode() == want["code_challenge"], "PKCE"
            self.access_ok.add("at0")
            self.refresh_ok.add("rt0")
            return jsonify(
                access_token="at0",
                token_type="Bearer",
                expires_in=600,
                refresh_token="rt0",
                id_token=want.get("id_token") or self.sign(self.id_claims(want["nonce"])),
            )

        @app.get("/userinfo")
        def userinfo() -> Any:
            tok = (request.headers.get("Authorization") or "").removeprefix("Bearer ")
            if self.userinfo_status:
                return jsonify(error="server_error"), self.userinfo_status
            if tok not in self.access_ok:
                return jsonify(error="invalid_token"), 401
            return jsonify(sub="usr_1", email="ann@example.com", name="Ann B", entitlements=self.entitlements)

        return app


def rp_app(provider: Provider, secret: str | None = "s3cret", **settings: Any) -> Flask:
    """A relying party wired to the fake provider through FlaskTransport."""
    app = Flask("rp")
    app.config.update(SECRET_KEY="rp-secret", TESTING=True)
    SaasbitsAuth(
        app,
        transport=FlaskTransport({"id.example.com": provider.app}),
        issuer=ISSUER,
        client_id="notes",
        client_secret=secret,
        external_url=APP,
        **settings,
    )

    from saasbits_flask import current_user, feature_required, has, limit, login_required, role, role_required

    @app.get("/")
    def home() -> Any:
        u = current_user()
        return jsonify(user=u, has=has("notes.basic"), editor=role("editor"), per_month=limit("notes.per_month"))

    @app.get("/private")
    @login_required
    def private() -> str:
        return "private"

    @app.get("/share")
    @feature_required("notes.share")
    def share() -> str:
        return "share"

    @app.get("/edit")
    @role_required("editor")
    def edit() -> str:
        return "edit"

    return app


def sign_in(provider: Provider, rp: Flask, browser: Any = None, id_token: str | None = None, nxt: str = "/") -> Any:
    """The browser starts at /auth/login, the provider answers with a code, the browser comes back."""
    browser = browser or rp.test_client()
    r = browser.get("/auth/login?next=" + nxt, base_url=APP)
    q = {k: v[0] for k, v in parse_qs(urlsplit(r.headers["Location"]).query).items()}
    provider.codes["code-1"] = {**q, "id_token": id_token}
    r = browser.get(f"/auth/callback?code=code-1&state={q['state']}", base_url=APP)
    return browser, r, q
