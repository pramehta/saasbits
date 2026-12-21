"""Test setup. SQLite by default; PostgreSQL when SAASBITS_TEST_DATABASE_URL is set (its tables are dropped and made
again once per run, then emptied before every test)."""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from typing import Any

import pytest
from sqlalchemy import text

from saasbits import security
from saasbits.app import create_app
from saasbits.db import make_engine, metadata, upgrade, utcnow
from saasbits.mail import MemoryMailer

PW = "correct horse battery"
BOSS = "boss@example.com"


@pytest.fixture(scope="session")
def database_url(tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    url = os.environ.get("SAASBITS_TEST_DATABASE_URL")
    if not url:
        url = f"sqlite:///{tmp_path_factory.mktemp('db') / 'test.db'}"
    engine = make_engine(url)
    metadata.drop_all(engine)
    with engine.begin() as c:
        c.execute(text("DROP TABLE IF EXISTS alembic_version"))
    upgrade(engine)
    engine.dispose()
    yield url


class Client:
    """A browser: a Flask test client that knows its CSRF token."""

    def __init__(self, app: Any) -> None:
        self.app, self.c = app, app.test_client()

    def get(self, path: str, **kw: Any) -> Any:
        return self.c.get(path, **kw)

    def csrf(self) -> str:
        page = self.c.get("/login", follow_redirects=True).get_data(as_text=True)
        return re.search(r'name="csrf" content="([^"]+)"', page).group(1)  # type: ignore[union-attr]

    def post(self, path: str, **data: Any) -> Any:
        follow = data.pop("follow", False)
        return self.c.post(path, data={"csrf": self.csrf(), **data}, follow_redirects=follow)

    def text(self, path: str) -> str:
        return self.c.get(path, follow_redirects=True).get_data(as_text=True)


class Env:
    def __init__(self, app: Any) -> None:
        self.app = app
        self.svc = app.extensions["saasbits"]
        self.store = self.svc.store
        self.mailer: MemoryMailer = self.svc.mailer

    def client(self) -> Client:
        return Client(self.app)

    def user(self, email: str, pw: str = PW, verified: bool = True, name: str = "", **fields: Any) -> str:
        return self.store.create_user(
            email,
            name or email.split("@")[0].title(),
            security.hash_password(pw) if pw else None,
            email_verified_at=utcnow() if verified else None,
            **fields,
        )

    def login(self, email: str, pw: str = PW) -> Client:
        c = self.client()
        r = c.post("/login", email=email, password=pw)
        assert r.status_code == 302, r.get_data(as_text=True)
        return c

    def mails(self, to: str, word: str = "") -> list[tuple[str, str, str]]:
        return [m for m in self.mailer.sent if m[0] == to and word.lower() in m[1].lower()]

    def link(self, to: str, word: str) -> str:
        """The path of the link in the newest message to `to` whose subject has `word`."""
        hits = self.mails(to, word)
        assert hits, f"no '{word}' mail to {to}: {[(t, s) for t, s, _b in self.mailer.sent]}"
        m = re.search(r"https?://\S+", hits[-1][2])
        assert m
        return m.group(0).split("localhost", 1)[-1]

    def events(self) -> list[str]:
        return [r["event"] for r in self.store.audit_rows(1000)]


def make_app(database_url: str, **config: Any) -> Any:
    base = {
        "TESTING": True,
        "SAASBITS_SECRET_KEY": "test-secret",
        "DATABASE_URL": database_url,
        "SAASBITS_MAILER": MemoryMailer(),
        "SAASBITS_COOKIE_SECURE": False,
        "SAASBITS_BASE_URL": "http://localhost",
        "SAASBITS_SUPER_ADMIN_EMAILS": BOSS,
        "SAASBITS_BRAND_NAME": "Acme Accounts",
        "SAASBITS_ENV_FILE": "/nonexistent",
    }
    return create_app({**base, **config})


@pytest.fixture
def make(database_url: str) -> Iterator[Any]:
    made: list[Any] = []

    def factory(**config: Any) -> Env:
        app = make_app(database_url, **config)
        made.append(app)
        env = Env(app)
        env.store.empty()
        return env

    yield factory
    for app in made:
        app.extensions["saasbits"].store.engine.dispose()


@pytest.fixture
def env(make: Any) -> Env:
    return make()


NOTES = {
    "id": "notes",
    "name": "Acme Notes",
    "features": ["notes.basic", {"id": "notes.share", "label": "Share notes"}, "notes.export"],
    "roles": [{"id": "editor", "label": "Editor"}],
    "limits": {
        "notes.per_month": {"kind": "number", "feature": "notes.basic"},
        "regions": {"kind": "list", "values": ["EU", "US"]},
    },
}
CHAT = {"id": "chat", "name": "Acme Chat", "features": ["chat"]}


def with_plans(env: Env) -> Env:
    """Two products and four plans: free < pro (person), team (organization, includes pro, 10 seats), chat_plus."""
    cat = env.svc.catalog
    cat.register(NOTES)
    cat.register(CHAT)
    cat.save_plan(
        {
            "id": "free",
            "name": "Free",
            "for": "person",
            "tier": "free",
            "features": ["notes:notes.basic", "chat:chat"],
            "limits": {"notes": {"notes.per_month": 10, "regions": ["EU"]}},
        }
    )
    cat.save_plan(
        {
            "id": "pro",
            "name": "Pro",
            "for": "person",
            "tier": "pro",
            "includes": "free",
            "features": ["notes:notes.share"],
            "limits": {"notes": {"notes.per_month": 100}},
        }
    )
    cat.save_plan(
        {
            "id": "team",
            "name": "Team",
            "for": "organization",
            "includes": "pro",
            "features": ["notes:notes.export"],
            "limits": {"notes": {"regions": ["*"]}},
            "seats": 10,
        }
    )
    return env


# ---------------------------------------------------------------------- OpenID Connect
RP = "https://rp.example.com"
CALLBACK = RP + "/cb"


class Sent(list):
    """A back-channel logout sender that keeps what it was given: [(url, logout_token)]."""

    status = 200

    def __call__(self, url: str, token: str) -> int:
        self.append((url, token))
        return self.status


def pkce() -> tuple[str, str]:
    import base64
    import hashlib
    import secrets

    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def add_client(env: Env, **form: Any) -> tuple[dict[str, Any], str | None]:
    base = {
        "name": "Acme Notes",
        "redirect_uris": [CALLBACK],
        "post_logout_redirect_uris": [RP + "/bye"],
        "backchannel_logout_uri": RP + "/backchannel",
        "first_party": True,
    }
    return env.svc.oidc.clients.add({**base, **form})


class Relying:
    """A relying party speaking the protocol by hand (no client library), for the provider's tests."""

    def __init__(self, env: Env, client: dict[str, Any], secret: str | None, redirect: str = CALLBACK) -> None:
        self.env, self.client, self.secret, self.redirect = env, client, secret, redirect
        self.http = env.app.test_client()  # the relying party's own server-to-server calls (no browser cookies)

    def authorize_path(self, scope: str = "openid email profile entitlements", **extra: Any) -> tuple[str, dict]:
        from urllib.parse import urlencode

        verifier, challenge = pkce()
        params = {
            "response_type": "code",
            "client_id": self.client["id"],
            "redirect_uri": self.redirect,
            "scope": scope,
            "state": "st-" + verifier[:8],
            "nonce": "n-" + verifier[8:20],
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        params.update({k: v for k, v in extra.items() if v is not None})
        for k in [k for k, v in extra.items() if v is None]:
            params.pop(k, None)
        return "/oauth/authorize?" + urlencode(params), {**params, "verifier": verifier}

    def code(self, browser: Client, **kw: Any) -> tuple[str, dict]:
        """Signs in through /oauth/authorize with a browser that is signed in at the provider -> (code, params)."""
        from urllib.parse import parse_qs, urlsplit

        path, params = self.authorize_path(**kw)
        r = browser.get(path)
        assert r.status_code == 302, r.get_data(as_text=True)[:500]
        loc = r.headers["Location"]
        assert loc.startswith(self.redirect + "?"), loc
        q = parse_qs(urlsplit(loc).query)
        assert q["state"] == [params["state"]]
        return q["code"][0], params

    def token(self, data: dict[str, Any], how: str = "basic") -> Any:
        import base64

        headers = {}
        if how == "basic" and self.secret:
            pair = f"{self.client['id']}:{self.secret}".encode()
            headers["Authorization"] = "Basic " + base64.b64encode(pair).decode()
        elif how == "post" and self.secret:
            data = {**data, "client_id": self.client["id"], "client_secret": self.secret}
        else:
            data = {**data, "client_id": self.client["id"]}
        return self.http.post("/oauth/token", data=data, headers=headers)

    def exchange(self, code: str, verifier: str, how: str = "basic", **extra: Any) -> Any:
        data = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.redirect,
            "code_verifier": verifier,
        }
        return self.token({**data, **extra}, how)

    def sign_in(self, browser: Client, **kw: Any) -> dict[str, Any]:
        code, params = self.code(browser, **kw)
        r = self.exchange(code, params["verifier"])
        assert r.status_code == 200, r.get_data(as_text=True)
        return {**r.get_json(), "nonce": params["nonce"]}


def verify(env: Env, token: str, aud: str | None = None) -> dict[str, Any]:
    """The claims of a token signed by the provider, checked with its published JWKS."""
    from joserfc import jwt
    from joserfc.jwk import KeySet

    keys = KeySet.import_key_set(env.client().get("/oauth/jwks.json").get_json())
    tok = jwt.decode(token, keys, algorithms=["RS256"])
    if aud:
        jwt.JWTClaimsRegistry(iss={"essential": True, "value": "http://localhost"}, aud={"value": aud}).validate(
            tok.claims
        )
    return {**tok.claims, "_header": tok.header}


@pytest.fixture
def oidc(make: Any) -> Env:
    env = make(SAASBITS_BACKCHANNEL_SENDER=Sent())
    env.sent = env.svc.oidc.sender
    return env
