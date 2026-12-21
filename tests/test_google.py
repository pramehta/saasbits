"""Sign in with Google: the OpenID Connect checks, account linking and invite-only mode. The code exchange is
replaced by a claims function (SAASBITS_GOOGLE_CLAIMS)."""

import time
from urllib.parse import parse_qs, urlsplit

import pytest

from conftest import PW

CLIENT = "client-123.apps.example.com"


@pytest.fixture
def google(make):
    claims = {}

    def fake(code):
        if code == "boom":
            raise RuntimeError("exchange failed")
        return dict(claims)

    env = make(SAASBITS_GOOGLE_CLIENT_ID=CLIENT, SAASBITS_GOOGLE_CLAIMS=fake)
    env.claims = claims
    return env


def start(env, c, next_=None):
    """Starts the flow; -> (state, nonce) sent to Google."""
    r = c.get("/login/google" + (f"?next={next_}" if next_ else ""))
    assert r.status_code == 302
    url = urlsplit(r.headers["Location"])
    assert url.netloc == "accounts.google.com"
    q = {k: v[0] for k, v in parse_qs(url.query).items()}
    assert q["client_id"] == CLIENT and q["response_type"] == "code" and "openid" in q["scope"]
    assert q["redirect_uri"] == "http://localhost/auth/google"
    return q["state"], q["nonce"]


def sign_in(env, c, email="g@example.com", sub="google-1", next_=None, **extra):
    state, nonce = start(env, c, next_)
    env.claims.clear()
    env.claims.update(
        {
            "iss": "https://accounts.google.com",
            "aud": CLIENT,
            "exp": time.time() + 300,
            "nonce": nonce,
            "sub": sub,
            "email": email,
            "email_verified": True,
            "name": "Gee",
            **extra,
        }
    )
    return c.get(f"/auth/google?code=abc&state={state}")


def test_not_configured_is_404(env):
    assert env.client().get("/login/google").status_code == 404
    assert env.client().get("/auth/google").status_code == 404
    assert "Continue with Google" not in env.client().text("/login")


def test_new_account_through_google(google):
    c = google.client()
    assert "Continue with Google" in c.text("/login")
    r = sign_in(google, c, next_="/account%23security")
    assert r.status_code == 302 and r.headers["Location"] == "/account#security"
    u = google.store.user_by_email("g@example.com")
    assert (
        u["google_sub"] == "google-1" and u["email_verified_at"] and u["password_hash"] is None and u["name"] == "Gee"
    )
    assert c.get("/account").status_code == 200
    assert "signed_up" in google.events() and "logged_in" in google.events()
    assert not google.mailer.sent  # Google proved the address: no check mail


def test_google_joins_an_existing_verified_account(google):
    uid = google.user("g@example.com")
    sign_in(google, google.client())
    u = google.store.user(uid)
    assert u["google_sub"] == "google-1" and u["password_hash"]  # the password still works
    google.login("g@example.com")
    r = sign_in(google, google.client(), email="changed@example.com")  # found by the Google id from now on
    assert r.status_code == 302 and google.store.users_count() == 1


def test_google_takes_over_an_unproven_account_safely(google):
    """Someone signed up with another person's address and never confirmed it: when the owner proves it with Google,
    the stranger's password and sessions stop working."""
    uid = google.user("g@example.com", verified=False)
    squatter = google.login("g@example.com")
    sign_in(google, google.client())
    u = google.store.user(uid)
    assert u["email_verified_at"] and u["password_hash"] is None
    assert squatter.get("/account").status_code == 302
    assert google.client().post("/login", email="g@example.com", password=PW).status_code == 400


@pytest.mark.parametrize(
    "bad",
    [
        {"iss": "https://evil.example.com"},
        {"aud": "another-client"},
        {"exp": time.time() - 10},
        {"nonce": "not-the-nonce"},
        {"sub": ""},
    ],
)
def test_claims_are_checked(google, bad):
    r = sign_in(google, google.client(), **bad)
    assert r.headers["Location"].endswith("/login")
    assert google.store.users_count() == 0


def test_unverified_google_email_is_refused(google):
    c = google.client()
    sign_in(google, c, email_verified=False)
    assert google.store.users_count() == 0
    assert "did not share a confirmed email" in c.text("/login")


def test_state_and_errors(google):
    c = google.client()
    state, _nonce = start(google, c)
    assert c.get("/auth/google?code=abc&state=wrong").headers["Location"].endswith("/login")
    assert c.get(f"/auth/google?code=abc&state={state}").headers["Location"].endswith("/login")  # state is single-use
    state, _nonce = start(google, c)
    assert c.get(f"/auth/google?code=boom&state={state}").headers["Location"].endswith("/login")
    state, _nonce = start(google, c)
    assert c.get(f"/auth/google?error=access_denied&state={state}").headers["Location"].endswith("/login")
    assert google.store.users_count() == 0


def test_disabled_account_cannot_use_google(google):
    google.user("g@example.com", google_sub="google-1", status="disabled")
    c = google.client()
    sign_in(google, c)
    assert c.get("/account").status_code == 302


def test_invite_only_needs_an_invitation_for_that_address(make):
    claims = {}
    env = make(
        SAASBITS_GOOGLE_CLIENT_ID=CLIENT, SAASBITS_GOOGLE_CLAIMS=lambda code: dict(claims), SAASBITS_INVITE_ONLY=True
    )
    env.claims = claims
    c = env.client()
    r = sign_in(env, c)
    assert r.headers["Location"].endswith("/signup") and env.store.users_count() == 0
    env.user("boss@example.com")
    env.login("boss@example.com").post("/admin/invites", email="g@example.com")
    link = env.link("g@example.com", "invitation")
    c.get(link, follow_redirects=True)
    sign_in(env, c, email="other@example.com", sub="google-2")
    assert not env.store.user_by_email("other@example.com")
    c.get(link, follow_redirects=True)
    sign_in(env, c)
    assert env.store.user_by_email("g@example.com") and c.get("/account").status_code == 200
    assert not env.store.invites_open(None)
