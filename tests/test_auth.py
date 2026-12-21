"""Signing up, signing in and out, the email check, a forgotten password, CSRF, limits and headers."""

import re

from werkzeug.security import generate_password_hash

from conftest import PW
from saasbits.security import digest


def strip(html: str) -> str:
    """A page without its per-request values (CSRF tokens, typed emails), to compare two answers."""
    return re.sub(r'(content|value)="[^"]*"', "", html).replace("a@example.com", "X").replace("nobody@example.com", "X")


def test_signup_sends_a_confirmation_and_does_not_sign_in(env):
    c = env.client()
    page = c.post("/signup", email="A@Example.com", password=PW, name="Ann").get_data(as_text=True)
    assert "Check your email" in page
    u = env.store.user_by_email("a@example.com")
    assert u["email"] == "a@example.com" and u["name"] == "Ann"
    assert u["password_hash"].startswith("$argon2id$") and not u["email_verified_at"]
    assert u["id"].startswith("usr_")
    assert c.get("/account").status_code == 302
    link = env.link("a@example.com", "confirm")
    assert link.rsplit("/", 1)[1] not in str(env.store.audit_rows())
    assert "Confirm your email address" in c.text(link)  # not signed in: the password, or a new one
    assert not env.store.user_by_email("a@example.com")["email_verified_at"]
    c.post(link, action="signin", password=PW)
    assert env.store.user_by_email("a@example.com")["email_verified_at"]
    assert c.get("/account").status_code == 200
    assert "expired" in c.text(link)  # the link works once
    assert "signed_up" in env.events() and "email_verified" in env.events()


def test_signup_does_not_tell_whether_an_email_has_an_account(env):
    env.user("a@example.com")
    known = env.client().post("/signup", email="a@example.com", password=PW + "x")
    unknown = env.client().post("/signup", email="nobody@example.com", password=PW + "x")
    assert known.status_code == unknown.status_code == 200
    assert strip(known.get_data(as_text=True)) == strip(unknown.get_data(as_text=True))
    assert env.mails("a@example.com", "already have")  # the owner is told instead
    assert env.store.user_by_email("a@example.com")["password_hash"]  # and nothing changed
    assert env.login("a@example.com")


def test_signup_refuses_bad_input(env):
    c = env.client()
    assert "too easy to guess" in c.post("/signup", email="a@example.com", password="password123").get_data(
        as_text=True
    )
    assert "at least 10" in c.post("/signup", email="a@example.com", password="short").get_data(as_text=True)
    assert "valid email" in c.post("/signup", email="not-an-email", password=PW).get_data(as_text=True)
    assert env.store.users_count() == 0


def test_signup_needs_csrf(env):
    c = env.client()
    r = c.c.post("/signup", data={"email": "a@example.com", "password": PW})
    assert r.status_code == 400 and "form expired" in r.get_data(as_text=True)
    r = c.c.post("/signup", data={"email": "a@example.com", "password": PW, "csrf": "forged"})
    assert r.status_code == 400
    assert env.store.users_count() == 0


def test_login_logout_and_last_login(env):
    env.user("a@example.com")
    c = env.client()
    r = c.post("/login", email="A@example.com ", password=PW)
    assert r.status_code == 302 and r.headers["Location"].endswith("/account")
    assert c.get("/account").status_code == 200
    assert env.store.user_by_email("a@example.com")["last_login_at"]
    assert c.get("/logout").status_code == 405  # only by a form, with its CSRF token
    assert c.c.post("/logout").status_code == 400
    c.post("/logout")
    assert c.get("/account").status_code == 302
    assert {"logged_in", "logged_out"} <= set(env.events())


def test_login_failures_answer_alike(env):
    env.user("a@example.com")
    a = env.client().post("/login", email="a@example.com", password="not the password")
    b = env.client().post("/login", email="nobody@example.com", password="not the password")
    assert a.status_code == b.status_code == 400
    assert strip(a.get_data(as_text=True)) == strip(b.get_data(as_text=True))
    assert "email or password is not right" in a.get_data(as_text=True)
    assert "login_failed" in env.events()
    assert PW not in str(env.store.audit_rows())


def test_a_disabled_account_cannot_sign_in(env):
    env.user("a@example.com", status="disabled")
    r = env.client().post("/login", email="a@example.com", password=PW)
    assert r.status_code == 400 and "email or password is not right" in r.get_data(as_text=True)


def test_an_older_hash_is_upgraded_at_sign_in(env):
    uid = env.user("a@example.com")
    env.store.user_update(uid, password_hash=generate_password_hash(PW))
    env.login("a@example.com")
    assert env.store.user(uid)["password_hash"].startswith("$argon2id$")


def test_login_is_rate_limited(env):
    env.user("a@example.com")
    c = env.client()
    for _ in range(5):
        assert c.post("/login", email="a@example.com", password="wrong password").status_code == 400
    r = c.post("/login", email="a@example.com", password=PW)  # even the right password waits now
    assert r.status_code == 429 and "Too many attempts" in r.get_data(as_text=True)
    assert (
        env.client().post("/login", email="b@example.com", password="x").status_code == 400
    )  # another email is not held


def test_next_stays_on_this_site(env):
    env.user("a@example.com")
    r = env.client().post("/login", email="a@example.com", password=PW, next="/account#security")
    assert r.headers["Location"] == "/account#security"
    r = env.client().post("/login", email="a@example.com", password=PW, next="https://evil.example.com/")
    assert r.headers["Location"] == "/account"
    r = env.client().post("/login", email="a@example.com", password=PW, next="//evil.example.com/")
    assert r.headers["Location"] == "/account"
    guest = env.client()
    r = guest.get("/account")
    assert r.headers["Location"].startswith("/login?next=")


def test_forgot_and_reset(env):
    uid = env.user("a@example.com", verified=False)
    old = env.login("a@example.com")
    guest = env.client()
    known = guest.post("/forgot", email="a@example.com").get_data(as_text=True)
    unknown = guest.post("/forgot", email="nobody@example.com").get_data(as_text=True)
    assert strip(known) == strip(unknown) and "Check your email" in known
    assert not env.mails("nobody@example.com")
    link = env.link("a@example.com", "reset")
    token = link.rsplit("/", 1)[1]
    assert env.store.token("reset", digest(token))  # only the digest is kept
    assert guest.get(link).status_code == 200
    assert "do not match" in guest.post(link, password="a new long password", again="another one").get_data(
        as_text=True
    )
    assert "too easy" in guest.post(link, password="password123", again="password123").get_data(as_text=True)
    r = guest.post(link, password="a new long password", again="a new long password")
    assert r.status_code == 302
    assert guest.get(link).status_code == 410  # the link works once
    assert old.get("/account").status_code == 302  # every session of the account has ended
    assert env.client().post("/login", email="a@example.com", password=PW).status_code == 400
    env.login("a@example.com", "a new long password")
    assert env.mails("a@example.com", "was changed")
    assert env.store.user(uid)["email_verified_at"]  # the link reached the inbox
    assert guest.get("/reset/not-a-token").status_code == 410
    assert "password_reset" in env.events()


def test_a_newer_reset_link_replaces_the_older(env):
    env.user("a@example.com")
    c = env.client()
    c.post("/forgot", email="a@example.com")
    first = env.link("a@example.com", "reset")
    c.post("/forgot", email="a@example.com")
    assert c.get(first).status_code == 410
    assert c.get(env.link("a@example.com", "reset")).status_code == 200


def test_forgot_is_rate_limited_silently(env):
    env.user("a@example.com")
    c = env.client()
    for _ in range(6):
        assert "Check your email" in c.post("/forgot", email="a@example.com").get_data(as_text=True)
    assert len(env.mails("a@example.com", "reset")) == 3


def test_a_disabled_account_gets_no_reset(env):
    env.user("a@example.com", status="disabled")
    env.client().post("/forgot", email="a@example.com")
    assert not env.mails("a@example.com")


def test_invite_only_signup(make):
    env = make(SAASBITS_INVITE_ONLY=True)
    env.user("boss@example.com")
    c = env.client()
    page = c.text("/signup")
    assert "by invitation only" in page and 'name="password"' not in page
    assert "need an invitation" in c.post("/signup", email="a@example.com", password=PW).get_data(as_text=True)
    boss = env.login("boss@example.com")
    boss.post("/admin/invites", email="new@example.com")
    link = env.link("new@example.com", "invitation")
    assert link.startswith("/join/")
    guest = env.client()
    page = guest.text(link)
    assert "You were invited as new@example.com" in page
    r = guest.post("/signup", email="other@example.com", password=PW)
    assert "another email address" in r.get_data(as_text=True)
    r = guest.post("/signup", email="new@example.com", password=PW, name="New")
    assert r.status_code == 302 and guest.get("/account").status_code == 200
    assert env.store.user_by_email("new@example.com")["email_verified_at"]  # the invitation proved the address
    assert env.client().get(link).status_code == 410  # used once
    assert not env.store.invites_open(None)


def test_an_invitee_lands_at_the_home_url(make):
    """Library mode sets SAASBITS_HOME_URL to the product's sign-in: a new invitee goes on into the product."""
    env = make(SAASBITS_INVITE_ONLY=True, SAASBITS_HOME_URL="/welcome-back")
    env.user("boss@example.com")
    env.login("boss@example.com").post("/admin/invites", email="new@example.com")
    guest = env.client()
    guest.get(env.link("new@example.com", "invitation"), follow_redirects=True)
    r = guest.post("/signup", email="new@example.com", password=PW, name="New")
    assert r.status_code == 302 and r.headers["Location"] == "/welcome-back"


def test_signup_through_an_invitation_with_an_existing_account(make):
    env = make(SAASBITS_INVITE_ONLY=True)
    env.user("boss@example.com")
    env.user("a@example.com")
    env.login("boss@example.com").post("/admin/invites", email="a@example.com")
    guest = env.client()
    guest.get(env.link("a@example.com", "invitation"), follow_redirects=True)
    r = guest.post("/signup", email="a@example.com", password=PW)
    assert r.status_code == 302 and "/login" in r.headers["Location"]


def test_security_headers_and_cookies(make):
    env = make(SAASBITS_COOKIE_SECURE=True)
    env.user("a@example.com")
    c = env.client()
    r = c.get("/login")
    h = r.headers
    assert h["X-Frame-Options"] == "DENY" and h["X-Content-Type-Options"] == "nosniff"
    assert "frame-ancestors 'none'" in h["Content-Security-Policy"]
    assert h["Cache-Control"] == "no-store"
    assert h["Strict-Transport-Security"].startswith("max-age=")
    r = env.app.test_client().get("/login", base_url="https://localhost")
    cookie = r.headers["Set-Cookie"]
    assert "Secure" in cookie and "HttpOnly" in cookie and "SameSite=Lax" in cookie


def test_home_and_health(env):
    c = env.client()
    assert c.get("/").headers["Location"].endswith("/login")
    assert c.get("/healthz").get_data(as_text=True) == "ok"
    assert c.get("/brand.css").get_data(as_text=True).startswith(":root{--brand:#")
    assert c.get("/no-such-page").status_code == 404


def test_home_url_is_where_a_sign_in_without_next_lands(make):
    env = make(SAASBITS_HOME_URL="/welcome-back")
    env.user("h@example.com")
    c = env.client()
    r = c.post("/login", email="h@example.com", password=PW)
    assert r.status_code == 302 and r.headers["Location"].endswith("/welcome-back")
    assert c.get("/signup").headers["Location"].endswith("/welcome-back")  # already signed in
    r = env.client().post("/login", email="h@example.com", password=PW, next="/account")
    assert r.headers["Location"].endswith("/account")  # an explicit next still wins
    off = make(SAASBITS_HOME_URL="https://elsewhere.example/")  # never off this site
    off.user("o@example.com")
    assert off.client().post("/login", email="o@example.com", password=PW).headers["Location"].endswith("/account")
