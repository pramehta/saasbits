"""Sign-up protection: Cloudflare Turnstile (turnstile.py) and blocked email domains (throwaway inboxes)."""

from conftest import make_app
from saasbits import security
from saasbits.turnstile import CSP, Turnstile


def test_blocked_domains_match_subdomains_but_not_lookalikes(tmp_path):
    f = tmp_path / "blocked.txt"
    f.write_text("# throwaway inboxes\nmailinator.com\n\nyopmail.com  # popular\n")
    domains = security.load_blocked_domains(["Trash.Example"], str(f))
    assert domains == {"mailinator.com", "yopmail.com", "trash.example"}
    assert security.blocked_email("a@mailinator.com", domains)
    assert security.blocked_email("a@inbox.MAILINATOR.com", domains)
    assert security.blocked_email("a@x.trash.example", domains)
    assert not security.blocked_email("a@notmailinator.com", domains)
    assert not security.blocked_email("a@example.com", domains)


def test_signup_refuses_a_blocked_domain(database_url):
    app = make_app(database_url, SAASBITS_BLOCKED_EMAIL_DOMAINS=["mailinator.com"])
    from conftest import Client

    c = Client(app)
    r = c.post("/signup", email="junk@sub.mailinator.com", password="a long password 1", name="J")
    assert r.status_code == 400 and "permanent email address" in r.get_data(as_text=True)
    store = app.extensions["saasbits"].store
    assert store.user_by_email("junk@sub.mailinator.com") is None
    c.post("/signup", email="real@example.com", password="a long password 1", name="R")
    assert store.user_by_email("real@example.com") is not None


def test_turnstile_fails_closed():
    answers = []
    t = Turnstile("site-key", "secret", transport=lambda f: answers.append(f) or {"success": True})
    assert t.verify({"cf-turnstile-response": "tok"}, "1.2.3.4")
    assert answers[0] == {"secret": "secret", "response": "tok", "remoteip": "1.2.3.4"}
    assert not t.verify({}, None)  # no token
    assert not Turnstile("k", "s", transport=lambda f: {"success": False}).verify({"cf-turnstile-response": "t"}, None)

    def down(_f):
        raise OSError("network")

    assert not Turnstile("k", "s", transport=down).verify({"cf-turnstile-response": "t"}, None)
    assert 'data-sitekey="site-key"' in str(t.html())


def test_turnstile_switches_on_with_both_keys_and_opens_the_csp(database_url):
    app = make_app(database_url, SAASBITS_TURNSTILE_SITE_KEY="0xSITE", SAASBITS_TURNSTILE_SECRET="0xSECRET")
    assert isinstance(app.extensions["saasbits"].captcha, Turnstile)
    csp = app.config["SAASBITS_CSP"]
    assert all(origin in csp for origin in CSP["script-src"]) and "frame-src" in csp
    page = app.test_client().get("/signup").get_data(as_text=True)
    assert 'class="cf-turnstile"' in page and "0xSITE" in page and "0xSECRET" not in page
    plain = make_app(database_url, SAASBITS_TURNSTILE_SITE_KEY="0xSITE")  # no secret: off
    assert plain.extensions["saasbits"].captcha is None
