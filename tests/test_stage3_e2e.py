"""Stage 3 check, in one process: saasbits (the provider) and the example app "Acme Notes" (saasbits-flask).

A super admin registers the app; a member signs up and confirms their address; they sign in through the example
app; the feature gate says no, an admin gives them a plan with the feature and refresh_entitlements() lets them in;
the product-role page works the same way; "sign out everywhere" at the provider sends a back-channel logout and the
example app's session is gone; and RP-initiated logout from the example app signs out at the provider.
"""

import importlib.util
import re
from pathlib import Path
from urllib.parse import parse_qs, urljoin, urlsplit

import pytest

from conftest import with_plans
from saasbits_flask import FlaskTransport

ROOT = Path(__file__).resolve().parents[1]
APP_URL = "http://127.0.0.1:8001"
PROVIDER = "http://localhost"


def load_example():
    spec = importlib.util.spec_from_file_location("acme_notes_example", ROOT / "examples" / "flask-app" / "app.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _next(url):
    """The `next` of a provider sign-in page's address."""
    return parse_qs(urlsplit(url).query)["next"][0]


class Browser:
    """One browser across both apps: a cookie jar per host, redirects followed across them."""

    def __init__(self, apps):
        self.clients = {host: app.test_client() for host, app in apps.items()}
        self.url = ""

    def open(self, url, method="GET", data=None, follow=True):
        for _ in range(20):
            p = urlsplit(url)
            c = self.clients[p.netloc]
            path = p.path + (f"?{p.query}" if p.query else "")
            r = c.open(path, method=method, data=data, base_url=f"{p.scheme}://{p.netloc}")
            self.url = url
            if not follow or r.status_code not in (301, 302, 303, 307, 308):
                return r
            url, method, data = urljoin(url, r.headers["Location"]), "GET", None
        raise AssertionError("too many redirects")

    def submit(self, url, **fields):
        """POSTs a provider form with the CSRF token of the page this browser saw last there."""
        page = self.open(PROVIDER + "/login" if not self.url.startswith(PROVIDER) else self.url)
        token = re.search(r'name="csrf" content="([^"]+)"', page.get_data(as_text=True)).group(1)
        return self.open(url, "POST", {"csrf": token, **fields})


@pytest.fixture
def world(make):
    holder = {}

    def deliver(url, token):  # the provider's back-channel calls reach the example app, server to server
        p = urlsplit(url)
        r = holder["app"].test_client().post(p.path, data={"logout_token": token}, base_url=f"{p.scheme}://{p.netloc}")
        holder.setdefault("delivered", []).append(r.status_code)
        return r.status_code

    env = make(SAASBITS_BACKCHANNEL_SENDER=deliver, SAASBITS_ALLOW_PRIVATE_BACKCHANNEL=True)  # apps on 127.0.0.1
    with_plans(env)  # free: notes.basic; pro: + notes.share
    env.user("boss@example.com")
    boss = env.login("boss@example.com")
    page = boss.post(
        "/admin/clients",
        action="add",
        name="Acme Notes",
        product_id="notes",
        redirect_uris=f"{APP_URL}/auth/callback",
        post_logout_redirect_uris=f"{APP_URL}/",
        backchannel_logout_uri=f"{APP_URL}/auth/backchannel-logout",
        first_party="1",
    ).get_data(as_text=True)
    client_id = re.search(r"<code>(cl_[0-9a-f]+)</code>", page).group(1)
    secret = page.split('id="client-secret">')[1].split("<")[0]
    example = load_example().create_app(
        {
            "SECRET_KEY": "example-app-secret",
            "TESTING": True,
            "SAASBITS_ISSUER": PROVIDER,
            "SAASBITS_CLIENT_ID": client_id,
            "SAASBITS_CLIENT_SECRET": secret,
            "SAASBITS_EXTERNAL_URL": APP_URL,
            "SAASBITS_TRANSPORT": FlaskTransport({"localhost": env.app}),
        }
    )
    holder["app"] = example
    env.example, env.boss, env.holder = example, boss, holder
    return env


def test_stage_3(world):
    env = world
    sessions = env.example.extensions["saasbits_flask"].sessions
    # a member signs up at the provider and confirms their address
    signup = env.client()
    signup.post("/signup", email="ann@example.com", name="Ann", password="correct horse battery")
    signup.post(env.link("ann@example.com", "confirm"), action="signin", password="correct horse battery")
    assert env.store.user_by_email("ann@example.com")["email_verified_at"] is not None

    # signs in through the example app: the feature gate says no (the free plan has no sharing)
    browser = Browser({"localhost": env.app, "127.0.0.1:8001": env.example})
    r = browser.open(APP_URL + "/share")
    assert browser.url.startswith(PROVIDER + "/login?next=")
    r = browser.submit(
        PROVIDER + "/login", email="ann@example.com", password="correct horse battery", next=_next(browser.url)
    )
    assert browser.url == APP_URL + "/share" and r.status_code == 403
    assert "Not in your plan" in r.get_data(as_text=True)
    assert len(sessions) == 1
    home = browser.open(APP_URL + "/").get_data(as_text=True)
    assert "Signed in as ann@example.com" in home and "not in your plan" in home and "Notes per month: 10" in home

    # an admin gives the member the pro plan: the entitlements-changed notice (0.8.0) marks the app's session
    # stale, so the very next request reads the new entitlements; refresh_entitlements() still works too
    env.boss.post("/admin/assign", email="ann@example.com", plan="pro")
    r = browser.open(APP_URL + "/share")
    assert r.status_code == 200 and "Your plan includes sharing" in r.get_data(as_text=True)
    r = browser.open(APP_URL + "/refresh?next=/share")
    assert (
        browser.url == APP_URL + "/share"
        and r.status_code == 200
        and "Your plan includes sharing" in r.get_data(as_text=True)
    )

    # the product-role page
    assert browser.open(APP_URL + "/editor").status_code == 403
    env.boss.post("/admin/products", action="grant", role="notes:editor", email="ann@example.com")
    r = browser.open(APP_URL + "/refresh?next=/editor")
    assert r.status_code == 200 and "You are an editor" in r.get_data(as_text=True)

    # "sign out everywhere" at the provider: the back-channel logout reaches the example app; its session is gone
    browser.open(PROVIDER + "/account")
    browser.submit(PROVIDER + "/account/sessions")
    assert env.holder["delivered"] == [200, 200, 200]  # the plan's and the role's entitlements notices, the logout
    assert len(sessions) == 0
    r = browser.open(APP_URL + "/share", follow=False)
    assert r.status_code == 302 and r.headers["Location"].startswith("/auth/login")


def test_rp_initiated_logout_through_the_example_app(world):
    env = world
    env.user("bob@example.com", name="Bob")
    browser = Browser({"localhost": env.app, "127.0.0.1:8001": env.example})
    browser.open(APP_URL + "/auth/login")
    browser.submit(
        PROVIDER + "/login", email="bob@example.com", password="correct horse battery", next=_next(browser.url)
    )
    assert browser.url == APP_URL + "/"
    home = browser.open(APP_URL + "/").get_data(as_text=True)
    assert "Signed in as bob@example.com" in home
    token = re.search(r'name="saasbits_csrf" value="([^"]+)"', home).group(1)  # the sign-out form's CSRF token
    assert browser.open(APP_URL + "/auth/logout", method="POST").status_code == 400  # without it: refused
    r = browser.open(APP_URL + "/auth/logout", method="POST", data={"saasbits_csrf": token})
    assert browser.url == APP_URL + "/" and "Sign in" in r.get_data(as_text=True)
    assert browser.open(PROVIDER + "/account", follow=False).status_code == 302  # signed out at the provider too
    assert len(env.example.extensions["saasbits_flask"].sessions) == 0


def test_a_disabled_account_loses_the_example_session(world):
    env = world
    uid = env.user("cat@example.com", name="Cat")
    browser = Browser({"localhost": env.app, "127.0.0.1:8001": env.example})
    browser.open(APP_URL + "/auth/login")
    browser.submit(
        PROVIDER + "/login", email="cat@example.com", password="correct horse battery", next=_next(browser.url)
    )
    assert "Signed in as cat@example.com" in browser.open(APP_URL + "/").get_data(as_text=True)
    env.boss.post(f"/admin/user/{uid}", action="disable")
    assert "Signed in" not in browser.open(APP_URL + "/").get_data(as_text=True)
