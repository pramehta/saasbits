"""The example app ("Acme Notes", examples/flask-app) runs both ways with the SAME product code: through a saasbits
accounts server (OpenID Connect) and with saasbits inside it (library mode). Only the settings differ; one scenario,
the same assertions, both modes."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import parse_qs, urljoin, urlsplit

import pytest

from conftest import BOSS, PW, Env, with_plans
from saasbits import security
from saasbits.mail import MemoryMailer
from saasbits_flask import FlaskTransport
from test_stage3_e2e import load_example

APP_URL = "http://127.0.0.1:8001"
PROVIDER = "http://localhost"
KID_PW = "green tiger 7"


class Browser:
    """One browser across the sites it is given: a cookie jar per host, redirects followed across them."""

    def __init__(self, apps: dict[str, Any]) -> None:
        self.clients = {host: app.test_client() for host, app in apps.items()}
        self.url = ""
        self.page = ""

    def open(self, url: str, method: str = "GET", data: dict[str, Any] | None = None) -> Any:
        for _ in range(20):
            p = urlsplit(url)
            path = p.path + (f"?{p.query}" if p.query else "")
            r = self.clients[p.netloc].open(path, method=method, data=data, base_url=f"{p.scheme}://{p.netloc}")
            self.url = url
            if r.status_code not in (301, 302, 303, 307, 308):
                self.page = r.get_data(as_text=True)
                return r
            url, method, data = urljoin(url, r.headers["Location"]), "GET", None
        raise AssertionError("too many redirects")

    def submit(self, **fields: Any) -> Any:
        """Fills in the saasbits page this browser is on (its CSRF token, its `next`) and sends it to that page."""
        token = re.search(r'name="csrf" content="([^"]+)"', self.page).group(1)  # type: ignore[union-attr]
        p = urlsplit(self.url)
        nxt = parse_qs(p.query).get("next", [""])[0]
        return self.open(f"{p.scheme}://{p.netloc}{p.path}", "POST", {"csrf": token, "next": nxt, **fields})


def server_site(make: Any) -> tuple[Env, Any, dict[str, Any]]:
    holder: dict[str, Any] = {}

    def deliver(url: str, token: str) -> int:  # the provider's back-channel calls reach the example app
        p = urlsplit(url)
        r = holder["app"].test_client().post(p.path, data={"logout_token": token}, base_url=f"{p.scheme}://{p.netloc}")
        return r.status_code

    env = with_plans(make(SAASBITS_BACKCHANNEL_SENDER=deliver, SAASBITS_ALLOW_PRIVATE_BACKCHANNEL=True))
    client, secret = env.svc.oidc.clients.add(
        {
            "name": "Acme Notes",
            "product_id": "notes",
            "redirect_uris": [f"{APP_URL}/auth/callback"],
            "post_logout_redirect_uris": [f"{APP_URL}/"],
            "backchannel_logout_uri": f"{APP_URL}/auth/backchannel-logout",
            "first_party": True,
        }
    )
    example = load_example().create_app(
        {
            "SECRET_KEY": "example-app-secret",
            "TESTING": True,
            "SAASBITS_ISSUER": PROVIDER,
            "SAASBITS_CLIENT_ID": client["id"],
            "SAASBITS_CLIENT_SECRET": secret,
            "SAASBITS_EXTERNAL_URL": APP_URL,
            "SAASBITS_TRANSPORT": FlaskTransport({"localhost": env.app}),
        }
    )
    holder["app"] = example
    return env, example, {"localhost": env.app, "127.0.0.1:8001": example}


def library_site(database_url: str) -> tuple[Env, Any, dict[str, Any]]:
    example = load_example().create_app(
        {
            "SECRET_KEY": "example-app-secret",
            "TESTING": True,
            "SAASBITS_MODE": "library",  # the one setting that switches the mode (with the library's own settings)
            "SAASBITS_PRODUCT": "notes",
            "SAASBITS_EXTERNAL_URL": APP_URL,
            "SAASBITS_DATABASE_URL": database_url,
            "SAASBITS_SUPER_ADMIN_EMAILS": BOSS,
            "SAASBITS_COOKIE_SECURE": False,
            "SAASBITS_ACCOUNTS_CONFIG": {"SAASBITS_MAILER": MemoryMailer(), "SAASBITS_ENV_FILE": "/nonexistent"},
        }
    )
    env = Env(example.extensions["saasbits_embedded"].accounts)
    env.store.empty()
    return with_plans(env), example, {"127.0.0.1:8001": example}


@pytest.fixture(params=["server", "library"])
def site(request: Any, make: Any, database_url: str) -> tuple[str, Env, Any, dict[str, Any]]:
    if request.param == "server":
        env, example, hosts = server_site(make)
    else:
        env, example, hosts = library_site(database_url)
        request.addfinalizer(env.store.engine.dispose)
    return (request.param, env, example, hosts)


def test_the_example_app_in_both_modes(site):
    mode, env, example, hosts = site
    fam = env.store.families
    notes = example.extensions["acme_notes"]
    ann = env.user("ann@example.com", name="Ann")
    pat = env.user("pat@example.com", name="Pat")
    fid = fam.create("Example family", pat, "127.0.0.1")
    sam = fam.add_child(fid, "Sam", "under_13", None, pat)
    fam.set_login(sam, "sam.plays", security.hash_password(KID_PW))

    # nobody signed in
    b = Browser(hosts)
    assert "Sign in</a> to write notes" in b.open(APP_URL + "/").get_data(as_text=True)

    # Ann signs in on her way to a page her plan does not have
    b.open(APP_URL + "/share")
    assert "/login" in b.url and b.url != APP_URL + "/share"
    r = b.submit(email="ann@example.com", password=PW)
    assert b.url == APP_URL + "/share" and r.status_code == 403 and "Not in your plan" in b.page
    home = b.open(APP_URL + "/").get_data(as_text=True)
    assert "Signed in as ann@example.com" in home and "Notes per month: 10" in home

    # her plan changes: the very next request sees it, without signing in again
    env.svc.catalog.assign("pro", user_id=ann)
    r = b.open(APP_URL + "/share")
    assert r.status_code == 200 and "Your plan includes sharing" in b.page
    assert b.open(APP_URL + "/editor").status_code == 403

    # she signs out (the form with the library's CSRF token)
    token = re.search(r'name="saasbits_csrf" value="([^"]+)"', home).group(1)  # type: ignore[union-attr]
    b.open(APP_URL + "/auth/logout", "POST", {"saasbits_csrf": token})
    assert b.url == APP_URL + "/" and "Sign in</a> to write notes" in b.page

    # a parent: the family page lists the child, "play as", a note kept under the child's sub
    p = Browser(hosts)
    p.open(APP_URL + "/auth/login?next=/family")
    p.submit(email="pat@example.com", password=PW)
    assert p.url == APP_URL + "/family" and "Sam (under_13)" in p.page and "has their own sign-in" in p.page
    p.open(APP_URL + f"/play/{sam}", "POST")
    assert p.url == APP_URL + "/kids" and "a parent playing as Sam" in p.page
    p.open(APP_URL + "/kids", "POST", {"note": "my first note"})
    assert notes[sam] == ["my first note"]

    # the child's own sign-in (player mode)
    k = Browser(hosts)
    k.open(APP_URL + "/auth/login?next=/kids&hint=child")
    assert "mode=child" in k.url
    k.submit(mode="child", username="sam.plays", password=KID_PW)
    assert k.url == APP_URL + "/kids" and "Playing: Sam" in k.page and "my first note" in k.page

    # the child's account is deleted: the app deletes the child's notes (on_account_deleted) and the child is out
    env.store.user_delete(sam)
    assert sam not in notes
    assert "Sign in</a> to write notes" in k.open(APP_URL + "/").get_data(as_text=True)
    assert mode in ("server", "library")
