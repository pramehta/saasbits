"""saasbits-flask 0.8: entitlements-changed notices (mark_stale, on_entitlements_changed) and family_page_url."""

import time
from urllib.parse import parse_qs, urlsplit

import pytest

from saasbits_flask import MemorySessionStore
from sbf_fake_provider import APP, ISSUER, Provider, rp_app, sign_in

RIGHTS = "urn:saasbits:event:entitlements-changed"


@pytest.fixture
def provider():
    return Provider()


def notice(provider, **over):
    return provider.logout_token(**{"sid": None, "events": {RIGHTS: {}}, **over})


def test_an_entitlements_notice_marks_the_member_stale_and_calls_the_hook(provider):
    calls = []
    store = MemorySessionStore()
    rp = rp_app(provider, session_store=store, on_entitlements_changed=calls.append)
    browser, _r, _q = sign_in(provider, rp)
    assert browser.get("/share", base_url=APP).status_code == 403
    provider.entitlements = {**provider.entitlements, "features": ["notes.basic", "notes.share"]}
    r = rp.test_client().post("/auth/backchannel-logout", data={"logout_token": notice(provider)})
    assert r.status_code == 200 and calls == ["usr_1"]
    assert len(store) == 1  # nobody signed out
    assert browser.get("/share", base_url=APP).status_code == 200  # the next request read userinfo again


def test_entitlements_notices_that_are_refused_and_the_default_without_a_hook(provider):
    store = MemorySessionStore()
    rp = rp_app(provider, session_store=store)
    sign_in(provider, rp)
    api = rp.test_client()
    for bad in (
        notice(provider, sub=None, sid="sid-1"),  # no sub
        notice(provider, nonce="n"),
        notice(provider, aud="another-client"),
        notice(provider, iat=int(time.time()) - 3600),
        notice(provider, events={"urn:other": {}}),
    ):
        assert api.post("/auth/backchannel-logout", data={"logout_token": bad}).status_code == 400
    assert api.post("/auth/backchannel-logout", data={"logout_token": notice(provider)}).status_code == 200
    assert store.get(store.keys()[0])["checked_at"] == 0 and len(store) == 1

    def broken(sub):
        raise RuntimeError("down")

    rp2 = rp_app(provider, on_entitlements_changed=broken)
    assert (
        rp2.test_client().post("/auth/backchannel-logout", data={"logout_token": notice(provider)}).status_code == 500
    )


def test_family_page_url(provider):
    rp = rp_app(provider)
    auth = rp.extensions["saasbits_flask"]

    def back(url):
        p = urlsplit(url)
        assert f"{p.scheme}://{p.netloc}" == ISSUER and p.path == "/family"
        return parse_qs(p.query)["return_to"][0]

    with rp.test_request_context("/games?x=1"):
        from saasbits_flask import family_page_url

        assert back(family_page_url()) == APP + "/games?x=1"  # the current page by default
        assert back(family_page_url("/kids")) == APP + "/kids"
        assert back(family_page_url("https://evil.example.com/")) == APP + "/"  # never another host
    with rp.app_context():
        assert back(auth.family_page_url()) == APP + "/"  # outside a request
    assert "saasbits_family_page_url" in rp.jinja_env.globals
