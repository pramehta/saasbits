"""saasbits-flask 0.7: organization names (orgs()), the child sign-in hint (login_url / ?hint=child) and
family-changed notices (mark_stale, on_family_changed)."""

import time
from urllib.parse import parse_qs, urlsplit

import pytest

from saasbits_flask import MemorySessionStore, SQLiteSessionStore
from sbf_fake_provider import APP, Provider, rp_app, sign_in

FAMILY = "urn:saasbits:event:family-changed"


@pytest.fixture
def provider():
    return Provider()


def test_orgs_and_personal_plan_helpers_read_the_entitlements(provider):
    orgs = {"org_1": {"name": "Acme School", "role": "member", "group_id": "grp_1", "group_name": "Class 4"}}
    provider.entitlements = {**provider.entitlements, "roles": {"org": {"org_1": "member"}}, "orgs": orgs,
                             "tier": "pro", "personal_plan": "free", "personal_tier": "free"}  # fmt: skip
    rp = rp_app(provider)

    @rp.get("/orgs")
    def show():
        from saasbits_flask import orgs as orgs_of
        from saasbits_flask import personal_plan, personal_tier

        return {"orgs": orgs_of(), "plan": personal_plan(), "tier": personal_tier()}

    browser, _r, _q = sign_in(provider, rp)
    got = browser.get("/orgs", base_url=APP).get_json()
    assert got == {"orgs": orgs, "plan": "free", "tier": "free"}
    provider.entitlements = {k: v for k, v in provider.entitlements.items() if k != "orgs"}  # an older provider
    browser, _r, _q = sign_in(provider, rp)
    assert browser.get("/orgs", base_url=APP).get_json()["orgs"] == {}


def test_login_hint_child_reaches_the_provider(provider):
    rp = rp_app(provider)
    auth = rp.extensions["saasbits_flask"]
    with rp.test_request_context():
        assert auth.login_url("/play", login_hint="child") == "/auth/login?next=%2Fplay&hint=child"
        assert auth.login_url("https://evil.example.com/") == "/auth/login?next=%2F"
        from saasbits_flask import login_url

        assert login_url("/x") == "/auth/login?next=%2Fx"
    browser = rp.test_client()
    for path in ("/auth/login?next=/play&hint=child", "/auth/login?login_hint=child"):
        r = browser.get(path, base_url=APP)
        q = parse_qs(urlsplit(r.headers["Location"]).query)
        assert q["login_hint"] == ["child"]
    r = browser.get("/auth/login", base_url=APP)
    assert "login_hint" not in parse_qs(urlsplit(r.headers["Location"]).query)


def notice(provider, **over):
    claims = {"sid": None, "events": {FAMILY: {"family_id": "fam_1"}}, **over}
    return provider.logout_token(**claims)


@pytest.mark.parametrize("store_kind", ["memory", "sqlite", "plain"])
def test_a_family_changed_notice_marks_the_parent_stale_and_signs_nobody_out(provider, tmp_path, store_kind):
    calls = []
    if store_kind == "memory":
        store = MemorySessionStore()
    elif store_kind == "sqlite":
        store = SQLiteSessionStore(str(tmp_path / "s.db"))
    else:  # a store without mark_stale: this process remembers it

        class Plain(MemorySessionStore):
            mark_stale = None

        store = Plain()
    rp = rp_app(provider, session_store=store, on_family_changed=lambda sub, fid: calls.append((sub, fid)))
    browser, _r, _q = sign_in(provider, rp)
    assert browser.get("/", base_url=APP).get_json()["user"]["name"] == "Ann"
    reads = len(provider.token_requests)
    provider.entitlements = {**provider.entitlements, "features": ["notes.basic", "notes.share"]}
    r = rp.test_client().post("/auth/backchannel-logout", data={"logout_token": notice(provider)})
    assert r.status_code == 200 and calls == [("usr_1", "fam_1")]
    assert browser.get("/private", base_url=APP).status_code == 200  # still signed in
    # that request read userinfo again: fresh entitlements and name
    assert browser.get("/share", base_url=APP).status_code == 200
    assert browser.get("/", base_url=APP).get_json()["user"]["name"] == "Ann B"
    assert len(provider.token_requests) == reads  # no new tokens were needed


def test_family_changed_notices_that_are_refused(provider):
    store = MemorySessionStore()
    rp = rp_app(provider, session_store=store)
    sign_in(provider, rp)
    api = rp.test_client()
    for bad in (
        notice(provider, events={FAMILY: {}}),  # no family_id
        notice(provider, sub=None, sid="sid-1"),  # no sub
        notice(provider, nonce="n"),
        notice(provider, aud="another-client"),
        notice(provider, iat=int(time.time()) - 3600),
    ):
        assert api.post("/auth/backchannel-logout", data={"logout_token": bad}).status_code == 400
    token = notice(provider, jti="once")
    assert api.post("/auth/backchannel-logout", data={"logout_token": token}).status_code == 200
    assert api.post("/auth/backchannel-logout", data={"logout_token": token}).status_code == 400  # replay
    assert len(store) == 1


def test_without_a_hook_the_default_still_marks_stale_and_a_broken_hook_answers_500(provider):
    store = MemorySessionStore()
    rp = rp_app(provider, session_store=store)
    browser, _r, _q = sign_in(provider, rp)
    assert rp.test_client().post("/auth/backchannel-logout", data={"logout_token": notice(provider)}).status_code == 200
    key = store.keys()[0]
    assert store.get(key)["checked_at"] == 0 and len(store) == 1

    def broken(sub, fid):
        raise RuntimeError("down")

    rp2 = rp_app(provider, on_family_changed=broken)
    r = rp2.test_client().post("/auth/backchannel-logout", data={"logout_token": notice(provider)})
    assert r.status_code == 500
