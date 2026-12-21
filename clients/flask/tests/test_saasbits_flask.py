"""saasbits-flask: the sign-in, the ID token checks, the server-side sessions, back-channel logout, entitlements."""

import time
from urllib.parse import parse_qs, urlsplit

import pytest

from saasbits_flask import MemorySessionStore, SaasbitsAuth, SaasbitsError, SQLiteSessionStore
from sbf_fake_provider import APP, ISSUER, Provider, new_key, rp_app, sign_in


@pytest.fixture
def provider():
    return Provider()


def test_login_sends_state_nonce_and_pkce(provider):
    rp = rp_app(provider)
    r = rp.test_client().get("/auth/login?next=/private", base_url=APP)
    loc = urlsplit(r.headers["Location"])
    q = {k: v[0] for k, v in parse_qs(loc.query).items()}
    assert f"{loc.scheme}://{loc.netloc}{loc.path}" == ISSUER + "/authorize"
    assert q["response_type"] == "code" and q["client_id"] == "notes" and q["redirect_uri"] == APP + "/auth/callback"
    assert q["code_challenge_method"] == "S256" and len(q["code_challenge"]) == 43
    assert len(q["state"]) > 30 and len(q["nonce"]) > 30
    assert q["scope"] == "openid email profile entitlements offline_access"


def test_sign_in_and_helpers(provider):
    provider.entitlements = {
        "product": "notes",
        "features": ["notes.basic"],
        "roles": {"platform": [], "org": {}, "product": ["editor"]},
        "limits": {"notes.per_month": 10},
    }
    rp = rp_app(provider)
    browser, r, _q = sign_in(provider, rp, nxt="/private")
    assert r.status_code == 302 and r.headers["Location"] == "/private"
    assert browser.get("/private", base_url=APP).get_data(as_text=True) == "private"
    home = browser.get("/", base_url=APP).get_json()
    assert home["user"]["email"] == "ann@example.com" and home["has"] and home["editor"] and home["per_month"] == 10
    assert browser.get("/share", base_url=APP).status_code == 403
    assert browser.get("/edit", base_url=APP).status_code == 200
    req = provider.token_requests[0]
    assert req["auth"].startswith("Basic ") and "client_secret" not in req and req["code_verifier"]


def test_public_client_sends_its_id_without_a_secret(provider):
    rp = rp_app(provider, secret=None)
    sign_in(provider, rp)
    req = provider.token_requests[0]
    assert req["auth"] is None and req["client_id"] == "notes"


def test_not_signed_in_goes_to_login(provider):
    rp = rp_app(provider)
    r = rp.test_client().get("/private?x=1", base_url=APP)
    assert r.status_code == 302 and r.headers["Location"] == "/auth/login?next=%2Fprivate%3Fx%3D1"
    r = rp.test_client().get("/auth/login?next=https://evil.example.com/", base_url=APP)
    state = parse_qs(urlsplit(r.headers["Location"]).query)["state"][0]
    assert state  # an outside next is ignored: the sign-in ends at /


def test_callback_checks_state_and_errors(provider):
    rp = rp_app(provider)
    c = rp.test_client()
    assert c.get("/auth/callback?code=x&state=y", base_url=APP).status_code == 400  # no sign-in started here
    r = c.get("/auth/login", base_url=APP)
    state = parse_qs(urlsplit(r.headers["Location"]).query)["state"][0]
    assert c.get("/auth/callback?code=x&state=wrong", base_url=APP).status_code == 400
    c.get("/auth/login", base_url=APP)
    assert c.get(f"/auth/callback?error=access_denied&state={state}", base_url=APP).status_code == 400  # old state
    r = c.get("/auth/login", base_url=APP)
    state = parse_qs(urlsplit(r.headers["Location"]).query)["state"][0]
    assert c.get(f"/auth/callback?error=access_denied&state={state}", base_url=APP).status_code == 403


@pytest.mark.parametrize(
    "change",
    [
        {"iss": "https://evil.example.com"},
        {"aud": "another-client"},
        {"aud": ["notes", "other"]},  # several audiences and no azp naming us
        {"exp": int(time.time()) - 3600},
        {"iat": None},
        {"sub": None},
        {"nonce": "not-the-nonce"},
    ],
)
def test_id_tokens_that_are_refused(provider, change):
    rp = rp_app(provider)
    browser = rp.test_client()
    r = browser.get("/auth/login", base_url=APP)
    q = {k: v[0] for k, v in parse_qs(urlsplit(r.headers["Location"]).query).items()}
    token = provider.sign(provider.id_claims(**{"nonce": q["nonce"], **change}))
    provider.codes["c"] = {**q, "id_token": token}
    r = browser.get(f"/auth/callback?code=c&state={q['state']}", base_url=APP)
    assert r.status_code == 400
    assert browser.get("/private", base_url=APP).status_code == 302


def test_foreign_signed_and_unsigned_tokens_are_refused(provider):
    rp = rp_app(provider)
    auth = rp.extensions["saasbits_flask"]
    with rp.test_request_context(base_url=APP):
        good = auth.verify_id_token(provider.sign(provider.id_claims("n")), "n")
        assert good["sub"] == "usr_1"
        foreign = new_key("k1")  # the same kid, another key
        with pytest.raises(SaasbitsError):
            auth.verify_id_token(provider.sign(provider.id_claims("n"), key=foreign), "n")
        head, body, _sig = provider.sign(provider.id_claims("n")).split(".")
        import base64
        import json

        none = base64.urlsafe_b64encode(json.dumps({"alg": "none", "kid": "k1"}).encode()).rstrip(b"=").decode()
        with pytest.raises(SaasbitsError):
            auth.verify_id_token(f"{none}.{body}.", "n")
        with pytest.raises(SaasbitsError):
            auth.verify_id_token("not a token", "n")


def test_a_new_signing_key_is_fetched_once_when_it_appears(provider):
    rp = rp_app(provider)
    auth = rp.extensions["saasbits_flask"]
    with rp.test_request_context(base_url=APP):
        auth.verify_id_token(provider.sign(provider.id_claims("n")), "n")
        assert provider.jwks_fetches == 1
        auth.verify_id_token(provider.sign(provider.id_claims("n")), "n")
        assert provider.jwks_fetches == 1  # cached
        provider.keys.insert(0, new_key("k2"))  # the provider rotates
        auth._keys_at -= 60
        assert auth.verify_id_token(provider.sign(provider.id_claims("n")), "n")["sub"] == "usr_1"
        assert provider.jwks_fetches == 2
        unknown = new_key("k3")
        with pytest.raises(SaasbitsError):  # not published: refused, and no second fetch right away
            auth.verify_id_token(provider.sign(provider.id_claims("n"), key=unknown), "n")
        assert provider.jwks_fetches == 2


def test_discovery_must_name_the_same_issuer(provider):
    provider.issuer_in_discovery = "https://other.example.com"
    rp = rp_app(provider)
    with pytest.raises(SaasbitsError):
        rp.test_client().get("/auth/login", base_url=APP)


def test_backchannel_logout_ends_the_matching_sessions(provider):
    store = MemorySessionStore()
    rp = rp_app(provider, session_store=store)
    browser, _r, _q = sign_in(provider, rp)
    other, _r, _q = sign_in(provider, rp)
    assert len(store) == 2
    api = rp.test_client()
    r = api.post("/auth/backchannel-logout", data={"logout_token": provider.logout_token(sid="sid-other")})
    assert r.status_code == 200 and r.headers["Cache-Control"] == "no-store" and len(store) == 2
    r = api.post("/auth/backchannel-logout", data={"logout_token": provider.logout_token()})
    assert r.status_code == 200 and len(store) == 0
    assert browser.get("/private", base_url=APP).status_code == 302
    sign_in(provider, rp)
    r = api.post("/auth/backchannel-logout", data={"logout_token": provider.logout_token(sid=None)})  # sub only
    assert r.status_code == 200 and len(store) == 0


@pytest.mark.parametrize(
    "change",
    [
        {"events": None},
        {"events": {"http://example.com/other": {}}},
        {"nonce": "n"},
        {"sid": None, "sub": None},
        {"aud": "another-client"},
        {"iss": "https://evil.example.com"},
        {"iat": int(time.time()) - 3600},
        {"jti": None},
    ],
)
def test_logout_tokens_that_are_refused(provider, change):
    store = MemorySessionStore()
    rp = rp_app(provider, session_store=store)
    sign_in(provider, rp)
    r = rp.test_client().post("/auth/backchannel-logout", data={"logout_token": provider.logout_token(**change)})
    assert r.status_code == 400 and len(store) == 1


def test_logout_token_replay_and_foreign_signature(provider):
    store = MemorySessionStore()
    rp = rp_app(provider, session_store=store)
    api = rp.test_client()
    token = provider.logout_token(jti="same")
    assert api.post("/auth/backchannel-logout", data={"logout_token": token}).status_code == 200
    assert api.post("/auth/backchannel-logout", data={"logout_token": token}).status_code == 400
    sign_in(provider, rp)
    from joserfc import jwt

    foreign = new_key("k1")
    now = int(time.time())
    claims = {"iss": ISSUER, "aud": "notes", "iat": now, "jti": "x", "sid": "sid-1",
              "events": {"http://schemas.openid.net/event/backchannel-logout": {}}}  # fmt: skip
    forged = jwt.encode({"alg": "RS256", "kid": "k1"}, claims, foreign)
    assert api.post("/auth/backchannel-logout", data={"logout_token": forged}).status_code == 400
    assert len(store) == 1
    assert api.post("/auth/backchannel-logout", data={}).status_code == 400


def test_refresh_entitlements(provider):
    rp = rp_app(provider)
    auth = rp.extensions["saasbits_flask"]

    @rp.get("/refresh")
    def refresh():
        from saasbits_flask import refresh_entitlements

        ent = refresh_entitlements()
        return {"ent": ent}

    browser, _r, _q = sign_in(provider, rp)
    assert browser.get("/share", base_url=APP).status_code == 403
    provider.entitlements = {**provider.entitlements, "features": ["notes.basic", "notes.share"]}
    assert browser.get("/refresh", base_url=APP).get_json()["ent"]["features"] == ["notes.basic", "notes.share"]
    assert browser.get("/share", base_url=APP).status_code == 200
    assert browser.get("/", base_url=APP).get_json()["user"]["name"] == "Ann B"
    provider.access_ok.clear()  # the access token ran out: the refresh token gets a new one
    assert browser.get("/refresh", base_url=APP).get_json()["ent"]
    assert provider.token_requests[-1]["grant_type"] == "refresh_token"
    provider.access_ok.clear()
    provider.refresh_ok.clear()  # the provider ended the session: so does the app
    assert browser.get("/refresh", base_url=APP).get_json()["ent"] is None
    assert browser.get("/private", base_url=APP).status_code == 302
    with rp.test_request_context():
        from flask import g

        g._saasbits = None
        assert auth.refresh_entitlements() is None


def test_logout_goes_to_the_provider_with_the_hint(provider):
    store = MemorySessionStore()
    rp = rp_app(provider, session_store=store)
    browser, _r, _q = sign_in(provider, rp)
    page = browser.get("/auth/logout", base_url=APP).get_data(as_text=True)  # a confirmation page
    token = page.split('name="saasbits_csrf" value="', 1)[1].split('"', 1)[0]
    r = browser.post("/auth/logout", data={"saasbits_csrf": token}, base_url=APP)
    loc = urlsplit(r.headers["Location"])
    q = {k: v[0] for k, v in parse_qs(loc.query).items()}
    assert f"{loc.scheme}://{loc.netloc}{loc.path}" == ISSUER + "/logout"
    assert q["post_logout_redirect_uri"] == APP + "/" and q["client_id"] == "notes" and q["id_token_hint"]
    assert len(store) == 0
    r = browser.get("/auth/logout", base_url=APP)  # nobody signed in: straight back
    assert r.headers["Location"] == APP + "/"


def test_sqlite_session_store(tmp_path):
    s = SQLiteSessionStore(str(tmp_path / "sessions.db"))
    s.put("a", {"sid": "1", "sub": "u", "x": [1]})
    s.put("b", {"sid": "2", "sub": "u"})
    s.put("c", {"sid": "3", "sub": "v"})
    assert s.get("a") == {"sid": "1", "sub": "u", "x": [1]}
    assert s.delete_sid("1") == 1 and s.get("a") is None
    assert s.delete_sub("u") == 1 and s.get("b") is None
    s.delete("c")
    assert s.get("c") is None


def test_settings_are_required():
    from flask import Flask

    with pytest.raises(RuntimeError):
        SaasbitsAuth(Flask("x"))
    app = Flask("y")
    app.config.update(SAASBITS_ISSUER=ISSUER + "/", SAASBITS_CLIENT_ID="notes", SAASBITS_SESSION_DB=":memory:",
                      SAASBITS_EXTERNAL_URL=APP)  # fmt: skip
    auth = SaasbitsAuth(app)
    assert auth.issuer == ISSUER and auth.client_secret is None and isinstance(auth.sessions, SQLiteSessionStore)


def test_family_helpers_for_a_parent_and_a_child(provider):
    from saasbits_flask import child, children, family, is_child

    kid = {"sub": "usr_kid", "name": "Sam", "age_group": "under_13", "has_login": False, "paused": False}
    provider.extra_claims = {"account_type": "adult", "family": {"id": "fam_1", "role": "parent", "children": [kid]}}
    rp = rp_app(provider)

    @rp.get("/fam")
    def fam():
        return {"family": family(), "children": children(), "child": child("usr_kid"), "other": child("usr_x"),
                "is_child": is_child()}  # fmt: skip

    browser, _r, _q = sign_in(provider, rp)
    got = browser.get("/fam", base_url=APP).get_json()
    assert got["family"]["id"] == "fam_1" and got["children"] == [kid] and got["child"] == kid
    assert got["other"] is None and got["is_child"] is False

    provider.extra_claims = {"account_type": "child", "age_group": "under_13", "email": None,
                             "family": {"id": "fam_1", "role": "child"}}  # fmt: skip
    browser, _r, _q = sign_in(provider, rp)
    got = browser.get("/fam", base_url=APP).get_json()
    assert got["is_child"] is True and got["children"] == [] and got["child"] is None
    assert got["family"] == {"id": "fam_1", "role": "child"}
    assert browser.get("/", base_url=APP).get_json()["user"]["age_group"] == "under_13"

    provider.extra_claims = {}  # no family scope: nothing
    browser, _r, _q = sign_in(provider, rp)
    got = browser.get("/fam", base_url=APP).get_json()
    assert got["family"] is None and got["children"] == [] and got["is_child"] is False


def test_an_account_deleted_event_reaches_the_app(provider):
    deleted = []
    store = MemorySessionStore()
    rp = rp_app(provider, session_store=store, on_account_deleted=deleted.append)
    sign_in(provider, rp)
    api = rp.test_client()
    events = {"http://schemas.openid.net/event/backchannel-logout": {}, "urn:saasbits:event:account-deleted": {}}
    r = api.post("/auth/backchannel-logout", data={"logout_token": provider.logout_token(sid=None, events=events)})
    assert r.status_code == 200 and deleted == ["usr_1"] and len(store) == 0
    # a plain logout token is not a deletion
    sign_in(provider, rp)
    api.post("/auth/backchannel-logout", data={"logout_token": provider.logout_token()})
    assert deleted == ["usr_1"] and len(store) == 0

    def broken(sub):
        raise RuntimeError("database down")

    rp2 = rp_app(provider, on_account_deleted=broken)
    r = rp2.test_client().post(
        "/auth/backchannel-logout", data={"logout_token": provider.logout_token(sid=None, events=events)}
    )
    assert r.status_code == 500  # so saasbits records the notice as not delivered


def test_claims_version_and_logout_response(provider):
    """0.9.1: a stable claims fingerprint (checked_at moves on every check, the version only when the claims change),
    and logout_response(next): the provider's sign-out, then back to the registered address and on to `next`."""
    from saasbits_flask import claims_version, logout_response, refresh_entitlements, sign_out

    store = MemorySessionStore()
    rp = rp_app(provider, session_store=store)

    @rp.get("/v")
    def v():
        return {"v": claims_version()}

    @rp.get("/refresh")
    def refresh():
        return {"ent": refresh_entitlements()}

    @rp.post("/out")
    def out():
        from flask import request

        return logout_response(request.args.get("next"))

    @rp.post("/local-out")
    def local_out():
        sign_out()
        return "ok"

    browser = rp.test_client()
    assert browser.get("/v", base_url=APP).get_json()["v"] is None
    browser, _r, _q = sign_in(provider, rp)
    v0 = browser.get("/v", base_url=APP).get_json()["v"]
    browser.get("/refresh", base_url=APP)  # the fake provider's userinfo names her "Ann B": a change
    v1 = browser.get("/v", base_url=APP).get_json()["v"]
    assert v0 and v1 and v1 != v0
    browser.get("/refresh", base_url=APP)  # checked again, nothing changed
    assert v1 and browser.get("/v", base_url=APP).get_json()["v"] == v1
    provider.entitlements = {**provider.entitlements, "features": ["notes.basic", "notes.share"]}
    browser.get("/refresh", base_url=APP)
    assert browser.get("/v", base_url=APP).get_json()["v"] not in (None, v1)

    r = browser.post("/out?next=/private%3Fx%3D1", base_url=APP)
    loc = urlsplit(r.headers["Location"])
    q = {k: v[0] for k, v in parse_qs(loc.query).items()}
    assert f"{loc.scheme}://{loc.netloc}{loc.path}" == ISSUER + "/logout" and q["post_logout_redirect_uri"] == APP + "/"
    assert len(store) == 0
    r = browser.get("/", base_url=APP)  # the provider sends the browser back here: on to `next`
    assert r.status_code == 302 and r.headers["Location"] == APP + "/private?x=1"
    assert browser.get("/", base_url=APP).status_code == 200  # only once

    browser, _r, _q = sign_in(provider, rp)
    r = browser.post("/out?next=https://evil.example/", base_url=APP)
    assert browser.get("/", base_url=APP).status_code == 200  # no `next` kept: another site is never a target
    browser, _r, _q = sign_in(provider, rp)
    assert browser.post("/local-out", base_url=APP).get_data(as_text=True) == "ok"
    assert browser.get("/v", base_url=APP).get_json()["v"] is None
    assert browser.post("/out", base_url=APP).headers["Location"] == APP + "/"  # nobody signed in: straight back
