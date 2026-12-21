"""Sessions and logout: each provider session (sid) records the clients it signed in to; signing out, signing out
everywhere, a new password, a reset, switching an account off and deleting it send back-channel logout tokens."""

from urllib.parse import urlencode

from conftest import PW, RP, Relying, add_client, verify
from saasbits.oidc.backchannel import EVENT
from saasbits.oidc.provider import ACCOUNT_DELETED


def two_apps(env):
    a, a_secret = add_client(env, name="App A", backchannel_logout_uri="https://a.example.com/bc")
    b, b_secret = add_client(env, name="App B", backchannel_logout_uri="https://b.example.com/bc")
    return Relying(env, a, a_secret), Relying(env, b, b_secret)


def logout_claims(env):
    out = []
    for url, token in env.sent:
        claims = verify(env, token)
        out.append((url, claims))
    return out


def test_sign_out_tells_the_apps_of_that_session_only(oidc):
    a, b = two_apps(oidc)
    oidc.user("ann@example.com")
    laptop, phone = oidc.login("ann@example.com"), oidc.login("ann@example.com")
    sid_laptop = verify(oidc, a.sign_in(laptop)["id_token"])["sid"]
    b.sign_in(laptop)
    sid_phone = verify(oidc, a.sign_in(phone)["id_token"])["sid"]
    assert sid_laptop != sid_phone
    laptop.post("/logout")
    sent = logout_claims(oidc)
    assert sorted(u for u, _c in sent) == ["https://a.example.com/bc", "https://b.example.com/bc"]
    uid = oidc.store.user_by_email("ann@example.com")["id"]
    for url, c in sent:
        assert c["sid"] == sid_laptop and c["sub"] == uid and c["events"] == {EVENT: {}}
        assert c["aud"] == (a.client["id"] if "a.example" in url else b.client["id"])
        assert c["iss"] == "http://localhost" and c["jti"] and "nonce" not in c and c["_header"]["typ"] == "logout+jwt"
    assert phone.get("/account").status_code == 200  # the other session goes on
    assert "oidc_logout_sent" in oidc.events()


def test_sign_out_everywhere_tells_every_session(oidc):
    a, b = two_apps(oidc)
    oidc.user("ann@example.com")
    laptop, phone = oidc.login("ann@example.com"), oidc.login("ann@example.com")
    t = a.sign_in(laptop, scope="openid offline_access")
    b.sign_in(phone)
    laptop.post("/account/sessions")
    assert len(oidc.sent) == 2
    api = oidc.app.test_client()
    assert api.get("/oauth/userinfo", headers={"Authorization": "Bearer " + t["access_token"]}).status_code == 401
    r = a.token({"grant_type": "refresh_token", "refresh_token": t["refresh_token"]})
    assert r.status_code == 400  # refresh tokens end too
    oidc.sent.clear()
    laptop.post("/account/sessions")
    assert oidc.sent == []  # nothing signed in any more


def test_password_change_reset_disable_and_delete_sign_out_of_apps(oidc):
    a, _b = two_apps(oidc)
    oidc.user("ann@example.com")
    oidc.user("boss@example.com")
    ann = oidc.login("ann@example.com")
    a.sign_in(ann)
    ann.post("/account/password", current=PW, password="another good password", again="another good password")
    assert len(oidc.sent) == 1
    a.sign_in(ann)  # this browser carries on, with a new session
    ann.post("/forgot", email="ann@example.com")
    ann.post(oidc.link("ann@example.com", "reset"), password="a third good password", again="a third good password")
    assert len(oidc.sent) == 2
    ann = oidc.login("ann@example.com", "a third good password")
    a.sign_in(ann)
    boss = oidc.login("boss@example.com")
    uid = oidc.store.user_by_email("ann@example.com")["id"]
    boss.post(f"/admin/user/{uid}", action="disable")
    assert len(oidc.sent) == 3
    boss.post(f"/admin/user/{uid}", action="enable")
    ann = oidc.login("ann@example.com", "a third good password")
    a.sign_in(ann)
    ann.post("/account/delete", current="a third good password", confirm="DELETE")
    # the deletion notice: one token per first-party app (and any app the account used), for the sub, every session
    assert len(oidc.sent) == 5
    notices = [verify(oidc, t) for _u, t in oidc.sent[3:]]
    assert {u for u, _t in oidc.sent[3:]} == {"https://a.example.com/bc", "https://b.example.com/bc"}
    assert all(c["sub"] == uid and "sid" not in c and c["events"] == {EVENT: {}, ACCOUNT_DELETED: {}} for c in notices)
    assert oidc.store.user(uid) is None


def test_without_the_deletion_event_only_the_sessions_apps_hear(make):
    from conftest import Sent

    env = make(SAASBITS_BACKCHANNEL_SENDER=Sent(), SAASBITS_ACCOUNT_DELETED_EVENT="0")
    env.sent = env.svc.oidc.sender
    a, _b = two_apps(env)
    env.user("ann@example.com")
    ann = env.login("ann@example.com")
    a.sign_in(ann)
    ann.post("/account/delete", current=PW, confirm="DELETE")
    assert len(env.sent) == 1 and verify(env, env.sent[0][1])["events"] == {EVENT: {}}


def test_a_client_that_does_not_answer_does_not_stop_the_sign_out(oidc):
    a, _b = two_apps(oidc)
    oidc.user("ann@example.com")
    ann = oidc.login("ann@example.com")
    a.sign_in(ann)
    oidc.sent.status = 503
    r = ann.post("/logout")
    assert r.status_code == 302 and "oidc_logout_failed" in oidc.events()

    def broken(url, token):
        raise TimeoutError("no answer")

    oidc.svc.oidc.sender = broken
    ann = oidc.login("ann@example.com")
    a.sign_in(ann)
    assert ann.post("/logout").status_code == 302


def test_rp_initiated_logout(oidc):
    a, _b = two_apps(oidc)
    oidc.user("ann@example.com")
    ann = oidc.login("ann@example.com")
    hint = a.sign_in(ann)["id_token"]
    q = urlencode({"id_token_hint": hint, "post_logout_redirect_uri": RP + "/bye", "state": "s1"})
    r = ann.get("/oauth/logout?" + q)
    assert r.status_code == 302 and r.headers["Location"] == RP + "/bye?state=s1"
    assert ann.get("/account").status_code == 302  # signed out here
    assert len(oidc.sent) == 1  # and the session's apps were told
    r = ann.get("/oauth/logout?" + q)  # already signed out: the hint still allows the way back
    assert r.headers["Location"] == RP + "/bye?state=s1"


def test_logout_of_someone_else_asks_first(oidc):
    a, _b = two_apps(oidc)
    oidc.user("ann@example.com")
    oidc.user("bob@example.com")
    bobs = a.sign_in(oidc.login("bob@example.com"))["id_token"]
    ann = oidc.login("ann@example.com")
    q = urlencode({"id_token_hint": bobs, "post_logout_redirect_uri": RP + "/bye"})
    r = ann.get("/oauth/logout?" + q)
    assert r.status_code == 200 and "App A asked to sign you out" in r.get_data(as_text=True)
    r = ann.post("/oauth/logout/confirm", decision="no")
    assert ann.get("/account").status_code == 200
    ann.get("/oauth/logout?" + q)
    r = ann.post("/oauth/logout/confirm", decision="yes")
    assert r.headers["Location"] == RP + "/bye" and ann.get("/account").status_code == 302


def test_session_records_and_export(oidc):
    a, _b = two_apps(oidc)
    oidc.user("ann@example.com")
    ann = oidc.login("ann@example.com")
    a.sign_in(ann)
    doc = ann.get("/account/export").get_json()["data"]
    assert doc["app_sign_ins"][0]["name"] == "App A" and doc["app_sign_ins"][0]["ended_at"] is None
