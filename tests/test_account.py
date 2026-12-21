"""The member's own account: profile, email check, password, sessions, export and delete."""

import json

from conftest import PW

NEW = "a new long password"


def test_account_page(env):
    env.user("a@example.com", name="Ann")
    page = env.login("a@example.com").text("/account")
    for marker in (
        "Your account",
        "a@example.com",
        'id="profile"',
        'id="security"',
        'id="organizations"',
        'id="delete"',
        "User",
    ):
        assert marker in page
    assert env.client().get("/account").status_code == 302


def test_profile(env):
    uid = env.user("a@example.com")
    c = env.login("a@example.com")
    c.post("/account/profile", name="  Ann Example  ")
    assert env.store.user(uid)["name"] == "Ann Example"
    c.post("/account/profile", name="x" * 200)
    assert len(env.store.user(uid)["name"]) == 80


def test_resend_the_confirmation_is_limited(env):
    env.user("a@example.com", verified=False)
    c = env.login("a@example.com")
    assert "not confirmed yet" in c.text("/account")
    for _ in range(5):
        c.post("/account/verify")
    assert len(env.mails("a@example.com", "confirm")) == 3
    c.get(env.link("a@example.com", "confirm"))
    assert "is confirmed" in c.text("/account")


def test_change_password_and_sign_out_everywhere(env):
    env.user("a@example.com")
    c, other = env.login("a@example.com"), env.login("a@example.com")
    c.post("/account/password", current="nope", password=NEW, again=NEW)
    assert "current password is not right" in c.text("/account")
    assert other.get("/account").status_code == 200  # a failed try changes nothing
    c.post("/account/password", current=PW, password=NEW, again="different")
    assert "do not match" in c.text("/account")
    c.post("/account/password", current=PW, password=NEW, again=NEW)
    assert c.get("/account").status_code == 200  # this browser carries on
    assert other.get("/account").status_code == 302  # the other one is out
    assert env.mails("a@example.com", "was changed")
    other = env.login("a@example.com", NEW)
    c.post("/account/sessions")
    assert (c.get("/account").status_code, other.get("/account").status_code) == (200, 302)
    assert {"password_changed", "sessions_ended"} <= set(env.events())


def test_an_account_without_a_password_sets_one(env):
    env.user("g@example.com", pw="", google_sub="google-9")
    c = env.client()
    with c.c.session_transaction() as s:  # signed in as if through Google
        u = env.store.user_by_email("g@example.com")
        env.store.session_start("sid-google", u["id"])  # the server's record of the session
        s["uid"], s["ep"], s["csrf"], s["sid"] = u["id"], 0, "t", "sid-google"
    page = c.text("/account")
    assert "Set a password" in page and "Current password" not in page
    c.c.post("/account/password", data={"csrf": "t", "password": NEW, "again": NEW})
    env.login("g@example.com", NEW)


def test_export(env):
    uid = env.user("a@example.com")
    c = env.login("a@example.com")
    oid = env.store.org_create("Acme", None, uid)
    env.store.org_join(oid, uid, "owner")
    r = c.get("/account/export")
    assert r.status_code == 200 and "attachment" in r.headers["Content-Disposition"]
    doc = json.loads(r.get_data(as_text=True))["data"]
    assert doc["account"]["email"] == "a@example.com" and doc["account"]["has_password"] is True
    assert "password_hash" not in json.dumps(doc) and "$argon2" not in json.dumps(doc)
    assert doc["organizations"][0]["org_name"] == "Acme"
    assert any(e["event"] == "logged_in" for e in doc["audit_log"])
    assert "data_exported" in env.events()


def test_delete(env):
    uid = env.user("a@example.com")
    c = env.login("a@example.com")
    solo = env.store.org_create("Solo", None, uid)
    env.store.org_join(solo, uid, "owner")
    c.post("/account/delete", current="wrong", confirm="DELETE")
    assert "current password is not right" in c.text("/account")
    c.post("/account/delete", current=PW, confirm="nope")
    assert "Type DELETE to confirm" in c.text("/account")
    assert env.store.user(uid)
    r = c.post("/account/delete", current=PW, confirm="delete")
    assert r.status_code == 302 and c.get("/account").status_code == 302
    assert env.store.user(uid) is None and env.store.org(solo) is None  # an organization only they belonged to goes too
    rows = env.store.audit_rows()
    assert all(r["user_id"] != uid and r["actor_id"] != uid for r in rows)
    assert "account_deleted" in env.events()
    assert env.client().post("/login", email="a@example.com", password=PW).status_code == 400


def test_delete_is_blocked_for_the_only_owner_of_a_shared_organization(env):
    uid, bid = env.user("a@example.com"), env.user("b@example.com")
    oid = env.store.org_create("Shared", None, uid)
    env.store.org_join(oid, uid, "owner")
    env.store.org_join(oid, bid, "member")
    c = env.login("a@example.com")
    c.post("/account/delete", current=PW, confirm="DELETE")
    assert "First give someone else ownership of: Shared" in c.text("/account")
    env.store.org_member_set(oid, bid, role="owner")
    c.post("/account/delete", current=PW, confirm="DELETE")
    assert env.store.user(uid) is None and env.store.org(oid)


def test_leave_an_organization(env):
    uid, bid = env.user("a@example.com"), env.user("b@example.com")
    oid = env.store.org_create("Acme", None, uid)
    env.store.org_join(oid, uid, "owner")
    env.store.org_join(oid, bid, "member")
    a = env.login("a@example.com")
    a.post(f"/account/leave/{oid}")
    assert "at least one owner" in a.text("/account")
    b = env.login("b@example.com")
    b.post(f"/account/leave/{oid}")
    assert env.store.org_member(oid, bid) is None
    assert b.post("/account/leave/org_nope").status_code == 404
