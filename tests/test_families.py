"""Families: making one, children's profiles, children's own logins, what a child may reach, parent controls,
privacy (export, removal), the OpenID Connect claims and approvals, and the family's plan."""

import pytest

from conftest import PW, Relying, Sent, add_client, verify, with_plans
from saasbits import security

KID_PW = "green tiger 7"


def family_of(env, email="pat@example.com", **kw):
    """A verified parent with a family -> (their browser, family id)."""
    env.user(email, name="Pat", **kw)
    pat = env.login(email)
    pat.post("/family/create", name="Example family", attest="1")
    return pat, env.store.families.membership(env.store.user_by_email(email)["id"])["family_id"]


def add_kid(env, pat, fid, name="Sam", login=True, username="sam.plays", age_group="under_13"):
    pat.post("/family/child", name=name, age_group=age_group)
    cid = next(c["id"] for c in env.store.families.children(fid) if c["name"] == name)
    if login:
        pat.post(f"/family/child/{cid}", action="login", username=username, password=KID_PW, again=KID_PW)
    return cid


def kid_login(env, username="sam.plays", pw=KID_PW, **kw):
    c = env.client()
    r = c.post("/login", mode="child", username=username, password=pw, **kw)
    return c, r


# ---------------------------------------------------------------------- making a family
def test_only_a_verified_adult_who_states_they_are_a_guardian_makes_a_family(env):
    fam = env.store.families
    uid = env.user("pat@example.com", verified=False)
    pat = env.login("pat@example.com")
    assert "Confirm your email address first" in pat.text("/family")
    pat.post("/family/create", name="F", attest="1")
    assert fam.membership(uid) is None
    env.store.user_update(uid, email_verified_at=env.store.user(uid)["created_at"])
    pat.post("/family/create", name="F")  # no statement
    pat.post("/family/create", name="", attest="1")  # no name
    assert fam.membership(uid) is None
    pat.post("/family/create", name="F", attest="1")
    m = fam.membership(uid)
    assert m["role"] == "parent" and m["attested_ip"] == "127.0.0.1"
    pat.post("/family/create", name="G", attest="1")  # one family per account
    assert fam.membership(uid)["family_name"] == "F"
    pat.post("/family/rename", name="New name")
    assert fam.family(m["family_id"])["name"] == "New name"
    assert {"family_created", "family_renamed"} <= set(env.events())


def test_families_can_be_switched_off(make):
    env = make(SAASBITS_FAMILIES="0")
    env.user("pat@example.com")
    pat = env.login("pat@example.com")
    assert pat.get("/family").status_code == 404
    page = pat.text("/account")
    assert "Player (child)" not in env.client().text("/login") and 'id="family"' not in page


# ---------------------------------------------------------------------- children's profiles
def test_a_child_profile_is_minimal(env):
    pat, fid = family_of(env)
    fam = env.store.families
    for bad in (
        {"name": "", "age_group": "under_13"},
        {"name": "sam@example.com", "age_group": "under_13"},
        {"name": "Sam", "age_group": "adult"},
        {"name": "Sam", "age_group": "under_13", "birth_year": "1990"},
        {"name": "Sam", "age_group": "under_13", "birth_year": "20x7"},
    ):
        pat.post("/family/child", **bad)
    assert fam.children(fid) == []
    pat.post("/family/child", name="  Sam   the  Great ", age_group="under_13", birth_year="2016")
    (kid,) = fam.children(fid)
    u = env.store.user(kid["id"])
    assert u["kind"] == "child" and u["email"] is None and u["password_hash"] is None and u["username"] is None
    assert kid["name"] == "Sam the Great" and kid["birth_year"] == 2016 and not kid["has_login"]
    pat.post(f"/family/child/{kid['id']}", action="profile", name="Sammy", age_group="13_17", birth_year="")
    kid = fam.children(fid)[0]
    assert (kid["name"], kid["age_group"], kid["birth_year"]) == ("Sammy", "13_17", None)


def test_age_groups_are_configurable(make):
    env = make(SAASBITS_CHILD_AGE_GROUPS="little,big")
    pat, fid = family_of(env)
    pat.post("/family/child", name="Sam", age_group="under_13")
    assert env.store.families.children(fid) == []
    pat.post("/family/child", name="Sam", age_group="big")
    assert env.store.families.children(fid)[0]["age_group"] == "big"
    assert ">big<" in pat.text("/family")  # no wording for it: the id itself


# ---------------------------------------------------------------------- children's own logins
def test_username_and_password_rules():
    assert security.valid_username("sam.plays") and security.valid_username("k9_x-y")
    for bad in ("sa", "sam@example.com", "-sam", "sam plays", "x" * 25, ""):
        assert not security.valid_username(bad), bad
    for pw, why in (("abc", "short"), ("123456", "common"), ("aaaaaaa", "common"), ("sam.plays1", "common")):
        with pytest.raises(security.PasswordError) as e:
            security.check_child_password(pw, "sam.plays", 6)
        assert e.value.key == why
    security.check_child_password("tiger7", "sam", 6)
    with pytest.raises(security.PasswordError):
        security.check_child_password("ti7", "sam", 2)  # never below the floor


def test_a_parent_gives_a_login_and_usernames_are_unique(env):
    pat, fid = family_of(env)
    fam = env.store.families
    sam = add_kid(env, pat, fid, login=False)
    kim = add_kid(env, pat, fid, name="Kim", login=False)
    post = lambda cid, **f: pat.post(f"/family/child/{cid}", action="login", **f)  # noqa: E731
    post(sam, username="sam@example.com", password=KID_PW, again=KID_PW)
    post(sam, username="sam.plays", password="tiger", again="tiger")
    post(sam, username="sam.plays", password=KID_PW, again="something else")
    assert not fam.login_on(sam)
    post(sam, username="Sam.Plays", password=KID_PW, again=KID_PW)
    assert fam.login_on(sam) and env.store.user(sam)["username"] == "sam.plays"
    assert "That username is taken" in pat.text(post(kim, username="SAM.PLAYS", password=KID_PW, again=KID_PW).location)
    assert not fam.login_on(kim)
    post(sam, username="sammy", password=KID_PW, again=KID_PW)  # a new username for the same child
    assert fam.user_by_username("sammy")["id"] == sam and fam.user_by_username("sam.plays") is None


def test_shorter_child_passwords_are_configurable(make):
    env = make(SAASBITS_CHILD_MIN_PASSWORD="8")
    pat, fid = family_of(env)
    sam = add_kid(env, pat, fid, login=False)
    pat.post(f"/family/child/{sam}", action="login", username="sam.plays", password="tiger7", again="tiger7")
    assert not env.store.families.login_on(sam)
    pat.post(f"/family/child/{sam}", action="login", username="sam.plays", password=KID_PW, again=KID_PW)
    assert env.store.families.login_on(sam)


def test_child_sign_in_answers_the_same_and_is_rate_limited(env):
    pat, fid = family_of(env)
    add_kid(env, pat, fid)
    c, r = kid_login(env)
    assert r.status_code == 302 and r.headers["Location"] == "/family/me"
    assert "Hello, Sam!" in c.text("/family/me")
    _c, wrong = kid_login(env, pw="not it at all")
    _c, nobody = kid_login(env, username="nobody.here", pw="not it at all")
    assert wrong.status_code == nobody.status_code == 400
    msg = "The username or password is not right."
    assert msg in wrong.get_data(as_text=True) and msg in nobody.get_data(as_text=True)
    _c, adult = kid_login(env, username="pat@example.com", pw=PW)  # adults use the email form
    assert adult.status_code == 400
    for _ in range(4):
        kid_login(env, pw="not it at all")
    _c, r = kid_login(env)  # even the right password, once blocked
    assert r.status_code == 429
    assert "login_failed" in env.events()


def test_a_child_cannot_use_the_adult_form_google_or_forgot(env):
    pat, fid = family_of(env)
    add_kid(env, pat, fid)
    c = env.client()
    assert c.post("/login", email="sam.plays", password=KID_PW).status_code == 400
    c.post("/forgot", email="sam.plays")
    assert len(env.mailer.sent) == 0


def test_every_login_change_ends_the_childs_sessions(env):
    pat, fid = family_of(env)
    sam = add_kid(env, pat, fid)
    fam = env.store.families

    def signed_in(c):
        return c.get("/family/me").status_code == 200

    c, _r = kid_login(env)
    pat.post(f"/family/child/{sam}", action="password", password="blue whale 42", again="blue whale 42")
    assert not signed_in(c)
    c, _r = kid_login(env, pw="blue whale 42")
    pat.post(f"/family/child/{sam}", action="login_off")
    assert not signed_in(c) and kid_login(env, pw="blue whale 42")[1].status_code == 403  # the right password
    pat.post(f"/family/child/{sam}", action="login_on")
    c, _r = kid_login(env, pw="blue whale 42")
    pat.post(f"/family/child/{sam}", action="pause")
    assert not signed_in(c) and kid_login(env, pw="blue whale 42")[1].status_code == 403
    assert "paused" in pat.text("/family")
    pat.post(f"/family/child/{sam}", action="resume")
    c, _r = kid_login(env, pw="blue whale 42")
    assert signed_in(c)
    pat.post(f"/family/child/{sam}", action="login_remove")
    assert not signed_in(c) and env.store.user(sam)["username"] is None and not fam.login_on(sam)
    for e in ("child_password_reset", "child_login_off", "child_login_on", "child_paused", "child_resumed",
              "child_login_removed"):  # fmt: skip
        assert e in env.events()


def test_a_child_reaches_only_their_own_page(env):
    pat, fid = family_of(env)
    add_kid(env, pat, fid)
    c, _r = kid_login(env)
    paths = ("/", "/account", "/family", "/admin", "/orgs/new", "/api/me/entitlements?product=x", "/account/export")
    for path in paths:
        r = c.get(path)
        assert r.status_code == 302 and r.headers["Location"] in ("/family/me", "/login"), path
    assert c.get("/").headers["Location"] == "/family/me"
    for path, data in (("/account/delete", {"confirm": "DELETE"}), ("/family/create", {"name": "x", "attest": "1"})):
        assert c.post(path, **data).headers["Location"] == "/family/me"
    page = c.text("/family/me")
    assert "Sign out" in page and 'href="/account"' not in page
    c.post("/logout")
    assert c.get("/family/me").status_code == 302


def test_another_adult_cannot_touch_someone_elses_child(env):
    pat, fid = family_of(env)
    sam = add_kid(env, pat, fid)
    eve, _fid = family_of(env, "eve@example.com")
    assert eve.post(f"/family/child/{sam}", action="pause").status_code == 404
    assert eve.get(f"/family/child/{sam}/export").status_code == 404
    env.user("bob@example.com")
    bob = env.login("bob@example.com")
    assert bob.post(f"/family/child/{sam}", action="remove", confirm="DELETE").status_code == 404
    assert env.store.user(sam)["status"] == "active"


# ---------------------------------------------------------------------- parent controls and privacy
def test_a_parent_downloads_a_childs_data(env):
    pat, fid = family_of(env)
    sam = add_kid(env, pat, fid)
    r = pat.get(f"/family/child/{sam}/export")
    assert r.headers["Content-Disposition"] == 'attachment; filename="child-account-data.json"'
    doc = r.get_json()["data"]
    assert doc["account"]["kind"] == "child" and doc["account"]["username"] == "sam.plays"
    assert "password_hash" not in doc["account"] and doc["account"]["email"] is None
    assert doc["family"]["age_group"] == "under_13" and doc["family"]["family_id"] == fid
    mine = pat.get("/account/export").get_json()["data"]["family"]
    assert mine["role"] == "parent" and mine["guardian_attested_at"] and mine["children"][0]["id"] == sam
    assert "child_exported" in env.events()


def test_removing_a_child_needs_the_word_and_removes_everything(env):
    pat, fid = family_of(env)
    sam = add_kid(env, pat, fid)
    pat.post(f"/family/child/{sam}", action="remove", confirm="nope")
    assert env.store.user(sam)
    pat.post(f"/family/child/{sam}", action="remove", confirm="delete")
    assert env.store.user(sam) is None and env.store.families.children(fid) == []
    assert all(r["user_id"] != sam for r in env.store.audit_rows(1000))
    assert env.store.families.family(fid)  # the family stays, with its parent


def test_parents_and_deleting_accounts(env):
    pat, fid = family_of(env)
    fam = env.store.families
    pid = env.store.user_by_email("pat@example.com")["id"]
    sam = add_kid(env, pat, fid)
    pat.post("/account/delete", current=PW, confirm="DELETE")
    assert env.store.user(pid)  # the only parent of a family with children
    pat.post(f"/family/child/{sam}", action="remove", confirm="DELETE")
    pat.post("/account/delete", current=PW, confirm="DELETE")
    assert env.store.user(pid) is None and fam.family(fid) is None  # nobody left: the family goes too
    # a parent who leaves an empty family takes it with them
    pat, fid = family_of(env, "kim@example.com")
    pat.post("/family/leave")
    assert fam.family(fid) is None


# ---------------------------------------------------------------------- OpenID Connect
@pytest.fixture
def kids(make):
    env = make(SAASBITS_BACKCHANNEL_SENDER=Sent())
    env.sent = env.svc.oidc.sender
    with_plans(env)
    first, first_secret = add_client(env, name="Kids App", product_id="notes")
    third, third_secret = add_client(
        env, name="Other Co", product_id="notes", first_party=False, backchannel_logout_uri="https://o.example.com/bc"
    )
    env.first, env.third = Relying(env, first, first_secret), Relying(env, third, third_secret)
    env.pat, env.fid = family_of(env)
    env.sam = add_kid(env, env.pat, env.fid)
    return env


def test_family_claims_for_a_parent(kids):
    env = kids
    pid = env.store.user_by_email("pat@example.com")["id"]
    claims = verify(env, env.first.sign_in(env.pat, scope="openid email family")["id_token"])
    assert claims["account_type"] == "adult" and claims["email"] == "pat@example.com"
    assert claims["family"] == {
        "id": env.fid,
        "role": "parent",
        "children": [{"sub": env.sam, "name": "Sam", "age_group": "under_13", "has_login": True, "paused": False}],
    }
    claims = verify(env, env.first.sign_in(env.pat, scope="openid email")["id_token"])
    assert "family" not in claims and "account_type" not in claims
    env.user("solo@example.com")
    claims = verify(env, env.first.sign_in(env.login("solo@example.com"), scope="openid family")["id_token"])
    assert claims["account_type"] == "adult" and "family" not in claims
    tokens = env.first.sign_in(env.pat, scope="openid family")
    info = env.first.http.get("/oauth/userinfo", headers={"Authorization": f"Bearer {tokens['access_token']}"})
    assert info.get_json()["family"]["children"][0]["sub"] == env.sam
    assert pid


def test_claims_for_a_child_never_carry_an_email(kids):
    env = kids
    c, _r = kid_login(env)
    tokens = env.first.sign_in(c, scope="openid email profile entitlements family")
    claims = verify(env, tokens["id_token"])
    assert claims["sub"] == env.sam and claims["name"] == "Sam"
    assert claims["account_type"] == "child" and claims["age_group"] == "under_13"
    assert claims["family"] == {"id": env.fid, "role": "child"}
    assert "email" not in claims and "email_verified" not in claims
    assert claims["entitlements"]["features"] == ["notes.basic"] and claims["entitlements"]["unlimited"] is False
    claims = verify(env, env.first.sign_in(c, scope="openid")["id_token"])
    assert claims["account_type"] == "child" and "family" not in claims  # without the scope: still a child


def test_a_third_party_app_needs_a_parents_approval(kids):
    env = kids
    c, _r = kid_login(env)
    path, _p = env.third.authorize_path(scope="openid profile")
    r = c.get(path)
    assert r.status_code == 403 and "Ask a parent first" in r.get_data(as_text=True)
    path, _p = env.third.authorize_path(scope="openid", prompt="none")
    r = c.get(path)
    assert r.status_code == 302 and "error=access_denied" in r.headers["Location"]
    assert c.post(env.third.authorize_path()[0], decision="allow").status_code == 403  # a child cannot consent
    assert "oidc_child_needs_approval" in env.events()
    env.pat.post(f"/family/child/{env.sam}", action="approve", client_id=env.third.client["id"])
    tokens = env.third.sign_in(c, scope="openid profile offline_access")  # no consent screen: the parent approved
    assert verify(env, tokens["id_token"])["sub"] == env.sam
    # taking the approval back signs the child out, and the refresh token no longer works
    env.pat.post(f"/family/child/{env.sam}", action="unapprove", client_id=env.third.client["id"])
    r = env.third.token({"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"]})
    assert r.status_code == 400
    assert any(u == "https://o.example.com/bc" for u, _t in env.sent)
    c, _r = kid_login(env)
    assert c.get(env.third.authorize_path()[0]).status_code == 403
    # only third-party apps can be approved
    r = env.pat.post(f"/family/child/{env.sam}", action="approve", client_id=env.first.client["id"])
    assert r.status_code == 404


def test_a_refresh_token_of_an_approved_app_stops_when_the_approval_is_gone(kids):
    env = kids
    env.pat.post(f"/family/child/{env.sam}", action="approve", client_id=env.third.client["id"])
    c, _r = kid_login(env)
    tokens = env.third.sign_in(c, scope="openid offline_access")
    env.store.families.unapprove(env.sam, env.third.client["id"])  # behind the provider's back: still refused
    r = env.third.token({"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"]})
    assert r.status_code == 400


def test_removing_a_child_tells_every_app_that_may_keep_their_data(kids):
    env = kids
    env.pat.post(f"/family/child/{env.sam}", action="approve", client_id=env.third.client["id"])
    env.sent.clear()
    env.pat.post(f"/family/child/{env.sam}", action="remove", confirm="DELETE")
    from saasbits.oidc.provider import ACCOUNT_DELETED

    got = {u: verify(env, t) for u, t in env.sent}
    assert set(got) == {"https://rp.example.com/backchannel", "https://o.example.com/bc"}
    assert all(c["sub"] == env.sam and ACCOUNT_DELETED in c["events"] for c in got.values())


# ---------------------------------------------------------------------- the family's plan
def test_a_child_holds_the_familys_plan(kids):
    env = kids
    cat = env.svc.catalog
    sam = env.store.user(env.sam)
    assert cat.entitlements(sam, "notes")["features"] == ["notes.basic"]  # the parent's default plan
    env.user("co@example.com")
    co_id = env.store.user_by_email("co@example.com")["id"]
    env.store.families.add_parent(env.fid, co_id, None, None)
    cat.assign("pro", user_id=co_id)  # either parent's personal plan counts
    assert "notes.share" in cat.entitlements(sam, "notes")["features"]
    oid = env.store.org_create("Acme Inc", None, co_id)
    env.store.org_join(oid, co_id, "owner")
    cat.assign("team", org_id=oid)  # a parent's organization plan is not passed down
    assert "notes.export" not in cat.entitlements(sam, "notes")["features"]
    env.store.user_update(env.sam, is_super_admin=True)  # and a child never has staff powers
    assert cat.entitlements(env.store.user(env.sam), "notes", staff=True)["unlimited"] is False
