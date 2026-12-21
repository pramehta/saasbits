"""Fixes from real-browser end-to-end checks (0.7.0): a paused child's kind message, coming back to where a sign-up
started after confirming the email, organization names in the entitlements (contract A), the child sign-in hint
(contract B), a plain-language OAuth error page, back-channel timing, and family-changed notices (contract C)."""

from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import inspect

from conftest import PW, Relying, Sent, add_client, verify, with_plans
from saasbits import security
from saasbits.db import downgrade, make_engine, upgrade
from saasbits.oidc import outbox as outbox_mod
from saasbits.store import Store
from test_families import KID_PW, add_kid, family_of, kid_login

PAUSED = "Your account is paused for now. Ask a parent."
GENERIC_KID = "The username or password is not right."
FAMILY = "urn:saasbits:event:family-changed"
LOGOUT = "http://schemas.openid.net/event/backchannel-logout"


@pytest.fixture
def world(make):
    env = make(SAASBITS_BACKCHANNEL_SENDER=Sent())
    env.sent = env.svc.oidc.sender
    with_plans(env)
    first, secret = add_client(env, name="Kids App", product_id="notes")
    third, third_secret = add_client(
        env, name="Other Co", product_id="notes", first_party=False, backchannel_logout_uri="https://o.example.com/bc"
    )
    env.rp, env.other = Relying(env, first, secret), Relying(env, third, third_secret)
    return env


# ---------------------------------------------------------------------- 1. a paused child
def test_a_paused_child_with_the_right_password_is_told_kindly(env):
    pat, fid = family_of(env)
    sam = add_kid(env, pat, fid)
    pat.post(f"/family/child/{sam}", action="pause")
    c, r = kid_login(env)
    page = r.get_data(as_text=True)
    assert r.status_code == 403 and PAUSED in page and GENERIC_KID not in page
    assert c.get("/family/me").status_code == 302  # not signed in
    _c, wrong = kid_login(env, pw="not it at all")  # a wrong password learns nothing
    assert wrong.status_code == 400 and GENERIC_KID in wrong.get_data(as_text=True)
    assert PAUSED not in wrong.get_data(as_text=True)
    pat.post(f"/family/child/{sam}", action="resume")
    assert kid_login(env)[1].status_code == 302
    assert "login_refused_paused" in env.events()


def test_a_disabled_adult_still_gets_the_generic_answer(env):
    uid = env.user("ann@example.com")
    env.store.user_update(uid, status="disabled")
    r = env.client().post("/login", email="ann@example.com", password=PW)
    assert r.status_code == 400 and "The email or password is not right." in r.get_data(as_text=True)


# ---------------------------------------------------------------------- 2. back to where people started
def test_signing_up_from_a_product_returns_there_after_confirming(world):
    env = world
    path, params = env.rp.authorize_path()
    browser = env.client()
    r = browser.get(path)
    assert r.status_code == 302 and urlsplit(r.headers["Location"]).path == "/login"
    nxt = parse_qs(urlsplit(r.headers["Location"]).query)["next"][0]
    assert nxt.startswith("/oauth/authorize?")
    assert "/signup?next=" in browser.text(r.headers["Location"])
    r = browser.post("/signup", email="new@example.com", password=PW, name="New", next=nxt)
    assert r.status_code == 200
    link = env.link("new@example.com", "confirm")
    assert security.safe_next(parse_qs(urlsplit(link).query)["next"][0]) == nxt
    # the same browser (not signed in yet): the password on the link's page, then straight on to the product
    r = browser.post(link, action="signin", password=PW)
    assert r.status_code == 302 and r.headers["Location"] == nxt
    r = browser.get(r.headers["Location"])
    assert r.headers["Location"].startswith(env.rp.redirect + "?code=")


def test_the_confirmation_link_in_another_browser_asks_to_sign_in_then_offers_the_product(world):
    """0.8.0: another browser does not replay the product's sign-in request (its state belongs to the first
    browser); after signing in it shows "Continue to <app>" instead (tests/test_round3_fixes.py)."""
    env = world
    path, _p = env.rp.authorize_path()
    nxt = parse_qs(urlsplit(env.client().get(path).headers["Location"]).query)["next"][0]
    env.client().post("/signup", email="new@example.com", password=PW, next=nxt)
    link = env.link("new@example.com", "confirm")
    other = env.client()
    r = other.post(link, action="new", password="another good one", again="another good one")
    loc = r.headers["Location"]
    confirmed = f"/confirmed?client={env.rp.client['id']}"
    assert urlsplit(loc).path == "/login" and parse_qs(urlsplit(loc).query)["next"] == [confirmed]
    r = other.post("/login", email="new@example.com", password="another good one", next=confirmed)
    assert r.headers["Location"] == confirmed
    assert "Continue to Kids App" in other.text(confirmed)


def test_a_foreign_next_in_the_confirmation_link_is_ignored(env):
    env.client().post("/signup", email="new@example.com", password=PW, next="https://evil.example.com/")
    link = env.link("new@example.com", "confirm")
    assert "next=" not in link
    r = env.client().post(link + "?next=//evil.example.com", action="signin", password=PW)
    assert r.headers["Location"] == "/account"


def test_a_family_invitee_signs_up_and_lands_on_the_join_page(env):
    pat, fid = family_of(env)
    pat.post("/family/invite", email="co@example.com")
    join = env.link("co@example.com", "family")
    browser = env.client()
    page = browser.text(join)
    signup = urlsplit(page.split('href="/signup?', 1)[1].split('"', 1)[0].replace("&amp;", "&"))
    nxt = parse_qs(signup.path)["next"][0]
    assert nxt == join
    form = browser.text("/signup?next=" + nxt)
    assert 'value="co@example.com" readonly' in form
    r = browser.post("/signup", email="co@example.com", password=PW, name="Co", next=nxt)
    assert r.status_code == 302 and r.headers["Location"] == join  # signed in, no mail to open first
    user = env.store.user_by_email("co@example.com")
    assert user["email_verified_at"] is not None and not env.mails("co@example.com", "confirm")
    assert 'name="attest"' in browser.text(join)
    browser.post(join, attest="1")
    assert env.store.families.membership(user["id"])["family_id"] == fid
    # an address other than the invited one: the usual confirmation mail, which brings them back to the join page
    pat.post("/family/invite", email="co2@example.com")
    join2 = env.link("co2@example.com", "family")
    r = env.client().post("/signup", email="else@example.com", password=PW, next=join2)
    assert r.status_code == 200 and parse_qs(urlsplit(env.link("else@example.com", "confirm")).query)["next"] == [join2]


def test_an_unconfirmed_adult_asks_for_a_new_link_from_the_product_and_comes_back(world):
    env = world
    env.user("ann@example.com", verified=False)
    browser = env.login("ann@example.com")
    path, _p = env.rp.authorize_path()
    r = browser.get(path)
    assert r.status_code == 403
    browser.post("/account/verify", next=path)
    link = env.link("ann@example.com", "confirm")
    r = browser.get(link)
    assert r.headers["Location"] == path
    assert browser.get(path).headers["Location"].startswith(env.rp.redirect + "?code=")


# ---------------------------------------------------------------------- 3. contract A: organization names
def test_entitlements_name_the_members_organizations(world):
    env = world
    uid = env.user("ann@example.com")
    store = env.store
    school = store.org_create("Acme School", None, None)
    gid = store.org_group_add(school, "Class 4")
    store.org_join(school, uid, "member", gid)
    club = store.org_create("Chess Club", None, None)
    store.org_join(club, uid, "admin")
    gone = store.org_create("Old Org", None, None)
    store.org_join(gone, uid, "owner")
    store.org_update(gone, status="disabled")
    want = {
        school: {"name": "Acme School", "role": "member", "group_id": gid, "group_name": "Class 4"},
        club: {"name": "Chess Club", "role": "admin", "group_id": None, "group_name": None},
    }
    browser = env.login("ann@example.com")
    tokens = env.rp.sign_in(browser)
    ent = verify(env, tokens["id_token"])["entitlements"]
    assert ent["orgs"] == want and ent["roles"]["org"] == {school: "member", club: "admin"}
    auth = {"Authorization": f"Bearer {tokens['access_token']}"}
    assert env.rp.http.get("/oauth/userinfo", headers=auth).get_json()["entitlements"]["orgs"] == want
    assert env.rp.http.get("/api/entitlements", headers=auth).get_json()["orgs"] == want
    assert browser.get("/api/me/entitlements?product=notes").get_json()["orgs"] == want


def test_the_id_token_lists_at_most_the_limit_of_organizations_in_both_maps(world, monkeypatch):
    from saasbits.oidc import provider as provider_mod

    env = world
    monkeypatch.setattr(provider_mod, "ORG_CLAIM_LIMIT", 1)
    uid = env.user("ann@example.com")
    for name in ("A org", "B org"):
        env.store.org_join(env.store.org_create(name, None, None), uid, "member")
    ent = verify(env, env.rp.sign_in(env.login("ann@example.com"))["id_token"])["entitlements"]
    assert ent["org_truncated"] is True and list(ent["orgs"]) == list(ent["roles"]["org"]) and len(ent["orgs"]) == 1


# ---------------------------------------------------------------------- 4. contract B: login_hint=child
def test_login_hint_child_opens_the_player_sign_in(world):
    env = world
    pat, fid = family_of(env)
    sam = add_kid(env, pat, fid)
    path, _p = env.rp.authorize_path(login_hint="child")
    browser = env.client()
    r = browser.get(path)
    q = parse_qs(urlsplit(r.headers["Location"]).query)
    assert q["mode"] == ["child"] and q["next"][0].startswith("/oauth/authorize?")
    assert 'name="username"' in browser.text(r.headers["Location"])
    r = browser.post("/login", mode="child", username="sam.plays", password=KID_PW, next=q["next"][0])
    r = browser.get(r.headers["Location"])
    code = parse_qs(urlsplit(r.headers["Location"]).query)["code"][0]
    assert code
    # a signed-in child with the hint goes straight on
    assert env.rp.code(browser, login_hint="child")[0]
    assert sam


def test_an_adult_signed_in_is_not_used_when_a_child_is_expected(world):
    env = world
    pat, fid = family_of(env)
    sam = add_kid(env, pat, fid)
    parent = env.store.user_by_email("pat@example.com")
    path, params = env.rp.authorize_path(login_hint="child")
    r = pat.get(path)
    assert r.status_code == 302 and "code=" not in r.headers["Location"]
    loc = r.headers["Location"]
    page = pat.text(loc)
    assert "Signed in as Pat. Playing as a child? Sign in with the player&#39;s username." in page
    assert 'name="username"' in page and "Continue as Pat" in page
    nxt = parse_qs(urlsplit(loc).query)["next"][0]
    r = pat.post("/login", mode="child", username="sam.plays", password=KID_PW, next=nxt)
    assert r.headers["Location"] == nxt
    r = pat.get(nxt)
    code = parse_qs(urlsplit(r.headers["Location"]).query)["code"][0]
    tokens = env.rp.exchange(code, params["verifier"]).get_json()
    assert verify(env, tokens["id_token"])["sub"] == sam  # the browser's session is now the child's
    assert pat.get("/family/me").status_code == 200
    assert "logged_out" in env.events()  # the adult's session on this browser ended
    assert parent["kind"] != "child"


def test_continue_as_the_adult_and_prompt_none(world):
    env = world
    pat, fid = family_of(env)
    add_kid(env, pat, fid)
    path, _p = env.rp.authorize_path(login_hint="child")
    loc = pat.get(path).headers["Location"]
    page = pat.text(loc)
    go_on = page.split("Continue as Pat", 1)[0].rsplit('href="', 1)[1].split('"', 1)[0].replace("&amp;", "&")
    assert go_on.startswith("/oauth/authorize?") and "login_hint" not in go_on
    assert pat.get(go_on).headers["Location"].startswith(env.rp.redirect + "?code=")
    path, _p = env.rp.authorize_path(login_hint="child", prompt="none")
    r = pat.get(path)
    assert parse_qs(urlsplit(r.headers["Location"]).query)["error"] == ["login_required"]


# ---------------------------------------------------------------------- 5. the error page
def test_the_oauth_error_page_speaks_plainly(world):
    env = world
    r = env.client().get("/oauth/authorize?client_id=nobody&response_type=code")
    page = r.get_data(as_text=True)
    assert r.status_code == 400 and "Sign-in couldn&#39;t be finished. Please go back and try again." in page
    assert "<details" in page and "support" not in page.split("<details", 1)[0]
    pat, fid = family_of(env)
    add_kid(env, pat, fid)
    kid, _r = kid_login(env)
    page = kid.get("/oauth/authorize?client_id=nobody&response_type=code").get_data(as_text=True)
    assert "Sign-in couldn" in page and "<details" not in page and "invalid_client" not in page


# ---------------------------------------------------------------------- 6. back-channel timing
def test_backchannel_timeout_and_first_retry(make):
    env = make()
    assert env.app.config["SAASBITS_BACKCHANNEL_TIMEOUT"] == 5
    assert [outbox_mod.retry_after(n) for n in (1, 2, 3, 4)] == [2, 10, 20, 40]
    assert outbox_mod.retry_after(30) == outbox_mod.MAX_RETRY_SECONDS


# ---------------------------------------------------------------------- 7. contract C: family-changed notices
def notices(env):
    out = []
    for url, token in env.sent:
        claims = verify(env, token)
        out.append((url, claims))
    return out


def test_family_changes_reach_the_parents_products_without_signing_anyone_out(world):
    env = world
    pat, fid = family_of(env)
    parent = env.store.user_by_email("pat@example.com")["id"]
    env.rp.sign_in(pat, scope="openid family")  # the parent is signed in to the first-party product
    env.svc.oidc.ostore.consent_put(parent, env.other.client["id"], "openid")
    env.other.sign_in(pat, scope="openid")  # and to a third-party one: that one hears nothing
    env.sent.clear()
    sam = add_kid(env, pat, fid, login=False)
    got = notices(env)
    assert [u for u, _c in got] == ["https://rp.example.com/backchannel"]
    ((_url, claims),) = got
    assert claims["sub"] == parent and claims["events"] == {FAMILY: {"family_id": fid}}
    assert LOGOUT not in claims["events"]
    assert claims["_header"]["typ"] == "logout+jwt" and "sid" not in claims
    for action, extra in (
        ("login", {"username": "sam.plays", "password": KID_PW, "again": KID_PW}),
        ("pause", {}),
        ("resume", {}),
        ("profile", {"name": "Sammy", "age_group": "under_13"}),
        ("login_remove", {}),
    ):
        env.sent.clear()
        pat.post(f"/family/child/{sam}", action=action, **extra)
        fam_notices = [c for u, c in notices(env) if FAMILY in c["events"] and c["sub"] == parent]
        assert len(fam_notices) == 1, action
    env.sent.clear()
    pat.post(f"/family/child/{sam}", action="remove", confirm="DELETE")
    assert any(FAMILY in c["events"] and c["sub"] == parent for _u, c in notices(env))
    # nobody was signed out: the parent's provider sessions are open, their tokens still work
    assert env.svc.oidc.ostore.sessions_open(parent)
    assert "oidc_family_notice_sent" in env.events()


def test_a_client_that_refuses_family_notices_is_not_retried(world):
    env = world
    pat, fid = family_of(env)
    env.rp.sign_in(pat, scope="openid family")
    env.sent.status = 400
    add_kid(env, pat, fid, login=False)
    rows = [r for r in env.svc.oidc.outbox.rows() if r["family_id"]]
    assert rows and all(r["failed_at"] is not None and r["attempts"] == 1 for r in rows)
    assert "oidc_family_notice_abandoned" in env.events()


def test_no_notice_without_a_parent_session(world):
    env = world
    pat, fid = family_of(env)
    env.sent.clear()
    add_kid(env, pat, fid, login=False)
    assert env.sent == []


def test_the_outbox_family_migration_round_trip(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'f.db'}")
    upgrade(engine, "0006")
    assert "family_id" not in {c["name"] for c in inspect(engine).get_columns("backchannel_outbox")}
    upgrade(engine)
    assert "family_id" in {c["name"] for c in inspect(engine).get_columns("backchannel_outbox")}
    Store(engine)
    downgrade(engine, "0006")
    assert "family_id" not in {c["name"] for c in inspect(engine).get_columns("backchannel_outbox")}
    upgrade(engine)
    engine.dispose()


def test_entitlements_carry_the_members_own_plan_and_tier(world, make):
    from datetime import timedelta

    from saasbits.db import utcnow

    env = world
    cat, store = env.svc.catalog, env.store
    uid = env.user("ann@example.com")
    school = store.org_create("Acme School", None, None)
    store.org_join(school, uid, "member")
    cat.assign("team", org_id=school)  # an organization's plan: tier counts it, personal_* do not
    browser = env.login("ann@example.com")

    def ent():
        return browser.get("/api/me/entitlements?product=notes").get_json()

    got = ent()
    assert (got["personal_plan"], got["personal_tier"]) == ("free", "free") and got["tier"] == "pro"  # the default
    cat.assign("pro", user_id=uid)
    tokens = env.rp.sign_in(browser)
    auth = {"Authorization": f"Bearer {tokens['access_token']}"}
    for e in (
        ent(),
        verify(env, tokens["id_token"])["entitlements"],
        env.rp.http.get("/oauth/userinfo", headers=auth).get_json()["entitlements"],
        env.rp.http.get("/api/entitlements", headers=auth).get_json(),
    ):
        assert (e["personal_plan"], e["personal_tier"]) == ("pro", "pro")
    store.assignment_update(
        store.assignment(user_id=uid)["id"], cancel_at_period_end=True, plan_renews_at=utcnow() - timedelta(minutes=1)
    )
    assert (ent()["personal_plan"], ent()["personal_tier"]) == ("free", "free")  # past its end: the default again
    # no default plan: nothing of their own; a child holds their parents' plan
    env2 = with_plans(make(SAASBITS_DEFAULT_PLAN=""))
    env2.user("bob@example.com")
    got = env2.login("bob@example.com").get("/api/me/entitlements?product=notes").get_json()
    assert (got["personal_plan"], got["personal_tier"]) == (None, None)
    pat, fid = family_of(env2)
    env2.svc.catalog.assign("pro", user_id=env2.store.user_by_email("pat@example.com")["id"])
    sam = add_kid(env2, pat, fid, login=False)
    assert env2.svc.catalog.personal_plan(env2.store.user(sam)) == ("pro", "pro")
