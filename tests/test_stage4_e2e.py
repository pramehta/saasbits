"""Stage 4 check, in one process: saasbits, the example app (first party) and a second copy of it registered as a
third-party app.

A parent signs up, confirms their address, creates a family and adds a child; the child gets a login and signs in
through the example app with it, and sees the features of the family's plan; the third-party app is refused until
the parent approves it; the parent resets the child's password and the child's example-app session ends through
back-channel logout; the parent plays as the child on a shared device; the parent removes the child: every row of
the child is gone, and the apps are told the account was deleted. A second test: a co-parent's invitation.
"""

import re
from urllib.parse import urlsplit

import pytest
from sqlalchemy import select

from conftest import with_plans
from saasbits import db
from saasbits_flask import FlaskTransport
from test_stage3_e2e import APP_URL, PROVIDER, Browser, _next, load_example

THIRD_URL = "http://127.0.0.1:8002"
PW = "correct horse battery"
KID_PW = "green tiger 7"


def post(browser, page, url, **fields):
    """Opens `page` at the provider for its CSRF token, then POSTs the form to `url`."""
    html = browser.open(PROVIDER + page).get_data(as_text=True)
    token = re.search(r'name="csrf" content="([^"]+)"', html).group(1)
    return browser.open(PROVIDER + url, "POST", {"csrf": token, **fields})


def register(boss, name, url, first_party):
    form = {
        "action": "add",
        "name": name,
        "product_id": "notes",
        "redirect_uris": f"{url}/auth/callback",
        "post_logout_redirect_uris": f"{url}/",
        "backchannel_logout_uri": f"{url}/auth/backchannel-logout",
    }
    if first_party:
        form["first_party"] = "1"
    page = boss.post("/admin/clients", **form).get_data(as_text=True)
    client_id = re.search(r"<code>(cl_[0-9a-f]+)</code>", page).group(1)
    return client_id, page.split('id="client-secret">')[1].split("<")[0]


@pytest.fixture
def world(make):
    apps, delivered = {}, []

    def deliver(url, token):
        p = urlsplit(url)
        r = apps[p.netloc].test_client().post(p.path, data={"logout_token": token}, base_url=f"{p.scheme}://{p.netloc}")
        delivered.append((p.netloc, r.status_code))
        return r.status_code

    env = make(SAASBITS_BACKCHANNEL_SENDER=deliver, SAASBITS_ALLOW_PRIVATE_BACKCHANNEL=True)  # apps on 127.0.0.1
    with_plans(env)  # free: notes.basic; pro: + notes.share
    env.user("boss@example.com")
    boss = env.login("boss@example.com")
    module = load_example()
    for host, url, first in (("127.0.0.1:8001", APP_URL, True), ("127.0.0.1:8002", THIRD_URL, False)):
        cid, secret = register(boss, "Acme Notes" if first else "Other Co Notes", url, first)
        apps[host] = module.create_app(
            {
                "SECRET_KEY": f"example-{host}",
                "TESTING": True,
                "SAASBITS_ISSUER": PROVIDER,
                "SAASBITS_CLIENT_ID": cid,
                "SAASBITS_CLIENT_SECRET": secret,
                "SAASBITS_EXTERNAL_URL": url,
                "SAASBITS_TRANSPORT": FlaskTransport({"localhost": env.app}),
            }
        )
        if not first:
            env.third_id = cid
    env.apps, env.delivered, env.boss = apps, delivered, boss
    env.example, env.third = apps["127.0.0.1:8001"], apps["127.0.0.1:8002"]
    env.browser = lambda: Browser({"localhost": env.app, **apps})
    return env


def child_rows(env, cid):
    """Every row anywhere that still names the child."""
    found = {}
    with env.store.engine.connect() as c:
        for t in db.TABLES:
            for col in ("id", "user_id", "child_id", "actor_id", "created_by", "added_by", "invited_by"):
                if col in t.c and not (t.name != "users" and col == "id"):
                    n = len(c.execute(select(t).where(t.c[col] == cid)).fetchall())
                    if n:
                        found[f"{t.name}.{col}"] = n
    return found


def test_stage_4(world):
    env = world
    fam = env.store.families
    # a parent signs up and confirms their address
    parent = env.browser()
    post(parent, "/signup", "/signup", email="pat@example.com", name="Pat", password=PW)
    post(parent, "/login", "/login", email="pat@example.com", password=PW)
    parent.open(PROVIDER + env.link("pat@example.com", "confirm"))  # in the browser signed in to that account
    pat = env.store.user_by_email("pat@example.com")
    assert pat["email_verified_at"] is not None

    # creates a family (the guardian statement is recorded) and adds a child: a first name and an age group only
    assert "Create a family" in parent.open(PROVIDER + "/family").get_data(as_text=True)
    post(parent, "/family", "/family/create", name="The Example family", attest="1")
    m = fam.membership(pat["id"])
    assert m["role"] == "parent" and m["attested_at"] is not None and m["attested_ip"] == "127.0.0.1"
    post(parent, "/family", "/family/child", name="Sam", age_group="under_13", birth_year="2017")
    (kid,) = fam.children(m["family_id"])
    cid = kid["id"]
    row = env.store.user(cid)
    assert row["kind"] == "child" and row["email"] is None and row["password_hash"] is None
    env.boss.post("/admin/assign", email="pat@example.com", plan="pro")  # the family's plan

    # the child gets a login and signs in through the example app (first party) with it
    post(parent, "/family", f"/family/child/{cid}", action="login", username="Sam.Plays", password=KID_PW, again=KID_PW)
    assert fam.user_by_username("sam.plays")["id"] == cid and fam.login_on(cid)
    kidb = env.browser()
    kidb.open(APP_URL + "/kids")
    assert kidb.url.startswith(PROVIDER + "/login?next=")
    nxt = _next(kidb.url)
    r = post(kidb, "/login?mode=child", "/login", mode="child", username="sam.plays", password=KID_PW, next=nxt)
    assert kidb.url == APP_URL + "/kids" and r.status_code == 200
    page = r.get_data(as_text=True)
    assert "Playing: Sam" in page and "(in your family's plan)" in page  # notes.share comes from the parent's pro
    rec = next(iter(env.example.extensions["saasbits_flask"].sessions._data.values()))
    assert rec["user"]["account_type"] == "child" and rec["user"]["email"] is None
    assert rec["user"]["age_group"] == "under_13" and rec["family"] == {"id": m["family_id"], "role": "child"}
    # a child never reaches the adults' pages at the provider
    for path in ("/account", "/family", "/admin", "/orgs/new"):
        kidb.open(PROVIDER + path)
        assert kidb.url == PROVIDER + "/family/me", path

    # the third-party app: "ask a parent" until the parent approves it for this child
    r = kidb.open(THIRD_URL + "/kids")
    assert r.status_code == 403 and "Ask a parent first" in r.get_data(as_text=True)
    assert "Other Co Notes" in parent.open(PROVIDER + "/family").get_data(as_text=True)
    post(parent, "/family", f"/family/child/{cid}", action="approve", client_id=env.third_id)
    r = kidb.open(THIRD_URL + "/kids")
    assert kidb.url == THIRD_URL + "/kids" and r.status_code == 200 and "Playing: Sam" in r.get_data(as_text=True)

    # the parent resets the child's password: the child's example-app sessions end (back-channel logout)
    env.delivered.clear()
    post(parent, "/family", f"/family/child/{cid}", action="password", password="blue whale 42", again="blue whale 42")
    assert sorted(env.delivered) == [("127.0.0.1:8001", 200), ("127.0.0.1:8002", 200)]
    assert len(env.example.extensions["saasbits_flask"].sessions) == 0
    r = kidb.open(APP_URL + "/kids", follow=False)
    assert r.status_code == 302 and r.headers["Location"].startswith("/auth/login")

    # on a shared device the parent plays as the child: the app keys the child's data on the child's sub
    parent.open(APP_URL + "/auth/login")
    assert parent.url == APP_URL + "/"
    assert "Play as Sam" in parent.open(APP_URL + "/family").get_data(as_text=True)
    parent.open(APP_URL + f"/play/{cid}", "POST")
    r = parent.open(APP_URL + "/kids", "POST", {"note": "my first note"})
    assert "a parent playing as Sam" in r.get_data(as_text=True)
    assert env.example.extensions["acme_notes"] == {cid: ["my first note"]}
    assert parent.open(APP_URL + "/play/usr_someone_else", "POST").status_code == 404

    # the parent removes the child: every row of the child is gone, and the apps are told
    env.delivered.clear()
    r = post(parent, "/family", f"/family/child/{cid}", action="remove", confirm="DELETE")
    assert "Sam and their data are removed" in r.get_data(as_text=True)
    assert child_rows(env, cid) == {}
    assert ("127.0.0.1:8001", 200) in env.delivered and ("127.0.0.1:8002", 200) in env.delivered
    assert env.example.extensions["acme_notes"] == {}  # the app deleted what it kept under the child's sub
    assert fam.children(m["family_id"]) == []
    events = env.events()
    for e in ("family_created", "child_added", "child_login_set", "child_app_approved", "child_password_reset"):
        assert e in events
    assert "child_removed" in events


def test_co_parent_invitation_and_join(world):
    env = world
    fam = env.store.families
    env.user("pat@example.com", name="Pat")
    pat = env.login("pat@example.com")
    pat.post("/family/create", name="Example family", attest="1")
    fid = fam.membership(env.store.user_by_email("pat@example.com")["id"])["family_id"]
    pat.post("/family/invite", email="Co@Example.com")
    link = env.link("co@example.com", "family")
    assert len(fam.invites_open(fid)) == 1

    # someone else signed in cannot accept it
    env.user("eve@example.com")
    eve = env.login("eve@example.com")
    assert "This invitation is for co@example.com" in eve.text(link)
    assert eve.post(link, attest="1").status_code == 403

    # the invited adult (address not confirmed yet) signs in, states they are a guardian, and joins
    co_id = env.user("co@example.com", name="Co", verified=False)
    co = env.login("co@example.com")
    assert "Join the family" in co.text(link)
    co.post(link)  # without the statement: refused
    assert fam.membership(co_id) is None
    co.post(link, attest="1")
    m = fam.membership(co_id)
    assert m["family_id"] == fid and m["role"] == "parent" and m["attested_at"] is not None
    assert env.store.user(co_id)["email_verified_at"] is not None  # the invitation reached their inbox
    assert co.get(link).status_code == 410  # used once
    assert {p["email"] for p in fam.parents(fid)} == {"pat@example.com", "co@example.com"}
    assert "family_joined" in env.events()

    # the co-parent sees the family; a parent removes the other; cancelling an invitation
    co.post("/family/child", name="Kim", age_group="13_17")
    assert "Kim" in pat.text("/family")
    pat.post("/family/invite", email="third@example.com")
    inv = fam.invites_open(fid)[0]
    pat.post(f"/family/invite/{inv['id']}/cancel")
    assert fam.invites_open(fid) == []
    assert env.client().get(env.link("third@example.com", "family")).status_code == 410
    pat.post(f"/family/parent/{co_id}/remove")
    assert fam.membership(co_id) is None
    # the last parent cannot leave while there are children
    pat.post("/family/leave")
    assert fam.membership(env.store.user_by_email("pat@example.com")["id"]) is not None
