"""Fixes from round-3 browser checks (0.8.0): `next` on every link between the sign-in pages, an email confirmed in
another browser does not replay a product's sign-in (initiate_login_uri), entitlements-changed notices (contract D)
and the family page's way back to the app (return_to)."""

import html
from urllib.parse import parse_qs, quote, urlsplit

import pytest
from sqlalchemy import inspect

from conftest import PW, RP, Relying, Sent, add_client, verify, with_plans
from saasbits.db import downgrade, make_engine, upgrade
from saasbits.store import Store
from test_families import add_kid, family_of, kid_login

RIGHTS = "urn:saasbits:event:entitlements-changed"
LOGOUT = "http://schemas.openid.net/event/backchannel-logout"


@pytest.fixture
def world(make):
    env = make(SAASBITS_BACKCHANNEL_SENDER=Sent())
    env.sent = env.svc.oidc.sender
    with_plans(env)
    first, secret = add_client(env, name="Kids App", product_id="notes")
    third, third_secret = add_client(
        env, name="Other Co", product_id="notes", first_party=False, redirect_uris=["https://o.example.com/cb"],
        post_logout_redirect_uris=[], backchannel_logout_uri="https://o.example.com/bc",
    )  # fmt: skip
    env.rp = Relying(env, first, secret)
    env.other = Relying(env, third, third_secret, redirect="https://o.example.com/cb")
    return env


def hrefs(page):
    return [html.unescape(h) for h in __import__("re").findall(r'href="([^"]+)"', page)]


# ---------------------------------------------------------------------- 1. `next` on every link
def test_every_link_between_the_sign_in_pages_keeps_next(env):
    nxt = "/oauth/authorize?client_id=x&state=s"
    q = "next=" + quote(nxt, safe="")
    c = env.client()
    login = hrefs(c.text("/login?" + q))
    assert any(h.startswith("/signup?") and parse_qs(urlsplit(h).query)["next"] == [nxt] for h in login)
    signups = [h for h in login if h.startswith("/signup")]
    assert signups and all("next=" in h for h in signups)  # the header tab too, not only the bottom link
    forgot = [h for h in login if h.startswith("/forgot")]
    assert forgot and parse_qs(urlsplit(forgot[0]).query)["next"] == [nxt]
    for page in ("/signup?" + q, "/forgot?" + q):
        logins = [h for h in hrefs(c.text(page)) if h.startswith("/login")]
        assert logins and all(parse_qs(urlsplit(h).query).get("next") == [nxt] for h in logins), page
    assert f'name="next" value="{html.escape(nxt)}"' in c.text("/forgot?" + q).replace("&#34;", '"')
    r = c.post("/forgot", email="nobody@example.com", next=nxt)
    assert any(parse_qs(urlsplit(h).query).get("next") == [nxt] for h in hrefs(r.get_data(as_text=True)))
    child = hrefs(c.text("/login?mode=child&" + q))  # the header's sign-in keeps the player mode
    assert any(h.startswith("/login?") and parse_qs(urlsplit(h).query).get("mode") == ["child"] for h in child)
    assert "/signup" in hrefs(c.text("/login"))  # without next: plain links


# ---------------------------------------------------------------------- 2. confirming in another browser
def start_signup(env, email="new@example.com"):
    path, _p = env.rp.authorize_path()
    browser = env.client()
    nxt = parse_qs(urlsplit(browser.get(path).headers["Location"]).query)["next"][0]
    browser.post("/signup", email=email, password=PW, next=nxt)
    return browser, nxt, env.link(email, "confirm")


def test_another_browser_sees_continue_to_the_app_and_never_gets_the_stored_request(world):
    env = world
    _first, nxt, link = start_signup(env)
    other = env.client()
    r = other.post(link, action="signin", password=PW)
    confirmed = f"/confirmed?client={env.rp.client['id']}"
    assert r.status_code == 302 and r.headers["Location"] == confirmed
    assert env.store.user_by_email("new@example.com")["email_verified_at"] is not None
    page = other.text(confirmed)
    assert "Your email is confirmed" in page and "Continue to Kids App" in page
    assert RP + "/bye" in hrefs(page)  # no initiate_login_uri: the first post-logout URI
    assert nxt not in page


def test_the_same_browser_continues_straight_on_also_after_signing_in_first(world):
    env = world
    browser, nxt, link = start_signup(env)
    browser.post("/login", email="new@example.com", password=PW)  # signs in before opening the link
    r = browser.get(link)
    assert r.headers["Location"] == nxt
    assert browser.get(nxt).headers["Location"].startswith(env.rp.redirect + "?code=")


def test_a_signed_in_other_browser_of_the_same_account_gets_the_continue_page(world):
    env = world
    _first, _nxt, link = start_signup(env)
    other = env.login("new@example.com")
    r = other.get(link)
    assert r.headers["Location"] == f"/confirmed?client={env.rp.client['id']}"


def test_the_continue_button_uses_initiate_login_uri_then_the_fallbacks(world):
    from saasbits.oidc.clients import ClientError, start_uri

    env = world
    cl = env.svc.oidc.clients
    form = {"name": "Kids App", "redirect_uris": [RP + "/cb"], "post_logout_redirect_uris": [RP + "/bye"],
            "backchannel_logout_uri": RP + "/backchannel", "product_id": "notes", "first_party": "1",
            "initiate_login_uri": RP + "/auth/login"}  # fmt: skip
    cl.change(env.rp.client["id"], form)
    _f, _n, link = start_signup(env)
    other = env.client()
    page = other.text(other.post(link, action="signin", password=PW).headers["Location"])
    assert RP + "/auth/login" in hrefs(page)
    client = env.svc.oidc.ostore.client(env.rp.client["id"])
    assert start_uri(client) == RP + "/auth/login"
    assert start_uri({**client, "initiate_login_uri": None}) == RP + "/bye"
    assert start_uri({**client, "initiate_login_uri": None, "post_logout_redirect_uris": []}) == RP + "/"
    with pytest.raises(ClientError):
        cl.change(env.rp.client["id"], {**form, "initiate_login_uri": "http://rp.example.com/x"})
    assert env.client().get("/confirmed?client=nope").status_code == 302


def test_initiate_login_uri_in_the_admin_form_and_the_cli(world):
    env = world
    env.user("boss@example.com")
    env.store.user_update(env.store.user_by_email("boss@example.com")["id"], is_super_admin=True)
    boss = env.login("boss@example.com")
    assert 'name="initiate_login_uri"' in boss.text("/admin?tab=clients&client=" + env.rp.client["id"])
    boss.post("/admin/clients", action="add", name="Board", redirect_uris=RP + "/cb2",
              initiate_login_uri=RP + "/start")  # fmt: skip
    added = [c for c in env.svc.oidc.ostore.clients() if c["name"] == "Board"]
    assert added and added[0]["initiate_login_uri"] == RP + "/start"
    out = env.app.test_cli_runner().invoke(
        args=["clients", "add", "--name", "Cli", "--redirect-uri", RP + "/cb3", "--initiate-login-uri", RP + "/go"]
    )
    assert out.exit_code == 0, out.output
    assert [c["initiate_login_uri"] for c in env.svc.oidc.ostore.clients() if c["name"] == "Cli"] == [RP + "/go"]


# ---------------------------------------------------------------------- 3. contract D: entitlements-changed notices
def rights(env, sub=None):
    out = []
    for url, token in env.sent:
        claims = verify(env, token)
        if RIGHTS in claims["events"] and (sub is None or claims["sub"] == sub):
            out.append((url, claims))
    return out


def signed_in(env, email):
    uid = env.user(email)
    browser = env.login(email)
    env.rp.sign_in(browser)
    return uid, browser


def test_the_notice_shape_and_nobody_is_signed_out(world):
    env = world
    ann, browser = signed_in(env, "ann@example.com")
    env.svc.oidc.ostore.consent_put(ann, env.other.client["id"], "openid")
    env.other.sign_in(browser, scope="openid")  # a third-party client hears nothing
    env.sent.clear()
    env.svc.catalog.assign("pro", user_id=ann)
    ((url, claims),) = rights(env)
    assert url == RP + "/backchannel" and claims["sub"] == ann and claims["events"] == {RIGHTS: {}}
    assert LOGOUT not in claims["events"] and "sid" not in claims and claims["_header"]["typ"] == "logout+jwt"
    assert claims["aud"] == env.rp.client["id"]
    assert env.svc.oidc.ostore.sessions_open(ann)
    assert "oidc_entitlements_notice_sent" in env.events()


def test_every_kind_of_change_sends_one(world):
    env = world
    store, cat = env.store, env.svc.catalog
    ann, _b = signed_in(env, "ann@example.com")
    bob, _b2 = signed_in(env, "bob@example.com")
    org = store.org_create("Acme School", None, None)
    grp = store.org_group_add(org, "Class 4")

    def step(action, expect):
        env.sent.clear()
        action()
        assert sorted(c["sub"] for _u, c in rights(env)) == sorted(expect)

    step(lambda: store.org_join(org, ann, "owner"), [ann])
    step(lambda: store.org_join(org, bob, "member"), [bob])
    step(lambda: store.org_join(org, bob, "member"), [])  # nothing changed
    step(lambda: store.org_member_set(org, bob, role="admin"), [bob])
    step(lambda: store.org_member_set(org, bob, group_id=grp), [bob])
    step(lambda: store.org_group_drop(org, grp), [bob])
    step(lambda: store.org_update(org, status="suspended"), [ann, bob])
    step(lambda: store.org_update(org, status="suspended"), [])
    step(lambda: store.org_update(org, seats=5), [])  # seats are not in the entitlements
    step(lambda: store.org_update(org, status="active"), [ann, bob])
    step(lambda: cat.assign("team", org_id=org), [ann, bob])
    step(lambda: cat.assign(None, org_id=org), [ann, bob])
    step(lambda: cat.assign("pro", user_id=ann), [ann])
    step(lambda: store.assignment_update(store.assignment(user_id=ann)["id"], cancel_at_period_end=True), [ann])
    step(lambda: cat.assign(None, user_id=ann), [ann])
    step(lambda: store.role_grant("notes", "editor", user_id=bob), [bob])
    step(lambda: store.role_grant("notes", "editor", user_id=bob), [])  # already held
    step(lambda: store.role_grant("notes", "editor", org_id=org), [ann, bob])
    step(lambda: [store.role_revoke(g["id"]) for g in store.role_grants("notes")], [ann, bob, bob])
    step(lambda: store.user_update(ann, is_super_admin=True), [ann])
    step(lambda: store.user_update(ann, is_super_admin=True), [])
    step(lambda: store.user_update(ann, name="Ann B"), [])
    step(lambda: store.org_leave(org, bob), [bob])


def test_the_org_pages_and_admin_send_them(world):
    env = world
    ann, owner = signed_in(env, "ann@example.com")
    bob, _b = signed_in(env, "bob@example.com")
    org = env.store.org_create("Acme School", None, None)
    env.store.org_join(org, ann, "owner")
    env.store.org_join(org, bob, "member")
    env.sent.clear()
    owner.post(f"/org/{org}/member/{bob}", action="role", role="admin")
    assert [c["sub"] for _u, c in rights(env)] == [bob]
    env.sent.clear()
    owner.post(f"/org/{org}/member/{bob}", action="remove")
    assert [c["sub"] for _u, c in rights(env)] == [bob] and not env.store.org_member(org, bob)
    env.store.user_update(ann, is_super_admin=True)
    env.sent.clear()
    owner.post(f"/admin/user/{bob}", action="super")
    assert [c["sub"] for _u, c in rights(env)] == [bob]
    assert env.svc.oidc.ostore.sessions_open(bob)


def test_a_parents_plan_reaches_the_children_signed_in(world):
    env = world
    pat, fid = family_of(env)
    parent = env.store.user_by_email("pat@example.com")["id"]
    sam = add_kid(env, pat, fid)
    kid, _r = kid_login(env)
    env.rp.sign_in(kid)
    env.sent.clear()
    env.svc.catalog.assign("pro", user_id=parent)
    assert [c["sub"] for _u, c in rights(env)] == [sam]  # the parent has no product session


def test_no_session_no_notice_and_a_refusing_client_is_not_retried(world):
    env = world
    ann = env.user("ann@example.com")
    env.sent.clear()
    env.svc.catalog.assign("pro", user_id=ann)
    assert env.sent == []
    _uid, _b = signed_in(env, "bob@example.com")
    bob = env.store.user_by_email("bob@example.com")["id"]
    env.sent.status = 404
    env.svc.catalog.assign("pro", user_id=bob)
    rows = [r for r in env.svc.oidc.outbox.rows() if r["event"]]
    assert rows and all(r["failed_at"] is not None and r["attempts"] == 1 for r in rows)
    assert "oidc_entitlements_notice_abandoned" in env.events()


def test_a_waiting_notice_is_not_written_twice(make):
    env = make(SAASBITS_BACKCHANNEL_SENDER=Sent(), SAASBITS_BACKCHANNEL_DELIVERY="queue")
    with_plans(env)
    first, secret = add_client(env, name="Kids App", product_id="notes")
    env.rp = Relying(env, first, secret)
    ann, _b = signed_in(env, "ann@example.com")
    env.svc.catalog.assign("pro", user_id=ann)
    env.store.role_grant("notes", "editor", user_id=ann)
    waiting = [r for r in env.svc.oidc.outbox.pending() if r["event"] == "entitlements"]
    assert len(waiting) == 1
    assert env.svc.oidc.outbox.deliver_due() == 1
    env.store.user_update(ann, is_super_admin=True)
    assert len([r for r in env.svc.oidc.outbox.pending() if r["event"]]) == 1  # after delivery: a new one


def test_the_0008_migration_round_trip(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'e.db'}")
    upgrade(engine, "0007")
    cols = lambda t: {c["name"] for c in inspect(engine).get_columns(t)}  # noqa: E731
    assert "event" not in cols("backchannel_outbox") and "initiate_login_uri" not in cols("oidc_clients")
    upgrade(engine)
    assert "event" in cols("backchannel_outbox") and "initiate_login_uri" in cols("oidc_clients")
    Store(engine)
    downgrade(engine, "0007")
    assert "event" not in cols("backchannel_outbox") and "initiate_login_uri" not in cols("oidc_clients")
    upgrade(engine)
    engine.dispose()


# ---------------------------------------------------------------------- 3b. the family page's way back
def test_the_family_page_links_back_to_a_first_party_app(world):
    env = world
    pat, fid = family_of(env)
    back = RP + "/games?x=1"
    page = pat.text("/family?return_to=" + quote(back, safe=""))
    assert "Back to Kids App" in page and back in hrefs(page)
    pat.post("/family/rename", name="The Pats")  # the page's own forms keep it
    assert "Back to Kids App" in pat.text("/family")
    for bad in ("https://evil.example.com/", "https://o.example.com/x",  # another host; a third-party app
                "https://rp.example.com:8443/", "http://rp.example.com/", "javascript:alert(1)", ""):  # fmt: skip
        assert "Back to" not in pat.text("/family?return_to=" + quote(bad, safe="")), bad
    # a child: /family goes to their own page and keeps the address; /family/me takes it too
    add_kid(env, pat, fid)
    kid, _r = kid_login(env)
    r = kid.get("/family?return_to=" + quote(back, safe=""))
    assert parse_qs(urlsplit(r.headers["Location"]).query)["return_to"] == [back]
    assert "Back to Kids App" in kid.text(r.headers["Location"])
    env.user("solo@example.com")
    adult = env.login("solo@example.com")
    assert "Back to Kids App" in adult.text("/family/me?return_to=" + quote(RP + "/", safe=""))  # -> /family
