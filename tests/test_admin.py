"""The admin page: only super admins; accounts, organizations, sign-up invitations and the audit log."""

from conftest import PW


def test_only_super_admins_see_it(env):
    assert env.client().get("/admin").status_code == 302  # a guest is sent to sign in
    env.user("x@example.com")
    assert env.login("x@example.com").get("/admin").status_code == 404  # for a member it does not exist
    env.user("boss@example.com", verified=False)
    boss = env.login("boss@example.com")
    assert boss.get("/admin").status_code == 404  # the configured address counts once it is proven
    assert boss.post("/admin/org", name="X", owner="o@example.com").status_code == 404
    env.store.user_update(
        env.store.user_by_email("boss@example.com")["id"],
        email_verified_at=env.store.user_by_email("x@example.com")["email_verified_at"],
    )
    page = boss.text("/admin")
    assert "Accounts" in page and "x@example.com" in page and "Admin" in boss.text("/account")


def test_the_database_flag_makes_a_super_admin(env):
    boss = env.user("boss@example.com")
    uid = env.user("x@example.com")
    b = env.login("boss@example.com")
    x = env.login("x@example.com")
    b.post(f"/admin/user/{uid}", action="super")
    assert env.store.user(uid)["is_super_admin"] is True
    assert x.get("/admin").status_code == 200
    x.post(f"/admin/user/{boss}", action="unsuper")  # a configured super admin stays one
    assert b.get("/admin").status_code == 200
    assert "Super admin by configuration" in x.text("/admin")
    b.post(f"/admin/user/{uid}", action="unsuper")
    assert x.get("/admin").status_code == 404
    assert {"super_admin_given", "super_admin_taken"} <= set(env.events())


def test_search_users(env):
    env.user("boss@example.com")
    env.user("ann@example.com", name="Ann Lee")
    env.user("bob@example.com", name="Bob 100%_x")
    b = env.login("boss@example.com")
    page = b.text("/admin?tab=users&q=lee")
    assert "ann@example.com" in page and "bob@example.com" not in page
    page = b.text("/admin?tab=users&q=%25_")
    assert "bob@example.com" in page and "ann@example.com" not in page  # wildcards are searched as text
    assert "3 accounts in all" in page


def test_disable_enable_and_reset(env):
    env.user("boss@example.com")
    uid = env.user("x@example.com")
    b, x = env.login("boss@example.com"), env.login("x@example.com")
    b.post(f"/admin/user/{uid}", action="disable")
    assert x.get("/account").status_code == 302  # signed out at once
    assert env.client().post("/login", email="x@example.com", password=PW).status_code == 400
    b.post(f"/admin/user/{uid}", action="enable")
    env.login("x@example.com")
    b.post(f"/admin/user/{uid}", action="reset")
    assert env.link("x@example.com", "reset").startswith("/reset/")
    me = env.store.user_by_email("boss@example.com")["id"]
    assert b.post(f"/admin/user/{me}", action="disable").status_code == 400  # not on yourself
    assert b.post(f"/admin/user/{uid}", action="fly").status_code == 400
    assert b.post("/admin/user/usr_nobody", action="disable").status_code == 404
    assert {"account_disabled", "account_enabled", "reset_sent_by_admin"} <= set(env.events())


def test_organizations_tab(env):
    env.user("boss@example.com")
    own = env.user("own@example.com")
    b = env.login("boss@example.com")
    b.post("/admin/org", name="Acme", owner="own@example.com", seats="")
    org = env.store.orgs()[0]
    assert (
        org["seats"] is None and env.store.org_member(org["id"], own)["role"] == "owner"
    )  # an account already: owner at once
    assert env.mails("own@example.com", "You now own Acme")
    b.post("/admin/org", name="", owner="own@example.com")
    b.post("/admin/org", name="Bad", owner="not-an-email")
    assert len(env.store.orgs()) == 1
    b.post("/admin/org", id=org["id"], name="Acme Two", seats="5")
    assert (env.store.org(org["id"])["name"], env.store.org(org["id"])["seats"]) == ("Acme Two", 5)
    page = b.text("/admin?tab=orgs")
    assert "Acme Two" in page
    assert b.post("/admin/org", id="org_nope", name="X").status_code == 404


def test_log_and_invites_tabs(make):
    env = make(SAASBITS_INVITE_ONLY=True)
    env.user("boss@example.com")
    b = env.login("boss@example.com")
    b.post("/admin/invites", email="bad")
    assert not env.store.invites_open(None)
    b.post("/admin/invites", email="new@example.com")
    inv = env.store.invites_open(None)[0]
    assert "new@example.com" in b.text("/admin?tab=invites")
    b.post("/admin/invites", action="revoke", id=str(inv["id"]))
    assert not env.store.invites_open(None)
    assert env.client().get(env.link("new@example.com", "invitation")).status_code == 410
    log = b.text("/admin?tab=log")
    assert "site_invite_sent" in log and "logged_in" in log
