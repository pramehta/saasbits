"""Organizations: roles, groups, group admins, invitations and seats."""

import pytest

from conftest import PW
from saasbits import roles


def test_access_types():
    assert roles.access_type(True, []) == "super_admin"
    assert roles.access_type(False, [{"role": "group_admin"}]) == "admin"
    assert roles.access_type(False, [{"role": "owner"}, {"role": "member"}]) == "admin"
    assert roles.access_type(False, [{"role": "member"}]) == "user"
    assert roles.access_type(False, None) == "user"


def test_super_admin_rules():
    cfg = ["boss@example.com"]
    base = {"status": "active", "is_super_admin": False, "email": "boss@example.com", "email_verified_at": None}
    assert not roles.is_super_admin(base, cfg)  # the address in the setting must be proven first
    assert roles.is_super_admin({**base, "email_verified_at": "yes"}, cfg)
    assert roles.is_super_admin({**base, "email": "x@example.com", "is_super_admin": True}, cfg)
    assert not roles.is_super_admin({**base, "is_super_admin": True, "status": "disabled"}, cfg)
    assert not roles.is_super_admin(None, cfg)


def test_create_your_own_organization(env):
    uid = env.user("a@example.com")
    c = env.login("a@example.com")
    assert c.post("/orgs/new", name="").status_code == 400
    r = c.post("/orgs/new", name="Acme")
    oid = env.store.orgs()[0]["id"]
    assert r.headers["Location"].endswith(f"/org/{oid}")
    assert oid.startswith("org_") and env.store.org_member(oid, uid)["role"] == "owner"
    assert "Acme" in c.text(f"/org/{oid}")
    assert "Admin" in c.text("/account")  # an owner's access type


def test_creating_organizations_can_be_switched_off(make):
    env = make(SAASBITS_ALLOW_ORG_CREATE=False)
    env.user("a@example.com")
    c = env.login("a@example.com")
    assert c.get("/orgs/new").status_code == 404
    assert "Create an organization" not in c.text("/account")


def test_organizations(env):
    """The whole path: a super admin makes an organization for an owner who has no account yet; the owner joins,
    makes a group, invites within the seats; an invitation works only for its address."""
    env.user("boss@example.com")
    boss, owner, kid, stranger = env.login("boss@example.com"), env.client(), env.client(), None
    env.user("x@example.com")
    stranger = env.login("x@example.com")
    boss.post("/admin/org", name="Lincoln High", owner="head@example.com", seats="3")
    org = env.store.orgs()[0]
    link = env.link("head@example.com", "invitation on")
    assert "Create my account" in owner.text(link)
    owner.get(f"/signup?invite={link.rsplit('/', 1)[1]}")
    r = owner.post("/signup", email="head@example.com", password=PW, name="Head")
    assert r.headers["Location"] == "/invite/continue"  # straight back to the invitation (by the session's hash)
    assert "Lincoln High" in owner.text("/invite/continue")
    assert owner.post(link).status_code == 302
    head = env.store.user_by_email("head@example.com")
    assert env.store.org_member(org["id"], head["id"])["role"] == "owner" and head["email_verified_at"]
    assert owner.get(link).status_code == 410  # used
    console = owner.text(f"/org/{org['id']}")
    for marker in ("Lincoln High", "1 of 3 seats used", "Invitations", 'id="groups"', 'id="log"'):
        assert marker in console
    assert stranger.get(f"/org/{org['id']}").status_code == 403
    owner.post(f"/org/{org['id']}/group", name="Period 3")
    gid = env.store.org_groups(org["id"])[0]["id"]
    owner.post(
        f"/org/{org['id']}/invite",
        emails="kid@example.com, also@example.com; third@example.com",
        role="member",
        group_id=gid,
    )
    assert len(env.store.invites_open(org["id"])) == 0  # three more would pass the three seats
    assert "Not enough seats" in owner.text(f"/org/{org['id']}")
    owner.post(
        f"/org/{org['id']}/invite", emails="kid@example.com\nalso@example.com bad-address", role="member", group_id=gid
    )
    assert len(env.store.invites_open(org["id"])) == 2
    owner.post(f"/org/{org['id']}/invite", emails="kid@example.com", role="member", group_id=gid)  # again: no new seat
    assert len(env.store.invites_open(org["id"])) == 2
    klink = env.link("kid@example.com", "invitation on")
    env.user("kid@example.com")
    kid = env.login("kid@example.com")
    assert stranger.post(klink).status_code == 403  # an invitation is for the address it was sent to
    assert "signed in with another email" in stranger.text(klink)
    kid.post(klink)
    kid_id = env.store.user_by_email("kid@example.com")["id"]
    assert env.store.org_member(org["id"], kid_id)["group_id"] == gid
    assert "Lincoln High" in kid.text("/account")
    assert kid.get(f"/org/{org['id']}").status_code == 403  # a member has no console
    owner.post(f"/org/{org['id']}/member/{kid_id}", action="role", role="admin")
    assert kid.get(f"/org/{org['id']}").status_code == 200
    assert (
        kid.post(f"/org/{org['id']}/member/{head['id']}", action="remove").status_code == 403
    )  # an admin cannot remove the owner
    owner.post(f"/org/{org['id']}/member/{head['id']}", action="role", role="member")
    assert env.store.org_member(org["id"], head["id"])["role"] == "owner"  # nor can the last owner step down
    assert 'id="log"' not in kid.text(f"/org/{org['id']}")  # the activity log is the owners'
    boss.post("/admin/org", id=org["id"], name="Lincoln High", seats="3", suspended="1")
    assert env.store.org(org["id"])["status"] == "suspended"
    owner.post(f"/org/{org['id']}/invite", emails="late@example.com")
    assert not env.mails("late@example.com")
    alink = env.link("also@example.com", "invitation on")
    assert env.client().get(alink).status_code == 410  # a suspended organization's invitations wait
    events = set(env.events())
    for e in ("org_created", "invited", "joined", "role_changed", "group_added", "signed_up"):
        assert e in events


def test_admins_and_owners(env):
    own, adm, mem = env.user("own@example.com"), env.user("adm@example.com"), env.user("mem@example.com")
    org = env.store.org_create("Club", None, own)
    env.store.org_join(org, own, "owner")
    env.store.org_join(org, adm, "admin")
    env.store.org_join(org, mem, "member")
    a = env.login("adm@example.com")
    a.post(f"/org/{org}/invite", emails="new@example.com", role="admin")
    assert env.store.invites_open(org)[0]["role"] == "member"  # only an owner invites admins
    assert a.post(f"/org/{org}/member/{mem}", action="role", role="admin").status_code == 403
    assert a.post(f"/org/{org}/member/{own}", action="role", role="member").status_code == 403
    assert a.post(f"/org/{org}/settings", name="Mine").status_code == 403
    a.post(f"/org/{org}/member/{mem}", action="remove")
    assert env.store.org_member(org, mem) is None
    o = env.login("own@example.com")
    o.post(f"/org/{org}/invite", emails="boss2@example.com", role="admin")
    assert any(i["role"] == "admin" for i in env.store.invites_open(org))
    o.post(f"/org/{org}/member/{adm}", action="role", role="owner")
    o.post(f"/org/{org}/member/{own}", action="role", role="member")  # two owners: one may step down
    assert env.store.org_member(org, own)["role"] == "member"
    o2 = env.login("adm@example.com")
    o2.post(f"/org/{org}/settings", name="Club Two")
    assert env.store.org(org)["name"] == "Club Two"
    assert o2.post(f"/org/{org}/member/{own}", action="dance").status_code == 404


def test_access_types_and_group_admins(env):
    uid = {w: env.user(f"{w}@example.com") for w in ("boss", "own", "gadm", "ann", "bob")}
    c = {w: env.login(f"{w}@example.com") for w in uid}
    org = env.store.org_create("Club", 20, uid["own"])
    tue, wed = env.store.org_group_add(org, "Tuesday"), env.store.org_group_add(org, "Wednesday")
    env.store.org_join(org, uid["own"], "owner")
    env.store.org_join(org, uid["gadm"], "member", tue)
    env.store.org_join(org, uid["ann"], "member", tue)
    env.store.org_join(org, uid["bob"], "member", wed)
    c["own"].post(f"/org/{org}/member/{uid['gadm']}", action="role", role="group_admin")  # an owner makes a group admin
    assert env.store.org_member(org, uid["gadm"])["role"] == "group_admin"
    c["own"].post(f"/org/{org}/member/{uid['bob']}", action="group", group_id="")
    c["own"].post(f"/org/{org}/member/{uid['bob']}", action="role", role="group_admin")  # not without a group
    assert env.store.org_member(org, uid["bob"])["role"] == "member"
    c["own"].post(f"/org/{org}/member/{uid['bob']}", action="group", group_id=wed)
    g = c["gadm"]
    page = g.text(f"/org/{org}")
    assert "ann@example.com" in page
    assert "bob@example.com" not in page  # another group: not shown
    assert 'id="groups"' not in page  # groups are not theirs to change
    assert g.post(f"/org/{org}/member/{uid['bob']}", action="remove").status_code == 403
    assert g.post(f"/org/{org}/member/{uid['ann']}", action="group", group_id=wed).status_code == 403
    assert g.post(f"/org/{org}/member/{uid['ann']}", action="role", role="admin").status_code == 403
    assert g.post(f"/org/{org}/group", name="Mine").status_code == 403
    g.post(f"/org/{org}/invite", emails="new@example.com", role="admin", group_id=wed)
    inv = next(i for i in env.store.invites_open(org) if i["email"] == "new@example.com")
    assert (inv["role"], inv["group_id"]) == ("member", tue)  # always a member, always into their group
    c["own"].post(f"/org/{org}/invite", emails="wed@example.com", group_id=wed)
    wed_inv = next(i for i in env.store.invites_open(org) if i["email"] == "wed@example.com")
    assert g.post(f"/org/{org}/invite/{wed_inv['id']}/revoke").status_code == 404  # not their group's invitation
    g.post(f"/org/{org}/invite/{inv['id']}/resend")
    assert len(env.mails("new@example.com", "invitation on")) == 2
    assert g.post(f"/org/{org}/invite/{inv['id']}/revoke").status_code == 404  # the resent one replaced it
    inv = next(i for i in env.store.invites_open(org) if i["email"] == "new@example.com")
    g.post(f"/org/{org}/invite/{inv['id']}/revoke")
    assert not any(i["email"] == "new@example.com" for i in env.store.invites_open(org))
    assert g.post(f"/org/{org}/member/{uid['ann']}", action="remove").status_code == 302
    assert env.store.org_member(org, uid["ann"]) is None
    assert "Admin" in c["gadm"].text("/account")
    env.store.org_member_set(org, uid["gadm"], group_id=None)  # a group admin without a group manages nothing
    assert g.get(f"/org/{org}").status_code == 403
    assert "Super admin" in c["boss"].text("/account")
    assert c["boss"].get(f"/org/{org}").status_code == 200  # a super admin manages any organization
    listing = c["boss"].text("/admin?tab=users")
    assert "Super admin" in listing and 'class="um-role admin"' in listing


def test_groups(env):
    own = env.user("own@example.com")
    org = env.store.org_create("Club", None, own)
    env.store.org_join(org, own, "owner")
    c = env.login("own@example.com")
    c.post(f"/org/{org}/group", name="Blue")
    gid = env.store.org_groups(org)[0]["id"]
    env.store.org_join(org, env.user("m@example.com"), "member", gid)
    assert env.store.org_groups(org)[0]["members"] == 1
    c.post(f"/org/{org}/group", drop=gid)
    assert env.store.org_groups(org) == []
    assert env.store.org_member(org, env.store.user_by_email("m@example.com")["id"])["group_id"] is None
    other = env.store.org_create("Other", None, own)
    ogid = env.store.org_group_add(other, "Theirs")
    c.post(f"/org/{org}/group", drop=ogid)  # another organization's group cannot be dropped from here
    assert env.store.org_groups(other)


@pytest.mark.parametrize("path", ["/org/org_missing", "/org/org_missing/invite"])
def test_unknown_organization(env, path):
    env.user("a@example.com")
    c = env.login("a@example.com")
    r = c.get(path) if path.endswith("missing") else c.post(path, emails="x@example.com")
    assert r.status_code == 404


def test_invitation_flow_for_someone_with_an_account(env):
    own = env.user("own@example.com")
    org = env.store.org_create("Club", None, own)
    env.store.org_join(org, own, "owner")
    env.user("a@example.com", verified=False)
    env.login("own@example.com").post(f"/org/{org}/invite", emails="a@example.com", role="member")
    link = env.link("a@example.com", "invitation on")
    guest = env.client()
    page = guest.text(link)
    assert "I already have an account" in page and "Create my account" in page
    r = guest.post("/login", email="a@example.com", password=PW, next=link)
    assert r.headers["Location"] == link
    guest.post(link)
    a = env.store.user_by_email("a@example.com")
    assert env.store.org_member(org, a["id"])["role"] == "member" and a["email_verified_at"]
    assert guest.post(link).status_code == 410
    assert env.client().get("/invite/not-a-token").status_code == 410
