"""The account importer (`saasbits import-accounts`): an app's users, organizations, families and product roles move
into saasbits; merged by email, idempotent per (source, ref), refused as a whole when the file or the catalog is not
ready, one transaction, a dry run, the ref -> id map."""

import copy
import json

import pytest
from sqlalchemy import func, select
from werkzeug.security import generate_password_hash

from conftest import PW, add_client, with_plans
from saasbits import security
from saasbits.accounts_import import AccountsFileError, run, supported_hash
from saasbits.db import import_refs, users

KID_PW = "green tiger 7"
ARGON = security.hash_password(PW)
SCRYPT = generate_password_hash(PW, method="scrypt")
PBKDF2 = generate_password_hash(PW, method="pbkdf2:sha256")
KID_SCRYPT = generate_password_hash(KID_PW, method="scrypt")
BCRYPT = "$2b$12$" + "a" * 53  # a kind saasbits cannot check


def acme(source="acme-notes"):
    """A neutral example app's accounts."""
    return {
        "format": "saasbits-accounts/1",
        "source": source,
        "users": [
            {
                "ref": "1",
                "email": "Ann@Example.com",
                "name": "Ann",
                "email_verified_at": "2025-01-02T03:04:05Z",
                "password_hash": ARGON,
                "status": "active",
                "super_admin": False,
                "created_at": "2025-01-01T00:00:00",
                "last_login_at": "2026-11-01T10:00:00+00:00",
                "plan": "pro",
                "plan_renews_at": "2027-01-01T00:00:00Z",
                "cancel_at_period_end": False,
            },
            {
                "ref": "2",
                "email": "bob@example.com",
                "name": "Bob",
                "email_verified_at": "2025-02-01T00:00:00Z",
                "password_hash": SCRYPT,
                "google_sub": "g-bob",
            },
            {
                "ref": "3",
                "email": "cy@example.com",
                "name": "Cy",
                "email_verified_at": "2025-02-01T00:00:00Z",
                "password_hash": PBKDF2,
                "super_admin": True,
            },
            {
                "ref": "4",
                "email": "dee@example.com",
                "name": "Dee",
                "email_verified_at": None,
                "password_hash": BCRYPT,
                "status": "disabled",
            },
        ],
        "organizations": [
            {
                "ref": "o1",
                "name": "Acme School",
                "plan": "team",
                "seats": 3,
                "status": "active",
                "groups": [{"ref": "g1", "name": "Class A"}],
                "members": [
                    {"user_ref": "1", "role": "owner"},
                    {"user_ref": "2", "role": "group_admin", "group_ref": "g1"},
                    {"user_ref": "3", "role": "member", "group_ref": "g1"},
                ],
                "invitations": [{"email": "eve@example.com", "role": "member"}],
            }
        ],
        "families": [
            {
                "ref": "f1",
                "name": "Example family",
                "parents": [
                    {"user_ref": "1", "guardian_confirmed_at": "2025-03-01T00:00:00Z", "guardian_note": "form v2"},
                    {"user_ref": "2", "guardian_confirmed_at": "2025-03-02T00:00:00Z"},
                ],
                "children": [
                    {
                        "ref": "k1",
                        "name": "Sam",
                        "age_group": "under_13",
                        "birth_year": 2016,
                        "username": "Sam.Plays",
                        "password_hash": KID_SCRYPT,
                        "login_enabled": True,
                        "paused": False,
                        "created_at": "2025-03-03T00:00:00Z",
                    },
                    {"ref": "k2", "name": "Max", "age_group": "13_17", "login_enabled": False, "paused": True},
                ],
                "approvals": [
                    {
                        "child_ref": "k1",
                        "client_id": "acme-third",
                        "approved_by": "1",
                        "approved_at": "2025-04-01T00:00:00Z",
                    }
                ],
            }
        ],
        "product_roles": [{"product": "notes", "role": "editor", "user_ref": "3"}],
    }


def ready(env):
    """The catalog and the client the example file needs."""
    with_plans(env)
    add_client(env, client_id="acme-third", first_party=False)
    return env


def cli(env, *args):
    return env.app.test_cli_runner().invoke(args=["import-accounts", *args])


def write(tmp_path, doc, name="accounts.json"):
    p = tmp_path / name
    p.write_text(json.dumps(doc))
    return str(p)


def count(env, table=users):
    with env.store.engine.connect() as c:
        return c.execute(select(func.count()).select_from(table)).scalar_one()


def kid_login(env, username, pw=KID_PW):
    return env.client().post("/login", mode="child", username=username, password=pw)


def imp(env, doc, **kw):
    return run(env.svc.catalog, doc, age_groups=["under_13", "13_17"], **kw)


# ---------------------------------------------------------------------- the whole file
def test_import_everything_and_everyone_signs_in_with_their_old_password(env, tmp_path):
    ready(env)
    out = tmp_path / "map.json"
    r = cli(env, write(tmp_path, acme()), "--map-out", str(out))
    assert r.exit_code == 0, r.output
    m = json.loads(out.read_text())
    assert m["source"] == "acme-notes" and set(m["users"]) == {"1", "2", "3", "4"}
    assert set(m["children"]) == {"k1", "k2"} and set(m["families"]) == {"f1"} and set(m["organizations"]) == {"o1"}
    s, fam, cat = env.store, env.store.families, env.svc.catalog
    ann = s.user(m["users"]["1"])
    assert ann["email"] == "ann@example.com" and ann["email_verified_at"].year == 2025
    assert ann["created_at"].isoformat() == "2025-01-01T00:00:00+00:00" and ann["last_login_at"].month == 11
    # every supported kind of hash: the original password works
    for email in ("ann@example.com", "bob@example.com", "cy@example.com"):
        env.login(email)
    assert s.user(m["users"]["2"])["google_sub"] == "g-bob" and s.user(m["users"]["3"])["is_super_admin"] is True
    dee = s.user(m["users"]["4"])
    assert dee["password_hash"] is None and dee["status"] == "disabled"
    assert "user 4: password hash of an unsupported kind" in r.output
    # plans, the organization, groups, members, invitations to send again
    a = s.assignment(user_id=ann["id"])
    assert a["plan_id"] == "pro" and a["plan_renews_at"].year == 2027 and a["billing"] == "import"
    assert cat.plans_held(ann["id"])[0] == "pro"
    oid = m["organizations"]["o1"]
    assert s.org(oid)["seats"] == 10 and s.assignment(org_id=oid)["plan_id"] == "team"  # the plan's seats win
    roles = {mm["email"]: (mm["role"], mm["group_name"]) for mm in s.org_members(oid)}
    assert roles == {
        "ann@example.com": ("owner", None),
        "bob@example.com": ("group_admin", "Class A"),
        "cy@example.com": ("member", "Class A"),
    }
    assert "re-send invitation: organization o1: eve@example.com (member)" in r.output
    assert s.invites_open(oid) == []
    # the family, its parents' guardian confirmations, the children and their logins
    fid = m["families"]["f1"]
    assert fam.family(fid)["name"] == "Example family"
    pm = fam.membership(ann["id"])
    assert pm["role"] == "parent" and pm["attested_at"].day == 1 and pm["attested_note"] == "form v2"
    assert fam.export(ann["id"])["guardian_note"] == "form v2"
    sam = s.user(m["children"]["k1"])
    assert sam["kind"] == "child" and sam["username"] == "sam.plays" and sam["email"] is None
    assert fam.membership(sam["id"])["birth_year"] == 2016 and fam.login_on(sam["id"])
    assert kid_login(env, "sam.plays").status_code == 302
    mx = s.user(m["children"]["k2"])
    assert (
        mx["status"] == "disabled" and not fam.login_on(mx["id"]) and fam.membership(mx["id"])["age_group"] == "13_17"
    )
    assert fam.approved(sam["id"], "acme-third")
    assert cat.plans_held(sam["id"]) == ["pro", "free"]  # the family's plan
    assert s.roles_of("notes", m["users"]["3"], []) == ["editor"]
    # one audit entry, counts and ids only
    ev = [e for e in s.audit_rows(100) if e["event"] == "accounts_imported"]
    assert len(ev) == 1 and "users_created 4" in ev[0]["detail"] and "@" not in ev[0]["detail"]


def test_importing_the_same_file_again_updates_instead_of_duplicating(env, tmp_path):
    ready(env)
    doc = acme()
    first = imp(env, copy.deepcopy(doc))
    rows = {t.name: count(env, t) for t in (users, import_refs)}
    doc["users"][0]["name"] = "Ann B."  # an existing account keeps its own name
    doc["organizations"][0]["name"] = "Acme Academy"  # the app's organization follows the app
    doc["families"][0]["children"][1]["paused"] = False
    second = imp(env, doc)
    assert {t.name: count(env, t) for t in (users, import_refs)} == rows
    assert second.users == first.users and second.children == first.children
    assert second.families == first.families and second.organizations == first.organizations
    assert second.counts["users_updated"] == 4 and not second.counts["users_created"]
    assert second.counts["children_updated"] == 2 and second.counts["families_updated"] == 1
    assert not second.counts["plans_assigned"] and not second.counts["memberships_added"]
    assert not second.counts["product_roles_granted"] and not second.counts["approvals_added"]
    assert env.store.org(first.organizations["o1"])["name"] == "Acme Academy"
    assert env.store.user(first.children["k2"])["status"] == "active"
    assert len(env.store.org_members(first.organizations["o1"])) == 3
    assert kid_login(env, "sam.plays").status_code == 302


# ---------------------------------------------------------------------- merging by email, across apps
def test_a_second_app_merges_into_the_same_accounts(env):
    ready(env)
    a = imp(env, acme("acme-notes"))
    other = {
        "format": "saasbits-accounts/1",
        "source": "acme-chat",
        "users": [
            # Ann: a weaker plan, another password, a Google account, a super admin there
            {
                "ref": "u-9",
                "email": "ANN@example.com",
                "name": "Annie",
                "password_hash": generate_password_hash("another pass 12", method="scrypt"),
                "email_verified_at": "2024-05-05T00:00:00Z",
                "google_sub": "g-ann",
                "super_admin": True,
                "created_at": "2024-01-01T00:00:00Z",
                "plan": "free",
            },
            # Dee: not confirmed here either, but this app has a password saasbits can check and a higher plan
            {"ref": "u-10", "email": "dee@example.com", "password_hash": PBKDF2, "plan": "pro"},
            {
                "ref": "u-11",
                "email": "new@example.com",
                "name": "New",
                "password_hash": ARGON,
                "email_verified_at": "2026-01-01T00:00:00Z",
            },
        ],
        "families": [
            {
                "ref": "house-1",
                "parents": [{"user_ref": "u-9", "guardian_confirmed_at": "2024-06-01T00:00:00Z"}],
                "children": [
                    {
                        "ref": "c-1",
                        "name": "Lu",
                        "age_group": "under_13",
                        "username": "lu.reads",
                        "password_hash": KID_SCRYPT,
                        "login_enabled": True,
                        "paused": False,
                    }
                ],
            },
        ],
    }
    b = imp(env, other)
    s = env.store
    assert b.counts["users_merged"] == 2 and b.counts["users_created"] == 1
    ann = s.user(a.users["1"])
    assert b.users["u-9"] == ann["id"] and b.users["u-10"] == a.users["4"]
    assert ann["name"] == "Ann" and ann["google_sub"] == "g-ann" and ann["is_super_admin"] is True
    assert ann["email_verified_at"].year == 2025 and ann["created_at"].year == 2024
    env.login("ann@example.com")  # the existing password stayed
    assert s.assignment(user_id=ann["id"])["plan_id"] == "pro"  # the higher tier stays
    assert any("user u-9: has plan pro, the file says free; kept pro" in p for p in b.problems)
    dee = s.user(a.users["4"])
    assert dee["password_hash"] == PBKDF2 and dee["email_verified_at"] is None  # it had none: the new one is taken
    assert s.assignment(user_id=dee["id"])["plan_id"] == "pro" and b.counts["plan_conflicts"] == 1
    # the family is the one Ann is already in: Lu joins it
    assert b.families["house-1"] == a.families["f1"] and b.counts["families_merged"] == 1
    assert {c["name"] for c in s.families.children(a.families["f1"])} == {"Sam", "Max", "Lu"}
    assert kid_login(env, "lu.reads").status_code == 302
    # each source keeps its own map; the first file again changes nothing
    again = imp(env, acme("acme-notes"))
    assert again.users == a.users and count(env) == 4 + 1 + 3


def test_a_higher_plan_from_the_second_app_replaces_the_lower_one(env):
    ready(env)
    doc = acme()
    doc["users"][0]["plan"] = "free"
    a = imp(env, doc)
    b = imp(
        env,
        {
            "format": "saasbits-accounts/1",
            "source": "acme-chat",
            "users": [{"ref": "x", "email": "ann@example.com", "plan": "pro"}],
        },
    )
    assert env.store.assignment(user_id=a.users["1"])["plan_id"] == "pro"
    assert any("the higher pro is kept" in p for p in b.problems)


def test_merging_into_an_unconfirmed_account_does_not_keep_a_strangers_password(env):
    """Someone signed up with the address but never confirmed it: the app's confirmed account must not inherit the
    password that person chose."""
    ready(env)
    squatter = env.user("ann@example.com", pw="squatter password 1", verified=False)
    env.store.user_update(squatter, is_super_admin=True)
    r = imp(env, acme())
    u = env.store.user(squatter)
    assert r.users["1"] == squatter and u["password_hash"] == ARGON and u["session_epoch"] == 1
    assert u["is_super_admin"] is False and u["email_verified_at"] is not None
    assert security.verify_password(u["password_hash"], PW)[0]
    assert not security.verify_password(u["password_hash"], "squatter password 1")[0]


def test_a_google_account_linked_elsewhere_refuses_that_user(env):
    ready(env)
    env.user("other@example.com", google_sub="g-bob")
    r = imp(env, acme())
    assert "2" not in r.users and r.counts["users_refused"] == 1
    assert env.store.user_by_email("bob@example.com") is None
    assert any("user 2: the Google account is linked to another" in p for p in r.problems)
    assert any("member 2 was refused" in p for p in r.problems)
    assert any("parent 2 was refused" in p for p in r.problems)
    assert len(env.store.families.parents(r.families["f1"])) == 1
    # a different Google account already on the account with that email
    env2 = imp(
        env,
        {
            "format": "saasbits-accounts/1",
            "source": "acme-chat",
            "users": [{"ref": "z", "email": "ann@example.com", "google_sub": "g-other"}],
        },
    )
    imp(
        env,
        {
            "format": "saasbits-accounts/1",
            "source": "acme-x",
            "users": [{"ref": "z", "email": "ann@example.com", "google_sub": "g-third"}],
        },
    )
    assert env2.users == {"z": r.users["1"]}
    assert env.store.user(r.users["1"])["google_sub"] == "g-other"


# ---------------------------------------------------------------------- children's usernames
def test_a_username_taken_elsewhere_imports_the_child_without_a_login(env):
    ready(env)
    env.user("pat@example.com")
    pat = env.store.user_by_email("pat@example.com")["id"]
    other = env.store.families.create("Other", pat, None)
    kid = env.store.families.add_child(other, "Sam", "under_13", None, pat)
    env.store.families.set_login(kid, "sam.plays", security.hash_password(KID_PW))
    r = imp(env, acme())
    sam = env.store.user(r.children["k1"])
    assert sam["username"] is None and not env.store.families.login_on(sam["id"])
    assert any("child k1: the username is taken; imported without a login" in p for p in r.problems)
    assert r.counts["child_logins_left_out"] == 1


def test_rename_collisions_adds_digits_and_the_child_signs_in_with_the_new_name(env, tmp_path):
    ready(env)
    env.user("pat@example.com")
    pat = env.store.user_by_email("pat@example.com")["id"]
    other = env.store.families.create("Other", pat, None)
    kid = env.store.families.add_child(other, "Sam", "under_13", None, pat)
    env.store.families.set_login(kid, "sam.plays", security.hash_password("other kid 1"))
    doc = acme()
    doc["families"][0]["children"].append(
        {
            "ref": "k3",
            "name": "Bad",
            "age_group": "under_13",
            "username": "a@b",
            "password_hash": KID_SCRYPT,
            "login_enabled": True,
            "paused": False,
        }
    )
    path = write(tmp_path, doc)
    r = cli(env, path, "--rename-collisions")
    assert r.exit_code == 0, r.output
    assert "child k1: the username is taken; renamed to sam.plays2" in r.output
    assert "child k3: the username does not fit the rule" in r.output
    assert kid_login(env, "sam.plays2").status_code == 302
    assert cli(env, path, "--rename-collisions").exit_code == 0  # again: the same name, no sam.plays3
    with env.store.engine.connect() as c:
        names = set(c.execute(select(users.c.username).where(users.c.username.is_not(None))).scalars())
    assert names == {"sam.plays", "sam.plays2"}


def test_unsupported_child_password_means_no_login(env):
    ready(env)
    doc = acme()
    doc["families"][0]["children"][0]["password_hash"] = BCRYPT
    r = imp(env, doc)
    assert env.store.user(r.children["k1"])["username"] is None
    assert any("child k1: password hash of an unsupported kind" in p for p in r.problems)
    assert any("child k1: a username but no usable password" in p for p in r.problems)


# ---------------------------------------------------------------------- refusals, dry run
def test_missing_plans_roles_and_clients_refuse_the_whole_file(env, tmp_path):
    r = cli(env, write(tmp_path, acme()))
    assert r.exit_code != 0 and "nothing was saved" in r.output
    assert "plan pro" in r.output and "plan team" in r.output
    assert "product notes" in r.output and "client acme-third" in r.output
    assert count(env) == 0 and count(env, import_refs) == 0
    with_plans(env)
    with pytest.raises(AccountsFileError) as e:
        imp(env, acme())
    assert e.value.problems == [
        "not in saasbits yet (load the manifests, run import-plans, register the clients first): client acme-third"
    ]
    doc = acme()
    doc["product_roles"][0]["role"] = "boss"
    doc["users"][0]["plan"] = "team"  # an organization's plan as a personal plan
    with pytest.raises(AccountsFileError) as e:
        imp(env, doc)
    assert "user 1: plan team is not a plan for a person" in e.value.problems
    assert any("product role notes:boss" in p for p in e.value.problems)
    assert count(env) == 0


def test_a_malformed_file_is_refused_with_every_reason(env):
    ready(env)
    doc = acme()
    doc["format"] = "saasbits-accounts/2"
    doc["users"][1]["email"] = "ANN@example.com"
    doc["users"][2]["status"] = "gone"
    doc["users"][3]["created_at"] = "yesterday"
    doc["organizations"][0]["members"].append({"user_ref": "99"})
    doc["families"][0]["children"][0]["age_group"] = "adult"
    doc["families"][0]["parents"].append({"user_ref": "3"})
    doc["families"].append({"ref": "f2", "parents": [{"user_ref": "3"}]})
    doc["extra"] = 1
    with pytest.raises(AccountsFileError) as e:
        imp(env, doc)
    p = e.value.problems
    assert '"format" must be "saasbits-accounts/1"' in p
    assert "user 2: the same email as user 1" in p and "user 3: status must be active or disabled" in p
    assert "user 4: created_at is not an ISO 8601 time" in p and "organization o1: member 99 is not in users" in p
    assert any(x.startswith("child k1: age_group must be one of") for x in p)
    assert "family f2: parent 3 is also in family f1" in p and "unknown keys: extra" in p
    with pytest.raises(AccountsFileError):
        imp(env, [])
    with pytest.raises(AccountsFileError, match="source"):
        imp(env, {**acme(), "source": "Not An Id!"})
    assert count(env) == 0


def test_a_dry_run_writes_nothing_and_says_what_would_happen(env, tmp_path):
    ready(env)
    out = tmp_path / "map.json"
    before = len(env.store.audit_rows(1000))
    r = cli(env, write(tmp_path, acme()), "--dry-run", "--map-out", str(out))
    assert r.exit_code == 0, r.output
    assert "dry run, nothing saved" in r.output and "users_created: 4" in r.output
    assert "children_created: 2" in r.output and "problem: user 4" in r.output
    assert count(env) == 0 and count(env, import_refs) == 0 and not out.exists()
    assert len(env.store.audit_rows(1000)) == before
    real = cli(env, write(tmp_path, acme()), "--source", "acme-web")
    assert real.exit_code == 0 and "imported: source acme-web" in real.output and count(env) == 6


def test_the_source_option_and_a_file_that_is_not_json(env, tmp_path):
    ready(env)
    doc = acme()
    del doc["source"]
    assert cli(env, write(tmp_path, doc)).exit_code != 0
    assert cli(env, write(tmp_path, doc), "--source", "acme-notes").exit_code == 0
    bad = tmp_path / "bad.json"
    bad.write_text("{nope")
    r = cli(env, str(bad))
    assert r.exit_code != 0 and "not a JSON file" in r.output


def test_deleting_an_account_forgets_its_import_ref_and_a_new_import_makes_it_again(env):
    ready(env)
    r = imp(env, acme())
    env.store.user_delete(r.users["3"])
    with env.store.engine.connect() as c:
        assert c.execute(select(import_refs).where(import_refs.c.target_id == r.users["3"])).first() is None
    again = imp(env, acme())
    assert again.users["3"] != r.users["3"] and again.counts["users_created"] == 1


def test_supported_hash_kinds():
    assert supported_hash(ARGON) and supported_hash(SCRYPT) and supported_hash(PBKDF2)
    assert not supported_hash(BCRYPT) and not supported_hash("plain") and not supported_hash("scrypt:1$x")
    assert not supported_hash("$argon2i$v=19$m=1,t=1,p=1$x$y")
