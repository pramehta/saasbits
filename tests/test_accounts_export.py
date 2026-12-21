"""The account exporter (`saasbits export-accounts OUT.json`): writes the format the importer reads, so accounts move
from one database to another (and between an accounts server and library mode) and everyone signs in with the same
password, with the same plans, families, organizations and roles."""

from __future__ import annotations

import json
import os
import stat
from typing import Any

from sqlalchemy import insert

from conftest import Env, add_client, make_app, with_plans
from saasbits.db import oidc_consents, upgrade, utcnow
from test_accounts_import import KID_PW, acme, kid_login, ready


def fresh(tmp_path, name: str = "b") -> Env:
    """An empty install on a database of its own (SQLite), with the same catalog and client as the first."""
    app = make_app(f"sqlite:///{tmp_path / name}.db")
    env = Env(app)
    upgrade(env.store.engine)
    with_plans(env)
    add_client(env, client_id="acme-third", first_party=False)
    return env


def populated(env: Env, tmp_path) -> dict[str, Any]:
    """The example app's accounts imported, plus an open invitation; -> the importer's ref -> id map."""
    ready(env)
    path, out = tmp_path / "acme.json", tmp_path / "acme.map.json"
    path.write_text(json.dumps(acme()))
    r = env.app.test_cli_runner().invoke(args=["import-accounts", str(path), "--map-out", str(out)])
    assert r.exit_code == 0, r.output
    m = json.loads(out.read_text())
    oid = m["organizations"]["o1"]
    env.store.invite_add(oid, "eve@example.com", "member", None, "h" * 64, m["users"]["1"], 7)
    return m


def export(env: Env, out, *args: str):
    r = env.app.test_cli_runner().invoke(args=["export-accounts", str(out), *args])
    assert r.exit_code == 0, r.output
    return r, json.loads(out.read_text())


def test_round_trip_everyone_signs_in_with_the_same_password_plans_families_and_roles(env, tmp_path):
    m = populated(env, tmp_path)
    out = tmp_path / "out.json"
    r, doc = export(env, out)
    assert doc["format"] == "saasbits-accounts/1" and doc["source"] == "saasbits"
    assert "password hashes" in r.output and "exported to" in r.output
    assert stat.S_IMODE(os.stat(out).st_mode) == 0o600
    assert {u["email"] for u in doc["users"]} == {
        "ann@example.com",
        "bob@example.com",
        "cy@example.com",
        "dee@example.com",
    }
    ann_doc = next(u for u in doc["users"] if u["email"] == "ann@example.com")
    assert ann_doc["password_hash"].startswith("$argon2id$") and ann_doc["plan"] == "pro"
    assert doc["organizations"][0]["invitations"] == [{"email": "eve@example.com", "role": "member"}]
    assert any(e["event"] == "accounts_exported" for e in env.store.audit_rows(50))

    # into a fresh install
    b = fresh(tmp_path)
    r = b.app.test_cli_runner().invoke(args=["import-accounts", str(out), "--map-out", str(tmp_path / "map.json")])
    assert r.exit_code == 0, r.output
    assert "re-send invitation: organization" in r.output and "eve@example.com" in r.output
    mb = json.loads((tmp_path / "map.json").read_text())
    for email in ("ann@example.com", "bob@example.com", "cy@example.com"):
        b.login(email)  # the same password (Argon2id, scrypt and pbkdf2 hashes carried over as they are)
    assert kid_login(b, "sam.plays", KID_PW).status_code == 302
    a, s = env.store, b.store
    for ref, old in m["users"].items():
        new = mb["users"][old]
        x, y = a.user(old), s.user(new)
        for k in ("email", "name", "status", "is_super_admin", "google_sub", "email_verified_at", "created_at"):
            assert x[k] == y[k], k
        assert env.svc.catalog.plans_held(old) == b.svc.catalog.plans_held(new), ref
        assert a.roles_of("notes", old, []) == s.roles_of("notes", new, []), ref
    oa, ob = m["organizations"]["o1"], mb["organizations"][m["organizations"]["o1"]]
    assert s.assignment(org_id=ob)["plan_id"] == a.assignment(org_id=oa)["plan_id"] == "team"
    pick = ("email", "role", "group_name")
    assert sorted(tuple(r[k] for k in pick) for r in a.org_members(oa)) == sorted(
        tuple(r[k] for k in pick) for r in s.org_members(ob)
    )
    fa, fb = m["families"]["f1"], mb["families"][m["families"]["f1"]]
    assert b.store.families.family(fb)["name"] == "Example family"
    kids_a = {(k["name"], k["age_group"], k["has_login"], k["status"]) for k in env.store.families.children(fa)}
    kids_b = {(k["name"], k["age_group"], k["has_login"], k["status"]) for k in b.store.families.children(fb)}
    assert kids_a == kids_b and len(kids_b) == 2
    sam_b = mb["children"][m["children"]["k1"]]
    assert b.store.families.approved(sam_b, "acme-third")
    assert b.svc.catalog.plans_held(sam_b) == ["pro", "free"]  # the family's plan reaches the child
    ann_b = s.user_by_email("ann@example.com")
    assert b.store.families.membership(ann_b["id"])["attested_note"] == "form v2"

    # exporting again from the copy gives the same accounts (refs differ: they are the copy's ids; the old scrypt
    # and pbkdf2 hashes were upgraded to Argon2id when those members signed in)
    out2 = tmp_path / "again.json"
    _r, doc2 = export(b, out2)

    def shape(d):
        return sorted((u["email"], bool(u["password_hash"]), u.get("plan"), u["super_admin"]) for u in d["users"])

    assert shape(doc) == shape(doc2)
    b.store.engine.dispose()


def test_filters_by_email_family_and_product(env, tmp_path):
    m = populated(env, tmp_path)
    _r, doc = export(env, tmp_path / "ann.json", "--email", "Ann@example.com")
    assert [u["email"] for u in doc["users"]] == ["ann@example.com"]
    (fam,) = doc["families"]
    assert [p["user_ref"] for p in fam["parents"]] == [m["users"]["1"]] and len(fam["children"]) == 2
    assert [mm["user_ref"] for mm in doc["organizations"][0]["members"]] == [m["users"]["1"]]
    assert doc["product_roles"] == []

    _r, doc = export(env, tmp_path / "fam.json", "--family", m["families"]["f1"])
    assert sorted(u["email"] for u in doc["users"]) == ["ann@example.com", "bob@example.com"]
    assert len(doc["families"][0]["parents"]) == 2

    # --product: members who signed in to one of the product's clients, or hold one of its roles
    client, _secret = add_client(env, client_id="notes-web", product_id="notes")
    with env.store.engine.begin() as c:
        c.execute(
            insert(oidc_consents).values(
                user_id=m["users"]["2"], client_id=client["id"], scope="openid", granted_at=utcnow()
            )
        )
    r, doc = export(env, tmp_path / "notes.json", "--product", "notes")
    assert sorted(u["email"] for u in doc["users"]) == ["bob@example.com", "cy@example.com"]
    assert doc["product_roles"] == [{"product": "notes", "role": "editor", "user_ref": m["users"]["3"]}]
    _r, doc = export(env, tmp_path / "chat.json", "--product", "chat")
    assert doc["users"] == [] and doc["families"] == [] and doc["organizations"] == []

    _r, doc = export(env, tmp_path / "no-approvals.json", "--family", m["families"]["f1"], "--no-approvals")
    assert doc["families"][0]["approvals"] == []
    r = env.app.test_cli_runner().invoke(args=["export-accounts", str(tmp_path / "x.json"), "--email", "nobody@x.io"])
    assert r.exit_code == 0 and "no account with the email nobody@x.io" in r.output


def test_an_existing_file_is_made_owner_only_and_a_bad_source_is_refused(env, tmp_path):
    with_plans(env)
    env.user("ann@example.com")
    out = tmp_path / "out.json"
    out.write_text("old")
    os.chmod(out, 0o644)
    export(env, out)
    assert stat.S_IMODE(os.stat(out).st_mode) == 0o600
    r = env.app.test_cli_runner().invoke(args=["export-accounts", str(out), "--source", "Not An Id"])
    assert r.exit_code != 0 and "source" in r.output
