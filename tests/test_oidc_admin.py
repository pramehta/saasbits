"""Registering clients (admin console and command line) and the signing keys."""

import json
from datetime import timedelta

import pytest
from sqlalchemy import select, update

from conftest import CALLBACK, Relying, add_client, make_app, verify
from saasbits.db import oidc_clients, oidc_keys, utcnow
from saasbits.oidc.clients import ClientError
from saasbits.oidc.keys import KeyRing, SigningKeyError
from saasbits.security import digest


def boss(env):
    env.user("boss@example.com")
    return env.login("boss@example.com")


def test_only_super_admins_see_clients(oidc):
    oidc.user("x@example.com")
    x = oidc.login("x@example.com")
    assert x.get("/admin?tab=clients").status_code == 404
    assert x.post("/admin/clients", action="add", name="X").status_code == 404


def test_admin_adds_changes_rotates_and_removes_a_client(oidc):
    from conftest import NOTES

    oidc.svc.catalog.register(NOTES)
    b = boss(oidc)
    assert "No connected apps yet" in b.text("/admin?tab=clients")
    r = b.post(
        "/admin/clients",
        action="add",
        name="Acme Notes",
        client_id="acme-notes",
        product_id="notes",
        redirect_uris="https://notes.example.com/auth/callback\nhttp://localhost:8001/auth/callback",
        post_logout_redirect_uris="https://notes.example.com/",
        backchannel_logout_uri="https://notes.example.com/auth/backchannel-logout",
        first_party="1",
    )
    page = r.get_data(as_text=True)
    assert r.status_code == 200 and "Copy it now" in page and "acme-notes" in page
    secret = page.split('id="client-secret">')[1].split("<")[0]
    row = oidc.svc.oidc.ostore.client("acme-notes")
    assert row["secret_hash"] == digest(secret) and secret not in json.dumps(row, default=str)
    assert row["redirect_uris"] == ["https://notes.example.com/auth/callback", "http://localhost:8001/auth/callback"]
    assert row["first_party"] is True and row["product_id"] == "notes"
    assert secret not in b.text("/admin?tab=clients")  # shown once
    assert "Acme Notes" in b.text("/admin?tab=clients&client=acme-notes")
    b.post("/admin/clients", action="change", id="acme-notes", name="Notes", redirect_uris=CALLBACK, product_id="")
    row = oidc.svc.oidc.ostore.client("acme-notes")
    assert row["name"] == "Notes" and row["redirect_uris"] == [CALLBACK] and row["product_id"] is None
    assert row["first_party"] is False
    page = b.post("/admin/clients", action="rotate", id="acme-notes").get_data(as_text=True)
    new = page.split('id="client-secret">')[1].split("<")[0]
    assert new != secret and oidc.svc.oidc.ostore.client("acme-notes")["secret_hash"] == digest(new)
    b.post("/admin/clients", action="remove", id="acme-notes")
    assert oidc.svc.oidc.ostore.client("acme-notes") is None
    events = oidc.events()
    for e in ("client_added", "client_changed", "client_secret_rotated", "client_removed"):
        assert e in events


def test_admin_form_refusals(oidc):
    b = boss(oidc)
    cases = {
        "http://notes.example.com/cb": "Not an address that can be registered",
        "https://*.example.com/cb": "Not an address that can be registered",
        "https://notes.example.com/cb#frag": "Not an address that can be registered",
        "https://user:pw@notes.example.com/cb": "Not an address that can be registered",
        "": "at least one redirect URI",
    }
    for uri, words in cases.items():
        r = b.post("/admin/clients", action="add", name="X", redirect_uris=uri)
        assert r.status_code == 400 and words in r.get_data(as_text=True), uri
    r = b.post("/admin/clients", action="add", name="X", redirect_uris=CALLBACK, product_id="nope")
    assert "There is no product nope" in r.get_data(as_text=True)
    r = b.post("/admin/clients", action="add", name="X", redirect_uris=CALLBACK, client_id="Bad Id")
    assert "A client id has" in r.get_data(as_text=True)
    b.post("/admin/clients", action="add", name="X", redirect_uris=CALLBACK, client_id="taken")
    r = b.post("/admin/clients", action="add", name="Y", redirect_uris=CALLBACK, client_id="taken")
    assert "is taken" in r.get_data(as_text=True)
    r = b.post("/admin/clients", action="add", name="P", redirect_uris=CALLBACK, public="1")
    assert "public client" in r.get_data(as_text=True) and "Copy it now" not in r.get_data(as_text=True)
    assert b.post("/admin/clients", action="fly").status_code == 400


def test_client_rules():
    from saasbits.oidc.clients import check_uri, uri_list

    assert check_uri("http://127.0.0.1:8001/cb", "x") and check_uri("http://[::1]:8/cb", "x")
    for bad in ("ftp://x.example.com", "https://", "javascript:alert(1)", "https://a.example.com/\x00"):
        with pytest.raises(ClientError):
            check_uri(bad, "x")
    assert uri_list("https://a.example.com/1, https://a.example.com/1 https://a.example.com/2", "x") == [
        "https://a.example.com/1",
        "https://a.example.com/2",
    ]


def test_cli_clients(oidc):
    runner = oidc.app.test_cli_runner()
    r = runner.invoke(
        args=[
            "clients", "add", "--name", "Acme Notes", "--client-id", "acme-notes", "--first-party", "--json",
            "--redirect-uri", CALLBACK, "--post-logout-uri", "https://rp.example.com/bye",
            "--backchannel-uri", "https://rp.example.com/backchannel",
        ]
    )  # fmt: skip
    assert r.exit_code == 0, r.output
    out = json.loads(r.output)
    assert out["client_id"] == "acme-notes" and out["client_secret"]
    r = runner.invoke(args=["clients", "list"])
    assert "acme-notes" in r.output and "confidential, first-party" in r.output and CALLBACK in r.output
    r = runner.invoke(args=["clients", "rotate-secret", "acme-notes"])
    assert r.exit_code == 0 and r.output.strip() != out["client_secret"]
    assert oidc.svc.oidc.ostore.client("acme-notes")["secret_hash"] == digest(r.output.strip())
    assert runner.invoke(args=["clients", "rotate-secret", "nope"]).exit_code != 0
    r = runner.invoke(args=["clients", "add", "--name", "Bad", "--redirect-uri", "http://bad.example.com/"])
    assert r.exit_code != 0 and "uri" in r.output
    r = runner.invoke(args=["clients", "add", "--name", "Pub", "--public", "--redirect-uri", CALLBACK])
    assert "none, public client" in r.output
    assert runner.invoke(args=["clients", "remove", "acme-notes"]).exit_code == 0
    assert runner.invoke(args=["clients", "remove", "acme-notes"]).exit_code != 0


def test_keys_rotate_and_old_keys_stay_published_until_they_expire(oidc):
    client, secret = add_client(oidc)
    rp = Relying(oidc, client, secret)
    oidc.user("ann@example.com")
    ann = oidc.login("ann@example.com")
    old_token = rp.sign_in(ann)["id_token"]
    old_kid = verify(oidc, old_token)["_header"]["kid"]
    runner = oidc.app.test_cli_runner()
    r = runner.invoke(args=["keys", "rotate"])
    assert r.exit_code == 0 and "signing with" in r.output
    ring = oidc.svc.oidc.keys
    ring._at = 0  # this process reads the table again at once (others within 30 seconds)
    new_token = rp.sign_in(ann)["id_token"]
    assert verify(oidc, new_token)["_header"]["kid"] != old_kid
    assert verify(oidc, old_token)["sub"]  # the retired key is still in the JWKS
    assert len(oidc.client().get("/oauth/jwks.json").get_json()["keys"]) == 2
    out = runner.invoke(args=["keys", "list"]).output
    assert "signing" in out and "retired, published until" in out
    with oidc.store.engine.begin() as c:
        c.execute(update(oidc_keys).where(oidc_keys.c.kid == old_kid).values(expires_at=utcnow() - timedelta(1)))
    ring._at = 0
    assert [k["kid"] for k in oidc.client().get("/oauth/jwks.json").get_json()["keys"]] != [old_kid]
    assert len(oidc.client().get("/oauth/jwks.json").get_json()["keys"]) == 1
    assert "removed" in runner.invoke(args=["oidc", "prune"]).output
    assert old_kid not in [r["kid"] for r in ring.rows()]
    assert "oidc_key_rotated" in oidc.events()


def test_private_keys_are_encrypted_at_rest(oidc, database_url):
    ring = oidc.svc.oidc.keys
    kid = ring.signing_key().kid
    with oidc.store.engine.connect() as c:
        stored = c.execute(select(oidc_keys.c.private_key).where(oidc_keys.c.kid == kid)).scalar_one()
    assert stored.startswith("v1.") and "PRIVATE KEY" not in stored
    other = KeyRing(oidc.store.engine, "a different secret")
    with pytest.raises(SigningKeyError):
        other.signing_key()
    app = make_app(database_url, SAASBITS_KEY_ENCRYPTION_KEY="separate key-encryption key")
    with pytest.raises(SigningKeyError):
        app.extensions["saasbits"].oidc.keys.signing_key()
    r = app.test_cli_runner().invoke(args=["keys", "rotate", "--force-new"])
    assert r.exit_code == 0
    assert app.extensions["saasbits"].oidc.keys.signing_key().kid != kid
    app.extensions["saasbits"].store.engine.dispose()


def test_removing_a_client_removes_its_tokens(oidc):
    client, secret = add_client(oidc)
    rp = Relying(oidc, client, secret)
    oidc.user("ann@example.com")
    t = rp.sign_in(oidc.login("ann@example.com"))
    oidc.svc.oidc.clients.remove(client["id"])
    r = oidc.app.test_client().get("/oauth/userinfo", headers={"Authorization": "Bearer " + t["access_token"]})
    assert r.status_code == 401
    with oidc.store.engine.connect() as c:
        assert c.execute(select(oidc_clients)).first() is None


def test_prune(oidc):
    client, secret = add_client(oidc)
    rp = Relying(oidc, client, secret)
    oidc.user("ann@example.com")
    rp.sign_in(oidc.login("ann@example.com"))
    assert oidc.svc.oidc.ostore.prune(utcnow() + timedelta(days=2)) >= 2  # the code and the token
