"""Regression tests for the findings of the independent security review (version 0.5.0). Each test reproduces the
attack the review described and passes only with the fix in place. Finding numbers follow the review."""

from __future__ import annotations

import re
from datetime import timedelta

import pytest
from sqlalchemy import select, update

from conftest import BOSS, PW, Relying, Sent, add_client, verify
from saasbits import security
from saasbits.app import create_app
from saasbits.db import oidc_tokens, utcnow

NEW = "a brand new long password"


def cookie_session(env, client):
    """The decoded Flask session cookie of a test browser."""
    raw = client.c.get_cookie("saasbits_session").value
    return env.app.session_interface.get_signing_serializer(env.app).loads(raw)


def verify_token(env, to):
    return env.link(to, "confirm").rsplit("/", 1)[1]


# ---------------------------------------------------------------------- 1. super admin pre-registration takeover
def test_f1_verify_link_without_the_session_does_not_hand_over_an_attacker_password(env):
    attacker = env.client()
    attacker.post("/signup", email=BOSS, name="x", password="attacker chosen pw 1")
    a = env.login(BOSS, "attacker chosen pw 1")  # the attacker is signed in with the unconfirmed account
    link = env.link(BOSS, "confirm")
    owner = env.client()  # the real owner opens the mail in another browser
    page = owner.get(link)
    assert page.status_code == 200 and "set a new password" in page.get_data(as_text=True).lower()
    assert env.store.user_by_email(BOSS)["email_verified_at"] is None  # a GET changes nothing (mail scanners)
    assert a.get("/admin").status_code == 404
    # the owner proves the inbox and chooses a password: the attacker's password and sessions are gone
    r = owner.post(link, action="new", password=NEW, again=NEW)
    assert r.status_code == 302 and "/login" in r.headers["Location"]
    u = env.store.user_by_email(BOSS)
    assert u["email_verified_at"] is not None and security.verify_password(u["password_hash"], NEW)[0]
    assert a.get("/admin").status_code == 302  # signed out
    assert env.client().post("/login", email=BOSS, password="attacker chosen pw 1").status_code == 400
    assert env.login(BOSS, NEW).get("/admin").status_code == 200
    assert owner.get(link).status_code == 410  # the link worked once


def test_f1_verify_link_in_the_signed_in_browser_just_confirms(env):
    c = env.client()
    c.post("/signup", email="ann@example.com", name="Ann", password=PW)
    signed = env.login("ann@example.com")
    r = signed.get(env.link("ann@example.com", "confirm"))
    assert r.status_code == 302
    assert env.store.user_by_email("ann@example.com")["email_verified_at"] is not None


def test_f1_verify_page_accepts_the_current_password(env):
    env.client().post("/signup", email="ann@example.com", name="Ann", password=PW)
    link = env.link("ann@example.com", "confirm")
    other = env.client()
    assert other.post(link, action="signin", password="wrong password here").status_code == 400
    assert env.store.user_by_email("ann@example.com")["email_verified_at"] is None
    r = other.post(link, action="signin", password=PW)
    assert r.status_code == 302 and other.get("/account").status_code == 200
    assert env.store.user_by_email("ann@example.com")["email_verified_at"] is not None


def test_f1_configured_super_admin_needs_a_password_set_after_confirmation(env):
    uid = env.user(BOSS)  # confirmed, password set with it: a super admin
    assert env.login(BOSS).get("/admin").status_code == 200
    later = utcnow() + timedelta(seconds=5)
    env.store.user_update(uid, email_verified_at=later)  # confirmed after the password was set: not by config
    assert env.login(BOSS).get("/admin").status_code == 404
    env.store.user_update(uid, is_super_admin=True)  # the database flag (saasbits make-super-admin) still works
    assert env.login(BOSS).get("/admin").status_code == 200


# ---------------------------------------------------------------------- 2. unverified accounts and privileges
def test_f2_admin_org_for_an_unverified_owner_is_an_invitation(env):
    env.user(BOSS)
    attacker = env.user("ceo@corp.example", verified=False)
    env.login(BOSS).post("/admin/org", name="Corp", owner="ceo@corp.example")
    assert env.store.orgs_of(attacker) == []
    assert env.mails("ceo@corp.example", "invitation")


def test_f2_admin_grants_and_plans_refuse_unverified_accounts(env):
    from conftest import with_plans

    with_plans(env)
    env.user(BOSS)
    unv = env.user("unv@example.com", verified=False)
    boss = env.login(BOSS)
    r = boss.post("/admin/products", action="grant", email="unv@example.com", role="notes:editor", follow=True)
    assert "not confirmed" in r.get_data(as_text=True)
    assert env.store.roles_of("notes", unv, []) == []
    boss.post("/admin/assign", email="unv@example.com", plan="pro")
    assert env.store.assignment(user_id=unv) is None


def test_f2_unverified_accounts_cannot_create_organizations_or_invite(env):
    uid = env.user("unv@example.com", verified=False)
    c = env.login("unv@example.com")
    c.post("/orgs/new", name="Mine")
    assert env.store.orgs_of(uid) == []
    oid = env.store.org_create("Theirs", None, uid)
    env.store.org_join(oid, uid, "owner")  # however it got there
    c.post(f"/org/{oid}/invite", emails="target@example.org")
    assert not env.mails("target@example.org")


def test_f2_the_provider_refuses_unverified_adults_unless_switched_off(make):
    env = make(SAASBITS_BACKCHANNEL_SENDER=Sent())
    env.user("unv@example.com", verified=False)
    client, secret = add_client(env)
    rp = Relying(env, client, secret)
    b = env.login("unv@example.com")
    path, _p = rp.authorize_path()
    r = b.get(path)
    assert r.status_code == 403 and "code=" not in (r.headers.get("Location") or "")
    r = b.get(rp.authorize_path(prompt="none")[0])
    assert "error=access_denied" in r.headers["Location"]
    env2 = make(SAASBITS_BACKCHANNEL_SENDER=Sent(), SAASBITS_OIDC_REQUIRE_VERIFIED_EMAIL=False)
    env2.user("unv@example.com", verified=False)
    client, secret = add_client(env2)
    tok = Relying(env2, client, secret).sign_in(env2.login("unv@example.com"))
    assert verify(env2, tok["id_token"])["email_verified"] is False


# ---------------------------------------------------------------------- 3. Host header poisoning
def test_f3_the_host_header_never_reaches_mail_links_or_the_issuer(make):
    env = make(SAASBITS_BASE_URL="")
    env.user("victim@example.com")
    c = env.app.test_client()
    evil = {"Host": "evil.example"}
    assert c.get("/forgot", headers=evil).status_code == 400  # not a trusted host
    page = c.get("/forgot").get_data(as_text=True)
    csrf = re.search(r'name="csrf" content="([^"]+)"', page).group(1)
    c.post("/forgot", data={"csrf": csrf, "email": "victim@example.com"}, headers=evil)
    c.post("/forgot", data={"csrf": csrf, "email": "victim@example.com"})
    links = [re.search(r"https?://\S+", m[2]).group(0) for m in env.mails("victim@example.com")]
    assert links and all("evil" not in x for x in links)
    assert "evil" not in c.get("/.well-known/openid-configuration").get_json()["issuer"]


def test_f3_forwarded_host_is_never_used(make):
    env = make(SAASBITS_TRUST_PROXY=1)
    env.user("victim@example.com")
    c = env.client()
    csrf = c.csrf()
    c.c.post(
        "/forgot", data={"csrf": csrf, "email": "victim@example.com"}, headers={"X-Forwarded-Host": "evil.example"}
    )
    links = [re.search(r"https?://\S+", m[2]).group(0) for m in env.mails("victim@example.com")]
    assert all(x.startswith("http://localhost/") for x in links)
    d = c.c.get("/.well-known/openid-configuration", headers={"X-Forwarded-Host": "evil.example"})
    assert d.status_code == 400 or d.get_json()["issuer"] == "http://localhost"


def test_f3_production_refuses_to_start_without_a_base_url(database_url):
    base = {"SAASBITS_SECRET_KEY": "x" * 40, "DATABASE_URL": database_url, "SAASBITS_ENV_FILE": "/nonexistent"}
    with pytest.raises(RuntimeError, match="SAASBITS_BASE_URL"):
        create_app({**base, "SAASBITS_KEY_ENCRYPTION_KEY": "k" * 40})
    app = create_app({**base, "SAASBITS_KEY_ENCRYPTION_KEY": "k" * 40, "SAASBITS_BASE_URL": "https://id.example.com"})
    assert "id.example.com" in app.config["TRUSTED_HOSTS"]
    app.extensions["saasbits"].store.engine.dispose()


# ---------------------------------------------------------------------- 4. logout ends the session on the server
def test_f4_a_cookie_replayed_after_logout_is_refused(oidc):
    env = oidc
    env.user("ann@example.com")
    b = env.login("ann@example.com")
    cookie = b.c.get_cookie("saasbits_session").value
    b.post("/logout")
    replay = env.app.test_client()
    replay.set_cookie("saasbits_session", cookie)
    assert replay.get("/account").status_code == 302
    client, secret = add_client(env)
    path, _p = Relying(env, client, secret).authorize_path()
    replay.set_cookie("saasbits_session", cookie)
    r = replay.get(path)
    assert r.status_code == 302 and "code=" not in r.headers["Location"] and "/login" in r.headers["Location"]


def test_f4_sign_out_everywhere_ends_every_sid_and_sessions_never_reopen(oidc):
    env = oidc
    uid = env.user("ann@example.com")
    a, b = env.login("ann@example.com"), env.login("ann@example.com")
    sid_b = cookie_session(env, b)["sid"]
    a.post("/account/sessions")
    from saasbits.db import user_sessions

    with env.store.engine.connect() as c:
        rows = {r.sid: r for r in c.execute(select(user_sessions).where(user_sessions.c.user_id == uid))}
    assert rows[sid_b].ended_at is not None
    assert sum(1 for r in rows.values() if r.ended_at is None) == 1  # only a's new session
    ostore = env.svc.oidc.ostore
    client, _s = add_client(env)
    assert ostore.session_add(sid_b, uid, client["id"]) is False
    assert ostore.sessions_open(uid, sid_b) == []


def test_f4_sessions_have_an_absolute_lifetime(env):
    uid = env.user("ann@example.com")
    b = env.login("ann@example.com")
    from saasbits.db import user_sessions

    with env.store.engine.begin() as c:
        c.execute(
            update(user_sessions)
            .where(user_sessions.c.user_id == uid)
            .values(created_at=utcnow() - timedelta(days=15), last_seen_at=utcnow())
        )
    assert b.get("/account").status_code == 302


# ---------------------------------------------------------------------- 5. timing of Google-only accounts
def test_f5_an_account_without_a_password_takes_as_long_as_one_with(env, monkeypatch):
    env.user("g@example.com", pw=None, google_sub="g-1")
    real = security.verify_password
    hashed: list[str] = []

    def counting(stored, pw):
        if stored:
            hashed.append(stored)
        return real(stored, pw)

    monkeypatch.setattr(security, "verify_password", counting)
    env.client().post("/login", email="g@example.com", password="whatever password")
    assert len(hashed) == 1  # a hash was checked, as for any other address
    hashed.clear()
    fam_parent = env.user("pat@example.com")
    fam = env.store.families
    fid = fam.create("Pat family", fam_parent, "127.0.0.1")
    kid = fam.add_child(fid, "Sam", "under_13", None, fam_parent)
    fam.set_login(kid, "sam.player", "")  # a login with no password set (never true in practice)
    env.client().post("/login", mode="child", username="sam.player", password="whatever")
    assert len(hashed) == 1


# ---------------------------------------------------------------------- 6. invitation phishing
def test_f6_invitation_mail_carries_no_user_text_in_the_subject_and_no_links_in_names(env):
    uid = env.user("spam@example.com", name="Security Team: reset at https://evil.example/r")
    c = env.login("spam@example.com")
    c.post("/orgs/new", name="PayPal Account Review www.evil.example")
    oid = env.store.orgs_of(uid)[0]["id"]
    c.post(f"/org/{oid}/invite", emails="target@example.org")
    (_to, subject, body) = env.mails("target@example.org")[-1]
    assert subject == "Your invitation on Acme Accounts"
    assert "://" not in body.replace("http://localhost/", "")
    assert "evil.example" not in body and "www.evil" not in body


def test_f6_invitations_have_a_daily_cap_per_account(make):
    env = make(SAASBITS_INVITES_PER_DAY=3)
    uid = env.user("own@example.com")
    oid = env.store.org_create("Club", None, uid)
    env.store.org_join(oid, uid, "owner")
    env.login("own@example.com").post(f"/org/{oid}/invite", emails=" ".join(f"p{i}@example.org" for i in range(5)))
    sent = [m for m in env.mailer.sent if m[0].endswith("@example.org")]
    assert len(sent) <= 3


# ---------------------------------------------------------------------- 7. the code is claimed only after PKCE
def test_f7_a_wrong_verifier_does_not_burn_the_code(oidc):
    env = oidc
    env.user("ann@example.com")
    client, _s = add_client(env, public="1")
    rp = Relying(env, client, None)
    code, params = rp.code(env.login("ann@example.com"))
    bad = rp.token(
        {"grant_type": "authorization_code", "code": code, "redirect_uri": rp.redirect, "code_verifier": "w" * 50},
        how="none",
    )
    assert bad.status_code == 400
    bad = rp.token(
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "https://rp.example.com/other",
            "code_verifier": params["verifier"],
        },  # fmt: skip
        how="none",
    )
    assert bad.status_code == 400
    good = rp.exchange(code, params["verifier"], how="none")
    assert good.status_code == 200
    again = rp.exchange(code, params["verifier"], how="none")  # a successful code used again still revokes
    assert again.status_code == 400
    auth = {"Authorization": "Bearer " + good.get_json()["access_token"]}
    assert env.app.test_client().get("/oauth/userinfo", headers=auth).status_code == 401


# ---------------------------------------------------------------------- 9. refresh grace window
def test_f9_the_previous_refresh_token_gets_the_same_answer_for_a_few_seconds(oidc):
    env = oidc
    env.user("ann@example.com")
    client, secret = add_client(env)
    rp = Relying(env, client, secret)
    first = rp.sign_in(env.login("ann@example.com"), scope="openid offline_access")
    one = rp.token({"grant_type": "refresh_token", "refresh_token": first["refresh_token"]}).get_json()
    two = rp.token({"grant_type": "refresh_token", "refresh_token": first["refresh_token"]})  # a second worker
    assert two.status_code == 200
    assert two.get_json()["access_token"] == one["access_token"]
    assert two.get_json()["refresh_token"] == one["refresh_token"]
    api = env.app.test_client()
    assert api.get("/oauth/userinfo", headers={"Authorization": "Bearer " + one["access_token"]}).status_code == 200
    with env.store.engine.begin() as c:  # past the grace window: reuse detection as before
        c.execute(update(oidc_tokens).values(rotated_at=utcnow() - timedelta(seconds=60)))
    r = rp.token({"grant_type": "refresh_token", "refresh_token": first["refresh_token"]})
    assert r.status_code == 400
    assert api.get("/oauth/userinfo", headers={"Authorization": "Bearer " + one["access_token"]}).status_code == 401


# ---------------------------------------------------------------------- 10. back-channel logout from an outbox
def test_f10_backchannel_logout_goes_through_a_durable_outbox(make):
    sent = Sent()
    env = make(SAASBITS_BACKCHANNEL_SENDER=sent, SAASBITS_BACKCHANNEL_DELIVERY="queue")
    env.user("ann@example.com")
    client, secret = add_client(env)
    Relying(env, client, secret).sign_in(b := env.login("ann@example.com"))
    b.post("/logout")
    assert sent == []  # nothing is sent inside the request
    outbox = env.svc.oidc.outbox
    assert len(outbox.pending()) == 1
    r = env.app.test_cli_runner().invoke(args=["backchannel", "deliver"])
    assert r.exit_code == 0 and len(sent) == 1 and outbox.pending() == []
    claims = verify(env, sent[0][1])
    assert claims["sid"] and claims["aud"] == client["id"]


def test_f10_failed_deliveries_are_retried_with_backoff_then_given_up(make):
    sent = Sent()
    sent.status = 503
    env = make(SAASBITS_BACKCHANNEL_SENDER=sent, SAASBITS_BACKCHANNEL_DELIVERY="queue", SAASBITS_BACKCHANNEL_ATTEMPTS=3)
    env.user("ann@example.com")
    client, secret = add_client(env)
    Relying(env, client, secret).sign_in(b := env.login("ann@example.com"))
    b.post("/logout")
    outbox = env.svc.oidc.outbox
    for n in range(1, 4):
        outbox.deliver_due(now=utcnow() + timedelta(days=n))
        assert len(sent) == n
    row = outbox.rows()[0]
    assert row["failed_at"] is not None and row["attempts"] == 3
    outbox.deliver_due(now=utcnow() + timedelta(days=9))
    assert len(sent) == 3  # given up
    assert "oidc_logout_failed" in env.events()


def test_f10_private_backchannel_addresses_are_refused(make):
    from saasbits.oidc.backchannel import BlockedAddress, HttpSender
    from saasbits.oidc.clients import ClientError

    env = make()
    for uri in ("http://127.0.0.1:9/bc", "http://localhost:9/bc", "https://10.0.0.5/bc", "https://169.254.169.254/x"):
        with pytest.raises(ClientError):
            add_client(env, backchannel_logout_uri=uri)
    with pytest.raises(BlockedAddress):
        HttpSender(1.0)("https://127.0.0.1:9/bc", "token")
    dev = make(SAASBITS_ALLOW_PRIVATE_BACKCHANNEL=True)
    assert add_client(dev, backchannel_logout_uri="http://127.0.0.1:9/bc")[0]["backchannel_logout_uri"]


def test_f10_the_account_deleted_notice_uses_the_outbox(make):
    sent = Sent()
    env = make(SAASBITS_BACKCHANNEL_SENDER=sent, SAASBITS_BACKCHANNEL_DELIVERY="queue")
    uid = env.user("ann@example.com")
    add_client(env)
    env.store.user_delete(uid)
    assert sent == [] and len(env.svc.oidc.outbox.pending()) == 1
    env.svc.oidc.outbox.deliver_due()
    assert "urn:saasbits:event:account-deleted" in verify(env, sent[0][1])["events"]
    assert not [r for r in env.store.audit_rows() if r["user_id"] == uid]  # delivered later: still anonymous


# ---------------------------------------------------------------------- 11. rate limits
def test_f11_the_database_limiter_is_shared_between_processes(env):
    from saasbits.security import DbRateLimiter

    one = DbRateLimiter(env.store.engine, "t", 2, 60)
    two = DbRateLimiter(env.store.engine, "t", 2, 60)  # another worker process, the same database
    one.add("k")
    two.add("k")
    assert one.blocked("k") and two.blocked("k") and not one.blocked("other")
    two.clear("k")
    assert not one.blocked("k")


def test_f11_password_tries_are_limited_per_account_whatever_the_address(make):
    env = make(SAASBITS_RATE_LIMITS={"login_email": (5, 3600)})
    env.user("ann@example.com")
    c = env.client()
    for i in range(6):
        c.c.post("/login", data={"csrf": c.csrf(), "email": "ann@example.com", "password": "wrong password"},
                 environ_base={"REMOTE_ADDR": f"10.0.0.{i}"})  # fmt: skip
    r = c.c.post("/login", data={"csrf": c.csrf(), "email": "ann@example.com", "password": PW},
                 environ_base={"REMOTE_ADDR": "10.0.1.1"})  # fmt: skip
    assert r.status_code == 429


def test_f11_a_third_party_cannot_block_the_victims_reset_mail(env):
    env.user("victim@example.com")
    c = env.client()

    def ask(addr):
        c.c.post("/forgot", data={"csrf": c.csrf(), "email": "victim@example.com"}, environ_base={"REMOTE_ADDR": addr})

    for _i in range(6):
        ask("10.9.9.9")  # someone else, from one address
    before = len(env.mails("victim@example.com", "reset"))
    assert before <= 3
    ask("10.1.1.1")  # the victim
    assert len(env.mails("victim@example.com", "reset")) == before + 1
    newest = env.link("victim@example.com", "reset")
    assert c.get(newest).status_code == 200


# ---------------------------------------------------------------------- 12. smaller items
def test_f12_prompt_login_needs_a_sign_in_from_the_last_few_seconds(oidc):
    env = oidc
    env.user("ann@example.com")
    client, secret = add_client(env)
    rp = Relying(env, client, secret)
    b = env.login("ann@example.com")
    with b.c.session_transaction() as s:
        s["at"] -= 30
    r = b.get(rp.authorize_path(prompt="login")[0])
    assert "/login?next=" in r.headers["Location"]
    b = env.login("ann@example.com")
    with b.c.session_transaction() as s:
        s["at"] -= 30
    r = b.get(rp.authorize_path(max_age="0")[0])
    assert "/login?next=" in r.headers["Location"]


def test_f12_id_tokens_live_at_most_an_hour_and_keys_outlive_them(make):
    env = make(
        SAASBITS_BACKCHANNEL_SENDER=Sent(), SAASBITS_OIDC_ID_TOKEN_SECONDS=86400, SAASBITS_OIDC_KEY_RETIRE_DAYS=0
    )
    env.user("ann@example.com")
    client, secret = add_client(env)
    claims = verify(env, Relying(env, client, secret).sign_in(env.login("ann@example.com"))["id_token"])
    assert claims["exp"] - claims["iat"] <= 3600
    assert env.svc.oidc.keys.retire_seconds >= 3600


def test_f12_production_needs_its_own_key_encryption_key(database_url):
    base = {"SAASBITS_SECRET_KEY": "x" * 40, "DATABASE_URL": database_url, "SAASBITS_ENV_FILE": "/nonexistent",
            "SAASBITS_BASE_URL": "https://id.example.com"}  # fmt: skip
    with pytest.raises(RuntimeError, match="SAASBITS_KEY_ENCRYPTION_KEY"):
        create_app(base)
    with pytest.raises(RuntimeError, match="SAASBITS_KEY_ENCRYPTION_KEY"):
        create_app({**base, "SAASBITS_KEY_ENCRYPTION_KEY": "x" * 40})  # the same as the secret key


def test_f12_the_raw_invitation_token_never_sits_in_the_session_cookie(make):
    env = make(SAASBITS_INVITE_ONLY=True)
    raw, h = security.new_token()
    env.store.invite_add(None, "new@example.com", "member", None, h, None, 14)
    c = env.client()
    assert c.get(f"/signup?invite={raw}").status_code == 200
    assert raw not in repr(cookie_session(env, c))
    r = c.post("/signup", email="new@example.com", name="New", password=PW)  # the invitation still applies
    assert r.status_code == 302 and env.store.user_by_email("new@example.com")["email_verified_at"]


def test_f12_constraints_file_bounds_every_dependency():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    text = (root / "constraints.txt").read_text()
    for name in ("flask", "sqlalchemy", "alembic", "authlib", "joserfc", "cryptography", "argon2-cffi"):
        assert re.search(rf"^{name}==", text, re.M | re.I), name
    py = (root / "pyproject.toml").read_text()
    assert '"flask>=3.0,<4"' in py and '"authlib>=1.9,<2"' in py
