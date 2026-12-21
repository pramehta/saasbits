"""Library mode (saasbits.embed): saasbits inside a product's own Flask app, its pages under /accounts, its own
accounts database, and the product's code using saasbits_flask's helpers unchanged."""

from __future__ import annotations

import hashlib
import re
from typing import Any

import pytest
from flask import Flask, current_app, jsonify
from itsdangerous import URLSafeTimedSerializer

from conftest import BOSS, PW, Env, Sent, with_plans
from saasbits.embed import SaasbitsEmbedded
from saasbits.mail import MemoryMailer
from saasbits_flask import (
    child,
    children,
    current_user,
    entitlements,
    family,
    family_page_url,
    has,
    is_child,
    limit,
    login_required,
    login_url,
    orgs,
    personal_plan,
    personal_tier,
    role,
)

KID_PW = "green tiger 7"
COOKIE = "saasbits_notes_session"  # library mode's default: saasbits_<product>_session
SCOPES = "openid email profile entitlements family"
A = "/accounts"


class Browser:
    """One browser on the product's site: the product's pages and saasbits' pages under /accounts share its cookies."""

    def __init__(self, app: Flask) -> None:
        self.c = app.test_client()

    def get(self, path: str, **kw: Any) -> Any:
        return self.c.get(path, **kw)

    def text(self, path: str) -> str:
        return self.c.get(path, follow_redirects=True).get_data(as_text=True)

    def csrf(self) -> str:
        page = self.text(A + "/login")
        return re.search(r'name="csrf" content="([^"]+)"', page).group(1)  # type: ignore[union-attr]

    def post(self, path: str, **data: Any) -> Any:
        follow = data.pop("follow", False)
        return self.c.post(path, data={"csrf": self.csrf(), **data}, follow_redirects=follow)

    def me(self) -> dict[str, Any]:
        return self.c.get("/me").get_json()

    def cookie(self) -> str | None:
        found = self.c.get_cookie(COOKIE)
        return found.value if found else None

    def set_cookie(self, value: str) -> None:
        self.c.set_cookie(COOKIE, value)


def build_host(database_url: str, **config: Any) -> Flask:
    """A product's app with saasbits in library mode; /me shows what the helpers say."""
    app = Flask("acme_host")
    app.config.update(
        SECRET_KEY="host-app-secret",
        TESTING=True,
        SESSION_COOKIE_NAME="acme_session",
        SAASBITS_PRODUCT="notes",
        SAASBITS_DATABASE_URL=database_url,
        SAASBITS_SCOPES=SCOPES,
        SAASBITS_SUPER_ADMIN_EMAILS=BOSS,
        SAASBITS_COOKIE_SECURE=False,
        SAASBITS_BRAND_NAME="Acme Accounts",
        SAASBITS_APP_NAME="Acme Notes",
        SAASBITS_ACCOUNTS_CONFIG={"SAASBITS_MAILER": MemoryMailer(), "SAASBITS_ENV_FILE": "/nonexistent"},
    )
    app.config.update(config)
    events: list[tuple[Any, ...]] = []
    app.extensions["events"] = events

    def deleted(sub: str) -> None:
        events.append(("deleted", sub, current_app.name))

    SaasbitsEmbedded(
        app,
        on_account_deleted=deleted,
        on_family_changed=lambda sub, fid: events.append(("family", sub, fid)),
        on_entitlements_changed=lambda sub: events.append(("entitlements", sub)),
    )

    @app.get("/me")
    def me() -> Any:
        return jsonify(
            user=current_user(),
            ent=entitlements(),
            family=family(),
            children=children(),
            child=is_child(),
            share=has("notes.share"),
            editor=role("editor"),
            per_month=limit("notes.per_month"),
            orgs=orgs(),
            personal_plan=personal_plan(),
            personal_tier=personal_tier(),
        )

    @app.get("/private")
    @login_required
    def private() -> str:
        return "private page"

    @app.get("/child/<sub>")
    def one_child(sub: str) -> Any:
        return jsonify(child(sub))

    @app.get("/links")
    def links() -> Any:
        return jsonify(login=login_url("/private", login_hint="child"), family=family_page_url("/private"))

    return app


@pytest.fixture
def host(database_url: str) -> Any:
    made: list[Flask] = []

    def factory(**config: Any) -> Env:
        app = build_host(database_url, **config)
        made.append(app)
        ext = app.extensions["saasbits_embedded"]
        env = Env(ext.accounts)
        env.host, env.ext, env.events_seen = app, ext, app.extensions["events"]
        env.store.empty()
        return env

    yield factory
    for app in made:
        app.extensions["saasbits_embedded"].store.engine.dispose()


@pytest.fixture
def lib(host: Any) -> Env:
    return with_plans(host())


def sign_in(env: Env, email: str, pw: str = PW, next: str = "/private") -> Browser:  # noqa: A002
    """Signs in the way a member does: the product's page, its sign-in address, saasbits' sign-in page, back."""
    b = Browser(env.host)
    r = b.get(next)
    assert r.status_code == 302 and r.headers["Location"].startswith("/auth/login?next="), r.headers
    r = b.get(r.headers["Location"])
    assert r.headers["Location"].startswith(A + "/start?next=")
    start = r.headers["Location"]
    r = b.get(start)
    assert r.headers["Location"].startswith(A + "/login?next=")
    r = b.post(A + "/login", email=email, password=pw, next=start)
    assert r.status_code == 302 and r.headers["Location"] == start, r.get_data(as_text=True)[:300]
    r = b.get(start)
    assert r.status_code == 302 and r.headers["Location"] == next
    return b


# ---------------------------------------------------------------------- signing in, entitlements
def test_sign_in_and_entitlements_without_signing_in_again(lib):
    env = lib
    uid = env.user("ann@example.com", name="Ann")
    env.user(BOSS)
    ann = sign_in(env, "ann@example.com")
    assert ann.get("/private").get_data(as_text=True) == "private page"
    me = ann.me()
    assert me["user"] == {
        "sub": uid,
        "email": "ann@example.com",
        "email_verified": True,
        "name": "Ann",
        "account_type": "adult",
        "age_group": None,
    }
    assert me["share"] is False and me["per_month"] == 10 and me["personal_plan"] == "free"
    # an admin (on the admin console under /accounts) gives Ann the pro plan: the next request sees it
    boss = sign_in(env, BOSS)
    assert boss.post(A + "/admin/assign", email="ann@example.com", plan="pro").status_code == 302
    me = ann.me()
    assert me["share"] is True and me["per_month"] == 100 and me["personal_tier"] == "pro"
    assert ("entitlements", uid) in env.events_seen
    boss.post(A + "/admin/products", action="grant", role="notes:editor", email="ann@example.com")
    assert ann.me()["editor"] is True


def test_the_claims_are_the_providers(host, make):
    """The product sees exactly what the OpenID Connect provider gives a client of the same product."""
    server = make(SAASBITS_BACKCHANNEL_SENDER=Sent())  # the accounts server, on the same database
    env = with_plans(host())
    uid = env.user("ann@example.com", name="Ann")
    org = env.store.org_create("Acme Team", None, uid)
    env.store.org_join(org, uid, "owner")
    env.svc.catalog.assign("team", org_id=org)
    pat, fid = family_of(env)
    sam = add_kid(env, pat, fid)
    for email, b in (("ann@example.com", sign_in(env, "ann@example.com")), ("pat@example.com", pat)):
        me, user = b.me(), env.store.user_by_email(email)
        want = server.svc.oidc.claims(user, SCOPES, {"product_id": "notes"})
        assert me["ent"] == want["entitlements"] and me["orgs"] == want["entitlements"]["orgs"]
        keys = ("sub", "email", "email_verified", "name", "account_type", "age_group")
        assert me["user"] == {k: want.get(k) for k in keys}
        assert me["family"] == want.get("family")
    assert server.svc.oidc.claims(env.store.user(sam), SCOPES, {"product_id": "notes"})["account_type"] == "child"


def test_unverified_adults_are_not_signed_in_to_the_product(lib):
    env = lib
    env.user("new@example.com", verified=False)
    b = Browser(env.host)
    b.post(A + "/login", email="new@example.com", password=PW)
    assert b.text(A + "/account")  # signed in on saasbits' own pages
    assert b.me()["user"] is None
    r = b.get(A + "/start?next=/private")
    assert r.status_code == 403 and "Acme Notes" in r.get_data(as_text=True)
    assert "embedded_unverified_refused" in env.events()


def test_next_paths_carry_the_accounts_prefix(lib):
    r = Browser(lib.host).get(A + "/account")
    assert r.status_code == 302 and r.headers["Location"] == A + "/login?next=/accounts/account"
    links = Browser(lib.host).get("/links").get_json()
    assert links["login"] == "/auth/login?next=%2Fprivate&hint=child"
    assert links["family"] == "/accounts/family?return_to=%2Fprivate"


# ---------------------------------------------------------------------- the session: forged, old, ended
def test_a_forged_or_altered_cookie_is_refused(lib):
    env = lib
    uid = env.user("ann@example.com")
    ann = sign_in(env, "ann@example.com")
    good = ann.cookie()
    assert good and ann.me()["user"]["sub"] == uid
    sid = next(r["sid"] for r in _sessions(env, uid))
    payload = {"uid": uid, "ep": 0, "sid": sid, "at": 0, "csrf": "x", "_permanent": True}
    real = env.ext.accounts.session_interface.get_signing_serializer(env.ext.accounts)
    assert real.loads(real.dumps(payload))["uid"] == uid  # the shape is right: only the key differs below
    for key in ("host-app-secret", "testing-only", "guess"):  # the product's own key, a default, a guess
        forged = URLSafeTimedSerializer(
            key, salt="cookie-session", signer_kwargs={"key_derivation": "hmac", "digest_method": hashlib.sha1}
        ).dumps(payload)
        b = Browser(env.host)
        b.set_cookie(forged)
        assert b.me()["user"] is None
        assert b.get("/private").status_code == 302
    b = Browser(env.host)
    b.set_cookie(good[:-2] + ("AA" if not good.endswith("AA") else "BB"))  # altered
    assert b.me()["user"] is None
    b.set_cookie(good)  # the real one still works
    assert b.me()["user"]["sub"] == uid


def _sessions(env: Env, uid: str) -> list[dict[str, Any]]:
    from sqlalchemy import select

    from saasbits.db import user_sessions

    with env.store.engine.connect() as c:
        return [dict(r._mapping) for r in c.execute(select(user_sessions).where(user_sessions.c.user_id == uid))]


def test_sign_out_everywhere_reaches_the_product(lib):
    env = lib
    uid = env.user("ann@example.com")
    one, two = sign_in(env, "ann@example.com"), sign_in(env, "ann@example.com")
    old = one.cookie()
    assert one.me()["user"] and two.me()["user"]
    one.post(A + "/account/sessions")  # "sign out everywhere": this browser carries on with a new session
    assert two.me()["user"] is None and two.get("/private").status_code == 302
    assert one.me()["user"]["sub"] == uid
    stale = Browser(env.host)
    stale.set_cookie(old)  # a copy of the cookie from before: refused
    assert stale.me()["user"] is None


def test_signing_out_in_the_product_ends_the_session_and_its_copies(lib):
    env = lib
    env.user("ann@example.com")
    ann = sign_in(env, "ann@example.com")
    copy = ann.cookie()
    page = ann.get("/auth/logout").get_data(as_text=True)
    token = re.search(r'name="saasbits_csrf" value="([^"]+)"', page).group(1)  # type: ignore[union-attr]
    assert ann.c.post("/auth/logout").status_code == 400  # without the token: refused
    r = ann.c.post("/auth/logout", data={"saasbits_csrf": token})
    assert r.status_code == 302 and r.headers["Location"] == "/"
    assert ann.me()["user"] is None and ann.cookie() is None
    assert ann.get(A + "/account").status_code == 302  # signed out of saasbits' pages too: one session
    other = Browser(env.host)
    other.set_cookie(copy)
    assert other.me()["user"] is None
    assert "logged_out" in env.events()


def test_signing_out_on_the_accounts_pages_signs_out_of_the_product(lib):
    env = lib
    env.user("ann@example.com")
    ann = sign_in(env, "ann@example.com")
    ann.post(A + "/logout")
    assert ann.me()["user"] is None


def test_a_disabled_or_deleted_account_is_signed_out(lib):
    env = lib
    cat = env.user("cat@example.com")
    dan = env.user("dan@example.com")
    env.user(BOSS)
    c, d = sign_in(env, "cat@example.com"), sign_in(env, "dan@example.com")
    boss = sign_in(env, BOSS)
    boss.post(f"{A}/admin/user/{cat}", action="disable")
    assert c.me()["user"] is None
    d.post(A + "/account/delete", current=PW, confirm="DELETE")
    assert env.store.user(dan) is None
    assert d.me()["user"] is None
    assert ("deleted", dan, "acme_host") in env.events_seen  # in the product's own app context


# ---------------------------------------------------------------------- families
def family_of(env: Env, email: str = "pat@example.com") -> tuple[Browser, str]:
    env.user(email, name="Pat")
    pat = sign_in(env, email)
    pat.post(A + "/family/create", name="Example family", attest="1")
    return pat, env.store.families.membership(env.store.user_by_email(email)["id"])["family_id"]


def add_kid(env: Env, pat: Browser, fid: str, name: str = "Sam", username: str = "sam.plays") -> str:
    pat.post(A + "/family/child", name=name, age_group="under_13")
    cid = next(c["id"] for c in env.store.families.children(fid) if c["name"] == name)
    pat.post(f"{A}/family/child/{cid}", action="login", username=username, password=KID_PW, again=KID_PW)
    return cid


def test_children_and_family_pages(lib):
    env = lib
    pat, fid = family_of(env)
    pid = env.store.user_by_email("pat@example.com")["id"]
    sam = add_kid(env, pat, fid)
    assert ("family", pid, fid) in env.events_seen  # child added, login given: in-process family-changed
    me = pat.me()
    kid = {"sub": sam, "name": "Sam", "age_group": "under_13", "has_login": True, "paused": False}
    assert me["family"] == {"id": fid, "role": "parent", "children": [kid]} and me["children"] == [kid]
    assert me["child"] is False

    # the family page links back to the product
    page = pat.text(A + "/family?return_to=/private")
    assert 'href="/private"' in page and "Acme Notes" in page
    assert 'href="https://evil.example.com/' not in pat.text(A + "/family?return_to=https://evil.example.com/")

    # the child signs in with their own login (player mode) on the product's sign-in address
    kid_b = Browser(env.host)
    r = kid_b.get("/auth/login?next=/private&hint=child")
    start = r.headers["Location"]
    assert start == A + "/start?next=%2Fprivate&hint=child"
    r = kid_b.get(start)
    assert "mode=child" in r.headers["Location"]
    r = kid_b.post(A + "/login", mode="child", username="sam.plays", password=KID_PW, next=start)
    assert r.headers["Location"] == start
    assert kid_b.get(start).headers["Location"] == "/private"
    me = kid_b.me()
    assert me["child"] is True and me["user"]["account_type"] == "child" and me["user"]["email"] is None
    assert me["family"] == {"id": fid, "role": "child"} and me["user"]["age_group"] == "under_13"
    assert kid_b.get(A + "/account").headers["Location"].startswith(A + "/family/me")  # a child's own page only

    # an adult on the player sign-in is asked first; the child mode carries on
    r = pat.get(start)
    assert r.status_code == 302 and "mode=child" in r.headers["Location"]

    # the parent pauses the child: the child is signed out, the parent sees it at once
    pat.post(f"{A}/family/child/{sam}", action="pause")
    assert kid_b.me()["user"] is None
    assert pat.me()["children"][0]["paused"] is True
    assert pat.get(f"/child/{sam}").get_json() == {**kid, "paused": True}
    assert pat.get("/child/usr_someone_else").get_json() is None


def test_removing_a_child_tells_the_product(lib):
    env = lib
    pat, fid = family_of(env)
    sam = add_kid(env, pat, fid)
    pid = env.store.user_by_email("pat@example.com")["id"]
    env.events_seen.clear()
    pat.post(f"{A}/family/child/{sam}", action="remove", confirm="DELETE")
    assert env.store.user(sam) is None
    assert env.events_seen == [("deleted", sam, "acme_host"), ("family", pid, fid)]


# ---------------------------------------------------------------------- what library mode leaves out, settings
def test_no_openid_connect_in_library_mode(lib):
    env = lib
    b = Browser(env.host)
    for path in ("/.well-known/openid-configuration", "/oauth/authorize", "/oauth/jwks.json", "/oauth/token"):
        assert b.get(A + path).status_code in (404, 405)
    assert env.svc.oidc is None
    env.user(BOSS)
    boss = sign_in(env, BOSS)
    page = boss.text(A + "/admin")
    assert "tab=clients" not in page and "tab=plans" in page
    assert boss.post(A + "/admin/clients", action="add", name="X").status_code == 404


def test_security_headers_and_csrf_on_the_accounts_pages(lib):
    b = Browser(lib.host)
    r = b.get(A + "/login")
    assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"] and r.headers["X-Frame-Options"] == "DENY"
    assert b.c.post(A + "/login", data={"email": "a@example.com", "password": "x"}).status_code == 400  # no CSRF
    assert "Content-Security-Policy" not in b.get("/links").headers  # the product's own pages are its own
    page = r.get_data(as_text=True)
    assert 'href="/accounts/static/saasbits.css"' in page and 'href="/accounts/brand.css"' in page


def test_sign_in_is_rate_limited_and_does_not_enumerate(lib):
    env = lib
    env.user("ann@example.com")
    b = Browser(env.host)
    wrong = b.post(A + "/login", email="ann@example.com", password="wrong password!").get_data(as_text=True)
    nobody = b.post(A + "/login", email="nobody@example.com", password="wrong password!").get_data(as_text=True)
    msg = re.compile(r'class="flash[^"]*"[^>]*>([^<]+)<')
    assert msg.findall(wrong) == msg.findall(nobody)
    codes = [b.post(A + "/login", email="ann@example.com", password="wrong password!").status_code for _ in range(12)]
    assert 429 in codes


def test_settings_are_checked(database_url):
    with pytest.raises(RuntimeError, match="SAASBITS_PRODUCT"):
        build_host(database_url, SAASBITS_PRODUCT="")
    with pytest.raises(RuntimeError, match="SAASBITS_COOKIE_NAME"):
        build_host(database_url, SESSION_COOKIE_NAME=COOKIE)
    with pytest.raises(RuntimeError, match="inside SAASBITS_ACCOUNTS_PATH"):
        build_host(database_url, SAASBITS_LOGIN_PATH="/accounts/in")
    with pytest.raises(RuntimeError, match="SAASBITS_EXTERNAL_URL"):
        build_host(database_url, TESTING=False)


def test_the_cookie_key_is_derived_and_not_the_products(lib):
    acc = lib.ext.accounts
    assert acc.secret_key and acc.secret_key != lib.host.secret_key
    assert acc.config["SESSION_COOKIE_PATH"] == "/" and acc.config["SESSION_COOKIE_HTTPONLY"]


def test_the_cli_runs_against_the_accounts_database(lib):
    env = lib
    env.user("ann@example.com")
    runner = env.host.test_cli_runner()
    r = runner.invoke(args=["saasbits", "make-super-admin", "ann@example.com"])
    assert r.exit_code == 0, r.output
    assert env.store.user_by_email("ann@example.com")["is_super_admin"]
    r = runner.invoke(args=["saasbits", "db", "upgrade"])
    assert r.exit_code == 0 and "up to date" in r.output
    r = runner.invoke(args=["saasbits", "prune"])
    assert r.exit_code == 0 and "removed" in r.output
    r = runner.invoke(args=["saasbits", "--help"])
    assert "import-accounts" in r.output and "import-plans" in r.output and "clients" not in r.output
    assert "export-accounts" in r.output


# ---------------------------------------------------------------------- 0.9.1: cookies, env files, exports
def _forged(key: str, payload: dict[str, Any]) -> str:
    return URLSafeTimedSerializer(
        key, salt="cookie-session", signer_kwargs={"key_derivation": "hmac", "digest_method": hashlib.sha1}
    ).dumps(payload)


def _cookie_headers(r: Any, name: str) -> list[str]:
    return [h for h in r.headers.getlist("Set-Cookie") if h.startswith(name + "=")]


def test_the_library_cookie_is_its_own_and_a_cookie_it_did_not_sign_is_left_alone(lib):
    """An accounts server (or another product) on the same host shares the browser's cookies across ports: library
    mode uses a name of its own, and never deletes or rewrites a cookie it did not sign."""
    env = lib
    assert env.ext.cookie_name == COOKIE != "saasbits_session"
    uid = env.user("ann@example.com")
    server_cookie = _forged("the-accounts-servers-key", {"uid": "usr_x", "ep": 0, "sid": "s", "at": 0})
    b = Browser(env.host)
    b.c.set_cookie("saasbits_session", server_cookie)  # the accounts server's sign-in on the same host
    b.c.set_cookie(COOKIE, _forged("another-install", {"uid": uid, "ep": 0, "sid": "s", "at": 0}))
    for path in ("/me", "/private", A + "/account", "/auth/logout"):
        r = b.get(path)
        assert _cookie_headers(r, COOKIE) == [] and _cookie_headers(r, "saasbits_session") == [], path
    assert b.me()["user"] is None
    assert b.c.get_cookie("saasbits_session").value == server_cookie
    # signing in here works and still leaves the server's cookie alone
    ann = sign_in(env, "ann@example.com")
    ann.c.set_cookie("saasbits_session", server_cookie)
    assert ann.me()["user"]["sub"] == uid
    assert ann.c.get_cookie("saasbits_session").value == server_cookie
    # a cookie this install DID sign, whose session ended, is still removed
    old = ann.cookie()
    ann.post(A + "/account/sessions")  # sign out everywhere: a new session for this browser
    stale = Browser(env.host)
    stale.set_cookie(old)  # type: ignore[arg-type]
    r = stale.get("/me")
    assert r.get_json()["user"] is None and _cookie_headers(r, COOKIE) and stale.cookie() is None


def test_a_stray_env_file_is_not_read_in_library_mode(database_url, tmp_path, monkeypatch):
    """The working folder is the product's: its .env (and DATABASE_URL) are the product's settings, not saasbits'."""
    from saasbits import config as config_mod

    stray_db = f"sqlite:///{tmp_path / 'stray.db'}"
    env_file = tmp_path / ".env"
    env_file.write_text(
        f"SAASBITS_DATABASE_URL={stray_db}\nSAASBITS_BRAND_NAME=Stray Brand\n"
        "SAASBITS_SUPER_ADMIN_EMAILS=x@example.com\n"
    )
    monkeypatch.chdir(tmp_path)
    for name in ("SAASBITS_ENV_FILE", "SAASBITS_DATABASE_URL", "SAASBITS_BRAND_NAME", "SAASBITS_SUPER_ADMIN_EMAILS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'the-products-own.db'}")

    def build(**config: Any) -> SaasbitsEmbedded:
        app = Flask("acme_host", instance_path=str(tmp_path / "instance"))
        app.config.update(SECRET_KEY="k", TESTING=True, SAASBITS_PRODUCT="notes", **config)
        return SaasbitsEmbedded(app)

    ext = build()
    cfg = ext.accounts.config
    assert cfg["DATABASE_URL"] == f"sqlite:///{tmp_path / 'instance' / 'saasbits.db'}"
    assert cfg["SAASBITS_BRAND_NAME"] == "saasbits" and cfg["SAASBITS_SUPER_ADMIN_EMAILS"] == []
    ext.store.engine.dispose()
    # named on purpose, it is read
    ext = build(SAASBITS_ENV_FILE=str(env_file))
    cfg = ext.accounts.config
    assert cfg["DATABASE_URL"] == stray_db and cfg["SAASBITS_BRAND_NAME"] == "Stray Brand"
    ext.store.engine.dispose()
    # the accounts server still reads ./.env by default
    assert config_mod.load({}, environ={})["SAASBITS_BRAND_NAME"] == "Stray Brand"
    assert config_mod.load({"SAASBITS_EMBEDDED": True}, environ={})["SAASBITS_BRAND_NAME"] == "saasbits"


def test_export_from_library_mode_and_import_on_an_accounts_server(lib, make, tmp_path):
    """Moving a product's members from library mode to an accounts server: the same password, plan and family."""
    env = lib
    ann = env.user("ann@example.com", name="Ann")
    env.svc.catalog.assign("pro", user_id=ann)
    pat, fid = family_of(env)
    add_kid(env, pat, fid)
    out = tmp_path / "accounts.json"
    r = env.host.test_cli_runner().invoke(args=["saasbits", "export-accounts", str(out), "--product", "notes"])
    assert r.exit_code == 0, r.output
    assert "password hashes" in r.output

    server = with_plans(make())
    r = server.app.test_cli_runner().invoke(args=["import-accounts", str(out)])
    assert r.exit_code == 0, r.output
    server.login("ann@example.com")
    server.login("pat@example.com")
    kid = server.client().post("/login", mode="child", username="sam.plays", password=KID_PW)
    assert kid.status_code == 302
    new_ann = server.store.user_by_email("ann@example.com")
    assert server.svc.catalog.plans_held(new_ann["id"])[0] == "pro"
    new_pat = server.store.user_by_email("pat@example.com")
    fam = server.store.families.membership(new_pat["id"])
    assert fam["role"] == "parent" and [c["name"] for c in server.store.families.children(fam["family_id"])] == ["Sam"]


def test_the_product_leaves_a_sign_in_in_progress_alone(database_url):
    """0.9.2: a request to the product's own pages (a stylesheet a theme loads, another tab) while saasbits'
    sign-in page was open deleted saasbits' cookie, and with it the form's CSRF token: the sign-in then failed as an
    expired form."""
    host = build_host(database_url)
    try:
        env = Env(host.extensions["saasbits_embedded"].accounts)
        env.store.empty()
        env.user("ann@example.com")
        b = Browser(host)
        token = b.csrf()  # the sign-in page: saasbits' cookie now holds the token, nobody signed in
        before = b.cookie()
        r = b.get("/me")  # the product's own page in between
        assert r.get_json()["user"] is None and not _cookie_headers(r, COOKIE) and b.cookie() == before
        r = b.c.post(A + "/login", data={"csrf": token, "email": "ann@example.com", "password": PW, "next": "/me"})
        assert r.status_code == 302, r.get_data(as_text=True)[:200]
        assert b.me()["user"]["email"] == "ann@example.com"
    finally:
        host.extensions["saasbits_embedded"].store.engine.dispose()


# ---------------------------------------------------------------------- sign-up invitations from the product
def test_the_product_invites_signups_with_links_at_its_own_address(host):
    env = with_plans(host(SAASBITS_INVITE_ONLY=True, SAASBITS_EXTERNAL_URL="https://notes.example.com"))
    env.user(BOSS)
    with pytest.raises(ValueError):
        env.ext.invite_signup("not an address")
    inv = env.ext.invite_signup("New@Example.com", invited_by=BOSS)
    assert inv["email"] == "new@example.com" and inv["expires_at"]
    assert [(i["email"], i["invited_by_email"]) for i in env.ext.signup_invites()] == [("new@example.com", BOSS)]
    to, subject, body = env.mailer.sent[-1]
    assert to == "new@example.com" and "invitation" in subject.lower()
    assert re.search(r"https://notes\.example\.com/accounts/join/[A-Za-z0-9_-]+", body), body
    env.ext.invite_signup("new@example.com")  # a second invitation to the same address replaces the first
    assert len(env.ext.signup_invites()) == 1
    assert "site_invite_sent" in env.events()


def test_an_invited_signup_goes_on_into_the_product(host):
    env = with_plans(host(SAASBITS_INVITE_ONLY=True, SAASBITS_HOME_URL="/private"))
    env.ext.invite_signup("new@example.com")
    link = re.search(r"http://localhost(/accounts/join/[A-Za-z0-9_-]+)", env.mailer.sent[-1][2]).group(1)
    b = Browser(env.host)
    r = b.get(link)
    assert r.status_code == 302 and "/signup?invite=" in r.headers["Location"]
    b.get(r.headers["Location"])
    r = b.post(A + "/signup", email="other@example.com", password=PW, name="Other")
    assert r.status_code == 400 and not env.store.user_by_email("other@example.com")  # the invitation's address only
    r = b.post(A + "/signup", email="new@example.com", password=PW, name="New")
    assert r.status_code == 302 and r.headers["Location"] == "/private"
    assert env.store.user_by_email("new@example.com")["email_verified_at"]
    assert env.ext.signup_invites() == []
    assert b.get("/private").get_data(as_text=True) == "private page"


def test_the_product_revokes_a_signup_invitation(host):
    env = with_plans(host(SAASBITS_INVITE_ONLY=True))
    inv = env.ext.invite_signup("gone@example.com")
    assert env.ext.revoke_signup_invite(inv["id"]) is True
    assert env.ext.revoke_signup_invite(inv["id"]) is False
    assert env.ext.signup_invites() == []
    link = re.search(r"http://localhost(/accounts/join/[A-Za-z0-9_-]+)", env.mailer.sent[-1][2]).group(1)
    assert Browser(env.host).get(link).status_code == 410
