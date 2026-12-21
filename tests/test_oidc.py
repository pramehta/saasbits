"""The OpenID Connect provider: discovery, the code flow with PKCE, tokens, userinfo, refresh, revocation, consent."""

from datetime import timedelta
from urllib.parse import parse_qs, urlsplit

from sqlalchemy import update

from conftest import CALLBACK, Relying, add_client, verify, with_plans
from saasbits.db import oidc_codes, oidc_tokens, utcnow
from saasbits.security import digest


def signed_in(env, email="ann@example.com"):
    env.user(email, name="Ann")
    return env.login(email)


def test_discovery_and_jwks(oidc):
    c = oidc.client()
    r = c.get("/.well-known/openid-configuration")
    doc = r.get_json()
    assert r.headers["Cache-Control"] == "public, max-age=300"
    assert doc["issuer"] == "http://localhost"
    assert doc["authorization_endpoint"] == "http://localhost/oauth/authorize"
    assert doc["response_types_supported"] == ["code"]
    assert doc["code_challenge_methods_supported"] == ["S256"]
    assert doc["backchannel_logout_supported"] is True and doc["backchannel_logout_session_supported"] is True
    assert set(doc["scopes_supported"]) == {"openid", "email", "profile", "entitlements", "family", "offline_access"}
    keys = c.get("/oauth/jwks.json").get_json()["keys"]
    assert len(keys) == 1 and keys[0]["alg"] == "RS256" and keys[0]["kid"] and "d" not in keys[0]


def test_issuer_setting(make):
    env = make(SAASBITS_OIDC_ISSUER="https://id.example.com/")
    assert env.client().get("/.well-known/openid-configuration").get_json()["issuer"] == "https://id.example.com"


def test_code_flow_gives_a_signed_id_token_with_entitlements(oidc):
    with_plans(oidc)
    client, secret = add_client(oidc, product_id="notes")
    rp = Relying(oidc, client, secret)
    browser = signed_in(oidc)
    tokens = rp.sign_in(browser)
    assert tokens["token_type"] == "Bearer" and tokens["expires_in"] == 600 and "refresh_token" not in tokens
    claims = verify(oidc, tokens["id_token"], aud=client["id"])
    uid = oidc.store.user_by_email("ann@example.com")["id"]
    assert claims["sub"] == uid and claims["email"] == "ann@example.com" and claims["email_verified"] is True
    assert claims["name"] == "Ann" and claims["nonce"] == tokens["nonce"] and claims["sid"]
    assert claims["auth_time"] <= claims["iat"] and claims["exp"] - claims["iat"] == 3600 and claims["at_hash"]
    assert claims["_header"]["kid"] == oidc.client().get("/oauth/jwks.json").get_json()["keys"][0]["kid"]
    ent = claims["entitlements"]
    assert ent["product"] == "notes" and ent["features"] == ["notes.basic"] and ent["tier"] == "free"
    assert "oidc_signed_in" in oidc.events()


def test_scopes_decide_the_claims(oidc):
    client, secret = add_client(oidc, product_id=None)
    tokens = Relying(oidc, client, secret).sign_in(signed_in(oidc), scope="openid entitlements unknown_scope")
    claims = verify(oidc, tokens["id_token"])
    assert "email" not in claims and "name" not in claims and "entitlements" not in claims  # no product
    assert tokens["scope"] == "openid entitlements"


def test_client_secret_post_and_wrong_secrets(oidc):
    client, secret = add_client(oidc)
    rp = Relying(oidc, client, secret)
    browser = signed_in(oidc)
    code, p = rp.code(browser)
    assert rp.exchange(code, p["verifier"], how="post").status_code == 200
    code, p = rp.code(browser)
    bad = Relying(oidc, client, "not-the-secret")
    r = bad.exchange(code, p["verifier"])
    assert r.status_code == 401 and r.get_json()["error"] == "invalid_client"
    assert rp.exchange(code, p["verifier"], how="none").status_code in (
        400,
        401,
    )  # a confidential client must authenticate


def test_public_client_uses_pkce_alone(oidc):
    client, secret = add_client(oidc, public=True)
    assert secret is None and client["public"]
    rp = Relying(oidc, client, None)
    code, p = rp.code(signed_in(oidc))
    r = rp.exchange(code, p["verifier"], how="none")
    assert r.status_code == 200 and r.get_json()["id_token"]


def test_userinfo_gives_fresh_entitlements(oidc):
    with_plans(oidc)
    client, secret = add_client(oidc, product_id="notes")
    tokens = Relying(oidc, client, secret).sign_in(signed_in(oidc))
    auth = {"Authorization": "Bearer " + tokens["access_token"]}
    api = oidc.app.test_client()
    info = api.get("/oauth/userinfo", headers=auth).get_json()
    assert info["email"] == "ann@example.com" and info["entitlements"]["features"] == ["notes.basic"]
    uid = oidc.store.user_by_email("ann@example.com")["id"]
    oidc.svc.catalog.assign("pro", user_id=uid)
    assert "notes.share" in api.get("/oauth/userinfo", headers=auth).get_json()["entitlements"]["features"]
    ent = api.get("/api/entitlements", headers=auth).get_json()
    assert ent["tier"] == "pro" and ent["limits"]["notes.per_month"] == 100
    assert api.post("/oauth/userinfo", headers=auth).status_code == 200  # POST works too (no CSRF for bearer calls)
    r = api.get("/oauth/userinfo")
    assert r.status_code == 401
    r = api.get("/oauth/userinfo", headers={"Authorization": "Bearer nope"})
    assert r.status_code == 401 and "invalid_token" in r.headers["WWW-Authenticate"]
    with oidc.store.engine.begin() as c:  # the access token's ten minutes are over
        c.execute(update(oidc_tokens).values(access_expires_at=utcnow() - timedelta(seconds=1)))
    assert api.get("/oauth/userinfo", headers=auth).status_code == 401
    assert api.get("/api/entitlements", headers=auth).status_code == 401


def test_entitlements_api_needs_the_scope_and_a_product(oidc):
    with_plans(oidc)
    client, secret = add_client(oidc, product_id=None)
    rp = Relying(oidc, client, secret)
    browser = signed_in(oidc)
    api = oidc.app.test_client()
    t = rp.sign_in(browser, scope="openid email")
    r = api.get("/api/entitlements", headers={"Authorization": "Bearer " + t["access_token"]})
    assert r.status_code == 403 and r.get_json()["error"] == "insufficient_scope"
    t = rp.sign_in(browser)
    r = api.get("/api/entitlements", headers={"Authorization": "Bearer " + t["access_token"]})
    assert r.status_code == 404 and r.get_json()["error"] == "no_product"


def test_disabled_member_tokens_stop_working(oidc):
    client, secret = add_client(oidc)
    tokens = Relying(oidc, client, secret).sign_in(signed_in(oidc))
    uid = oidc.store.user_by_email("ann@example.com")["id"]
    oidc.store.user_update(uid, status="disabled")
    r = oidc.app.test_client().get("/oauth/userinfo", headers={"Authorization": "Bearer " + tokens["access_token"]})
    assert r.status_code == 401


def test_refresh_tokens_rotate_and_a_reused_one_ends_the_line(oidc):
    client, secret = add_client(oidc)
    rp = Relying(oidc, client, secret)
    first = rp.sign_in(signed_in(oidc), scope="openid offline_access")
    assert first["refresh_token"]
    row = oidc.svc.oidc.ostore.token_by_refresh(digest(first["refresh_token"]))
    assert row["refresh_hash"] != first["refresh_token"]  # only the hash is kept
    second = rp.token({"grant_type": "refresh_token", "refresh_token": first["refresh_token"]}).get_json()
    assert second["refresh_token"] and second["refresh_token"] != first["refresh_token"]
    api = oidc.app.test_client()
    ok = {"Authorization": "Bearer " + second["access_token"]}
    assert api.get("/oauth/userinfo", headers=ok).status_code == 200
    assert api.get("/oauth/userinfo", headers={"Authorization": "Bearer " + first["access_token"]}).status_code == 401
    with oidc.store.engine.begin() as c:  # past the few seconds' grace window (two workers refreshing at once)
        c.execute(update(oidc_tokens).values(rotated_at=utcnow() - timedelta(minutes=1)))
    r = rp.token({"grant_type": "refresh_token", "refresh_token": first["refresh_token"]})  # used again: stolen?
    assert r.status_code == 400 and r.get_json()["error"] == "invalid_grant"
    assert "oidc_refresh_reused" in oidc.events()
    assert api.get("/oauth/userinfo", headers=ok).status_code == 401  # the whole line ends
    r = rp.token({"grant_type": "refresh_token", "refresh_token": second["refresh_token"]})
    assert r.status_code == 400


def test_refresh_token_is_bound_to_its_client(oidc):
    client, secret = add_client(oidc)
    other, other_secret = add_client(oidc, name="Other")
    t = Relying(oidc, client, secret).sign_in(signed_in(oidc), scope="openid offline_access")
    r = Relying(oidc, other, other_secret).token({"grant_type": "refresh_token", "refresh_token": t["refresh_token"]})
    assert r.status_code == 400
    r = Relying(oidc, client, secret).token({"grant_type": "refresh_token", "refresh_token": t["refresh_token"]})
    assert r.status_code == 200  # the other client's try did not use it up


def test_revocation(oidc):
    client, secret = add_client(oidc)
    rp = Relying(oidc, client, secret)
    t = rp.sign_in(signed_in(oidc), scope="openid offline_access")
    api = oidc.app.test_client()
    auth = {"Authorization": "Bearer " + t["access_token"]}
    assert rp.http.post("/oauth/revoke", data={"token": t["refresh_token"]}).status_code == 401  # needs the client
    import base64

    basic = {"Authorization": "Basic " + base64.b64encode(f"{client['id']}:{secret}".encode()).decode()}
    r = rp.http.post(
        "/oauth/revoke", data={"token": t["refresh_token"], "token_type_hint": "refresh_token"}, headers=basic
    )
    assert r.status_code == 200
    assert api.get("/oauth/userinfo", headers=auth).status_code == 401
    assert rp.token({"grant_type": "refresh_token", "refresh_token": t["refresh_token"]}).status_code == 400
    assert rp.http.post("/oauth/revoke", data={"token": "unknown"}, headers=basic).status_code == 200


def test_third_party_clients_ask_for_consent_once(oidc):
    with_plans(oidc)
    client, secret = add_client(oidc, first_party=False, product_id="notes", name="Partner App")
    rp = Relying(oidc, client, secret)
    browser = signed_in(oidc)
    path, params = rp.authorize_path()
    r = browser.get(path)
    page = r.get_data(as_text=True)
    assert r.status_code == 200 and "Partner App wants to use your Acme Accounts account" in page
    assert "Your email address" in page and "What your plans allow you to use in Acme Notes" in page
    assert "form-action 'self' https://rp.example.com" in r.headers["Content-Security-Policy"]
    r = browser.post(path, decision="deny")
    q = parse_qs(urlsplit(r.headers["Location"]).query)
    assert q["error"] == ["access_denied"] and q["state"] == [params["state"]]
    r = browser.post(path, decision="allow")
    assert "code=" in r.headers["Location"]
    assert "oidc_consent_given" in oidc.events()
    code, p = rp.code(browser)  # asked once: not again for the same scopes
    assert rp.exchange(code, p["verifier"]).status_code == 200
    assert browser.get(rp.authorize_path(prompt="consent")[0]).status_code == 200
    r = browser.get(rp.authorize_path(scope="openid email offline_access")[0])
    assert r.status_code == 200  # more than was agreed to: asked again
    r = browser.get(rp.authorize_path(scope="openid email offline_access", prompt="none")[0])
    assert "error=consent_required" in r.headers["Location"]


def test_not_signed_in_goes_through_the_sign_in_page(oidc):
    client, secret = add_client(oidc)
    rp = Relying(oidc, client, secret)
    oidc.user("ann@example.com")
    browser = oidc.client()
    path, params = rp.authorize_path()
    r = browser.get(path)
    assert r.status_code == 302 and "/login?next=" in r.headers["Location"]
    login = browser.get(r.headers["Location"])
    assert "form-action 'self' https://rp.example.com" in login.headers["Content-Security-Policy"]
    r = browser.post("/login", email="ann@example.com", password="correct horse battery", next=path)
    assert r.headers["Location"] == path
    r = browser.get(path)
    assert r.headers["Location"].startswith(CALLBACK + "?code=")
    r = oidc.client().get(rp.authorize_path(prompt="none")[0])
    assert "error=login_required" in r.headers["Location"]


def test_prompt_login_asks_for_a_fresh_sign_in(oidc):
    client, secret = add_client(oidc)
    rp = Relying(oidc, client, secret)
    browser = signed_in(oidc)
    assert "code=" in browser.get(rp.authorize_path(prompt="login")[0]).headers["Location"]  # just signed in: fresh
    with browser.c.session_transaction() as s:
        s["at"] -= 3600
    r = browser.get(rp.authorize_path(prompt="login")[0])
    assert "/login?next=" in r.headers["Location"]


def test_authorization_codes_live_at_most_a_minute(make):
    env = make(SAASBITS_OIDC_CODE_SECONDS=600)
    client, secret = add_client(env)
    rp = Relying(env, client, secret)
    code, p = rp.code(signed_in(env))
    with env.store.engine.connect() as c:
        row = c.execute(oidc_codes.select()).first()
    assert (row.expires_at - row.created_at).total_seconds() == 60
    assert row.code_hash == digest(code)
    with env.store.engine.begin() as c:
        c.execute(update(oidc_codes).values(expires_at=utcnow() - timedelta(seconds=1)))
    r = rp.exchange(code, p["verifier"])
    assert r.status_code == 400 and r.get_json()["error"] == "invalid_grant"
