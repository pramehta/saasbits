"""The provider's security rules: PKCE for everyone, exact redirect URIs, single-use short-lived codes, state and
nonce, wrong-client exchanges, foreign or expired tokens, and no open redirect on logout."""

import time
from urllib.parse import parse_qs, urlencode, urlsplit

from joserfc import jwt
from joserfc.jwk import RSAKey

from conftest import CALLBACK, RP, Relying, add_client, verify
from saasbits.security import digest


def setup(env, **form):
    client, secret = add_client(env, **form)
    env.user("ann@example.com", name="Ann")
    return Relying(env, client, secret), env.login("ann@example.com")


def error_of(r):
    assert r.status_code == 302, r.status_code
    return parse_qs(urlsplit(r.headers["Location"]).query)


def test_pkce_is_required_for_every_client(oidc):
    rp, browser = setup(oidc)  # a confidential client too
    q = error_of(browser.get(rp.authorize_path(code_challenge=None, code_challenge_method=None)[0]))
    assert q["error"] == ["invalid_request"] and q["state"]
    q = error_of(browser.get(rp.authorize_path(code_challenge_method="plain")[0]))
    assert q["error"] == ["invalid_request"]
    q = error_of(browser.get(rp.authorize_path(code_challenge_method=None)[0]))
    assert q["error"] == ["invalid_request"]
    code, p = rp.code(browser)
    r = rp.exchange(code, p["verifier"], code_verifier="")
    assert r.status_code == 400 and r.get_json()["error"] == "invalid_request"
    code, p = rp.code(browser)
    r = rp.exchange(code, "x" * 50)
    assert r.status_code == 400 and r.get_json()["error"] == "invalid_grant"


def test_redirect_uri_must_match_exactly(oidc):
    rp, browser = setup(oidc)
    for uri in (CALLBACK + "/", CALLBACK + "?x=1", CALLBACK.upper(), "https://evil.example.com/cb", RP + "/cb#x"):
        r = browser.get(rp.authorize_path(redirect_uri=uri)[0])
        assert r.status_code == 400 and "Location" not in r.headers  # never sent anywhere: an error page here
        assert "cannot be completed" in r.get_data(as_text=True)
    r = browser.get(rp.authorize_path(redirect_uri=None)[0])
    assert r.status_code == 400 and "Location" not in r.headers
    code, p = rp.code(browser)
    r = rp.token(
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": CALLBACK + "/",
            "code_verifier": p["verifier"],
        }
    )
    assert r.status_code == 400 and r.get_json()["error"] == "invalid_grant"


def test_unknown_client_and_bad_requests_get_an_error_page(oidc):
    rp, browser = setup(oidc)
    r = browser.get(rp.authorize_path(client_id="nobody")[0])
    assert r.status_code == 400 and "Location" not in r.headers
    q = error_of(browser.get(rp.authorize_path(response_type="token")[0]))
    assert q["error"] == ["unsupported_response_type"]
    q = error_of(browser.get(rp.authorize_path(scope="email profile")[0]))
    assert q["error"] == ["invalid_scope"]


def test_codes_work_once_and_a_second_use_revokes_the_tokens(oidc):
    rp, browser = setup(oidc)
    code, p = rp.code(browser)
    first = rp.exchange(code, p["verifier"])
    assert first.status_code == 200
    again = rp.exchange(code, p["verifier"])
    assert again.status_code == 400 and again.get_json()["error"] == "invalid_grant"
    assert "oidc_code_reused" in oidc.events()
    auth = {"Authorization": "Bearer " + first.get_json()["access_token"]}
    assert oidc.app.test_client().get("/oauth/userinfo", headers=auth).status_code == 401


def test_a_code_for_one_client_cannot_be_used_by_another(oidc):
    rp, browser = setup(oidc)
    other, other_secret = add_client(oidc, name="Other", redirect_uris=[CALLBACK])
    thief = Relying(oidc, other, other_secret)
    code, p = rp.code(browser)
    r = thief.exchange(code, p["verifier"])
    assert r.status_code == 400 and r.get_json()["error"] == "invalid_grant"
    assert rp.exchange(code, p["verifier"]).status_code == 200  # the thief's try did not use it up


def test_state_comes_back_and_the_nonce_is_in_the_id_token(oidc):
    rp, browser = setup(oidc)
    code, p = rp.code(browser, state="my-state-123", nonce="my-nonce-456")
    claims = verify(oidc, rp.exchange(code, p["verifier"]).get_json()["id_token"])
    assert claims["nonce"] == "my-nonce-456"
    r = browser.get(rp.authorize_path(nonce="my-nonce-456")[0])  # a nonce used before is refused (replay)
    assert error_of(r)["error"] == ["invalid_request"]


def test_a_code_given_before_sign_out_everywhere_is_refused(oidc):
    rp, browser = setup(oidc)
    code, p = rp.code(browser)
    oidc.store.end_sessions(oidc.store.user_by_email("ann@example.com")["id"])
    assert rp.exchange(code, p["verifier"]).status_code == 400


def test_tokens_from_the_token_endpoint_are_not_cached(oidc):
    rp, browser = setup(oidc)
    code, p = rp.code(browser)
    r = rp.exchange(code, p["verifier"])
    assert r.headers["Cache-Control"] == "no-store"


def _hint(env, rp, browser):
    code, p = rp.code(browser)
    return rp.exchange(code, p["verifier"]).get_json()["id_token"]


def test_logout_redirects_only_to_registered_uris_with_a_valid_hint(oidc):
    rp, browser = setup(oidc)
    hint = _hint(oidc, rp, browser)
    for target in ("https://evil.example.com/", RP + "/bye/", "//evil.example.com"):
        q = urlencode({"id_token_hint": hint, "post_logout_redirect_uri": target})
        r = browser.get("/oauth/logout?" + q)
        assert r.status_code == 200 and "Location" not in r.headers  # signed out, but not sent there
        assert "You are signed out" in r.get_data(as_text=True)
        browser = oidc.login("ann@example.com")
        hint = _hint(oidc, rp, browser)
    q = urlencode({"post_logout_redirect_uri": RP + "/bye", "client_id": rp.client["id"]})
    r = browser.get("/oauth/logout?" + q)  # no hint: the member is asked, and is not sent away afterwards
    assert r.status_code == 200 and "Do you want to sign out" in r.get_data(as_text=True)
    r = browser.post("/oauth/logout/confirm", decision="yes")
    assert r.status_code == 200 and "Location" not in r.headers


def test_logout_refuses_foreign_signed_and_altered_hints(oidc):
    rp, browser = setup(oidc)
    hint = _hint(oidc, rp, browser)
    foreign = RSAKey.generate_key(2048, parameters={"kid": verify(oidc, hint)["_header"]["kid"]}, private=True)
    claims = {k: v for k, v in verify(oidc, hint).items() if k != "_header"}
    forged = jwt.encode({"alg": "RS256", "kid": foreign.kid}, claims, foreign)
    q = urlencode({"id_token_hint": forged, "post_logout_redirect_uri": RP + "/bye"})
    r = browser.get("/oauth/logout?" + q)
    assert r.status_code == 400 and "Location" not in r.headers
    head, body, sig = hint.split(".")
    q = urlencode({"id_token_hint": f"{head}.{body}x.{sig}", "post_logout_redirect_uri": RP + "/bye"})
    assert browser.get("/oauth/logout?" + q).status_code == 400
    assert browser.get("/account").status_code == 200  # still signed in


def test_foreign_signed_and_expired_tokens_fail_verification(oidc):
    """What a relying party checks (the client library does the same, see clients/flask/tests)."""
    import pytest
    from joserfc.errors import BadSignatureError, ExpiredTokenError

    rp, browser = setup(oidc)
    hint = _hint(oidc, rp, browser)
    claims = {k: v for k, v in verify(oidc, hint).items() if k != "_header"}
    kid = verify(oidc, hint)["_header"]["kid"]
    foreign = RSAKey.generate_key(2048, parameters={"kid": kid}, private=True)
    with pytest.raises(BadSignatureError):
        verify(oidc, jwt.encode({"alg": "RS256", "kid": kid}, claims, foreign))
    key = oidc.svc.oidc.keys.signing_key()
    old = jwt.encode({"alg": "RS256", "kid": key.kid}, {**claims, "exp": int(time.time()) - 600}, key)
    with pytest.raises(ExpiredTokenError):
        jwt.JWTClaimsRegistry().validate(verify(oidc, old))


def test_access_tokens_are_stored_hashed(oidc):
    rp, browser = setup(oidc)
    code, p = rp.code(browser)
    access = rp.exchange(code, p["verifier"]).get_json()["access_token"]
    row = oidc.svc.oidc.ostore.token_by_access(digest(access))
    assert row and access not in str(row)
