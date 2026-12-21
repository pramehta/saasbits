"""saasbits-flask: regression tests for the security review (0.5.0). Finding numbers follow the review."""

import re
import time

import pytest
from flask import Flask

from saasbits_flask import MemorySessionStore, SaasbitsAuth, SaasbitsError, SQLiteSessionStore
from sbf_fake_provider import APP, ISSUER, Provider, rp_app, sign_in


@pytest.fixture
def provider():
    return Provider()


def only(store):
    """(key, record) of the one session in a store."""
    keys = list(store._data) if isinstance(store, MemorySessionStore) else [store.keys()[0]]
    assert len(keys) == 1
    return keys[0], store.get(keys[0])


def age(store, key, **fields):
    """Moves a record's times into the past: age(store, key, last_seen_at=3600) is "last seen an hour ago"."""
    rec = store.get(key)
    for f, seconds in fields.items():
        rec[f] = time.time() - seconds
    store.put(key, rec)


# ---------------------------------------------------------------------- 2. unconfirmed email addresses
def test_f2_an_unconfirmed_email_is_refused_by_default(provider):
    provider.extra_claims = {"email_verified": False}
    rp = rp_app(provider)
    _b, r, _q = sign_in(provider, rp)
    assert r.status_code == 403
    rp2 = rp_app(provider, require_verified_email=False)
    _b, r, _q = sign_in(provider, rp2)
    assert r.status_code == 302
    provider.extra_claims = {"email": None, "email_verified": None, "account_type": "child", "age_group": "under_13"}
    _b, r, _q = sign_in(provider, rp_app(provider))  # a child has no email: not refused
    assert r.status_code == 302


# ---------------------------------------------------------------------- 8. sessions expire and are checked again
def test_f8_idle_and_absolute_timeouts(provider):
    store = MemorySessionStore()
    rp = rp_app(provider, session_store=store)
    browser, _r, _q = sign_in(provider, rp)
    key, _rec = only(store)
    age(store, key, last_seen_at=13 * 3600)  # idle 13 hours (default limit 12)
    assert browser.get("/private", base_url=APP).status_code == 302 and len(store) == 0
    browser, _r, _q = sign_in(provider, rp)
    key, _rec = only(store)
    age(store, key, signed_in_at=15 * 86400, checked_at=0)  # signed in 15 days ago (default limit 14)
    assert browser.get("/private", base_url=APP).status_code == 302 and len(store) == 0


def test_f8_a_disabled_account_is_noticed_within_minutes(provider):
    store = MemorySessionStore()
    rp = rp_app(provider, session_store=store)
    browser, _r, _q = sign_in(provider, rp)
    key, _rec = only(store)
    assert browser.get("/private", base_url=APP).status_code == 200
    provider.access_ok.clear()  # saasbits switched the account off: its tokens stop working
    provider.refresh_ok.clear()
    assert browser.get("/private", base_url=APP).status_code == 200  # checked less than 10 minutes ago
    age(store, key, checked_at=11 * 60)
    assert browser.get("/private", base_url=APP).status_code == 302 and len(store) == 0


def test_f8_a_live_session_is_checked_and_carries_on(provider):
    store = MemorySessionStore()
    rp = rp_app(provider, session_store=store)
    browser, _r, _q = sign_in(provider, rp)
    key, _rec = only(store)
    provider.entitlements = {**provider.entitlements, "features": ["notes.basic", "notes.share"]}
    age(store, key, checked_at=11 * 60)
    assert browser.get("/share", base_url=APP).status_code == 200  # the check brought the new feature
    assert store.get(key)["checked_at"] > time.time() - 5
    provider.down = True  # the provider cannot be reached: the session carries on, checked again later
    age(store, key, checked_at=11 * 60)
    assert browser.get("/private", base_url=APP).status_code == 200


def test_f8_expired_records_are_purged(provider, tmp_path):
    store = SQLiteSessionStore(str(tmp_path / "s.db"))
    rp = rp_app(provider, session_store=store)
    old = {"sub": "u", "sid": "s", "signed_in_at": time.time() - 30 * 86400, "last_seen_at": time.time() - 20 * 86400}
    store.put("stale", old)
    browser, _r, _q = sign_in(provider, rp)
    auth = rp.extensions["saasbits_flask"]
    auth._purged_at = 0.0  # the hourly purge is due
    browser.get("/private", base_url=APP)
    assert store.get("stale") is None and len(store.keys()) == 1


# ---------------------------------------------------------------------- 9. concurrent refreshes
def test_f9_new_tokens_are_saved_before_userinfo_is_asked(provider):
    store = MemorySessionStore()
    rp = rp_app(provider, session_store=store)

    @rp.get("/refresh")
    def refresh():
        from saasbits_flask import refresh_entitlements

        try:
            refresh_entitlements()
        except SaasbitsError:
            return "error", 502
        return "ok"

    browser, _r, _q = sign_in(provider, rp)
    key, rec = only(store)
    age(store, key, access_expires_at=60)  # the access token ran out
    provider.userinfo_status = 500  # and userinfo fails right after the refresh
    assert browser.get("/refresh", base_url=APP).status_code == 502
    saved = store.get(key)
    assert saved["refresh_token"] != rec["refresh_token"] and saved["refresh_token"] in provider.refresh_ok


def test_f9_two_workers_refresh_once(provider, tmp_path):
    path = str(tmp_path / "s.db")
    rp1 = rp_app(provider, session_store=SQLiteSessionStore(path))
    rp2 = rp_app(provider, session_store=SQLiteSessionStore(path))  # another worker process, the same sessions
    browser, _r, _q = sign_in(provider, rp1)
    a1, a2 = rp1.extensions["saasbits_flask"], rp2.extensions["saasbits_flask"]
    key = a1.sessions.keys()[0]
    stale = a2.sessions.get(key)  # worker 2 read the record ...
    with rp1.test_request_context():
        assert a1._refresh(key, a1.sessions.get(key)) == "ok"  # ... worker 1 refreshes meanwhile
    with rp2.test_request_context():
        assert a2._refresh(key, stale) == "ok"  # worker 2 sees the newer tokens instead of refreshing again
    refreshes = [r for r in provider.token_requests if r["grant_type"] == "refresh_token"]
    assert len(refreshes) == 1
    assert stale["refresh_token"] == a1.sessions.get(key)["refresh_token"] in provider.refresh_ok


def test_f9_compare_and_swap_in_the_stores(tmp_path):
    for store in (MemorySessionStore(), SQLiteSessionStore(str(tmp_path / "c.db"))):
        store.put("k", {"sub": "u", "v": 1})
        assert store.replace("k", {"sub": "u", "v": 2}, expected=1) is True
        assert store.replace("k", {"sub": "u", "v": 3}, expected=1) is False
        assert store.get("k")["v"] == 2


# ---------------------------------------------------------------------- 12. logout and the redirect URI
def test_f12_logout_needs_a_post_with_the_csrf_token(provider):
    store = MemorySessionStore()
    rp = rp_app(provider, session_store=store)
    browser, _r, _q = sign_in(provider, rp)
    page = browser.get("/auth/logout", base_url=APP)
    assert page.status_code == 200 and len(store) == 1  # a link or an image cannot sign the member out
    assert browser.post("/auth/logout", base_url=APP).status_code == 400 and len(store) == 1
    token = re.search(r'name="saasbits_csrf" value="([^"]+)"', page.get_data(as_text=True)).group(1)
    r = browser.post("/auth/logout", data={"saasbits_csrf": token}, base_url=APP)
    assert r.status_code == 302 and r.headers["Location"].startswith(ISSUER + "/logout?") and len(store) == 0


def test_f12_the_redirect_uri_comes_only_from_the_external_url(provider):
    app = Flask("prod")
    app.config.update(SECRET_KEY="x", SAASBITS_ISSUER=ISSUER, SAASBITS_CLIENT_ID="notes")
    with pytest.raises(RuntimeError, match="SAASBITS_EXTERNAL_URL"):
        SaasbitsAuth(app)
    rp = rp_app(provider)
    r = rp.test_client().get("/auth/login", base_url="https://evil.example.com")
    assert "redirect_uri=https%3A%2F%2Fapp.example.com%2Fauth%2Fcallback" in r.headers["Location"]
