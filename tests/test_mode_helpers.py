"""Helpers that behave the same in both modes, so a product never branches on SAASBITS_MODE: claims_version() (spot
changed claims), sign_out() and logout_response(next)."""

from __future__ import annotations

from typing import Any

import pytest
from flask import jsonify
from flask import request as flask_request

from conftest import PW
from saasbits.claims import claims_version as server_side_version
from saasbits_flask import claims_version, current_user, logout_response, sign_out
from saasbits_flask.auth import claims_fingerprint
from test_example_modes import APP_URL, PROVIDER, Browser, library_site, server_site


@pytest.fixture(params=["server", "library"], name="site")
def site_(request: Any, make: Any, database_url: str) -> tuple[str, Any, Any, dict[str, Any]]:
    if request.param == "server":
        env, example, hosts = server_site(make)
    else:
        env, example, hosts = library_site(database_url)
        request.addfinalizer(env.store.engine.dispose)

    @example.get("/t/version")
    def version() -> Any:
        return jsonify(version=claims_version(), user=current_user())

    @example.post("/t/out")
    def out() -> Any:  # a product's own sign-out button (a real one checks its CSRF token)
        return logout_response(flask_request.args.get("next"))

    @example.post("/t/local-out")
    def local_out() -> Any:
        sign_out()
        return "signed out here"

    @example.get("/t/after")
    def after() -> Any:
        return jsonify(user=current_user())

    mode = request.param
    return (mode, env, example, hosts)


def signed_in(env: Any, hosts: dict[str, Any], email: str) -> Browser:
    b = Browser(hosts)
    b.open(APP_URL + "/auth/login?next=/t/version")
    b.submit(email=email, password=PW)
    assert b.url == APP_URL + "/t/version", b.url
    return b


def version_of(b: Browser) -> str | None:
    return b.open(APP_URL + "/t/version").get_json()["version"]


def test_claims_version_changes_only_when_the_claims_do(site):
    mode, env, example, hosts = site
    ann = env.user("ann@example.com", name="Ann")
    b = Browser(hosts)
    assert version_of(b) is None
    b = signed_in(env, hosts, "ann@example.com")
    v1 = version_of(b)
    assert v1 and version_of(b) == v1 == version_of(b)  # stable across requests (unlike checked_at)
    env.svc.catalog.assign("pro", user_id=ann)
    v2 = version_of(b)
    assert v2 and v2 != v1 and version_of(b) == v2
    env.store.user_update(ann, name="Ann B")
    if mode == "server":
        example.extensions["saasbits_flask"].mark_stale(ann)
    assert version_of(b) not in (v1, v2)


def test_sign_out_and_logout_response_in_both_modes(site):
    mode, env, _example, hosts = site
    env.user("ann@example.com")
    b = signed_in(env, hosts, "ann@example.com")
    r = b.open(APP_URL + "/t/out?next=/t/after", "POST")
    assert b.url == APP_URL + "/t/after" and r.get_json()["user"] is None
    if mode == "server":  # the accounts server's own session ended too
        b.open(PROVIDER + "/account")
        assert b.url.startswith(PROVIDER + "/login"), b.url
    b = signed_in(env, hosts, "ann@example.com")
    b.open(APP_URL + "/t/out", "POST")  # no next: SAASBITS_AFTER_LOGOUT_PATH
    assert b.url == APP_URL + "/"
    b = signed_in(env, hosts, "ann@example.com")
    b.open(APP_URL + "/t/out?next=https://evil.example/", "POST")  # never another site
    assert b.url == APP_URL + "/"
    b = signed_in(env, hosts, "ann@example.com")
    assert b.open(APP_URL + "/t/local-out", "POST").get_data(as_text=True) == "signed out here"
    assert b.open(APP_URL + "/t/after").get_json()["user"] is None


def test_both_modes_compute_the_same_fingerprint():
    rec = {"user": {"sub": "u1", "email": "a@example.com"}, "entitlements": {"features": ["x"]}, "family": None}
    assert server_side_version(rec) == claims_fingerprint(rec)
    assert server_side_version({**rec, "checked_at": 1.0, "sid": "s"}) == server_side_version(rec)
