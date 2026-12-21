"""SAASBITS_DEV_HTTP_HOSTS: plain http only for named local-network hosts, never alongside an https deployment."""

import pytest

from saasbits.oidc.clients import ClientError, check_uri


def test_http_refused_for_a_network_name_by_default():
    with pytest.raises(ClientError):
        check_uri("http://devbox.local/auth/callback", "redirect_uris")


def test_http_allowed_for_a_named_dev_host_only():
    hosts = frozenset({"devbox.local"})
    assert check_uri("http://devbox.local:8000/auth/callback", "redirect_uris", hosts)
    with pytest.raises(ClientError):
        check_uri("http://other.local/auth/callback", "redirect_uris", hosts)


def test_clients_registry_uses_the_setting(make):
    env = make(SAASBITS_DEV_HTTP_HOSTS="devbox.local", SAASBITS_ALLOW_PRIVATE_BACKCHANNEL=True)
    clients = env.app.extensions["saasbits"].oidc.clients
    client, _secret = clients.add(
        {"name": "Dev app", "redirect_uris": "http://devbox.local/auth/callback", "first_party": True}
    )
    assert client["redirect_uris"] == ["http://devbox.local/auth/callback"] or "devbox.local" in str(
        client["redirect_uris"]
    )


def test_refused_with_an_https_base_url(make):
    with pytest.raises(RuntimeError):
        make(SAASBITS_DEV_HTTP_HOSTS="devbox.local", SAASBITS_BASE_URL="https://accounts.example.com")


def test_authorize_and_token_work_on_a_dev_host(make, monkeypatch):
    """The OAuth endpoints answer on an http dev host (not only client registration)."""
    monkeypatch.delenv("AUTHLIB_INSECURE_TRANSPORT", raising=False)
    env = make(
        SAASBITS_DEV_HTTP_HOSTS="devbox.local",
        SAASBITS_BASE_URL="http://devbox.local:5400",
        SAASBITS_ALLOW_PRIVATE_BACKCHANNEL=True,
        SAASBITS_TRUSTED_HOSTS="devbox.local",
    )
    c = env.app.test_client()
    r = c.post(
        "/oauth/token", data={"grant_type": "authorization_code", "code": "x"}, base_url="http://devbox.local:5400"
    )
    assert r.status_code in (400, 401)
    assert "insecure_transport" not in r.get_data(as_text=True)
    r = c.get("/oauth/authorize?client_id=nope&response_type=code", base_url="http://devbox.local:5400")
    assert "insecure_transport" not in r.get_data(as_text=True)
