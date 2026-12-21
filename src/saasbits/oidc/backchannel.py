"""OpenID Connect Back-Channel Logout 1.0: telling clients that a provider session ended.

When a member signs out, signs out everywhere, changes or resets their password, is switched off or deleted, or
their session epoch is raised for any other reason, every client their sessions signed in to (oidc_sessions) gets a
logout token: a signed JWT (typ logout+jwt) with iss, aud (the client id), iat, exp, jti, sub, sid and
events = {"http://schemas.openid.net/event/backchannel-logout": {}}, POSTed as `logout_token` to the client's
backchannel_logout_uri.

Delivery never happens inside the member's request: each notice is written to a durable outbox (outbox.py) and a
worker sends it, retrying with backoff. The tokens of the ended sessions are revoked at once, whatever the client
answers.

A sender is any callable (url, logout_token) -> HTTP status code (or raises). `HttpSender` is the default; tests pass
their own as SAASBITS_BACKCHANNEL_SENDER. HttpSender refuses addresses that resolve to private, loopback, link-local
or other non-public ranges (a back-channel URI must not reach the provider's own network) unless
SAASBITS_ALLOW_PRIVATE_BACKCHANNEL is set (development), connects to the address it checked (no second lookup), and
never follows a redirect.
"""

from __future__ import annotations

import http.client
import ipaddress
import logging
import socket
import ssl
import urllib.parse
from collections.abc import Callable

log = logging.getLogger(__name__)
EVENT = "http://schemas.openid.net/event/backchannel-logout"
Sender = Callable[[str, str], int]
LOCAL_NAMES = ("localhost", ".localhost", ".local", ".internal", ".home.arpa")


class BlockedAddress(ValueError):
    """A back-channel URI that points at a private, loopback, link-local or otherwise non-public address."""


def public_ip(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


def host_allowed(host: str) -> bool:
    """A literal address or name that may be registered as a back-channel URI's host (no lookup here: names are
    checked again, resolved, at every delivery)."""
    host = (host or "").strip("[]").lower().rstrip(".")
    if not host or host == "localhost" or host.endswith(LOCAL_NAMES):
        return False
    try:
        return public_ip(host)
    except ValueError:
        return "." in host  # a name; a bare single label resolves inside the local network


class _PinnedHTTP(http.client.HTTPConnection):
    def __init__(self, host: str, port: int | None, ip: str, timeout: float) -> None:
        super().__init__(host, port, timeout=timeout)
        self._ip = ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._ip, self.port), self.timeout)


class _PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int | None, ip: str, timeout: float) -> None:
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self._ip = ip

    def connect(self) -> None:
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)  # type: ignore[attr-defined]


class HttpSender:
    def __init__(self, timeout: float = 3.0, allow_private: bool = False) -> None:
        self.timeout, self.allow_private = timeout, allow_private

    def resolve(self, host: str, port: int) -> str:
        """The address to connect to; BlockedAddress when any address the name has is not public."""
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        addresses = [str(i[4][0]) for i in infos]
        if not addresses:
            raise OSError(f"cannot resolve {host}")
        if not self.allow_private and not all(public_ip(a) for a in addresses):
            raise BlockedAddress(f"{host} resolves to a non-public address")
        return addresses[0]

    def __call__(self, url: str, logout_token: str) -> int:
        p = urllib.parse.urlsplit(url)
        if p.scheme not in ("https", "http") or not p.hostname:
            raise BlockedAddress(f"not an http(s) address: {url[:100]}")
        port = p.port or (443 if p.scheme == "https" else 80)
        ip = self.resolve(p.hostname, port)
        cls = _PinnedHTTPS if p.scheme == "https" else _PinnedHTTP
        conn = cls(p.hostname, port, ip, self.timeout)
        body = urllib.parse.urlencode({"logout_token": logout_token})
        path = (p.path or "/") + (f"?{p.query}" if p.query else "")
        try:
            conn.request("POST", path, body, {"Content-Type": "application/x-www-form-urlencoded"})
            return int(conn.getresponse().status)  # a redirect (3xx) is an answer, never followed
        finally:
            conn.close()
