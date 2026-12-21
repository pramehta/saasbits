"""HTTP for the client library: every call to the provider goes through a Transport, so tests can answer in-process.

A transport is any object with `request(method, url, data=None, headers=None) -> Response`. `UrllibTransport` (the
default) uses the standard library; `FlaskTransport` sends the calls to Flask apps' test clients, by host.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass
class Response:
    status: int
    body: bytes = b""
    headers: dict[str, str] = field(default_factory=dict)

    def json(self) -> Any:
        return json.loads(self.body.decode() or "null")


class Transport(Protocol):
    def request(
        self, method: str, url: str, data: dict[str, str] | None = None, headers: dict[str, str] | None = None
    ) -> Response: ...


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


class UrllibTransport:
    """The standard library's HTTP client; no redirects are followed (a token request must not be sent elsewhere)."""

    def __init__(self, timeout: float = 10.0) -> None:
        self.timeout = timeout
        self._opener = urllib.request.build_opener(_NoRedirect)

    def request(
        self, method: str, url: str, data: dict[str, str] | None = None, headers: dict[str, str] | None = None
    ) -> Response:
        if not url.startswith(("https://", "http://")):
            raise ValueError("only http(s) addresses")
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        hdrs = {"Accept": "application/json", **(headers or {})}
        if body is not None:
            hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")
        req = urllib.request.Request(url, data=body, method=method, headers=hdrs)  # noqa: S310 (checked above)
        try:
            with self._opener.open(req, timeout=self.timeout) as r:
                return Response(int(r.status), r.read(), dict(r.headers))
        except urllib.error.HTTPError as e:
            return Response(int(e.code), e.read(), dict(e.headers or {}))


class FlaskTransport:
    """Sends requests to Flask apps in this process: {"host[:port]": app}. For tests."""

    def __init__(self, apps: dict[str, Any]) -> None:
        self.clients = {host: app.test_client() for host, app in apps.items()}

    def request(
        self, method: str, url: str, data: dict[str, str] | None = None, headers: dict[str, str] | None = None
    ) -> Response:
        p = urllib.parse.urlsplit(url)
        client = self.clients[p.netloc]
        path = p.path + (f"?{p.query}" if p.query else "")
        r = client.open(path, method=method, data=data, headers=headers or {}, base_url=f"{p.scheme}://{p.netloc}")
        return Response(r.status_code, r.get_data(), dict(r.headers))
