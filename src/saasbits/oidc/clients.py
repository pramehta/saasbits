"""Registering clients (relying parties): the rules shared by the admin console and `saasbits clients`.

client id     lower-case letters, digits, `.`, `-`, `_` (3 to 64), or made up when not given.
secret        32 random bytes, shown once; only its SHA-256 is kept. A public client has none and uses PKCE alone.
URIs          absolute, compared exactly (no wildcards, no fragment, no user:password). https, or http only on the
              local machine (localhost, 127.0.0.1, [::1]) or a host named in SAASBITS_DEV_HTTP_HOSTS (a local network
              name, development only). The back-channel logout URI may not be a
              private, loopback or link-local address or a local name, unless SAASBITS_ALLOW_PRIVATE_BACKCHANNEL.
start URI     initiate_login_uri (OpenID Connect's name), optional: the client's own sign-in page. saasbits sends
              people there when it cannot continue a sign-in the client started (an email confirmed in another
              browser). Without one: the first post-logout URI, else the first redirect URI's origin + "/".
product       the manifest whose entitlements the client receives (scope `entitlements`); optional.
first party   skips the consent screen. A third-party client shows it, listing what it will get.
Every change is written to the audit log (client_added, client_changed, client_secret_rotated, client_removed).
"""

from __future__ import annotations

import re
import secrets
from typing import Any
from urllib.parse import urlsplit

from .. import security
from ..catalog import Catalog
from ..store import Store
from .backchannel import host_allowed
from .store import OidcStore

CLIENT_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{2,63}$")
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
MAX_URIS = 20


class ClientError(ValueError):
    """Why a client was refused; .key names the wording (oidc.err_<key>)."""

    def __init__(self, key: str, **places: Any) -> None:
        super().__init__(key)
        self.key, self.places = key, places


def check_uri(uri: str, field: str, http_hosts: frozenset[str] = frozenset()) -> str:
    """The URI when it may be registered, else ClientError("uri", field=..., uri=...)."""
    uri = (uri or "").strip()
    try:
        p = urlsplit(uri)
        host = p.hostname or ""
        port_ok = p.port is None or p.port > 0
    except ValueError:
        raise ClientError("uri", field=field, uri=uri[:200]) from None
    secure = p.scheme == "https" or (p.scheme == "http" and (host in LOCAL_HOSTS or host in http_hosts))
    if (
        not secure
        or not host
        or not port_ok
        or p.fragment
        or "#" in uri
        or p.username is not None
        or p.password is not None
        or "*" in uri
        or len(uri) > 500
        or any(ord(ch) < 33 for ch in uri)
    ):
        raise ClientError("uri", field=field, uri=uri[:200])
    return uri


def uri_list(value: Any, field: str, http_hosts: frozenset[str] = frozenset()) -> list[str]:
    """URIs from a list, or from text with one per line (or separated by spaces or commas)."""
    items = value if isinstance(value, list | tuple) else re.split(r"[\s,]+", value or "")
    out: list[str] = []
    for u in items:
        if u and u.strip() and u.strip() not in out:
            out.append(check_uri(u, field, http_hosts))
    if len(out) > MAX_URIS:
        raise ClientError("too_many_uris", field=field, n=MAX_URIS)
    return out


def origin(uri: str | None) -> str | None:
    """scheme://host[:port] of an absolute http(s) URI, lower case; None for anything else."""
    try:
        p = urlsplit(uri or "")
        if p.scheme not in ("http", "https") or not p.hostname or p.username is not None or p.password is not None:
            return None
        port = f":{p.port}" if p.port else ""
    except ValueError:
        return None
    host = f"[{p.hostname}]" if ":" in p.hostname else p.hostname
    return f"{p.scheme}://{host.lower()}{port}"


def start_uri(client: dict[str, Any]) -> str | None:
    """Where a sign-in to this client starts: its initiate_login_uri, else its first post-logout URI, else the
    origin of its first redirect URI + "/"."""
    if client.get("initiate_login_uri"):
        return str(client["initiate_login_uri"])
    if client.get("post_logout_redirect_uris"):
        return str(client["post_logout_redirect_uris"][0])
    first = origin((client.get("redirect_uris") or [None])[0])
    return first + "/" if first else None


def registered_origins(client: dict[str, Any]) -> set[str]:
    """The origins of every URI the client registered for browsers (redirect, post-logout, initiate login)."""
    uris = [*(client.get("redirect_uris") or []), *(client.get("post_logout_redirect_uris") or [])]
    uris.append(client.get("initiate_login_uri") or "")
    return {o for o in (origin(u) for u in uris) if o}


def new_secret() -> tuple[str, str]:
    raw = secrets.token_urlsafe(32)
    return raw, security.digest(raw)


class Clients:
    def __init__(
        self,
        ostore: OidcStore,
        store: Store,
        catalog: Catalog,
        allow_private_backchannel: bool = False,
        dev_http_hosts: frozenset[str] = frozenset(),
    ) -> None:
        self.ostore, self.store, self.catalog = ostore, store, catalog
        self.allow_private_backchannel = allow_private_backchannel
        self.http_hosts = frozenset(h.lower() for h in dev_http_hosts)

    def _backchannel(self, uri: str) -> str | None:
        """A back-channel logout URI: like any other, and (unless SAASBITS_ALLOW_PRIVATE_BACKCHANNEL) never a
        private, loopback or link-local address or a local name, because saasbits itself calls it."""
        if not uri:
            return None
        uri = check_uri(uri, "backchannel_logout_uri", self.http_hosts)
        if not self.allow_private_backchannel and not host_allowed(urlsplit(uri).hostname or ""):
            raise ClientError("private_uri", uri=uri[:200])
        return uri

    def _fields(self, form: dict[str, Any]) -> dict[str, Any]:
        name = (form.get("name") or "").strip()[:120]
        if not name:
            raise ClientError("name")
        redirect = uri_list(form.get("redirect_uris"), "redirect_uris", self.http_hosts)
        if not redirect:
            raise ClientError("redirect_needed")
        product = (form.get("product_id") or "").strip() or None
        if product and not self.catalog.product(product):
            raise ClientError("product", product=product)
        back = (form.get("backchannel_logout_uri") or "").strip()
        start = (form.get("initiate_login_uri") or "").strip()
        return {
            "name": name,
            "redirect_uris": redirect,
            "post_logout_redirect_uris": uri_list(
                form.get("post_logout_redirect_uris"), "post_logout_redirect_uris", self.http_hosts
            ),
            "backchannel_logout_uri": self._backchannel(back),
            "initiate_login_uri": check_uri(start, "initiate_login_uri", self.http_hosts) if start else None,
            "product_id": product,
            "first_party": bool(form.get("first_party")),
        }

    def return_client(self, url: str | None) -> dict[str, Any] | None:
        """The first-party client a "back to the app" address belongs to: an absolute http(s) URI (no user:password,
        no fragment, at most 500 characters) whose origin is exactly the origin of one of that client's registered
        redirect, post-logout or initiate-login URIs. None for anything else."""
        url = (url or "").strip()
        if not url or len(url) > 500 or "#" in url or any(ord(ch) < 33 for ch in url):
            return None
        want = origin(url)
        if not want:
            return None
        return next((c for c in self.ostore.clients() if c["first_party"] and want in registered_origins(c)), None)

    def add(
        self, form: dict[str, Any], actor_id: str | None = None, ip: str | None = None
    ) -> tuple[dict[str, Any], str | None]:
        """(the client, its secret to show once; None for a public client)."""
        fields = self._fields(form)
        cid = (form.get("client_id") or "").strip()
        if cid and not CLIENT_ID.match(cid):
            raise ClientError("client_id")
        raw, digest = new_secret() if not form.get("public") else (None, None)
        for _try in range(3):
            the_id = cid or "cl_" + secrets.token_hex(8)
            if self.ostore.client_add(the_id, digest, actor_id, **fields):
                break
            if cid:
                raise ClientError("client_taken", client_id=cid)
        self.store.audit("client_added", actor_id=actor_id, detail=f"{the_id} {fields['name']}"[:500], ip=ip)
        return self.ostore.client(the_id), raw  # type: ignore[return-value]

    def change(self, client_id: str, form: dict[str, Any], actor_id: str | None = None, ip: str | None = None) -> None:
        if not self.ostore.client(client_id):
            raise ClientError("no_client", client_id=client_id)
        self.ostore.client_update(client_id, **self._fields(form))
        self.store.audit("client_changed", actor_id=actor_id, detail=client_id, ip=ip)

    def rotate_secret(self, client_id: str, actor_id: str | None = None, ip: str | None = None) -> str:
        """A new secret (the old one stops working at once); a public client becomes confidential."""
        if not self.ostore.client(client_id):
            raise ClientError("no_client", client_id=client_id)
        raw, digest = new_secret()
        self.ostore.client_secret_set(client_id, digest)
        self.store.audit("client_secret_rotated", actor_id=actor_id, detail=client_id, ip=ip)
        return raw

    def remove(self, client_id: str, actor_id: str | None = None, ip: str | None = None) -> None:
        """Removes the client with its codes, tokens, consents and session records."""
        if not self.ostore.client_drop(client_id):
            raise ClientError("no_client", client_id=client_id)
        self.store.audit("client_removed", actor_id=actor_id, detail=client_id, ip=ip)
