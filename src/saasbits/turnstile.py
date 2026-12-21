"""Cloudflare Turnstile, saasbits' built-in bot check for sign-up and "forgot password".

    SAASBITS_TURNSTILE_SITE_KEY=0x4AAAA...    the widget's site key (public)
    SAASBITS_TURNSTILE_SECRET=0x4AAAA...      its secret, for the server-side check (keep it out of the repository)

Both set: the widget is on those pages, and the page CSP allows Cloudflare's script and frame. Either missing: no
bot check (the pages work as before). The check fails closed: a missing token, a refusal, or Cloudflare not
answering all refuse the form, so a bot cannot get through by making the check error. It implements the same
two-method interface as any SAASBITS_CAPTCHA object (`html()`, `verify(form, ip)`).
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from typing import Any

from markupsafe import Markup, escape

ORIGIN = "https://challenges.cloudflare.com"
SCRIPT = ORIGIN + "/turnstile/v0/api.js"
VERIFY = ORIGIN + "/turnstile/v0/siteverify"
CSP = {"script-src": [ORIGIN], "frame-src": [ORIGIN]}

# (form fields) -> Cloudflare's decoded answer; raises on a network failure
Transport = Callable[[dict[str, str]], dict[str, Any]]


def _post(fields: dict[str, str]) -> dict[str, Any]:
    data = urllib.parse.urlencode(fields).encode()
    req = urllib.request.Request(VERIFY, data=data, method="POST")  # noqa: S310 (always Cloudflare's https API)
    with urllib.request.urlopen(req, timeout=10) as r:  # noqa: S310
        return json.loads(r.read())


class Turnstile:
    def __init__(self, site_key: str, secret: str, transport: Transport | None = None) -> None:
        self.site_key, self.secret = site_key, secret
        self.post = transport or _post

    def html(self) -> Markup:
        return Markup(  # noqa: S704 (the only value in it is escaped)
            f'<div class="cf-turnstile" data-sitekey="{escape(self.site_key)}"></div>'
            f'<script src="{SCRIPT}" async defer></script>'
        )

    def verify(self, form: Mapping[str, Any], ip: str | None) -> bool:
        token = form.get("cf-turnstile-response") or ""
        if not token:
            return False
        fields = {"secret": self.secret, "response": token}
        if ip:
            fields["remoteip"] = ip
        try:
            return bool(self.post(fields).get("success"))
        except (urllib.error.URLError, TimeoutError, ValueError, OSError):
            return False  # fail closed
