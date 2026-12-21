"""The OpenID Connect provider of one saasbits app: keys, clients, the Authlib server, claims and back-channel logout.

The issuer is SAASBITS_OIDC_ISSUER, else SAASBITS_BASE_URL (required outside tests and debug mode); never the
request's Host header. Clients compare it exactly.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import time
from datetime import timedelta
from typing import Any

from flask import Flask
from joserfc import jwt

from .. import claims as claims_mod
from .. import roles, security
from ..catalog import Catalog
from ..db import utcnow
from ..store import Store
from . import keys as keys_mod
from .backchannel import EVENT, HttpSender
from .clients import Clients
from .keys import KeyRing
from .outbox import Outbox
from .server import SCOPES, build
from .store import OidcStore

log = logging.getLogger(__name__)
ORG_CLAIM_LIMIT = 50  # organizations listed in an ID token's entitlements; userinfo lists them all
LOGOUT_TOKEN_SECONDS = 120
ID_TOKEN_MAX_SECONDS = 3600  # SAASBITS_OIDC_ID_TOKEN_SECONDS is capped at an hour
# Added to a logout token's events when the account was deleted (SAASBITS_ACCOUNT_DELETED_EVENT): the product should
# delete what it keeps under that `sub`. Standard back-channel logout receivers ignore the extra member.
ACCOUNT_DELETED = "urn:saasbits:event:account-deleted"
# A notice shaped like a logout token whose events carry only this member, {"family_id": ...}: a parent's family changed
# (a child paused or resumed, added or removed, renamed, their login changed). It ends no session: a product that
# understands it reads the parent's entitlements and family again; standard receivers refuse it (no logout event).
FAMILY_CHANGED = "urn:saasbits:event:family-changed"
# The same kind of notice whose events carry only this member, {}: what the member `sub` may use changed (an
# organization joined or left, a new organization role or group, an organization's status or plan, their own plan,
# a product role, the super-admin flag). It ends no session: the product reads the member's entitlements again.
ENTITLEMENTS_CHANGED = "urn:saasbits:event:entitlements-changed"
NOTICE_EVENTS = {"entitlements": ENTITLEMENTS_CHANGED}  # backchannel_outbox.event -> the event's name

PATHS = {
    "authorization_endpoint": "/oauth/authorize",
    "token_endpoint": "/oauth/token",
    "userinfo_endpoint": "/oauth/userinfo",
    "jwks_uri": "/oauth/jwks.json",
    "end_session_endpoint": "/oauth/logout",
    "revocation_endpoint": "/oauth/revoke",
}


class Provider:
    def __init__(self, app: Flask, store: Store, catalog: Catalog) -> None:
        cfg = app.config
        self.cfg, self.store, self.catalog = cfg, store, catalog
        self.ostore = OidcStore(store.engine)
        self.kek = cfg["SAASBITS_KEY_ENCRYPTION_KEY"] or cfg["SECRET_KEY"]
        self.code_seconds = max(1, min(60, int(cfg["SAASBITS_OIDC_CODE_SECONDS"])))
        self.access_seconds = max(30, int(cfg["SAASBITS_OIDC_ACCESS_TOKEN_SECONDS"]))
        self.id_seconds = max(30, min(ID_TOKEN_MAX_SECONDS, int(cfg["SAASBITS_OIDC_ID_TOKEN_SECONDS"])))
        self.refresh_days = max(1, int(cfg["SAASBITS_OIDC_REFRESH_TOKEN_DAYS"]))
        self.grace_seconds = max(0, min(60, int(cfg["SAASBITS_OIDC_REFRESH_GRACE_SECONDS"])))
        self.require_verified = bool(cfg["SAASBITS_OIDC_REQUIRE_VERIFIED_EMAIL"])
        # a retired key stays published at least as long as the longest token it signed lives
        retire = max(int(cfg["SAASBITS_OIDC_KEY_RETIRE_DAYS"]) * 86400, self.id_seconds, LOGOUT_TOKEN_SECONDS)
        self.keys = KeyRing(store.engine, self.kek, retire_seconds=retire)
        allow_private = bool(cfg["SAASBITS_ALLOW_PRIVATE_BACKCHANNEL"])
        dev_http = frozenset(
            h.strip().lower() for h in (cfg.get("SAASBITS_DEV_HTTP_HOSTS") or "").split(",") if h.strip()
        )
        if dev_http and str(cfg.get("SAASBITS_BASE_URL") or "").startswith("https://"):
            raise RuntimeError("SAASBITS_DEV_HTTP_HOSTS is for development only: unset it where saasbits runs on https")
        if dev_http and str(cfg.get("SAASBITS_BASE_URL") or "").startswith("http://"):
            # Development on a local network name over plain http: the OAuth library refuses http outside localhost
            # unless told otherwise. Only reached when the whole deployment is http (https is refused above).
            os.environ.setdefault("AUTHLIB_INSECURE_TRANSPORT", "1")
        self.clients = Clients(
            self.ostore, store, catalog, allow_private_backchannel=allow_private, dev_http_hosts=dev_http
        )
        sender = cfg.get("SAASBITS_BACKCHANNEL_SENDER")
        self.sender = (
            sender
            if sender is not None
            else HttpSender(float(cfg["SAASBITS_BACKCHANNEL_TIMEOUT"]), allow_private=allow_private)
        )
        mode = (cfg["SAASBITS_BACKCHANNEL_DELIVERY"] or ("inline" if cfg.get("TESTING") else "thread")).lower()
        if mode not in ("thread", "queue", "inline"):
            raise RuntimeError("SAASBITS_BACKCHANNEL_DELIVERY must be thread, queue or inline")
        self.outbox = Outbox(
            store.engine,
            self._send_notice,
            lambda event, **kw: store.audit(event, **kw),
            attempts=int(cfg["SAASBITS_BACKCHANNEL_ATTEMPTS"]),
            mode=mode,
        )
        if mode == "thread":
            app.before_request(self.outbox._start)  # cheap: starts this process's worker once
        self.server, self.protector = build(self, app)
        store.on("sessions_ended", lambda uid: self.sign_out(uid, reason="sessions_ended"))
        store.on_entitlements(self.entitlements_changed)
        if cfg["SAASBITS_ACCOUNT_DELETED_EVENT"]:
            store.on("user_deleting", self.account_deleted)
        else:
            store.on("user_deleting", lambda uid: self.sign_out(uid, reason="account_deleted"))

    # ------------------------------------------------------------------ addresses
    def issuer(self) -> str:
        """SAASBITS_OIDC_ISSUER, else SAASBITS_BASE_URL: never built from a request."""
        return (self.cfg["SAASBITS_OIDC_ISSUER"] or self.cfg["SAASBITS_BASE_URL"]).rstrip("/")

    def metadata(self) -> dict[str, Any]:
        iss = self.issuer()
        return {
            "issuer": iss,
            **{name: iss + path for name, path in PATHS.items()},
            "scopes_supported": list(SCOPES),
            "response_types_supported": ["code"],
            "response_modes_supported": ["query"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
            "revocation_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
            "code_challenge_methods_supported": ["S256"],
            "claims_supported": [
                "sub",
                "iss",
                "aud",
                "exp",
                "iat",
                "auth_time",
                "nonce",
                "sid",
                "email",
                "email_verified",
                "name",
                "entitlements",
                "account_type",
                "age_group",
                "family",
            ],  # fmt: skip
            "prompt_values_supported": ["none", "login", "consent"],
            "backchannel_logout_supported": True,
            "backchannel_logout_session_supported": True,
            "frontchannel_logout_supported": False,
            "request_parameter_supported": False,
            "request_uri_parameter_supported": False,
            "claims_parameter_supported": False,
        }

    # ------------------------------------------------------------------ claims
    def staff(self, user: dict[str, Any]) -> bool:
        return roles.is_super_admin(user, self.cfg["SAASBITS_SUPER_ADMIN_EMAILS"])

    def entitlements(self, user: dict[str, Any], client: dict[str, Any] | None) -> dict[str, Any] | None:
        return claims_mod.entitlements(
            self.catalog, self.cfg["SAASBITS_SUPER_ADMIN_EMAILS"], user, (client or {}).get("product_id")
        )

    def claims(
        self,
        user: dict[str, Any],
        scope: str,
        client: dict[str, Any] | None,
        sid: str | None = None,
        for_id_token: bool = False,
    ) -> dict[str, Any]:
        """The member's claims for these scopes and the client's product (claims.member_claims: library mode gives
        a product the very same claims)."""
        return claims_mod.member_claims(
            self.store,
            self.catalog,
            self.cfg["SAASBITS_SUPER_ADMIN_EMAILS"],
            user,
            scope,
            (client or {}).get("product_id"),
            sid=sid,
            for_id_token=for_id_token,
            org_limit=ORG_CLAIM_LIMIT,
        )

    def child_may_use(self, user: dict[str, Any], client: dict[str, Any] | None) -> bool:
        """A child signs in to first-party clients, and to a third-party client only with a parent's approval
        for that child and that client. Adults: always."""
        if user.get("kind") != "child":
            return True
        if not client:
            return False
        return bool(client["first_party"]) or self.store.families.approved(user["id"], client["id"])

    # ------------------------------------------------------------------ logout
    def logout_token(
        self,
        client_id: str,
        sub: str,
        sid: str | None,
        deleted: bool = False,
        family_id: str | None = None,
        event: str | None = None,
    ) -> str:
        """A back-channel logout token; with `family_id`, a family-changed notice instead, with `event`
        ("entitlements") an entitlements-changed notice (same shape, their events carry only FAMILY_CHANGED or
        ENTITLEMENTS_CHANGED, so they end nothing)."""
        now = int(time.time())
        claims = {
            "iss": self.issuer(),
            "aud": client_id,
            "iat": now,
            "exp": now + LOGOUT_TOKEN_SECONDS,
            "jti": secrets.token_urlsafe(16),
            "sub": sub,
            "events": {EVENT: {}, ACCOUNT_DELETED: {}} if deleted else {EVENT: {}},
        }
        if family_id:
            claims["events"] = {FAMILY_CHANGED: {"family_id": family_id}}
        elif event:
            claims["events"] = {NOTICE_EVENTS[event]: {}}
        if sid:
            claims["sid"] = sid
        key = self.keys.signing_key()
        return jwt.encode({"alg": "RS256", "typ": "logout+jwt", "kid": key.kid}, claims, key)  # type: ignore[dict-item]

    def _send_notice(self, row: dict[str, Any]) -> int:
        """Delivers one outbox notice: a fresh logout token to the client's back-channel URI (as registered now)."""
        client = self.ostore.client(row["client_id"])
        uri = (client or {}).get("backchannel_logout_uri")
        if not uri:
            return 204  # the client no longer wants them: nothing to deliver
        token = self.logout_token(
            row["client_id"],
            row["sub"],
            row["sid"],
            deleted=row["deleted"],
            family_id=row.get("family_id"),
            event=row.get("event"),
        )
        return self.sender(uri, token)

    def sign_out(self, user_id: str, sid: str | None = None, reason: str = "") -> int:
        """A provider session (`sid`), or every session of the member, ended: their tokens are revoked at once and
        each client those sessions signed in to gets a back-channel logout notice through the outbox.
        -> how many notices were written."""
        rows = self.ostore.sessions_open(user_id, sid)
        self.ostore.sessions_end([r["id"] for r in rows])
        self.ostore.tokens_revoke(user_id, sid)
        notices = []
        for r in rows:
            client = self.ostore.client(r["client_id"])
            if client and client.get("backchannel_logout_uri"):
                notices.append({"client_id": r["client_id"], "sub": user_id, "sid": r["sid"], "reason": reason})
        return len(self.outbox.add(notices))

    def account_deleted(self, user_id: str) -> int:
        """An account is about to be deleted: its sessions end, its tokens are revoked, and every client that may
        keep data under its `sub` gets one logout notice for the `sub` (no `sid`: every session) whose events also
        carry ACCOUNT_DELETED. Those clients are: the ones its sessions signed in to, every first-party client,
        the ones it consented to, the ones a parent approved for it (a child), and, for a child, the ones a
        parent shared the family with (the `family` scope lists the children). -> how many notices were written."""
        rows = self.ostore.sessions_open(user_id)
        self.ostore.sessions_end([r["id"] for r in rows])
        self.ostore.tokens_revoke(user_id)
        user = self.store.user(user_id) or {}
        wanted = {r["client_id"] for r in rows}
        wanted |= self.ostore.consented_clients([user_id])
        if user.get("kind") == "child":
            wanted |= {a["client_id"] for a in self.store.families.approvals(user_id)}
            wanted |= self.ostore.consented_clients(self.store.families.parent_ids(user_id), scope="family")
        clients = [c for c in self.ostore.clients() if c["id"] in wanted or c["first_party"]]
        notices = [
            {"client_id": c["id"], "sub": user_id, "sid": None, "deleted": True, "reason": "account_deleted"}
            for c in clients
            if c.get("backchannel_logout_uri")
        ]
        return len(self.outbox.add(notices))

    def family_changed(self, family_id: str, reason: str = "") -> int:
        """A family changed (a child paused or resumed, added or removed, renamed, their login changed): every
        first-party client a parent of the family has an open session with gets one family-changed notice for
        that parent (FAMILY_CHANGED; no session ends), so it can read the parent's family and entitlements again
        without waiting for its next check. -> how many notices were written."""
        notices = []
        for parent_id in [p["id"] for p in self.store.families.parents(family_id)]:
            for client_id in sorted({r["client_id"] for r in self.ostore.sessions_open(parent_id)}):
                client = self.ostore.client(client_id)
                if client and client["first_party"] and client.get("backchannel_logout_uri"):
                    notices.append({"client_id": client_id, "sub": parent_id, "sid": None, "family_id": family_id,
                                    "reason": reason or "family_changed"})  # fmt: skip
        return len(self.outbox.add(notices))

    def entitlements_changed(self, user_ids: list[str], reason: str = "") -> int:
        """What these members may use changed (Store.on_entitlements): every first-party client each of them has an
        open session with gets one entitlements-changed notice for that member (ENTITLEMENTS_CHANGED; no session
        ends), so it reads their entitlements again at once. -> how many notices were written."""
        notices, wanted = [], {}
        for uid in user_ids:
            for client_id in sorted({r["client_id"] for r in self.ostore.sessions_open(uid)}):
                if client_id not in wanted:
                    wanted[client_id] = self.ostore.client(client_id)
                client = wanted[client_id]
                if client and client["first_party"] and client.get("backchannel_logout_uri"):
                    notices.append({"client_id": client_id, "sub": uid, "sid": None, "event": "entitlements",
                                    "reason": reason or "entitlements_changed"})  # fmt: skip
        return len(self.outbox.add(notices))

    # ------------------------------------------------------------------ the refresh grace window
    def seal_successor(self, token_id: int, answer: dict[str, Any]) -> None:
        """Keeps the answer a refresh token's rotation gave, encrypted, for the grace window."""
        if self.grace_seconds:
            sealed = keys_mod.encrypt(self.kek, f"grace:{token_id}", json.dumps(answer).encode())
            self.ostore.successor_set(token_id, sealed)

    def grace_answer(self, row: dict[str, Any]) -> dict[str, Any] | None:
        """The same answer again, for the immediately previous refresh token presented within the grace window
        (another worker of the client refreshed at the same moment), while the token it gave is still the newest
        of its line and unused. Otherwise None (reuse detection applies)."""
        if not self.grace_seconds or not row.get("successor") or not row.get("rotated_at"):
            return None
        if row["rotated_at"] < utcnow() - timedelta(seconds=self.grace_seconds):
            return None
        try:
            answer = json.loads(keys_mod.decrypt(self.kek, f"grace:{row['id']}", row["successor"]))
        except Exception:
            return None
        nxt = self.ostore.token_by_refresh(security.digest(answer.get("refresh_token")))
        if not nxt or nxt["rotated_at"] is not None or nxt["revoked_at"] is not None:
            return None
        return answer
