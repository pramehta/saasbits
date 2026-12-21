"""The protocol, through Authlib (authlib.oauth2 and authlib.oidc): the authorization code grant with PKCE S256 for
every client, refresh tokens with rotation and reuse detection, ID tokens, token revocation (RFC 7009),
RP-initiated logout, and bearer token checks. Authlib checks the requests and builds the answers; this module
gives it the clients, codes and tokens kept by saasbits (store.py) and the signing key (keys.py).
"""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass
from datetime import timedelta
from typing import TYPE_CHECKING, Any

from authlib.integrations.flask_oauth2 import AuthorizationServer, ResourceProtector
from authlib.oauth2.rfc6749 import (
    AuthorizationCodeMixin,
    ClientMixin,
    InvalidRequestError,
    TokenMixin,
    grants,
    scope_to_list,
)
from authlib.oauth2.rfc6750 import BearerTokenGenerator, BearerTokenValidator
from authlib.oauth2.rfc7009 import RevocationEndpoint
from authlib.oauth2.rfc7636 import CodeChallenge
from authlib.oidc.core.grants import OpenIDCode
from authlib.oidc.rpinitiated import EndSessionEndpoint
from flask import Flask

from .. import security
from ..db import utcnow

if TYPE_CHECKING:
    from .provider import Provider

SCOPES = ("openid", "email", "profile", "entitlements", "family", "offline_access")
AUTH_METHODS = ["client_secret_basic", "client_secret_post", "none"]


class Client(ClientMixin):
    def __init__(self, row: dict[str, Any]) -> None:
        self.row = row
        self.client_id = row["id"]
        self.client_metadata = {"post_logout_redirect_uris": row["post_logout_redirect_uris"]}

    def get_client_id(self) -> str:
        return self.client_id

    def get_default_redirect_uri(self) -> None:
        return None  # every authorization request names its redirect_uri

    def get_allowed_scope(self, scope: str | None) -> str:
        """The requested scopes this provider knows, in the order asked; others are left out."""
        return " ".join(s for s in dict.fromkeys(scope_to_list(scope) or []) if s in SCOPES)

    def check_redirect_uri(self, redirect_uri: str) -> bool:
        return redirect_uri in self.row["redirect_uris"]  # exact match only

    def check_client_secret(self, client_secret: str) -> bool:
        return bool(self.row["secret_hash"]) and security.same(security.digest(client_secret), self.row["secret_hash"])

    def check_endpoint_auth_method(self, method: str, endpoint: str) -> bool:
        if self.row["public"]:
            return method == "none"
        return method in ("client_secret_basic", "client_secret_post")

    def check_response_type(self, response_type: str) -> bool:
        return response_type == "code"

    def check_grant_type(self, grant_type: str) -> bool:
        return grant_type in ("authorization_code", "refresh_token")


@dataclass
class AuthUser:
    """The member an authorization is for, with the provider session (sid) it came from."""

    row: dict[str, Any]
    sid: str
    auth_time: int | None = None
    client: dict[str, Any] | None = None  # the client row the tokens are for

    @property
    def id(self) -> str:
        return self.row["id"]


class AuthCode(AuthorizationCodeMixin):
    def __init__(self, row: dict[str, Any]) -> None:
        self.row = row
        self.code_challenge = row["code_challenge"]
        self.code_challenge_method = row["code_challenge_method"]

    def get_redirect_uri(self) -> str:
        return self.row["redirect_uri"]

    def get_scope(self) -> str:
        return self.row["scope"]

    def get_nonce(self) -> str | None:
        return self.row["nonce"]

    def get_auth_time(self) -> int:
        return self.row["auth_time"]

    def get_acr(self) -> None:
        return None

    def get_amr(self) -> None:
        return None


class Token(TokenMixin):
    def __init__(self, row: dict[str, Any], provider: Provider, found_by: str = "access_token") -> None:
        self.row, self.provider, self.found_by = row, provider, found_by
        self.scope = row["scope"]
        self.replay: dict[str, Any] | None = None  # the refresh grace window's earlier answer

    def check_client(self, client: Any) -> bool:
        return self.row["client_id"] == client.get_client_id()

    def get_scope(self) -> str:
        return self.row["scope"]

    def get_expires_in(self) -> int:
        return int((self.row["access_expires_at"] - self.row["created_at"]).total_seconds())

    def is_expired(self) -> bool:
        return self.row["access_expires_at"] <= utcnow()

    def is_revoked(self) -> bool:
        return self.row["revoked_at"] is not None

    def get_user(self) -> dict[str, Any] | None:
        return self.provider.store.user(self.row["user_id"])

    def get_client(self) -> Client | None:
        row = self.provider.ostore.client(self.row["client_id"])
        return Client(row) if row else None


def _active(provider: Provider, user_id: str) -> dict[str, Any] | None:
    user = provider.store.user(user_id)
    return user if user and user["status"] == "active" else None


class S256Required(CodeChallenge):
    """PKCE for every client, S256 only (plain is refused)."""

    SUPPORTED_CODE_CHALLENGE_METHOD = ["S256"]

    def validate_code_challenge(self, grant: Any, redirect_uri: str) -> None:
        data = grant.request.payload.data
        if not data.get("code_challenge"):
            raise InvalidRequestError("PKCE is required: send code_challenge with code_challenge_method=S256.")
        if data.get("code_challenge_method") != "S256":
            raise InvalidRequestError("code_challenge_method must be S256.")
        super().validate_code_challenge(grant, redirect_uri)

    def validate_code_verifier(self, grant: Any, result: Any) -> None:
        if not grant.request.form.get("code_verifier"):
            raise InvalidRequestError("Missing 'code_verifier'.")
        super().validate_code_verifier(grant, result)


def build(provider: Provider, app: Flask) -> tuple[AuthorizationServer, ResourceProtector]:
    """The Authlib authorization server and resource protector for one app."""
    ostore, store = provider.ostore, provider.store

    def query_client(client_id: str) -> Client | None:
        row = ostore.client(client_id)
        return Client(row) if row else None

    def save_token(token: dict[str, Any], request: Any) -> None:
        if getattr(request, "saasbits_replay", False):
            return  # the refresh grace window's answer again: nothing new was made
        user: AuthUser = request.user
        client: Client = request.client
        now = utcnow()
        code: AuthCode | None = request.authorization_code
        old: Token | None = request.refresh_token
        if code is not None:
            family, sid, code_hash = secrets.token_hex(16), code.row["sid"], code.row["code_hash"]
        else:
            family, sid, code_hash = old.row["family"], old.row["sid"], None  # type: ignore[union-attr]
        refresh = token.get("refresh_token")
        ostore.token_add(
            client_id=client.client_id,
            user_id=user.id,
            sid=sid,
            scope=token.get("scope") or "",
            access_hash=security.digest(token["access_token"]),
            access_expires_at=now + timedelta(seconds=int(token["expires_in"])),
            refresh_hash=security.digest(refresh) if refresh else None,
            refresh_expires_at=now + timedelta(days=provider.refresh_days) if refresh else None,
            family=family,
            code_hash=code_hash,
        )
        if old is not None:  # a rotation: its answer is kept, encrypted, for the grace window
            provider.seal_successor(old.row["id"], dict(token))
        if sid:
            ostore.session_add(sid, user.id, client.client_id)

    class CodeGrant(grants.AuthorizationCodeGrant):
        TOKEN_ENDPOINT_AUTH_METHODS = AUTH_METHODS
        AUTHORIZATION_CODE_LENGTH = 48

        def save_authorization_code(self, code: str, request: Any) -> None:
            user: AuthUser = request.user
            data = request.payload.data
            ostore.code_add(
                security.digest(code),
                provider.code_seconds,
                client_id=request.client.client_id,
                user_id=user.id,
                sid=user.sid,
                redirect_uri=request.payload.redirect_uri,
                scope=request.scope or "",
                nonce=data.get("nonce") or None,
                code_challenge=data.get("code_challenge"),
                code_challenge_method=data.get("code_challenge_method"),
                auth_time=user.auth_time or int(time.time()),
                epoch=user.row.get("session_epoch") or 0,
            )

        def query_authorization_code(self, code: str, client: Client) -> AuthCode | None:
            """Only looks: the code is claimed in authenticate_user, after Authlib checked the redirect_uri and
            the PKCE verifier, so a request that fails those does not burn the legitimate client's code."""
            status, row = ostore.code_find(security.digest(code), client.client_id)
            if status == "reuse" and row:  # a second use: whatever the first one gave is withdrawn
                self._reused(row, client.client_id)
                return None
            return AuthCode(row) if status == "ok" and row else None

        def _reused(self, row: dict[str, Any], client_id: str) -> None:
            n = ostore.code_tokens_revoke(row["code_hash"])
            store.audit("oidc_code_reused", user_id=row["user_id"], detail=f"{client_id}, {n} revoked")

        def delete_authorization_code(self, authorization_code: AuthCode) -> None:
            pass  # claimed (marked used) already; kept a while so a second use is recognized

        def authenticate_user(self, authorization_code: AuthCode) -> AuthUser | None:
            row = authorization_code.row
            if not ostore.code_claim(row["code_hash"]):  # another exchange won the race: a second use
                self._reused(row, self.request.client.client_id)
                return None
            user = _active(provider, row["user_id"])
            if not user or (user["session_epoch"] or 0) != row["epoch"]:
                return None  # switched off, or signed out everywhere since the code was given
            if not ostore.sid_open(row["sid"], user["id"]):
                return None  # that browser session signed out since the code was given
            if not provider.child_may_use(user, self.request.client.row):
                return None
            return AuthUser(user, row["sid"], row["auth_time"], self.request.client.row)

        def generate_token(self, user=None, scope=None, grant_type=None, expires_in=None, include_refresh_token=True):  # type: ignore[no-untyped-def]
            offline = "offline_access" in (scope_to_list(scope) or [])
            return super().generate_token(user, scope, grant_type, expires_in, include_refresh_token and offline)

    class RefreshGrant(grants.RefreshTokenGrant):
        TOKEN_ENDPOINT_AUTH_METHODS = AUTH_METHODS
        INCLUDE_NEW_REFRESH_TOKEN = True  # rotation: every use gives a new refresh token and ends the old one

        def authenticate_refresh_token(self, refresh_token: str) -> Token | None:
            client = self.request.client
            status, row = ostore.refresh_claim(security.digest(refresh_token), client.client_id)
            replay = provider.grace_answer(row) if status == "reuse" and row else None
            if replay is not None:  # the previous token, seconds after its rotation (two workers refreshing at once)
                tok = Token(row, provider, "refresh_token")  # type: ignore[arg-type]
                tok.replay = replay
                store.audit("oidc_refresh_grace", user_id=row["user_id"], detail=client.client_id)  # type: ignore[index]
                return tok
            if status == "reuse" and row:  # a rotated token came back: someone has a copy; end the whole line
                n = ostore.family_revoke(row["family"])
                store.audit("oidc_refresh_reused", user_id=row["user_id"], detail=f"{client.client_id}, {n} revoked")
                return None
            return Token(row, provider, "refresh_token") if status == "ok" and row else None

        def authenticate_user(self, refresh_token: Token) -> AuthUser | None:
            user = _active(provider, refresh_token.row["user_id"])
            if not user or not provider.child_may_use(user, self.request.client.row):
                return None  # switched off, or a child whose parent took back the approval for this app
            return AuthUser(user, refresh_token.row["sid"], None, self.request.client.row)

        def issue_token(self, user: AuthUser, refresh_token: Token) -> dict[str, Any]:
            replay = getattr(refresh_token, "replay", None)
            if replay is not None:
                self.request.saasbits_replay = True
                return replay
            return super().issue_token(user, refresh_token)

        def revoke_old_credential(self, refresh_token: Token) -> None:
            pass  # refresh_claim ended it already

    class IdToken(OpenIDCode):
        def exists_nonce(self, nonce: str, request: Any) -> bool:
            return ostore.nonce_used(request.payload.client_id, nonce)

        def resolve_client_private_key(self, client: Client) -> Any:
            return provider.keys.signing_key()

        def get_client_algorithm(self, client: Client) -> str:
            return "RS256"

        def get_encode_header(self, client: Client) -> dict[str, str]:
            return {"alg": "RS256", "typ": "JWT", "kid": provider.keys.signing_key().kid}  # type: ignore[dict-item]

        def get_client_claims(self, client: Client) -> dict[str, Any]:
            now = int(time.time())
            return {"iss": provider.issuer(), "aud": client.client_id, "iat": now, "exp": now + provider.id_seconds}

        def generate_user_info(self, user: AuthUser, scope: str) -> dict[str, Any]:
            return provider.claims(user.row, scope, user.client, sid=user.sid, for_id_token=True)

    class Revocation(RevocationEndpoint):
        CLIENT_AUTH_METHODS = AUTH_METHODS

        def query_token(self, token_string: str, token_type_hint: str | None) -> Token | None:
            h = security.digest(token_string)
            order = (
                ("refresh_token", "access_token")
                if token_type_hint == "refresh_token"  # noqa: S105 (a token type, not a secret)
                else ("access_token", "refresh_token")
            )
            for kind in order:
                row = ostore.token_by_refresh(h) if kind == "refresh_token" else ostore.token_by_access(h)
                if row:
                    return Token(row, provider, kind)
            return None

        def revoke_token(self, token: Token, request: Any) -> None:
            if token.found_by == "refresh_token":
                ostore.family_revoke(token.row["family"])
            else:
                ostore.token_revoke(token.row["id"])

    class EndSession(EndSessionEndpoint):
        def get_server_jwks(self) -> dict[str, Any]:
            return provider.keys.jwks()

        def get_algorithms(self) -> list[str]:
            return ["RS256"]

        def end_session(self, end_session_request: Any) -> None:
            pass  # views/oidc.py ends the session itself (it may ask the member first)

    class Bearer(BearerTokenValidator):
        def authenticate_token(self, token_string: str) -> Token | None:
            row = ostore.token_by_access(security.digest(token_string))
            return Token(row, provider) if row else None

    server = AuthorizationServer()
    server.init_app(app, query_client=query_client, save_token=save_token)
    server.register_token_generator(
        "default",
        BearerTokenGenerator(
            lambda **kw: secrets.token_urlsafe(32),
            lambda **kw: secrets.token_urlsafe(48),
            lambda client, grant_type: provider.access_seconds,
        ),
    )
    server.register_grant(CodeGrant, [S256Required(required=True), IdToken(require_nonce=False)])
    server.register_grant(RefreshGrant)
    server.register_endpoint(Revocation)
    server.register_endpoint(EndSession)
    protector = ResourceProtector()
    protector.register_token_validator(Bearer())
    return server, protector
