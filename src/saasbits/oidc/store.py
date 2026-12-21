"""Reads and writes of the OpenID Connect tables (db.py: oidc_*). Codes and tokens are stored only as SHA-256 hashes.

The data rules that must hold whatever calls it: a code is claimed at most once (an atomic update), a refresh token
is rotated at most once (the same), and a second use of either is reported, so the caller can revoke what it gave.
A code is looked at first (code_find) and claimed only once the request proved it may use it (redirect_uri and the
PKCE verifier), so a wrong guess does not burn the code of the client it was issued to. A provider session (`sid`)
that ended never comes back.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import and_, delete, insert, or_, select, update
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError

from ..db import oidc_clients, oidc_codes, oidc_consents, oidc_sessions, oidc_tokens, user_sessions, utcnow

Row = dict[str, Any]
LIST_FIELDS = ("redirect_uris", "post_logout_redirect_uris")
CLIENT_FIELDS = (
    "name",
    "redirect_uris",
    "post_logout_redirect_uris",
    "backchannel_logout_uri",
    "initiate_login_uri",
    "product_id",
    "first_party",
)


def _client(r: Any) -> Row | None:
    if r is None:
        return None
    row = dict(r._mapping)
    for f in LIST_FIELDS:
        row[f] = json.loads(row[f] or "[]")
    row["public"] = row["secret_hash"] is None
    return row


def _one(result: Any) -> Row | None:
    r = result.first()
    return dict(r._mapping) if r else None


class OidcStore:
    def __init__(self, engine: Engine) -> None:
        self.engine = engine

    # ------------------------------------------------------------------ clients
    def client(self, client_id: str | None) -> Row | None:
        if not client_id:
            return None
        with self.engine.connect() as c:
            return _client(c.execute(select(oidc_clients).where(oidc_clients.c.id == client_id)).first())

    def clients(self) -> list[Row]:
        with self.engine.connect() as c:
            return [_client(r) for r in c.execute(select(oidc_clients).order_by(oidc_clients.c.name))]  # type: ignore[misc]

    def client_add(self, client_id: str, secret_hash: str | None, actor_id: str | None, **fields: Any) -> bool:
        """False when the id is taken."""
        now = utcnow()
        values = {k: v for k, v in fields.items() if k in CLIENT_FIELDS}
        for f in LIST_FIELDS:
            values[f] = json.dumps(values.get(f) or [])
        try:
            with self.engine.begin() as c:
                c.execute(
                    insert(oidc_clients).values(
                        id=client_id,
                        secret_hash=secret_hash,
                        created_at=now,
                        created_by=actor_id,
                        updated_at=now,
                        **values,
                    )
                )
        except IntegrityError:
            return False
        return True

    def client_update(self, client_id: str, **fields: Any) -> None:
        values = {k: v for k, v in fields.items() if k in CLIENT_FIELDS}
        for f in LIST_FIELDS:
            if f in values:
                values[f] = json.dumps(values[f] or [])
        with self.engine.begin() as c:
            c.execute(update(oidc_clients).where(oidc_clients.c.id == client_id).values(updated_at=utcnow(), **values))

    def client_secret_set(self, client_id: str, secret_hash: str | None) -> None:
        now = utcnow()
        with self.engine.begin() as c:
            c.execute(
                update(oidc_clients)
                .where(oidc_clients.c.id == client_id)
                .values(secret_hash=secret_hash, secret_rotated_at=now, updated_at=now)
            )

    def client_drop(self, client_id: str) -> bool:
        with self.engine.begin() as c:
            return bool(c.execute(delete(oidc_clients).where(oidc_clients.c.id == client_id)).rowcount)

    # ------------------------------------------------------------------ authorization codes
    def code_add(self, code_hash: str, seconds: int, **fields: Any) -> None:
        now = utcnow()
        with self.engine.begin() as c:
            c.execute(delete(oidc_codes).where(oidc_codes.c.expires_at < now - timedelta(days=1)))
            c.execute(
                insert(oidc_codes).values(
                    code_hash=code_hash, created_at=now, expires_at=now + timedelta(seconds=seconds), **fields
                )
            )

    def code_find(self, code_hash: str, client_id: str) -> tuple[str | None, Row | None]:
        """Looks without claiming: ("ok", row) for a live, unused code of this client; ("reuse", row) when it was
        used already; (None, None) when unknown, expired or someone else's."""
        with self.engine.connect() as c:
            row = _one(c.execute(select(oidc_codes).where(oidc_codes.c.code_hash == code_hash)))
        if not row or row["client_id"] != client_id:
            return None, None
        if row["used_at"] is not None:
            return "reuse", row
        if row["expires_at"] <= utcnow():
            return None, None
        return "ok", row

    def code_claim(self, code_hash: str) -> bool:
        """Marks a live code used; False when it already was or has expired (two exchanges at once: one wins)."""
        now = utcnow()
        with self.engine.begin() as c:
            done = c.execute(
                update(oidc_codes)
                .where(
                    oidc_codes.c.code_hash == code_hash, oidc_codes.c.used_at.is_(None), oidc_codes.c.expires_at > now
                )
                .values(used_at=now)
            ).rowcount
        return done == 1

    def nonce_used(self, client_id: str, nonce: str) -> bool:
        with self.engine.connect() as c:
            hit = c.execute(
                select(oidc_codes.c.code_hash).where(oidc_codes.c.client_id == client_id, oidc_codes.c.nonce == nonce)
            ).first()
        return hit is not None

    # ------------------------------------------------------------------ tokens
    def token_add(self, **fields: Any) -> int:
        with self.engine.begin() as c:
            return int(c.execute(insert(oidc_tokens).values(created_at=utcnow(), **fields)).inserted_primary_key[0])

    def token_by_access(self, access_hash: str) -> Row | None:
        with self.engine.connect() as c:
            return _one(c.execute(select(oidc_tokens).where(oidc_tokens.c.access_hash == access_hash)))

    def token_by_refresh(self, refresh_hash: str) -> Row | None:
        with self.engine.connect() as c:
            return _one(c.execute(select(oidc_tokens).where(oidc_tokens.c.refresh_hash == refresh_hash)))

    def refresh_claim(self, refresh_hash: str, client_id: str) -> tuple[str | None, Row | None]:
        """Rotation: ("ok", row) the first time a live refresh token is presented by its own client (it is used up
        from now on); ("reuse", row) when it was rotated already (the row's `successor` holds the encrypted answer
        of that rotation while the grace window lasts); (None, None) when unknown, expired, revoked or someone
        else's."""
        now = utcnow()
        with self.engine.begin() as c:
            row = _one(c.execute(select(oidc_tokens).where(oidc_tokens.c.refresh_hash == refresh_hash)))
            if not row or row["client_id"] != client_id:
                return None, None
            if row["rotated_at"] is not None:
                return "reuse", row
            if row["revoked_at"] is not None or (row["refresh_expires_at"] and row["refresh_expires_at"] <= now):
                return None, None
            done = c.execute(
                update(oidc_tokens)
                .where(oidc_tokens.c.id == row["id"], oidc_tokens.c.rotated_at.is_(None))
                .values(rotated_at=now, revoked_at=now)
            ).rowcount
        return ("ok", row) if done == 1 else ("reuse", row)

    def successor_set(self, token_id: int, sealed: str | None) -> None:
        """Keeps (or, None, forgets) the encrypted answer a refresh token's rotation gave."""
        with self.engine.begin() as c:
            c.execute(update(oidc_tokens).where(oidc_tokens.c.id == token_id).values(successor=sealed))

    def family_live(self, family: str) -> bool:
        """The line still has a token that was not revoked (the newest one)."""
        with self.engine.connect() as c:
            hit = c.execute(
                select(oidc_tokens.c.id).where(oidc_tokens.c.family == family, oidc_tokens.c.revoked_at.is_(None))
            ).first()
        return hit is not None

    def token_revoke(self, token_id: int) -> None:
        with self.engine.begin() as c:
            c.execute(
                update(oidc_tokens)
                .where(oidc_tokens.c.id == token_id, oidc_tokens.c.revoked_at.is_(None))
                .values(revoked_at=utcnow())
            )

    def family_revoke(self, family: str) -> int:
        with self.engine.begin() as c:
            return int(
                c.execute(
                    update(oidc_tokens)
                    .where(oidc_tokens.c.family == family, oidc_tokens.c.revoked_at.is_(None))
                    .values(revoked_at=utcnow())
                ).rowcount
                or 0
            )

    def code_tokens_revoke(self, code_hash: str) -> int:
        with self.engine.begin() as c:
            fams = [
                r.family
                for r in c.execute(select(oidc_tokens.c.family).where(oidc_tokens.c.code_hash == code_hash).distinct())
            ]
        return sum(self.family_revoke(f) for f in fams)

    def tokens_revoke(self, user_id: str, sid: str | None = None) -> int:
        """Every live token of a user (or of one of their provider sessions)."""
        cond = [oidc_tokens.c.user_id == user_id, oidc_tokens.c.revoked_at.is_(None)]
        if sid:
            cond.append(oidc_tokens.c.sid == sid)
        with self.engine.begin() as c:
            return int(c.execute(update(oidc_tokens).where(*cond).values(revoked_at=utcnow())).rowcount or 0)

    # ------------------------------------------------------------------ consents
    def consent(self, user_id: str, client_id: str) -> Row | None:
        with self.engine.connect() as c:
            return _one(
                c.execute(
                    select(oidc_consents).where(
                        oidc_consents.c.user_id == user_id, oidc_consents.c.client_id == client_id
                    )
                )
            )

    def consent_put(self, user_id: str, client_id: str, scope: str) -> None:
        with self.engine.begin() as c:
            c.execute(
                delete(oidc_consents).where(oidc_consents.c.user_id == user_id, oidc_consents.c.client_id == client_id)
            )
            c.execute(
                insert(oidc_consents).values(user_id=user_id, client_id=client_id, scope=scope, granted_at=utcnow())
            )

    def consented_clients(self, user_ids: list[str], scope: str | None = None) -> set[str]:
        """The clients these members consented to (with `scope` among what they agreed to, when given)."""
        if not user_ids:
            return set()
        with self.engine.connect() as c:
            rows = c.execute(
                select(oidc_consents.c.client_id, oidc_consents.c.scope).where(oidc_consents.c.user_id.in_(user_ids))
            )
            return {r.client_id for r in rows if scope is None or scope in r.scope.split()}

    # ------------------------------------------------------------------ provider sessions and the clients they reached
    def sid_open(self, sid: str | None, user_id: str) -> bool:
        """The browser session `sid` of this member is still open at the provider (user_sessions)."""
        if not sid:
            return False
        with self.engine.connect() as c:
            row = c.execute(
                select(user_sessions.c.ended_at).where(user_sessions.c.sid == sid, user_sessions.c.user_id == user_id)
            ).first()
        return row is not None and row.ended_at is None

    def session_add(self, sid: str, user_id: str, client_id: str) -> bool:
        """Records that the provider session `sid` signed in to this client. An ended sid is never opened again
        (False): neither its browser session nor its record for this client."""
        if not self.sid_open(sid, user_id):
            return False
        with self.engine.begin() as c:
            have = c.execute(
                select(oidc_sessions.c.ended_at).where(
                    oidc_sessions.c.sid == sid, oidc_sessions.c.client_id == client_id
                )
            ).first()
            if have is not None:
                return have.ended_at is None
            c.execute(insert(oidc_sessions).values(sid=sid, user_id=user_id, client_id=client_id, created_at=utcnow()))
        return True

    def sessions_open(self, user_id: str, sid: str | None = None) -> list[Row]:
        cond = [oidc_sessions.c.user_id == user_id, oidc_sessions.c.ended_at.is_(None)]
        if sid:
            cond.append(oidc_sessions.c.sid == sid)
        with self.engine.connect() as c:
            return [dict(r._mapping) for r in c.execute(select(oidc_sessions).where(*cond))]

    def sessions_end(self, ids: list[int]) -> None:
        if ids:
            with self.engine.begin() as c:
                c.execute(update(oidc_sessions).where(oidc_sessions.c.id.in_(ids)).values(ended_at=utcnow()))

    # ------------------------------------------------------------------ maintenance
    def prune(self, now: datetime | None = None) -> int:
        """Deletes used or expired codes, tokens that can no longer be used (kept a day past their end, so a
        late reuse is still recognized) and sessions ended more than 30 days ago."""
        now = now or utcnow()
        day = now - timedelta(days=1)
        with self.engine.begin() as c:
            n = c.execute(delete(oidc_codes).where(oidc_codes.c.expires_at < day)).rowcount or 0
            dead_refresh = or_(oidc_tokens.c.refresh_expires_at.is_(None), oidc_tokens.c.refresh_expires_at < day)
            n += (
                c.execute(
                    delete(oidc_tokens).where(
                        and_(oidc_tokens.c.access_expires_at < day, dead_refresh)
                        | and_(oidc_tokens.c.revoked_at < now - timedelta(days=30))
                    )
                ).rowcount
                or 0
            )
            n += (
                c.execute(delete(oidc_sessions).where(oidc_sessions.c.ended_at < now - timedelta(days=30))).rowcount
                or 0
            )
            c.execute(  # the refresh grace window's answers live seconds
                update(oidc_tokens)
                .where(oidc_tokens.c.successor.is_not(None), oidc_tokens.c.rotated_at < now - timedelta(minutes=5))
                .values(successor=None)
            )
        return int(n)
