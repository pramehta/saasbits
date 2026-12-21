"""Token signing keys, kept in the database (table oidc_keys).

alg        RS256 (RSA 2048). The key id (`kid`) is the key's RFC 7638 thumbprint.
at rest    the private key (PKCS#8 PEM) is encrypted with AES-256-GCM (the `cryptography` package); the key id is the
           associated data. The encryption key is derived with HKDF-SHA256 from SAASBITS_KEY_ENCRYPTION_KEY, or from
           SAASBITS_SECRET_KEY when that is not set. Changing the secret the key is derived from makes the stored
           private keys unreadable: set SAASBITS_KEY_ENCRYPTION_KEY once and keep it, then rotate the secret key
           freely (or run `saasbits keys rotate` right after changing it).
rotation   `saasbits keys rotate` adds a new key, which signs from then on. Older keys stop signing but their public
           half stays in the JWKS for SAASBITS_OIDC_KEY_RETIRE_DAYS (default 7), longer than any token they signed
           lives, so clients can still check those tokens.
first use  when there is no key yet, one is made (and logged).
"""

from __future__ import annotations

import base64
import json
import logging
import os
import threading
import time
from datetime import timedelta
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from joserfc.jwk import KeySet, RSAKey
from sqlalchemy import delete, insert, select, update
from sqlalchemy.engine import Engine

from ..db import oidc_keys, utcnow

log = logging.getLogger(__name__)
ALG = "RS256"
CACHE_SECONDS = 30  # how long a process keeps its view of the keys before reading the table again


class SigningKeyError(RuntimeError):
    """A stored private key cannot be read: the encryption key changed."""


def _kek(secret: str) -> bytes:
    if not secret:
        raise RuntimeError("no key-encryption secret (SAASBITS_KEY_ENCRYPTION_KEY or SAASBITS_SECRET_KEY)")
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"saasbits", info=b"saasbits oidc signing keys v1").derive(
        secret.encode()
    )


def encrypt(secret: str, kid: str, plaintext: bytes) -> str:
    nonce = os.urandom(12)
    sealed = AESGCM(_kek(secret)).encrypt(nonce, plaintext, kid.encode())
    return "v1." + base64.urlsafe_b64encode(nonce + sealed).decode()


def decrypt(secret: str, kid: str, stored: str) -> bytes:
    if not stored.startswith("v1."):
        raise SigningKeyError(f"key {kid}: unknown format")
    raw = base64.urlsafe_b64decode(stored[3:])
    try:
        return AESGCM(_kek(secret)).decrypt(raw[:12], raw[12:], kid.encode())
    except Exception as e:  # cryptography's InvalidTag
        raise SigningKeyError(
            f"key {kid} cannot be decrypted: SAASBITS_KEY_ENCRYPTION_KEY (or the secret key) changed. "
            "Restore it, or run `saasbits keys rotate --force-new`."
        ) from e


class KeyRing:
    def __init__(self, engine: Engine, secret: str, retire_days: int = 7, retire_seconds: int | None = None) -> None:
        """A retired key stays published for `retire_seconds` (default: retire_days), never less than an hour, the
        longest an ID token lives."""
        self.engine, self.secret = engine, secret
        self.retire_seconds = max(3600, retire_seconds if retire_seconds is not None else retire_days * 86400)
        self._lock = threading.Lock()
        self._at = 0.0
        self._rows: list[dict[str, Any]] = []
        self._private: dict[str, RSAKey] = {}

    # ------------------------------------------------------------------ reading
    def _load(self, force: bool = False) -> list[dict[str, Any]]:
        with self._lock:
            if force or time.monotonic() - self._at > CACHE_SECONDS:
                now = utcnow()
                with self.engine.connect() as c:
                    rows = [
                        dict(r._mapping)
                        for r in c.execute(select(oidc_keys).order_by(oidc_keys.c.created_at.desc()))
                        if r.expires_at is None or r.expires_at > now
                    ]
                self._rows, self._at = rows, time.monotonic()
            return self._rows

    def rows(self) -> list[dict[str, Any]]:
        """Every key still published, newest first (without the private part)."""
        return [{k: v for k, v in r.items() if k != "private_key"} for r in self._load(force=True)]

    def signing_key(self) -> RSAKey:
        """The newest key that is not retired; made when there is none."""
        active = [r for r in self._load() if r["retired_at"] is None]
        if not active:
            self.add()
            active = [r for r in self._load(force=True) if r["retired_at"] is None]
        row = active[0]
        key = self._private.get(row["kid"])
        if key is None:
            pem = decrypt(self.secret, row["kid"], row["private_key"])
            key = RSAKey.import_key(pem, parameters={"kid": row["kid"], "alg": ALG, "use": "sig"})
            self._private[row["kid"]] = key
        return key

    def public_set(self) -> KeySet:
        return KeySet.import_key_set(self.jwks())

    def jwks(self) -> dict[str, Any]:
        rows = self._load()
        if not rows:
            self.signing_key()
            rows = self._load(force=True)
        return {"keys": [json.loads(r["public_jwk"]) for r in rows]}

    # ------------------------------------------------------------------ changes
    def add(self) -> str:
        """A new signing key; older ones retire (they stay published for retire_seconds)."""
        key = RSAKey.generate_key(2048, private=True)
        kid = key.thumbprint()
        pub = {**key.as_dict(private=False), "kid": kid, "alg": ALG, "use": "sig"}
        pem = key.as_pem(private=True)
        now = utcnow()
        with self.engine.begin() as c:
            c.execute(
                update(oidc_keys)
                .where(oidc_keys.c.retired_at.is_(None))
                .values(retired_at=now, expires_at=now + timedelta(seconds=self.retire_seconds))
            )
            c.execute(
                insert(oidc_keys).values(
                    kid=kid,
                    alg=ALG,
                    public_jwk=json.dumps(pub),
                    private_key=encrypt(self.secret, kid, pem),
                    created_at=now,
                )
            )
        log.info("new token signing key %s", kid)
        self._load(force=True)
        return kid

    def prune(self) -> int:
        """Deletes keys whose time in the JWKS is over."""
        with self.engine.begin() as c:
            n = c.execute(delete(oidc_keys).where(oidc_keys.c.expires_at <= utcnow())).rowcount
        self._load(force=True)
        return int(n or 0)

    def drop_all_now(self) -> None:
        """Every key retires at once and stops being published (the encryption secret was lost)."""
        now = utcnow()
        with self.engine.begin() as c:
            c.execute(update(oidc_keys).values(retired_at=now, expires_at=now))
        self._private.clear()
        self._load(force=True)
