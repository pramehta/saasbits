"""Where signed-in members' sessions are kept, on the server: the browser's cookie holds only a random key.

Each record carries the provider's `sid` and the member's `sub`, so a back-channel logout can end the right ones, and
it is looked up on every request, so an ended session stops working at once. A record also carries `v` (a version,
raised by every change of its tokens), `signed_in_at` and `last_seen_at` (Unix times).

MemorySessionStore   one process (development, a single worker).
SQLiteSessionStore   several worker processes on one machine (a file).
Anything else (Redis, the app's own database) implements the same five methods, and should implement two more:
`replace(key, record, expected)` (compare-and-swap on `v`: save only while the stored record's `v` is `expected`;
without it, saving falls back to `put`) and `purge(idle_before, signed_in_before)` (delete records last seen, or
signed in, before those Unix times; without it, expired records are deleted only when their browser comes back).
`mark_stale(sub)` (set `checked_at` to 0 in every record of that `sub`, so each is checked with the provider on its
next request) is optional too; without it, a family-changed notice reaches only the process that received it.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any, Protocol


class SessionStore(Protocol):
    def get(self, key: str) -> dict[str, Any] | None: ...

    def put(self, key: str, record: dict[str, Any]) -> None: ...

    def delete(self, key: str) -> None: ...

    def delete_sid(self, sid: str) -> int: ...

    def delete_sub(self, sub: str) -> int: ...


def _version(record: dict[str, Any] | None) -> int:
    return int((record or {}).get("v") or 0)


class MemorySessionStore:
    def __init__(self) -> None:
        self._data: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()

    def get(self, key: str) -> dict[str, Any] | None:
        with self._lock:
            rec = self._data.get(key)
            return json.loads(json.dumps(rec)) if rec is not None else None

    def put(self, key: str, record: dict[str, Any]) -> None:
        with self._lock:
            self._data[key] = json.loads(json.dumps(record))

    def replace(self, key: str, record: dict[str, Any], expected: int) -> bool:
        with self._lock:
            have = self._data.get(key)
            if have is None or _version(have) != expected:
                return False
            self._data[key] = json.loads(json.dumps(record))
            return True

    def purge(self, idle_before: float, signed_in_before: float) -> int:
        with self._lock:
            old = [
                k
                for k, r in self._data.items()
                if float(r.get("last_seen_at") or 0) < idle_before
                or float(r.get("signed_in_at") or 0) < signed_in_before
            ]
            for k in old:
                del self._data[k]
            return len(old)

    def keys(self) -> list[str]:
        with self._lock:
            return list(self._data)

    def delete(self, key: str) -> None:
        with self._lock:
            self._data.pop(key, None)

    def _drop(self, field: str, value: str) -> int:
        with self._lock:
            keys = [k for k, r in self._data.items() if r.get(field) == value]
            for k in keys:
                del self._data[k]
            return len(keys)

    def delete_sid(self, sid: str) -> int:
        return self._drop("sid", sid)

    def delete_sub(self, sub: str) -> int:
        return self._drop("sub", sub)

    def mark_stale(self, sub: str) -> int:
        with self._lock:
            recs = [r for r in self._data.values() if r.get("sub") == sub]
            for r in recs:
                r["checked_at"] = 0
            return len(recs)

    def __len__(self) -> int:
        return len(self._data)


class SQLiteSessionStore:
    COLUMNS = {"version": "INTEGER NOT NULL DEFAULT 0", "signed_in_at": "REAL", "last_seen_at": "REAL"}

    def __init__(self, path: str) -> None:
        self.path = path
        with self._db() as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS saasbits_sessions "
                "(key TEXT PRIMARY KEY, sid TEXT, sub TEXT, record TEXT NOT NULL)"
            )
            have = {r[1] for r in db.execute("PRAGMA table_info(saasbits_sessions)")}
            for name, kind in self.COLUMNS.items():  # a file made by an older version gets the new columns
                if name not in have:
                    db.execute(f"ALTER TABLE saasbits_sessions ADD COLUMN {name} {kind}")
            db.execute("CREATE INDEX IF NOT EXISTS saasbits_sessions_sid ON saasbits_sessions (sid)")
            db.execute("CREATE INDEX IF NOT EXISTS saasbits_sessions_sub ON saasbits_sessions (sub)")

    @contextmanager
    def _db(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        try:
            yield db
        finally:
            db.close()

    def get(self, key: str) -> dict[str, Any] | None:
        with self._db() as db:
            row = db.execute("SELECT record FROM saasbits_sessions WHERE key = ?", (key,)).fetchone()
        return json.loads(row[0]) if row else None

    @staticmethod
    def _row(record: dict[str, Any]) -> tuple[Any, ...]:
        return (
            record.get("sid"),
            record.get("sub"),
            json.dumps(record),
            _version(record),
            record.get("signed_in_at"),
            record.get("last_seen_at"),
        )

    def put(self, key: str, record: dict[str, Any]) -> None:
        with self._db() as db:
            db.execute(
                "INSERT OR REPLACE INTO saasbits_sessions (key, sid, sub, record, version, signed_in_at, last_seen_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (key, *self._row(record)),
            )

    def replace(self, key: str, record: dict[str, Any], expected: int) -> bool:
        with self._db() as db:
            done = db.execute(
                "UPDATE saasbits_sessions SET sid = ?, sub = ?, record = ?, version = ?, signed_in_at = ?, "
                "last_seen_at = ? WHERE key = ? AND version = ?",
                (*self._row(record), key, expected),
            ).rowcount
        return done == 1

    def purge(self, idle_before: float, signed_in_before: float) -> int:
        with self._db() as db:
            return db.execute(
                "DELETE FROM saasbits_sessions WHERE COALESCE(last_seen_at, 0) < ? OR COALESCE(signed_in_at, 0) < ?",
                (idle_before, signed_in_before),
            ).rowcount

    def keys(self) -> list[str]:
        with self._db() as db:
            return [r[0] for r in db.execute("SELECT key FROM saasbits_sessions ORDER BY key")]

    def delete(self, key: str) -> None:
        with self._db() as db:
            db.execute("DELETE FROM saasbits_sessions WHERE key = ?", (key,))

    def delete_sid(self, sid: str) -> int:
        with self._db() as db:
            return db.execute("DELETE FROM saasbits_sessions WHERE sid = ?", (sid,)).rowcount

    def delete_sub(self, sub: str) -> int:
        with self._db() as db:
            return db.execute("DELETE FROM saasbits_sessions WHERE sub = ?", (sub,)).rowcount

    def mark_stale(self, sub: str) -> int:
        """checked_at = 0 in every record of `sub` (their tokens and version stay as they are)."""
        done = 0
        with self._db() as db:
            for key, raw in db.execute("SELECT key, record FROM saasbits_sessions WHERE sub = ?", (sub,)).fetchall():
                rec = json.loads(raw)
                rec["checked_at"] = 0
                db.execute(
                    "UPDATE saasbits_sessions SET record = ? WHERE key = ? AND record = ?", (json.dumps(rec), key, raw)
                )
                done += 1
        return done
