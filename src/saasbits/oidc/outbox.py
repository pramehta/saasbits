"""The back-channel logout outbox: notices are written to a table (backchannel_outbox) in the request that ends the
sessions, and delivered by a worker, never inside that request.

delivery   SAASBITS_BACKCHANNEL_DELIVERY: "thread" (the default outside tests: a background thread in each
           process, woken when a notice is written and every few seconds), "queue" (only written; run
           `saasbits backchannel deliver` from cron or a supervisor, e.g. every minute), or "inline" (right after
           writing, in the request: tests and very small installs).
retries    a failed delivery (no answer, or not 2xx) is tried again after 2 s, then 10 s, 20 s, 40 s ... (at most an
           hour apart), SAASBITS_BACKCHANNEL_ATTEMPTS times in all (default 8), then given up. A family-changed
           notice (a row with `family_id`) or an entitlements-changed notice (`event` = "entitlements") answered
           with 4xx is given up at once: that client does not take them.
           Every failed try is logged and in the audit log (oidc_logout_failed), so is giving up
           (oidc_logout_abandoned); a delivered notice is oidc_logout_sent (oidc_family_notice_* for family notices,
           oidc_entitlements_notice_* for entitlements notices).
dedup      an entitlements-changed notice is not written again while one for the same client and member is still
           waiting to be sent (one notice says "read it again", however many changes came first).
           A URI refused as non-public (backchannel.BlockedAddress) is given up at once.
workers    each row is claimed with an atomic update (locked for a minute), so several processes or a thread and
           the CLI never send the same notice twice at once. A logout token is made at each try (it lives 2
           minutes); a retried notice has a new `jti`.
"""

from __future__ import annotations

import logging
import os
import threading
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import insert, or_, select, update
from sqlalchemy.engine import Engine

from ..db import backchannel_outbox as box
from ..db import utcnow
from .backchannel import BlockedAddress

log = logging.getLogger(__name__)
LOCK_SECONDS = 60
POLL_SECONDS = 5.0
FIRST_RETRY_SECONDS = 2  # the first retry comes soon (a client restarting, a moment's network trouble)
RETRY_SECONDS = 10  # then 10 s, 20 s, 40 s ...
MAX_RETRY_SECONDS = 3600


def retry_after(attempt: int) -> int:
    """Seconds before the next try after `attempt` failed tries: 2, 10, 20, 40 ... (at most an hour)."""
    if attempt <= 1:
        return FIRST_RETRY_SECONDS
    return min(MAX_RETRY_SECONDS, RETRY_SECONDS * 2 ** (attempt - 2))


class Outbox:
    def __init__(
        self,
        engine: Engine,
        send: Callable[[dict[str, Any]], int],
        audit: Callable[..., None],
        attempts: int = 8,
        mode: str = "thread",
    ) -> None:
        """`send(row)` delivers one notice (-> HTTP status, or raises); `audit(event, user_id=..., detail=...)`."""
        self.engine, self.send, self.audit = engine, send, audit
        self.attempts = max(1, attempts)
        self.mode = mode
        self._wake = threading.Event()
        self._thread: threading.Thread | None = None
        self._pid = 0
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ writing
    def add(self, rows: list[dict[str, Any]]) -> list[int]:
        """Writes notices ({client_id, sub, sid, deleted, reason, family_id, event}) and has them delivered as the
        mode says. A notice with `family_id` is a family-changed notice, one with `event` an entitlements-changed
        notice: neither is a logout."""
        if not rows:
            return []
        now, ids = utcnow(), []
        with self.engine.begin() as c:
            for r in rows:
                if (
                    r.get("event")
                    and c.execute(
                        select(box.c.id).where(
                            box.c.client_id == r["client_id"],
                            box.c.sub == r["sub"],
                            box.c.event == r["event"],
                            box.c.sent_at.is_(None),
                            box.c.failed_at.is_(None),
                            box.c.attempts == 0,
                            or_(box.c.locked_until.is_(None), box.c.locked_until < now),
                        )
                    ).first()
                ):
                    continue  # one still waits to be sent: it already says "read it again"
                res = c.execute(
                    insert(box).values(
                        client_id=r["client_id"],
                        sub=r["sub"],
                        sid=r.get("sid"),
                        deleted=bool(r.get("deleted")),
                        reason=(r.get("reason") or "")[:40] or None,
                        family_id=r.get("family_id"),
                        event=r.get("event"),
                        created_at=now,
                        next_attempt_at=now,
                    )
                )
                ids.append(int(res.inserted_primary_key[0]))
        if self.mode == "inline":
            self.deliver_due(ids=ids)
        elif self.mode == "thread":
            self._start()
            self._wake.set()
        return ids

    # ------------------------------------------------------------------ reading
    def rows(self) -> list[dict[str, Any]]:
        with self.engine.connect() as c:
            return [dict(r._mapping) for r in c.execute(select(box).order_by(box.c.id))]

    def pending(self) -> list[dict[str, Any]]:
        return [r for r in self.rows() if r["sent_at"] is None and r["failed_at"] is None]

    # ------------------------------------------------------------------ delivering
    def _claim(self, row_id: int, now: datetime) -> bool:
        with self.engine.begin() as c:
            done = c.execute(
                update(box)
                .where(
                    box.c.id == row_id,
                    box.c.sent_at.is_(None),
                    box.c.failed_at.is_(None),
                    box.c.next_attempt_at <= now,
                    or_(box.c.locked_until.is_(None), box.c.locked_until < now),
                )
                .values(locked_until=now + timedelta(seconds=LOCK_SECONDS))
            ).rowcount
        return done == 1

    def deliver_due(self, now: datetime | None = None, ids: list[int] | None = None, limit: int = 200) -> int:
        """Sends every notice that is due (or only `ids`). -> how many were delivered."""
        now = now or utcnow()
        stmt = (
            select(box.c.id)
            .where(box.c.sent_at.is_(None), box.c.failed_at.is_(None), box.c.next_attempt_at <= now)
            .order_by(box.c.next_attempt_at, box.c.id)
            .limit(limit)
        )
        if ids is not None:
            stmt = stmt.where(box.c.id.in_(ids))
        with self.engine.connect() as c:
            due = [r.id for r in c.execute(stmt)]
        delivered = 0
        for row_id in due:
            if self._claim(row_id, now):
                delivered += self._deliver(row_id, now)
        return delivered

    def _deliver(self, row_id: int, now: datetime) -> int:
        with self.engine.connect() as c:
            row = dict(c.execute(select(box).where(box.c.id == row_id)).one()._mapping)
        attempt = row["attempts"] + 1
        detail = f"{row['client_id']} {row['reason'] or ''}".strip()
        who = None if row["deleted"] else row["sub"]  # a deleted account stays out of the audit log
        kind = (
            "oidc_family_notice"
            if row.get("family_id")
            else "oidc_entitlements_notice"
            if row.get("event")
            else "oidc_logout"
        )
        blocked = False
        try:
            status = int(self.send(row))
        except BlockedAddress as e:
            status, blocked = 0, True
            log.warning("back-channel logout to %s refused: %s", row["client_id"], e)
        except Exception as e:  # the client is down, slow or unreachable: try again later
            status = 0
            log.warning("back-channel logout to %s failed: %s", row["client_id"], e)
        values: dict[str, Any] = {"attempts": attempt, "last_status": status, "locked_until": None}
        if 200 <= status < 300:
            values["sent_at"] = utcnow()
            self.audit(f"{kind}_sent", user_id=who, detail=detail)
        else:
            log.warning("back-channel logout to %s answered %s (try %s of %s)", row["client_id"], status, attempt,
                        self.attempts)  # fmt: skip
            self.audit(f"{kind}_failed", user_id=who, detail=f"{detail} {status} try {attempt}")
            notice = bool(row.get("family_id") or row.get("event"))
            refused = notice and 400 <= status < 500  # the client does not take them
            if blocked or refused or attempt >= self.attempts:
                values["failed_at"] = utcnow()
                self.audit(f"{kind}_abandoned", user_id=who, detail=detail)
            else:
                wait = retry_after(attempt)
                values["next_attempt_at"] = now + timedelta(seconds=wait)
        with self.engine.begin() as c:
            c.execute(update(box).where(box.c.id == row_id).values(**values))
        return 1 if "sent_at" in values else 0

    def prune(self, now: datetime | None = None) -> int:
        """Deletes notices delivered or given up more than 30 days ago."""
        from sqlalchemy import delete

        cutoff = (now or utcnow()) - timedelta(days=30)
        with self.engine.begin() as c:
            return int(
                c.execute(delete(box).where(or_(box.c.sent_at < cutoff, box.c.failed_at < cutoff))).rowcount or 0
            )

    # ------------------------------------------------------------------ the worker thread
    def _start(self) -> None:
        """One daemon thread per process, started on first use (also after a fork: a forked worker process starts
        its own)."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive() and self._pid == os.getpid():
                return
            self._pid = os.getpid()
            self._thread = threading.Thread(target=self._run, name="saasbits-backchannel", daemon=True)
            self._thread.start()

    def _run(self) -> None:
        while True:
            self._wake.wait(POLL_SECONDS)
            self._wake.clear()
            try:
                self.deliver_due()
            except Exception:  # the database is away for a moment: the next round tries again
                log.exception("back-channel delivery round failed")
