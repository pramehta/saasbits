"""The security rules of sign-in, in one place.

Follows the OWASP cheat sheets (Password Storage, Authentication, Forgot Password) and NIST SP 800-63B:

passwords  Argon2id (m = 19 MiB, t = 2, p = 1, the OWASP floor). A hash made by an older scheme (Werkzeug's scrypt
           or pbkdf2, for accounts imported from another system) still verifies, and is replaced by an Argon2id hash
           the next time its owner signs in.
the rule   length only (10 to 128 characters), no composition rules, and not a password everyone uses, the member's
           own email or the product's name. Nobody is made to change a password on a schedule.
tokens     password-reset, email-check and invitation links carry 32 random bytes; only their SHA-256 is stored,
           each works once and for a limited time.
answers    a sign-in that fails and a reset that is asked for answer the same way whether or not the email has an
           account, and take as long.
limits     RateLimiter counts tries per key in a window. DbRateLimiter keeps them in the database (shared by every
           worker process; the default outside tests), MemoryRateLimiter in one process (tests, a single process).
           Wrong passwords are counted per email + address, per address, and per account from anywhere; reset
           mails per address, per email + address, and per email.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol
from urllib.parse import urlsplit

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from werkzeug.security import check_password_hash

MIN_PASSWORD, MAX_PASSWORD = 10, 128
CHILD_MIN_PASSWORD_FLOOR = 4  # SAASBITS_CHILD_MIN_PASSWORD is never taken below this
USERNAME = re.compile(r"^[a-z0-9][a-z0-9_.-]{2,23}$")  # a child's login name: 3 to 24, no "@", not an email
RESET_MINUTES = 60
VERIFY_MINUTES = 7 * 24 * 60
INVITE_DAYS = 14

_argon = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1)

COMMON = frozenset(
    """password password1 password12 password123 password1234 passw0rd passw0rd123 p@ssw0rd p@ssword123 1234567890
12345678910 123456789a 0123456789 1q2w3e4r5t 1q2w3e4r5t6y qwertyuiop qwertyuiop123 qwerty12345 qwerty123456
asdfghjkl1 asdfghjkl123 zxcvbnm123 1qaz2wsx3edc qazwsxedcrfv iloveyou123 iloveyou1234 letmein123 letmein1234
welcome123 welcome1234 welcome12345 admin12345 administrator changeme123 changeme1234 default123 sunshine123
princess123 football123 baseball123 basketball superman123 batman12345 trustno1234 monkey12345 dragon12345
master12345 michael123 jennifer123 abcdefghij abcdefghijk abcd123456 abc1234567 aaaaaaaaaa 1111111111
0000000000 1234512345 9876543210 0987654321 1122334455 correcthorse letmeinplease mypassword mypassword1
mypassword123 newpassword newpassword1 secret12345 google12345 facebook123 computer123 internet123 startrek123
starwars123 moneymoney""".split()  # noqa: SIM905
)


class PasswordError(ValueError):
    """Why a password is refused; .key names the wording (msg.password_<key>)."""

    def __init__(self, key: str) -> None:
        super().__init__(key)
        self.key = key


def check_password(pw: str, email: str = "", site: str = "") -> None:
    """Raises PasswordError when the password does not meet the rule."""
    if len(pw) < MIN_PASSWORD:
        raise PasswordError("short")
    if len(pw) > MAX_PASSWORD:
        raise PasswordError("long")
    low = pw.lower()
    local = (email or "").split("@")[0].lower()
    site = (site or "").lower().replace(" ", "")
    bare = low.strip("0123456789!.")
    if (
        low in COMMON
        or len(set(low)) < 4
        or low.strip("0123456789") == ""
        or (site and bare == site)
        or (len(local) >= 4 and bare == local)
        or low == (email or "").lower()
    ):
        raise PasswordError("common")


CHILD_COMMON = frozenset(
    """123456 1234567 12345678 654321 111111 000000 abcdef abc123 qwerty qwertz azerty asdfgh password iloveyou
letmein monkey dragon football princess sunshine""".split()  # noqa: SIM905
)


def clean_username(value: str | None) -> str:
    return (value or "").strip().lower()[:40]


def valid_username(name: str) -> bool:
    return bool(USERNAME.match(name))


def check_child_password(pw: str, username: str = "", minimum: int = 6) -> None:
    """A child's password, set by a parent: shorter than an adult's is allowed (`minimum`, at least
    CHILD_MIN_PASSWORD_FLOOR), but not the username, a well-known one, or one character over and over."""
    if len(pw) < max(CHILD_MIN_PASSWORD_FLOOR, minimum):
        raise PasswordError("short")
    if len(pw) > MAX_PASSWORD:
        raise PasswordError("long")
    low = pw.lower()
    if low in CHILD_COMMON or low in COMMON or len(set(low)) < 3 or (username and username.lower() in low):
        raise PasswordError("common")


def hash_password(pw: str) -> str:
    return _argon.hash(pw)


def verify_password(stored: str | None, pw: str | None) -> tuple[bool, bool]:
    """(the password is right, the hash should be made again with today's scheme)."""
    if not stored or not pw or len(pw) > MAX_PASSWORD * 4:
        return False, False
    if stored.startswith("$argon2"):
        try:
            _argon.verify(stored, pw)
        except (VerificationError, InvalidHashError):
            return False, False
        return True, _argon.check_needs_rehash(stored)
    if stored.startswith(("scrypt:", "pbkdf2:")):
        return check_password_hash(stored, pw), True
    return False, False


_DUMMY = hash_password("a password nobody has, checked so a missing account takes as long as a real one")


def burn(pw: str | None) -> None:
    """Spend the time a real check takes, for an email with no account: the answer must not come back faster."""
    verify_password(_DUMMY, pw or "x")


def new_token() -> tuple[str, str]:
    """(the token for the link, what to store): the link's token is never kept."""
    raw = secrets.token_urlsafe(32)
    return raw, digest(raw)


def digest(raw: str | None) -> str:
    return hashlib.sha256((raw or "").encode()).hexdigest()


def same(a: str | None, b: str | None) -> bool:
    """Constant-time comparison of two strings."""
    return hmac.compare_digest((a or "").encode(), (b or "").encode())


def new_id(prefix: str) -> str:
    """A stable, opaque public id such as usr_3k9...: safe to show and to use as an OpenID Connect subject."""
    return f"{prefix}_{secrets.token_urlsafe(16).replace('-', 'x').replace('_', 'y')}"


def blocked_email(email: str, domains: frozenset[str]) -> bool:
    """The address's domain, or any domain above it, is in `domains` (mail.example.net is blocked by example.net)."""
    host = email.rpartition("@")[2].strip().lower().rstrip(".")
    parts = host.split(".")
    return any(".".join(parts[i:]) in domains for i in range(len(parts) - 1))


def load_blocked_domains(listed: list[str] | None, path: str | None) -> frozenset[str]:
    """SAASBITS_BLOCKED_EMAIL_DOMAINS plus the lines of SAASBITS_BLOCKED_EMAIL_DOMAINS_FILE, lower case."""
    names = [d for d in (listed or [])]
    if path:
        for line in open(path, encoding="utf-8").read().splitlines():  # noqa: SIM115 (read at start-up)
            line = line.split("#", 1)[0].strip()
            if line:
                names.append(line)
    return frozenset(d.strip().lower().lstrip("@").rstrip(".") for d in names if d.strip())


def safe_next(target: str | None) -> str | None:
    """A redirect target only when it stays on this site: a path, never another host."""
    if not target or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return None
    if any(ord(ch) < 32 for ch in target):
        return None
    p = urlsplit(target)
    return target if not p.scheme and not p.netloc else None


_SCHEME = re.compile(r"[a-z][a-z0-9+.-]*:/+", re.IGNORECASE)
_DOMAIN = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.IGNORECASE)


def plain_text(value: str | None, limit: int = 120) -> str:
    """Text someone typed (a name, an organization's name), made safe to quote in an email: one line, no control
    characters, and nothing a mail program turns into a link ("https://", "www.example.com" become plain words)."""
    text = " ".join("".join(ch if ch.isprintable() else " " for ch in (value or "")).split())[:limit]
    text = _SCHEME.sub("", text)
    return _DOMAIN.sub(lambda m: m.group(0).replace(".", " . "), text)


class RateLimiter(Protocol):
    """At most `limit` tries per key inside `window` seconds."""

    def blocked(self, key: str) -> bool: ...

    def add(self, key: str) -> None: ...

    def clear(self, key: str) -> None: ...


class MemoryRateLimiter:
    """A RateLimiter kept in this process's memory (a restart forgets)."""

    def __init__(self, limit: int, window: float) -> None:
        self.limit, self.window = limit, window
        self._tries: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def _trim(self, key: str, now: float) -> deque[float]:
        q = self._tries[key]
        while q and now - q[0] > self.window:
            q.popleft()
        return q

    def blocked(self, key: str) -> bool:
        with self._lock:
            return len(self._trim(key, time.time())) >= self.limit

    def add(self, key: str) -> None:
        with self._lock:
            now = time.time()
            self._trim(key, now).append(now)

    def clear(self, key: str) -> None:
        with self._lock:
            self._tries.pop(key, None)


class DbRateLimiter:
    """A RateLimiter kept in the database (table rate_limit_hits), so every worker process counts the same tries.
    Only a SHA-256 of each key (an email, an address) is stored; old tries are deleted as new ones come in, and
    by `saasbits oidc prune`."""

    def __init__(self, engine: Any, name: str, limit: int, window: float) -> None:
        self.engine, self.name, self.limit, self.window = engine, name[:40], limit, window

    def _since(self) -> datetime:
        return datetime.now(UTC) - timedelta(seconds=self.window)

    def blocked(self, key: str) -> bool:
        from sqlalchemy import func, select

        from .db import rate_limit_hits as t

        with self.engine.connect() as c:
            n = c.execute(
                select(func.count()).where(t.c.name == self.name, t.c.key_hash == digest(key), t.c.at > self._since())
            ).scalar_one()
        return int(n) >= self.limit

    def add(self, key: str) -> None:
        from sqlalchemy import delete, insert

        from .db import rate_limit_hits as t

        h = digest(key)
        with self.engine.begin() as c:
            c.execute(delete(t).where(t.c.name == self.name, t.c.key_hash == h, t.c.at <= self._since()))
            c.execute(insert(t).values(name=self.name, key_hash=h, at=datetime.now(UTC)))

    def clear(self, key: str) -> None:
        from sqlalchemy import delete

        from .db import rate_limit_hits as t

        with self.engine.begin() as c:
            c.execute(delete(t).where(t.c.name == self.name, t.c.key_hash == digest(key)))


def prune_rate_limits(engine: Any, older_than_seconds: int = 2 * 86400) -> int:
    """Deletes tries older than any window (the longest default window is a day)."""
    from sqlalchemy import delete

    from .db import rate_limit_hits as t

    cutoff = datetime.now(UTC) - timedelta(seconds=older_than_seconds)
    with engine.begin() as c:
        return int(c.execute(delete(t).where(t.c.at < cutoff)).rowcount or 0)


# name -> (limit, window seconds). A deployment can change these through app.config["SAASBITS_RATE_LIMITS"].
DEFAULT_LIMITS: dict[str, tuple[int, int]] = {
    "login": (5, 15 * 60),  # failed sign-ins per email + address
    "login_ip": (50, 15 * 60),  # failed sign-ins per address
    "login_email": (30, 60 * 60),  # failed sign-ins per account, from anywhere (a reset clears it)
    "signup_ip": (10, 60 * 60),
    "reset_email_ip": (3, 60 * 60),  # reset mails per email + address
    "reset_email": (10, 60 * 60),  # reset mails per email, from anywhere (the newest link mailed keeps working)
    "reset_ip": (10, 60 * 60),
    "verify_user": (3, 60 * 60),
    "invite_user": (20, 60 * 60),  # invitation mails sent per member
    "child_login": (5, 15 * 60),  # failed child sign-ins per username + address
    "family_invite": (10, 60 * 60),  # co-parent invitation mails sent per parent
}
