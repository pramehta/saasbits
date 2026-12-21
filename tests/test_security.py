"""The security rules on their own: passwords, hashes, tokens, redirects, ids and rate limits."""

import time

import pytest
from werkzeug.security import generate_password_hash

from saasbits import security
from saasbits.security import MemoryRateLimiter, PasswordError

PW = "correct horse battery"


def test_argon2id_hash_and_verify():
    h = security.hash_password(PW)
    assert h.startswith("$argon2id$")
    assert security.verify_password(h, PW) == (True, False)
    assert security.verify_password(h, "wrong") == (False, False)
    assert security.verify_password(None, PW) == (False, False)
    assert security.verify_password(h, "") == (False, False)
    assert security.verify_password(h, "x" * 1000) == (False, False)
    assert security.verify_password("garbage", PW) == (False, False)


def test_an_older_hash_verifies_and_asks_to_be_made_again():
    assert security.verify_password(generate_password_hash(PW), PW) == (True, True)
    assert security.verify_password(generate_password_hash(PW, method="pbkdf2"), PW) == (True, True)
    assert security.verify_password(generate_password_hash(PW), "nope")[0] is False


@pytest.mark.parametrize("bad", ["short", "password123", "aaaaaaaaaaaa", "1234567890", "x" * 200, "acmeaccounts2026"])
def test_weak_passwords_are_refused(bad):
    with pytest.raises(PasswordError):
        security.check_password(bad, "ann@example.com", site="Acme Accounts")


def test_password_rules_by_reason():
    with pytest.raises(PasswordError) as e:
        security.check_password("short")
    assert e.value.key == "short"
    with pytest.raises(PasswordError) as e:
        security.check_password("y" * 129)
    assert e.value.key == "long"
    for pw in ("annabel12345", "annabel@example.com"):
        with pytest.raises(PasswordError):
            security.check_password(pw, "annabel@example.com")
    security.check_password(PW, "ann@example.com", site="Acme")


def test_tokens_keep_only_a_digest():
    raw, stored = security.new_token()
    assert security.digest(raw) == stored and len(stored) == 64 and raw != stored
    assert security.new_token()[0] != raw


def test_constant_time_compare():
    assert security.same("abc", "abc")
    assert not security.same("abc", "abd")
    assert not security.same(None, "x")


def test_public_ids_are_opaque_and_unique():
    ids = {security.new_id("usr") for _ in range(500)}
    assert len(ids) == 500
    assert all(i.startswith("usr_") and len(i) <= 40 and i[4:].isalnum() for i in ids)


@pytest.mark.parametrize(
    "target,ok",
    [
        ("/account", True),
        ("/org/x?tab=1", True),
        ("//evil.example.com", False),
        ("https://evil.example.com", False),
        ("/\\evil.example.com", False),
        ("javascript:alert(1)", False),
        ("/ok\r\nSet-Cookie: x", False),
        ("", False),
        (None, False),
    ],
)
def test_safe_next(target, ok):
    assert (security.safe_next(target) is not None) is ok


def test_memory_rate_limiter():
    lim = MemoryRateLimiter(2, 0.2)
    assert not lim.blocked("k")
    lim.add("k")
    lim.add("k")
    assert lim.blocked("k") and not lim.blocked("other")
    time.sleep(0.25)
    assert not lim.blocked("k")
    lim.add("k")
    lim.add("k")
    lim.clear("k")
    assert not lim.blocked("k")
