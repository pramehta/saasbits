"""Who may do what.

Platform role
    super_admin   runs the whole service: the admin page, and any organization as if its owner. An account is a super
                  admin when the database flag is set (`saasbits make-super-admin EMAIL`, the recommended way), or
                  when its email is in SAASBITS_SUPER_ADMIN_EMAILS, is confirmed, and its password (if it has one)
                  was set at or after the confirmation: whoever chose the password must have proven the inbox. So
                  nobody becomes one by signing up with that address and waiting for the owner to confirm it.

Organization roles
    owner         everything, including other admins and owners. An organization always keeps at least one owner.
    admin         members, groups and invitations; not other admins or owners.
    group_admin   only the members of their own group: invite into it, resend or revoke those invitations, remove
                  its members. Given by an owner to someone who is in a group.
    member        belongs; no console.

Access types, as pages name them: super_admin; admin (an owner, admin or group admin of any organization); user.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

ORG_ROLES = ("owner", "admin", "group_admin", "member")
MANAGERS = ("owner", "admin", "group_admin")


def is_super_admin(user: Mapping[str, Any] | None, config_emails: Iterable[str]) -> bool:
    if not user or user.get("status") != "active":
        return False
    if user.get("is_super_admin"):
        return True
    verified = user.get("email_verified_at")
    if not verified or not user.get("email") or user["email"].lower() not in {e.lower() for e in config_emails}:
        return False
    if not user.get("password_hash"):
        return True  # no password: signed in with Google (which proved the address) or not at all
    changed = user.get("password_changed_at")
    return changed is not None and changed >= verified


def access_type(super_admin: bool, orgs: Iterable[Mapping[str, Any]] | None) -> str:
    """super_admin | admin | user, from the platform role and the account's organization roles."""
    if super_admin:
        return "super_admin"
    return "admin" if any(o.get("role") in MANAGERS for o in orgs or []) else "user"
