"""Organizations: the console of members, roles, groups and invitations, and the invitation page.

Who may do what is in roles.py. In short: an owner does everything; an admin manages members, groups and invitations
but not other admins or owners; a group admin manages only their own group's members and invitations (and a group
admin without a group manages nothing); a member has no console. A super admin manages any organization as its owner.
An organization always keeps at least one owner.
"""

from __future__ import annotations

import re
from typing import Any

from flask import Blueprint, abort, current_app, flash, g, redirect, render_template, request, session, url_for

from .. import security
from ..db import utcnow
from ..roles import MANAGERS, ORG_ROLES
from ..web import _, audit, is_super_admin, limiter, link, login_required, send_mail, svc
from .auth import valid_email

bp = Blueprint("orgs", __name__)


def org_for(org_id: str, need: str = "admin") -> tuple[dict[str, Any], str, str | None]:
    """(the organization, this member's role, the group a group admin is limited to), or a 404 / 403."""
    store = svc().store
    org = store.org(org_id) or abort(404)
    m = store.org_member(org_id, g.user["id"])
    role = "owner" if is_super_admin() else (m["role"] if m else None)
    if role is None or (need == "admin" and role == "member") or (need == "owner" and role != "owner"):
        abort(403)
    if role == "group_admin" and not m["group_id"]:  # type: ignore[index]
        abort(403)
    return org, role, (m["group_id"] if role == "group_admin" else None)  # type: ignore[index]


def seats_left(org: dict[str, Any]) -> int | None:
    if org["seats"] is None:
        return None
    return org["seats"] - svc().store.seats_used(org["id"])


def inviter() -> str:
    """How an invitation names the person who sent it: their name as plain words (no links), else their address
    (confirmed: only accounts with a confirmed address send invitations)."""
    return security.plain_text(g.user["name"]) or g.user["email"]


def invites_blocked() -> bool:
    """This member has sent too many invitations: in the last hour (invite_user), or today
    (SAASBITS_INVITES_PER_DAY)."""
    return limiter("invite_user").blocked(g.user["id"]) or limiter("invite_day").blocked(g.user["id"])


def send_invite(org: dict[str, Any], email: str, role: str, group_id: str | None) -> None:
    """The subject carries only the product's name; the organization's and the inviter's names (typed by people)
    are quoted in the body as plain words."""
    raw, h = security.new_token()
    svc().store.invite_add(org["id"], email, role, group_id, h, g.user["id"], security.INVITE_DAYS)
    limiter("invite_user").add(g.user["id"])
    limiter("invite_day").add(g.user["id"])
    send_mail(
        email,
        "invite",
        org=security.plain_text(org["name"]),
        by=inviter(),
        link=link("orgs.invite_open", token=raw),
        days=security.INVITE_DAYS,
    )


def verified_or_say() -> bool:
    """Creating organizations and inviting people need a confirmed email address."""
    if g.user["email_verified_at"]:
        return True
    flash(_("msg.verify_first"), "error")
    return False


def _back(org_id: str, anchor: str) -> Any:
    return redirect(url_for("orgs.console", org_id=org_id) + f"#{anchor}")


@bp.route("/orgs/new", methods=["GET", "POST"])
@login_required
def create() -> Any:
    if not current_app.config["SAASBITS_ALLOW_ORG_CREATE"] and not is_super_admin():
        abort(404)
    if request.method == "POST":
        name = (request.form.get("name") or "").strip()[:120]
        if not verified_or_say():
            return render_template("org_new.html"), 403
        if not name:
            flash(_("msg.org_needs_name"), "error")
            return render_template("org_new.html"), 400
        store = svc().store
        oid = store.org_create(name, None, g.user["id"])
        store.org_join(oid, g.user["id"], "owner")
        audit("org_created", actor_id=g.user["id"], user_id=g.user["id"], org_id=oid)
        flash(_("msg.org_created", org=name), "ok")
        return redirect(url_for("orgs.console", org_id=oid))
    return render_template("org_new.html")


@bp.get("/org/<org_id>")
@login_required
def console(org_id: str) -> Any:
    org, role, group = org_for(org_id)
    store = svc().store
    members, groups, invites = store.org_members(org_id), store.org_groups(org_id), store.invites_open(org_id)
    if group:  # a group admin sees their own group only
        members = [m for m in members if m["group_id"] == group]
        groups = [gr for gr in groups if gr["id"] == group]
        invites = [i for i in invites if i["group_id"] == group]
    return render_template(
        "org.html",
        org=org,
        role=role,
        my_group=group,
        members=members,
        groups=groups,
        invites=invites,
        seats_left=seats_left(org),
        log=store.audit_rows(50, org_id=org_id) if role == "owner" else [],
        roles=ORG_ROLES,
    )


@bp.post("/org/<org_id>/settings")
@login_required
def settings(org_id: str) -> Any:
    org, _role, _group = org_for(org_id, need="owner")
    name = (request.form.get("name") or "").strip()[:120]
    if not name:
        flash(_("msg.org_needs_name"), "error")
    else:
        svc().store.org_update(org_id, name=name)
        audit("org_changed", actor_id=g.user["id"], org_id=org_id, detail="name")
        flash(_("msg.saved"), "ok")
    return _back(org_id, "settings")


@bp.post("/org/<org_id>/invite")
@login_required
def invite(org_id: str) -> Any:
    org, role, group = org_for(org_id)
    store = svc().store
    if not verified_or_say():
        return _back(org_id, "invitations")
    if org["status"] != "active":
        flash(_("msg.org_suspended"), "error")
        return _back(org_id, "invitations")
    as_role = request.form.get("role") if request.form.get("role") in ("admin", "member") else "member"
    if as_role == "admin" and role != "owner":
        as_role = "member"
    gid = request.form.get("group_id") or None
    gid = gid if store.org_group(org_id, gid) else None
    if group:  # a group admin invites members into their own group only
        as_role, gid = "member", group
    emails = list(dict.fromkeys(e.lower() for e in re.split(r"[\s,;]+", request.form.get("emails") or "") if e))
    good = [e for e in emails if valid_email(e)]
    already = {m["email"].lower() for m in store.org_members(org_id)}
    fresh = [e for e in good if e not in already]
    left = seats_left(org)
    room = None if left is None else left + sum(1 for i in store.invites_open(org_id) if i["email"] in fresh)
    if not fresh:
        flash(_("msg.invite_none"), "error")
    elif room is not None and len(fresh) > room:  # inviting someone again does not take another seat
        flash(_("msg.invite_no_seats", left=max(0, room)), "error")
    elif invites_blocked():
        flash(_("msg.too_many_attempts"), "error")
    else:
        done = 0
        for e in fresh:
            if invites_blocked():
                break
            send_invite(org, e, as_role, gid)
            done += 1
        audit("invited", actor_id=g.user["id"], org_id=org_id, detail=f"{done} as {as_role}")
        flash(_("msg.invited", count=done), "ok")
        if done < len(fresh):
            flash(_("msg.invite_cap", n=len(fresh) - done), "error")
    return _back(org_id, "invitations")


@bp.post("/org/<org_id>/invite/<int:invite_id>/<action>")
@login_required
def invite_action(org_id: str, invite_id: int, action: str) -> Any:
    org, _role, group = org_for(org_id)
    store = svc().store
    inv = next(
        (i for i in store.invites_open(org_id) if i["id"] == invite_id and (not group or i["group_id"] == group)), None
    ) or abort(404)
    if action == "revoke":
        store.invite_close(invite_id, accepted=False)
        audit("invite_revoked", actor_id=g.user["id"], org_id=org_id)
        flash(_("msg.invite_revoked"), "ok")
    elif action == "resend":
        if invites_blocked():
            flash(_("msg.too_many_attempts"), "error")
        elif verified_or_say():
            send_invite(org, inv["email"], inv["role"], inv["group_id"])
            flash(_("msg.invited", count=1), "ok")
    else:
        abort(404)
    return _back(org_id, "invitations")


@bp.post("/org/<org_id>/member/<user_id>")
@login_required
def member(org_id: str, user_id: str) -> Any:
    _org, role, group = org_for(org_id)
    store = svc().store
    m = store.org_member(org_id, user_id) or abort(404)
    owners = store.org_owner_count(org_id)
    act = request.form.get("action")
    if m["role"] in MANAGERS and role != "owner":  # an admin manages members, not other admins
        abort(403)
    if group and (m["group_id"] != group or act != "remove"):  # a group admin: only removing members of their group
        abort(403)
    if act == "role":
        new = request.form.get("role")
        if new not in ORG_ROLES or (new != "member" and role != "owner"):
            abort(403)
        if new == "group_admin" and not m["group_id"]:
            flash(_("msg.group_admin_needs_group"), "error")
        elif m["role"] == "owner" and new != "owner" and owners < 2:
            flash(_("msg.last_owner"), "error")
        else:
            store.org_member_set(org_id, user_id, role=new)
            audit("role_changed", actor_id=g.user["id"], user_id=user_id, org_id=org_id, detail=new)
            flash(_("msg.saved"), "ok")
    elif act == "group":
        gid = request.form.get("group_id") or None
        gid = gid if store.org_group(org_id, gid) else None
        if m["role"] == "group_admin" and not gid:
            flash(_("msg.group_admin_needs_group"), "error")
        else:
            store.org_member_set(org_id, user_id, group_id=gid)
            audit("group_changed", actor_id=g.user["id"], user_id=user_id, org_id=org_id)
            flash(_("msg.saved"), "ok")
    elif act == "remove":
        if m["role"] == "owner" and owners < 2:
            flash(_("msg.last_owner"), "error")
        else:
            store.org_leave(org_id, user_id)
            audit("member_removed", actor_id=g.user["id"], user_id=user_id, org_id=org_id)
            flash(_("msg.member_removed"), "ok")
    else:
        abort(404)
    return _back(org_id, "members")


@bp.post("/org/<org_id>/group")
@login_required
def group_edit(org_id: str) -> Any:
    _org, _role, group = org_for(org_id)
    if group:  # groups are made and removed by the organization's admins
        abort(403)
    store = svc().store
    name, drop = (request.form.get("name") or "").strip()[:60], request.form.get("drop")
    if drop:
        if store.org_group_drop(org_id, drop):
            audit("group_removed", actor_id=g.user["id"], org_id=org_id)
    elif name:
        store.org_group_add(org_id, name)
        audit("group_added", actor_id=g.user["id"], org_id=org_id, detail=name)
    flash(_("msg.saved"), "ok")
    return _back(org_id, "groups")


@bp.route("/invite/<token>", methods=["GET", "POST"])
def invite_open(token: str) -> Any:
    """An organization's invitation link."""
    store = svc().store
    inv = store.invite_by_token(security.digest(token))
    if inv and inv["org_id"] is None:  # an invitation to sign up, not to an organization
        return redirect(url_for("auth.join", token=token))
    return _invitation(inv, here=url_for("orgs.invite_open", token=token), signup=url_for("auth.signup", invite=token))


@bp.route("/invite/continue", methods=["GET", "POST"])
def invite_continue() -> Any:
    """The invitation this browser came with, after signing up or in on the way (the session keeps only the
    token's SHA-256, never the token)."""
    h = str(session.get("invite_h") or "")
    inv = svc().store.invite_by_token(h) if h else None
    if not inv or inv["org_id"] is None:
        session.pop("invite_h", None)
        return render_template("invite.html", bad=True), 410
    return _invitation(inv, here=url_for("orgs.invite_continue"), signup=url_for("auth.signup"))


def _invitation(inv: dict[str, Any] | None, here: str, signup: str) -> Any:
    store = svc().store
    org = store.org(inv["org_id"]) if inv else None
    if not inv or not org or org["status"] != "active":
        return render_template("invite.html", bad=True), 410
    mine = bool(g.user) and security.same((g.user["email"] or "").lower(), inv["email"].lower())
    if request.method == "POST":
        if not mine:
            abort(403)
        if not store.invite_close(inv["id"], accepted=True):
            return render_template("invite.html", bad=True), 410
        session.pop("invite_h", None)
        store.org_join(org["id"], g.user["id"], inv["role"], inv["group_id"])
        if not g.user["email_verified_at"]:  # the invitation reached their inbox: the address is theirs
            store.user_update(g.user["id"], email_verified_at=utcnow())
        audit("joined", actor_id=g.user["id"], user_id=g.user["id"], org_id=org["id"], detail=inv["role"])
        flash(_("msg.joined_org", org=org["name"]), "ok")
        return redirect(
            url_for("orgs.console", org_id=org["id"]) if inv["role"] != "member" else url_for("account.page")
        )
    return render_template("invite.html", bad=False, org=org, inv=inv, mine=mine, here=here, signup=signup)
