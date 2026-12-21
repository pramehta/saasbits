"""View as (viewas.py, applied in library mode by embed.py): a super admin sees the product as a role or a member."""

from __future__ import annotations

from typing import Any

from flask import render_template_string, request

import test_embed
from conftest import BOSS
from saasbits_flask import viewing_as
from test_embed import A, sign_in

host, lib = test_embed.host, test_embed.lib  # the library-mode fixtures


def _app_with_page(env: Any) -> None:
    @env.host.route("/page", methods=["GET", "POST"])
    def page() -> Any:
        if request.method == "POST":
            return "changed"
        return render_template_string("{{ saasbits_view_as() }}|{{ acting }}", acting=viewing_as())


def _switch(b: Any, **form: Any) -> Any:
    return b.post(A + "/admin/view-as", next="/page", **form)


def test_view_as_a_plan_changes_what_the_product_sees(lib):
    env = lib
    _app_with_page(env)
    env.user(BOSS)
    boss = sign_in(env, BOSS)
    assert boss.me()["ent"]["unlimited"] is True and "super_admin" in boss.me()["ent"]["roles"]["platform"]
    assert "Super admin: view as" in boss.text("/page")  # the picker, for a super admin
    r = _switch(boss, **{"as": "plan:pro"})
    assert r.status_code == 302 and r.headers["Location"] == "/page"
    me = boss.me()
    assert me["share"] is True and me["per_month"] == 100 and me["ent"]["roles"]["platform"] == []
    assert me["user"]["email"] == BOSS  # still their own account
    assert "You are viewing Acme Notes as: Pro" in boss.text("/page")
    _switch(boss, **{"as": "plan:free"})
    assert boss.me()["share"] is False
    _switch(boss, stop="1")
    assert boss.me()["ent"]["unlimited"] is True and "None" in boss.text("/page")
    events = list(env.events())
    assert events.count("view_as") == 2 and "view_as_stop" in events


def test_view_as_guest_is_signed_out(lib):
    env = lib
    env.user(BOSS)
    boss = sign_in(env, BOSS)
    _switch(boss, **{"as": "guest"})
    assert boss.me()["user"] is None
    assert boss.get("/private").status_code == 302  # sent to sign in, as a visitor is


def test_view_as_a_member_is_their_view_and_read_only(lib):
    env = lib
    _app_with_page(env)
    ann = env.user("ann@example.com", name="Ann")
    env.svc.catalog.assign("pro", user_id=ann)
    env.user(BOSS)
    boss = sign_in(env, BOSS)
    _switch(boss, user=ann)
    me = boss.me()
    assert me["user"]["sub"] == ann and me["personal_plan"] == "pro"
    assert "You are viewing Acme Notes as Ann. Read-only" in boss.text("/page")
    assert boss.c.post("/page").status_code == 403  # the product's own routes refuse changes
    _switch(boss, stop="1")
    assert boss.me()["user"]["email"] == BOSS and boss.c.post("/page").get_data(as_text=True) == "changed"
    assert "view_as_person" in env.events()


def test_only_super_admins_can_view_as_and_never_as_another_super_admin(lib):
    env = lib
    _app_with_page(env)
    ann = env.user("ann@example.com", name="Ann")
    env.user(BOSS)
    other = env.user("root@example.com")
    env.store.user_update(other, is_super_admin=True)
    member = sign_in(env, "ann@example.com")
    assert "view as" not in member.text("/page").lower()  # no picker for members
    assert _switch(member, **{"as": "plan:pro"}).status_code == 404
    boss = sign_in(env, BOSS)
    me_id = env.store.user_by_email(BOSS)["id"]
    for form in ({"user": other}, {"user": me_id}, {"user": "nobody"}, {"as": "plan:ghost"}, {"as": "role:ghost"}):
        assert _switch(boss, **form).status_code == 400, form
    assert boss.me()["ent"]["unlimited"] is True
    assert ann  # a member is a valid target, checked above


def test_a_session_whose_admin_rights_are_gone_stops_viewing_as(lib):
    env = lib
    ann = env.user("ann@example.com", name="Ann")
    env.user(BOSS)
    boss = sign_in(env, BOSS)
    _switch(boss, user=ann)
    assert boss.me()["user"]["sub"] == ann
    # no restart needed: rights are read on every request
    env.ext.accounts.config["SAASBITS_SUPER_ADMIN_EMAILS"] = []
    assert boss.me()["user"]["email"] == BOSS  # their own view again, with no admin powers


def test_the_console_offers_view_as_in_library_mode(lib):
    env = lib
    ann = env.user("ann@example.com", name="Ann")
    env.user(BOSS)
    boss = sign_in(env, BOSS)
    page = boss.text(A + "/admin/product/notes?view=members")
    assert "View as (read-only)" in page and f'value="{ann}"' in page and "Pro plan" in page
    r = boss.post(A + "/admin/view-as", user=ann, next="/")
    assert r.headers["Location"] == "/" and boss.me()["user"]["sub"] == ann
