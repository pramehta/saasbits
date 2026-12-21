"""saasbits.testing: the helpers products use in their own test suites. Their API is part of the public contract."""

from flask import jsonify

import test_embed
from saasbits.testing import check_product, member, sign_in
from saasbits_flask import has, role

host, lib = test_embed.host, test_embed.lib  # the library-mode fixtures


def test_check_product_passes_for_a_healthy_product(lib):
    assert check_product(lib.host) == []


def test_check_product_names_what_is_wrong(host):
    env = host()  # no manifest for the product
    assert any("has no manifest" in p for p in check_product(env.host))
    env.host.config["SAASBITS_SHAR_ED"] = "typo"
    assert any("SAASBITS_SHAR_ED" in p for p in check_product(env.host))


def test_member_and_sign_in(lib):
    app = lib.host

    @app.get("/can")
    def can():
        return jsonify(share=has("notes.share"), editor=role("editor"))

    member(app, "ann@example.com", plan="pro", product_roles=("editor",))
    browser = sign_in(app.test_client(), app, "ann@example.com")
    assert browser.get("/can").get_json() == {"share": True, "editor": True}
    boss = member(app, "root@example.com", super_admin=True)
    assert lib.store.user(boss)["is_super_admin"] is True
    assert member(app, "ann@example.com") == lib.store.user_by_email("ann@example.com")["id"]  # found, not doubled
