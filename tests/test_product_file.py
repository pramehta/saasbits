"""The product file (saasbits.product.json): a product's manifest and plans, applied when it changes; exported from
the console."""

import json

from conftest import CHAT, NOTES, with_plans


def _file(tmp_path, plans, product=NOTES):
    path = tmp_path / "saasbits.product.json"
    path.write_text(json.dumps({"product": product, "plans": plans}))
    return path


FREE = {"id": "free", "name": "Free", "for": "person", "tier": "free", "features": ["notes:notes.basic"]}
PRO = {
    "id": "pro",
    "name": "Pro",
    "for": "person",
    "tier": "pro",
    "includes": "free",
    "features": ["notes:notes.share"],
    "prices": {"currency": "usd", "month": 1000},
    "public": True,
}


def test_the_file_is_applied_when_it_changes_and_console_edits_last_until_then(env, tmp_path):
    cat = env.svc.catalog
    path = _file(tmp_path, [PRO, FREE])  # out of order on purpose: included plans go first
    assert cat.load_product_file(path) is True
    assert cat.product("notes") and cat.plan_docs()["pro"]["prices"]["month"] == 1000
    assert cat.product_rows()[0]["source"] == "file"
    # a console edit...
    cat.save_plan({**cat.plan_docs()["pro"], "prices": {"currency": "usd", "month": 1200}})
    assert cat.load_product_file(path) is False  # ...stays: the file has not changed
    assert cat.plan_docs()["pro"]["prices"]["month"] == 1200
    path.write_text(
        json.dumps({"product": NOTES, "plans": [FREE, {**PRO, "prices": {"currency": "usd", "month": 900}}]})
    )
    assert cat.load_product_file(path) is True  # a new file is deployed
    assert cat.plan_docs()["pro"]["prices"]["month"] == 900
    assert "product_file_applied" in env.events()


def test_a_product_from_the_file_cannot_be_replaced_in_the_console(env, tmp_path):
    import pytest

    from saasbits.plans import CatalogError

    cat = env.svc.catalog
    cat.load_product_file(_file(tmp_path, [FREE]))
    with pytest.raises(CatalogError):
        cat.register(NOTES)
    with pytest.raises(CatalogError):
        cat.remove_product("notes")


def test_a_bad_file_is_refused(env, tmp_path):
    import pytest

    from saasbits.plans import CatalogError

    bad = tmp_path / "x.json"
    bad.write_text(json.dumps({"product": NOTES, "plans": [], "extra": 1}))
    with pytest.raises(CatalogError):
        env.svc.catalog.load_product_file(bad)


def test_export_round_trips(env, tmp_path):
    with_plans(env)
    env.user("boss@example.com")
    boss = env.login("boss@example.com")
    r = boss.get("/admin/product/notes/file")
    assert r.status_code == 200 and "saasbits.product.json" in r.headers["Content-Disposition"]
    doc = r.get_json()
    ids = [p["id"] for p in doc["plans"]]
    assert doc["product"]["id"] == "notes" and ids.index("free") < ids.index("pro")
    path = tmp_path / "saasbits.product.json"
    path.write_bytes(r.get_data())
    env.store.empty()  # a fresh install of the same product
    env.svc.catalog.register(CHAT)  # the free plan also gives a feature of another product this install has
    assert env.svc.catalog.load_product_file(path) is True
    assert set(ids) <= set(env.svc.catalog.plan_docs())


def test_a_fresh_library_install_applies_the_product_file_on_first_start(tmp_path):
    """With SAASBITS_AUTO_MIGRATE the tables appear during start-up, after create_app tried the file: it must still
    be applied then, not only on the next start."""
    from flask import Flask

    from saasbits.embed import SaasbitsEmbedded
    from saasbits.mail import MemoryMailer

    path = _file(tmp_path, [FREE, PRO])
    app = Flask("fresh")
    app.config.update(
        SECRET_KEY="k",
        TESTING=True,
        SAASBITS_PRODUCT="notes",
        SAASBITS_DATABASE_URL=f"sqlite:///{tmp_path / 'fresh.db'}",
        SAASBITS_AUTO_MIGRATE=True,
        SAASBITS_PRODUCT_FILE=str(path),
        SAASBITS_ACCOUNTS_CONFIG={"SAASBITS_MAILER": MemoryMailer(), "SAASBITS_ENV_FILE": "/nonexistent"},
    )
    ext = SaasbitsEmbedded(app)
    try:
        assert ext.catalog.product("notes") is not None
        assert set(ext.catalog.plan_docs()) == {"free", "pro"}
    finally:
        ext.store.engine.dispose()
