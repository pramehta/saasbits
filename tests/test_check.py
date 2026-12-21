"""`saasbits check`: version, schema, settings and the product file, before an upgraded install starts."""

import json
import re
from pathlib import Path

from sqlalchemy import text

from conftest import NOTES
from saasbits import check
from saasbits.db import make_engine, upgrade

ROOT = Path(__file__).resolve().parent.parent


def test_every_setting_the_code_reads_is_known():
    """A new setting must be added to config.SETTINGS (or check.EXTRA_SETTINGS), or `check` would call it a typo."""
    used = set()
    for folder in (ROOT / "src", ROOT / "clients" / "flask" / "src"):
        for f in folder.rglob("*.py"):
            used |= set(re.findall(r'"(SAASBITS_[A-Z0-9_]+)"', f.read_text()))
    assert used - check.known_settings() == set()


def test_schema_states(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'a.db'}")
    assert check.schema(engine).level == "error" and "db upgrade" in check.schema(engine).text  # empty
    upgrade(engine, "0007")
    assert "needs migrations" in check.schema(engine).text
    upgrade(engine)
    assert check.schema(engine).level == "ok"
    with engine.begin() as c:
        c.execute(text("UPDATE alembic_version SET version_num = '9999'"))
    assert "newer than saasbits" in check.schema(engine).text  # the package was downgraded, the database was not


def test_unknown_and_deprecated_settings(monkeypatch):
    assert check.settings(["SAASBITS_BRAND_NAME", "OTHER"])[0].level == "ok"
    bad = check.settings(["SAASBITS_BRAND_NMAE"])
    assert bad[0].level == "error" and "typo" in bad[0].text
    monkeypatch.setitem(check.DEPRECATED, "SAASBITS_OLD", "renamed SAASBITS_NEW in 2.0")
    assert check.settings(["SAASBITS_OLD"])[0].level == "warning"


def test_product_file_is_checked_without_saving(tmp_path):
    good = tmp_path / "saasbits.product.json"
    plans = [
        {"id": "free", "name": "Free", "for": "person", "features": ["notes:notes.basic", "chat:chat"]},
        {"id": "pro", "name": "Pro", "for": "person", "includes": "free", "prices": {"currency": "usd", "month": 900}},
    ]
    good.write_text(json.dumps({"product": NOTES, "plans": plans}))
    assert check.product_file(good).level == "ok"
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"product": NOTES, "plans": [{**plans[1], "prices": {"currency": "US", "month": 1}}]}))
    assert check.product_file(bad).level == "error"


def test_run_and_the_cli(env, monkeypatch, tmp_path):
    findings = check.run(env.store.engine, env.app.config, environ={"SAASBITS_BRANDNAME": "x"})
    assert check.failed(findings) and any("SAASBITS_BRANDNAME" in f.text for f in findings)
    monkeypatch.delenv("SAASBITS_BRANDNAME", raising=False)
    result = env.app.test_cli_runner().invoke(args=["check"])
    assert "saasbits" in result.output and "database schema is current" in result.output
