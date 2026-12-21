"""The importer for the common "packages" file shape (`saasbits import-plans`), with a neutral example file."""

import json
from pathlib import Path

import pytest

from saasbits.importer import PackagesError, convert, run
from saasbits.plans import CatalogError

FIXTURE = Path(__file__).parent / "fixtures" / "acme_packages.json"
EVERY_MARKET = ["N1", "N2", "S1", "S2"]

# What each package gives, worked out by hand from the file's own rules: features and markets/instruments add up
# along "includes"; limits replace the included package's name by name.
EXPECTED = {
    "free": {
        "acme": ["notes.basic", "reports"],
        "garden": ["garden"],
        "tier": "free",
        "markets": ["N1"],
        "instruments": ["book"],
        "runs": 2,
        "formats": ["pdf"],
        "plots": 1,
    },
    "pro": {
        "acme": ["notes.basic", "notes.share", "notes.export", "reports"],
        "garden": ["garden", "garden.north"],
        "tier": "pro",
        "markets": ["N1", "N2"],
        "instruments": ["book", "video"],
        "runs": 10,
        "formats": ["pdf", "csv"],
        "plots": 5,
    },
    "elite": {
        "acme": ["notes.basic", "notes.share", "notes.export", "reports"],
        "garden": ["garden", "garden.north", "garden.world"],
        "tier": "elite",
        "markets": EVERY_MARKET,
        "instruments": ["book", "video", "audio"],
        "runs": 50,
        "formats": ["pdf", "csv"],
        "plots": 5,
    },
    "classroom": {
        "acme": ["notes.basic", "reports", "team.console"],
        "garden": ["garden"],
        "tier": "pro",
        "markets": ["N1", "S1"],
        "instruments": ["book", "audio"],
        "runs": 4,
        "formats": ["xls"],
        "plots": 1,
    },
    "company": {
        "acme": ["notes.basic", "notes.share", "notes.export", "reports", "team.console"],
        "garden": ["garden", "garden.north"],
        "tier": "pro",
        "markets": ["N1", "N2"],
        "instruments": ["book", "video"],
        "runs": 10,
        "formats": ["pdf", "csv"],
        "plots": 5,
    },
}


def imported(make, **config):
    env = make(SAASBITS_DEFAULT_PLAN="", **config)
    run(env.svc.catalog, json.loads(FIXTURE.read_text()), "acme", {"garden": "garden"}, "Acme Suite")
    return env


def holder(env, plan):
    """A member who holds just this plan (personally, or through an organization)."""
    cat, store = env.svc.catalog, env.store
    uid = env.user(f"{plan}@example.com")
    if cat.plan_docs()[plan]["for"] == "person":
        cat.assign(plan, user_id=uid)
    else:
        oid = store.org_create(plan, None, None)
        store.org_join(oid, uid)
        cat.assign(plan, org_id=oid)
    return store.user(uid)


def test_convert_splits_products_and_names_limits():
    manifests, plans, notes = convert(json.loads(FIXTURE.read_text()), "acme", {"garden": "garden"})
    by_id = {m["id"]: m for m in manifests}
    assert by_id["garden"]["features"] == ["garden", "garden.north", "garden.world"]
    assert "garden" not in by_id["acme"]["features"]
    assert by_id["acme"]["limits"]["markets"] == {"kind": "list", "values": EVERY_MARKET}
    assert by_id["acme"]["limits"]["instruments"]["values"] == ["book", "video", "audio"]
    assert by_id["acme"]["limits"]["reports.formats"] == {"kind": "list", "feature": "reports"}
    assert by_id["garden"]["limits"] == {"garden.plots": {"kind": "number", "feature": "garden"}}
    assert [p["id"] for p in plans].index("free") < [p["id"] for p in plans].index("pro")
    assert any('"pages"' in n for n in notes)


def test_every_package_gives_what_it_gave_before(make):
    env = imported(make)
    cat = env.svc.catalog
    assert cat.product("acme").name == "Acme Suite" and cat.product("garden").name == "garden"
    assert cat.plan_docs()["classroom"]["seats"] == 30
    for plan, want in EXPECTED.items():
        user = holder(env, plan)
        acme, garden = cat.entitlements(user, "acme"), cat.entitlements(user, "garden")
        assert acme["features"] == want["acme"], plan
        assert garden["features"] == want["garden"], plan
        assert acme["tier"] == want["tier"], plan
        assert acme["limits"]["markets"] == want["markets"], plan
        assert acme["limits"]["instruments"] == want["instruments"], plan
        assert acme["limits"]["reports.runs_per_day"] == want["runs"], plan
        assert acme["limits"]["reports.formats"] == want["formats"], plan
        assert garden["limits"]["garden.plots"] == want["plots"], plan


def test_several_packages_together(make):
    env = imported(make)
    cat, store = env.svc.catalog, env.store
    user = holder(env, "classroom")
    cat.assign("free", user_id=user["id"])
    e = cat.entitlements(user, "acme")
    assert e["limits"]["reports.runs_per_day"] == 4  # the largest
    assert e["limits"]["reports.formats"] == ["pdf", "xls"]  # every item
    assert e["limits"]["markets"] == ["N1", "S1"] and e["tier"] == "pro"
    cat.assign("elite", user_id=user["id"])
    e = cat.entitlements(store.user(user["id"]), "acme")
    assert e["tier"] == "elite" and e["limits"]["markets"] == EVERY_MARKET


def test_import_again_changes_only_what_changed(make):
    env = imported(make)
    run(env.svc.catalog, json.loads(FIXTURE.read_text()), "acme", {"garden": "garden"}, "Acme Suite")
    assert {r["version"] for r in env.store.plans().values()} == {1}
    assert env.store.plan_history("pro")[0]["action"] == "imported"


@pytest.mark.parametrize(
    ("change", "error"),
    [
        ({"features": "x"}, PackagesError),
        ({"packages": {}}, PackagesError),
        ({"packages": {"a": {"for": "person", "includes": "ghost"}}}, PackagesError),
        ({"packages": {"a": {"for": "person", "includes": "a"}}}, PackagesError),
        ({"packages": {"a": {"for": "person", "limits": {"ghost": {"x": 1}}}}}, PackagesError),
        ({"packages": {"a": {"for": "people"}}}, CatalogError),
        ({"packages": {"a": {"for": "person", "tier": "gold"}}}, CatalogError),
    ],
)
def test_bad_files_are_refused(make, change, error):
    env = make()
    doc = {**json.loads(FIXTURE.read_text()), **change}
    with pytest.raises(error):
        run(env.svc.catalog, doc, "acme")
    assert not env.store.products() and not env.store.plans()  # nothing half-imported


def test_command_line(env, tmp_path):
    runner = env.app.test_cli_runner()
    r = runner.invoke(args=["import-plans", str(FIXTURE), "--product", "acme", "--split", "garden=garden", "--dry-run"])
    assert r.exit_code == 0, r.output
    assert json.loads(r.stdout)["plans"][0]["id"] == "free" and not env.store.plans()
    r = runner.invoke(args=["import-plans", str(FIXTURE), "--product", "acme", "--split", "garden=garden"])
    assert r.exit_code == 0, r.output
    assert "plans: free, pro, elite, classroom, company" in r.stdout
    assert set(env.svc.catalog.products()) == {"acme", "garden"}
    r = runner.invoke(args=["import-plans", str(FIXTURE), "--product", "acme", "--split", "garden"])
    assert r.exit_code != 0
    bad = tmp_path / "bad.json"
    bad.write_text("{oops")
    assert runner.invoke(args=["import-plans", str(bad), "--product", "acme"]).exit_code != 0
    assert "plan_imported" in env.events()


def test_command_line_products_and_billing(make, tmp_path):
    from conftest import NOTES

    folder = tmp_path / "m"
    folder.mkdir()
    (folder / "notes.json").write_text(json.dumps(NOTES))
    (folder / "bad.json").write_text("[]")
    env = make(SAASBITS_MANIFESTS=str(folder))
    runner = env.app.test_cli_runner()
    r = runner.invoke(args=["products", "load"])
    assert r.exit_code == 0 and "notes" in r.stdout and "refused bad.json" in r.stderr
    assert runner.invoke(args=["billing", "advance"]).stdout.strip() == "0 changed"
    assert make().app.test_cli_runner().invoke(args=["products", "load"]).exit_code != 0
