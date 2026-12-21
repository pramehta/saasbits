"""The pure rules: manifests, plans, inheritance and entitlements (plans.py)."""

import pytest

from saasbits.plans import CatalogError, entitlements, inherited, parse_manifest, parse_plan, resolve

NOTES = {
    "id": "notes",
    "name": "Acme Notes",
    "features": ["notes.basic", {"id": "notes.share", "label": "Share"}, "notes.export"],
    "roles": [{"id": "editor", "label": "Editor"}, "reviewer"],
    "limits": {
        "notes.per_month": {"kind": "number", "feature": "notes.basic"},
        "regions": {"kind": "list", "values": ["EU", "US", "APAC"]},
        "formats": {"kind": "list"},
    },
}
CHAT = {"id": "chat", "name": "Acme Chat", "features": ["chat", "chat.video"]}


def products():
    return {d["id"]: parse_manifest(d) for d in (NOTES, CHAT)}


def plan(**kw):
    base = {"id": "p", "name": "P", "for": "person"}
    return {**base, **kw}


def catalog(*docs):
    out = {}
    for d in docs:
        out[d["id"]] = parse_plan(d, products(), out)
    return out


def test_manifest_is_read_and_written_back():
    m = parse_manifest(NOTES)
    assert list(m.features) == ["notes.basic", "notes.share", "notes.export"]
    assert m.features["notes.share"] == "Share" and m.roles == {"editor": "Editor", "reviewer": None}
    assert m.limits["regions"].values == ("EU", "US", "APAC") and m.limits["notes.per_month"].feature == "notes.basic"
    assert parse_manifest(m.doc()) == m


@pytest.mark.parametrize(
    ("change", "key"),
    [
        ({"id": "Bad Id"}, "bad_id"),
        ({"name": ""}, "manifest_name"),
        ({"features": []}, "manifest_features"),
        ({"features": ["a", "a"]}, "duplicate"),
        ({"features": [{"id": "a", "colour": "red"}]}, "manifest_features"),
        ({"roles": "editor"}, "manifest_roles"),
        ({"limits": {"x": {"kind": "float"}}}, "manifest_limit_kind"),
        ({"limits": {"x": {"kind": "number", "feature": "nope"}}}, "unknown_feature"),
        ({"limits": {"x": {"kind": "number", "values": ["a"]}}}, "manifest_limit_values"),
        ({"limits": {"x": {"kind": "list", "values": ["a", "a"]}}}, "manifest_limit_values"),
        ({"limits": {"x": {"kind": "list", "values": ["*"]}}}, "manifest_limit_values"),
        ({"limits": ["x"]}, "manifest_limits"),
        ({"price": 5}, "unknown_keys"),
    ],
)
def test_bad_manifests_are_refused(change, key):
    with pytest.raises(CatalogError) as e:
        parse_manifest({**NOTES, **change})
    assert e.value.key == key
    with pytest.raises(CatalogError):
        parse_manifest(["not", "an", "object"])


def test_plan_is_normalized():
    p = parse_plan(
        plan(
            features=["notes:notes.export", "notes:notes.basic", "chat:chat"],
            limits={"notes": {"regions": ["US", "EU", "US"]}},
        ),
        products(),
        {},
    )
    assert p["features"] == {"chat": ["chat"], "notes": ["notes.basic", "notes.export"]}  # manifest order
    assert p["limits"] == {"notes": {"regions": ["EU", "US"]}}
    assert p["tier"] is None and p["includes"] is None and p["seats"] is None
    same = parse_plan(plan(features={"notes": ["notes.basic", "notes.export"], "chat": ["chat"]}), products(), {})
    assert same["features"] == p["features"]
    assert parse_plan(plan(limits={"notes": {"regions": ["EU", "*"]}}), products(), {})["limits"]["notes"] == {
        "regions": ["*"]
    }


@pytest.mark.parametrize(
    ("change", "key"),
    [
        ({"id": ""}, "bad_id"),
        ({"for": "family"}, "plan_for"),
        ({"tier": "gold"}, "plan_tier"),
        ({"includes": "ghost"}, "plan_includes"),
        ({"includes": "p"}, "plan_includes"),
        ({"features": ["notes.basic"]}, "plan_features"),
        ({"features": ["other:x"]}, "unknown_product"),
        ({"features": ["notes:nope"]}, "unknown_feature"),
        ({"limits": {"notes": {"nope": 1}}}, "unknown_limit"),
        ({"limits": {"notes": {"notes.per_month": -1}}}, "limit_number"),
        ({"limits": {"notes": {"notes.per_month": True}}}, "limit_number"),
        ({"limits": {"notes": {"regions": "EU"}}}, "limit_list"),
        ({"limits": {"notes": {"regions": ["MARS"]}}}, "limit_value"),
        ({"limits": {"notes": {"formats": ["bad value!"]}}}, "limit_value"),
        ({"seats": 5}, "plan_seats"),
        ({"for": "organization", "seats": 0}, "plan_seats"),
        ({"name": " "}, "plan_name"),
        ({"price": 10}, "unknown_keys"),
    ],
)
def test_bad_plans_are_refused(change, key):
    with pytest.raises(CatalogError) as e:
        parse_plan(plan(**change), products(), {})
    assert e.value.key == key


def test_include_cycles_are_refused():
    plans = catalog(plan(id="a", name="A"), plan(id="b", name="B", includes="a"))
    with pytest.raises(CatalogError) as e:
        parse_plan(plan(id="a", name="A", includes="b"), products(), plans)
    assert e.value.key == "plan_cycle"


def test_includes_inherit_and_override_name_by_name():
    plans = catalog(
        plan(
            id="free",
            name="Free",
            tier="free",
            features=["notes:notes.basic"],
            limits={"notes": {"notes.per_month": 10, "regions": ["EU"]}},
        ),
        plan(
            id="pro",
            name="Pro",
            tier="pro",
            includes="free",
            features=["notes:notes.share"],
            limits={"notes": {"notes.per_month": 5}},
        ),
        {"id": "team", "name": "Team", "for": "organization", "includes": "pro", "seats": 20},
        {"id": "team_big", "name": "Team big", "for": "organization", "includes": "team"},
    )
    pro = resolve("pro", plans)
    assert pro["features"] == {"notes": {"notes.basic", "notes.share"}}
    assert pro["limits"]["notes"] == {"notes.per_month": 5, "regions": ["EU"]}  # its own replaces, not the larger
    assert pro["tier"] == "pro"
    assert resolve("team", plans)["tier"] == "pro"  # a tier comes with the included plan when not set
    assert resolve("team_big", plans)["seats"] == 20
    assert inherited(plans["pro"], plans)["features"] == {"notes": {"notes.basic"}}
    assert inherited(plans["free"], plans)["features"] == {}


def test_entitlements_merge_across_plans():
    m = products()["notes"]
    plans = catalog(
        plan(
            id="free",
            name="Free",
            tier="free",
            features=["notes:notes.basic"],
            limits={"notes": {"notes.per_month": 10, "regions": ["US"], "formats": ["md"]}},
        ),
        plan(
            id="pro",
            name="Pro",
            tier="pro",
            includes="free",
            features=["notes:notes.share"],
            limits={"notes": {"notes.per_month": 5}},
        ),
        {
            "id": "school",
            "name": "School",
            "for": "organization",
            "tier": "free",
            "features": {"notes": ["notes.export"]},
            "limits": {"notes": {"notes.per_month": 3, "regions": ["EU"], "formats": ["pdf", "md"]}},
        },
        plan(id="chat_only", name="Chat", tier="elite", features=["chat:chat"]),
    )
    e = entitlements(m, plans, ["pro", "school", "chat_only", "ghost"], roles={"product": ["editor"]})
    assert e["features"] == ["notes.basic", "notes.share", "notes.export"]
    assert e["limits"] == {
        "formats": ["md", "pdf"],
        "notes.per_month": 5,
        "regions": ["EU", "US"],
    }  # max, union in order
    assert e["tier"] == "pro"  # chat_only gives nothing in notes, so its tier does not count here
    assert e["roles"] == {"product": ["editor"]} and e["unlimited"] is False and e["product"] == "notes"
    assert entitlements(m, plans, [])["tier"] is None
    assert entitlements(products()["chat"], plans, ["chat_only"])["tier"] == "elite"


def test_all_values_and_staff():
    m = products()["notes"]
    plans = catalog(plan(id="all", name="All", limits={"notes": {"regions": ["*"], "formats": ["*"]}}))
    e = entitlements(m, plans, ["all"])
    assert e["limits"] == {"formats": ["*"], "regions": ["EU", "US", "APAC"]}  # "*" becomes every listed value
    staff = entitlements(m, plans, [], staff=True)
    assert staff["features"] == list(m.features) and staff["unlimited"] is True and staff["tier"] == "elite"
    assert staff["limits"] == {"formats": ["*"], "notes.per_month": None, "regions": ["EU", "US", "APAC"]}
    assert entitlements(m, plans, [], staff=True, tiers=("basic", "max"))["tier"] == "max"


def test_a_plan_without_prices_keeps_its_old_shape():
    p = parse_plan(plan(), products(), {})
    assert set(p) == {"id", "name", "for", "tier", "includes", "features", "limits", "seats"}


def test_prices_trial_and_offering_are_kept():
    p = parse_plan(
        plan(prices={"currency": "usd", "month": 1000, "year": 10000}, trial_days=14, public=True), products(), {}
    )
    assert p["prices"] == {"currency": "usd", "month": 1000, "year": 10000}
    assert p["trial_days"] == 14 and p["public"] is True
    monthly_only = parse_plan(plan(prices={"currency": "eur", "month": 0}), products(), {})
    assert monthly_only["prices"] == {"currency": "eur", "month": 0} and "public" not in monthly_only


@pytest.mark.parametrize(
    "change,key",
    [
        ({"prices": {"currency": "usd"}}, "plan_prices"),
        ({"prices": {"currency": "USD", "month": 100}}, "plan_currency"),
        ({"prices": {"currency": "usd", "month": 9.99}}, "plan_amount"),
        ({"prices": {"currency": "usd", "month": -1}}, "plan_amount"),
        ({"prices": {"currency": "usd", "week": 100}}, "plan_prices"),
        ({"trial_days": 14}, "plan_trial"),  # a trial needs a price
        ({"prices": {"currency": "usd", "month": 100}, "trial_days": 400}, "plan_trial"),
        ({"public": "yes"}, "plan_public"),
    ],
)
def test_bad_prices_are_refused(change, key):
    with pytest.raises(CatalogError) as e:
        parse_plan(plan(**change), products(), {})
    assert e.value.key == key
