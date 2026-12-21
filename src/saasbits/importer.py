"""Import an app's "packages" file as product manifests and plans (`saasbits import-plans FILE --product ID`).

The file's shape:

    {"features": ["notes.share", ...],
     "packages": {"pro": {"for": "person", "tier": "pro", "includes": "free", "features": [...],
                          "markets": [exchange codes, region names or "*"], "instruments": [kinds or "*"],
                          "limits": {feature: {name: a number or a list}}, "seats": 10}},
     "pages": {...},
     "markets": {"instruments": [kinds], "regions": {region: [exchange codes]}, "exchanges": {code: {...}}}}

Every feature belongs to the product named by --product, except those that --split PREFIX=PRODUCT moves elsewhere (a
feature moves when it is PREFIX or starts with "PREFIX."). A package's limits become the product's limits named
"<feature>.<name>"; its markets (regions spelled out as their exchanges) and instruments become the list limits
"markets" and "instruments" of the main product. "pages" belongs to the app and is not imported.

The file's packages merge markets and instruments with those of the package they include; saasbits plans replace a
limit name by name, so a package that names its own markets gets them together with every included package's.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .catalog import Catalog
from .plans import ALL, parse_manifest, parse_plan

PACKAGE_KEYS = {"name", "for", "tier", "includes", "features", "markets", "instruments", "limits", "seats"}


class PackagesError(ValueError):
    """The packages file is not in the expected shape."""


def _need(cond: Any, what: str) -> None:
    if not cond:
        raise PackagesError(what)


def convert(
    doc: Any, product: str, splits: Mapping[str, str] | None = None, name: str | None = None
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """(manifests, plans in an order where an included plan comes first, notes about what was left out)."""
    splits = dict(splits or {})
    notes: list[str] = []
    _need(isinstance(doc, dict), "the file must be a JSON object")
    features = doc.get("features")
    _need(isinstance(features, list) and all(isinstance(f, str) for f in features), '"features" must list names')
    packs = doc.get("packages")
    _need(isinstance(packs, dict) and packs, '"packages" must name each package')

    def owner(feature: str) -> str:
        for prefix, prod in splits.items():
            if feature == prefix or feature.startswith(prefix + "."):
                return prod
        return product

    products: dict[str, dict[str, Any]] = {}
    for prod in [product, *dict.fromkeys(splits.values())]:
        products.setdefault(prod, {"id": prod, "name": name if prod == product and name else prod, "features": []})
    for f in features:
        products[owner(f)]["features"].append(f)

    markets = doc.get("markets") or {}
    regions = markets.get("regions") or {}
    order = [c for codes in regions.values() for c in codes] or list(markets.get("exchanges") or {})
    kinds = list(markets.get("instruments") or [])
    main_limits: dict[str, Any] = products[product].setdefault("limits", {})
    if order:
        main_limits["markets"] = {"kind": "list", "values": order}
    if kinds:
        main_limits["instruments"] = {"kind": "list", "values": kinds}

    for pid, p in packs.items():
        _need(isinstance(p, dict), f'package "{pid}" must be an object')
        extra = set(p) - PACKAGE_KEYS
        if extra:
            notes.append(f'package "{pid}": left out {", ".join(sorted(extra))}')
        for f, lims in (p.get("limits") or {}).items():
            _need(f in features and isinstance(lims, dict), f'package "{pid}": limits of an unknown feature {f}')
            for k, v in lims.items():
                kind = "list" if isinstance(v, list) else "number"
                prod_limits = products[owner(f)].setdefault("limits", {})
                have = prod_limits.setdefault(f"{f}.{k}", {"kind": kind, "feature": f})
                _need(have["kind"] == kind, f"limit {f}.{k} is a number in one package and a list in another")

    def expand(pid: str, field: str) -> list[str]:
        out: list[str] = []
        for x in packs[pid].get(field) or []:
            if x == ALL:
                return [ALL]
            out += regions[x] if field == "markets" and x in regions else [x]
        return list(dict.fromkeys(out))

    resolved: dict[str, dict[str, list[str]]] = {}

    def lists_of(pid: str, seen: tuple[str, ...] = ()) -> dict[str, list[str]]:
        _need(pid not in seen, f'package "{pid}" includes itself')
        if pid not in resolved:
            inc = packs[pid].get("includes")
            _need(inc is None or inc in packs, f'package "{pid}" includes a package that is not there')
            base = lists_of(inc, (*seen, pid)) if inc else {"markets": [], "instruments": []}
            mine = {}
            for field in ("markets", "instruments"):
                own = expand(pid, field)
                both = base[field] + own
                mine[field] = [ALL] if ALL in both else list(dict.fromkeys(both))
            resolved[pid] = mine
        return resolved[pid]

    plans: dict[str, dict[str, Any]] = {}
    for pid, p in packs.items():
        feats: dict[str, list[str]] = {}
        for f in p.get("features") or []:
            feats.setdefault(owner(f), []).append(f)
        limits: dict[str, dict[str, Any]] = {}
        for f, lims in (p.get("limits") or {}).items():
            for k, v in lims.items():
                limits.setdefault(owner(f), {})[f"{f}.{k}"] = v
        for field in ("markets", "instruments"):
            if p.get(field) and field in main_limits:  # its own list: written out with everything it includes
                limits.setdefault(product, {})[field] = lists_of(pid)[field]
            elif p.get(field):
                notes.append(f'package "{pid}": "{field}" left out (the file has no markets.{field} list)')
        plan = {
            "id": pid,
            "name": p.get("name") or pid.replace("_", " ").replace("-", " ").title(),
            "for": p.get("for"),
            "tier": p.get("tier"),
            "includes": p.get("includes"),
            "features": feats,
            "limits": limits,
        }
        if p.get("seats") is not None:
            plan["seats"] = p["seats"]
        plans[pid] = plan
        lists_of(pid)

    ordered: list[dict[str, Any]] = []

    def place(pid: str) -> None:
        if any(x["id"] == pid for x in ordered):
            return
        inc = plans[pid]["includes"]
        if inc:
            place(inc)
        ordered.append(plans[pid])

    for pid in plans:
        place(pid)
    if doc.get("pages"):
        notes.append('"pages" left out: which page needs which feature belongs to the app')
    return [m for m in products.values() if m["features"]], ordered, notes


def run(
    catalog: Catalog,
    doc: Any,
    product: str,
    splits: Mapping[str, str] | None = None,
    name: str | None = None,
    actor_id: str | None = None,
) -> tuple[list[str], list[str], list[str]]:
    """Registers the manifests and saves the plans. Returns (product ids, plan ids, notes). Everything is checked
    first, so a refused manifest or plan saves nothing."""
    manifests, plans, notes = convert(doc, product, splits, name)
    products = {**catalog.products(), **{m["id"]: parse_manifest(m) for m in manifests}}
    docs = catalog.plan_docs()
    for p in plans:
        docs[p["id"]] = parse_plan(p, products, docs, catalog.tiers)
    for m in manifests:
        catalog.register(m, actor_id)
    for p in plans:
        catalog.save_plan(p, actor_id, action="imported")
    return [m["id"] for m in manifests], [p["id"] for p in plans], notes
