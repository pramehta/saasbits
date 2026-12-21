"""Products, plans and entitlements: the pure rules. No database, no Flask; catalog.py stores and serves them.

A **product manifest** describes one product (JSON):

    {"id": "notes", "name": "Acme Notes",
     "features": ["notes.share", {"id": "notes.export", "label": "Export"}],
     "roles": [{"id": "editor", "label": "Editor"}],
     "limits": {"notes.per_month": {"kind": "number", "feature": "notes.share"},
                "regions": {"kind": "list", "values": ["eu", "us"]}}}

A feature's or role's label may be replaced by wording: `products.<product>.feature.<id>` /
`products.<product>.role.<id>` in content/<lang>/products.json.

A **plan** may span products (normalized form, as stored):

    {"id": "pro", "name": "Pro", "for": "person" | "organization", "tier": "pro" | None, "includes": "free" | None,
     "features": {"notes": ["notes.share"]}, "limits": {"notes": {"notes.per_month": 50, "regions": ["*"]}},
     "seats": None}

A plan may also be sold: "prices": {"currency": "usd", "month": 1000, "year": 10000} (whole minor units, cents;
one interval or both), "trial_days": 14, and "public": true to offer it on the pricing page. A plan without prices
is free (or given by an admin). Prices are not inherited from an included plan.

A plan has everything of the plan it includes; its own limits replace the included ones name by name. A member's
plans together: features are the union, numbers the largest, lists the union ("*" = every value). Staff get every
feature and no limits.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

ID_RE = re.compile(r"^[a-z0-9](?:[a-z0-9_.\-]{0,62}[a-z0-9])?$")
PLAN_FOR = ("person", "organization")
DEFAULT_TIERS = ("free", "pro", "elite")
ALL = "*"
KINDS = ("number", "list")
MANIFEST_KEYS = {"id", "name", "description", "features", "roles", "limits"}
PLAN_KEYS = {"id", "name", "for", "tier", "includes", "features", "limits", "seats", "prices", "trial_days", "public"}
INTERVALS = ("month", "year")
CURRENCY_RE = re.compile(r"^[a-z]{3}$")
MAX_AMOUNT = 100_000_000  # minor units: a million dollars a period is far beyond any real plan


class CatalogError(ValueError):
    """A manifest or a plan that is refused. `key` names the words (content/<lang>/catalog.json, `err_<key>`) and
    `places` fills them in."""

    def __init__(self, key: str, **places: Any) -> None:
        self.key, self.places = key, places
        super().__init__(f"{key}: {places}" if places else key)


def _need(cond: Any, key: str, **places: Any) -> None:
    if not cond:
        raise CatalogError(key, **places)


def _is_id(x: Any) -> bool:
    return isinstance(x, str) and bool(ID_RE.match(x))


CODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$")


def _is_code(x: Any) -> bool:
    """A list limit's value: like an id, upper case allowed (exchange codes, country codes)."""
    return isinstance(x, str) and bool(CODE_RE.match(x))


def _label(x: Any) -> bool:
    return x is None or (isinstance(x, str) and 0 < len(x) <= 120)


def _number(x: Any) -> bool:
    return isinstance(x, int | float) and not isinstance(x, bool) and x >= 0 and x == x and x != float("inf")


# ---------------------------------------------------------------------- manifests
@dataclass(frozen=True)
class Limit:
    name: str
    kind: str  # number | list
    feature: str | None = None
    values: tuple[str, ...] | None = None  # a list limit's possible values, in order (None: any names)
    label: str | None = None


@dataclass(frozen=True)
class Manifest:
    id: str
    name: str
    features: dict[str, str | None]  # id -> default label, in order
    roles: dict[str, str | None] = field(default_factory=dict)
    limits: dict[str, Limit] = field(default_factory=dict)
    description: str | None = None

    def doc(self) -> dict[str, Any]:
        """The manifest as JSON again (normalized)."""
        out: dict[str, Any] = {
            "id": self.id,
            "name": self.name,
            "features": [{"id": f, "label": lb} if lb else f for f, lb in self.features.items()],
        }
        if self.description:
            out["description"] = self.description
        if self.roles:
            out["roles"] = [{"id": r, "label": lb} if lb else r for r, lb in self.roles.items()]
        if self.limits:
            out["limits"] = {}
            for n, lim in self.limits.items():
                d: dict[str, Any] = {"kind": lim.kind}
                if lim.feature:
                    d["feature"] = lim.feature
                if lim.values is not None:
                    d["values"] = list(lim.values)
                if lim.label:
                    d["label"] = lim.label
                out["limits"][n] = d
        return out


def _named_list(items: Any, what: str, required: bool) -> dict[str, str | None]:
    _need(isinstance(items, list) and (items or not required), f"manifest_{what}")
    out: dict[str, str | None] = {}
    for it in items:
        if isinstance(it, dict):
            _need(set(it) <= {"id", "label"}, f"manifest_{what}")
            ident, label = it.get("id"), it.get("label")
        else:
            ident, label = it, None
        _need(_is_id(ident), "bad_id", id=str(ident)[:70])
        _need(_label(label), f"manifest_{what}")
        _need(ident not in out, "duplicate", id=ident)
        out[ident] = label
    return out


def parse_manifest(doc: Any) -> Manifest:
    """A product manifest, checked strictly; CatalogError says what is wrong."""
    _need(isinstance(doc, dict), "manifest_object")
    extra = set(doc) - MANIFEST_KEYS
    _need(not extra, "unknown_keys", keys=", ".join(sorted(extra)))
    _need(_is_id(doc.get("id")), "bad_id", id=str(doc.get("id"))[:70])
    name = doc.get("name")
    _need(isinstance(name, str) and 0 < len(name.strip()) <= 120, "manifest_name")
    desc = doc.get("description")
    _need(desc is None or (isinstance(desc, str) and len(desc) <= 500), "manifest_description")
    features = _named_list(doc.get("features"), "features", True)
    roles = _named_list(doc.get("roles") or [], "roles", False)
    limits: dict[str, Limit] = {}
    raw = doc.get("limits") or {}
    _need(isinstance(raw, dict), "manifest_limits")
    for n, spec in raw.items():
        _need(_is_id(n), "bad_id", id=str(n)[:70])
        _need(isinstance(spec, dict) and set(spec) <= {"kind", "feature", "values", "label"}, "manifest_limits")
        kind, feat, values = spec.get("kind"), spec.get("feature"), spec.get("values")
        _need(kind in KINDS, "manifest_limit_kind", name=n)
        _need(feat is None or feat in features, "unknown_feature", product=doc["id"], feature=str(feat))
        _need(values is None or kind == "list", "manifest_limit_values", name=n)
        if values is not None:
            _need(isinstance(values, list) and all(_is_code(v) for v in values), "manifest_limit_values", name=n)
            _need(len(set(values)) == len(values) and ALL not in values, "manifest_limit_values", name=n)
        _need(_label(spec.get("label")), "manifest_limits")
        limits[n] = Limit(n, kind, feat, tuple(values) if values is not None else None, spec.get("label"))
    return Manifest(doc["id"], name.strip(), features, roles, limits, desc)


# ---------------------------------------------------------------------- plans
def _features_in(raw: Any, products: Mapping[str, Manifest]) -> dict[str, list[str]]:
    """["prod:feat", ...] or {"prod": ["feat", ...]} -> {"prod": [feat, ...]} in manifest order."""
    pairs: list[tuple[str, str]] = []
    if isinstance(raw, list):
        for item in raw:
            _need(isinstance(item, str) and ":" in item, "plan_features")
            p, _sep, f = item.partition(":")
            pairs.append((p, f))
    elif isinstance(raw, dict):
        for p, fs in raw.items():
            _need(isinstance(fs, list) and all(isinstance(f, str) for f in fs), "plan_features")
            pairs += [(p, f) for f in fs]
    else:
        _need(raw is None, "plan_features")
    out: dict[str, set[str]] = {}
    for p, f in pairs:
        _need(p in products, "unknown_product", product=p)
        _need(f in products[p].features, "unknown_feature", product=p, feature=f)
        out.setdefault(p, set()).add(f)
    return {p: [f for f in products[p].features if f in fs] for p, fs in sorted(out.items())}


def _limits_in(raw: Any, products: Mapping[str, Manifest]) -> dict[str, dict[str, Any]]:
    _need(raw is None or isinstance(raw, dict), "plan_limits")
    out: dict[str, dict[str, Any]] = {}
    for p, lims in (raw or {}).items():
        _need(p in products, "unknown_product", product=p)
        _need(isinstance(lims, dict), "plan_limits")
        mine: dict[str, Any] = {}
        for n, v in lims.items():
            spec = products[p].limits.get(n)
            _need(spec is not None, "unknown_limit", product=p, name=str(n))
            if spec.kind == "number":  # type: ignore[union-attr]
                _need(_number(v), "limit_number", product=p, name=n)
                mine[n] = int(v) if float(v).is_integer() else v
            else:
                _need(isinstance(v, list) and all(isinstance(x, str) for x in v), "limit_list", product=p, name=n)
                allowed = spec.values  # type: ignore[union-attr]
                for x in v:
                    ok = x == ALL or (_is_code(x) and (allowed is None or x in allowed))
                    _need(ok, "limit_value", name=n, value=x)
                mine[n] = [ALL] if ALL in v else order_list(v, allowed)
        if mine:
            out[p] = dict(sorted(mine.items()))
    return dict(sorted(out.items()))


def order_list(items: Iterable[str], values: Sequence[str] | None) -> list[str]:
    seen = list(dict.fromkeys(items))
    if values is None:
        return seen
    rank = {v: i for i, v in enumerate(values)}
    return sorted(seen, key=lambda x: rank.get(x, len(rank)))


def parse_plan(
    doc: Any,
    products: Mapping[str, Manifest],
    plans: Mapping[str, Mapping[str, Any]],
    tiers: Sequence[str] = DEFAULT_TIERS,
) -> dict[str, Any]:
    """A plan, checked against the products and the other plans (`plans`: id -> normalized plan; the plan's own old
    version may be there too) and normalized. CatalogError says what is wrong."""
    _need(isinstance(doc, dict), "plan_object")
    extra = set(doc) - PLAN_KEYS
    _need(not extra, "unknown_keys", keys=", ".join(sorted(extra)))
    pid = doc.get("id")
    _need(_is_id(pid), "bad_id", id=str(pid)[:70])
    name = doc.get("name")
    _need(isinstance(name, str) and 0 < len(name.strip()) <= 120, "plan_name")
    _need(doc.get("for") in PLAN_FOR, "plan_for")
    tier = doc.get("tier") or None
    _need(tier is None or tier in tiers, "plan_tier", tiers=", ".join(tiers))
    inc = doc.get("includes") or None
    _need(inc is None or (inc in plans and inc != pid), "plan_includes", plan=str(inc))
    seen = {pid}
    cur = inc
    while cur:  # the chain of included plans never comes back to this one
        _need(cur not in seen, "plan_cycle", plan=cur)
        seen.add(cur)
        cur = (plans.get(cur) or {}).get("includes")
    seats = doc.get("seats")
    _need(
        seats is None
        or (
            doc["for"] == "organization"
            and isinstance(seats, int)
            and not isinstance(seats, bool)
            and 1 <= seats <= 1_000_000
        ),
        "plan_seats",
    )
    out = {
        "id": pid,
        "name": name.strip(),
        "for": doc["for"],
        "tier": tier,
        "includes": inc,
        "features": _features_in(doc.get("features"), products),
        "limits": _limits_in(doc.get("limits"), products),
        "seats": seats,
    }
    # Selling keys are stored only when set, so a plan that isn't sold keeps exactly the shape it always had.
    prices = _prices_in(doc.get("prices"))
    if prices:
        out["prices"] = prices
    trial = doc.get("trial_days")
    _need(
        trial in (None, 0) or (prices and isinstance(trial, int) and not isinstance(trial, bool) and 1 <= trial <= 365),
        "plan_trial",
    )
    if trial:
        out["trial_days"] = trial
    public = doc.get("public")
    _need(public is None or isinstance(public, bool), "plan_public")
    if public:
        out["public"] = True
    return out


def _prices_in(raw: Any) -> dict[str, Any] | None:
    """{"currency": "usd", "month": 1000, "year": 10000} -> the same, checked; None when the plan isn't sold."""
    if raw in (None, {}):
        return None
    _need(isinstance(raw, dict) and set(raw) <= {"currency", *INTERVALS}, "plan_prices")
    cur = raw.get("currency")
    _need(isinstance(cur, str) and bool(CURRENCY_RE.match(cur)), "plan_currency")
    out: dict[str, Any] = {"currency": cur}
    for iv in INTERVALS:
        v = raw.get(iv)
        if v is None:
            continue
        _need(isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= MAX_AMOUNT, "plan_amount", interval=iv)
        out[iv] = v
    _need(any(iv in out for iv in INTERVALS), "plan_prices")
    return out


def price_of(plan: Mapping[str, Any], interval: str) -> int | None:
    """The plan's price for one interval in minor units, or None when it isn't sold that way."""
    return (plan.get("prices") or {}).get(interval)


def resolve(plan_id: str, plans: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    """A plan with everything it includes: {"features": {product: set}, "limits": {product: {name: value}},
    "tier", "seats"}. The plan's own limits replace included ones name by name."""
    chain: list[Mapping[str, Any]] = []
    cur: str | None = plan_id
    while cur and cur in plans and all(c["id"] != cur for c in chain):
        chain.append(plans[cur])
        cur = plans[cur].get("includes")
    features: dict[str, set[str]] = {}
    limits: dict[str, dict[str, Any]] = {}
    tier = seats = None
    for p in reversed(chain):  # the most included first; nearer plans override
        for prod, fs in (p.get("features") or {}).items():
            features.setdefault(prod, set()).update(fs)
        for prod, lims in (p.get("limits") or {}).items():
            limits.setdefault(prod, {}).update(lims)
        tier = p.get("tier") or tier
        seats = p.get("seats") or seats
    return {"features": features, "limits": limits, "tier": tier, "seats": seats}


def inherited(plan: Mapping[str, Any], plans: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    """What a plan gets from the plan it includes (for the admin page's greyed entries)."""
    if not plan.get("includes") or plan["includes"] not in plans:
        return {"features": {}, "limits": {}, "tier": None, "seats": None}
    return resolve(plan["includes"], plans)


# ---------------------------------------------------------------------- entitlements
def entitlements(
    product: Manifest,
    plans: Mapping[str, Mapping[str, Any]],
    held: Iterable[str],
    *,
    staff: bool = False,
    roles: Mapping[str, Any] | None = None,
    tiers: Sequence[str] = DEFAULT_TIERS,
) -> dict[str, Any]:
    """What one member may use in one product, from the plans they hold (their own and their organizations').

    {"product", "features": [ids in manifest order], "roles": roles as given, "tier": the highest tier of the plans
     that give anything in this product (None: none does), "limits": {name: a number, or a list}, "unlimited"}

    Numbers: the largest of any plan. Lists: every item of any plan, in the manifest's order; "*" (all) becomes the
    manifest's values when it lists them. A limit no plan sets is absent. Staff: every feature, every limit present
    with None (no cap) for numbers and every value (or ["*"]) for lists, the highest tier, unlimited True."""
    feats: set[str] = set()
    limits: dict[str, Any] = {}
    rank = -1
    covered = False
    for pid in dict.fromkeys(held):
        if pid not in plans:
            continue
        eff = resolve(pid, plans)
        mine = eff["features"].get(product.id, set()) & set(product.features)
        lims = {n: v for n, v in eff["limits"].get(product.id, {}).items() if n in product.limits}
        if not mine and not lims:
            continue
        covered = True
        feats |= mine
        for n, v in lims.items():
            if product.limits[n].kind == "number":
                limits[n] = v if n not in limits else max(limits[n], v)
            else:
                limits[n] = list(dict.fromkeys([*limits.get(n, []), *v]))
        if eff["tier"] in tiers:
            rank = max(rank, list(tiers).index(eff["tier"]))
    if staff:
        feats = set(product.features)
        limits = {n: None if lim.kind == "number" else list(lim.values or [ALL]) for n, lim in product.limits.items()}
        rank, covered = len(tiers) - 1, True
    for n, v in list(limits.items()):
        lim = product.limits[n]
        if lim.kind == "list":
            if ALL in v:
                limits[n] = list(lim.values) if lim.values is not None else [ALL]
            else:
                limits[n] = order_list(v, lim.values)
    return {
        "product": product.id,
        "features": [f for f in product.features if f in feats],
        "roles": dict(roles or {}),
        "tier": tiers[rank] if covered and rank >= 0 else None,
        "limits": dict(sorted(limits.items())),
        "unlimited": staff,
    }
