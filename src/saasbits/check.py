"""`saasbits check`: is this install ready for the saasbits version it now has?

Run it after upgrading saasbits and before (re)starting the app, in CI and in deploy scripts:

    saasbits check              (accounts server)
    flask saasbits check        (library mode, inside the product's app)

It reports, and exits non-zero when anything is an error:
    - the saasbits version installed;
    - the database schema: migrations still to run (`db upgrade`), or a schema newer than this version knows
      (a downgrade of the package without a downgrade of the database);
    - settings: any SAASBITS_* name this version does not know (usually a typo, or a setting renamed in an upgrade:
      CHANGELOG's "Upgrading" notes say what it became), and settings this version has deprecated;
    - the product file (SAASBITS_PRODUCT_FILE): that it reads and its manifest and plans pass this version's rules.

`run()` is a plain function returning the findings, so tests and tools can call it directly.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sqlalchemy.engine import Engine

from . import __version__
from . import plans as rules

# Settings read by name somewhere other than config.SETTINGS: objects passed in code, the client library's, tests'.
# tests/test_check.py fails when the code reads a SAASBITS_* name that neither list knows.
EXTRA_SETTINGS = frozenset(
    {
        "SAASBITS_BACKCHANNEL_PATH",
        "SAASBITS_BACKCHANNEL_SENDER",
        "SAASBITS_CAPTCHA",
        "SAASBITS_CLIENT_ID",
        "SAASBITS_CLIENT_SECRET",
        "SAASBITS_CONTENT_DIR",
        "SAASBITS_CSP",
        "SAASBITS_EMBEDDED",
        "SAASBITS_EMBED_PREFIX",
        "SAASBITS_ENV_FILE",
        "SAASBITS_GOOGLE_CLAIMS",
        "SAASBITS_ISSUER",
        "SAASBITS_LIMITER_FACTORY",
        "SAASBITS_ON_ACCOUNT_DELETED",
        "SAASBITS_ON_ENTITLEMENTS_CHANGED",
        "SAASBITS_ON_FAMILY_CHANGED",
        "SAASBITS_RATE_LIMITS",
        "SAASBITS_REDIRECT_PATH",
        "SAASBITS_REVALIDATE_SECONDS",
        "SAASBITS_SESSION_DB",
        "SAASBITS_SESSION_IDLE_SECONDS",
        "SAASBITS_SESSION_MAX_SECONDS",
        "SAASBITS_TEST_DATABASE_URL",
        "SAASBITS_SMOKE",
    }
)

# Settings an upgrade renamed or retired: old name -> the words saying what to do. Kept for one major version.
DEPRECATED: dict[str, str] = {}


@dataclass(frozen=True)
class Finding:
    level: str  # "ok" | "warning" | "error"
    text: str


def known_settings() -> frozenset[str]:
    from .config import SETTINGS
    from .embed import OWN

    return frozenset(SETTINGS) | frozenset(OWN) | EXTRA_SETTINGS


def schema(engine: Engine) -> Finding:
    """Where the database's schema stands against this version's migrations."""
    from alembic.runtime.migration import MigrationContext
    from alembic.script import ScriptDirectory

    from .db import migrations_config

    script = ScriptDirectory.from_config(migrations_config(engine))
    head = script.get_current_head()
    with engine.connect() as c:
        current = MigrationContext.configure(c).get_current_revision()
    if current == head:
        return Finding("ok", f"database schema is current ({head})")
    if current is None:
        return Finding("error", f"database has no saasbits schema yet: run `db upgrade` (to {head})")
    known = {rev.revision for rev in script.walk_revisions()}
    if current not in known:
        return Finding(  # a rollback within a major version: its migrations only added, so this version still works
            "warning",
            f"database schema {current} is newer than saasbits {__version__} knows (a rollback?): fine within the "
            "same major version; after a major one, restore the database or reinstall the newer version",
        )
    return Finding("error", f"database schema {current} needs migrations: run `db upgrade` (to {head})")


def settings(names: Iterable[str]) -> list[Finding]:
    known, out = known_settings(), []
    for name in sorted({n for n in names if n.startswith("SAASBITS_")}):
        if name in DEPRECATED:
            out.append(Finding("warning", f"{name} is deprecated: {DEPRECATED[name]}"))
        elif name not in known:
            out.append(Finding("error", f"{name} is not a saasbits {__version__} setting (a typo, or renamed?)"))
    return out or [Finding("ok", "settings: every SAASBITS_* name is known")]


def product_file(path: str | Path, tiers: Iterable[str] = rules.DEFAULT_TIERS) -> Finding:
    """The product file reads, and its manifest and plans pass this version's rules (nothing is saved)."""
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(doc, dict) or set(doc) - {"product", "plans"}:
            raise rules.CatalogError("product_file")
        m = rules.parse_manifest(doc.get("product"))
        plans: dict[str, Any] = {}
        pending = list(doc.get("plans") or [])
        while pending:
            ready = [p for p in pending if not (p.get("includes") and p["includes"] in {q.get("id") for q in pending})]
            if not ready:
                raise rules.CatalogError("plan_cycle", plan=pending[0].get("id"))
            for p in ready:
                # plans may name other products of the install: check this product's part only
                p = {
                    **p,
                    "features": _only(p.get("features"), m.id),
                    "limits": {m.id: (p.get("limits") or {}).get(m.id, {})},
                }
                plans[p["id"]] = rules.parse_plan(p, {m.id: m}, plans, tuple(tiers))
                pending.remove(next(q for q in pending if q.get("id") == p["id"]))
    except (OSError, ValueError) as e:
        return Finding("error", f"product file {path}: {e}")
    return Finding("ok", f"product file {Path(path).name}: {m.id} with {len(plans)} plans passes")


def _only(features: Any, product: str) -> Any:
    if isinstance(features, dict):
        return {product: features.get(product, [])}
    if isinstance(features, list):
        return [f for f in features if isinstance(f, str) and f.startswith(product + ":")]
    return features


def run(
    engine: Engine,
    config: Mapping[str, Any],
    environ: Mapping[str, str] | None = None,
) -> list[Finding]:
    """Every check, for an install whose database is `engine` and settings `config` (plus the environment's)."""
    environ = os.environ if environ is None else environ
    out = [Finding("ok", f"saasbits {__version__}")]
    out.append(schema(engine))
    out += settings([*config, *environ])
    path = config.get("SAASBITS_PRODUCT_FILE") or environ.get("SAASBITS_PRODUCT_FILE")
    if path:
        out.append(product_file(path, config.get("SAASBITS_TIERS") or rules.DEFAULT_TIERS))
    return out


def failed(findings: Iterable[Finding]) -> bool:
    return any(f.level == "error" for f in findings)
