"""One line for both ways of running saasbits: `connect(app, ...)` reads SAASBITS_MODE.

    server   (default) the accounts server: sign-in through OpenID Connect (SaasbitsAuth, this library)
    library  saasbits runs inside this app with its own accounts database (saasbits.embed.SaasbitsEmbedded; needs
             the saasbits package installed)

The product's own code (has, role, limit, current_user, entitlements, family, children, login_required...) is the same
in both modes; only the settings differ (README: "Two ways to run saasbits").
"""

from __future__ import annotations

from typing import Any

from flask import Flask

MODES = ("server", "library")


def mode_of(app: Flask, settings: dict[str, Any] | None = None) -> str:
    value = (settings or {}).get("mode") or (settings or {}).get("SAASBITS_MODE") or app.config.get("SAASBITS_MODE")
    mode = str(value or "server").strip().lower()
    if mode not in MODES:
        raise RuntimeError("SAASBITS_MODE must be server or library")
    return mode


def connect(app: Flask, **kw: Any) -> Any:
    """SaasbitsAuth(app, **kw) in server mode, saasbits.embed.SaasbitsEmbedded(app, **kw) in library mode. The hooks
    (on_account_deleted, on_family_changed, on_entitlements_changed) work the same in both; server-only arguments
    (transport, session_store, leeway) are ignored in library mode."""
    mode = mode_of(app, kw)
    kw = {k: v for k, v in kw.items() if k not in ("mode", "SAASBITS_MODE")}
    if mode == "library":
        try:
            from saasbits.embed import SaasbitsEmbedded
        except ImportError as e:  # pragma: no cover - depends on what is installed
            raise RuntimeError("SAASBITS_MODE=library needs the saasbits package installed (docs/LIBRARY.md)") from e
        return SaasbitsEmbedded(app, **kw)
    from .auth import SaasbitsAuth

    return SaasbitsAuth(app, **kw)
