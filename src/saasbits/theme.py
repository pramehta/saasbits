"""Theming: a host product dresses saasbits' pages in its own look, in both modes (docs/THEMING.md).

    SAASBITS_TEMPLATE_DIR      a folder of templates searched before saasbits' own (a Jinja ChoiceLoader). A file
                               there named like one of saasbits' (login.html, base.html...) replaces it; saasbits'
                               own stays reachable as "saasbits/<name>" (e.g. {% extends "saasbits/base.html" %}).
    SAASBITS_STATIC_DIR        a folder of the theme's files (CSS, images, scripts), served at <saasbits>/theme/...
                               (url_for("theme_static", filename=...)): same origin, so the CSP allows them as is.
    SAASBITS_STYLESHEET_URLS   more stylesheets on every page (base.html), comma-separated: a path on this site
                               ("/static/site.css") or an https address, whose origin is added to the CSP's style-src.
    SAASBITS_SCRIPT_URLS       the same for scripts (deferred; script-src).
    SAASBITS_CSP_EXTRA         more CSP sources, e.g. "font-src https://fonts.gstatic.com": each directive's sources
                               are added to that directive (or the directive is added).
    SAASBITS_TEMPLATE_CONTEXT  a callable (or "module:attribute" naming one) called as fn(lang=<code>) on every page;
                               the dict it returns adds template variables. saasbits' own variables win over its keys.

Copyright (C) 2026 Avina Trading, Inc. Licensed under the GNU Affero General Public License v3.0 or later.
"""

from __future__ import annotations

import importlib
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from flask import Flask
from jinja2 import ChoiceLoader, FileSystemLoader, PrefixLoader

STATIC_PATH = "/theme"  # the theme's files: <saasbits>/theme/<file>


def _origin(url: str) -> str | None:
    """The origin of an absolute address (None for a path on this site). Only http(s) addresses, never `//host`."""
    if url.startswith("/") and not url.startswith("//"):
        return None
    p = urlsplit(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise RuntimeError(f"not a path on this site or an http(s) address: {url}")
    return f"{p.scheme}://{p.netloc}"


def extend_csp(csp: str, extra: dict[str, list[str]]) -> str:
    """`csp` with each directive's extra sources added (a directive it lacks is added at the end)."""
    parts = [d.strip() for d in csp.split(";") if d.strip()]
    names = [d.split()[0].lower() for d in parts]
    for name, sources in extra.items():
        if not sources:
            continue
        name = name.lower()
        if name in names:
            i = names.index(name)
            have = parts[i].split()
            parts[i] = " ".join(have + [s for s in sources if s not in have])
        else:
            parts.append(" ".join([name, *dict.fromkeys(sources)]))
            names.append(name)
    return "; ".join(parts)


def parse_csp_extra(text: str) -> dict[str, list[str]]:
    """Parses e.g. "font-src https://a; img-src https://b" -> {"font-src": ["https://a"], "img-src": ["https://b"]}."""
    out: dict[str, list[str]] = {}
    for part in (text or "").split(";"):
        bits = part.split()
        if not bits:
            continue
        if any(c in part for c in "\r\n,"):
            raise RuntimeError("SAASBITS_CSP_EXTRA: directives are separated by ';', sources by spaces")
        out.setdefault(bits[0].lower(), []).extend(bits[1:])
    return out


def theme_csp(base: str, cfg: dict[str, Any]) -> str:
    """The page CSP with the theme's stylesheet and script origins and SAASBITS_CSP_EXTRA added."""
    extra: dict[str, list[str]] = {}
    for key, directive in (("SAASBITS_STYLESHEET_URLS", "style-src"), ("SAASBITS_SCRIPT_URLS", "script-src")):
        for url in cfg.get(key) or []:
            origin = _origin(url)
            if origin:
                extra.setdefault(directive, []).append(origin)
    for name, sources in parse_csp_extra(cfg.get("SAASBITS_CSP_EXTRA") or "").items():
        extra.setdefault(name, []).extend(sources)
    return extend_csp(base, extra)


def context_function(spec: Any) -> Callable[..., dict[str, Any]] | None:
    """SAASBITS_TEMPLATE_CONTEXT: a callable, or "package.module:attribute" naming one; None when not set."""
    if not spec:
        return None
    if callable(spec):
        return spec
    module, sep, attr = str(spec).partition(":")
    if not sep or not module or not attr:
        raise RuntimeError("SAASBITS_TEMPLATE_CONTEXT must be a callable or 'module:attribute'")
    fn = getattr(importlib.import_module(module), attr)
    if not callable(fn):
        raise RuntimeError(f"SAASBITS_TEMPLATE_CONTEXT {spec} is not callable")
    return fn


def install(app: Flask, cfg: dict[str, Any]) -> None:
    """Template folder, theme files, extra stylesheets and scripts, the CSP and the context hook."""
    for key in ("SAASBITS_STYLESHEET_URLS", "SAASBITS_SCRIPT_URLS"):
        for url in cfg.get(key) or []:
            _origin(url)  # refuses anything but a path on this site or an http(s) address, at start-up
    folder = cfg.get("SAASBITS_TEMPLATE_DIR") or ""
    if folder:
        if not Path(folder).is_dir():
            raise RuntimeError(f"SAASBITS_TEMPLATE_DIR is not a folder: {folder}")
        own = app.jinja_env.loader
        app.jinja_env.loader = ChoiceLoader([FileSystemLoader(folder), PrefixLoader({"saasbits": own}), own])  # type: ignore[list-item]
    static = cfg.get("SAASBITS_STATIC_DIR") or ""
    if static and not Path(static).is_dir():
        raise RuntimeError(f"SAASBITS_STATIC_DIR is not a folder: {static}")
    app.config["SAASBITS_CSP"] = theme_csp(app.config["SAASBITS_CSP"], cfg)
    app.extensions["saasbits_theme_context"] = context_function(cfg.get("SAASBITS_TEMPLATE_CONTEXT"))
