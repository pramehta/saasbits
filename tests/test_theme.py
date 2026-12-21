"""Theming (theme.py, docs/THEMING.md): a host product's templates, files, stylesheets, scripts, CSP sources and
template variables, on the accounts server and in library mode; and the player switch only with families on."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest

from conftest import make_app
from saasbits import config as config_mod
from saasbits.theme import extend_csp, parse_csp_extra
from test_embed import A, build_host


def write(folder: Path, name: str, text: str) -> Path:
    path = folder / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


@pytest.fixture
def theme(tmp_path: Path) -> dict[str, str]:
    """A theme: a login page of its own, a base that extends saasbits' base, a stylesheet and a context hook."""
    templates, static = tmp_path / "templates", tmp_path / "static"
    write(
        templates,
        "login.html",
        '{% extends "base.html" %}{% block content %}<div class="host-login">{{ greeting }} {{ brand.name }}'
        '<form method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}"></form></div>{% endblock %}',
    )
    write(
        templates,
        "base.html",
        '{% extends "saasbits/base.html" %}{% block body_class %}host-theme{% endblock %}'
        '{% block head %}{% if theme_url %}<link rel="stylesheet" href="{{ theme_url(\'host.css\') }}">{% endif %}'
        "{% endblock %}",
    )
    write(static, "host.css", ".host-login { color: teal; }")
    return {"templates": str(templates), "static": str(static)}


def greet(lang: str) -> dict[str, Any]:
    """A host's template variables: its own words, and an attempt to replace one of saasbits' (which must lose)."""
    return {"greeting": f"hello-{lang}", "csrf_token": lambda: "forged", "families_on": True}


# ---------------------------------------------------------------------- the accounts server


def test_template_dir_replaces_pages_and_extends_saasbits_base(make: Any, theme: dict[str, str]) -> None:
    env = make(
        SAASBITS_TEMPLATE_DIR=theme["templates"], SAASBITS_STATIC_DIR=theme["static"], SAASBITS_TEMPLATE_CONTEXT=greet
    )
    page = env.client().text("/login")
    assert '<div class="host-login">hello-en Acme Accounts' in page
    assert 'class="host-theme"' in page  # the theme's base, extending saasbits' own
    assert 'href="/theme/host.css"' in page
    assert "saasbits.css" in page  # saasbits' base is still underneath
    assert 'value="forged"' not in page  # saasbits' own variables win over the host's
    assert env.client().get("/theme/host.css").get_data(as_text=True).startswith(".host-login")
    # a page the theme does not replace is saasbits' own, in the theme's base
    forgot = env.client().text("/forgot")
    assert 'class="host-theme"' in forgot and 'name="email"' in forgot


def test_theme_files_stay_in_their_folder(make: Any, theme: dict[str, str]) -> None:
    env = make(SAASBITS_STATIC_DIR=theme["static"])
    c = env.client()
    assert c.get("/theme/../templates/login.html").status_code == 404
    assert c.get("/theme/%2e%2e/templates/login.html").status_code == 404
    assert c.get("/theme/nothing.css").status_code == 404
    assert make().client().get("/theme/host.css").status_code == 404  # no theme folder: nothing served


def test_stylesheets_scripts_and_csp(make: Any) -> None:
    env = make(
        SAASBITS_STYLESHEET_URLS="/static/Site.css, https://fonts.example.net/css2?family=Inter",
        SAASBITS_SCRIPT_URLS="/static/theme.js",
        SAASBITS_CSP_EXTRA="font-src https://fonts.example.org; img-src https://cdn.example.com",
    )
    r = env.client().get("/login")
    page = r.get_data(as_text=True)
    assert '<link rel="stylesheet" href="/static/Site.css">' in page  # as typed: paths keep their case
    assert 'href="https://fonts.example.net/css2?family=Inter"' in page
    assert '<script src="/static/theme.js" defer></script>' in page
    csp = r.headers["Content-Security-Policy"]
    assert "style-src 'self' https://fonts.example.net;" in csp
    assert "script-src 'self';" in csp  # a script on this site needs nothing more
    assert "font-src https://fonts.example.org" in csp
    assert "img-src 'self' data: https: https://cdn.example.com" in csp


def test_csp_helpers() -> None:
    assert extend_csp("default-src 'self'; style-src 'self'", {"style-src": ["https://a", "'self'"]}) == (
        "default-src 'self'; style-src 'self' https://a"
    )
    assert extend_csp("default-src 'self'", {"font-src": ["https://b", "https://b"]}) == (
        "default-src 'self'; font-src https://b"
    )
    assert parse_csp_extra(" font-src https://a https://b ;; Img-Src data: ") == {
        "font-src": ["https://a", "https://b"],
        "img-src": ["data:"],
    }
    with pytest.raises(RuntimeError):
        parse_csp_extra("font-src https://a, https://b")


@pytest.mark.parametrize(
    "setting",
    [
        {"SAASBITS_STYLESHEET_URLS": "javascript:alert(1)"},
        {"SAASBITS_STYLESHEET_URLS": "//evil.example/x.css"},
        {"SAASBITS_SCRIPT_URLS": "theme.js"},
        {"SAASBITS_TEMPLATE_DIR": "/nonexistent/templates"},
        {"SAASBITS_STATIC_DIR": "/nonexistent/static"},
        {"SAASBITS_TEMPLATE_CONTEXT": "not-a-module-reference"},
    ],
)
def test_bad_theme_settings_refuse_to_start(database_url: str, setting: dict[str, str]) -> None:
    with pytest.raises(RuntimeError):
        make_app(database_url, **setting)


def test_context_hook_by_name(make: Any, theme: dict[str, str], tmp_path: Path, monkeypatch: Any) -> None:
    write(tmp_path / "mods", "host_words.py", "def words(lang):\n    return {'greeting': 'named-' + lang}\n")
    monkeypatch.syspath_prepend(str(tmp_path / "mods"))
    env = make(SAASBITS_TEMPLATE_DIR=theme["templates"], SAASBITS_TEMPLATE_CONTEXT="host_words:words")
    assert "named-en Acme Accounts" in env.client().text("/login")
    sys.modules.pop("host_words", None)


def test_settings_from_the_environment_keep_their_case() -> None:
    cfg = config_mod.load(
        environ={"SAASBITS_STYLESHEET_URLS": "/Static/A.css,https://x.example/B.css", "SAASBITS_TEMPLATE_DIR": "/T"},
        overrides={"SAASBITS_ENV_FILE": "/nonexistent"},
    )
    assert cfg["SAASBITS_STYLESHEET_URLS"] == ["/Static/A.css", "https://x.example/B.css"]
    assert cfg["SAASBITS_TEMPLATE_DIR"] == "/T"


# ---------------------------------------------------------------------- the player switch


def test_player_switch_only_with_families(make: Any) -> None:
    on = make().client().text("/login")
    assert 'class="modes"' in on and "mode=child" in on
    env = make(SAASBITS_FAMILIES="0")
    off = env.client()
    for page in (off.text("/login"), off.text("/login?mode=child"), off.text("/signup")):
        assert 'class="modes"' not in page
        assert "mode=child" not in page
        assert 'name="username"' not in page  # mode=child is ignored: the adults' sign-in


# ---------------------------------------------------------------------- library mode


def test_library_mode_theme(database_url: str, theme: dict[str, str]) -> None:
    host = build_host(
        database_url,
        SAASBITS_TEMPLATE_DIR=theme["templates"],
        SAASBITS_STATIC_DIR=theme["static"],
        SAASBITS_TEMPLATE_CONTEXT=greet,
        SAASBITS_STYLESHEET_URLS="/static/site.css",
        SAASBITS_CSP_EXTRA="font-src https://fonts.example.org",
        SAASBITS_FAMILIES=False,
    )
    try:
        c = host.test_client()
        r = c.get(A + "/login")
        page = r.get_data(as_text=True)
        assert '<div class="host-login">hello-en Acme Accounts' in page
        assert f'href="{A}/theme/host.css"' in page  # under the accounts path
        assert '<link rel="stylesheet" href="/static/site.css">' in page  # the product's own file, same origin
        assert "font-src https://fonts.example.org" in r.headers["Content-Security-Policy"]
        assert c.get(A + "/theme/host.css").status_code == 200
        assert 'class="modes"' not in c.get(A + "/signup").get_data(as_text=True)
    finally:
        host.extensions["saasbits_embedded"].store.engine.dispose()
