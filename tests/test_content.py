"""Words and branding: every key used exists in English, and the brand comes from settings."""

import ast
import json
import re
from pathlib import Path

import pytest

from conftest import make_app
from saasbits.i18n import Translations, from_header

ROOT = Path(__file__).resolve().parents[1] / "src" / "saasbits"
KEY = re.compile(r"""_\(\s*["']([a-z_]+\.[a-z0-9_]*[a-z0-9])["']""")


def used_keys():
    keys = set()
    for f in list((ROOT / "templates").glob("*.html")) + list(ROOT.rglob("*.py")):
        keys |= set(KEY.findall(f.read_text()))
    return keys


def test_every_key_exists_in_english():
    words = Translations()
    keys = used_keys()
    assert len(keys) > 150
    missing = sorted(k for k in keys if not words.has(k))
    assert not missing
    for k in ("org.title", "msg.error_404", "mail.footer"):
        assert words.has(k)


def test_dynamic_keys_exist():
    words = Translations()
    for r in ("owner", "admin", "group_admin", "member"):
        assert words.has(f"role.{r}")
    for a in ("super_admin", "admin", "user"):
        assert words.has(f"role.access_{a}")
    for t in ("users", "orgs", "invites", "products", "plans", "clients", "log"):
        assert words.has(f"admin.tab_{t}")
    for s in ("active", "disabled"):
        assert words.has(f"admin.status_{s}")
    for a in ("disable", "enable", "super", "unsuper", "reset"):
        assert words.has(f"admin.action_{a}")
    for k in ("folder", "admin"):
        assert words.has(f"admin.source_{k}")
    for k in ("person", "organization"):
        assert words.has(f"admin.for_{k}")
    for k in ("number", "list"):
        assert words.has(f"admin.limit_kind_{k}")
    for k in ("saved", "restored", "imported"):
        assert words.has(f"admin.action_plan_{k}")
    for a in ("login_off", "login_on", "login_remove"):
        assert words.has(f"families.action_{a}")
    for a in ("under_13", "13_17"):
        assert words.has(f"families.age_{a}")
    assert words.has("mail.family_invite_subject") and words.has("mail.family_invite_body")
    for s in ("openid", "email", "profile", "entitlements", "family", "offline_access"):
        assert words.has(f"oidc.scope_{s}")
    for k in ("verify", "reset", "password_changed", "invite", "site_invite", "org_owner", "account_exists"):
        assert words.has(f"mail.{k}_subject") and words.has(f"mail.{k}_body")


def test_every_catalog_error_has_words():
    """Each refusal in plans.py / catalog.py (CatalogError("key") or _need(cond, "key")) has catalog.err_<key>."""
    words = Translations()
    keys = set()
    for name in ("plans.py", "catalog.py"):
        for node in ast.walk(ast.parse((ROOT / name).read_text())):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                pos = {"CatalogError": 0, "_need": 1}.get(node.func.id)
                if pos is not None and len(node.args) > pos:
                    arg = node.args[pos]
                    if isinstance(arg, ast.Constant):
                        keys.add(arg.value)
                    elif isinstance(arg, ast.JoinedStr):  # f"manifest_{what}"
                        keys |= {"manifest_features", "manifest_roles"}
    assert len(keys) > 25
    missing = sorted(k for k in keys if not words.has(f"catalog.err_{k}"))
    assert not missing


def test_every_client_error_has_words():
    """Each ClientError("key") in oidc/clients.py has oidc.err_<key>."""
    words = Translations()
    src = (ROOT / "oidc" / "clients.py").read_text()
    keys = set(re.findall(r'ClientError\(\s*"([a-z_]+)"', src))
    assert len(keys) >= 8
    assert not sorted(k for k in keys if not words.has(f"oidc.err_{k}"))


def test_language_files_are_valid_json_objects_of_strings():
    for f in (ROOT / "content").rglob("*.json"):
        doc = json.loads(f.read_text())
        assert isinstance(doc, dict) and all(isinstance(v, str) for v in doc.values()), f


def test_no_hard_coded_words_in_templates():
    """Text between tags in templates must come from _(): only template syntax, punctuation and ids remain."""
    for f in (ROOT / "templates").glob("*.html"):
        html = re.sub(r"{#.*?#}|{%.*?%}|{{.*?}}", "", f.read_text(), flags=re.S)
        html = re.sub(r"<(script|style)\b.*?</\1>", "", html, flags=re.S)
        for text in re.findall(r">([^<]+)<", html):
            assert not re.search(r"[A-Za-z]{2,}", text), (f.name, text.strip())


def test_translation_fallback_and_placeholders(tmp_path):
    extra = tmp_path / "words"
    (extra / "fr").mkdir(parents=True)
    (extra / "fr" / "auth.json").write_text(json.dumps({"login_title": "Connexion"}))
    words = Translations(extra=extra)
    assert words.get("fr", "auth.login_title") == "Connexion"
    assert words.get("fr", "auth.signup_title") == "Create your account"  # falls back to English
    assert words.get("en", "msg.password_short", n=12) == "The password needs at least 12 characters."
    assert words.get("en", "msg.invite_no_seats") == "Not enough seats: {left} left."  # a missing place stays visible
    assert words.get("en", "no.such_key") == "no.such_key"
    assert words.pick("fr-CA", "en") == "fr" and words.pick("de") == "en"
    assert from_header("de;q=0.5, fr-CA, en;q=0.8") == ["fr-CA", "en", "de"]


def test_branding_comes_from_settings(database_url):
    app = make_app(
        database_url,
        SAASBITS_BRAND_NAME="Acme Cloud",
        SAASBITS_BRAND_COLOR="#ff6600",
        SAASBITS_LOGO_URL="https://cdn.example.com/logo.png",
        SAASBITS_SUPPORT_EMAIL="help@example.com",
        SAASBITS_PRIVACY_URL="https://example.com/privacy",
        SAASBITS_TERMS_URL="https://example.com/terms",
    )
    c = app.test_client()
    page = c.get("/login").get_data(as_text=True)
    for marker in (
        "Acme Cloud",
        "https://cdn.example.com/logo.png",
        "mailto:help@example.com",
        "https://example.com/privacy",
        "https://example.com/terms",
    ):
        assert marker in page
    assert "#ff6600" in c.get("/brand.css").get_data(as_text=True)
    app.extensions["saasbits"].store.engine.dispose()


def test_extra_content_dir_overrides_words(database_url, tmp_path):
    (tmp_path / "en").mkdir()
    (tmp_path / "en" / "auth.json").write_text(json.dumps({"login_title": "Welcome back to {brand}"}))
    app = make_app(database_url, SAASBITS_CONTENT_DIR=str(tmp_path))
    assert "Welcome back to Acme Accounts" in app.test_client().get("/login").get_data(as_text=True)
    app.extensions["saasbits"].store.engine.dispose()


def test_bad_settings_are_refused(database_url):
    with pytest.raises(RuntimeError):
        make_app(database_url, SAASBITS_BRAND_COLOR="red;}body{display:none")
    with pytest.raises(RuntimeError):
        make_app(database_url, TESTING=False, SAASBITS_SECRET_KEY="")
