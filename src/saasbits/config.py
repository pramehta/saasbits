"""Settings: defaults, then an env file that git ignores, then the environment, then what create_app() is given.

Every setting is read from an environment variable of the same name. Secrets (the secret key, the key-encryption
key, SMTP and Google credentials) belong only in the environment or in the env file, never in the repository.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

# name -> (default, kind). kind: str, bool, int, list (comma separated, lower-cased), urls (comma separated, as typed)
SETTINGS: dict[str, tuple[Any, str]] = {
    "SAASBITS_SECRET_KEY": ("", "str"),
    "DATABASE_URL": ("sqlite:///instance/saasbits.db", "str"),
    "SAASBITS_BASE_URL": ("", "str"),
    "SAASBITS_TRUSTED_HOSTS": ([], "list"),
    "SAASBITS_BRAND_NAME": ("saasbits", "str"),
    "SAASBITS_LOGO_URL": ("", "str"),
    "SAASBITS_HOME_URL": ("", "str"),  # where a sign-in with no `next` lands (default: the account page)
    "SAASBITS_BRAND_COLOR": ("#3559e0", "str"),
    "SAASBITS_SUPPORT_EMAIL": ("", "str"),
    "SAASBITS_PRIVACY_URL": ("", "str"),
    "SAASBITS_TERMS_URL": ("", "str"),
    "SAASBITS_LANGUAGE": ("en", "str"),
    "SAASBITS_INVITE_ONLY": (False, "bool"),
    "SAASBITS_TURNSTILE_SITE_KEY": ("", "str"),  # Cloudflare Turnstile on sign-up and forgot password (turnstile.py)
    "SAASBITS_TURNSTILE_SECRET": ("", "str"),
    "SAASBITS_BLOCKED_EMAIL_DOMAINS": ([], "list"),  # refused at sign-up, subdomains too (throwaway inboxes)
    "SAASBITS_BLOCKED_EMAIL_DOMAINS_FILE": ("", "str"),  # the same, one domain a line (# starts a comment)
    "SAASBITS_ALLOW_ORG_CREATE": (True, "bool"),
    "SAASBITS_SUPER_ADMIN_EMAILS": ([], "list"),
    "SAASBITS_GOOGLE_CLIENT_ID": ("", "str"),
    "SAASBITS_GOOGLE_CLIENT_SECRET": ("", "str"),
    "SAASBITS_MAILER": ("console", "str"),
    "SAASBITS_MAIL_FROM": ("no-reply@example.com", "str"),
    "SAASBITS_MAIL_DIR": ("instance/mail", "str"),
    "SAASBITS_SMTP_HOST": ("", "str"),
    "SAASBITS_SMTP_PORT": (587, "int"),
    "SAASBITS_SMTP_USER": ("", "str"),
    "SAASBITS_SMTP_PASSWORD": ("", "str"),
    "SAASBITS_SMTP_SECURITY": ("starttls", "str"),
    "SAASBITS_SES_REGION": ("", "str"),  # SAASBITS_MAILER=ses: the SES region, e.g. us-east-2
    "SAASBITS_COOKIE_SECURE": (True, "bool"),
    "SAASBITS_SESSION_DAYS": (14, "int"),
    "SAASBITS_SESSION_IDLE_DAYS": (0, "int"),
    "SAASBITS_TRUST_PROXY": (0, "int"),
    "SAASBITS_MANIFESTS": ("", "str"),
    "SAASBITS_PRODUCT_FILE": (
        "",
        "str",
    ),  # saasbits.product.json: a product's manifest and plans, applied when it changes
    "SAASBITS_DEFAULT_PLAN": ("free", "str"),
    "SAASBITS_TIERS": (["free", "pro", "elite"], "list"),
    "SAASBITS_BILLING": ("mock", "str"),  # mock | stripe
    "SAASBITS_STRIPE_SECRET_KEY": ("", "str"),
    "SAASBITS_STRIPE_WEBHOOK_SECRET": ("", "str"),
    "SAASBITS_OIDC_ISSUER": ("", "str"),
    "SAASBITS_KEY_ENCRYPTION_KEY": ("", "str"),
    "SAASBITS_OIDC_CODE_SECONDS": (60, "int"),
    "SAASBITS_OIDC_ACCESS_TOKEN_SECONDS": (600, "int"),
    "SAASBITS_OIDC_ID_TOKEN_SECONDS": (3600, "int"),
    "SAASBITS_OIDC_REFRESH_TOKEN_DAYS": (30, "int"),
    "SAASBITS_OIDC_KEY_RETIRE_DAYS": (7, "int"),
    "SAASBITS_OIDC_REFRESH_GRACE_SECONDS": (10, "int"),
    "SAASBITS_OIDC_REQUIRE_VERIFIED_EMAIL": (True, "bool"),
    "SAASBITS_BACKCHANNEL_TIMEOUT": (5, "int"),
    "SAASBITS_BACKCHANNEL_DELIVERY": ("", "str"),
    "SAASBITS_BACKCHANNEL_ATTEMPTS": (8, "int"),
    "SAASBITS_ALLOW_PRIVATE_BACKCHANNEL": (False, "bool"),
    "SAASBITS_DEV_HTTP_HOSTS": ("", "str"),
    "SAASBITS_RATE_LIMITER": ("", "str"),
    "SAASBITS_INVITES_PER_DAY": (100, "int"),
    "SAASBITS_FAMILIES": (True, "bool"),
    "SAASBITS_CHILD_AGE_GROUPS": (["under_13", "13_17"], "list"),
    "SAASBITS_CHILD_MIN_PASSWORD": (6, "int"),
    "SAASBITS_ACCOUNT_DELETED_EVENT": (True, "bool"),
    # theming (theme.py, docs/THEMING.md)
    "SAASBITS_TEMPLATE_DIR": ("", "str"),
    "SAASBITS_STATIC_DIR": ("", "str"),
    "SAASBITS_STYLESHEET_URLS": ([], "urls"),
    "SAASBITS_SCRIPT_URLS": ([], "urls"),
    "SAASBITS_CSP_EXTRA": ("", "str"),
    "SAASBITS_TEMPLATE_CONTEXT": ("", "str"),
}


def _convert(value: Any, kind: str) -> Any:
    if not isinstance(value, str):
        return value
    if kind == "bool":
        return value.strip().lower() in ("1", "true", "yes", "on")
    if kind == "int":
        return int(value)
    if kind == "list":
        return [v.strip().lower() for v in value.split(",") if v.strip()]
    if kind == "urls":
        return [v.strip() for v in value.split(",") if v.strip()]
    return value


def read_env_file(path: str | os.PathLike[str]) -> dict[str, str]:
    """KEY=VALUE lines; blank lines and # comments are skipped. Quotes around a value are removed."""
    out: dict[str, str] = {}
    p = Path(path)
    if not p.is_file():
        return out
    for line in p.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _sep, value = line.partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        out[key.strip()] = value
    return out


def load(overrides: dict[str, Any] | None = None, environ: dict[str, str] | None = None) -> dict[str, Any]:
    """The settings for one app. The env file is SAASBITS_ENV_FILE, or `.env` in the working directory. In library
    mode (overrides with SAASBITS_EMBEDDED) no env file is read unless SAASBITS_ENV_FILE names one: the working
    directory is the product's, and a `.env` there holds the product's settings, not saasbits'."""
    env = dict(os.environ if environ is None else environ)
    env_file = (overrides or {}).get("SAASBITS_ENV_FILE") or env.get("SAASBITS_ENV_FILE")
    if not env_file and not (overrides or {}).get("SAASBITS_EMBEDDED"):
        env_file = ".env"
    file_values = read_env_file(env_file) if env_file else {}
    cfg: dict[str, Any] = {}
    for name, (default, kind) in SETTINGS.items():
        raw = env.get(name, file_values.get(name, default))
        if name == "DATABASE_URL":
            raw = env.get("SAASBITS_DATABASE_URL") or file_values.get("SAASBITS_DATABASE_URL") or raw
        cfg[name] = _convert(raw, kind)
    for name, value in (overrides or {}).items():
        kind = SETTINGS.get(name, (None, "str"))[1]
        cfg[name] = _convert(value, kind)
    cfg["SAASBITS_SUPER_ADMIN_EMAILS"] = [e.lower() for e in cfg["SAASBITS_SUPER_ADMIN_EMAILS"]]
    return cfg
