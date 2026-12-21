"""saasbits-flask: sign a Flask app's members in through saasbits (OpenID Connect), with their features, roles and
limits.

    from saasbits_flask import SaasbitsAuth, login_required, feature_required, has, current_user

    auth = SaasbitsAuth(app)   # SAASBITS_ISSUER, SAASBITS_CLIENT_ID, SAASBITS_CLIENT_SECRET in app.config

or, for either way of running saasbits (SAASBITS_MODE=server, the default, or library: saasbits inside this app):

    auth = connect(app)

Copyright (C) 2026 Avina Trading, Inc. Licensed under the GNU Affero General Public License v3.0 or later.
"""

from .auth import (
    SaasbitsAuth,
    SaasbitsError,
    child,
    children,
    claims_version,
    csrf_token,
    current_user,
    entitlements,
    family,
    family_page_url,
    feature_required,
    has,
    is_child,
    limit,
    login_required,
    login_url,
    logout_response,
    mark_stale,
    orgs,
    personal_plan,
    personal_tier,
    refresh_entitlements,
    role,
    role_required,
    sign_out,
    viewing_as,
)
from .connect import connect
from .sessions import MemorySessionStore, SessionStore, SQLiteSessionStore
from .transport import FlaskTransport, Response, Transport, UrllibTransport

__version__ = "1.1.0"
__all__ = [
    "FlaskTransport",
    "MemorySessionStore",
    "Response",
    "SQLiteSessionStore",
    "SaasbitsAuth",
    "SaasbitsError",
    "SessionStore",
    "Transport",
    "UrllibTransport",
    "child",
    "children",
    "claims_version",
    "connect",
    "csrf_token",
    "current_user",
    "entitlements",
    "family",
    "family_page_url",
    "feature_required",
    "has",
    "is_child",
    "limit",
    "login_required",
    "login_url",
    "logout_response",
    "mark_stale",
    "orgs",
    "personal_plan",
    "personal_tier",
    "refresh_entitlements",
    "role",
    "role_required",
    "sign_out",
    "viewing_as",
]
