"""JSON for the signed-in member. `GET /api/me/entitlements?product=ID`: what they may use in one product.

Products will get the same answer inside their OpenID Connect tokens (stage 3); this endpoint reads the browser
session only, so it serves the saasbits pages themselves and same-site scripts.
"""

from __future__ import annotations

from typing import Any

from flask import Blueprint, g, jsonify, request

from ..web import is_super_admin, svc

bp = Blueprint("api", __name__, url_prefix="/api")


@bp.get("/me/entitlements")
def my_entitlements() -> Any:
    if not g.user:
        return jsonify(error="sign_in"), 401
    product = (request.args.get("product") or "").strip()
    ent = svc().catalog.entitlements(g.user, product, staff=is_super_admin()) if product else None
    if ent is None:
        return jsonify(error="unknown_product"), 404
    return jsonify(ent)
