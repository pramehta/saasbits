"""connect(): one call for both ways of running saasbits, picked by SAASBITS_MODE."""

import pytest
from flask import Flask

from saasbits_flask import SaasbitsAuth, connect


def app_with(**config):
    app = Flask("product")
    app.config.update(TESTING=True, SECRET_KEY="k", SAASBITS_ISSUER="https://accounts.example.com",
                      SAASBITS_CLIENT_ID="cl_1", **config)  # fmt: skip
    return app


def test_server_mode_is_the_default():
    app = app_with()
    auth = connect(app, leeway=30)
    assert isinstance(auth, SaasbitsAuth) and app.extensions["saasbits_flask"] is auth and auth.leeway == 30
    assert isinstance(connect(app_with(SAASBITS_MODE="SERVER")), SaasbitsAuth)


def test_an_unknown_mode_is_refused():
    with pytest.raises(RuntimeError, match="SAASBITS_MODE"):
        connect(app_with(SAASBITS_MODE="sideways"))
