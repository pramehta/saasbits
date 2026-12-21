"""saasbits: a standalone accounts service.

Copyright (C) 2026 Avina Trading, Inc.

This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General
Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option)
any later version. It is distributed WITHOUT ANY WARRANTY; see the LICENSE file. A commercial license is also
available (COMMERCIAL-LICENSE.md).
"""

from typing import Any

__version__ = "1.1.1"


def create_app(config: dict[str, Any] | None = None) -> Any:
    """The app factory (saasbits.app.create_app), re-exported so `flask --app saasbits` works."""
    from .app import create_app as factory

    return factory(config)
