"""Alembic environment: the engine comes from saasbits (db.migrations_config), or from DATABASE_URL.

SQLite changes a column by making the table again (batch mode). Foreign keys are switched off while the migrations
run, so making `users` again does not cascade into the rows that point at it; a foreign key check follows.
"""

import os

from alembic import context

from saasbits.db import make_engine, metadata

config = context.config


def run() -> None:
    engine = config.attributes.get("engine")
    if engine is None:
        engine = make_engine(os.environ.get("SAASBITS_DATABASE_URL") or os.environ["DATABASE_URL"])
    sqlite = engine.dialect.name == "sqlite"
    with engine.connect() as connection:
        if sqlite:  # outside a transaction, or SQLite ignores it
            connection.exec_driver_sql("PRAGMA foreign_keys=OFF")
            connection.commit()
        try:
            with connection.begin():
                context.configure(connection=connection, target_metadata=metadata, render_as_batch=sqlite)
                context.run_migrations()
                if sqlite:
                    broken = connection.exec_driver_sql("PRAGMA foreign_key_check").fetchall()
                    if broken:
                        raise RuntimeError(f"foreign key check failed after the migration: {broken[:5]}")
        finally:
            if sqlite:
                connection.rollback()
                connection.exec_driver_sql("PRAGMA foreign_keys=ON")
                connection.commit()


if context.is_offline_mode():
    raise SystemExit("saasbits migrations run online only")
run()
