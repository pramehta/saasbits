# Contributing to saasbits

Thank you for helping. Bug reports, fixes, documentation and translations are all welcome.

## Before you start

- **Security problems**: never in a public issue. See [SECURITY.md](SECURITY.md).
- **Bigger changes**: open an issue first, so we can agree on the approach before you spend time on it.
- **Contributor licence agreement**: saasbits is AGPL-3.0-or-later and also offered under a commercial licence, so
  every contribution needs the agreement in [CLA.md](CLA.md). Your first pull request asks you to accept it.

## Working on the code

```sh
python3 -m venv .venv
.venv/bin/pip install -c constraints.txt -e '.[dev]' -e clients/flask
.venv/bin/pytest                       # SQLite
.venv/bin/ruff check . && .venv/bin/ruff format --check .
```

PostgreSQL: set `SAASBITS_TEST_DATABASE_URL=postgresql+psycopg://user:pass@localhost/saasbits_test` and install
`.[dev,postgres]`. CI runs both databases on Python 3.11 to 3.13.

## The rules every change follows

The ground rules are in [docs/PLAN.md](docs/PLAN.md). In short:

- **Generic**: no customer's names, data, prices or domains, in code, tests or docs. Use "Acme" and `example.com`.
- **Every word people see** comes from `src/saasbits/content/<language>/*.json`; a test fails on words written into
  templates.
- **Schema changes** are Alembic migrations, and only additive in a minor release
  ([docs/VERSIONING.md](docs/VERSIONING.md)).
- **A new setting** goes in `config.py` with a safe default, and in the docs.
- **Tests** for every change. The public API (docs/VERSIONING.md) changes only as that document allows.
- **The changelog**: add your change under `## [Unreleased]`, with an **Upgrading** note when people need to do
  anything.

## Releasing (maintainers)

1. Move `[Unreleased]` in CHANGELOG.md to the new version and date; set the same version in `pyproject.toml`,
   `clients/flask/pyproject.toml`, `src/saasbits/__init__.py` and `clients/flask/src/saasbits_flask/__init__.py`.
2. Merge to `main`, then tag: `git tag v1.2.3 && git push origin v1.2.3`.
3. The release workflow tests the tag on both databases, builds both packages and makes the GitHub release from
   the changelog entry, with the packages attached. Products' upgrade workflows notice the new release.
