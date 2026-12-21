# Versions and upgrades

saasbits follows [Semantic Versioning](https://semver.org/): `MAJOR.MINOR.PATCH`. `saasbits` and `saasbits-flask`
are released together with the same version; always install the same version of both.

## What the version promises

| Release | May contain | Never contains |
| --- | --- | --- |
| **Patch** (1.0.1) | Bug and security fixes. | New settings, schema changes, changes to the public API. |
| **Minor** (1.1.0) | New features, new settings (with safe defaults), new optional keys in manifests, plans and claims, **additive** schema migrations (new tables, new nullable columns). Deprecations, announced in the changelog and by `saasbits check`. | Removing or renaming anything public; a migration that drops or rewrites data; a new required setting. |
| **Major** (2.0.0) | Removals and renames of what was deprecated in the previous major; migrations that reshape data. | Anything that wasn't announced as deprecated during the previous major. |

A deprecated name keeps working, with a warning from `saasbits check`, until the next major version.

## The public API

Covered by the promise above, and by tests in this repository:

- **saasbits_flask**: every name in `saasbits_flask.__all__` (`has`, `role`, `limit`, `current_user`,
  `entitlements`, `viewing_as`, `login_required`, `feature_required`, `role_required`, ...).
- **Library mode**: `saasbits.embed.SaasbitsEmbedded` and its documented methods; the template globals
  `saasbits_view_as`, `saasbits_csrf`, `saasbits_login_url`, `saasbits_family_page_url`, `saasbits_accounts_url`;
  the hooks `on_account_deleted`, `on_family_changed`, `on_entitlements_changed`.
- **saasbits.testing**: `check_product`, `member`, `sign_in`, `ready`, `PASSWORD`.
- **Settings**: every `SAASBITS_*` setting in the README and docs.
- **Data formats**: product manifests, plans (prices included), the product file, entitlements and claims as the
  README documents them. New optional keys may appear in a minor release; code reading claims should ignore keys
  it doesn't know.
- **CLI commands**: `db upgrade`, `check`, `make-super-admin`, `import-*`, `export-accounts`, `products load`,
  `billing advance`, `prune`.
- **URLs** members and providers reach: the pages under the accounts path, `/billing/webhook`, the OpenID Connect
  endpoints.

Not covered: anything else (modules, functions and templates not listed here), the HTML of saasbits' pages, and the
database tables themselves (use the API, never query saasbits' tables from a product).

## Upgrading a product

Every release's changelog entry has an **Upgrading** part when there is anything to do. Then:

1. Change both pins in `requirements.txt` to the new version.
2. Run the product's tests. Keep one test that calls `saasbits.testing.check_product(app)`: it migrates a fresh
   accounts database, loads the product's manifest or product file, checks every plan and the product's settings.
3. Deploy: install, then `flask saasbits db upgrade`, then `flask saasbits check` (it exits non-zero on anything
   that needs fixing), then restart. Back the accounts database up before `db upgrade`.

### Let CI do it

Two files in each product repository make upgrades routine and safe:

- **`.github/dependabot.yml`**: Dependabot opens one pull request when a new saasbits is on PyPI, bumping both pins
  together:

  ```yaml
  version: 2
  updates:
    - package-ecosystem: pip
      directory: /
      schedule: { interval: weekly }
      groups:
        saasbits: { patterns: ["saasbits", "saasbits-flask"] }
  ```

- **The product's CI** runs on that pull request: its own tests (with the `check_product` test) and
  `flask saasbits check`. A green pull request is safe to merge; a red one says what an upgrade would break before
  anything is deployed.

## Rolling back

A **patch** or **minor** release can be rolled back by reinstalling the previous version: its migrations only add, and
the older version ignores what it doesn't know. `saasbits check` on the older version reports the newer schema;
that is expected until you upgrade again. For a **major** release, restore the accounts database from the backup
taken before `db upgrade`.
