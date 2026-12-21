# saasbits: build plan

saasbits is one standalone service for sign-in, users, organizations and families, roles and permissions, features,
plans and pricing. Products sign in through it with OpenID Connect and keep their own apps and data.

## Ground rules (every stage)

- **Generic.** No customer's names, data, prices, domains or secrets in this repository. Each customer's manifests,
  plans and branding live in that customer's own setup, never here. Examples and tests use neutral names ("Acme",
  "example.com").
- **License.** AGPL-3.0-or-later (LICENSE), plus a paid commercial license from the copyright holder
  (COMMERCIAL-LICENSE.md). Contributions need the contributor license agreement (CLA.md).
- **Branding is configuration.** Product name, logo, colours, support email, legal links and every word people see
  come from settings and language files (`saasbits/content/<lang>/*.json`). No hard-coded wording in templates or code.
- **Databases.** SQLAlchemy 2 Core, the same code on SQLite (small installs, tests) and PostgreSQL (production).
  Schema changes through Alembic migrations.
- **Security.** Argon2id passwords, CSRF on every form, rate limits on sign-in and mail, constant-time comparisons,
  no user enumeration in messages, session epoch for "sign out everywhere", an audit log of security events,
  secure cookie settings, HTTP security headers. Secrets only from the environment or an env file that git ignores.
- **Quality.** pytest, run on SQLite locally and on SQLite + PostgreSQL in CI (GitHub Actions). Ruff for lint.
  Type hints on public functions. Every stage ends with its check passing.

## Stages

1. **Core service.** Users, sign-in (password and Google), email verification and password reset, organizations,
   groups, invitations, the audit log, the account page (profile, password, sessions, export, delete), a minimal
   admin page (users, organizations). *Check:* tests pass on SQLite and PostgreSQL.
2. **Products, features, plans.** Product manifests, plans that span products, entitlements, the admin console with
   plan history and Restore, billing behind one interface (a mock first). *Check:* an existing app's plan file loads
   as product manifests, with every plan giving exactly the features it gave before.
3. **OpenID Connect and the client library.** Authorization code + PKCE, ID tokens with entitlements, discovery and
   JWKS with key rotation, back-channel logout, `saasbits-flask`, an example app. *Check:* the example app signs in,
   checks a feature, and signs out everywhere.
4. **Families.** Parents, children's profiles, children's own logins set by a parent, under-13 privacy rules.
   *Check:* a parent adds a child, the child signs in, the parent can remove all the child's data.
5. **First customers connect.** Existing apps switch their sign-in, accounts and plans to saasbits, tested against a
   copy of their live users. *Check:* the apps' own test suites pass; every copied user signs in and keeps the same
   plan, organizations and features.
6. **First customers go live**, with a backup, a dry run and a rollback path.
