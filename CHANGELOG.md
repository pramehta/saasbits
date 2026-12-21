# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.1.1] - 2026-12-21

### Fixed
- A fresh install applied its product file (`SAASBITS_PRODUCT_FILE`) only on its second start: at the first one the
  tables did not exist yet when the file was read. Library mode with `SAASBITS_AUTO_MIGRATE` now applies it right
  after migrating, and `saasbits db upgrade` applies it after creating the tables.

## [1.1.0] - 2026-12-21

Sign-up protection built in. No database change; nothing to do to upgrade (both features are off until set).

### Added
- **Cloudflare Turnstile**: set `SAASBITS_TURNSTILE_SITE_KEY` and `SAASBITS_TURNSTILE_SECRET` and sign-up and
  "forgot password" carry the widget; the page CSP allows Cloudflare's script and frame. It fails closed (no token,
  a refusal or Cloudflare not answering all refuse the form). A `SAASBITS_CAPTCHA` object, when given, still wins.
- **Blocked email domains**: `SAASBITS_BLOCKED_EMAIL_DOMAINS` (comma list) and `SAASBITS_BLOCKED_EMAIL_DOMAINS_FILE`
  (one a line, `#` comments) are refused at self sign-up, subdomains included (`a@inbox.example.net` is blocked by
  `example.net`). An invitation's address is the inviter's choice, so invited sign-ups are not checked.

### Theming
- docs/THEMING.md lists the pages added in 1.0 (`billing.html`, `admin_product.html`) and the View as blocks'
  class names (`saasbits-view-as-pick`, `saasbits-view-as`), now part of the stable contract.

## [1.0.0] - 2026-12-21

Products sell their plans and take payments; super admins can see a product as any role or member; each product has
its own console page; a product's manifest and plans live in one file in its repository. saasbits-flask 1.0.0
(`viewing_as()`). No database change.

### Added
- **Prices on plans**: `"prices": {"currency": "usd", "month": 1000, "year": 10000}` (whole minor units),
  `"trial_days"` and `"public"` (offered on the plans page). Optional and stored only when set, so plans that aren't
  sold keep their exact shape. The plan editor takes amounts as people type them (9.99) and shows prices.
- **Plan and billing pages** (`/billing`): the member's plan and every organization they own or administer, the
  plans on offer for the chosen month or year, buying, cancelling at the end of the period, resuming, and the
  provider's own page for cards and invoices. Only owners and admins pay for an organization.
- **Stripe** (`SAASBITS_BILLING=stripe`, `SAASBITS_STRIPE_SECRET_KEY`, `SAASBITS_STRIPE_WEBHOOK_SECRET`): Checkout
  priced from the plan itself, changing plan in place while paying, cancel/resume, the customer portal, and a
  signed webhook (`/billing/webhook`) for `checkout.session.completed` and `customer.subscription.updated` /
  `deleted` that only ever touches the plan the subscription bills. No new dependency.
- The billing interface gains `interval` and `return_url` on `checkout()`, and `portal()`; the mock supports both.
- **View as** (library mode): `POST /admin/view-as` (super admins only, audited) shows the product as a role (guest,
  a plan, a product role: the admin's own account with only that plan, admin tools off) or as a member (their own
  claims, read-only: the product's routes answer 403 to any change; never another super admin). `{{
  saasbits_view_as() }}` draws the picker or the banner; `saasbits_flask.viewing_as()` says who is viewed.
- **Product console** (`/admin/product/<id>`): plans and pricing, roles (the same names in every product), features
  and limits per plan, payments (webhook address and events), members with View as, and install lines.
- **Product file** (`SAASBITS_PRODUCT_FILE`, `saasbits.product.json`): a product's manifest and plans, applied at
  start when the file changed since it was last applied, so console edits in between stay; exported from the
  console's Install view.

- **`saasbits check`** (`flask saasbits check` in library mode): the version, migrations still to run, unknown or
  deprecated `SAASBITS_*` settings, and whether the product file passes; exits non-zero on anything to fix. Run it
  after every install or upgrade, before the app starts.
- **`saasbits.testing`** for a product's own tests: `check_product(app)` (one test that catches most upgrade
  problems), `member(...)` and `sign_in(...)`.
- Releases are GitHub releases of this public repository; products install a release tag (docs/LIBRARY.md).
  docs/VERSIONING.md states what each kind of release may change, the public API, and how a product's CI makes
  upgrades routine.

### Changed
- A product registered from a product file, like one from the manifests folder, can only be changed through its file.

### Upgrading
- From 0.9.x: pin both packages to the `v1.0.0` tag of https://github.com/pramehta/saasbits (public: no deploy key),
  run
  `flask saasbits db upgrade` (no schema change since 0.9.4) and `flask saasbits check`. Add
  `{{ saasbits_view_as() }}` to your layout to offer View as.

## [0.9.4] - 2026-12-09

Mail through Amazon SES, and sign-up invitations a library-mode product can send from its own admin pages.
saasbits-flask is unchanged (0.9.1). No database change.

### Added
- `SAASBITS_MAILER=ses` with `SAASBITS_SES_REGION`: Amazon SES through its SMTP interface (host
  `email-smtp.<region>.amazonaws.com`, port 587, STARTTLS), with the SES SMTP credentials in `SAASBITS_SMTP_USER` /
  `SAASBITS_SMTP_PASSWORD`. A missing region or credentials refuse to start.
- Every message carries a `Date` and a `Message-ID` of the sender's own domain (mail without them is more often
  filed as spam).
- Library mode: `SaasbitsEmbedded.invite_signup(email, invited_by=None)`, `signup_invites()` and
  `revoke_signup_invite(id)`: what the admin console's Invitations tab does (invite-only mode), for a product's own
  admin page. The mailed link uses `SAASBITS_EXTERNAL_URL`, whatever request the product is serving.

### Changed
- A new account made through a sign-up invitation lands at `SAASBITS_HOME_URL` when it is set (library mode: back
  into the product), not always on the account page. Unset, it is the account page as before.

## [0.9.3] - 2026-12-08

### Added
- `SAASBITS_HOME_URL`: where a sign-in, email confirmation or password reset with no `next` lands (a path on the same
  site; default: the account page). Library-mode products set it so people return to the product, not the account page.

## [0.9.2] - 2026-12-08

A theming hook: a product dresses saasbits' pages in its own look, in both modes. saasbits-flask is unchanged
(0.9.1). No database change.

### Added
- **Theming** ([docs/THEMING.md](docs/THEMING.md)), on the accounts server and in library mode:
  `SAASBITS_TEMPLATE_DIR` (a folder of templates searched before saasbits' own, a Jinja `ChoiceLoader`; saasbits'
  templates stay reachable as `saasbits/<name>`, so a theme can extend `saasbits/base.html` or replace it),
  `SAASBITS_STATIC_DIR` (the theme's files, served at `/theme/<file>`, same origin), `SAASBITS_STYLESHEET_URLS` and
  `SAASBITS_SCRIPT_URLS` (added to every page; an `https://` address's origin joins the CSP), `SAASBITS_CSP_EXTRA`
  (more CSP sources, e.g. web fonts) and `SAASBITS_TEMPLATE_CONTEXT` (a function `fn(lang=...)`, or
  `module:attribute`, whose dict adds template variables such as a product's wording function; saasbits' own
  variables win). Bad values refuse to start. THEMING.md lists the stable contract: the templates, the variables
  each page gets, `base.html`'s blocks and the variables on every page.
- `base.html` blocks `head`, `body_class`, `header` and `footer`; template variables `app_name`, `stylesheet_urls`,
  `script_urls` and `theme_url()`.
- Settings of the new kind "urls" (comma-separated, as typed: paths keep their case).

### Fixed
- **Library mode: a request to the product's own pages no longer breaks a sign-in in progress.** Before anyone signs
  in, saasbits' cookie holds the open sign-in form's CSRF token (and an invitation); the product's app deleted any
  saasbits cookie without a signed-in member, so loading one of the product's files (a theme's stylesheet) or a
  product page in another tab made the next sign-in fail as an expired form. Only a cookie whose member or session
  is no longer valid is removed now.

### Tested
- With `SAASBITS_FAMILIES=0` the sign-in and sign-up pages show no player ("child") switch and `?mode=child` is
  ignored (it already was; now a test says so).

## [0.9.1] - 2026-12-08

Fixes found by products running library mode, and an account exporter. saasbits-flask 0.9.1. No database change.

### Fixed
- **Library mode no longer signs people out of other apps on the same host.** Its cookie was named
  `saasbits_session`, like the accounts server's, and browsers share a host's cookies across ports; a library-mode
  app that could not verify that cookie deleted it. The default is now `saasbits_<product>_session`
  (`SAASBITS_COOKIE_NAME` still overrides it), and a cookie of that name that the install did not sign is ignored:
  neither the product's requests nor saasbits' pages delete it. Members of a 0.9.0 library-mode app sign in once
  more after the upgrade (their cookie had the old name).
- **Library mode reads no stray `.env`.** It no longer falls back to a `.env` in the working folder (the product's
  own settings file) for its database or any other setting; only a file named by `SAASBITS_ENV_FILE` is read. The
  accounts server still reads `./.env` by default.

### Added
- **`claims_version()`** (saasbits-flask, both modes) and a `claims_version` field in the session record: a short
  fingerprint of the claims the product sees (user fields, entitlements, family) that changes only when they change,
  for products that cache what they derive from the claims. (`checked_at` is the current time on every library-mode
  request and is no change signal.) `saasbits.claims.claims_version(record)` computes the same value.
- **`logout_response(next=None)`** and **`sign_out()`** (saasbits-flask, both modes): a product's own sign-out view
  returns `logout_response(next)` without branching on the mode. In server mode it ends the local session and the
  accounts server's (end-session redirect with `id_token_hint`), then the browser comes back through
  `SAASBITS_AFTER_LOGOUT_PATH` and on to `next` (a path of the app only). `sign_out()` ends only the app's session.
  `SaasbitsAuth.logout_response` and `SaasbitsEmbedded.logout_response`; `/auth/logout` uses them.
- **`saasbits export-accounts OUT.json`** (`flask --app <product> saasbits export-accounts` in library mode): writes
  `saasbits-accounts/1`, the format `import-accounts` reads, with password hashes, Google links, plans, organizations
  (groups, members, open invitations), families (guardian confirmations, children and their logins, approvals) and
  product roles. Filters `--product`, `--family`, `--email` (repeatable), `--source`, `--no-approvals`. The file is
  written readable by its owner only and the command warns that it is sensitive; an `accounts_exported` audit entry
  records the counts. docs/LIBRARY.md "Moving between modes" shows both directions.

## [0.9.0] - 2026-12-08

Library mode: saasbits inside a product's own Flask app. saasbits-flask 0.9.0. No database change.

### Added
- **Library mode** (`saasbits.embed.SaasbitsEmbedded`, docs/LIBRARY.md): saasbits' pages (sign-in, sign-up,
  confirmation, reset, account, families, organizations, invitations, admin console) mounted under `/accounts` on the
  product's own origin, with the product's own accounts database (`SAASBITS_DATABASE_URL`, default a SQLite file in
  the instance folder). The product reads saasbits' signed session cookie itself and checks it with saasbits' rules
  (active account, session epoch, open server-side session record) on every request; the claims come from the same
  code as the OpenID Connect provider's. `/auth/login` and `/auth/logout` keep their addresses. Events
  (`on_account_deleted`, `on_family_changed`, `on_entitlements_changed`) are in-process calls inside the product's
  app context. CLI: `flask --app <product> saasbits db upgrade | make-super-admin | import-plans | import-accounts |
  products load | billing advance | prune`. No OpenID Connect provider, client registration or third-party approvals
  in this mode.
- `<accounts>/start` (library mode): what the authorization endpoint does for a product, on the same site
  (`prompt=login`, the player sign-in for `hint=child`, "confirm your email first").
- `saasbits prune` (both modes): old session records and rate-limit tries, plus the OpenID Connect upkeep on a server.
- saasbits-flask: `connect(app, ...)` picks `SaasbitsAuth` or library mode by `SAASBITS_MODE` (`server` default,
  `library`).
- The example app runs both ways with the same code (`SAASBITS_MODE`); `tests/test_example_modes.py` runs one
  scenario in both modes.

### Changed
- Claims are built by `saasbits.claims.member_claims` (the provider calls it; library mode too).
- Sign-in `next` addresses made by saasbits' pages carry the prefix they are mounted under (none on a server).
- `create_app` takes `SAASBITS_EMBEDDED` (library mode builds it so): no provider, no `/oauth` endpoints, no
  Connected apps tab, no `clients`/`keys`/`oidc`/`backchannel` commands, no key-encryption key needed.

## [0.8.0] - 2026-12-08

Fixes from round-3 browser checks, and contract D for the products. saasbits-flask 0.8.0. Database revision `0008`
(`backchannel_outbox.event`, `oidc_clients.initiate_login_uri`): run `saasbits db upgrade`.

### Added
- **Entitlements-changed notices (contract D)**: when a member's organizations (join, leave, removed), organization
  role or group, an organization's status, name or plan, their own plan assignment (a parent's reaches their
  children), a product role or the super-admin flag change, every first-party client where they have an open session
  gets a logout-token-shaped JWT with `sub` = the member and `events` = `{"urn:saasbits:event:entitlements-changed":
  {}}` through the outbox. No session ends; one waiting notice per client and member; 4xx is not retried.
- **`initiate_login_uri`** on clients (admin form, `saasbits clients add --initiate-login-uri`): the product's own
  sign-in page.
- **`return_to` on `/family` and `/family/me`**: a first-party app's address (same origin as one of its registered
  redirect, post-logout or initiate-login URIs) shown as "Back to <app>".
- saasbits-flask: entitlements-changed notices (`mark_stale(sub)`, then the optional `on_entitlements_changed(sub)` /
  `SAASBITS_ON_ENTITLEMENTS_CHANGED`), `family_page_url(return_to=None)` (template global
  `saasbits_family_page_url`).

### Changed
- An email confirmed in a browser that did not sign up no longer continues the product's stored sign-in request (the
  product refused the callback: its state belonged to the first browser). That browser shows "Your email is
  confirmed. Continue to <app>" (`/confirmed`), whose button goes to the app's `initiate_login_uri`, else its first
  post-logout URI, else its redirect URI's origin + `/`. The browser that signed up still goes straight back.

### Fixed
- `next` (and the player mode) is kept on every link between the sign-in, sign-up and forgotten-password pages,
  the header's "Sign in" and "Create account" tabs included.

## [0.7.0] - 2026-12-08

Fixes from real-browser end-to-end checks, and three contracts for the products. saasbits-flask 0.7.0.

### Added
- **Organization names in the entitlements** (`orgs`): `{"<org_id>": {"name", "role", "group_id", "group_name"}}` for
  every active organization the member belongs to, in the ID token `entitlements` claim (at most 50, like
  `roles.org`), userinfo, `/api/entitlements` and `/api/me/entitlements`. `roles.org` is unchanged.
- **The member's own plan** in the entitlements: `personal_plan` and `personal_tier` (their own assignment or the
  default plan, organizations' plans left out; a child's is the family's). `tier` is unchanged (the highest of all).
- **`login_hint=child`** on `/oauth/authorize`: the sign-in opens in Player (child) mode; an adult already signed in
  on that browser is not used silently (a "Signed in as ..." line, a "Continue as ..." link); a child's sign-in
  replaces the adult's saasbits session there. With `prompt=none` such an adult gets `login_required`.
- **Family-changed notices**: when a parent adds, removes, renames, pauses or resumes a child or changes their login,
  first-party clients where a parent has a session get a logout-token-shaped JWT (`sub` = the parent, `events` =
  `{"urn:saasbits:event:family-changed": {"family_id": ...}}`) through the outbox. It signs nobody out. Database
  revision `0007` (`backchannel_outbox.family_id`). A 4xx answer to one is not retried.
- saasbits-flask: `orgs()`, `personal_plan()`, `personal_tier()`, `login_url(next, login_hint=None)` (and
  `/auth/login?hint=child`, template global `saasbits_login_url`), `mark_stale(sub)`, `on_family_changed(sub,
  family_id)` (`SAASBITS_ON_FAMILY_CHANGED`; the parent's sessions are marked stale first, so their next request
  reads userinfo again), `verify_backchannel_token()`, and `mark_stale` on both session stores.

### Changed
- A paused child (or one whose login is switched off) who gives the RIGHT password sees "Your account is paused for
  now. Ask a parent." (403); a wrong password still gets the generic answer. Adults switched off by an administrator
  still get the generic answer.
- Signing up from a product's sign-in keeps `next` through the confirmation mail (and the "already have an account"
  mail, and the "send a new link" button on the confirm-first page): after confirming, in any browser, the member
  continues to the product. Signing up from a co-parent invitation pre-fills the invited address and, with it, signs
  the new parent in and returns them to the invitation's page without a mail.
- The OAuth error page speaks plainly ("Sign-in couldn't be finished. Please go back and try again."); the error code
  is under "Details for support", and children see no technical text.
- Back-channel delivery: `SAASBITS_BACKCHANNEL_TIMEOUT` defaults to 5 seconds (was 3); the first retry comes after
  2 seconds, then 10, 20, 40 ... as before.

## [0.6.0] - 2026-12-08

Stage 5, first step: existing apps move their accounts into saasbits.

### Added
- `saasbits import-accounts FILE.json [--dry-run] [--map-out MAP.json] [--source NAME] [--rename-collisions]`: an
  app's users, organizations (groups, members), families (parents, children, approvals) and product roles, from a
  documented, versioned file (`saasbits-accounts/1`; README, "Moving an existing app's accounts in"). Merged by
  email across apps (the higher-tier plan stays; Google account conflicts refuse that user), idempotent per
  (source, ref), one transaction, refused as a whole when a plan, product role or client is missing, a dry run that
  saves nothing, the ref -> id map for the app, an audit entry with counts only. Argon2id, Werkzeug scrypt and
  pbkdf2 hashes keep working; other kinds come in without a password. Open invitations are listed to be re-sent.
- Database revision `0006`: `import_refs` (source, kind, ref -> id) and `family_members.attested_note` (a parent's
  guardian note brought over by the import, in their data export).

### Changed
- Deleting an account (or the last member of a family) also removes its import refs; importing the same file again
  then makes a new account.

## [0.5.0] - 2026-12-08

Fixes for the findings of an independent security review. Each finding has a regression test
(`tests/test_review_fixes.py`, `clients/flask/tests/test_sbf_review_fixes.py`).

### Security
- **Email confirmation no longer hands over a password someone else chose** (high). Someone could sign up with an
  address listed in `SAASBITS_SUPER_ADMIN_EMAILS`; when the real owner clicked the confirmation mail, the attacker's
  account was confirmed and became a super admin. The link now confirms only in the browser signed in to that
  account, or after the account's password is entered on its page; otherwise the clicker sets a new password there
  (the old one stops working, every session ends). Opening the link changes nothing by itself. A configured super
  admin also needs a password set at or after the confirmation (or none: Google); `saasbits make-super-admin` is the
  recommended way.
- **Unconfirmed accounts get no privileges** (medium): the admin console's organization for an owner's email binds
  only a confirmed account (else an invitation is mailed); product roles and plans by email need a confirmed account
  (else a clear refusal); creating organizations and inviting need a confirmed address; the provider refuses to give
  a product a code for an adult whose address is not confirmed (`SAASBITS_OIDC_REQUIRE_VERIFIED_EMAIL`, on by
  default; a page offers a new confirmation link; `prompt=none` gets `access_denied`).
- **Host header poisoning** (medium): outside tests and debug mode saasbits refuses to start without
  `SAASBITS_BASE_URL`; mailed links, the issuer and the Google redirect URI never come from the request; Flask's
  `TRUSTED_HOSTS` is set from the base URL and issuer hosts plus `SAASBITS_TRUSTED_HOSTS`; `X-Forwarded-Host` is no
  longer trusted behind `SAASBITS_TRUST_PROXY`.
- **Signing out ends the session on the server** (medium): every browser session has a record (`user_sessions`);
  a copied cookie stops working after sign-out, unknown and ended `sid`s are refused, no code is issued or exchanged
  for an ended `sid`, and an ended `sid` never opens again for a client. Sessions end `SAASBITS_SESSION_DAYS` after
  the sign-in (absolute) and after `SAASBITS_SESSION_IDLE_DAYS` unused.
- **Timing** (low): a sign-in for an account without a password (Google only), or a child without one, takes as long
  as any other.
- **Invitation phishing** (low): the subject carries only the product's name; organization, family and inviter
  names are quoted in the body as plain words, link-like text broken up; a daily cap per member
  (`SAASBITS_INVITES_PER_DAY`, default 100).
- **Authorization codes** (low) are claimed only after the redirect_uri and the PKCE verifier are checked: a wrong
  verifier no longer burns the legitimate client's code; a second use of a code that worked still revokes its tokens.
- **saasbits-flask sessions expire** (low): idle 12 hours and absolute 14 days (configurable), checked with the
  provider every 10 minutes (an account switched off or deleted ends the session), expired records purged hourly.
- **Concurrent refreshes** (low): the client saves new tokens at once, under a per-session lock and a
  compare-and-swap on a version; the provider gives the immediately previous refresh token the same answer for
  `SAASBITS_OIDC_REFRESH_GRACE_SECONDS` (default 10) instead of revoking the line.
- **Back-channel logout** (low) goes through a durable outbox and a worker (`SAASBITS_BACKCHANNEL_DELIVERY`), with
  retries and backoff (`SAASBITS_BACKCHANNEL_ATTEMPTS`), also for the account-deleted notice; back-channel URIs on
  private, loopback, link-local or other non-public addresses are refused at registration and at delivery (DNS
  answers checked, the checked address connected to) unless `SAASBITS_ALLOW_PRIVATE_BACKCHANNEL`.
- **Rate limits** (low): a database-backed limiter shared by every worker process (`SAASBITS_RATE_LIMITER`, `db` by
  default, `memory` in tests); wrong passwords also counted per account from anywhere (`login_email`); reset mails
  limited per address, per email + address and per email, so a third party cannot block the owner's own request.
- Smaller items: `prompt=login` and `max_age=0` need a sign-in from the last 10 seconds; ID tokens live at most an
  hour and retired keys stay published at least that long; `SAASBITS_KEY_ENCRYPTION_KEY` is required in production
  and must differ from the secret key; the client's `/auth/logout` is a POST with a CSRF token (GET shows a
  confirmation page); the raw invitation token no longer sits in the session cookie (its SHA-256 does); the client
  builds its redirect URI only from `SAASBITS_EXTERNAL_URL` (required outside tests); CI installs exact versions from
  `constraints.txt` and `pyproject.toml` bounds major versions.

### Added
- `saasbits backchannel deliver [--loop]` and `saasbits backchannel list`; `saasbits oidc prune` also prunes session
  records, delivered notices and old rate-limit tries.
- Settings `SAASBITS_TRUSTED_HOSTS`, `SAASBITS_SESSION_IDLE_DAYS`, `SAASBITS_OIDC_REFRESH_GRACE_SECONDS`,
  `SAASBITS_OIDC_REQUIRE_VERIFIED_EMAIL`, `SAASBITS_BACKCHANNEL_DELIVERY`, `SAASBITS_BACKCHANNEL_ATTEMPTS`,
  `SAASBITS_ALLOW_PRIVATE_BACKCHANNEL`, `SAASBITS_RATE_LIMITER`, `SAASBITS_INVITES_PER_DAY`.
- `saasbits-flask` 0.5.0: `SAASBITS_REQUIRE_VERIFIED_EMAIL`, `SAASBITS_SESSION_IDLE_SECONDS`,
  `SAASBITS_SESSION_MAX_SECONDS`, `SAASBITS_REVALIDATE_SECONDS`, `csrf_token()` (`saasbits_csrf()` in templates);
  session stores may implement `replace` (compare-and-swap) and `purge`; `SQLiteSessionStore` adds its new columns
  to an existing file.
- Database revision `0005` (user_sessions, backchannel_outbox, rate_limit_hits, oidc_tokens.successor).

### Changed (upgrade notes)
- Production needs `SAASBITS_BASE_URL` and `SAASBITS_KEY_ENCRYPTION_KEY` (different from the secret key). If the
  signing keys were encrypted under the secret key until now, set `SAASBITS_KEY_ENCRYPTION_KEY` and run
  `saasbits keys rotate --force-new` (members sign in to products again).
- Everyone is signed out once after the upgrade (sessions now need a record on the server).
- An address in `SAASBITS_SUPER_ADMIN_EMAILS` whose password was set before its confirmation is no longer a super
  admin: run `saasbits make-super-admin EMAIL`.
- Back-channel URIs on private or local addresses are refused (set `SAASBITS_ALLOW_PRIVATE_BACKCHANNEL=1` for
  development); an existing such client keeps its URI, but deliveries to it are given up.
- Invitation mails have new subjects and bodies (`mail.invite_*`, `mail.family_invite_*`); a deployment's wording
  overrides should follow (keep user-typed names out of subjects).
- Organization invitations reached after signing up or in continue at `/invite/continue`.
- `saasbits-flask`: `/auth/logout` needs a POST with `saasbits_csrf`; `SAASBITS_EXTERNAL_URL` is required; a sign-in
  with an unconfirmed email is refused (set `SAASBITS_REQUIRE_VERIFIED_EMAIL=0` to allow it).

## [0.4.0] - 2026-12-08

### Added
- Stage 4, families (see README: Families; a legal review is needed before outside families sign up):
  - **Families**: an adult with a confirmed address creates one after the guardian statement ("parent or legal
    guardian, 18 or older"), recorded with time and address; co-parents by email-bound invitation (hashed token,
    14 days, cancel); remove a co-parent, leave; at least one parent while there are children.
  - **Children's profiles**: a first name or nickname, an age group (`SAASBITS_CHILD_AGE_GROUPS`) and an optional
    birth year; a child is a `users` row of kind `child`, with no email.
  - **Children's own logins**, set by a parent: a site-wide unique username and a password
    (`SAASBITS_CHILD_MIN_PASSWORD`); reset, switch off and on, remove; every change ends the child's sessions
    (back-channel logout). The **Player (child)** mode of the sign-in page, rate-limited, without enumeration.
    Children reach only their own small page.
  - **Parent controls**: change, pause, download the data of and remove a child (everything goes, through the
    account deletion path); approve third-party apps per child; every action in the audit log.
  - **OpenID Connect**: scope `family` (claims `account_type`, `family` with the children for a parent); a child's
    tokens carry `account_type: "child"` and `age_group` and never an email; children sign in only to first-party
    clients, or to third-party clients a parent approved ("ask a parent" page until then; approvals also checked
    on refresh).
  - **Entitlements**: a child holds the family's plan (the parents' personal plans).
  - **Account deletion notice**: a deleted account's logout tokens carry `urn:saasbits:event:account-deleted` and go
    to every client that may keep its data (`SAASBITS_ACCOUNT_DELETED_EVENT`, on by default).
  - `SAASBITS_FAMILIES` to switch it all off.
- `saasbits-flask` 0.4.0: `family()`, `children()`, `child(sub)`, `is_child()`, and `on_account_deleted(sub)`.
- Example app: a family page with "play as" a child, and a children-only page; it asks for the `family` scope and
  deletes a child's notes when told.
- Database revision `0004` (users: email may be NULL, `kind`, `username`; families, family_members,
  family_invites, family_approvals). On SQLite, migrations now run with foreign keys off (then checked), so a table
  made again does not cascade.
- Tests: families, children's logins, claims and approvals, the family's plan, the stage 4 end-to-end check, the
  migration keeping every row.

### Changed
- Deleting an account sends one logout token per client for the `sub` (no `sid`), with the deletion event, to the
  clients listed above, instead of one per session to the clients its sessions reached (set
  `SAASBITS_ACCOUNT_DELETED_EVENT=0` for the old behaviour).
- The admin console shows children (no reset link or super admin action for them).

## [0.3.0] - 2026-12-08

### Added
- Stage 3, OpenID Connect:
  - **Provider** (Authlib for the protocol, joserfc for JOSE): discovery, JWKS, authorization code flow only with
    PKCE S256 required for every client, token endpoint (`client_secret_basic`, `client_secret_post`, public clients
    with PKCE alone), userinfo with fresh entitlements, revocation (RFC 7009), RP-initiated logout, and
    `GET /api/entitlements` for bearer access tokens. Scopes `openid email profile entitlements offline_access`.
  - **ID tokens** signed RS256 with a `kid`: `sub`, `email`, `email_verified`, `name`, `sid`, `auth_time`, `nonce`,
    and `entitlements` (the stage 2 object for the client's product). Access tokens opaque, 10 minutes; refresh
    tokens rotate, with reuse detection; codes single use, at most 60 seconds. Codes, tokens and client secrets are
    stored only as SHA-256.
  - **Signing keys** in the database, private keys encrypted at rest (AES-256-GCM, key from
    `SAASBITS_KEY_ENCRYPTION_KEY` or the secret key); `saasbits keys rotate|list`, old keys published until they
    expire.
  - **Clients**: the admin console's Connected apps tab and `saasbits clients add|list|rotate-secret|remove`:
    exact-match redirect URIs, post-logout URIs, back-channel logout URI, linked product, first party (no consent
    screen) or third party (consent screen, remembered).
  - **Sessions and back-channel logout**: every sign-in has a `sid`; signing out, signing out everywhere, a new or
    reset password, an account switched off or deleted send signed logout tokens to the clients those sessions
    reached, and revoke their tokens. Pluggable sender (`SAASBITS_BACKCHANNEL_SENDER`).
  - `saasbits oidc prune`; the data export lists connected apps and app sign-ins.
- **`saasbits-flask`** (`clients/flask/`, its own package): sign-in with state, nonce and PKCE; ID token checks
  against the JWKS (cached, fetched again for a new `kid`); server-side sessions (memory or SQLite, pluggable) ended
  by back-channel logout; RP-initiated logout; `login_required`, `feature_required`, `role_required`,
  `current_user()`, `has()`, `role()`, `limit()`, `refresh_entitlements()`; an injectable HTTP transport.
- **Example app** `examples/flask-app/` (Acme Notes): a page that needs a feature and one that needs a product role.
- Database revision `0003` (oidc_clients, oidc_keys, oidc_codes, oidc_tokens, oidc_consents, oidc_sessions).
- Tests: the provider, its security rules, logout, the client library on its own, an in-process end-to-end stage
  check, and an opt-in two-process smoke test (`SAASBITS_SMOKE=1 pytest -m smoke`). CI tests `saasbits-flask` too.

### Changed
- Sign-out goes through one function that also tells the products (back-channel logout); the store announces
  session-epoch raises and account deletions to listeners.

## [0.2.0] - 2026-12-08

### Added
- Stage 2, products, features and plans:
  - **Product manifests** (JSON: features, product roles, number and list limits), read from the folder
    `SAASBITS_MANIFESTS` (a refused file leaves the last good version in force) or registered in the admin console;
    checked strictly. Feature, role and limit labels can be replaced in the wording files.
  - **Plans** that span products, stored in the database: for a person or an organization, an optional tier
    (`SAASBITS_TIERS`, default free < pro < elite), `includes` another plan, features, limits per product, seats for
    organization plans. Every save is checked and kept as a version (the newest 50), with Restore; every change is
    in the audit log.
  - **Entitlements**: `Catalog.entitlements(user, product)` and `GET /api/me/entitlements?product=ID` give the
    features, roles (platform, organization, product), tier and limits from the member's personal plan (or the
    default plan, `SAASBITS_DEFAULT_PLAN`) and their active organizations' plans; staff get everything.
  - **Product roles** granted by super admins to an account or to every member of an organization.
  - **Billing** behind one interface (`Billing`), with `MockBilling`: checkout, cancel at period end, resume,
    renewal date, events shaped like a provider's webhooks; `saasbits billing advance` ends or renews periods.
  - Admin console: **Products** and **Plans** tabs (inherited entries greyed, history and Restore, who has a plan,
    giving plans to accounts and organizations, product roles).
  - `saasbits import-plans FILE --product ID [--split PREFIX=PRODUCT]` for the common "packages" file shape, and
    `saasbits products load`.
- Database revision `0002` (products, plans, plan_versions, plan_assignments, product_roles).

## [0.1.0] - 2026-12-08

### Added
- Stage 1, the core service: sign-up (optionally invite-only), sign-in and sign-out, Google sign-in (OpenID
  Connect), email verification, forgotten-password reset, the account page (profile, password, sign out
  everywhere, data export, account deletion), organizations with groups, email-bound invitations, organization roles
  (owner, admin, group admin, member), super admins (setting and database flag), the audit log, and a minimal admin
  page (accounts, organizations, sign-up invitations, audit log).
- SQLAlchemy 2 Core storage for SQLite and PostgreSQL with Alembic migrations (`saasbits db upgrade`).
- English wording in `src/saasbits/content/en/`, a neutral light/dark theme, branding from settings.
- Pluggable mailers (console, file, memory, SMTP), rate limiter and captcha hook.
- Tests on SQLite and PostgreSQL; CI with ruff and pytest.
