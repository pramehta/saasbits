# Library mode: saasbits inside your app

saasbits runs two ways:

- **Accounts server** (the default): saasbits is its own service, for example `https://accounts.example.com`. Every
  product signs its members in through it with OpenID Connect, and one account works across all of them.
- **Library**: saasbits is installed as a Python package and runs **inside one product's own Flask app**, on the
  same site, with no accounts server and no HTTP calls. The product has its **own accounts database**: its own users,
  organizations, families and plans, shared with no other product. Members sign up and sign in on that product's
  site.

The product's code is the same in both modes. `has()`, `role()`, `limit()`, `current_user()`, `entitlements()`,
`family()`, `children()`, `child()`, `is_child()`, `orgs()`, `personal_plan()`, `personal_tier()`, `login_url()`,
`family_page_url()`, `refresh_entitlements()`, `claims_version()`, `sign_out()`, `logout_response()`,
`login_required`, `feature_required`, `role_required`, `csrf_token()` and the `on_account_deleted` / `on_family_changed` / `on_entitlements_changed` hooks come from `saasbits_flask` either
way, and see exactly the same claims. Switching is a setting, `SAASBITS_MODE`.

## How it works

| | |
| --- | --- |
| **Pages** | saasbits' own Flask app is built in library mode and mounted under `SAASBITS_ACCOUNTS_PATH` (default `/accounts`) on your app's origin (werkzeug's `DispatcherMiddleware`). Sign-in (password, Google, the player sign-in for children), sign-up, email confirmation, password reset, the account page, families and children, organizations and invitations, and the admin console keep their own templates, CSRF protection, rate limits, security headers, wording and branding. To give them your app's look (your base layout, CSS, logo and wording), see [THEMING.md](THEMING.md): `SAASBITS_TEMPLATE_DIR`, and your own `/static/...` files in `SAASBITS_STYLESHEET_URLS` (same origin). |
| **Who is signed in** | saasbits' session cookie (`SAASBITS_COOKIE_NAME`, default `saasbits_<product>_session`, path `/`, HttpOnly, SameSite=Lax, Secure by default) is signed with saasbits' own key. A cookie of that name that this install did not sign (another app on the same host) is ignored, never deleted. Your app opens it with saasbits' own session code and checks it with saasbits' own rules on every request: the account is active, the cookie carries the account's current session epoch ("sign out everywhere" raises it), and the session's record in the accounts database is open, younger than `SAASBITS_SESSION_DAYS` and used within `SAASBITS_SESSION_IDLE_DAYS`. A forged or altered cookie opens empty; a copied cookie stops working when its session ends. Nothing is cached between requests. |
| **Claims** | computed in-process by `saasbits.claims.member_claims`, the function the OpenID Connect provider uses for ID tokens and userinfo, for your product (`SAASBITS_PRODUCT`) and scopes (`SAASBITS_SCOPES`). Once per request, the first time a helper asks. A plan, role, organization or family change shows on the member's next request, without signing in again. `claims_version()` changes only when the claims do (see below). |
| **Events** | in-process, inside your app's app context (`current_app` is your app): `on_account_deleted(sub)` just before an account is deleted (anyone deleting theirs, a parent removing a child, an admin), `on_family_changed(parent_sub, family_id)` for each parent of a family that changed, `on_entitlements_changed(sub)` when what a member may use changed. Sign-outs need no event: the next request sees them. A hook that raises is logged and the change goes on (there is no retry queue in library mode: make hooks idempotent and repairable). |
| **Database** | saasbits' tables, with its Alembic migrations, in `SAASBITS_DATABASE_URL` (SQLite or PostgreSQL). |

## Install

Pin both packages to the same exact version, in `requirements.txt`:

```text
saasbits @ git+https://github.com/pramehta/saasbits.git@v1.0.0
saasbits-flask @ git+https://github.com/pramehta/saasbits.git@v1.0.0#subdirectory=clients/flask
```

(PostgreSQL: `saasbits[postgres] @ git+https://...`.) The repository is public, so this needs no key or login.

Then, after every install or upgrade, before the app starts: `flask --app <product> saasbits db upgrade` and
`flask --app <product> saasbits check`. docs/VERSIONING.md explains upgrades and how to let your CI catch a
breaking one.

## Configure and mount

```python
from flask import Flask
from saasbits_flask import connect, has, current_user, login_required

app = Flask(__name__)
app.config.update(
    SECRET_KEY="...",  # your app's own key
    SESSION_COOKIE_NAME="notes_session",  # anything but saasbits' cookie name
    SAASBITS_MODE="library",
    SAASBITS_PRODUCT="notes",  # your product's id (its manifest gives the features)
    SAASBITS_EXTERNAL_URL="https://notes.example.com",
    SAASBITS_DATABASE_URL="postgresql+psycopg://notes:...@db/notes_accounts",
    SAASBITS_MANIFESTS="config/manifests",  # or register the manifest in the admin console
    SAASBITS_SCOPES="openid email profile entitlements family",
    SAASBITS_BRAND_NAME="Acme Notes",
    SAASBITS_SUPPORT_EMAIL="help@example.com",
    SAASBITS_SMTP_HOST="smtp.example.com",
    SAASBITS_MAILER="smtp",  # and the other mail settings
)
auth = connect(app, on_account_deleted=forget_member)  # = saasbits.embed.SaasbitsEmbedded(app, ...)
```

`connect()` builds `SaasbitsAuth` when `SAASBITS_MODE` is `server` (or unset) and `saasbits.embed.SaasbitsEmbedded`
when it is `library`. You may construct `SaasbitsEmbedded(app, ...)` directly; it takes the same hooks, and ignores
the server-only `transport`, `session_store` and `leeway`.

Your app keeps the same addresses as in server mode: `/auth/login?next=...` (`login_url()`) sends the browser to
saasbits' sign-in and back; `/auth/logout` (GET asks, POST with `saasbits_csrf` signs out); the sign-out form is the
same (`<input type="hidden" name="saasbits_csrf" value="{{ saasbits_csrf() }}">`). A sign-out of your own (a POST
view that checks your CSRF token) returns `logout_response(next)`: in library mode it ends the session and redirects
to `next`; in server mode it also ends the accounts server's session and comes back to `next` through
`SAASBITS_AFTER_LOGOUT_PATH`, so the view needs no `if mode`. `sign_out()` ends only this app's session.

**Spotting changed claims.** `claims_version()` is a short fingerprint of what your app sees of the member (the
`current_user()` fields, `entitlements()`, `family()`), the same function in both modes. It stays the same from one
request to the next and changes when a plan, product role, organization, family or name changes. Keep it with your
own per-member data and recompute what you derive from the claims when it differs. Do not use the record's
`checked_at` for this: in library mode it is the current time on every request. Link to saasbits' pages with
`family_page_url()` or the template global `saasbits_accounts_url("account")` (`/accounts/account`).

### Settings

Your app's side (from `SaasbitsEmbedded(...)` keyword arguments, else `app.config`):

| Setting | Default | |
| --- | --- | --- |
| `SAASBITS_MODE` | `server` | `library` for this mode (read by `saasbits_flask.connect`) |
| `SAASBITS_PRODUCT` | (required) | the product id whose features, limits and roles members get |
| `SAASBITS_EXTERNAL_URL` | (required outside tests) | your app's origin; mailed links and the trusted host come from it, never from a request |
| `SAASBITS_ACCOUNTS_PATH` | `/accounts` | where saasbits' pages are mounted (your app must not use it) |
| `SAASBITS_HOME_URL` | the account page | where a sign-in, confirmation or password reset with no `next` lands; set it to your sign-in hand-over (e.g. `/auth/login`) so people come back to your app |
| `SAASBITS_DATABASE_URL` | `sqlite:///<instance folder>/saasbits.db` | the accounts database (also read from the environment); `DATABASE_URL` is never used, so your app's own database setting cannot leak in |
| `SAASBITS_ENV_FILE` | none | an env file of saasbits settings to read. Library mode reads **no** env file unless this names one: the working folder is your app's, and a `.env` there holds your app's settings (the accounts server reads `./.env` by default) |
| `SAASBITS_AUTO_MIGRATE` | off | run the migrations when the app starts (handy for SQLite and development; with several workers, run `flask saasbits db upgrade` once instead) |
| `SAASBITS_SECRET_KEY` | derived from `SECRET_KEY` | signs saasbits' cookie. When unset, an HMAC of your `SECRET_KEY` is used, so neither cookie can stand in for the other; changing `SECRET_KEY` then signs everyone out |
| `SAASBITS_COOKIE_NAME` | `saasbits_<product>_session` | must differ from your `SESSION_COOKIE_NAME` (checked at start). Browsers share a host's cookies across ports, so the default differs from the accounts server's `saasbits_session` and from every other product's; keep it unique if you set it. A cookie of this name that this install did not sign is ignored and left alone |
| `SAASBITS_SCOPES` | `openid email profile entitlements offline_access` | which claims your app gets, as in server mode; add `family` for `family()` / `children()` |
| `SAASBITS_REQUIRE_VERIFIED_EMAIL` | on | an adult whose address is not confirmed is not signed in to your app; the sign-in route shows "confirm your email first" |
| `SAASBITS_LOGIN_PATH`, `SAASBITS_LOGOUT_PATH`, `SAASBITS_AFTER_LOGOUT_PATH` | `/auth/login`, `/auth/logout`, `/` | as in server mode |
| `SAASBITS_APP_NAME` | the brand name | your app's name on saasbits' pages ("Back to Acme Notes") |
| `SAASBITS_ACCOUNTS_CONFIG` | | a dict of extra accounts settings, e.g. objects: `{"SAASBITS_MAILER": my_mailer, "SAASBITS_CAPTCHA": ...}` |
| `SAASBITS_ON_ACCOUNT_DELETED`, `..._ON_FAMILY_CHANGED`, `..._ON_ENTITLEMENTS_CHANGED` | | the hooks, when not passed as arguments |

Every accounts setting of the server (README: Configuration) works too, under its own name, from `app.config` or the
environment: brand, logo, colour, legal links, language, mail and SMTP, Google sign-in, `SAASBITS_INVITE_ONLY`,
`SAASBITS_SUPER_ADMIN_EMAILS`, tiers, default plan, manifests, billing, families and child settings, session days,
rate limits, `SAASBITS_TRUST_PROXY`. Not used here: `SAASBITS_BASE_URL` (it is `SAASBITS_EXTERNAL_URL`),
`SAASBITS_OIDC_*`, `SAASBITS_KEY_ENCRYPTION_KEY` and the back-channel settings.

**Behind a proxy:** saasbits' pages see the proxy's address unless `SAASBITS_TRUST_PROXY` is set (it wraps only
saasbits' pages), or your app wraps `app.wsgi_app` in `ProxyFix` *after* constructing saasbits (it then covers both).
Do not do both: the client address would be read one hop too far.

## Sign-up invitations from the product

With `SAASBITS_INVITE_ONLY=1` nobody signs up without an invitation. Super admins send them from the admin console
(`/accounts/admin`, Invitations); a product's own admin page can do the same in-process:

```python
ext = app.extensions["saasbits_embedded"]
# mails <external URL>/accounts/join/<token>
ext.invite_signup("parent@example.com", invited_by="admin@example.com")
ext.signup_invites()  # the open ones, newest first
ext.revoke_signup_invite(invite_id)
```

The invitation is bound to that address (sign-up refuses any other) and works once, for `INVITE_DAYS` days; the new
account's address counts as confirmed, and it lands at `SAASBITS_HOME_URL` (set it to the product's sign-in hand-over,
so the new member goes on into the product).

## Where the tables live

Give saasbits **its own database** (recommended), for example a second PostgreSQL database `notes_accounts`, or the
default SQLite file in the instance folder. saasbits' tables have plain names (`users`, `organizations`, `families`,
...) and its own `alembic_version` table, so they must never share a schema with your app's tables. If they must
live in your app's PostgreSQL database, use a schema of their own:

```sh
psql -c 'CREATE SCHEMA accounts AUTHORIZATION notes'
SAASBITS_DATABASE_URL='postgresql+psycopg://notes:...@db/notes?options=-csearch_path%3Daccounts'
```

Back up the accounts database with your app's.

## Migrate and administer (CLI)

saasbits' commands run through your app's `flask` command, against the accounts database:

```sh
flask --app notes saasbits db upgrade                     # create or update saasbits' tables (every release)
flask --app notes saasbits make-super-admin you@example.com
flask --app notes saasbits import-plans plans.json --product notes
flask --app notes saasbits import-accounts accounts.json --dry-run
flask --app notes saasbits export-accounts accounts.json  # every member, password hashes included (sensitive)
flask --app notes saasbits products load                  # read SAASBITS_MANIFESTS now
flask --app notes saasbits billing advance                # daily (the mock billing provider)
flask --app notes saasbits prune                          # daily: old session records, rate-limit tries
```

The admin console is at `/accounts/admin` for super admins (`SAASBITS_SUPER_ADMIN_EMAILS`, or `make-super-admin`).

## Switching modes

The product code does not change; the settings do.

| | Accounts server | Library |
| --- | --- | --- |
| `SAASBITS_MODE` | `server` (or unset) | `library` |
| Needs | `SAASBITS_ISSUER`, `SAASBITS_CLIENT_ID`, `SAASBITS_CLIENT_SECRET`, `SAASBITS_EXTERNAL_URL` | `SAASBITS_PRODUCT`, `SAASBITS_EXTERNAL_URL`, `SAASBITS_DATABASE_URL` |
| Packages | `saasbits-flask` | `saasbits-flask` and `saasbits` |
| Accounts | shared by every product of the server | this product's own |
| `family_page_url()` | the server's `/family` | `/accounts/family` |

### Moving between modes

`export-accounts` writes an install's accounts as a `saasbits-accounts/1` file, the format `import-accounts` reads:
members with their password hashes (Argon2id, or the scrypt/pbkdf2 hashes an earlier import brought in), Google links,
confirmed addresses, super-admin flags and personal plans; organizations with their plans, groups, members and open
invitations (listed by the importer to be sent again); families with their parents' guardian confirmations, the
children, their own logins and third-party approvals; and product roles. Members sign in afterwards with the same
password.

**From library mode to an accounts server** (or from one product's database to another):

```sh
flask --app notes saasbits export-accounts notes-accounts.json
saasbits products load && saasbits import-plans ...           # on the server: the same products and plans first
saasbits import-accounts notes-accounts.json --dry-run --source notes
saasbits import-accounts notes-accounts.json --source notes --map-out notes-map.json
```

**From an accounts server to library mode** (one product's members only):

```sh
saasbits export-accounts notes-accounts.json --product notes --no-approvals
flask --app notes saasbits import-accounts notes-accounts.json --source accounts-server --map-out notes-map.json
```

Filters: `--product P` (members who signed in to one of P's clients, or hold one of its roles; product roles are
limited to P; in library mode every member is the product's), `--family ID` (that family's parents and children),
`--email E` (that member, with their family); each repeatable. `--no-approvals` leaves out children's approvals of
third-party apps (an install without those OpenID Connect clients, such as a library-mode one, refuses a file that
names them). Product roles held by an organization rather than a member, and plans assigned to a child's own account,
are not part of the format: they are reported, not written.

**The file is sensitive.** It holds password hashes and personal data: it is written readable by its owner only, and
the command says so. Move it over an encrypted channel and delete it once it is imported.

Accounts merge by email; member ids (`sub`) change, so keep the importer's `--map-out` file to re-key your app's
data (the export's refs are the old ids). Importing the same file again updates instead of duplicating.

## Plans, prices and payments

A plan is sold when it has prices: `"prices": {"currency": "usd", "month": 1000, "year": 10000}` (cents),
optionally `"trial_days"`, and `"public": true` to offer it on `/accounts/billing`. Members buy, cancel, resume and
manage what they pay there; an organization's owners and admins do the same for it.

Take real payments with Stripe:

```sh
SAASBITS_BILLING=stripe
SAASBITS_STRIPE_SECRET_KEY=sk_test_...          # test keys first
SAASBITS_STRIPE_WEBHOOK_SECRET=whsec_...
```

In Stripe, add a webhook endpoint at `https://<your site>/accounts/billing/webhook` for `checkout.session.completed`,
`customer.subscription.updated` and `customer.subscription.deleted`, and turn on the customer portal. Prices come
from the plans, so nothing else is set up in Stripe; a changed price applies to new subscriptions.

## View as

A super admin can see the product as another role or member. Put the picker and banner in your layout, under the
header:

```html
{{ saasbits_view_as() }}
```

Choosing a role (guest, a plan, or one of the product's roles) keeps the admin's own account but gives only that
role's features and limits, and drops super admin, so your admin pages (behind `role("super_admin")`) are off.
Choosing a member (from the console's Members view) shows their own data, read-only: your app's routes answer 403
to any change. `saasbits_flask.viewing_as()` tells your code which is in force. Every switch is in the audit log.

## The product file

Keep a product's manifest and plans, prices included, in `saasbits.product.json` in its repository:

```json
{"product": {"id": "notes", "name": "Acme Notes", "features": ["notes.basic", "notes.share"]},
 "plans": [{"id": "free", "name": "Free", "for": "person", "tier": "free", "features": ["notes:notes.basic"]},
           {"id": "pro", "name": "Pro", "for": "person", "tier": "pro", "includes": "free",
            "features": ["notes:notes.share"], "prices": {"currency": "usd", "month": 1000}, "public": true}]}
```

and set `SAASBITS_PRODUCT_FILE` to it. The app applies the file at start whenever its contents changed since it
was last applied; between changes, edits made in the console stay. The console's Install view exports the file as
it is now, to commit.

## Not available in library mode

- **OpenID Connect**: no `/oauth/*` endpoints, discovery, JWKS, signing keys, client registration (the admin
  console's Connected apps tab and `saasbits clients|keys|oidc|backchannel` commands are gone), consent screens,
  back-channel notices or tokens for other programs. Other products cannot sign in against a library-mode install.
- **Third-party app approvals** for children (there are no other apps); the family page hides that section.
- **One account across products**: each library-mode product has its own members; the same person signs up on each.
- **Retried events**: hooks run once, in-process; a failure is logged, not queued.
- **Mobile or single-page clients** that need tokens: use an accounts server for those.

## Security

The same protections as the accounts server: Argon2id password hashes, CSRF on every saasbits form (and the
library's own token on your sign-out form), rate limits on sign-in, sign-up, resets and invitations (in the accounts
database, shared by every worker), no user enumeration, the session epoch for "sign out everywhere", server-side
session records (sign-out ends every copy of a cookie), secure cookie settings, the audit log, and saasbits' security
headers (CSP, frame denial, `no-store`) on its own pages. With `SAASBITS_COOKIE_SECURE` on (the default), saasbits'
pages send HSTS for your app's origin, as any HTTPS site should. Your own pages keep your own headers and CSRF.
