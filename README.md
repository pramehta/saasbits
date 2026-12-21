# saasbits

A standalone accounts service: sign-in, users, organizations, groups, invitations, an audit log, an account page,
products, plans and entitlements, and an admin console. Your products keep their own apps and data and sign people in
through saasbits with OpenID Connect.

Built with Flask and SQLAlchemy 2 Core; runs on SQLite (small installs, development) or PostgreSQL (production).
It also runs as a library inside one product's own Flask app (below: Two ways to run saasbits).

**Status:** 1.0. The core service; products, plans with prices and entitlements; plan and billing pages with
Stripe; View as for super admins; a console page per product and the product file; the OpenID Connect provider,
the Flask client library `saasbits-flask` and an example app; families; the account importer; library mode
(saasbits inside a product's own app). Install from a release tag on GitHub (docs/LIBRARY.md). Upgrading:
[docs/VERSIONING.md](docs/VERSIONING.md).

## What it does

- Sign up with email and password, optionally **invite-only**; sign in and out; **Sign in with Google**.
- Email verification, forgotten-password reset by one-time link, change password, **sign out everywhere**.
- The account page: profile, password, sessions, organizations, **download my data** (JSON), **delete my account**.
- **Organizations** with **groups**, **email-bound invitations** (only token hashes are stored) and seats.
- Roles: platform **super admin** (a database flag, or a setting with strict rules); in an organization **owner**, **admin**,
  **group admin** (manages only their own group) and **member**.
- An **audit log** of security events, and an **admin page**: search accounts, disable/enable, make super admin,
  send a password reset, create and edit organizations, sign-up invitations, products, plans, the audit log.
- Every word people see lives in `src/saasbits/content/<language>/*.json`; product name, logo, colour, support email
  and legal links come from settings. A neutral theme with light and dark modes.

- **Products, plans and entitlements** (below): product manifests, plans that span products, versioned with
  Restore, product roles, a JSON entitlements endpoint, billing behind one interface, an importer.
- **OpenID Connect provider** (below): products sign members in through saasbits and receive their entitlements;
  sign-out reaches every product (back-channel logout). `saasbits-flask` (in `clients/flask/`) does the product's
  side for Flask apps; `examples/flask-app/` is a small example product.

- **Families** (below), for products made for children: parents and guardians, children's profiles with as little
  data as possible, optional children's logins set by a parent, parent approval for third-party apps, a child's data
  downloaded or deleted by a parent, and the family in the OpenID Connect tokens.

Security details are in [SECURITY.md](SECURITY.md).

## Products, plans and entitlements

**A product** describes itself in a manifest (JSON):

```json
{"id": "notes", "name": "Acme Notes",
 "features": ["notes.basic", {"id": "notes.share", "label": "Share notes"}],
 "roles": [{"id": "editor", "label": "Editor"}],
 "limits": {"notes.per_month": {"kind": "number", "feature": "notes.basic"},
            "regions": {"kind": "list", "values": ["EU", "US"]}}}
```

Put manifests in a folder named by `SAASBITS_MANIFESTS` (read again when a file changes; a file with a mistake is
refused, shown in the admin console and logged, and the last good version stays), or register them in the admin
console (Products tab). Ids are lower-case letters, digits, `.`, `-` and `_`. Labels can be replaced per language in
the wording files: `products.<product>.feature.<id>`, `products.<product>.role.<id>`, `products.<product>.limit.<name>`
(for example in `SAASBITS_CONTENT_DIR/en/products.json`).

**A plan** lives in the database and may span products:

```json
{"id": "pro", "name": "Pro", "for": "person", "tier": "pro", "includes": "free",
 "features": ["notes:notes.share", "chat:chat"],
 "limits": {"notes": {"notes.per_month": 100, "regions": ["*"]}}}
```

`for` is `person` or `organization` (organization plans may have `seats`, which become the organization's seat cap).
`tier` is one of `SAASBITS_TIERS` (lowest first). A plan has everything of the plan it `includes`; its own limits
replace the included ones name by name. Every save is checked against the manifests and kept as a version (the newest
50), with Restore in the Plans tab; every change is in the audit log.

**Entitlements.** A member holds their personal plan (or `SAASBITS_DEFAULT_PLAN` when they have none) and the plan of
every active organization they belong to. For one product they get the union of the features, the largest of each
number, every item of each list (`"*"`: all the manifest's values), and the highest tier among the plans that give
anything in that product. Super admins get every feature and no limits (`null` numbers). Roles are the platform role,
the member's role in each active organization, and the product roles granted to them or to their organizations.
`orgs` names those organizations (with the member's role and group) for a product's pages; `personal_plan` and
`personal_tier` are the member's OWN plan (their assignment, or `SAASBITS_DEFAULT_PLAN`; a plan cancelled at the end
of a period that has passed does not count; for a child, the family's: the highest-tier personal plan of their
parents) and its tier, organizations' plans left out (a header badge, say), while `tier` stays the highest across
every plan held.

```
GET /api/me/entitlements?product=notes        (the signed-in member)
{"product": "notes", "features": ["notes.basic", "notes.share"], "tier": "pro",
 "limits": {"notes.per_month": 100, "regions": ["EU", "US"]},
 "roles": {"platform": [], "org": {"org_...": "member"}, "product": ["editor"]}, "unlimited": false,
 "orgs": {"org_...": {"name": "Acme School", "role": "member", "group_id": "grp_...", "group_name": "Class 4"}},
 "personal_plan": "free", "personal_tier": "free"}
```

`orgs` lists every active organization the member belongs to: `role` is `owner`, `admin`, `group_admin` or
`member`; `group_id` and `group_name` are `null` outside a group. `roles.org` is unchanged (kept for older products).

In Python: `app.extensions["saasbits"].catalog.entitlements(user_row, "notes", staff=False)`; the pure rule is
`saasbits.plans.entitlements(manifest, plans, held_plan_ids, staff=..., roles=..., tiers=...)`.

**Billing** goes through one interface, `saasbits.billing.Billing` (`checkout`, `cancel` at the period's end,
`resume`, `renewal`, `handle_event`). `MockBilling` (the default, `SAASBITS_BILLING=mock`) completes a checkout at
once; run `saasbits billing advance` daily to renew or end periods. A provider's implementation subclasses
`BillingBase`, returns a payment page from `checkout`, and turns its verified webhooks into the events listed in
`billing.py`; pass its class as `SAASBITS_BILLING` to `create_app`.

**Importing** an app's existing "packages" file (`{"features", "packages", "pages", "markets"}`):

```sh
saasbits import-plans packages.json --product notes --split garden=garden [--dry-run]
```

Features belong to `--product`, except those named `PREFIX` or `PREFIX.*`, which `--split PREFIX=PRODUCT` moves to
another product. Package limits become `<feature>.<name>` limits; `markets` (regions spelled out as their exchanges)
and `instruments` become the list limits `markets` and `instruments`. `pages` is left to the app. Importing again
changes only what changed. `tests/fixtures/acme_packages.json` is an example.

## Families

For products made for children (a children's money game, a reading app), where a parent oversees their kids.

> **Legal review first.** Families are built with the US Children's Online Privacy Protection Act (COPPA) and
> similar rules in mind: data minimised, a guardian statement recorded, parents can see, download and delete a
> child's data, third-party apps need a parent's approval. That is **not** a substitute for verifiable parental
> consent as a regulator defines it, nor for a privacy notice for parents. Have a lawyer review your deployment (the
> consent method, the privacy notice, data retention, the countries you serve) before families from outside your
> own test group sign up. `SAASBITS_FAMILIES=0` switches the whole feature off.

**Parents.** An adult whose email is confirmed creates a family on `/family`, stating "I am the parent or legal
guardian, 18 or older"; the statement is recorded with the time and the internet address (`family_members`
`attested_at`, `attested_ip`; it is in that parent's data export). A parent invites another adult by email (the
link is bound to that address, stored only as a SHA-256, works once, for 14 days, and can be cancelled); the invitee
signs in with that address, makes the same statement and joins as a co-parent. Every parent has the same rights. A
parent can remove a co-parent or leave; a family keeps at least one parent while it has children (and a parent who
is the last one cannot delete their account until the children are removed or another parent joins). An account
belongs to at most one family.

**Children's profiles.** A parent adds a child with a first name or nickname, an age group
(`SAASBITS_CHILD_AGE_GROUPS`, default `under_13,13_17`; wording `families.age_<group>`) and optionally a birth year.
Never an email, a photo or a full birth date. A child is a `users` row of kind `child` with no email and no
password; its id (`usr_...`) is the child's `sub`, stable for life.

**Children's own logins** (optional, per child). A parent sets a username (3 to 24 lower-case letters, digits, `.`,
`-`, `_`, unique site-wide, never an email) and a password (at least `SAASBITS_CHILD_MIN_PASSWORD`, default 6, never
below 4; not the username, not a well-known one), and can change it, switch the login off and on, or remove it.
Every change, a pause and a removed approval end the child's sessions everywhere (session epoch, so products get a
back-channel logout). Children sign in on the normal sign-in page in the **Player (child)** mode, with the same rate
limits and the same answer whatever was wrong; only a child whose parent paused them (or switched their login off)
and who gives the right password is told "Your account is paused for now. Ask a parent." (an adult account switched
off by an administrator still gets the generic answer). A product that expects a child sends `login_hint=child` to
`/oauth/authorize`: the sign-in page opens in Player mode, and when an adult is already signed in at saasbits on
that browser (a child on a parent's device) it is not used silently: the Player sign-in shows "Signed in as <name>.
Playing as a child? Sign in with the player's username." with a "Continue as <name>" link (the same request without
the hint); the child's sign-in replaces the adult's saasbits session on that browser (the adult's `sid` ends, with
its back-channel logout). A signed-in child continues as usual; with `prompt=none` an adult gets `login_required`. They cannot sign in with Google or reset their own password, and they
reach only their own small page: account settings, organizations, the family page and the admin console send them
back to it.

**Parent controls.** On the family page a parent changes a child's profile, downloads everything saasbits keeps
about the child (JSON), pauses the child's account, approves third-party apps for them, and removes the child and
all their data. Every parent action is in the audit log (`family_*`, `child_*`), with the parent as the actor.

**Plans: a child holds the family's plan.** A child's entitlements in a product come from the personal plans of the
family's parents (each parent's own plan, or the default plan), combined like any member's plans. Their parents'
organization plans are not passed down, children never hold staff powers, and a child has no plan of their own. So
a kids' product checks `entitlements.features` exactly as for adults: when a parent upgrades, their children get the
features too (after the product's next `refresh_entitlements()`).

**In the tokens.** Ask for the scope `family`:

```jsonc
// a parent's ID token / userinfo
{"sub": "usr_parent", "email": "pat@example.com", "account_type": "adult",
 "family": {"id": "fam_...", "role": "parent",
            "children": [{"sub": "usr_kid", "name": "Sam", "age_group": "under_13", "has_login": true, "paused": false}]}}
// a child's (signed in with their own login): never an email, even with the email scope
{"sub": "usr_kid", "name": "Sam", "account_type": "child", "age_group": "under_13",
 "family": {"id": "fam_...", "role": "child"}, "entitlements": {...the family's plan...}}
```

A child's tokens always carry `account_type: "child"` and `age_group`, whatever the scopes; `family` needs the scope.
An adult's tokens carry `account_type: "adult"` with the `family` scope. Children sign in only to **first-party**
clients. A third-party client needs a parent's approval for that child and that client (family page, "Other
companies' apps"); until then the child sees an "ask a parent" page (`prompt=none` gets `access_denied`), and the
child never sees a consent screen (the approval stands for it). Taking an approval back signs the child out and
their refresh tokens for that client stop working.

**Family-changed notices.** When a parent adds or removes a child, renames them, pauses or resumes them, or sets,
changes, switches or removes their login, every **first-party** client where a parent of the family has an open
session (and a back-channel logout URI) gets, through the same outbox, a token shaped like a logout token (`typ`
`logout+jwt`, `iss`, `aud`, `iat`, `exp`, `jti`, `sub` = that parent, no `sid`) whose `events` hold only
`{"urn:saasbits:event:family-changed": {"family_id": "fam_..."}}`. It ends no session (standard receivers refuse it:
there is no logout event); a product reads the parent's userinfo again (entitlements, `family`) at once instead of
waiting for its next check. `saasbits-flask` does that for you (`on_family_changed`). A client answering 4xx is not
retried (it does not take these notices); audit events `oidc_family_notice_sent|failed|abandoned`.

**The way back to the app.** `/family` and `/family/me` take an optional `return_to`: an absolute address whose
origin is exactly the origin of a registered redirect, post-logout or initiate-login URI of a **first-party** client.
The page then shows "Back to <app name>" (kept through the page's own forms; anything else is ignored).
`saasbits-flask` builds the link: `family_page_url(return_to=None)` -> `<issuer>/family?return_to=<app URL + path>`.

**Playing as a child on a shared device** (no child login needed). The parent signs in to the product, which asks
for the `family` scope; the parent's token lists the children. The product lets the parent pick one ("play as
Sam"), checks the chosen `sub` against the parent's own token on every request (`saasbits_flask.child(sub)`; never
trust a `sub` sent by the browser alone), and keeps the child's data under the **child's** `sub`, not the parent's.
If the child later gets their own login, they sign in with the same `sub` and find the same data. Nothing else is
needed from saasbits; `examples/flask-app/` does exactly this (`/family`, `/play/<sub>`, `/kids`).

**Deleting a child's data: the contract.** saasbits deletes the child's account and every row about them (their
profile, login, approvals, tokens, sessions, consents; audit events stay, without the child). A product keeps its own
data, keyed by `sub`, and must delete it when told. saasbits tells products with a back-channel logout token for the
`sub` (no `sid`, so every session ends) whose `events` also carry `urn:saasbits:event:account-deleted`
(`SAASBITS_ACCOUNT_DELETED_EVENT`, on by default; standard OpenID Connect libraries just see a logout). It goes to
every first-party client with a back-channel logout URI, every client the account signed in to or consented to, the
third-party clients approved for the child, and the clients a parent shared the family with. The same happens when
an adult deletes their own account. `saasbits-flask` calls `on_account_deleted(sub)`; answer the back-channel request
with an error when the deletion failed, so saasbits records the try as failed (`oidc_logout_failed` in the audit log)
and sends the notice again later (see Sessions and logout); after the last try it is given up
(`oidc_logout_abandoned`) and an operator can follow up (`saasbits backchannel list`). A product that may be down for
long should also reconcile now and then (a `sub` that saasbits no longer knows can be deleted).

## Moving an existing app's accounts in

An app that has its own users moves them into saasbits once; afterwards it keys its own data on the saasbits `sub`
(the user id) instead of its old ids. Load the product manifests and run `import-plans` first (the accounts name
plans and product roles that must already exist), register the clients that children's approvals name, then:

```sh
saasbits import-accounts accounts.json --dry-run            # check everything; prints what would happen, saves nothing
saasbits import-accounts accounts.json --map-out map.json   # import, and write the old id -> saasbits id map
```

Options: `--source NAME` (the app the accounts come from; default: the file's `"source"`, a short lower-case id),
`--dry-run`, `--map-out FILE`, `--rename-collisions` (below).

**Writing accounts out.** `saasbits export-accounts OUT.json` writes the same format from a saasbits install (an
accounts server, or library mode as `flask --app <product> saasbits export-accounts`), to move accounts to another
install or between the modes: filters `--product P`, `--family ID`, `--email E` (repeatable), `--source NAME`,
`--no-approvals`. The file holds password hashes: it is written readable by its owner only; treat it like the
database and delete it once imported (docs/LIBRARY.md: Moving between modes).

**The file** (`"format": "saasbits-accounts/1"`; times in ISO 8601, a time without a zone is UTC; every item carries
the app's own id as `ref`, a string):

```jsonc
{"format": "saasbits-accounts/1", "source": "acme-notes",
 "users": [{"ref": "17", "email": "ann@example.com", "name": "Ann",
            "email_verified_at": "2025-01-02T03:04:05Z",         // or null
            "password_hash": "$argon2id$...",                     // or scrypt:..., pbkdf2:... (Werkzeug), or null
            "google_sub": null, "status": "active",               // active | disabled
            "super_admin": false, "created_at": "...", "last_login_at": "...",
            "plan": "pro", "plan_renews_at": null, "cancel_at_period_end": false}],   // plan: a personal plan or null
 "organizations": [{"ref": "3", "name": "Acme School", "plan": "team", "seats": 30,
                    "status": "active",                           // active | suspended
                    "groups": [{"ref": "9", "name": "Class A"}],
                    "members": [{"user_ref": "17", "role": "owner", "group_ref": null}],  // owner|admin|group_admin|member
                    "invitations": [{"email": "eve@example.com", "role": "member"}]}],    // listed to re-send, not imported
 "families": [{"ref": "5", "name": "Example family",           // name optional (default: the first parent's name)
               "parents": [{"user_ref": "17", "guardian_confirmed_at": "...", "guardian_note": "form v2"}],
               "children": [{"ref": "k1", "name": "Sam", "age_group": "under_13", "birth_year": 2016,
                             "username": "sam.plays", "password_hash": "scrypt:...",
                             "login_enabled": true, "paused": false, "created_at": "..."}],
               "approvals": [{"child_ref": "k1", "client_id": "acme-third", "approved_by": "17",
                              "approved_at": "..."}]}],           // optional
 "product_roles": [{"product": "notes", "role": "editor", "user_ref": "17"}]}
```

Every parent is also in `users`. Only `ref` and `email` are required for a user; `ref`, `name` and `age_group` for a
child; `ref` and `name` for an organization.

**The rules.**

- **The whole file is refused** (nothing saved, every reason listed) when it is malformed (duplicate refs or emails,
  unknown members, an age group not in `SAASBITS_CHILD_AGE_GROUPS`, a bad time) or names a plan, product, product
  role or client saasbits does not have, or a plan for the wrong kind (a person's or an organization's).
- **Everything happens in one transaction.** `--dry-run` runs the same import and rolls it back, so its summary
  (counts created, merged, updated, refused, and every problem) is exactly what a real run will do.
- **Merged by email.** A user whose email already has an account (from another app's import, or a sign-up) is
  merged into it: its password stays unless it has none; verified if either side is; a super admin if either is; the
  earlier creation and the later sign-in are kept; its name and status stay. Of two personal plans, the higher tier
  (`SAASBITS_TIERS`) stays and the conflict is reported. An account that never confirmed its address does not keep
  the password whoever signed up chose when the app's account is confirmed: the app's password replaces it, its
  sessions end and it loses any super admin flag (reported).
- **Google:** a `google_sub` linked to another account, or an account with a different Google account linked,
  refuses that user (reported); their memberships, parenthood and roles are left out.
- **Passwords** of another kind (bcrypt, say) cannot be checked: the account comes in without a password (reported)
  and signs in with Google or a reset link. Supported hashes keep working: people sign in with the password they
  had, and it is re-hashed with Argon2id at the next sign-in.
- **Children's usernames** must fit the rule (3 to 24 lower-case letters, digits, `.`, `-`, `_`) and be unique
  site-wide. A username that does not fit, or is taken, brings the child in without a login (reported);
  `--rename-collisions` adds digits instead (`sam.plays2`, reported). `paused` children come in paused.
- **Families** are matched by their ref (per source); a new family whose parent is already in a family (the same
  household from another app) is merged into that family. An account belongs to at most one family.
- **Importing the same file again updates instead of duplicating**: every `(source, kind, ref)` is kept with the id
  it became (table `import_refs`). An organization, its groups and a child follow the file; a user follows the
  file's status (when this source made the account) but keeps the name it has.
- Plans assigned by the import have billing `import` (no billing provider renews or ends them).
- Open invitations cannot be moved (only their hashes exist anywhere): they are listed, to be sent again.
- One audit entry (`accounts_imported`) per real import, with the counts (no names or addresses).

**The map** (`--map-out`) lets the app re-key its own data:

```json
{"source": "acme-notes", "users": {"17": "usr_..."}, "children": {"k1": "usr_..."},
 "families": {"5": "fam_..."}, "organizations": {"3": "org_..."}}
```

**Entitlements-changed notices (contract D).** When what a member may use changes, every **first-party** client
where that member has an open session (and a back-channel logout URI) gets the same kind of notice as above, with
`sub` = the member and `events` = `{"urn:saasbits:event:entitlements-changed": {}}` (no `sid`; nobody is signed
out). The changes: joining, leaving or being removed from an organization; a new organization role or group (a group
removed too); an organization's status or name; an organization's plan (every member with an open session gets one);
their own plan assignment (a parent's also reaches their children, who hold the family's plan); a product role
granted or revoked (to them or to their organization); the super-admin flag. While one waits to be sent, another for
the same client and member is not written. 4xx is not retried; audit events
`oidc_entitlements_notice_sent|failed|abandoned`. The product reads userinfo again on the member's next request
(`saasbits-flask` marks the sessions stale; `on_entitlements_changed(sub)` is optional). Accounts brought in with
`saasbits import-accounts` send none (nobody is signed in to a product yet).

## Two ways to run saasbits: accounts server or library

| | Accounts server | Library ([docs/LIBRARY.md](docs/LIBRARY.md)) |
| --- | --- | --- |
| Where it runs | its own service, e.g. `https://accounts.example.com` | inside one product's Flask app, pages under `/accounts` |
| How products sign in | OpenID Connect (`saasbits-flask`'s `SaasbitsAuth`) | in-process: the product reads saasbits' session itself (`saasbits.embed.SaasbitsEmbedded`) |
| Accounts | one account across every product of the server | the product's own accounts database, shared with no other product |
| Events | back-channel notices (logout, family-changed, entitlements-changed) | in-process calls to the same hooks |
| OpenID Connect, client registration, third-party approvals | yes | no |

The product's code is the same either way: `has()`, `role()`, `limit()`, `current_user()`, `entitlements()`,
`family()`, `children()`, `child()`, `is_child()`, `orgs()`, `personal_plan()`, `personal_tier()`, `login_url()`,
`family_page_url()`, `login_required`, `csrf_token()` and the `on_account_deleted` / `on_family_changed` /
`on_entitlements_changed` hooks come from `saasbits_flask` and see the same claims (both modes build them with
`saasbits.claims.member_claims`). Switching is a setting:

```python
from saasbits_flask import connect

connect(app, on_account_deleted=forget)  # SAASBITS_MODE=server (default) or SAASBITS_MODE=library
```

Library mode in short: install both `saasbits` and `saasbits-flask` from a release tag of this repository (the same
tag; docs/LIBRARY.md has the two lines); set `SAASBITS_MODE=library`, `SAASBITS_PRODUCT`, `SAASBITS_EXTERNAL_URL` and `SAASBITS_DATABASE_URL` (its
own database, or its own PostgreSQL schema; default a SQLite file in the instance folder); run
`flask --app <product> saasbits db upgrade`. Every saasbits command runs that way (`make-super-admin`,
`import-plans`, `import-accounts`, `export-accounts`, `products load`, `billing advance`, `prune`). Library mode
reads no `.env` file unless `SAASBITS_ENV_FILE` names one. `examples/flask-app/` runs both ways
with the same code (`tests/test_example_modes.py`).

## Connect a product

A product (a "client" or "relying party") signs its members in through saasbits with OpenID Connect and gets their
entitlements for its own product manifest. For a Flask app:

1. **Set the issuer.** In production saasbits refuses to start without `SAASBITS_BASE_URL`, for example
   `https://accounts.example.com` (`SAASBITS_OIDC_ISSUER` when the issuer differs); that address is the issuer the
   product checks. Set `SAASBITS_KEY_ENCRYPTION_KEY` too (required, below), then `saasbits db upgrade`.
2. **Register the product's manifest** (Products tab, or a file in `SAASBITS_MANIFESTS`), e.g. `notes`.
3. **Register the client**, in the admin console (**Connected apps** tab) or on the command line:

   ```sh
   saasbits clients add --name "Acme Notes" --client-id notes-web --product notes --first-party \
       --redirect-uri https://notes.example.com/auth/callback \
       --post-logout-uri https://notes.example.com/ \
       --initiate-login-uri https://notes.example.com/auth/login \
       --backchannel-uri https://notes.example.com/auth/backchannel-logout
   # client_id: notes-web
   # client_secret: ...   (shown once; `saasbits clients rotate-secret notes-web` makes a new one)
   ```

   `--json` prints `{"client_id", "client_secret", "issuer"}` for scripts; `--public` registers a client without a
   secret (PKCE only); without `--first-party` members see a consent screen the first time.
   `--initiate-login-uri` (optional, OpenID Connect's `initiate_login_uri`; also in the admin form) is the
   product's own sign-in page. Someone who signs up from the product and confirms their email in **another**
   browser is not sent through the product's stored sign-in request (its `state` belongs to the first browser);
   they see "Your email is confirmed. Continue to <app>", and the button goes there (without one: the first
   post-logout URI, else the redirect URI's origin + `/`). In the browser that signed up they go straight back.
4. **In the product**, install `saasbits-flask` from the same release tag as the accounts server
   (`saasbits-flask @ git+https://github.com/pramehta/saasbits.git@v<version>#subdirectory=clients/flask`) and give it
   these settings:

   | Setting | Value |
   | --- | --- |
   | `SAASBITS_ISSUER` | the issuer, e.g. `https://accounts.example.com` |
   | `SAASBITS_CLIENT_ID` | `notes-web` |
   | `SAASBITS_CLIENT_SECRET` | the secret from step 3 (none for a public client) |
   | `SAASBITS_EXTERNAL_URL` | the product's own address, e.g. `https://notes.example.com` (required) |
   | `SAASBITS_SESSION_DB` | optional: a SQLite file for sessions when the app runs several worker processes |
   | `SAASBITS_REQUIRE_VERIFIED_EMAIL` | optional, default on: refuse a sign-in whose `email` is not `email_verified` |

   The sign-out button is a form that POSTs to `/auth/logout` with
   `<input type="hidden" name="saasbits_csrf" value="{{ saasbits_csrf() }}">`.

   ```python
   from saasbits_flask import SaasbitsAuth, feature_required, role_required, has, limit, refresh_entitlements

   SaasbitsAuth(app)  # adds /auth/login, /auth/callback, /auth/logout, /auth/backchannel-logout
   ```

   The three registered addresses are `<SAASBITS_EXTERNAL_URL>/auth/callback`, `<SAASBITS_EXTERNAL_URL>/` and
   `<SAASBITS_EXTERNAL_URL>/auth/backchannel-logout`; they must match exactly. See `clients/flask/README.md` and the
   example in `examples/flask-app/`.
5. **Products in other languages** use any certified OpenID Connect client library with the discovery document at
   `<issuer>/.well-known/openid-configuration`: authorization code flow, PKCE S256, `client_secret_basic` (or
   `client_secret_post`), scopes `openid email profile entitlements` (+ `offline_access` for refresh tokens,
   + `family` for a kids' product), and the back-channel logout URI above.

## OpenID Connect reference

| Endpoint | |
| --- | --- |
| `GET /.well-known/openid-configuration` | discovery |
| `GET /oauth/jwks.json` | public signing keys (retired keys stay until they expire) |
| `GET /oauth/authorize` | authorization code flow only; `redirect_uri` exact match; PKCE S256 required; `state`, `nonce`, `prompt=none\|login\|consent`, `max_age`, `login_hint=child` (the Player sign-in, see Families) (`prompt=login` and `max_age=0` need a sign-in from the last 10 seconds, so the member signs in again) |
| `POST /oauth/token` | `authorization_code`, `refresh_token`; `client_secret_basic`, `client_secret_post`, or `none` (public clients) |
| `GET/POST /oauth/userinfo` | the claims for a bearer access token, with **fresh** entitlements |
| `POST /oauth/revoke` | RFC 7009 (a refresh token revokes its whole line) |
| `GET /oauth/logout` | RP-initiated logout: `id_token_hint`, `post_logout_redirect_uri` (registered), `state` |
| `GET /api/entitlements` | the entitlements for a bearer access token (scope `entitlements`), for the client's product |

**Scopes and claims.** `openid`: `sub` (the user id, `usr_...`, stable), `sid` (the saasbits session), `auth_time`,
`nonce`. `email`: `email`, `email_verified` (always true while `SAASBITS_OIDC_REQUIRE_VERIFIED_EMAIL` is on, the
default: an adult whose address is not confirmed is asked to confirm it before any product gets a code; with it off,
a product must check `email_verified` before it trusts the address). `profile`: `name`. `entitlements`: `entitlements`, the object of
`GET /api/me/entitlements` for the client's product (`product`, `features`, `tier`, `limits`, `roles`
{`platform`, `org`, `product`}, `unlimited`, `orgs`, `personal_plan`, `personal_tier`); in an ID token `roles.org`
and `orgs` list at most 50 organizations (`"org_truncated": true` when there were more; userinfo always lists them
all). `family`: `account_type`
and `family` (see Families). A child's tokens always carry `account_type: "child"` and `age_group`, and never
`email`. Unknown scopes are ignored. `offline_access`: a refresh token.

**Signing up on the way.** Someone who arrives at `/oauth/authorize` without an account and chooses "Create account"
keeps the request as `next` (only paths on this site): the confirmation mail's link carries it, so after confirming,
in this browser or another (where they are asked for their password first, or set a new one and then sign in), they
continue to the product. Someone who signs up from a co-parent invitation's page gets the invited address filled in;
signing up with it proves the address (as an organization's invitation does), so they land straight back on the
invitation's page. Errors that cannot go back to the product show a plain "Sign-in couldn't be finished" page with
the code only under "Details for support" (children see no technical text).

**Lifetimes.** Codes 60 seconds at most (`SAASBITS_OIDC_CODE_SECONDS`, capped at 60), access tokens 10 minutes
(`SAASBITS_OIDC_ACCESS_TOKEN_SECONDS`), ID tokens 1 hour at most (`SAASBITS_OIDC_ID_TOKEN_SECONDS`, capped at 3600),
refresh tokens 30 days from their last use (`SAASBITS_OIDC_REFRESH_TOKEN_DAYS`). Access tokens are opaque; the
product asks userinfo. A code is claimed only after its `redirect_uri` and PKCE verifier are checked, so a wrong guess
does not burn it; a second use of a code that worked revokes what it gave. Refresh tokens rotate; the token just
rotated may be presented again for `SAASBITS_OIDC_REFRESH_GRACE_SECONDS` (default 10, at most 60; 0 switches it off)
and gets the very same answer (two workers of a product refreshing at once); later, or once the newer token was
used, it counts as stolen and its whole line is revoked.

**Signing keys.** RS256, kept in the database, the private key encrypted with AES-256-GCM under a key derived from
`SAASBITS_KEY_ENCRYPTION_KEY` (required in production, and different from the secret key; tests and debug mode fall
back to `SAASBITS_SECRET_KEY`). Changing it makes the stored keys unreadable: set it once and keep it (the secret key
can then be rotated freely);
if it is lost, `saasbits keys rotate --force-new` replaces every key (members simply sign in again). The first key is
made on first use. `saasbits keys rotate` adds a new signing key; the old one stays in the JWKS for
`SAASBITS_OIDC_KEY_RETIRE_DAYS` (default 7), and never less than the longest token lifetime (an hour).
`saasbits keys list` shows them.

**Sessions and logout.** Every saasbits sign-in has a `sid` and a record on the server (`user_sessions`); the cookie
alone is not enough: a session whose record ended (signed out), is unknown, was idle longer than
`SAASBITS_SESSION_IDLE_DAYS` or is older than `SAASBITS_SESSION_DAYS` is refused, and no code is ever issued for it.
saasbits records which clients each `sid` signed in to; an ended `sid` never opens again. Signing out ends that
`sid`; "sign out everywhere", a password change or reset, an account switched off or deleted, and any other raise of
the session epoch end them all. Each ended session's clients get a back-channel logout token (`events` =
`http://schemas.openid.net/event/backchannel-logout`, `sid`, `sub`, signed) at their `backchannel_logout_uri`; the
session's access and refresh tokens are revoked at once either way.

Notices are never sent inside the member's request: they go to a durable outbox (`backchannel_outbox`) and are
delivered by `SAASBITS_BACKCHANNEL_DELIVERY`: `thread` (default: a background thread in each worker process),
`queue` (only stored: run `saasbits backchannel deliver --loop` under a supervisor, or `saasbits backchannel deliver`
from cron every minute) or `inline` (tests). A failed try (no 2xx within `SAASBITS_BACKCHANNEL_TIMEOUT` seconds) is
retried after 2 s, then 10 s, 20 s, 40 s ... (at most an hour apart), `SAASBITS_BACKCHANNEL_ATTEMPTS` times in all (default 8);
every try is logged and in the audit log (`oidc_logout_sent`, `oidc_logout_failed`, `oidc_logout_abandoned`);
`saasbits backchannel list` shows what is waiting. saasbits calls back-channel URIs itself, so they must be public:
an address (or a name resolving to one) that is private, loopback, link-local, carrier-grade NAT or otherwise not
global is refused at registration and at every delivery (the connection goes to the address that was checked, and
redirects are not followed), unless `SAASBITS_ALLOW_PRIVATE_BACKCHANNEL=1` (development). Tests can pass their own
sender (`SAASBITS_BACKCHANNEL_SENDER`, a callable `(url, token) -> status`).

**Upkeep.** `saasbits oidc prune` (daily) deletes expired codes, tokens, provider session records, browser session
records, keys, delivered back-channel notices and old rate-limit tries.

## Quick start

```sh
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'          # add ,postgres for PostgreSQL
cp .env.example .env                       # then set SAASBITS_SECRET_KEY and SAASBITS_KEY_ENCRYPTION_KEY,
python3 -c "import secrets; print(secrets.token_hex(32))"   # each its own value from this
.venv/bin/saasbits db upgrade              # creates the schema
.venv/bin/saasbits run --debug             # http://127.0.0.1:5000
```

Mail goes to the console by default, so the confirmation and reset links appear in the terminal. Sign up, confirm
your address, then make yourself a super admin from the command line (the recommended way):
`saasbits make-super-admin you@example.com`. An address in `SAASBITS_SUPER_ADMIN_EMAILS` also counts, but only once
it is confirmed **and** the account's password was set at or after the confirmation (or it has no password and signs
in with Google): whoever chose the password must have proven the inbox. Confirming from the browser you signed up in
does not set the password again, so for a password account use `make-super-admin`, or set a new password on the
account page after confirming.

**In production** run it under a WSGI server, for example `gunicorn 'saasbits:create_app()'`, behind HTTPS, with
`SAASBITS_TRUST_PROXY=1` when a reverse proxy sets the `X-Forwarded-*` headers (`X-Forwarded-Host` is never used).
Outside tests and debug mode saasbits refuses to start without:

- `SAASBITS_SECRET_KEY`;
- `SAASBITS_BASE_URL` (every mailed link and the OpenID Connect issuer come from it, never from the request's `Host`;
  requests for any other host are refused, plus the names in `SAASBITS_TRUSTED_HOSTS`);
- `SAASBITS_KEY_ENCRYPTION_KEY`, different from the secret key.

Rate limits are kept in the database by default (`SAASBITS_RATE_LIMITER=db`), shared by every worker process.
Schedule `saasbits oidc prune` daily; with `SAASBITS_BACKCHANNEL_DELIVERY=queue`, also `saasbits backchannel deliver`.

## Configuration

Every setting is an environment variable; a `.env` file in the working directory (or the file named by
`SAASBITS_ENV_FILE`) is read too, and the environment wins. In library mode only a file named by `SAASBITS_ENV_FILE`
is read. Keep secrets out of the repository.

| Setting | Default | What it is |
| --- | --- | --- |
| `SAASBITS_SECRET_KEY` | *(required)* | Signs session cookies. Long and random. |
| `DATABASE_URL` (or `SAASBITS_DATABASE_URL`) | `sqlite:///instance/saasbits.db` | `sqlite:///path.db` or `postgresql+psycopg://user:pass@host/db` |
| `SAASBITS_BASE_URL` | *(required in production)* | The public address: links sent by mail, the issuer, the Google redirect URI; its host is the only one served (Flask `TRUSTED_HOSTS`). |
| `SAASBITS_TRUSTED_HOSTS` | *(none)* | More host names to serve, comma-separated (e.g. an internal health-check name). |
| `SAASBITS_BRAND_NAME` | `saasbits` | The product name shown on pages and in mail. |
| `SAASBITS_LOGO_URL` | *(none)* | Logo image address. |
| `SAASBITS_HOME_URL` | *(the account page)* | Where a sign-in, confirmation or password reset with no `next` lands: a path on this site. In library mode, set it to the product's own sign-in hand-over so people come back to the product. |
| `SAASBITS_BRAND_COLOR` | `#3559e0` | Accent colour (hex). |
| `SAASBITS_SUPPORT_EMAIL` | *(none)* | Shown in the footer. |
| `SAASBITS_PRIVACY_URL`, `SAASBITS_TERMS_URL` | *(none)* | Legal links in the footer. |
| `SAASBITS_LANGUAGE` | `en` | Default language (the browser's choice wins when that language exists). |
| `SAASBITS_INVITE_ONLY` | `0` | `1`: new accounts only through an invitation. |
| `SAASBITS_TURNSTILE_SITE_KEY`, `SAASBITS_TURNSTILE_SECRET` | *(none)* | Both set: Cloudflare Turnstile on sign-up and "forgot password" (fails closed). |
| `SAASBITS_BLOCKED_EMAIL_DOMAINS`, `SAASBITS_BLOCKED_EMAIL_DOMAINS_FILE` | *(none)* | Domains refused at sign-up, subdomains too (throwaway inboxes): a comma list, and/or a file with one a line. |
| `SAASBITS_ALLOW_ORG_CREATE` | `1` | `0`: only super admins create organizations. |
| `SAASBITS_SUPER_ADMIN_EMAILS` | *(none)* | Comma-separated; such an account is a super admin once its address is confirmed and its password was set at or after that (or it has none: Google). Prefer `saasbits make-super-admin`. |
| `SAASBITS_GOOGLE_CLIENT_ID`, `SAASBITS_GOOGLE_CLIENT_SECRET` | *(none)* | Google sign-in; redirect URI `<base URL>/auth/google`. |
| `SAASBITS_MAILER` | `console` | `console`, `file`, `smtp`, `ses` or `memory`. `ses` is Amazon SES's SMTP interface: the host `email-smtp.<SAASBITS_SES_REGION>.amazonaws.com`, port 587 and STARTTLS are filled in; `SAASBITS_SMTP_USER` / `_PASSWORD` are the SES SMTP credentials. |
| `SAASBITS_MAIL_FROM` | `no-reply@example.com` | Sender address. |
| `SAASBITS_MAIL_DIR` | `instance/mail` | Folder for the `file` mailer. |
| `SAASBITS_SMTP_HOST`, `_PORT`, `_USER`, `_PASSWORD` | —, `587` | SMTP server. |
| `SAASBITS_SMTP_SECURITY` | `starttls` | `starttls`, `ssl` or `none`. |
| `SAASBITS_SES_REGION` | *(none)* | `SAASBITS_MAILER=ses`: the SES region, e.g. `us-east-2`. `SAASBITS_MAIL_FROM` must be an address of a domain verified there. |
| `SAASBITS_COOKIE_SECURE` | `1` | Secure cookies and HSTS. Set `0` only for local HTTP development. |
| `SAASBITS_SESSION_DAYS` | `14` | How long a sign-in lasts at most (from the sign-in). |
| `SAASBITS_SESSION_IDLE_DAYS` | *(the same)* | A sign-in not used for this long ends (`0`: `SAASBITS_SESSION_DAYS`). |
| `SAASBITS_TRUST_PROXY` | `0` | Number of reverse proxies to trust for `X-Forwarded-For` and `-Proto` (never `-Host`). |
| `SAASBITS_MANIFESTS` | *(none)* | A folder of product manifests (`*.json`). |
| `SAASBITS_DEFAULT_PLAN` | `free` | The plan of a member who has no personal plan (empty: none). |
| `SAASBITS_TIERS` | `free,pro,elite` | Plan tiers, lowest first. |
| `SAASBITS_BILLING` | `mock` | The billing provider (`mock`; or a provider class given to `create_app`). |
| `SAASBITS_OIDC_ISSUER` | `SAASBITS_BASE_URL` | The OpenID Connect issuer, when it differs from the base URL. |
| `SAASBITS_KEY_ENCRYPTION_KEY` | *(required in production)* | Encrypts the token signing keys at rest. Long, random, not the secret key; keep it. |
| `SAASBITS_OIDC_CODE_SECONDS` | `60` | Authorization code lifetime (at most 60). |
| `SAASBITS_OIDC_ACCESS_TOKEN_SECONDS` | `600` | Access token lifetime. |
| `SAASBITS_OIDC_ID_TOKEN_SECONDS` | `3600` | ID token lifetime (at most 3600). |
| `SAASBITS_OIDC_REFRESH_TOKEN_DAYS` | `30` | Refresh token lifetime (from its last use). |
| `SAASBITS_OIDC_KEY_RETIRE_DAYS` | `7` | How long a rotated-out signing key stays in the JWKS. |
| `SAASBITS_OIDC_REFRESH_GRACE_SECONDS` | `10` | How long the refresh token just rotated gets the same answer again (0 to 60). |
| `SAASBITS_OIDC_REQUIRE_VERIFIED_EMAIL` | `1` | Adults must confirm their address before a product gets a code. `0`: products check `email_verified`. |
| `SAASBITS_BACKCHANNEL_TIMEOUT` | `5` | Seconds to wait for a client's back-channel logout endpoint. |
| `SAASBITS_BACKCHANNEL_DELIVERY` | `thread` | `thread`, `queue` (deliver with the CLI) or `inline` (tests: `inline` is the default there). |
| `SAASBITS_BACKCHANNEL_ATTEMPTS` | `8` | Tries per back-channel notice before it is given up. |
| `SAASBITS_ALLOW_PRIVATE_BACKCHANNEL` | `0` | `1`: back-channel URIs on private or local addresses are allowed (development only). |
| `SAASBITS_DEV_HTTP_HOSTS` | *(none)* | Development only: host names (comma-separated) whose plain `http://` addresses a client may register, e.g. a local network name. Never in production. |
| `SAASBITS_RATE_LIMITER` | `db` | `db` (shared by every process) or `memory` (one process; the default in tests). |
| `SAASBITS_INVITES_PER_DAY` | `100` | Invitation mails one member may send per day (organizations and families). |
| `SAASBITS_ACCOUNT_DELETED_EVENT` | `1` | A deleted account's logout tokens carry `urn:saasbits:event:account-deleted` and go to every client that may keep its data (see Families). `0`: only the clients its sessions reached, plain logout. |
| `SAASBITS_FAMILIES` | `1` | Families, children's profiles and the player sign-in. `0`: switched off. |
| `SAASBITS_CHILD_AGE_GROUPS` | `under_13,13_17` | The age groups a parent picks from (wording `families.age_<group>`). |
| `SAASBITS_CHILD_MIN_PASSWORD` | `6` | The shortest password a parent may give a child (never below 4). |
| `SAASBITS_TEMPLATE_DIR` | *(none)* | A folder of templates searched before saasbits' own: a product's look on saasbits' pages ([docs/THEMING.md](docs/THEMING.md)). |
| `SAASBITS_STATIC_DIR` | *(none)* | A folder of the theme's files, served at `/theme/<file>` (docs/THEMING.md). |
| `SAASBITS_STYLESHEET_URLS`, `SAASBITS_SCRIPT_URLS` | *(none)* | Stylesheets and scripts added to every page, comma-separated: same-site paths or `https://` addresses (their origins join the CSP). |
| `SAASBITS_CSP_EXTRA` | *(none)* | More CSP sources, e.g. `font-src https://fonts.gstatic.com`. |
| `SAASBITS_TEMPLATE_CONTEXT` | *(none)* | `module:attribute` of a function `fn(lang=...)` returning more template variables (a product's wording). |

`create_app(config)` also takes Python objects: `SAASBITS_MAILER` (any object with `send(to, subject, body)`),
`SAASBITS_LIMITER_FACTORY` (`(limit, seconds) -> RateLimiter`, e.g. one backed by Redis), `SAASBITS_RATE_LIMITS`
(`{name: (limit, seconds)}`; the names are in `security.DEFAULT_LIMITS`), `SAASBITS_CAPTCHA` (an object with `html()` and `verify(form, ip)`; extend
`SAASBITS_CSP` for its scripts), `SAASBITS_CONTENT_DIR` (a folder of extra or replacement wording, laid out like
`content/`), `SAASBITS_BACKCHANNEL_SENDER` (a callable `(url, logout_token) -> HTTP status`).

## Your product's look

`SAASBITS_TEMPLATE_DIR`, `SAASBITS_STATIC_DIR`, `SAASBITS_STYLESHEET_URLS` and `SAASBITS_TEMPLATE_CONTEXT` let a
product replace saasbits' templates (all of them, or `base.html` and a few pages) and add its own CSS and wording,
in both modes, while saasbits keeps the forms, CSRF, rate limits and invitations. Which templates, blocks and
variables are a stable contract: [docs/THEMING.md](docs/THEMING.md).

## Wording and languages

`src/saasbits/content/en/<namespace>.json` holds every word; a key is `<namespace>.<name>`. To add a language, copy
the `en` folder to, say, `fr` and translate; missing keys fall back to English. A deployment can override single
entries with `SAASBITS_CONTENT_DIR` without touching the package. `{brand}` is filled in with the product name.

## Database

```sh
saasbits db upgrade            # to the newest schema
saasbits db downgrade base     # remove everything (careful)
```

Schema changes are Alembic revisions in `src/saasbits/migrations/versions/`. User, organization and group ids are
stable opaque strings (`usr_…`, `org_…`, `grp_…`), safe to share with other systems; the user id will be the
OpenID Connect subject.

## Running the tests

```sh
.venv/bin/pip install -e '.[dev]' -e clients/flask
.venv/bin/ruff check . && .venv/bin/ruff format --check .
.venv/bin/pytest                                   # SQLite: saasbits, library mode, the client library, the e2e checks
SAASBITS_TEST_DATABASE_URL=postgresql+psycopg://user:pass@localhost/saasbits_test .venv/bin/pytest
# no PostgreSQL server at hand? `pip install pgserver` (not a dependency) starts a private one from Python
SAASBITS_SMOKE=1 .venv/bin/pytest -m smoke -s      # starts saasbits and the example app as real servers
```

The PostgreSQL run drops and recreates the saasbits tables in that database, so point it at a database used only
for tests. `tests/test_stage3_e2e.py` and `tests/test_stage4_e2e.py` run saasbits and the example app in one
process; the smoke test starts both
with `saasbits run` and `flask run` on free local ports and drives them over HTTP (opt-in, so CI stays fast). CI
(`.github/workflows/ci.yml`) runs ruff, then pytest on SQLite (Python 3.11 to 3.13) and on PostgreSQL 16, and tests
`saasbits-flask` on its own, installed without saasbits.

## License

Copyright (C) 2026 Avina Trading, Inc.

saasbits is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public
License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later
version. See [LICENSE](LICENSE). A commercial license is also available: see
[COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md). Contributions require the [CLA](CLA.md).
