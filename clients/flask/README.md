# saasbits-flask

Sign a Flask app's members in through [saasbits](../../README.md) with OpenID Connect, and ask what their plans give
them: features, product roles and limits.

```python
from flask import Flask
from saasbits_flask import SaasbitsAuth, current_user, feature_required, has, limit, login_required, role_required

app = Flask(__name__)
app.config.update(
    SECRET_KEY="...",
    SAASBITS_ISSUER="https://accounts.example.com",
    SAASBITS_CLIENT_ID="notes",
    SAASBITS_CLIENT_SECRET="...",  # leave out for a public client (PKCE only)
    SAASBITS_EXTERNAL_URL="https://notes.example.com",  # required: the redirect URI is built only from it
)
SaasbitsAuth(app)


@app.get("/share")
@feature_required("notes.share")  # 403 without it; handle with app.errorhandler(403)
def share(): ...
```

**Library mode.** The same helpers work when saasbits runs inside the app itself, with its own accounts database and
no accounts server: `connect(app)` builds `SaasbitsAuth` when `SAASBITS_MODE` is `server` (the default) and
`saasbits.embed.SaasbitsEmbedded` when it is `library` (the `saasbits` package must be installed). See
[docs/LIBRARY.md](../../docs/LIBRARY.md).

Routes it adds: `/auth/login` (`?next=/path`, `&hint=child` to open the provider's Player (child) sign-in; build it
with `login_url(next, login_hint="child")`, also `saasbits_login_url(...)` in templates), `/auth/callback`, `/auth/logout` (GET: a confirmation page; POST with
the library's CSRF token: local sign-out, then the provider's), `/auth/backchannel-logout` (POST, for the provider).
A sign-out button:

```html
<form method="post" action="/auth/logout">
  <input type="hidden" name="saasbits_csrf" value="{{ saasbits_csrf() }}"><button>Sign out</button>
</form>
```
 Helpers: `current_user()`, `has(feature)`,
`role(name)`, `limit(name)`, `entitlements()`, `refresh_entitlements()`, `orgs()` (`{org_id: {"name", "role",
"group_id", "group_name"}}`), `personal_plan()`, `personal_tier()` (the member's own plan, organizations' left out),
`login_url(next, login_hint=None)`, `mark_stale(sub)`, `family_page_url(return_to=None)` (saasbits' family page with
a "Back to <this app>" link; also the template global `saasbits_family_page_url`), `login_required`, `feature_required(f)`, `role_required(r)`,
and for families `is_child()`, `family()`, `children()`, `child(sub)`.

**Spotting changed claims.** `claims_version()` is a short fingerprint of what the app sees of the member (the
`current_user()` fields, `entitlements()`, `family()`): it changes when, and only when, one of those changes (a plan,
a product role, an organization, a family, a name). Keep it with your own per-member data and compare it on a later
request to know when to recompute anything derived from the claims. It is None when nobody is signed in, and is the
same in library mode. (The session record's `checked_at` is not a change signal: it moves on every check, and in
library mode on every request.)

**Signing out from your own view.** `logout_response(next=None)` signs the member out (here, and at the accounts
server: it returns the redirect to its end-session address, which sends the browser back to
`SAASBITS_AFTER_LOGOUT_PATH` and from there on to `next`, a path of this app), and works unchanged in library mode.
Call it from a POST view that checks a CSRF token; `/auth/logout` does exactly this. `sign_out()` ends only this
app's session (in server mode the accounts server's own session stays).

**Checks.** state (constant time), nonce, PKCE S256; the ID token's signature against the provider's JWKS (cached an
hour, fetched again when an unknown `kid` appears, at most every 30 seconds), `alg` RS256 or ES256 (never `none`),
`iss` (also in the discovery document), `aud`/`azp`, `exp`, `iat`. Logout tokens: signature, `iss`, `aud`, `iat`
(at most 10 minutes old), `jti` not seen before, the back-channel event, no `nonce`, `sid` or `sub`.

**`email_verified`.** `current_user()["email_verified"]` says whether saasbits has proven that the member owns the
address. By default (`SAASBITS_REQUIRE_VERIFIED_EMAIL`, on) a sign-in whose ID token carries an `email` that is not
verified is refused (403), so anything the app ties to an email address (an invitation, an admin list, a customer
record) is only ever given to its owner. Children have no email and are not refused (`account_type == "child"`).
Set it to `0` only if the app checks `email_verified` itself before it trusts the address. (saasbits itself refuses
unconfirmed adults by default, `SAASBITS_OIDC_REQUIRE_VERIFIED_EMAIL`; this check also covers other providers and
that setting being off.)

**Sessions** are kept on the server; the cookie holds only a random key. `MemorySessionStore` (default) suits one
process; set `SAASBITS_SESSION_DB=/path/sessions.db` for `SQLiteSessionStore` with several workers on one machine, or
pass any object with `get`, `put`, `delete`, `delete_sid`, `delete_sub` (and preferably `replace`, a compare-and-swap
on the record's `v`, and `purge`; see `sessions.py`) as `session_store=`. A back-channel logout removes the matching
records, and every request looks its record up, so the member is signed out at once.

| Setting | Default | |
| --- | --- | --- |
| `SAASBITS_SESSION_IDLE_SECONDS` | `43200` (12 hours) | a session not used this long ends |
| `SAASBITS_SESSION_MAX_SECONDS` | `1209600` (14 days) | a session ends this long after the sign-in |
| `SAASBITS_REVALIDATE_SECONDS` | `600` (10 minutes) | how often a session is checked with the provider |
| `SAASBITS_REQUIRE_VERIFIED_EMAIL` | `1` | refuse a sign-in with an unconfirmed email (above) |

The check asks userinfo (refreshing the tokens when needed): an account switched off or deleted at saasbits ends
the session; new entitlements are taken. When the provider cannot be reached the session carries on and is checked
again a minute later. Without `offline_access` (no refresh token) a session cannot be checked once its access token
has run out; it then relies on back-channel logout and the two limits above. Expired records are purged hourly (for
stores with `purge`). New tokens from a refresh are saved at once, under a lock per session in the process and a
compare-and-swap across processes: a worker that lost the race takes the winner's tokens (and saasbits answers a
just-rotated refresh token the same way for a few seconds), so two workers refreshing at once do not sign the member
out.

**Entitlements** come in the ID token at sign-in. `refresh_entitlements()` asks the provider's userinfo endpoint for
the current ones (refreshing the 10-minute access token with the refresh token when needed) and stores them in the
session; call it after an upgrade, or on a page such as "check my plan again".

**Families** (kids' products). Add `family` to `SAASBITS_SCOPES` (for example
`"openid email profile entitlements family offline_access"`). `is_child()` says the member signed in with a child's
own login (their `current_user()` has `account_type`, `age_group` and no email); `family()` is the family claim;
`children()` lists a parent's children (`sub`, `name`, `age_group`, `has_login`, `paused`); `child(sub)` returns
one of them or None: use it to check a "play as" choice on every request, and keep the child's data under the
child's `sub`. `SaasbitsAuth(app, on_account_deleted=fn)` (or `SAASBITS_ON_ACCOUNT_DELETED`) is called with the
`sub` when saasbits says an account was deleted (a child removed by a parent, or anyone deleting their account):
delete what the app keeps under it; raise to make saasbits record the notice as not delivered.

**Family changed.** The back-channel route also takes saasbits' family-changed notices (a parent's child paused or
resumed, added or removed, renamed, their login changed; checked like logout tokens, nobody is signed out). The
library first calls `mark_stale(sub)` for that parent (each of their sessions here reads userinfo again on its next
request, as `refresh_entitlements()` would: fresh `entitlements` and `family`), then
`SaasbitsAuth(app, on_family_changed=fn)` (or `SAASBITS_ON_FAMILY_CHANGED`) as `fn(sub, family_id)`; raise to have
saasbits try again. Stores: `MemorySessionStore` and `SQLiteSessionStore` mark every process's records; a custom store
should add `mark_stale(sub)` (set `checked_at` to 0 in that sub's records), else only the receiving process knows.

**Entitlements changed.** The same route takes entitlements-changed notices (`events` =
`{"urn:saasbits:event:entitlements-changed": {}}`, a `sub`; checked like logout tokens, nobody is signed out): the
member's organizations, organization role or group, plans, product roles or super-admin flag changed. The library
calls `mark_stale(sub)`, so their next request reads userinfo again; nothing else is needed. Optionally
`SaasbitsAuth(app, on_entitlements_changed=fn)` (or `SAASBITS_ON_ENTITLEMENTS_CHANGED`) is called as `fn(sub)`.

**CSRF.** The sign-out form carries the library's own token (`saasbits_csrf()`, or `csrf_token()` in Python). If
the app uses Flask-WTF's CSRFProtect, exempt the back-channel route:
`csrf.exempt(app.view_functions["saasbits.backchannel_logout"])` (and include the app's own token in the sign-out
form too).

**Tests.** Every HTTP call goes through `transport=` (default `UrllibTransport`); `FlaskTransport({"host": app})`
answers from Flask apps in the same process.

License: AGPL-3.0-or-later (a commercial license is available from the copyright holder, Avina Trading, Inc.).
