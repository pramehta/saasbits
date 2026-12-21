# Security policy

## Reporting a vulnerability

Please do **not** open a public issue for security problems. Use GitHub's private vulnerability reporting
("Security" tab, "Report a vulnerability") on this repository. We aim to acknowledge reports within 3 working days
and to agree a disclosure date with you once a fix is ready.

## Supported versions

The latest minor release of the current major version receives security fixes (today: 1.x). Fixes ship as patch
releases; docs/VERSIONING.md says how upgrades work.

## What saasbits does

- Passwords: Argon2id (m = 19 MiB, t = 2, p = 1). Length 10 to 128, no composition rules, common and obvious
  passwords refused (NIST SP 800-63B). Older Werkzeug hashes (imported accounts) verify once and are re-hashed.
- One-time links (email check, password reset, invitations): 32 random bytes; only the SHA-256 is stored; each works
  once and expires (reset 60 minutes, email check 7 days, invitations 14 days). A newer link replaces an older one.
- Email confirmation proves the password too: the link confirms the address only in the browser already signed in
  to that account, or after the account's password is entered on the link's page. Anyone else holding the link
  (the inbox's owner, when someone else signed up with their address) sets a new password there: the old one stops
  working and every session of the account ends. Opening the link changes nothing by itself (mail scanners).
- An unconfirmed account gets nothing meant for the address's owner: it cannot create organizations, invite people
  or receive a plan, a product role or ownership of an organization from the admin console (an organization made
  for it becomes an email invitation), cannot be a configured super admin, and (`SAASBITS_OIDC_REQUIRE_VERIFIED_EMAIL`,
  on by default) cannot sign in to products. A configured super admin (`SAASBITS_SUPER_ADMIN_EMAILS`) also needs a
  password set at or after the confirmation, or no password (Google); `saasbits make-super-admin` is preferred.
- No user enumeration: sign-up, sign-in and "forgot password" answer the same whether or not an address has an
  account, and a missing account, or one without a password (Google only), takes as long to check as a real one.
- Sessions: signed cookies (HttpOnly, SameSite=Lax, Secure by default), a fresh session at sign-in, and a record of
  every session on the server: signing out ends it there, so a copied cookie stops working; sessions end after
  `SAASBITS_SESSION_IDLE_DAYS` unused and `SAASBITS_SESSION_DAYS` after the sign-in. A per-account session epoch
  ends every session for "sign out everywhere" (also raised on password change or reset and when an account is
  disabled). The session cookie never holds a raw invitation token (only its SHA-256).
- Addresses: every mailed link and the OpenID Connect issuer come from `SAASBITS_BASE_URL`, required in production;
  requests for another `Host` are refused (`TRUSTED_HOSTS`), and `X-Forwarded-Host` is ignored.
- CSRF token on every form; constant-time comparisons for tokens, CSRF values and OIDC state/nonce.
- Rate limits, kept in the database (shared by every worker process; in memory only in tests): wrong passwords per
  email + address, per address and per account from anywhere (a reset clears the last); sign-up per address; reset
  mails per address, per email + address and per email (someone else asking for your address from one place cannot
  stop your own request, and once the per-email cap is reached no new link is made, so the newest link mailed keeps
  working); email checks; invitations per hour and per day (`SAASBITS_INVITES_PER_DAY`).
- Invitations: only accounts with a confirmed address send them; the subject carries only the product's name, and
  names people typed (organization, family, inviter) are quoted as plain words with anything link-like broken up.
- Headers: Content-Security-Policy (no inline scripts or styles), X-Frame-Options, X-Content-Type-Options,
  Referrer-Policy, Permissions-Policy, Cross-Origin-Opener-Policy, HSTS when cookies are secure, and `no-store`
  on every account page.
- Google sign-in: authorization-code flow with state and nonce; iss, aud, exp and email_verified are checked. An
  existing account whose address was never confirmed loses its password and sessions when Google proves the
  address (protection against account pre-hijacking).
- An audit log of security events; it never holds passwords or tokens. Deleting an account removes the person
  from the log (the events stay, anonymous).
- Redirects after sign-in go only to paths on this site.
- OpenID Connect provider (protocol through Authlib, JOSE through joserfc, encryption through `cryptography`):
  authorization code flow only, PKCE S256 required for every client (plain refused), exact-match redirect URIs
  (https, or http only on localhost), codes of 48 random characters stored as SHA-256, single use and alive at most
  60 seconds, claimed only after the redirect_uri and the PKCE verifier are checked (a failed guess leaves the code
  to its client; a second use of a code that worked revokes the tokens it gave), bound to their client and their
  browser session, and refused after that session signed out or "sign out everywhere". `prompt=login` and
  `max_age=0` need a sign-in from the last 10 seconds. Client secrets (32 random bytes) and access and refresh
  tokens are stored only as SHA-256. Access tokens live 10 minutes, ID tokens at most an hour. Refresh tokens rotate
  on every use; a rotated token used again revokes its whole line (reuse detection), except within a 10-second grace
  window where the immediately previous token gets the same answer again (kept encrypted, only while the new token
  is unused). ID tokens and logout tokens are signed RS256 with a `kid`; private keys are encrypted at rest with
  AES-256-GCM under a key derived (HKDF-SHA256) from `SAASBITS_KEY_ENCRYPTION_KEY` (required in production, and not
  the secret key); retired keys stay published at least as long as the longest token lives.
  RP-initiated logout redirects only to a registered post-logout URI and only with a valid `id_token_hint`;
  otherwise the member is asked and stays on saasbits. Back-channel logout tokens go to each client a session signed
  in to, and that session's tokens are revoked at once. They are sent from a durable outbox by a worker (never in
  the member's request), retried with backoff, and only to public addresses: private, loopback, link-local and
  other non-global addresses are refused at registration and at delivery (the checked address is the one
  connected to; no redirects), unless `SAASBITS_ALLOW_PRIVATE_BACKCHANNEL` (development).
- `saasbits-flask`: state, nonce, PKCE; ID and logout token checks; refuses an unconfirmed email by default
  (`SAASBITS_REQUIRE_VERIFIED_EMAIL`); sessions on the server with idle (12 hours) and absolute (14 days) limits,
  checked with the provider every 10 minutes (an account switched off or deleted ends them); new tokens saved at once
  under a per-session lock and a compare-and-swap; sign-out by POST with a CSRF token; the redirect URI only from
  `SAASBITS_EXTERNAL_URL`.
- CI installs exact dependency versions (`constraints.txt`); `pyproject.toml` bounds the major versions.
- Families: a family is made only by an account with a confirmed email after the guardian statement (recorded with
  time and address). Children's accounts have no email; their usernames are unique site-wide and their passwords
  Argon2id like everyone's (shorter allowed, 4 at the least). The player sign-in has its own rate limit (per
  username + address, per address and per username) and the same answer whatever was wrong. A child reaches only their own page
  and products; a third-party client needs a parent's approval per child, checked at sign-in and on every refresh.
  Every change to a child's login, a pause, a removed approval and a removal end the child's sessions. Only a parent
  of the child's own family can act on a child (others get 404); every action is in the audit log.
