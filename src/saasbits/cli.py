"""Command line: `saasbits db upgrade`, `saasbits make-super-admin EMAIL`, `saasbits import-plans FILE`,
`saasbits import-accounts FILE`, `saasbits export-accounts OUT`, `saasbits products load`, `saasbits billing advance`,
`saasbits prune`, `saasbits clients add|list|rotate-secret|remove`,
`saasbits keys rotate|list`, `saasbits oidc prune`, `saasbits backchannel deliver|list`, `saasbits run` (Flask's own
commands too).

The `saasbits` command is a Flask CLI group bound to create_app(), so `flask --app saasbits.app:create_app db upgrade`
works the same. In library mode the same commands (less the OpenID Connect ones) run as `flask --app <product>
saasbits ...`, against the product's accounts database (embed.py).
"""

from __future__ import annotations

import json
from typing import Any

import click
from flask import Flask, current_app
from flask.cli import FlaskGroup, with_appcontext

from .db import downgrade, upgrade
from .plans import CatalogError


def _prune_accounts() -> int:
    """Old browser-session records and rate-limit tries (both modes)."""
    from datetime import timedelta

    from .db import utcnow
    from .security import prune_rate_limits

    store = current_app.extensions["saasbits"].store
    days = int(current_app.config["SAASBITS_SESSION_DAYS"]) + 1
    return store.sessions_prune(utcnow() - timedelta(days=days)) + prune_rate_limits(store.engine)


def register(app: Flask, oidc: bool = True) -> None:
    """The commands. `oidc` false (library mode): no clients, keys, oidc or backchannel commands."""

    @app.cli.command("prune")
    @with_appcontext
    def prune() -> None:
        """Delete old session records and rate-limit tries, and (accounts server) expired OpenID Connect codes,
        tokens, keys and delivered notices (run it daily)."""
        n = _prune_accounts()
        p = current_app.extensions["saasbits"].oidc
        if p:
            n += p.ostore.prune() + p.keys.prune() + p.outbox.prune()
        click.echo(f"{n} removed")

    @app.cli.group("db")
    def db() -> None:
        """The database schema (Alembic migrations)."""

    @db.command("upgrade")
    @click.argument("revision", default="head")
    @with_appcontext
    def db_upgrade(revision: str) -> None:
        """Create or bring the schema up to date."""
        upgrade(current_app.extensions["saasbits"].store.engine, revision)
        if current_app.config.get("SAASBITS_PRODUCT_FILE"):  # a fresh database: the file couldn't be applied at start
            current_app.extensions["saasbits"].catalog.load_product_file(current_app.config["SAASBITS_PRODUCT_FILE"])
        click.echo("database is up to date")

    @db.command("downgrade")
    @click.argument("revision")
    @with_appcontext
    def db_downgrade(revision: str) -> None:
        """Go back to an older schema revision."""
        downgrade(current_app.extensions["saasbits"].store.engine, revision)
        click.echo(f"database is at {revision}")

    @app.cli.command("check")
    @with_appcontext
    def check_cmd() -> None:
        """Is this install ready for the saasbits version it has? (schema, settings, product file)"""
        from . import check

        findings = check.run(current_app.extensions["saasbits"].store.engine, current_app.config)
        for f in findings:
            click.echo(f"{f.level:8} {f.text}")
        if check.failed(findings):
            raise SystemExit(1)

    @app.cli.command("make-super-admin")
    @click.argument("email")
    @with_appcontext
    def make_super_admin(email: str) -> None:
        """Give an existing account the super admin flag."""
        store = current_app.extensions["saasbits"].store
        user = store.user_by_email(email)
        if not user:
            raise click.ClickException("no account with that email")
        store.user_update(user["id"], is_super_admin=True)
        store.audit("super_admin_given", user_id=user["id"], detail="cli")
        click.echo("done")

    @app.cli.command("import-plans")
    @click.argument("file", type=click.Path(exists=True, dir_okay=False))
    @click.option("--product", "product", required=True, help="The product the features belong to.")
    @click.option("--name", default=None, help="The product's name (default: its id).")
    @click.option(
        "--split",
        "splits",
        multiple=True,
        metavar="PREFIX=PRODUCT",
        help="Features named PREFIX or PREFIX.* belong to PRODUCT instead (repeatable).",
    )
    @click.option("--dry-run", is_flag=True, help="Print the manifests and plans; save nothing.")
    @with_appcontext
    def import_plans(file: str, product: str, name: str | None, splits: tuple[str, ...], dry_run: bool) -> None:
        """Import a "packages" JSON file as product manifests and plans."""
        from .importer import PackagesError, convert, run

        split_map = {}
        for s in splits:
            prefix, sep, prod = s.partition("=")
            if not sep or not prefix or not prod:
                raise click.BadParameter("PREFIX=PRODUCT", param_hint="--split")
            split_map[prefix] = prod
        try:
            with open(file, encoding="utf-8") as f:
                doc = json.load(f)
            if dry_run:
                manifests, plans, notes = convert(doc, product, split_map, name)
                click.echo(json.dumps({"manifests": manifests, "plans": plans}, indent=2))
            else:
                catalog = current_app.extensions["saasbits"].catalog
                prods, plans_done, notes = run(catalog, doc, product, split_map, name)
                click.echo(f"products: {', '.join(prods)}")
                click.echo(f"plans: {', '.join(plans_done)}")
        except (ValueError, PackagesError, CatalogError) as e:
            raise click.ClickException(str(e)) from e
        for n in notes:
            click.echo(f"note: {n}", err=True)

    @app.cli.command("import-accounts")
    @click.argument("file", type=click.Path(exists=True, dir_okay=False))
    @click.option("--source", default=None, help='The app the accounts come from (default: the file\'s "source").')
    @click.option("--dry-run", is_flag=True, help="Check and import, then roll everything back; print the summary.")
    @click.option("--map-out", type=click.Path(dir_okay=False), default=None, help="Write the ref -> id map here.")
    @click.option("--rename-collisions", is_flag=True, help="A child's username that is taken gets digits added.")
    @with_appcontext
    def import_accounts(
        file: str, source: str | None, dry_run: bool, map_out: str | None, rename_collisions: bool
    ) -> None:
        """Import an app's accounts (format saasbits-accounts/1): users, organizations, families, product roles."""
        from .accounts_import import AccountsFileError, load_file, run

        try:
            doc = load_file(file)
        except ValueError as e:
            raise click.ClickException(f"not a JSON file: {e}") from e
        try:
            report = run(
                current_app.extensions["saasbits"].catalog,
                doc,
                source=source,
                age_groups=list(current_app.config["SAASBITS_CHILD_AGE_GROUPS"]),
                dry_run=dry_run,
                rename_collisions=rename_collisions,
            )
        except AccountsFileError as e:
            for p in e.problems:
                click.echo(f"refused: {p}", err=True)
            raise click.ClickException(f"the file is refused ({len(e.problems)} problems); nothing was saved") from e
        for line in report.lines():
            click.echo(line)
        if map_out and dry_run:
            click.echo("note: --map-out is not written in a dry run", err=True)
        elif map_out:
            with open(map_out, "w", encoding="utf-8") as f:
                json.dump(report.map_doc(), f, indent=2, sort_keys=True)
            click.echo(f"map written to {map_out}")

    @app.cli.command("export-accounts")
    @click.argument("out", type=click.Path(dir_okay=False, writable=True))
    @click.option("--product", "products", multiple=True, help="Only members who use this product (repeatable).")
    @click.option("--family", "families", multiple=True, help="Only this family's parents and children (repeatable).")
    @click.option("--email", "emails", multiple=True, help="Only this member (repeatable).")
    @click.option("--source", default="saasbits", show_default=True, help='The file\'s "source" id for the importer.')
    @click.option("--no-approvals", is_flag=True, help="Leave children's third-party app approvals out.")
    @with_appcontext
    def export_accounts(
        out: str,
        products: tuple[str, ...],
        families: tuple[str, ...],
        emails: tuple[str, ...],
        source: str,
        no_approvals: bool,
    ) -> None:
        """Write accounts to OUT (format saasbits-accounts/1, what import-accounts reads), password hashes included:
        users, organizations, families, children and their logins, plans, product roles."""
        from .accounts_export import SENSITIVE, export, write_file

        try:
            result = export(
                current_app.extensions["saasbits"].store.engine,
                source=source,
                products=products,
                families_=families,
                emails=emails,
                library=bool(current_app.config.get("SAASBITS_EMBEDDED")),
                approvals=not no_approvals,
            )
        except ValueError as e:
            raise click.ClickException(str(e)) from e
        write_file(out, result.doc)
        counts = ", ".join(f"{k} {v}" for k, v in result.counts().items())
        click.echo(f"exported to {out}: {counts}")
        for n in result.notes:
            click.echo(f"note: {n}", err=True)
        click.echo(f"warning: {SENSITIVE}", err=True)
        current_app.extensions["saasbits"].store.audit("accounts_exported", detail=f"cli: {counts}"[:500])

    @app.cli.group("products")
    def products() -> None:
        """Product manifests."""

    @products.command("load")
    @with_appcontext
    def products_load() -> None:
        """Read the manifests folder (SAASBITS_MANIFESTS) now."""
        catalog = current_app.extensions["saasbits"].catalog
        if not catalog.sync_folder(force=True):
            raise click.ClickException("SAASBITS_MANIFESTS is not a folder (or the schema is missing)")
        for fname, err in catalog.folder_errors.items():
            click.echo(f"refused {fname}: {err}", err=True)
        click.echo(", ".join(sorted(catalog.products())) or "no products")

    @app.cli.group("billing")
    def billing() -> None:
        """Billing."""

    @billing.command("advance")
    @with_appcontext
    def billing_advance() -> None:
        """Renew or end plans whose billing period is over (the mock provider; run it daily)."""
        b = current_app.extensions["saasbits"].billing
        if not hasattr(b, "advance"):
            raise click.ClickException("this billing provider renews plans itself")
        click.echo(f"{b.advance()} changed")

    if oidc:
        _register_oidc(app)


def _register_oidc(app: Flask) -> None:
    @app.cli.group("clients")
    def clients() -> None:
        """OpenID Connect clients (the products that sign members in through saasbits)."""

    def _oidc() -> Any:
        return current_app.extensions["saasbits"].oidc

    def _client_line(c: dict[str, Any]) -> str:
        kind = "public" if c["public"] else "confidential"
        party = "first-party" if c["first_party"] else "third-party"
        return f"{c['id']}\t{c['name']}\t{kind}, {party}\tproduct={c['product_id'] or '-'}"

    @clients.command("add")
    @click.option("--name", required=True)
    @click.option("--client-id", default="", help="Lower-case id (default: made up).")
    @click.option("--redirect-uri", "redirect_uris", multiple=True, required=True, help="Repeatable; exact match.")
    @click.option("--post-logout-uri", "post_logout", multiple=True, help="Repeatable.")
    @click.option("--backchannel-uri", default="", help="Where back-channel logout tokens are POSTed.")
    @click.option("--initiate-login-uri", default="", help="The client's own sign-in page (OpenID Connect's name).")
    @click.option("--product", default="", help="The product whose entitlements the client receives.")
    @click.option("--first-party", is_flag=True, help="Skip the consent screen.")
    @click.option("--public", is_flag=True, help="No secret: PKCE only.")
    @click.option("--json", "as_json", is_flag=True, help="Print the result as JSON.")
    @with_appcontext
    def clients_add(
        name: str,
        client_id: str,
        redirect_uris: tuple[str, ...],
        post_logout: tuple[str, ...],
        backchannel_uri: str,
        initiate_login_uri: str,
        product: str,
        first_party: bool,
        public: bool,
        as_json: bool,
    ) -> None:
        """Register a client. The secret is printed once; only its hash is kept."""
        from .oidc.clients import ClientError

        form = {
            "name": name,
            "client_id": client_id,
            "redirect_uris": list(redirect_uris),
            "post_logout_redirect_uris": list(post_logout),
            "backchannel_logout_uri": backchannel_uri,
            "initiate_login_uri": initiate_login_uri,
            "product_id": product,
            "first_party": first_party,
            "public": public,
        }
        try:
            client, secret = _oidc().clients.add(form, actor_id=None)
        except ClientError as e:
            raise click.ClickException(f"{e.key}: {e.places}") from e
        if as_json:
            click.echo(json.dumps({"client_id": client["id"], "client_secret": secret, "issuer": _oidc().issuer()}))
        else:
            click.echo(f"client_id: {client['id']}")
            click.echo(f"client_secret: {secret}" if secret else "client_secret: (none, public client)")

    @clients.command("list")
    @with_appcontext
    def clients_list() -> None:
        """The registered clients."""
        for c in _oidc().ostore.clients():
            click.echo(_client_line(c))
            for u in c["redirect_uris"]:
                click.echo(f"\tredirect: {u}")
            if c.get("initiate_login_uri"):
                click.echo(f"\tinitiate login: {c['initiate_login_uri']}")

    @clients.command("rotate-secret")
    @click.argument("client_id")
    @with_appcontext
    def clients_rotate(client_id: str) -> None:
        """A new secret (printed once); the old one stops working at once."""
        from .oidc.clients import ClientError

        try:
            click.echo(_oidc().clients.rotate_secret(client_id))
        except ClientError as e:
            raise click.ClickException(f"no client {client_id}") from e

    @clients.command("remove")
    @click.argument("client_id")
    @with_appcontext
    def clients_remove(client_id: str) -> None:
        """Remove a client, with its tokens, consents and session records."""
        from .oidc.clients import ClientError

        try:
            _oidc().clients.remove(client_id)
        except ClientError as e:
            raise click.ClickException(f"no client {client_id}") from e
        click.echo("removed")

    @app.cli.group("keys")
    def keys() -> None:
        """Token signing keys."""

    @keys.command("rotate")
    @click.option("--force-new", is_flag=True, help="The stored keys cannot be decrypted: drop them all at once.")
    @with_appcontext
    def keys_rotate(force_new: bool) -> None:
        """Add a new signing key; older keys stay in the JWKS until SAASBITS_OIDC_KEY_RETIRE_DAYS pass."""
        ring = _oidc().keys
        if force_new:
            ring.drop_all_now()
        kid = ring.add()
        current_app.extensions["saasbits"].store.audit("oidc_key_rotated", detail=kid)
        click.echo(f"signing with {kid}")

    @keys.command("list")
    @with_appcontext
    def keys_list() -> None:
        """The published keys, newest first."""
        for r in _oidc().keys.rows():
            state = "signing" if r["retired_at"] is None else f"retired, published until {r['expires_at']:%Y-%m-%d}"
            click.echo(f"{r['kid']}\t{r['alg']}\t{r['created_at']:%Y-%m-%d}\t{state}")

    @app.cli.group("oidc")
    def oidc() -> None:
        """OpenID Connect upkeep."""

    @oidc.command("prune")
    @with_appcontext
    def oidc_prune() -> None:
        """Delete expired codes, tokens, session records, keys, old rate-limit tries and delivered back-channel
        notices (run it daily)."""
        n = _oidc().ostore.prune() + _oidc().keys.prune() + _oidc().outbox.prune() + _prune_accounts()
        click.echo(f"{n} removed")

    @app.cli.group("backchannel")
    def backchannel() -> None:
        """Back-channel logout notices (the outbox)."""

    @backchannel.command("deliver")
    @click.option("--loop", is_flag=True, help="Keep delivering every few seconds (a supervisor's process).")
    @with_appcontext
    def backchannel_deliver(loop: bool) -> None:
        """Send the notices that are due (SAASBITS_BACKCHANNEL_DELIVERY=queue runs this from cron or a supervisor)."""
        import time

        while True:
            n = _oidc().outbox.deliver_due()
            if not loop:
                click.echo(f"{n} delivered")
                return
            time.sleep(5)

    @backchannel.command("list")
    @with_appcontext
    def backchannel_list() -> None:
        """Notices not delivered yet, and the ones given up."""
        for r in _oidc().outbox.rows():
            if r["sent_at"] is None:
                state = "given up" if r["failed_at"] else f"next try {r['next_attempt_at']:%Y-%m-%d %H:%M:%S}"
                click.echo(f"{r['id']}\t{r['client_id']}\t{r['attempts']} tries, last {r['last_status']}\t{state}")


def _factory() -> Flask:
    from .app import create_app

    return create_app()


@click.group(cls=FlaskGroup, create_app=_factory, add_version_option=False)
def main() -> None:
    """saasbits: the accounts service."""
