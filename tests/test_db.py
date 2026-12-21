"""The schema, migrations, the store's data rules, the command line and settings."""

from datetime import timedelta

from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import inspect

from saasbits import config as config_mod
from saasbits.app import create_app
from saasbits.db import downgrade, make_engine, metadata, upgrade, utcnow
from saasbits.mail import MemoryMailer
from saasbits.security import digest
from saasbits.store import Store


def test_migrations_match_the_tables(database_url):
    engine = make_engine(database_url)
    with engine.connect() as c:
        diff = compare_metadata(MigrationContext.configure(c), metadata)
    engine.dispose()
    assert diff == []


def test_upgrade_and_downgrade(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'm.db'}")
    upgrade(engine)
    assert {"users", "organizations", "org_groups", "org_members", "invitations", "auth_tokens", "audit_log"} <= set(
        inspect(engine).get_table_names()
    )
    stage2 = {"products", "plans", "plan_versions", "plan_assignments", "product_roles"}
    assert stage2 <= set(inspect(engine).get_table_names())
    stage3 = {"oidc_clients", "oidc_keys", "oidc_codes", "oidc_tokens", "oidc_consents", "oidc_sessions"}
    assert stage3 <= set(inspect(engine).get_table_names())
    stage4 = {"families", "family_members", "family_invites", "family_approvals"}
    assert stage4 <= set(inspect(engine).get_table_names())
    review = {"user_sessions", "backchannel_outbox", "rate_limit_hits"}
    assert review <= set(inspect(engine).get_table_names())
    downgrade(engine, "0004")
    assert not review & set(inspect(engine).get_table_names())
    upgrade(engine)
    downgrade(engine, "0003")
    assert not stage4 & set(inspect(engine).get_table_names())
    assert {"kind", "username"}.isdisjoint(c["name"] for c in inspect(engine).get_columns("users"))
    upgrade(engine)
    downgrade(engine, "0002")
    assert not stage3 & set(inspect(engine).get_table_names())
    assert stage2 <= set(inspect(engine).get_table_names())
    upgrade(engine)
    assert stage3 <= set(inspect(engine).get_table_names())
    downgrade(engine, "0001")
    assert not (stage2 | stage3) & set(inspect(engine).get_table_names())
    assert "users" in inspect(engine).get_table_names()
    upgrade(engine)
    assert stage2 <= set(inspect(engine).get_table_names())
    downgrade(engine, "base")
    assert set(inspect(engine).get_table_names()) == {"alembic_version"}
    upgrade(engine)
    engine.dispose()


def test_cli_db_upgrade_and_make_super_admin(tmp_path):
    url = f"sqlite:///{tmp_path / 'cli.db'}"
    app = create_app(
        {"TESTING": True, "DATABASE_URL": url, "SAASBITS_MAILER": MemoryMailer(), "SAASBITS_ENV_FILE": "/nonexistent"}
    )
    runner = app.test_cli_runner()
    r = runner.invoke(args=["db", "upgrade"])
    assert r.exit_code == 0 and "up to date" in r.output
    store = app.extensions["saasbits"].store
    assert runner.invoke(args=["make-super-admin", "nobody@example.com"]).exit_code != 0
    uid = store.create_user("a@example.com", "A", None)
    assert runner.invoke(args=["make-super-admin", "A@example.com"]).exit_code == 0
    assert store.user(uid)["is_super_admin"] is True
    assert runner.invoke(args=["db", "downgrade", "base"]).exit_code == 0
    store.engine.dispose()


def test_tokens_expire_and_work_once(env):
    s: Store = env.store
    uid = env.user("a@example.com")
    s.token_add(uid, "reset", digest("one"), 60)
    row = s.token("reset", digest("one"))
    assert row and row["expires_at"] > utcnow() and row["expires_at"].tzinfo is not None
    assert s.token("verify", digest("one")) is None  # a link is for one purpose
    assert s.token_use(row["id"]) and not s.token_use(row["id"])
    s.token_add(uid, "reset", digest("two"), -1)  # already past
    assert s.token("reset", digest("two")) is None


def test_invitations_expire(env):
    s: Store = env.store
    uid = env.user("a@example.com")
    org = s.org_create("Acme", None, uid)
    s.invite_add(org, "B@Example.com", "member", None, digest("x"), uid, -1)
    assert s.invite_by_token(digest("x")) is None and s.invites_open(org) == []
    iid = s.invite_add(org, "b@example.com", "member", None, digest("y"), uid, 1)
    assert s.invites_open(org)[0]["email"] == "b@example.com"
    assert s.invite_close(iid, accepted=True) and not s.invite_close(iid, accepted=False)


def test_store_basics(env):
    s: Store = env.store
    uid = env.user("A@Example.COM")
    assert s.user_by_email("a@example.com")["id"] == uid and s.user_by_email(" A@EXAMPLE.com ")["id"] == uid
    assert s.user(None) is None and s.user_by_email("") is None and s.org(None) is None
    s.user_update(uid, email="evil@example.com", session_epoch=99, name="New")  # only allowed fields change
    u = s.user(uid)
    assert (u["email"], u["session_epoch"], u["name"]) == ("a@example.com", 0, "New")
    s.end_sessions(uid)
    assert s.user(uid)["session_epoch"] == 1
    org = s.org_create("Acme", 2, uid)
    gid = s.org_group_add(org, "G")
    s.org_join(org, uid, "member", gid)
    s.org_join(org, uid, "owner")  # joining again changes the role and keeps the group
    m = s.org_member(org, uid)
    assert (m["role"], m["group_id"]) == ("owner", gid)
    assert s.org_roles_of([uid]) == {uid: ["owner"]} and s.org_roles_of([]) == {}
    assert s.seats_used(org) == 1 and s.org_owner_count(org) == 1
    s.audit("test_event", user_id=uid, detail="x" * 600)
    assert len(s.audit_rows(1)[0]["detail"]) == 500
    assert s.orgs("acm")[0]["members"] == 1 and s.orgs("zzz") == []
    assert utcnow() - s.user(uid)["created_at"] < timedelta(minutes=1)


def test_settings_from_environment_and_env_file(tmp_path):
    f = tmp_path / ".env"
    f.write_text(
        '# comment\nSAASBITS_BRAND_NAME="Acme Cloud"\nSAASBITS_INVITE_ONLY=yes\nSAASBITS_SMTP_PORT=2525\n\nnot a line\n'
    )
    cfg = config_mod.load(
        environ={
            "SAASBITS_ENV_FILE": str(f),
            "SAASBITS_SUPER_ADMIN_EMAILS": "A@example.com, b@example.com",
            "DATABASE_URL": "sqlite:///x.db",
            "SAASBITS_DATABASE_URL": "sqlite:///y.db",
        }
    )
    assert cfg["SAASBITS_BRAND_NAME"] == "Acme Cloud" and cfg["SAASBITS_INVITE_ONLY"] is True
    assert cfg["SAASBITS_SMTP_PORT"] == 2525
    assert cfg["SAASBITS_SUPER_ADMIN_EMAILS"] == ["a@example.com", "b@example.com"]
    assert cfg["DATABASE_URL"] == "sqlite:///y.db"
    cfg = config_mod.load(
        {"SAASBITS_BRAND_NAME": "Given"}, environ={"SAASBITS_ENV_FILE": str(f), "SAASBITS_BRAND_NAME": "Env"}
    )
    assert cfg["SAASBITS_BRAND_NAME"] == "Given"
    assert (
        config_mod.load(environ={"SAASBITS_ENV_FILE": str(f), "SAASBITS_BRAND_NAME": "Env"})["SAASBITS_BRAND_NAME"]
        == "Env"
    )


def test_the_families_migration_keeps_every_row_and_downgrade_removes_children(tmp_path):
    """0004 makes `users` again on SQLite (email may be NULL): nothing that points at users may cascade away."""
    from sqlalchemy import text

    engine = make_engine(f"sqlite:///{tmp_path / 'f.db'}")
    upgrade(engine, "0003")
    now = utcnow().replace(tzinfo=None).isoformat(sep=" ")
    with engine.begin() as c:
        c.execute(
            text("INSERT INTO users (id, email, name, created_at) VALUES ('usr_a', 'a@example.com', 'A', :t)"),
            {"t": now},
        )
        c.execute(
            text("INSERT INTO organizations (id, name, created_at, created_by) VALUES ('org_1', 'O', :t, 'usr_a')"),
            {"t": now},
        )
        c.execute(
            text("INSERT INTO org_members (org_id, user_id, role, joined_at) VALUES ('org_1', 'usr_a', 'owner', :t)"),
            {"t": now},
        )
    upgrade(engine)
    store = Store(engine)
    assert store.org_member("org_1", "usr_a")["role"] == "owner" and store.org("org_1")["created_by"] == "usr_a"
    assert store.user("usr_a")["kind"] == "adult"
    fid = store.families.create("F", "usr_a", None)
    kid = store.families.add_child(fid, "Sam", "under_13", None, "usr_a")
    store.families.set_login(kid, "sam.plays", "x")
    with engine.connect() as c:
        assert c.exec_driver_sql("PRAGMA foreign_keys").scalar() == 1  # switched on again after migrating
    downgrade(engine, "0003")
    assert store.org_member("org_1", "usr_a") is not None
    with engine.connect() as c:
        assert c.execute(text("SELECT id FROM users")).scalars().all() == ["usr_a"]
    upgrade(engine)
    engine.dispose()


def test_the_sessions_outbox_and_limits_migration_round_trip(tmp_path):
    """0005: user_sessions, backchannel_outbox, rate_limit_hits and oidc_tokens.successor come and go; the tokens
    table is made again on SQLite (batch mode) and keeps its rows."""
    from sqlalchemy import text

    engine = make_engine(f"sqlite:///{tmp_path / 'g.db'}")
    upgrade(engine, "0004")
    now = utcnow().replace(tzinfo=None).isoformat(sep=" ")
    with engine.begin() as c:
        c.execute(
            text("INSERT INTO users (id, email, name, created_at) VALUES ('usr_a', 'a@x.com', 'A', :t)"), {"t": now}
        )
        c.execute(
            text(
                "INSERT INTO oidc_clients (id, name, redirect_uris, post_logout_redirect_uris, created_at, updated_at) "
                "VALUES ('cl', 'C', '[]', '[]', :t, :t)"
            ),
            {"t": now},
        )
        c.execute(
            text(
                "INSERT INTO oidc_tokens (client_id, user_id, scope, access_hash, access_expires_at, family, "
                "created_at)"
                " VALUES ('cl', 'usr_a', 'openid', 'h', :t, 'f', :t)"
            ),
            {"t": now},
        )
    new = {"user_sessions", "backchannel_outbox", "rate_limit_hits"}
    assert not new & set(inspect(engine).get_table_names())
    upgrade(engine)
    assert new <= set(inspect(engine).get_table_names())
    assert "successor" in {c["name"] for c in inspect(engine).get_columns("oidc_tokens")}
    Store(engine).session_start("sid1", "usr_a")
    downgrade(engine, "0004")
    assert not new & set(inspect(engine).get_table_names())
    assert "successor" not in {c["name"] for c in inspect(engine).get_columns("oidc_tokens")}
    with engine.connect() as c:
        assert c.execute(text("SELECT access_hash FROM oidc_tokens")).scalars().all() == ["h"]
    upgrade(engine)
    with engine.connect() as c:
        assert c.execute(text("SELECT access_hash FROM oidc_tokens")).scalars().all() == ["h"]
    engine.dispose()


def test_the_import_refs_migration_round_trip(tmp_path):
    """0006: import_refs and family_members.attested_note come and go; family_members (made again on SQLite in batch
    mode) keeps its rows."""
    from sqlalchemy import text

    engine = make_engine(f"sqlite:///{tmp_path / 'h.db'}")
    upgrade(engine, "0005")
    store = Store(engine)
    uid = store.create_user("a@example.com", "A", None)
    fid = store.families.create("F", uid, None)
    assert "import_refs" not in inspect(engine).get_table_names()
    upgrade(engine)
    assert "import_refs" in inspect(engine).get_table_names()
    assert "attested_note" in {c["name"] for c in inspect(engine).get_columns("family_members")}
    with engine.begin() as c:
        c.execute(
            text(
                "INSERT INTO import_refs (source, kind, ref, target_id, imported_at) VALUES ('s', 'user', '1', :u, :t)"
            ),
            {"u": uid, "t": utcnow().replace(tzinfo=None).isoformat(sep=" ")},
        )
    downgrade(engine, "0005")
    assert "import_refs" not in inspect(engine).get_table_names()
    assert "attested_note" not in {c["name"] for c in inspect(engine).get_columns("family_members")}
    with engine.connect() as c:
        assert c.execute(text("SELECT family_id FROM family_members")).scalars().all() == [fid]
    upgrade(engine)
    assert store.families.membership(uid)["family_id"] == fid
    engine.dispose()
