"""Stage 3 smoke test with real processes: `saasbits run` and the example app under `flask run`, on free localhost
ports, driven over HTTP with `requests`. Opt-in (it starts servers): SAASBITS_SMOKE=1 pytest -m smoke -s
"""

import email
import json
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

pytestmark = [
    pytest.mark.smoke,
    pytest.mark.skipif(not os.environ.get("SAASBITS_SMOKE"), reason="set SAASBITS_SMOKE=1 to start real servers"),
]
ROOT = Path(__file__).resolve().parents[1]
BIN = Path(sys.executable).parent
PW = "correct horse battery"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_up(url: str, proc: subprocess.Popen, seconds: float = 20) -> None:
    import requests

    end = time.time() + seconds
    while time.time() < end:
        if proc.poll() is not None:
            raise AssertionError(f"{url}: the server stopped: {proc.stdout.read() if proc.stdout else ''}")
        try:
            requests.get(url, timeout=1, allow_redirects=False)
            return
        except requests.ConnectionError:
            time.sleep(0.2)
    raise AssertionError(f"{url} did not come up")


def csrf(resp) -> str:
    return re.search(r'name="csrf" content="([^"]+)"', resp.text).group(1)


def mail_link(folder: Path, to: str, word: str) -> str:
    for f in sorted(folder.glob("*.eml"), reverse=True):
        msg = email.message_from_bytes(f.read_bytes())
        if msg["To"] == to and word.lower() in msg["Subject"].lower():
            return re.search(r"https?://\S+", msg.get_payload(decode=True).decode()).group(0)
    raise AssertionError(f"no {word} mail to {to}")


def signed_up(s, base: str, mail: Path, address: str) -> None:
    page = s.get(f"{base}/signup")
    s.post(f"{base}/signup", data={"csrf": csrf(page), "email": address, "name": address[:3].title(), "password": PW})
    confirmed(s, mail, address)


def confirmed(s, mail: Path, address: str) -> None:
    """Opens the confirmation link (not signed in) and confirms with the password: signed in."""
    link = mail_link(mail, address, "confirm")
    page = s.get(link)
    r = s.post(link, data={"csrf": csrf(page), "action": "signin", "password": PW})
    assert r.url.endswith("/account"), r.url


def test_two_processes(tmp_path):
    import requests

    p_port, a_port = free_port(), free_port()
    provider, app = f"http://127.0.0.1:{p_port}", f"http://127.0.0.1:{a_port}"
    mail = tmp_path / "mail"
    penv = {
        **os.environ,
        "SAASBITS_ENV_FILE": "/nonexistent",
        "SAASBITS_SECRET_KEY": "smoke-test-secret-key",
        "SAASBITS_KEY_ENCRYPTION_KEY": "smoke-test-key-encryption-key",
        "SAASBITS_ALLOW_PRIVATE_BACKCHANNEL": "1",  # the example app listens on 127.0.0.1
        "DATABASE_URL": f"sqlite:///{tmp_path / 'saasbits.db'}",
        "SAASBITS_BASE_URL": provider,
        "SAASBITS_COOKIE_SECURE": "0",
        "SAASBITS_MAILER": "file",
        "SAASBITS_MAIL_DIR": str(mail),
        "SAASBITS_SUPER_ADMIN_EMAILS": "boss@example.com",
        "SAASBITS_MANIFESTS": str(ROOT / "tests" / "fixtures" / "manifests"),
    }
    cli = [str(BIN / "saasbits")]
    for args in (["db", "upgrade"], ["products", "load"]):
        subprocess.run(cli + args, env=penv, check=True, capture_output=True, timeout=60)
    out = subprocess.run(
        cli + ["clients", "add", "--name", "Acme Notes", "--product", "notes", "--first-party", "--json",
               "--redirect-uri", f"{app}/auth/callback", "--post-logout-uri", f"{app}/",
               "--backchannel-uri", f"{app}/auth/backchannel-logout"],
        env=penv, check=True, capture_output=True, text=True, timeout=60,
    ).stdout  # fmt: skip
    registered = json.loads(out)
    aenv = {
        **os.environ,
        "FLASK_SECRET_KEY": "smoke-example-secret",
        "FLASK_SAASBITS_ISSUER": provider,
        "FLASK_SAASBITS_CLIENT_ID": registered["client_id"],
        "FLASK_SAASBITS_CLIENT_SECRET": registered["client_secret"],
        "FLASK_SAASBITS_EXTERNAL_URL": app,
    }
    procs = [
        subprocess.Popen(cli + ["run", "--port", str(p_port), "--no-reload"], env=penv,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True),
        subprocess.Popen([sys.executable, "-m", "flask", "--app", "app:create_app", "run", "--port", str(a_port)],
                         env=aenv, cwd=ROOT / "examples" / "flask-app",
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True),
    ]  # fmt: skip
    try:
        wait_up(provider + "/healthz", procs[0])
        wait_up(app + "/", procs[1])
        assert requests.get(provider + "/.well-known/openid-configuration", timeout=10).json()["issuer"] == provider

        boss = requests.Session()
        signed_up(boss, provider, mail, "boss@example.com")
        subprocess.run(cli + ["make-super-admin", "boss@example.com"], env=penv, check=True, timeout=60)
        admin = csrf(boss.get(f"{provider}/admin?tab=plans"))
        for plan in (
            {"id": "free", "name": "Free", "for": "person", "tier": "free", "features": ["notes:notes.basic"]},
            {"id": "pro", "name": "Pro", "for": "person", "tier": "pro", "includes": "free",
             "features": ["notes:notes.share"]},
        ):  # fmt: skip
            boss.post(f"{provider}/admin/plans", data={"csrf": admin, "action": "save_json", "doc": json.dumps(plan)})

        ann = requests.Session()  # the member's browser
        page = ann.get(f"{provider}/signup")
        ann.post(
            f"{provider}/signup", data={"csrf": csrf(page), "email": "ann@example.com", "name": "Ann", "password": PW}
        )
        confirmed(ann, mail, "ann@example.com")
        ann.post(f"{provider}/logout", data={"csrf": csrf(ann.get(f"{provider}/account"))})

        r = ann.get(f"{app}/share")  # -> the app's /auth/login -> the provider's authorize -> its sign-in page
        assert r.url.startswith(f"{provider}/login?next="), r.url
        nxt = re.search(r'name="next" value="([^"]+)"', r.text).group(1).replace("&amp;", "&")
        r = ann.post(
            f"{provider}/login", data={"csrf": csrf(r), "email": "ann@example.com", "password": PW, "next": nxt}
        )
        assert r.url == f"{app}/share" and r.status_code == 403, (r.url, r.status_code)
        print("\n1. signed in through the example app; /share refused (free plan): 403")

        r = boss.post(f"{provider}/admin/assign", data={"csrf": admin, "email": "ann@example.com", "plan": "pro"})
        assert r.status_code == 200
        r = ann.get(f"{app}/refresh?next=/share")
        assert r.url == f"{app}/share" and r.status_code == 200 and "Your plan includes sharing" in r.text
        print("2. admin gave the pro plan; after refresh_entitlements() /share: 200")

        page = ann.get(f"{provider}/account")
        ann.post(f"{provider}/account/sessions", data={"csrf": csrf(page)})
        for _ in range(50):  # the back-channel notice is sent by the provider's delivery thread
            r = ann.get(f"{app}/share", allow_redirects=False)
            if r.status_code == 302:
                break
            time.sleep(0.2)
        assert r.status_code == 302 and r.headers["Location"].startswith("/auth/login"), r.status_code
        print("3. sign out everywhere at the provider -> back-channel logout -> the example app's session is gone")
    except BaseException:
        for p in procs:
            p.terminate()
        for p in procs:
            print(p.stdout.read() if p.stdout else "")
        raise
    finally:
        for p in procs:
            p.terminate()
            p.wait(10)
    logs = procs[0].stdout.read() if procs[0].stdout else ""
    assert "POST /auth/backchannel-logout" in (procs[1].stdout.read() if procs[1].stdout else ""), logs
