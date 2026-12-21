"""The mailers."""

import io
import re

import pytest

from saasbits import mail


def cfg(**kw):
    base = {
        "SAASBITS_MAILER": "console",
        "SAASBITS_MAIL_FROM": "no-reply@example.com",
        "SAASBITS_MAIL_DIR": "mail",
        "SAASBITS_SMTP_HOST": "smtp.example.com",
        "SAASBITS_SMTP_PORT": 587,
        "SAASBITS_SMTP_USER": "u",
        "SAASBITS_SMTP_PASSWORD": "p",
        "SAASBITS_SMTP_SECURITY": "starttls",
    }
    return {**base, **kw}


def test_console_and_memory():
    out = io.StringIO()
    mail.ConsoleMailer("no-reply@example.com", out).send("a@example.com", "Hello", "Body text")
    assert "Subject: Hello" in out.getvalue() and "Body text" in out.getvalue()
    m = mail.MemoryMailer()
    m.send("a@example.com", "S", "B")
    assert m.sent == [("a@example.com", "S", "B")]


def test_file_mailer(tmp_path):
    m = mail.from_config(cfg(SAASBITS_MAILER="file", SAASBITS_MAIL_DIR=str(tmp_path / "out")))
    m.send("a@example.com", "One", "Body")
    m.send("b@example.com", "Two", "Body")
    files = sorted((tmp_path / "out").glob("*.eml"))
    assert len(files) == 2 and b"To: a@example.com" in b"".join(f.read_bytes() for f in files)


def test_smtp_mailer_sends_with_starttls(monkeypatch):
    calls = []

    class FakeSMTP:
        def __init__(self, host, port, timeout):
            calls.append(("connect", host, port))

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def starttls(self, context):
            calls.append(("starttls",))

        def login(self, user, password):
            calls.append(("login", user))

        def send_message(self, msg):
            calls.append(("send", msg["To"], msg["Subject"]))

    monkeypatch.setattr(mail.smtplib, "SMTP", FakeSMTP)
    m = mail.from_config(cfg(SAASBITS_MAILER="smtp"))
    assert isinstance(m, mail.SMTPMailer)
    m.background = False
    m.send("a@example.com", "Hi", "Body")
    assert calls == [
        ("connect", "smtp.example.com", 587),
        ("starttls",),
        ("login", "u"),
        ("send", "a@example.com", "Hi"),
    ]


def test_smtp_failure_is_logged_not_raised(monkeypatch, caplog):
    def boom(*a, **kw):
        raise OSError("no route")

    monkeypatch.setattr(mail.smtplib, "SMTP", boom)
    m = mail.SMTPMailer("no-reply@example.com", "smtp.example.com", background=False)
    m.send("a@example.com", "Hi", "secret link")
    assert "could not be sent" in caplog.text and "secret link" not in caplog.text


def test_from_config():
    assert isinstance(mail.from_config(cfg()), mail.ConsoleMailer)
    assert isinstance(mail.from_config(cfg(SAASBITS_MAILER="memory")), mail.MemoryMailer)
    own = mail.MemoryMailer()
    assert mail.from_config(cfg(SAASBITS_MAILER=own)) is own
    with pytest.raises(ValueError):
        mail.from_config(cfg(SAASBITS_MAILER="pigeon"))


def test_messages_carry_a_date_and_a_message_id_of_the_senders_domain():
    out = io.StringIO()
    mail.ConsoleMailer("Acme Town <no-reply@acme.example>", out).send("a@example.com", "Hello", "Body")
    text = out.getvalue()
    assert "\nDate: " in text
    assert re.search(r"Message-ID: <[^>]+@acme\.example>", text)


def test_ses_mailer_is_smtp_to_the_regions_endpoint(monkeypatch):
    calls = []

    class FakeSMTP:
        def __init__(self, host, port, timeout):
            calls.append(("connect", host, port))

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def starttls(self, context):
            calls.append(("starttls",))

        def login(self, user, password):
            calls.append(("login", user))

        def send_message(self, msg):
            calls.append(("send", msg["To"], msg["From"]))

    monkeypatch.setattr(mail.smtplib, "SMTP", FakeSMTP)
    m = mail.from_config(
        cfg(
            SAASBITS_MAILER="ses",
            SAASBITS_SES_REGION="us-east-2",
            SAASBITS_SMTP_USER="AKIAEXAMPLE",
            SAASBITS_SMTP_SECURITY="none",  # ignored: SES always gets STARTTLS
            SAASBITS_MAIL_FROM="Acme Notes <no-reply@acme.example>",
        )
    )
    assert isinstance(m, mail.SMTPMailer) and m.host == "email-smtp.us-east-2.amazonaws.com" and m.port == 587
    m.background = False
    m.send("a@example.com", "Hi", "Body")
    assert calls == [
        ("connect", "email-smtp.us-east-2.amazonaws.com", 587),
        ("starttls",),
        ("login", "AKIAEXAMPLE"),
        ("send", "a@example.com", "Acme Notes <no-reply@acme.example>"),
    ]


def test_ses_mailer_refuses_missing_settings():
    with pytest.raises(ValueError, match="SES_REGION"):
        mail.from_config(cfg(SAASBITS_MAILER="ses", SAASBITS_SES_REGION=""))
    with pytest.raises(ValueError, match="SES_REGION"):
        mail.from_config(cfg(SAASBITS_MAILER="ses", SAASBITS_SES_REGION="email-smtp.example.com"))
    with pytest.raises(ValueError, match="SMTP_USER"):
        mail.from_config(cfg(SAASBITS_MAILER="ses", SAASBITS_SES_REGION="us-east-2", SAASBITS_SMTP_PASSWORD=""))
