"""Mail the service sends: email checks, password resets, invitations and security notices.

A mailer is anything with send(to, subject, body). Shipped:
  console   prints each message (development)
  file      writes each message to SAASBITS_MAIL_DIR as a .eml file (development, demos)
  memory    keeps messages in a list (tests)
  smtp      sends through SAASBITS_SMTP_HOST (STARTTLS by default), on a background thread so a slow server never
            holds a page up
  ses       Amazon SES through its SMTP interface: smtp with the host email-smtp.<SAASBITS_SES_REGION>.amazonaws.com,
            port 587 and STARTTLS filled in; SAASBITS_SMTP_USER / _PASSWORD are the SES SMTP credentials (not the
            AWS access key). SAASBITS_MAIL_FROM must be an address of a domain verified in SES.
A deployment can also pass its own object as create_app({"SAASBITS_MAILER": obj}).
Messages are not stored in the database: they carry one-time links that must not outlive the mail itself.
"""

from __future__ import annotations

import logging
import re
import smtplib
import ssl
import sys
import threading
import time
from email.message import EmailMessage
from email.utils import formatdate, make_msgid, parseaddr
from pathlib import Path
from typing import Any, Protocol

log = logging.getLogger("saasbits.mail")


class Mailer(Protocol):
    def send(self, to: str, subject: str, body: str) -> None: ...


def _message(sender: str, to: str, subject: str, body: str) -> EmailMessage:
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = sender, to, subject
    # a Date and a Message-ID of the sender's own domain: mail without them is more often filed as spam
    msg["Date"] = formatdate(usegmt=True)
    domain = parseaddr(sender)[1].rpartition("@")[2] or None
    msg["Message-ID"] = make_msgid(domain=domain)
    msg.set_content(body)
    return msg


class ConsoleMailer:
    def __init__(self, sender: str, stream: Any = None) -> None:
        self.sender, self.stream = sender, stream

    def send(self, to: str, subject: str, body: str) -> None:
        out = self.stream or sys.stderr
        out.write(f"\n----- mail -----\n{_message(self.sender, to, subject, body)}----- end -----\n")
        out.flush()


class FileMailer:
    def __init__(self, sender: str, folder: str) -> None:
        self.sender, self.folder = sender, Path(folder)

    def send(self, to: str, subject: str, body: str) -> None:
        self.folder.mkdir(parents=True, exist_ok=True)
        name = f"{time.strftime('%Y%m%d-%H%M%S')}-{time.time_ns() % 1_000_000_000:09d}.eml"
        (self.folder / name).write_bytes(bytes(_message(self.sender, to, subject, body)))


class MemoryMailer:
    def __init__(self) -> None:
        self.sent: list[tuple[str, str, str]] = []

    def send(self, to: str, subject: str, body: str) -> None:
        self.sent.append((to, subject, body))


class SMTPMailer:
    def __init__(
        self,
        sender: str,
        host: str,
        port: int = 587,
        user: str = "",
        password: str = "",
        security: str = "starttls",
        background: bool = True,
    ) -> None:
        self.sender, self.host, self.port = sender, host, port
        self.user, self.password, self.security, self.background = user, password, security, background

    def send(self, to: str, subject: str, body: str) -> None:
        msg = _message(self.sender, to, subject, body)
        if self.background:
            threading.Thread(target=self._deliver, args=(msg,), daemon=True).start()
        else:
            self._deliver(msg)

    def _deliver(self, msg: EmailMessage) -> None:
        try:
            ctx = ssl.create_default_context()
            if self.security == "ssl":
                server: smtplib.SMTP = smtplib.SMTP_SSL(self.host, self.port, timeout=20, context=ctx)
            else:
                server = smtplib.SMTP(self.host, self.port, timeout=20)
            with server as s:
                if self.security == "starttls":
                    s.starttls(context=ctx)
                if self.user:
                    s.login(self.user, self.password)
                s.send_message(msg)
        except Exception:  # never raise into a page; the failure is logged without the message body
            log.exception("mail to %s could not be sent", msg["To"])


def ses_host(region: str) -> str:
    """Amazon SES's SMTP endpoint for a region, e.g. us-east-2 -> email-smtp.us-east-2.amazonaws.com."""
    region = (region or "").strip().lower()
    if not re.fullmatch(r"[a-z]{2}(-[a-z]+)+-\d", region):
        raise ValueError(f"SAASBITS_SES_REGION is not an AWS region: {region!r} (e.g. us-east-2)")
    return f"email-smtp.{region}.amazonaws.com"


def from_config(cfg: dict[str, Any]) -> Mailer:
    kind = cfg.get("SAASBITS_MAILER")
    if not isinstance(kind, str):
        return kind  # an object given by the deployment
    sender = cfg["SAASBITS_MAIL_FROM"]
    if kind == "ses":
        if not (cfg.get("SAASBITS_SMTP_USER") and cfg.get("SAASBITS_SMTP_PASSWORD")):
            raise ValueError(
                "SAASBITS_MAILER=ses needs SAASBITS_SMTP_USER and SAASBITS_SMTP_PASSWORD (SES SMTP credentials)"
            )
        return SMTPMailer(
            sender,
            ses_host(cfg.get("SAASBITS_SES_REGION") or ""),
            int(cfg.get("SAASBITS_SMTP_PORT") or 587),
            cfg["SAASBITS_SMTP_USER"],
            cfg["SAASBITS_SMTP_PASSWORD"],
            "starttls",
        )
    if kind == "smtp":
        return SMTPMailer(
            sender,
            cfg["SAASBITS_SMTP_HOST"],
            int(cfg["SAASBITS_SMTP_PORT"]),
            cfg["SAASBITS_SMTP_USER"],
            cfg["SAASBITS_SMTP_PASSWORD"],
            cfg["SAASBITS_SMTP_SECURITY"],
        )
    if kind == "file":
        return FileMailer(sender, cfg["SAASBITS_MAIL_DIR"])
    if kind == "memory":
        return MemoryMailer()
    if kind == "console":
        return ConsoleMailer(sender)
    raise ValueError(f"unknown SAASBITS_MAILER: {kind}")
