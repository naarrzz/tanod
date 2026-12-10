"""Sign-in helpers: login lockout and password-reset email.

Lockout: 5 wrong passwords for one username, or 20 from one address, within
15 minutes locks further tries for 15 minutes. This slows down password
guessing on the dashboard itself (the same attack TANOD blocks on the cameras).

Email (Forgot password) is sent over SMTP when these are set in .env:
  TANOD_SMTP_HOST      e.g. smtp.gmail.com
  TANOD_SMTP_PORT      default 587 (STARTTLS)
  TANOD_SMTP_USER      the sending account
  TANOD_SMTP_PASSWORD  for Gmail, an app password (not the normal password)
  TANOD_MAIL_FROM      default TANOD_SMTP_USER
  TANOD_PUBLIC_URL     the address people open, e.g. https://tanod.example.com
                       (links are never built from the request's Host header)
Without TANOD_SMTP_HOST the reset link is printed in the dashboard's terminal
instead, which is enough for the local demo.
"""
from __future__ import annotations

import logging
import os
import smtplib
import ssl
import threading
import time
from email.message import EmailMessage

log = logging.getLogger("tanod.auth")

WINDOW_S = 15 * 60
MAX_PER_USER = 5
MAX_PER_ADDRESS = 20


class Limiter:
    """Counts failed tries per key in memory (a restart clears it)."""

    def __init__(self, window: float = WINDOW_S):
        self.window = window
        self._fails: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def _recent(self, key: str, now: float) -> list[float]:
        hits = [t for t in self._fails.get(key, []) if now - t < self.window]
        self._fails[key] = hits
        return hits

    def blocked(self, user: str, addr: str) -> bool:
        now = time.time()
        with self._lock:
            return (len(self._recent("u:" + user.lower(), now)) >= MAX_PER_USER
                    or len(self._recent("a:" + addr, now)) >= MAX_PER_ADDRESS)

    def fail(self, user: str, addr: str) -> None:
        now = time.time()
        with self._lock:
            for key in ("u:" + user.lower(), "a:" + addr):
                self._recent(key, now).append(now)

    def success(self, user: str) -> None:
        with self._lock:
            self._fails.pop("u:" + user.lower(), None)

    def over(self, key: str, limit: int) -> bool:
        """Count one use of `key` (e.g. Forgot password from one address); True when over the limit."""
        now = time.time()
        with self._lock:
            hits = self._recent(key, now)
            hits.append(now)
            return len(hits) > limit


def mail_configured() -> bool:
    return bool(os.environ.get("TANOD_SMTP_HOST"))


def public_url() -> str | None:
    url = os.environ.get("TANOD_PUBLIC_URL", "").rstrip("/")
    return url or None


def send_reset(to: str, username: str, link: str) -> bool:
    """Email the reset link. Returns False (and logs why) when it could not be sent."""
    msg = EmailMessage()
    msg["Subject"] = "TANOD: reset your password"
    msg["From"] = os.environ.get("TANOD_MAIL_FROM") or os.environ.get("TANOD_SMTP_USER", "tanod@localhost")
    msg["To"] = to
    msg.set_content(
        f"Hi {username},\n\nSomeone asked to reset the password of your TANOD dashboard account.\n"
        f"Open this link within 30 minutes to pick a new password (it works once):\n\n{link}\n\n"
        "If this was not you, ignore this email. Your password stays the same.\n")
    try:
        port = int(os.environ.get("TANOD_SMTP_PORT", "587"))
        with smtplib.SMTP(os.environ["TANOD_SMTP_HOST"], port, timeout=15) as s:
            s.starttls(context=ssl.create_default_context())
            if os.environ.get("TANOD_SMTP_USER"):
                s.login(os.environ["TANOD_SMTP_USER"], os.environ.get("TANOD_SMTP_PASSWORD", ""))
            s.send_message(msg)
        return True
    except (OSError, smtplib.SMTPException) as e:
        log.warning("Reset email to %s not sent: %s", username, e)
        return False
