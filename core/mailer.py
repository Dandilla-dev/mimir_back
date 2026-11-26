"""
core/mailer.py — отправка писем (сейчас только код подтверждения email,
mimir_external_counterparty_v1.md §5).

Два способа, выбираются MAIL_BACKEND в .env:
- log  (по умолчанию) — письмо не отправляется, код пишется в лог
  сервера. Для разработки: подтвердить любой тестовый аккаунт, даже с
  выдуманным адресом, можно, просто посмотрев в лог. На боевом сервере
  так оставлять НЕЛЬЗЯ — коды окажутся в логах; при запуске сервер
  предупреждает (api/server.py).
- smtp — настоящая отправка через SMTP-сервер почтового провайдера
  (SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, SMTP_FROM,
  SMTP_STARTTLS). Провайдер выбирается при деплое.

Автотесты подменяют отправителя своим (tests/conftest.py, FakeMailer) —
через api/deps.get_mailer().
"""

from __future__ import annotations

import logging
import smtplib
from email.message import EmailMessage
from typing import Protocol

from core.config import MailConfig

logger = logging.getLogger("mimir.mailer")

SUBJECT = "Код подтверждения Mimir"
BODY = (
    "Ваш код подтверждения: {code}\n\n"
    "Код действует 15 минут. Если вы не регистрировались в Mimir — "
    "просто проигнорируйте это письмо.\n"
)


class Mailer(Protocol):
    def send_verification_code(self, email: str, code: str) -> None: ...


class LogMailer:
    """Режим разработки: код — в лог, письмо не отправляется."""

    def send_verification_code(self, email: str, code: str) -> None:
        logger.warning("[MAIL_BACKEND=log] Код подтверждения для %s: %s", email, code)


class SmtpMailer:
    def __init__(self, config: MailConfig):
        if not config.smtp_host or not config.smtp_from:
            raise ValueError("MAIL_BACKEND=smtp: нужны SMTP_HOST и SMTP_FROM")
        self._c = config

    def send_verification_code(self, email: str, code: str) -> None:
        msg = EmailMessage()
        msg["Subject"] = SUBJECT
        msg["From"] = self._c.smtp_from
        msg["To"] = email
        msg.set_content(BODY.format(code=code))
        with smtplib.SMTP(self._c.smtp_host, self._c.smtp_port, timeout=10) as smtp:
            if self._c.smtp_starttls:
                smtp.starttls()
            if self._c.smtp_user:
                smtp.login(self._c.smtp_user, self._c.smtp_password or "")
            smtp.send_message(msg)
        logger.info("Код подтверждения отправлен на %s", email)


def make_mailer(config: MailConfig) -> Mailer:
    if config.backend == "smtp":
        return SmtpMailer(config)
    if config.backend != "log":
        raise ValueError(f"Неизвестный MAIL_BACKEND: {config.backend!r} (ожидается log или smtp)")
    return LogMailer()
