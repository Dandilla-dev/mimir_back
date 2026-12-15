"""
core/mailer.py — отправка писем: код подтверждения email
(mimir_external_counterparty_v1.md §5), уведомления о входе с нового
устройства, об использованном резервном коде, о сбросе второго фактора и
об исчерпанных попытках входа (claude/mimir_account_protection_v1.md §3.4).

Два способа, выбираются MAIL_BACKEND в .env:
- log  (по умолчанию) — письмо не отправляется, код пишется в лог
  сервера. Для разработки: подтвердить любой тестовый аккаунт, даже с
  выдуманным адресом, можно, просто посмотрев в лог. На боевом сервере
  так оставлять НЕЛЬЗЯ — коды окажутся в логах; при запуске сервер
  предупреждает (api/server.py). Уведомление о новом устройстве в этом
  режиме тоже пишется в лог.
- smtp — настоящая отправка через SMTP-сервер почтового провайдера
  (SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, SMTP_FROM,
  SMTP_STARTTLS). Провайдер выбирается при деплое.

Автотесты подменяют отправителя своим (tests/conftest.py, FakeMailer) —
через api/deps.get_mailer().
"""

from __future__ import annotations

import logging
import smtplib
from datetime import date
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


NEW_DEVICE_SUBJECT = "Вход в Mimir с нового устройства"
NEW_DEVICE_BODY = (
    "В ваш аккаунт Mimir вошли с нового устройства: {device}, {day}.\n\n"
    "Если это были вы — ничего делать не нужно.\n"
    "Если нет — откройте список сеансов, закройте незнакомый и смените пароль.\n"
)


BACKUP_CODE_SUBJECT = "Mimir: использован резервный код"
BACKUP_CODE_BODY = (
    "В ваш аккаунт Mimir вошли или изменили его защиту резервным кодом, {day}.\n"
    "Осталось резервных кодов: {left}.\n\n"
    "Если это были вы — выпустите новые резервные коды, когда их станет мало.\n"
    "Если нет — смените пароль и обратитесь к офицеру безопасности.\n"
)

TWO_FACTOR_RESET_SUBJECT = "Mimir: второй фактор сброшен"
TWO_FACTOR_RESET_BODY = (
    "Второй фактор вашего аккаунта Mimir сброшен офицером безопасности или "
    "владельцем организации, {day}. Все сеансы закрыты.\n\n"
    "При следующем входе настройте второй фактор заново.\n"
    "Если вы об этом не просили — сообщите владельцу организации.\n"
)

ATTEMPTS_EXHAUSTED_SUBJECT = "Mimir: попытки входа исчерпаны"
ATTEMPTS_EXHAUSTED_BODY = (
    "В ваш аккаунт Mimir слишком много раз ввели неверный пароль или код. "
    "Вход временно закрыт.\n\n"
    "При следующем входе нужно будет сменить пароль: возможно, его знает "
    "кто-то посторонний.\n"
)


class Mailer(Protocol):
    def send_verification_code(self, email: str, code: str) -> None: ...

    def send_new_device(self, email: str, device_name: str, day: date) -> None: ...

    def send_backup_code_used(self, email: str, day: date, codes_left: int) -> None: ...

    def send_two_factor_reset(self, email: str, day: date) -> None: ...

    def send_attempts_exhausted(self, email: str) -> None: ...


class LogMailer:
    """Режим разработки: код — в лог, письмо не отправляется."""

    def send_verification_code(self, email: str, code: str) -> None:
        logger.warning("[MAIL_BACKEND=log] Код подтверждения для %s: %s", email, code)

    def send_new_device(self, email: str, device_name: str, day: date) -> None:
        logger.warning(
            "[MAIL_BACKEND=log] Письмо о новом устройстве для %s: %s, %s",
            email, device_name, day.isoformat(),
        )

    def send_backup_code_used(self, email: str, day: date, codes_left: int) -> None:
        logger.warning(
            "[MAIL_BACKEND=log] Письмо об использованном резервном коде для %s: %s, осталось %d",
            email, day.isoformat(), codes_left,
        )

    def send_two_factor_reset(self, email: str, day: date) -> None:
        logger.warning(
            "[MAIL_BACKEND=log] Письмо о сбросе второго фактора для %s: %s", email, day.isoformat(),
        )

    def send_attempts_exhausted(self, email: str) -> None:
        logger.warning("[MAIL_BACKEND=log] Письмо об исчерпанных попытках входа для %s", email)


class SmtpMailer:
    def __init__(self, config: MailConfig):
        if not config.smtp_host or not config.smtp_from:
            raise ValueError("MAIL_BACKEND=smtp: нужны SMTP_HOST и SMTP_FROM")
        self._c = config

    def send_verification_code(self, email: str, code: str) -> None:
        self._send(email, SUBJECT, BODY.format(code=code))
        logger.info("Код подтверждения отправлен на %s", email)

    def send_new_device(self, email: str, device_name: str, day: date) -> None:
        self._send(
            email, NEW_DEVICE_SUBJECT,
            NEW_DEVICE_BODY.format(device=device_name, day=day.strftime("%d.%m.%Y")),
        )
        logger.info("Письмо о новом устройстве отправлено на %s", email)

    def send_backup_code_used(self, email: str, day: date, codes_left: int) -> None:
        self._send(
            email, BACKUP_CODE_SUBJECT,
            BACKUP_CODE_BODY.format(day=day.strftime("%d.%m.%Y"), left=codes_left),
        )
        logger.info("Письмо об использованном резервном коде отправлено на %s", email)

    def send_two_factor_reset(self, email: str, day: date) -> None:
        self._send(
            email, TWO_FACTOR_RESET_SUBJECT,
            TWO_FACTOR_RESET_BODY.format(day=day.strftime("%d.%m.%Y")),
        )
        logger.info("Письмо о сбросе второго фактора отправлено на %s", email)

    def send_attempts_exhausted(self, email: str) -> None:
        self._send(email, ATTEMPTS_EXHAUSTED_SUBJECT, ATTEMPTS_EXHAUSTED_BODY)
        logger.info("Письмо об исчерпанных попытках входа отправлено на %s", email)

    def _send(self, email: str, subject: str, body: str) -> None:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = self._c.smtp_from
        msg["To"] = email
        msg.set_content(body)
        with smtplib.SMTP(self._c.smtp_host, self._c.smtp_port, timeout=10) as smtp:
            if self._c.smtp_starttls:
                smtp.starttls()
            if self._c.smtp_user:
                smtp.login(self._c.smtp_user, self._c.smtp_password or "")
            smtp.send_message(msg)


def make_mailer(config: MailConfig) -> Mailer:
    if config.backend == "smtp":
        return SmtpMailer(config)
    if config.backend != "log":
        raise ValueError(f"Неизвестный MAIL_BACKEND: {config.backend!r} (ожидается log или smtp)")
    return LogMailer()
