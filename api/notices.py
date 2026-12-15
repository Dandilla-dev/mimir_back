"""
api/notices.py — события и письма о защите аккаунта, общие для маршрутов
входа и второго фактора (claude/mimir_account_protection_v1.md §3.4–§3.5).

События пишутся в транзакции действия: либо и действие, и событие, либо
ничего. Письма — после транзакции и только на подтверждённый адрес (на
неподтверждённый нельзя: он мог быть чужим); сбой отправки действие не
отменяет — событие аккаунта уже есть.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone

from api.deps import events_store, org_store, two_factor_store
from core.auth_store import AuthError, User
from core.events_store import BACKUP_CODE_USED
from core.mailer import Mailer

logger = logging.getLogger("mimir.api")


def _utc_today():
    """День по всемирному времени — как даты в базе (utc_today())."""
    return datetime.now(timezone.utc).date()


def record_backup_code_used(user_id: str) -> None:
    """Событие аккаунта и, у рабочего аккаунта, событие безопасности его
    организации (Р-Б2.6). Вызывать в транзакции, где код израсходован."""
    events_store.add_account_event(user_id, BACKUP_CODE_USED)
    membership = org_store.get_active_membership(user_id)
    if membership is not None:
        events_store.add_security_event(membership.org_id, BACKUP_CODE_USED, user_id=user_id)


def mail_backup_code_used(user: User, mailer: Mailer) -> None:
    if not user.email_verified:
        return
    left = two_factor_store.status(user.user_id).backup_codes_left
    try:
        mailer.send_backup_code_used(user.email, _utc_today(), left)
    except Exception:
        logger.exception("Не удалось отправить письмо о резервном коде на %s", user.email)


def mail_two_factor_reset(user: User, mailer: Mailer) -> None:
    if not user.email_verified:
        return
    try:
        mailer.send_two_factor_reset(user.email, _utc_today())
    except Exception:
        logger.exception("Не удалось отправить письмо о сбросе второго фактора на %s", user.email)


def mail_if_exhausted(exc: AuthError, mailer: Mailer) -> None:
    """Неудача исчерпала лимит попыток (AuthError.exhausted_user): письмо
    «при следующем входе смените пароль» (Р-Б2.3). Событие аккаунта уже
    записано вместе с отметкой (core/auth_store.py)."""
    user = exc.exhausted_user
    if user is None or not user.email_verified:
        return
    try:
        mailer.send_attempts_exhausted(user.email)
    except Exception:
        logger.exception("Не удалось отправить письмо об исчерпанных попытках на %s", user.email)
