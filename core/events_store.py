"""
core/events_store.py — события аккаунта и события безопасности
организации (шаг 2, блок 1; claude/mimir_account_protection_v1.md §3.4).

СОБЫТИЯ АККАУНТА (account_events) видит только сам человек:
- new_device — вход с нового устройства (название устройства);
- sessions_closed — кто-то по праву роли закрыл все его сеансы (автор).

СОБЫТИЯ БЕЗОПАСНОСТИ (security_events) видят офицеры организации:
- new_device — человек из организации вошёл с нового устройства;
- sessions_closed — офицер или владелец закрыл все сеансы человека;
- work_devices_policy_on / _off — политика «только рабочие устройства»
  включена или выключена (автор).
org_id — снимок: организация, в которой человек состоял в момент
события. У личного аккаунта организации нет — событий безопасности о нём
не бывает.

Мимир сообщает, решений по событиям не принимает: вход с нового
устройства не блокируется (модель угроз §4.4).

ДАТЫ — с точностью до дня (utc_today(), миграция 011): по событиям нельзя
восстановить распорядок человека. Порядок внутри дня — по seq.

ХРАНЕНИЕ — принцип 7 дней: события живут, пока жив аккаунт; при стирании
аккаунта (core/offboarding.py) события аккаунта и события безопасности О
НЁМ удаляются. Записи, где он — автор действия над другим, остаются: они о
другом человеке. Изменять события нельзя (триггер в миграции 011).
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from datetime import date

from core import db

NEW_DEVICE = "new_device"
SESSIONS_CLOSED = "sessions_closed"
WORK_DEVICES_POLICY_ON = "work_devices_policy_on"
WORK_DEVICES_POLICY_OFF = "work_devices_policy_off"

MAX_LIST = 500


@dataclass
class AccountEvent:
    event_id: str
    kind: str
    occurred_on: date
    device_name: str | None
    actor_id: str | None


@dataclass
class SecurityEvent:
    event_id: str
    kind: str
    occurred_on: date
    user_id: str | None
    device_name: str | None
    actor_id: str | None


class EventsStore:
    def add_account_event(
        self, user_id: str, kind: str, device_name: str | None = None,
        actor_id: str | None = None,
    ) -> None:
        with db.transaction() as conn:
            conn.execute(
                "INSERT INTO account_events (event_id, user_id, kind, device_name, actor_id) "
                "VALUES (%s, %s, %s, %s, %s)",
                (secrets.token_hex(8), user_id, kind, device_name, actor_id),
            )

    def list_account_events(self, user_id: str, limit: int = 100) -> list[AccountEvent]:
        """Свежие первыми."""
        with db.transaction() as conn:
            rows = conn.execute(
                "SELECT event_id, kind, occurred_on, device_name, actor_id FROM account_events "
                "WHERE user_id = %s ORDER BY seq DESC LIMIT %s",
                (user_id, min(limit, MAX_LIST)),
            ).fetchall()
        return [AccountEvent(**r) for r in rows]

    def add_security_event(
        self, org_id: str, kind: str, user_id: str | None = None,
        device_name: str | None = None, actor_id: str | None = None,
    ) -> None:
        with db.transaction() as conn:
            conn.execute(
                "INSERT INTO security_events (event_id, org_id, kind, user_id, device_name, "
                "actor_id) VALUES (%s, %s, %s, %s, %s, %s)",
                (secrets.token_hex(8), org_id, kind, user_id, device_name, actor_id),
            )

    def list_security_events(self, org_id: str, limit: int = 100) -> list[SecurityEvent]:
        """Свежие первыми."""
        with db.transaction() as conn:
            rows = conn.execute(
                "SELECT event_id, kind, occurred_on, user_id, device_name, actor_id "
                "FROM security_events WHERE org_id = %s ORDER BY seq DESC LIMIT %s",
                (org_id, min(limit, MAX_LIST)),
            ).fetchall()
        return [SecurityEvent(**r) for r in rows]

    def erase_user(self, user_id: str) -> None:
        """Стирание аккаунта: события аккаунта и события безопасности о
        человеке удаляются."""
        with db.transaction() as conn:
            conn.execute("DELETE FROM account_events WHERE user_id = %s", (user_id,))
            conn.execute("DELETE FROM security_events WHERE user_id = %s", (user_id,))
