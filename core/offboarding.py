"""
core/offboarding.py — исключение из организации, выход, отмена и стирание
(аудит, Б19; миграция 008).

Решения (2026-12-11):
- исключают security_officer, владелец и заместитель (кого именно —
  OrgStore._require_may_remove); сотрудник может выйти сам; владелец не
  уходит и не исключается;
- доступ закрывается сразу и одной транзакцией: членство -> removed,
  офицер теряет роль, заместитель — назначение, изоляция снимается,
  вход закрыт, все сессии завершены;
- через ERASE_AFTER (7 дней) стираются данные аккаунта и вся его
  переписка — у всех участников. Этих 7 дней организации достаточно,
  чтобы собрать и проанализировать нужное;
- до стирания исключение можно отменить: человек возвращается рядовым
  сотрудником со всей перепиской;
- журналы не трогаются: moderation_decisions, isolation_decisions,
  role_changes, dlp_event_records остаются как есть, со ссылкой на
  user_id, но имя, email и пароль аккаунта стёрты;
- устройства входа, события аккаунта и события безопасности о человеке
  стираются вместе с аккаунтом (шаг 2, блок 1, решение Р-1.8 — принцип
  7 дней).

Модуль собирает вместе сторы разных слоёв (организации, изоляция, вход,
сообщения, модерация, контакты, доступ, события) — поэтому он отдельный, а не
часть одного из них. Транспорт (api/routes/messages.py) его не знает.
"""

from __future__ import annotations

import logging

from core import db
from core.access_store import AccessStore
from core.auth_store import AuthStore
from core.contacts_store import ContactsStore
from core.events_store import EventsStore
from core.isolation_store import IsolationStore
from core.messages_store import MessagesStore
from core.moderation_store import ModerationStore
from core.org_store import Membership, OrgStore, Removal

logger = logging.getLogger("mimir.offboarding")

ERASE_AFTER_SECONDS = 7 * 24 * 60 * 60


class Offboarding:
    def __init__(
        self,
        org_store: OrgStore,
        auth_store: AuthStore,
        isolation_store: IsolationStore,
        messages_store: MessagesStore,
        moderation_store: ModerationStore,
        contacts_store: ContactsStore,
        access_store: AccessStore,
        events_store: EventsStore,
    ):
        self.org = org_store
        self.auth = auth_store
        self.isolation = isolation_store
        self.messages = messages_store
        self.moderation = moderation_store
        self.contacts = contacts_store
        self.access = access_store
        self.events = events_store

    def remove(self, org_id: str, user_id: str, actor_user_id: str) -> Removal:
        """Исключить (actor != user) или выйти самому (actor == user).
        Всё — одна транзакция: либо доступ закрыт полностью, либо ничего
        не изменилось."""
        with db.transaction():
            removal = self.org.remove_member(org_id, user_id, actor_user_id, ERASE_AFTER_SECONDS)
            if self.isolation.is_isolated(user_id):
                self.isolation.lift(user_id, actor_user_id)
            self.auth.disable_login(user_id)
        return removal

    def restore(self, org_id: str, user_id: str, actor_user_id: str) -> Membership:
        with db.transaction():
            membership = self.org.restore_member(org_id, user_id, actor_user_id)
            self.auth.enable_login(user_id)
        return membership

    def erase_due(self) -> int:
        """Фоновая задача (api/server.py): стирает аккаунты, чей срок
        вышел. Каждый — своей транзакцией: сбой на одном не мешает
        остальным. Возвращает число стёртых аккаунтов."""
        erased = 0
        for removal in self.org.due_removals():
            try:
                self._erase(removal)
                erased += 1
            except Exception:
                logger.exception("Стирание не удалось: removal=%s", removal.removal_id)
        return erased

    def _erase(self, removal: Removal) -> None:
        user_id = removal.user_id
        with db.transaction():
            message_ids = self.messages.correspondence_ids(user_id)
            self.moderation.close_for_messages(message_ids)
            n_messages = self.messages.erase(message_ids)
            self.contacts.erase_user(user_id)
            self.access.revoke_all_for_user(user_id, removal.removed_by)
            self.events.erase_user(user_id)
            self.org.finish_removal(removal.removal_id)
            self.auth.erase_account(user_id)
        logger.info(
            "Аккаунт стёрт: user=%s org=%s, сообщений стёрто: %d",
            user_id, removal.org_id, n_messages,
        )
