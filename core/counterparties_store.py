"""
core/counterparties_store.py — доверенные контрагенты организации
(mimir_external_counterparty_v1.md §3, миграция 006).

Зачем. Правило «маркер конфиденциальности внешнему получателю» (THREAT)
без этой базы срабатывало бы на каждом договоре, счёте, ТЗ или NDA,
которые любая компания каждый день шлёт клиентам, поставщикам и
подрядчикам, — офицер утонул бы в удержаниях. Доверенному получателю то
же самое даёт только ANOMALY (core/dlp_heuristics.py).

Порядок. При заключении договора security_officer опрашивает контрагента,
тот называет лиц, с которыми будет переписка, — офицер вносит их.
Доверие выдаётся ЛИЦАМ (точным адресам), а не доменам: новый сотрудник
контрагента остаётся внешним, пока его не внесут. Отсюда же: можно
доверить ivanov@gmail.com, но нельзя доверить «весь gmail».

Правила:
- вносит и отзывает только security_officer (права — api/routes/org_dlp.py);
- список видит только он — рядовой сотрудник не должен знать, куда
  слать незаметнее;
- срока нет: доверие действует, пока офицер не отзовёт весь контрагент
  или одно лицо; отзыв контрагента отзывает и всех его лиц;
- удаление мягкое ([РЕШЕНИЕ 11]): revoked_at/revoked_by, история остаётся;
- один адрес — не больше одного действующего доверия в организации;
- адрес доверен, только если аккаунт с этим адресом ПОДТВЕРДИЛ email
  (аудит Б15): иначе сообщник инсайдера мог бы первым зарегистрировать
  адрес доверенного лица — см. is_trusted().

Граница слоя — как у остальных сторов: только хранит и отвечает на
вопрос «доверен ли адрес», прав не проверяет и правил DLP не знает.
"""

from __future__ import annotations

import logging
import secrets
import time
from dataclasses import dataclass, field

from core import db

logger = logging.getLogger("mimir.counterparties")


class CounterpartiesError(Exception):
    """Не найдено, дубликат адреса, пустое название и т.п."""


@dataclass
class TrustedContact:
    """Доверенное лицо контрагента."""

    contact_id: str
    counterparty_id: str
    email: str
    name: str
    added_by: str
    added_at: float = field(default_factory=time.time)

    def to_public_dict(self) -> dict:
        return {
            "contact_id": self.contact_id,
            "counterparty_id": self.counterparty_id,
            "email": self.email,
            "name": self.name,
            "added_by": self.added_by,
            "added_at": self.added_at,
        }


@dataclass
class Counterparty:
    """Карточка контрагента вместе с действующими доверенными лицами."""

    counterparty_id: str
    org_id: str
    name: str
    added_by: str
    added_at: float = field(default_factory=time.time)
    contacts: list[TrustedContact] = field(default_factory=list)

    def to_public_dict(self) -> dict:
        return {
            "counterparty_id": self.counterparty_id,
            "org_id": self.org_id,
            "name": self.name,
            "added_by": self.added_by,
            "added_at": self.added_at,
            "contacts": [c.to_public_dict() for c in self.contacts],
        }


def normalize_email(email: str) -> str:
    """Так же, как users.email (core/auth_store.register): без пробелов,
    в нижнем регистре — иначе Ivanov@Supplier.ru и ivanov@supplier.ru
    считались бы разными людьми."""
    email = email.strip().lower()
    local, _, domain = email.partition("@")
    if not local or not domain:
        raise CounterpartiesError(f"Некорректный адрес: {email!r}")
    return email


def _contact_from_row(row: dict) -> TrustedContact:
    return TrustedContact(
        contact_id=row["contact_id"],
        counterparty_id=row["counterparty_id"],
        email=row["email"],
        name=row["name"],
        added_by=row["added_by"],
        added_at=db.from_db_time(row["added_at"]),
    )


class CounterpartiesStore:
    """Доверенные контрагенты и их лица, по организациям — PostgreSQL."""

    def add_counterparty(
        self, org_id: str, name: str, added_by: str,
        contacts: list[tuple[str, str]] | None = None,
    ) -> Counterparty:
        """Новая карточка; contacts — сразу внести лиц, пары (email, имя).
        Всё одной транзакцией: дубликат любого адреса — не внесено ничего."""
        name = name.strip()
        if not name:
            raise CounterpartiesError("Название контрагента не может быть пустым")
        counterparty = Counterparty(
            counterparty_id=secrets.token_hex(8), org_id=org_id, name=name, added_by=added_by,
        )
        with db.transaction() as conn:
            conn.execute(
                "INSERT INTO trusted_counterparties (counterparty_id, org_id, name, added_by, added_at) "
                "VALUES (%s, %s, %s, %s, %s)",
                (counterparty.counterparty_id, org_id, name, added_by,
                 db.to_db_time(counterparty.added_at)),
            )
            for email, contact_name in contacts or []:
                counterparty.contacts.append(
                    self._insert_contact(org_id, counterparty.counterparty_id, email, contact_name, added_by)
                )
        logger.info(
            "Доверенный контрагент внесён (org=%s): %s, лиц: %d",
            org_id, name, len(counterparty.contacts),
        )
        return counterparty

    def add_contact(
        self, org_id: str, counterparty_id: str, email: str, name: str, added_by: str,
    ) -> TrustedContact:
        """Ещё одно доверенное лицо действующего контрагента."""
        with db.transaction() as conn:
            exists = conn.execute(
                "SELECT 1 FROM trusted_counterparties WHERE counterparty_id = %s "
                "AND org_id = %s AND revoked_at IS NULL",
                (counterparty_id, org_id),
            ).fetchone()
            if exists is None:
                raise CounterpartiesError("Контрагент не найден")
            contact = self._insert_contact(org_id, counterparty_id, email, name, added_by)
        logger.info("Доверенное лицо внесено (org=%s): %s", org_id, contact.email)
        return contact

    @staticmethod
    def _insert_contact(
        org_id: str, counterparty_id: str, email: str, name: str, added_by: str,
    ) -> TrustedContact:
        contact = TrustedContact(
            contact_id=secrets.token_hex(8),
            counterparty_id=counterparty_id,
            email=normalize_email(email),
            name=name.strip(),
            added_by=added_by,
        )
        try:
            # Вложенная транзакция (SAVEPOINT): ошибка уникальности не ломает
            # внешнюю транзакцию — её можно поймать и сообщить по-человечески.
            with db.transaction() as conn:
                conn.execute(
                    "INSERT INTO trusted_contacts (contact_id, counterparty_id, org_id, email, "
                    "name, added_by, added_at) VALUES (%s, %s, %s, %s, %s, %s, %s)",
                    (contact.contact_id, counterparty_id, org_id, contact.email, contact.name,
                     added_by, db.to_db_time(contact.added_at)),
                )
        except db.UniqueViolation as exc:
            raise CounterpartiesError(
                f"Адрес {contact.email} уже внесён как доверенный в этой организации"
            ) from exc
        return contact

    def list_counterparties(self, org_id: str) -> list[Counterparty]:
        """Действующие контрагенты с действующими лицами, в порядке внесения."""
        with db.transaction() as conn:
            rows = conn.execute(
                "SELECT counterparty_id, org_id, name, added_by, added_at "
                "FROM trusted_counterparties WHERE org_id = %s AND revoked_at IS NULL "
                "ORDER BY added_at",
                (org_id,),
            ).fetchall()
            contact_rows = conn.execute(
                "SELECT contact_id, counterparty_id, email, name, added_by, added_at "
                "FROM trusted_contacts WHERE org_id = %s AND revoked_at IS NULL "
                "ORDER BY added_at",
                (org_id,),
            ).fetchall()
        result = {
            r["counterparty_id"]: Counterparty(
                counterparty_id=r["counterparty_id"], org_id=r["org_id"], name=r["name"],
                added_by=r["added_by"], added_at=db.from_db_time(r["added_at"]),
            )
            for r in rows
        }
        for r in contact_rows:
            if r["counterparty_id"] in result:
                result[r["counterparty_id"]].contacts.append(_contact_from_row(r))
        return list(result.values())

    def revoke_counterparty(self, org_id: str, counterparty_id: str, revoked_by: str) -> None:
        """Отзывает контрагента и всех его действующих лиц."""
        with db.transaction() as conn:
            row = conn.execute(
                "UPDATE trusted_counterparties SET revoked_at = now(), revoked_by = %s "
                "WHERE counterparty_id = %s AND org_id = %s AND revoked_at IS NULL "
                "RETURNING name",
                (revoked_by, counterparty_id, org_id),
            ).fetchone()
            if row is None:
                raise CounterpartiesError("Контрагент не найден")
            conn.execute(
                "UPDATE trusted_contacts SET revoked_at = now(), revoked_by = %s "
                "WHERE counterparty_id = %s AND revoked_at IS NULL",
                (revoked_by, counterparty_id),
            )
        logger.info("Доверие контрагенту отозвано (org=%s): %s", org_id, row["name"])

    def revoke_contact(
        self, org_id: str, counterparty_id: str, contact_id: str, revoked_by: str,
    ) -> None:
        with db.transaction() as conn:
            row = conn.execute(
                "UPDATE trusted_contacts SET revoked_at = now(), revoked_by = %s "
                "WHERE contact_id = %s AND counterparty_id = %s AND org_id = %s "
                "AND revoked_at IS NULL RETURNING email",
                (revoked_by, contact_id, counterparty_id, org_id),
            ).fetchone()
        if row is None:
            raise CounterpartiesError("Доверенное лицо не найдено")
        logger.info("Доверие лицу отозвано (org=%s): %s", org_id, row["email"])

    def is_trusted(self, org_id: str, email: str) -> bool:
        """Доверен ли адрес в организации: есть действующее лицо с этим
        адресом у действующего контрагента И аккаунт с этим адресом
        подтвердил email. Без второго условия окно «офицер уже внёс
        адрес, а настоящий человек ещё не зарегистрировался» позволило бы
        сообщнику инсайдера занять адрес первым (аудит Б15)."""
        try:
            email = normalize_email(email)
        except CounterpartiesError:
            return False
        with db.transaction() as conn:
            row = conn.execute(
                "SELECT 1 FROM trusted_contacts c "
                "JOIN trusted_counterparties p ON p.counterparty_id = c.counterparty_id "
                "JOIN users u ON u.email = c.email "
                "WHERE c.org_id = %s AND c.email = %s "
                "AND c.revoked_at IS NULL AND p.revoked_at IS NULL "
                "AND u.email_verified_at IS NOT NULL LIMIT 1",
                (org_id, email),
            ).fetchone()
        return row is not None
