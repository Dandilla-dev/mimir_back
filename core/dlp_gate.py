"""
core/dlp_gate.py — DLP как проверяющий перед доставкой (слой 3).

Реализует интерфейс core/delivery_gate.DeliveryGate. Всё, что раньше
жило внутри /messages/send (api/routes/messages.py), — здесь:

inspect(message) — решение, до сохранения сообщения:
1. Изолированный отправитель не может слать файлы (кроме аудио) и ссылки
   -> REFUSE 403.
2. Исходящая проверка (message_bridge.check_outgoing -> classify):
   - сбой проверки -> REFUSE 503: сообщение не сохраняется (fail-closed —
     утечка от сотрудника, ядро продукта);
   - THREAT -> HOLD: сообщение сохраняется невидимым и ждёт решения
     security_officer (не блокировка без пути назад и не молчаливая
     пометка постфактум). Входящие проверки тогда не нужны — сообщение
     никому не уходит.
3. Входящие проверки для получателей с одобренным членством
   (message_bridge.check_incoming): сбой -> лог и доставка без них
   (fail-open — откат к уровню риска обычного мессенджера).
4. DELIVER.

record(message, decision) — после того как транспорт сохранил сообщение,
в той же транзакции:
- HOLD    -> DLP-событие исходящей проверки + удержание -> hold_id;
- DELIVER -> DLP-события + изоляция получателей, у которых входящий THREAT
  (фишинг). Держать каждое входящее THREAT до решения человека не
  масштабируется: одна фишинговая рассылка задевает сотни получателей, а
  исходящий THREAT по конструкции редкий.

Политику сбоев (fail-closed / fail-open) знает только этот модуль —
транспорт получает готовый ответ (mimir_layer_separation_v1.md, В1).
Ошибки записи в БД внутри record() — не "сбой проверки", а сбой
инфраструктуры: они пробрасываются, и транзакция транспорта
откатывается целиком.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

from core import db
from core.delivery_gate import GateAction, GateDecision, GateReceipt
from core.dlp_heuristics import ThreatLevel, classify
from core.message_bridge import DLPCheck, check_incoming, check_outgoing
from core.message_parser import contains_link, is_audio_attachment
from core.messages_store import Message

logger = logging.getLogger("mimir.dlp_gate")

ISOLATED_FILES_DETAIL = (
    "Аккаунт изолирован после получения сообщения с признаками угрозы — "
    "отправлять файлы (кроме аудио) нельзя, пока security_officer не "
    "снимет изоляцию: {files}"
)
ISOLATED_LINKS_DETAIL = (
    "Аккаунт изолирован после получения сообщения с признаками угрозы — "
    "отправка ссылок недоступна, пока security_officer не снимет изоляцию"
)
CHECK_UNAVAILABLE_DETAIL = "Проверка сообщения временно недоступна, попробуйте ещё раз"


@dataclass
class _Checked:
    """Одна проверка вместе с её классификациями (по событию на каждое
    DLPEvent проверки)."""
    check: DLPCheck
    classifications: list


@dataclass
class _GateState:
    """То, что inspect() передаёт сам себе в record() через
    GateDecision.gate_state. Транспорт это не читает."""
    outgoing: _Checked | None = None
    incoming: list[_Checked] = field(default_factory=list)
    hold_org_id: str | None = None  # снимок организации отправителя ([РЕШЕНИЕ 7])


def threat_decision(classifications: list) -> tuple[bool, list[str]]:
    """Есть ли среди классификаций угроза и чем её объяснить.

    Решение принимается по ВЕРДИКТУ (level == THREAT), а не по наличию
    threat_reasons. У classify() два пути к THREAT (core/dlp_heuristics.py):
    - прямой: сработало самодостаточное THREAT-правило -> причины в
      threat_reasons;
    - эскалация: сошлись слабые сигналы (2+ ANOMALY-правила или одно при
      повышенных правах) -> уровень THREAT, но threat_reasons ПУСТОЙ,
      причины лежат в anomaly_reasons.
    Раньше решение принималось по непустому threat_reasons, и THREAT,
    полученный эскалацией, проходил без удержания/изоляции — и при этом
    не попадал ни в очередь модерации, ни в ANOMALY-сводку (там только
    level == anomaly), то есть был не виден человеку вообще.

    Причины для человека берутся из той графы, которая привела к вердикту:
    threat_reasons, если они есть, иначе anomaly_reasons — чтобы карточка
    удержания/изоляции не была пустой. Дубли (одинаковые причины от
    нескольких получателей) убираются, порядок сохраняется.
    """
    threat_results = [r for r in classifications if r.level == ThreatLevel.THREAT]
    reasons = [
        reason
        for r in threat_results
        for reason in (r.threat_reasons or r.anomaly_reasons)
    ]
    return bool(threat_results), list(dict.fromkeys(reasons))


def _refuse(status: int, detail: str) -> GateDecision:
    return GateDecision(GateAction.REFUSE, refusal_status=status, refusal_detail=detail)


class DLPGate:
    """DeliveryGate для организаций. Сторы передаются снаружи
    (api/deps.py), сам модуль экземпляров не создаёт."""

    def __init__(
        self,
        *,
        org_store,
        auth_store,
        contacts_store,
        watchlist_store,
        access_store,
        isolation_store,
        counterparties_store=None,
        moderation_store,
        dlp_events_store,
    ):
        self._org = org_store
        self._auth = auth_store
        self._contacts = contacts_store
        self._watchlist = watchlist_store
        self._access = access_store
        self._counterparties = counterparties_store
        self._isolation = isolation_store
        self._moderation = moderation_store
        self._events = dlp_events_store

    # --------- inspect: решение до сохранения ---------

    def inspect(self, message: Message) -> GateDecision:
        refusal = self._isolated_sender_refusal(message)
        if refusal is not None:
            return refusal

        state = _GateState()

        # Исходящая — fail-closed. check_outgoing() сама возвращает None
        # для standalone-отправителя (без одобренного членства): для него
        # ничего не проверяется и ничего не пишется (Р4/Р5).
        try:
            outgoing = check_outgoing(
                message, self._org, self._auth,
                self._contacts, self._watchlist, self._access, self._counterparties,
            )
            if outgoing is not None:
                state.outgoing = _Checked(outgoing, [classify(e) for e in outgoing.events])
        except Exception:
            logger.exception(
                "Исходящая DLP-проверка сообщения %s провалилась — сообщение "
                "НЕ сохранено и не доставлено (fail-closed)", message.message_id,
            )
            return _refuse(503, CHECK_UNAVAILABLE_DETAIL)

        if state.outgoing is not None:
            is_threat, reasons = threat_decision(state.outgoing.classifications)
            if is_threat:
                # check_outgoing() не вернул бы проверку без активного
                # членства — но между вызовами его могли отозвать.
                membership = self._org.get_active_membership(message.sender_id)
                if membership is None:
                    return _refuse(503, CHECK_UNAVAILABLE_DETAIL)
                state.hold_org_id = membership.org_id
                return GateDecision(GateAction.HOLD, reasons=reasons, gate_state=state)

        # Входящая — fail-open. Вложенная транзакция (SAVEPOINT): ошибка БД
        # внутри проверки откатывает только её, а не всю отправку. Для
        # standalone-получателей check_incoming() проверок не возвращает
        # (Р4/Р5).
        try:
            with db.transaction():
                incoming = check_incoming(
                    message, self._auth, self._org,
                    self._contacts, self._watchlist, self._access, self._counterparties,
                )
            state.incoming = [
                _Checked(check, [classify(e) for e in check.events]) for check in incoming
            ]
        except Exception:
            state.incoming = []
            logger.exception(
                "Входящая DLP-проверка сообщения %s провалилась — сообщение "
                "всё равно будет доставлено (fail-open)", message.message_id,
            )

        return GateDecision(GateAction.DELIVER, gate_state=state)

    def _isolated_sender_refusal(self, message: Message) -> GateDecision | None:
        """Изоляция (core/isolation_store.py): изолированный аккаунт не
        может сам отправлять файлы (кроме аудио) и ссылки — только
        текст/голос, — пока security_officer не снимет изоляцию."""
        if not self._isolation.is_isolated(message.sender_id):
            return None
        disallowed = [
            a.filename for a in message.attachments if not is_audio_attachment(a.filename)
        ]
        if disallowed:
            return _refuse(403, ISOLATED_FILES_DETAIL.format(files=", ".join(disallowed)))
        if contains_link(message.text):
            return _refuse(403, ISOLATED_LINKS_DETAIL)
        return None

    # --------- record: запись после сохранения сообщения ---------

    def record(self, message: Message, decision: GateDecision) -> GateReceipt:
        state: _GateState | None = decision.gate_state
        if state is None:
            return GateReceipt()

        # Событие исходящей проверки сохраняется В ЛЮБОМ СЛУЧАЕ, в том числе
        # для удержанного сообщения — это данные для будущего датасета
        # (MIMIR_development_plan.md §3).
        if state.outgoing is not None:
            self._events.add_check(
                message.message_id, state.outgoing.check, state.outgoing.classifications,
            )

        if decision.action == GateAction.HOLD:
            pending = self._moderation.hold(message, decision.reasons, state.hold_org_id)
            return GateReceipt(hold_id=pending.hold_id)

        for checked in state.incoming:
            self._events.add_check(message.message_id, checked.check, checked.classifications)
            # Автоизоляция получателя при входящем THREAT. check_incoming()
            # и так возвращает только org-linked получателей; повторная
            # проверка членства — страховка: изолировать standalone-аккаунт
            # нельзя, снять изоляцию было бы некому.
            is_threat, reasons = threat_decision(checked.classifications)
            subject = checked.check.subject_user_id
            if is_threat and self._org.get_active_membership(subject) is not None:
                self._isolation.isolate(subject, reasons, message.message_id)

        return GateReceipt()
