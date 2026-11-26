"""
core/delivery_gate.py — интерфейс между транспортом (слой 1) и тем, кто
проверяет сообщения перед доставкой (сейчас — DLP, слой 3).

Транспорт знает только одно: перед доставкой МОЖЕТ стоять проверяющий,
и его ответ надо выполнить. Что именно проверяется, почему и что
проверяющий у себя записывает — транспорт не знает. Нет проверяющего
(мессенджер без организации, Продукт 3) — сообщение доставляется всегда.

Этот модуль живёт на стороне транспорта: здесь транспорт объявляет, какие
ответы он умеет выполнить. Реализация для DLP — core/dlp_gate.py. Сюда
нельзя импортировать ничего из DLP, модерации, изоляции и организаций —
это проверяет tests/test_layer_boundary.py.

Порядок вызовов в /messages/send (api/routes/messages.py), всё внутри
ОДНОЙ транзакции, которую открывает транспорт:
    decision = gate.inspect(message)        # решить: доставить / удержать / отказать
    messages_store.store(message, status)   # транспорт сохраняет с нужным статусом
    receipt = gate.record(message, decision)  # проверяющий дописывает своё

Почему два вызова, а не один: удержание ссылается на сообщение внешним
ключом, поэтому записать его можно только ПОСЛЕ сохранения сообщения; а
статус сохранения транспорт должен знать ДО. Подробно —
mimir_layer_separation_v1.md §3.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol

from core.messages_store import Message


class GateAction(str, Enum):
    DELIVER = "deliver"  # доставить как обычно
    HOLD = "hold"        # сохранить, но никому не показывать до решения человека
    REFUSE = "refuse"    # не сохранять, вернуть отправителю ошибку


@dataclass
class GateDecision:
    action: GateAction
    # Причины — для HOLD показываются отправителю (почему сообщение
    # задержано).
    reasons: list[str] = field(default_factory=list)
    # Только для REFUSE: HTTP-код и текст для отправителя.
    refusal_status: int = 403
    refusal_detail: str = ""
    # Данные проверяющего, которые ему понадобятся в record(). Транспорт
    # их не читает и не меняет — только возвращает обратно, как квитанцию,
    # чтобы проверяющему не проверять сообщение второй раз.
    gate_state: Any = field(default=None, repr=False)

    @classmethod
    def deliver(cls) -> "GateDecision":
        return cls(GateAction.DELIVER)


@dataclass
class GateReceipt:
    # Номер удержания — только для HOLD. Отправитель получает его в ответе.
    hold_id: str | None = None


class DeliveryGate(Protocol):
    """Тот, кто стоит перед доставкой.

    Договорённости (их соблюдает реализация, а не транспорт):
    - inspect() и record() НЕ бросают исключений из-за сбоев проверки.
      Что делать при сбое — решает сам проверяющий: отказать
      (REFUSE 503) или доставить без проверки. Транспорт про политику
      сбоев ничего не знает (mimir_layer_separation_v1.md, В1).
    - Оба вызова идут внутри транзакции транспорта; проверяющий пишет свои
      данные в неё же — либо записано всё, либо ничего (В3).
    """

    def inspect(self, message: Message) -> GateDecision: ...

    def record(self, message: Message, decision: GateDecision) -> GateReceipt: ...
