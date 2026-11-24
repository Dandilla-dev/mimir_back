"""Маркер конфиденциальности в тексте сообщения (аудит, Б2).

Проверяется признак confidentiality_marker_found прямо на уровне парсера:
через API правило "маркер внешнему контрагенту" пока не сработает
никогда — признак "внешний" всегда False (аудит, Б1), — но сам маркер
уже должен правильно попадать в DLP-событие и в датасет.
"""

import pytest

from core.message_parser import RawMessage, parse_raw_message

EMPLOYEE = "emp@corp.com"
COUNTERPARTY = "x@rival.com"


def _marker_found(text: str) -> bool:
    events = parse_raw_message(RawMessage(
        sender_address=EMPLOYEE,
        recipient_addresses=[COUNTERPARTY],
        employee_address=EMPLOYEE,
        text=text,
    ))
    assert len(events) == 1
    return events[0].confidentiality_marker_found


@pytest.mark.parametrize("text", [
    # Б2: "№" с пробелом, в конце строки, перед переносом, без пробела перед ним
    "договор № 15",
    "Договор №15",
    "высылаю договор №",
    "договор №\n15 от 01.10",
    "договор№ 15",
    "ДОГОВОР № 7",
    # падежные формы
    "по договору № 15",
    "в договоре № 15",
    "проект договора № 15",
    "по договорам № 1 и № 2",
    "договорами № 3–5",
    # остальные маркеры — как и раньше
    "CONFIDENTIAL",
    "Конфиденциально: не пересылать",
    "Коммерческая тайна",
    "подписали NDA",
    "Не для распространения",
    "contract no. 15",
    "contract no 15",
])
def test_marker_found(text):
    assert _marker_found(text), text


@pytest.mark.parametrize("text", [
    "привет, как дела?",
    "agenda на завтра",                     # "nda" внутри слова
    "confidentiality policy",               # "confidential" внутри слова
    "достигнута договорённость № 5",        # не "договор №"
    "договор подпишем завтра",              # без "№"
    "номер 15",
])
def test_marker_not_found(text):
    assert not _marker_found(text), text
