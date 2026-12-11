"""
Б23: время DLP-события в тестах фиксировано (tests/conftest.py, dlp_clock),
набор не зависит от дня запуска. Заодно — правило «вложение в нерабочий
день» через API.

Сотрудник шлёт коллеге файл. Без зафиксированного легитимного доступа
это одна ANOMALY — сообщение доставляется. В выходной добавляется вторая
ANOMALY («нерабочий день») — две эскалируют до THREAT, сообщение
удерживается.
"""

from datetime import datetime

from tests.conftest import DLP_DEFAULT_TIME

OFF_HOURS = "исходящее вложение отправлено в нерабочий день"
SATURDAY = datetime(2026, 12, 12, 12, 0)


def _send_file(api, corp):
    return api.send(
        corp["h_emp"], [corp["emp2"]], "отчёт",
        files=[("files", ("report.pdf", b"%PDF-1.4", "application/pdf"))],
    )


def test_default_dlp_time_is_a_weekday():
    assert DLP_DEFAULT_TIME.weekday() < 5


def test_weekday_attachment_is_delivered(api, corp):
    r = _send_file(api, corp)
    assert r.status_code == 200, r.text
    assert "hold_id" not in r.json()
    assert [m["text"] for m in api.inbox(corp["h_emp2"])] == ["отчёт"]


def test_weekend_attachment_is_held(api, corp, dlp_clock):
    dlp_clock.set(SATURDAY)
    r = _send_file(api, corp)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "pending_moderation"
    assert OFF_HOURS in body["threat_reasons"]
    assert api.inbox(corp["h_emp2"]) == []
