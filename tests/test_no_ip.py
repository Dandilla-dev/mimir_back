"""
Сервер не записывает IP-адреса (аудит Б24, модель угроз §6 «без IP»).

Раньше IP попадал в два места: в таблицу попыток входа (лимит «20 неудач
с одного IP», миграция 003) и в журнал запросов uvicorn (адрес клиента в
каждой строке). Миграция 010 удалила колонку, журнал запросов выключен
(api/server.py).
"""

from __future__ import annotations

import logging

from api.server import ACCESS_LOGGER
from core import db
from tests.conftest import DEVICE_KEY, PASSWORD


def _columns(table: str) -> set[str]:
    with db.transaction() as conn:
        rows = conn.execute(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_schema = 'public' AND table_name = %s",
            (table,),
        ).fetchall()
    return {r["column_name"] for r in rows}


def test_no_table_has_an_ip_column():
    with db.transaction() as conn:
        rows = conn.execute(
            "SELECT table_name, column_name FROM information_schema.columns "
            "WHERE table_schema = 'public' "
            "AND (column_name = 'ip' OR column_name LIKE '%\\_ip' OR column_name LIKE 'ip\\_%' "
            "OR data_type = 'inet')"
        ).fetchall()
    assert rows == [], f"колонки с IP: {rows}"
    assert _columns("login_attempts") == {"attempt_id", "email", "succeeded", "attempted_at"}


def test_login_attempt_stores_only_email_result_and_time(api, client):
    api.register("anna@example.com")
    client.post("/auth/login", json={"email": "anna@example.com", "password": "wrong-pass", "device_key": DEVICE_KEY})
    with db.transaction() as conn:
        rows = conn.execute(
            "SELECT * FROM login_attempts WHERE email = 'anna@example.com' AND NOT succeeded"
        ).fetchall()
    assert len(rows) == 1
    assert set(rows[0]) == {"attempt_id", "email", "succeeded", "attempted_at"}


def test_many_emails_from_one_client_are_not_locked_together(api, client):
    """Лимита по IP больше нет: неудачи по разным адресам не складываются.
    Каждый адрес по-прежнему закрывается после своих 5 неудач."""
    api.register("anna@example.com")
    for i in range(25):
        client.post(
            "/auth/login",
            json={"email": f"ghost{i}@example.com", "password": "wrong-pass", "device_key": DEVICE_KEY},
        )
    r = client.post("/auth/login", json={"email": "anna@example.com", "password": PASSWORD, "device_key": DEVICE_KEY})
    assert r.status_code == 200


def test_access_log_is_disabled(client):
    """Журнал запросов uvicorn (в нём адрес клиента) выключается при старте
    приложения — даже если сервер запустили без --no-access-log."""
    assert logging.getLogger(ACCESS_LOGGER).disabled is True
