"""Подтверждение email (аудит Б15, mimir_external_counterparty_v1.md §5)."""

import pytest
from starlette.websockets import WebSocketDisconnect

from core import db


def _code_row(user_id):
    with db.transaction() as conn:
        return conn.execute(
            "SELECT * FROM email_verification_codes WHERE user_id = %s", (user_id,),
        ).fetchone()


def test_unverified_account_can_only_log_in_and_verify(api, client):
    user_id, h = api.register("anna@example.com", verify=False)

    me = client.get("/auth/me", headers=h)
    assert me.status_code == 200 and me.json()["email_verified"] is False

    login = client.post("/auth/login", json={"email": "anna@example.com", "password": "password123"})
    assert login.status_code == 200 and login.json()["user"]["email_verified"] is False

    other, _ = api.register("boris@example.com")
    forbidden = [
        client.get("/contacts", headers=h),
        client.post("/orgs", json={"name": "X"}, headers=h),
        client.get("/conversations", headers=h),
        client.post("/messages/send", data={"recipient_ids": [other], "text": "привет"}, headers=h),
        client.get(f"/users/{other}", headers=h),
        client.post("/auth/password",
                    json={"current_password": "password123", "new_password": "newpassword1"},
                    headers=h),
    ]
    for r in forbidden:
        assert r.status_code == 403, (r.request.url, r.text)
        assert "Email не подтверждён" in r.json()["detail"]


def test_verify_with_code_from_letter(api, client, mailer):
    user_id, h = api.register("anna@example.com", verify=False)
    code = mailer.codes["anna@example.com"]
    assert len(code) == 6 and code.isdigit()

    r = client.post("/auth/verify-email", json={"code": code}, headers=h)
    assert r.status_code == 200
    assert client.get("/auth/me", headers=h).json()["email_verified"] is True
    assert client.get("/contacts", headers=h).status_code == 200
    assert _code_row(user_id) is None, "использованный код удалён"

    again = client.post("/auth/verify-email", json={"code": code}, headers=h)
    assert again.status_code == 400 and "уже подтверждён" in again.json()["detail"]


def test_code_stored_only_as_hash(api, mailer):
    user_id, _ = api.register("anna@example.com", verify=False)
    row = _code_row(user_id)
    assert row["code_hash"] != mailer.codes["anna@example.com"]
    assert row["code_hash"].startswith("$2"), "bcrypt"


def test_five_wrong_attempts_burn_the_code(api, client, mailer):
    user_id, h = api.register("anna@example.com", verify=False)
    code = mailer.codes["anna@example.com"]
    wrong = "000000" if code != "000000" else "111111"
    for _ in range(5):
        r = client.post("/auth/verify-email", json={"code": wrong}, headers=h)
        assert r.status_code == 400 and r.json()["detail"] == "Неверный код"
    assert _code_row(user_id)["attempts"] == 5, "попытки засчитаны, несмотря на ошибку"

    r = client.post("/auth/verify-email", json={"code": code}, headers=h)
    assert r.status_code == 400 and "запросите новый" in r.json()["detail"], \
        "после 5 неудач не принимается даже верный"

    with db.transaction() as conn:  # прошла минута
        conn.execute("UPDATE email_verification_codes SET sent_at = now() - interval '61 seconds'")
    assert client.post("/auth/verify-email/resend", headers=h).status_code == 200
    new_code = mailer.codes["anna@example.com"]
    assert _code_row(user_id)["attempts"] == 0
    assert client.post("/auth/verify-email", json={"code": new_code}, headers=h).status_code == 200


def test_expired_code_rejected(api, client, mailer):
    _, h = api.register("anna@example.com", verify=False)
    with db.transaction() as conn:
        conn.execute("UPDATE email_verification_codes SET expires_at = now() - interval '1 second'")
    r = client.post("/auth/verify-email", json={"code": mailer.codes["anna@example.com"]}, headers=h)
    assert r.status_code == 400 and "истёк" in r.json()["detail"]


def test_resend_not_more_than_once_a_minute(api, client, mailer):
    _, h = api.register("anna@example.com", verify=False)
    first = mailer.codes["anna@example.com"]
    r = client.post("/auth/verify-email/resend", headers=h)
    assert r.status_code == 429 and int(r.headers["retry-after"]) > 0
    assert mailer.codes["anna@example.com"] == first, "письмо не ушло"


def test_new_code_replaces_old(api, client, mailer):
    _, h = api.register("anna@example.com", verify=False)
    old = mailer.codes["anna@example.com"]
    with db.transaction() as conn:
        conn.execute("UPDATE email_verification_codes SET sent_at = now() - interval '61 seconds'")
    client.post("/auth/verify-email/resend", headers=h)
    new = mailer.codes["anna@example.com"]
    if old != new:
        assert client.post("/auth/verify-email", json={"code": old}, headers=h).status_code == 400
    assert client.post("/auth/verify-email", json={"code": new}, headers=h).status_code == 200


def test_malformed_code_rejected(api, client):
    _, h = api.register("anna@example.com", verify=False)
    for bad in ("12345", "1234567", "abcdef"):
        assert client.post("/auth/verify-email", json={"code": bad}, headers=h).status_code == 422


def test_unverified_account_does_not_exist_for_others(api, client):
    ghost, _ = api.register("ghost@example.com", verify=False)
    anna, h_anna = api.register("anna@example.com")
    r = api.send(h_anna, [ghost], "привет")
    assert r.status_code == 400 and "не найдены" in r.json()["detail"], \
        "писать неподтверждённому нельзя — ответ как для несуществующего"
    assert client.get(f"/users/{ghost}", headers=h_anna).status_code == 404


def test_unverified_cannot_open_chat_websocket(api, client):
    _, h = api.register("anna@example.com", verify=False)
    token = h["Authorization"].removeprefix("Bearer ")
    with pytest.raises(WebSocketDisconnect) as exc:
        with client.websocket_connect("/ws/chat") as ws:
            ws.send_json({"token": token})
            ws.receive_json()
    assert exc.value.code == 1008


def test_send_failure_does_not_cancel_registration(client, monkeypatch, mailer):
    def boom(email, code):
        raise ConnectionError("smtp down")

    monkeypatch.setattr(mailer, "send_verification_code", boom)
    r = client.post("/auth/register", json={"email": "anna@example.com", "password": "password123"})
    assert r.status_code == 200 and r.json()["user"]["email_verified"] is False
