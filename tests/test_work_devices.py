"""Аудит Б25: устройство отправителя определяет сервер, рабочие устройства
выбираются из устройств входа, правило DLP работает только при политике
«только рабочие устройства» (claude/mimir_account_protection_v1.md §3.8)."""

from api import deps
from tests.conftest import DEVICE_KEY

DOCX = [("files", ("report.docx", b"PK\x03\x04 dummy", "application/octet-stream"))]
DEVICE_RULE = "вложение с незарегистрированного устройства"
LAPTOP = "laptop-key-0123456789abcdefghijklmnopqrstuv"


def _policy(client, corp, enabled, headers=None):
    return client.put(
        f"/orgs/{corp['org']}/policy/work-devices-only", json={"enabled": enabled},
        headers=headers or corp["h_owner"],
    )


def _devices(client, corp, user_key="emp"):
    return client.get(
        f"/orgs/{corp['org']}/members/{corp[user_key]}/devices", headers=corp["h_owner"],
    ).json()["devices"]


def _register(client, corp, device_id, user_key="emp"):
    return client.post(
        f"/orgs/{corp['org']}/devices", json={"device_id": device_id, "user_id": corp[user_key]},
        headers=corp["h_owner"],
    )


def _outgoing_reasons(api, client, corp, headers):
    """Вложение коллеге. Легитимный доступ выдан, чтобы правило по
    устройству было единственным сигналом и сообщение доставлялось."""
    client.post(
        f"/orgs/{corp['org']}/access/legitimate", json={"user_id": corp["emp"]},
        headers=corp["h_owner"],
    )
    r = api.send(headers, [corp["emp2"]], "отчёт", files=DOCX)
    assert r.status_code == 200, r.text
    events = deps.dlp_events_store.list_for_message(r.json()["message_id"])
    return [reason for e in events if not e.is_incoming for reason in e.anomaly_reasons]


def test_device_from_client_is_rejected(client, corp):
    r = client.post(
        "/messages/send",
        data={"recipient_ids": [corp["emp2"]], "text": "x", "device_id": "dev-1"},
        headers=corp["h_emp"],
    )
    assert r.status_code == 400


def test_sender_device_taken_from_session_and_hidden(api, client, corp):
    r = api.send(corp["h_emp"], [corp["ext"]], "привет")
    assert r.status_code == 200
    assert "device_id" not in r.json()
    assert all("device_id" not in m for m in api.inbox(corp["h_ext"]))
    stored = deps.messages_store.get_message(r.json()["message_id"])
    assert stored.device_id == _devices(client, corp)[0]["device_id"]


def test_policy_off_by_default_no_device_signal(api, client, corp):
    assert client.get(
        f"/orgs/{corp['org']}/policy/work-devices-only", headers=corp["h_owner"],
    ).json() == {"enabled": False}
    assert DEVICE_RULE not in _outgoing_reasons(api, client, corp, corp["h_emp"])


def test_policy_on_unregistered_device_signals(api, client, corp):
    assert _policy(client, corp, True).status_code == 200
    assert DEVICE_RULE in _outgoing_reasons(api, client, corp, corp["h_emp"])


def test_policy_on_registered_device_is_quiet(api, client, corp):
    _policy(client, corp, True)
    assert _register(client, corp, _devices(client, corp)[0]["device_id"]).status_code == 200
    assert DEVICE_RULE not in _outgoing_reasons(api, client, corp, corp["h_emp"])


def test_registered_device_does_not_cover_other_device(api, client, corp):
    _policy(client, corp, True)
    _register(client, corp, _devices(client, corp)[0]["device_id"])
    h_laptop = api.login("emp@corp.com", LAPTOP)
    assert DEVICE_RULE in _outgoing_reasons(api, client, corp, h_laptop)


def test_registry_accepts_only_employee_login_devices(api, client, corp):
    # Произвольная строка — нельзя.
    assert _register(client, corp, "dev-1").status_code == 400
    # Устройство коллеги под чужим именем — нельзя.
    emp2_device = _devices(client, corp, "emp2")[0]["device_id"]
    assert _register(client, corp, emp2_device, "emp").status_code == 400
    # Человек не из этой организации — нельзя.
    r = client.post(
        f"/orgs/{corp['org']}/devices", json={"device_id": "x", "user_id": corp["ext"]},
        headers=corp["h_owner"],
    )
    assert r.status_code == 400
    # Своё устройство сотрудника — можно; подпись по умолчанию — название.
    r = _register(client, corp, _devices(client, corp)[0]["device_id"])
    assert r.status_code == 200
    assert r.json()["label"] == "Неизвестная программа, неизвестная система"


def test_policy_toggle_is_a_security_event(client, corp):
    assert _policy(client, corp, True, corp["h_emp"]).status_code == 403
    _policy(client, corp, True)
    _policy(client, corp, True)  # без изменения — без события
    _policy(client, corp, False)
    events = client.get(
        f"/orgs/{corp['org']}/security-events", headers=corp["h_owner"],
    ).json()["events"]
    assert [(e["kind"], e["actor_id"]) for e in events] == [
        ("work_devices_policy_off", corp["owner"]),
        ("work_devices_policy_on", corp["owner"]),
    ]


def test_policy_does_not_apply_to_personal_account(api, client, corp):
    """Личный аккаунт пишет сотруднику при включённой политике — его
    устройство организации незнакомо и не проверяется (граница §3.8)."""
    _policy(client, corp, True)
    r = api.send(corp["h_ext"], [corp["emp"]], "файл", files=DOCX)
    assert r.status_code == 200
    for e in deps.dlp_events_store.list_for_message(r.json()["message_id"]):
        assert DEVICE_RULE not in e.anomaly_reasons


def test_default_key_constant_is_valid():
    assert 32 <= len(DEVICE_KEY) <= 128
