"""Шаг 2, блок 2 (аудит Б20): второй фактор TOTP, вход в два шага, резервные
коды, «попытки исчерпаны — смена пароля», обязательность для рабочих
аккаунтов, сброс по лестнице ролей (claude/mimir_account_protection_v1.md
§3.5–§3.6, решения Р-Б2.1–Р-Б2.7)."""

import base64
import os

import pyotp
import pytest

from api import deps
from core import db
from core.two_factor import SecretCipher, SecretKeyError, load_secret_key
from tests.conftest import DEVICE_KEY, PASSWORD

PHONE = "phone-key-0123456789abcdefghijklmnopqrstuvw"


def _events(client, headers):
    return [e["kind"] for e in client.get("/auth/events", headers=headers).json()["events"]]


def _security(client, org, headers):
    return client.get(f"/orgs/{org}/security-events", headers=headers).json()["events"]


def _second_step(client, pass_token, code):
    return client.post("/auth/login/second-factor", json={"pass_token": pass_token, "code": code})


def _pass(api, email, device_key=DEVICE_KEY):
    r = api.login_first_step(email, device_key)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["second_factor_required"] and body["token"] is None and body["expires_in"] == 300
    return body["pass_token"]


def _age_attempts(email):
    """Окно лимита прошло: старые неудачи больше не держат вход."""
    with db.transaction() as conn:
        conn.execute(
            "UPDATE login_attempts SET attempted_at = attempted_at - interval '16 minutes' "
            "WHERE email = %s",
            (email,),
        )


# --------- Включение ---------


def test_personal_account_logs_in_in_one_step_without_second_factor(api, client):
    _, h = api.register("anna@example.com")
    me = client.get("/auth/me", headers=h).json()
    assert me["two_factor_enabled"] is False and me["two_factor_required"] is False
    r = api.login_first_step("anna@example.com")
    assert r.status_code == 200 and r.json()["token"] and not r.json()["second_factor_required"]
    assert client.get("/messages/inbox", headers=h).status_code == 200, "личному — по желанию"


def test_enable_requires_password_then_first_code(api, client, totp_clock):
    _, h = api.register("anna@example.com")
    r = client.post("/auth/2fa/totp/setup", json={"password": "wrong-password"}, headers=h)
    assert r.status_code == 400, "украденный токен без пароля чужой телефон не привяжет (Р-Б2.2)"

    r = client.post("/auth/2fa/totp/setup", json={"password": PASSWORD}, headers=h)
    assert r.status_code == 200
    secret, uri = r.json()["secret"], r.json()["otpauth_uri"]
    assert uri.startswith("otpauth://totp/") and "issuer=Mimir" in uri
    assert client.get("/auth/2fa", headers=h).json()["enabled"] is False, "до первого кода не действует"
    assert not api.login_first_step("anna@example.com").json()["second_factor_required"]

    assert client.post("/auth/2fa/totp/confirm", json={"code": "000000"}, headers=h).status_code == 400
    r = client.post("/auth/2fa/totp/confirm", json={"code": totp_clock.code(secret)}, headers=h)
    assert r.status_code == 200
    codes = r.json()["backup_codes"]
    assert len(codes) == 10 and len(set(codes)) == 10 and all(len(c) == 11 and c[5] == "-" for c in codes)

    status = client.get("/auth/2fa", headers=h).json()
    assert status == {"enabled": True, "required": False, "method": "totp", "backup_codes_left": 10}
    assert "two_factor_enabled" in _events(client, h)
    assert client.post("/auth/2fa/totp/setup", json={"password": PASSWORD}, headers=h).status_code == 409


def test_secret_and_backup_codes_are_not_stored_in_clear(api):
    _, h = api.register("anna@example.com")
    secret = api.enable_2fa(h)
    codes = api.backup_codes["anna@example.com"]
    with db.transaction() as conn:
        blob = bytes(conn.execute("SELECT secret_enc FROM two_factor_totp").fetchone()["secret_enc"])
        hashes = [r["code_hash"] for r in conn.execute("SELECT code_hash FROM two_factor_backup_codes")]
    assert secret.encode() not in blob
    assert not any(c.replace("-", "") in h_ for c in codes for h_ in hashes)


def test_secret_bound_to_its_owner_and_key():
    key = base64.urlsafe_b64decode(os.environ["TOTP_ENCRYPTION_KEY"])
    cipher = SecretCipher(key)
    blob = cipher.encrypt("user-a", "JBSWY3DPEHPK3PXP")
    assert cipher.decrypt("user-a", blob) == "JBSWY3DPEHPK3PXP"
    with pytest.raises(SecretKeyError):
        cipher.decrypt("user-b", blob)  # перенесённая к другому запись не расшифруется
    with pytest.raises(SecretKeyError):
        SecretCipher(bytes(32)).decrypt("user-a", blob)  # другой ключ


def test_server_needs_valid_secret_key(monkeypatch):
    monkeypatch.delenv("TOTP_ENCRYPTION_KEY")
    with pytest.raises(SecretKeyError, match="Не задан"):
        load_secret_key()
    monkeypatch.setenv("TOTP_ENCRYPTION_KEY", base64.urlsafe_b64encode(b"short").decode())
    with pytest.raises(SecretKeyError, match="32 байта"):
        load_secret_key()


# --------- Вход в два шага ---------


def test_two_step_login(api, client):
    _, h = api.register("anna@example.com")
    api.enable_2fa(h)
    pass_token = _pass(api, "anna@example.com")
    assert client.get("/auth/me", headers={"Authorization": f"Bearer {pass_token}"}).status_code == 401, \
        "пропуском ничего, кроме второго шага, сделать нельзя"
    assert _second_step(client, pass_token, "123456").status_code == 401
    r = _second_step(client, pass_token, api.code("anna@example.com"))
    assert r.status_code == 200
    token = r.json()["token"]
    assert r.json()["user"]["two_factor_enabled"] is True
    assert client.get("/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 200
    assert _second_step(client, pass_token, api.code("anna@example.com")).status_code == 401, \
        "пропуск одноразовый"


def test_same_code_is_not_accepted_twice(api, client, totp_clock):
    _, h = api.register("anna@example.com")
    api.enable_2fa(h)
    code = api.code("anna@example.com")
    assert _second_step(client, _pass(api, "anna@example.com"), code).status_code == 200
    assert _second_step(client, _pass(api, "anna@example.com"), code).status_code == 401


def test_clock_drift_of_one_step_is_tolerated(api, client, totp_clock):
    _, h = api.register("anna@example.com")
    secret = api.enable_2fa(h)
    totp_clock.now += 300
    early = pyotp.TOTP(secret).at(totp_clock.now + 30)   # часы телефона спешат
    late = pyotp.TOTP(secret).at(totp_clock.now - 60)    # отстают на два шага
    assert _second_step(client, _pass(api, "anna@example.com"), late).status_code == 401
    assert _second_step(client, _pass(api, "anna@example.com"), early).status_code == 200


def test_pass_expires(api, client):
    _, h = api.register("anna@example.com")
    api.enable_2fa(h)
    pass_token = _pass(api, "anna@example.com")
    with db.transaction() as conn:
        conn.execute("UPDATE login_passes SET expires_at = now() - interval '1 second'")
    r = _second_step(client, pass_token, api.code("anna@example.com"))
    assert r.status_code == 401 and "Пропуск" in r.json()["detail"]
    assert deps.auth_store.purge_expired_passes() == 1


def test_device_becomes_known_only_after_code(api, client, mailer):
    _, h = api.register("anna@example.com")
    api.enable_2fa(h)
    _pass(api, "anna@example.com", PHONE)   # пароль с нового устройства, кода нет
    assert len(client.get("/auth/sessions", headers=h).json()["sessions"]) == 1
    assert "new_device" not in _events(client, h) and mailer.new_devices == []

    api.login("anna@example.com", PHONE)
    assert _events(client, h).count("new_device") == 1
    assert mailer.new_devices == [("anna@example.com", "Неизвестная программа, неизвестная система")]


def test_disabled_account_gets_no_pass(api, client, corp):
    client.post(f"/orgs/{corp['org']}/members/{corp['emp']}/remove", headers=corp["h_owner"])
    r = api.login_first_step("emp@corp.com")
    assert r.status_code == 401 and "закрыт" in r.json()["detail"]


# --------- Попытки исчерпаны — смена пароля (Р-Б2.3) ---------


def test_correct_password_does_not_reset_code_failures(api, client, mailer):
    _, h = api.register("anna@example.com")
    api.enable_2fa(h)
    for _ in range(4):
        assert _second_step(client, _pass(api, "anna@example.com"), "000000").status_code == 401
    assert mailer.attempts_exhausted == []
    r = _second_step(client, _pass(api, "anna@example.com"), "000000")
    assert r.status_code == 401, "пятая неудача — ответ тот же"
    assert mailer.attempts_exhausted == ["anna@example.com"]
    assert api.login_first_step("anna@example.com").status_code == 429
    with db.transaction() as conn:
        row = conn.execute(
            "SELECT must_change_password FROM users WHERE email = 'anna@example.com'"
        ).fetchone()
    assert row["must_change_password"] is True


def test_exhausted_attempts_force_password_change(api, client, mailer):
    _, h = api.register("anna@example.com")
    for _ in range(5):
        assert api.login_first_step("anna@example.com", password="wrong-pass").status_code == 401
    assert mailer.attempts_exhausted == ["anna@example.com"]
    assert api.login_first_step("anna@example.com").status_code == 429

    # Уже открытый сеанс тоже: открыта только смена пароля.
    r = client.get("/messages/inbox", headers=h)
    assert r.status_code == 403 and "смените пароль" in r.json()["detail"]
    me = client.get("/auth/me", headers=h).json()
    assert me["must_change_password"] is True

    _age_attempts("anna@example.com")
    h2 = api.login("anna@example.com")
    assert client.get("/messages/inbox", headers=h2).status_code == 403
    assert client.get("/auth/sessions", headers=h2).status_code == 403
    r = client.post(
        "/auth/password",
        json={"current_password": PASSWORD, "new_password": "brand-new-pass"}, headers=h2,
    )
    assert r.status_code == 200 and r.json()["other_sessions_revoked"] == 1
    assert client.get("/messages/inbox", headers=h2).status_code == 200
    assert "attempts_exhausted" in _events(client, h2)


def test_exhaustion_is_flagged_once_and_not_for_unknown_address(api, client, mailer):
    for _ in range(7):
        client.post("/auth/login", json={"email": "ghost@example.com", "password": "x", "device_key": DEVICE_KEY})
    assert mailer.attempts_exhausted == [], "по ответу не узнать, есть ли такой аккаунт"


def test_wrong_current_password_on_password_change_counts(api, client, mailer):
    _, h = api.register("anna@example.com")
    for _ in range(5):
        client.post(
            "/auth/password", json={"current_password": "wrong-pass", "new_password": "brand-new-pass"},
            headers=h,
        )
    assert mailer.attempts_exhausted == ["anna@example.com"]


# --------- Резервные коды ---------


def test_backup_code_login_once(api, client, mailer):
    _, h = api.register("anna@example.com")
    api.enable_2fa(h)
    code = api.backup_codes["anna@example.com"][0]
    messy = " " + code.upper().replace("-", " - ") + " "
    r = _second_step(client, _pass(api, "anna@example.com"), messy)
    assert r.status_code == 200, "регистр, пробелы и дефис не важны"
    assert mailer.backup_codes_used == [("anna@example.com", 9)]
    assert "backup_code_used" in _events(client, h)
    assert _second_step(client, _pass(api, "anna@example.com"), code).status_code == 401, "одноразовый"
    assert client.get("/auth/2fa", headers=h).json()["backup_codes_left"] == 9


def test_backup_code_use_is_a_security_event_for_work_account(api, client, corp):
    code = api.backup_codes["emp@corp.com"][0]
    assert _second_step(client, _pass(api, "emp@corp.com"), code).status_code == 200
    events = _security(client, corp["org"], corp["h_owner"])
    assert [(e["kind"], e["user_id"], e["actor_id"]) for e in events if e["kind"] == "backup_code_used"] \
        == [("backup_code_used", corp["emp"], None)]


def test_regenerate_backup_codes_needs_password_and_code(api, client):
    _, h = api.register("anna@example.com")
    api.enable_2fa(h)
    old = api.backup_codes["anna@example.com"]
    url = "/auth/2fa/backup-codes"
    assert client.post(url, json={"password": "wrong-pass", "code": api.code("anna@example.com")}, headers=h).status_code == 400
    assert client.post(url, json={"password": PASSWORD, "code": "000000"}, headers=h).status_code == 400
    r = client.post(url, json={"password": PASSWORD, "code": api.code("anna@example.com")}, headers=h)
    assert r.status_code == 200
    new = r.json()["backup_codes"]
    assert len(new) == 10 and not set(new) & set(old)
    assert _second_step(client, _pass(api, "anna@example.com"), old[1]).status_code == 401, "старые не действуют"
    assert _second_step(client, _pass(api, "anna@example.com"), new[0]).status_code == 200
    assert "backup_codes_regenerated" in _events(client, h)


# --------- Выключение (Р-Б2.5) ---------


def test_personal_account_disables_with_password_and_backup_code(api, client, mailer):
    _, h = api.register("anna@example.com")
    api.enable_2fa(h)
    code = api.backup_codes["anna@example.com"][0]
    url = "/auth/2fa/disable"
    assert client.post(url, json={"password": "wrong-pass", "code": code}, headers=h).status_code == 400
    r = client.post(url, json={"password": PASSWORD, "code": code}, headers=h)
    assert r.status_code == 200, "телефон потерян — подходит резервный код"
    assert mailer.backup_codes_used == [("anna@example.com", 9)]
    assert client.get("/auth/2fa", headers=h).json()["enabled"] is False
    assert {"two_factor_disabled", "backup_code_used"} <= set(_events(client, h))
    assert not api.login_first_step("anna@example.com").json()["second_factor_required"]
    with db.transaction() as conn:
        assert conn.execute("SELECT count(*) AS n FROM two_factor_backup_codes").fetchone()["n"] == 0


def test_work_account_cannot_disable(api, client, corp):
    r = client.post(
        "/auth/2fa/disable", json={"password": PASSWORD, "code": api.code("emp@corp.com")},
        headers=corp["h_emp"],
    )
    assert r.status_code == 403 and "офицер" in r.json()["detail"]
    assert client.get("/auth/2fa", headers=corp["h_emp"]).json()["enabled"] is True


# --------- Обязателен рабочим аккаунтам (Р-Б2.1) ---------


def test_owner_of_new_org_must_set_up_second_factor(api, client):
    _, h = api.register("boss@corp.com")
    org = api.create_org(h, enable_2fa=False)
    me = client.get("/auth/me", headers=h).json()
    assert me["two_factor_required"] is True and me["two_factor_enabled"] is False
    for method, url in (("get", f"/orgs/{org}/members"), ("get", "/messages/inbox"), ("get", "/auth/sessions")):
        r = getattr(client, method)(url, headers=h)
        assert r.status_code == 403 and "второй фактор" in r.json()["detail"], url
    assert client.get("/auth/2fa", headers=h).json()["required"] is True
    api.enable_2fa(h)
    assert client.get(f"/orgs/{org}/members", headers=h).status_code == 200


def test_approved_member_is_closed_until_second_factor(api, client, corp):
    _, h = api.register("new@corp.com")
    api.join(corp["org"], h, corp["h_owner"], enable_2fa=False)
    assert client.get("/messages/inbox", headers=h).status_code == 403
    assert api.send(h, [corp["emp"]], "привет").status_code == 403, "переписка с коллегами тоже закрыта"
    api.enable_2fa(h)
    assert client.get("/messages/inbox", headers=h).status_code == 200


# --------- Сброс по лестнице ролей (Р-Б2.6) ---------


def _reset(client, org, user_id, headers):
    return client.post(f"/orgs/{org}/members/{user_id}/two-factor/reset", headers=headers)


def test_officer_resets_employee_second_factor(api, client, corp, mailer):
    org = corp["org"]
    r = _reset(client, org, corp["emp"], corp["h_owner"])
    assert r.status_code == 200
    assert client.get("/auth/me", headers=corp["h_emp"]).status_code == 401, "все сеансы закрыты"
    assert mailer.two_factor_resets == ["emp@corp.com"]
    events = [(e["kind"], e["user_id"], e["actor_id"]) for e in _security(client, org, corp["h_owner"])]
    assert ("two_factor_reset", corp["emp"], corp["owner"]) in events

    # Вход по одному паролю — открыта только настройка второго фактора.
    r = api.login_first_step("emp@corp.com")
    assert not r.json()["second_factor_required"]
    h = {"Authorization": f"Bearer {r.json()['token']}"}
    assert client.get("/messages/inbox", headers=h).status_code == 403
    api.enable_2fa(h)
    assert client.get("/messages/inbox", headers=h).status_code == 200
    events = client.get("/auth/events", headers=h).json()["events"]
    assert [(e["kind"], e["actor_id"]) for e in events if e["kind"] == "two_factor_reset"] \
        == [("two_factor_reset", corp["owner"])]

    assert _reset(client, org, corp["emp"], corp["h_emp2"]).status_code == 403, "сотрудник — не офицер"


def test_reset_ladder(api, client, corp):
    org = corp["org"]
    client.post(f"/orgs/{org}/officers", json={"user_id": corp["emp"]}, headers=corp["h_owner"])
    client.post(f"/orgs/{org}/officers", json={"user_id": corp["emp2"]}, headers=corp["h_owner"])
    assert _reset(client, org, corp["emp2"], corp["h_emp"]).status_code == 403, "офицера — только владелец"
    assert _reset(client, org, corp["owner"], corp["h_emp"]).status_code == 403, "владельца — никто"
    assert _reset(client, org, corp["emp"], corp["h_emp"]).status_code == 403, "никто себе"
    assert _reset(client, org, corp["owner"], corp["h_owner"]).status_code == 403
    assert _reset(client, org, corp["emp2"], corp["h_owner"]).status_code == 200
    assert _reset(client, org, corp["emp2"], corp["h_owner"]).status_code == 409, "сбрасывать нечего"


def test_officer_sees_only_summary_of_second_factor(api, client, corp):
    r = client.get(f"/orgs/{corp['org']}/members/{corp['emp']}/devices", headers=corp["h_owner"])
    assert r.status_code == 200
    assert r.json()["two_factor"] == {"configured": True, "method": "totp", "backup_codes_left": 10}
    _reset(client, corp["org"], corp["emp"], corp["h_owner"])
    r = client.get(f"/orgs/{corp['org']}/members/{corp['emp']}/devices", headers=corp["h_owner"])
    assert r.json()["two_factor"] == {"configured": False, "method": None, "backup_codes_left": None}


# --------- Стирание ---------


def test_erasure_removes_second_factor(api, client, corp):
    deps.auth_store.erase_account(corp["emp"])
    with db.transaction() as conn:
        for table in ("two_factor_totp", "two_factor_backup_codes", "login_passes"):
            n = conn.execute(f"SELECT count(*) AS n FROM {table} WHERE user_id = %s", (corp["emp"],)).fetchone()["n"]  # nosemgrep
            assert n == 0, table
