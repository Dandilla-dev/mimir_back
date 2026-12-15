"""Шаг 2, блок 1 (аудит Б12): устройства входа, сеансы, события аккаунта и
события безопасности (claude/mimir_account_protection_v1.md §3.2–§3.4)."""

import psycopg
import pytest

from api import deps
from core import db
from tests.conftest import DEVICE_KEY, PASSWORD

LAPTOP = "laptop-key-0123456789abcdefghijklmnopqrstuv"
PHONE = "phone-key-0123456789abcdefghijklmnopqrstuvw"
FIREFOX_LINUX = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"


def _events(client, headers):
    return client.get("/auth/events", headers=headers).json()["events"]


def _security(client, org, headers):
    return client.get(f"/orgs/{org}/security-events", headers=headers).json()["events"]


def _count(table, where="", args=()):
    with db.transaction() as conn:
        # Имя таблицы — константа теста, не данные пользователя.
        return conn.execute(  # nosemgrep
            f"SELECT count(*) AS n FROM {table} {where}", args,
        ).fetchone()["n"]


# --------- Ключ устройства ---------


@pytest.mark.parametrize("key", [None, "", "short", "x" * 129, "bad key with spaces 0123456789abc"])
def test_login_and_register_require_valid_device_key(api, client, key):
    api.register("anna@example.com")
    body = {"email": "anna@example.com", "password": PASSWORD}
    if key is not None:
        body["device_key"] = key
    assert client.post("/auth/login", json=body).status_code == 422
    reg = {"email": "bob@example.com", "password": PASSWORD}
    if key is not None:
        reg["device_key"] = key
    assert client.post("/auth/register", json=reg).status_code == 422


def test_device_key_is_stored_only_as_fingerprint(api):
    api.register("anna@example.com")
    with db.transaction() as conn:
        row = conn.execute("SELECT device_id, key_hash FROM login_devices").fetchone()
    assert DEVICE_KEY not in (row["device_id"], row["key_hash"])
    assert len(row["key_hash"]) == 64


def test_same_browser_two_accounts_two_devices(api):
    api.register("anna@example.com")
    api.register("bob@example.com")
    assert _count("login_devices") == 2


# --------- Новое устройство ---------


def test_first_device_is_not_announced(api, client, mailer):
    _, h = api.register("anna@example.com")
    assert _events(client, h) == []
    assert mailer.new_devices == []


def test_known_device_is_not_new(api, client, mailer):
    _, h = api.register("anna@example.com")
    api.login("anna@example.com")
    assert _events(client, h) == []
    assert mailer.new_devices == []


def test_new_device_user_gets_event_and_mail(api, client, mailer):
    _, h = api.register("anna@example.com")
    api.login("anna@example.com", LAPTOP, user_agent=FIREFOX_LINUX)
    events = _events(client, h)
    assert len(events) == 1
    assert events[0]["kind"] == "new_device"
    assert events[0]["device_name"] == "Firefox, Linux"
    assert events[0]["actor_id"] is None
    assert mailer.new_devices == [("anna@example.com", "Firefox, Linux")]
    # Повторный вход с того же нового устройства — уже не новый.
    api.login("anna@example.com", LAPTOP, user_agent=FIREFOX_LINUX)
    assert len(_events(client, h)) == 1
    assert len(mailer.new_devices) == 1


def test_user_agent_is_not_stored(api):
    api.register("anna@example.com")
    api.login("anna@example.com", LAPTOP, user_agent=FIREFOX_LINUX)
    with db.transaction() as conn:
        dump = str(conn.execute("SELECT * FROM login_devices").fetchall())
    assert "133" not in dump and "Gecko" not in dump


def test_unverified_address_gets_no_mail(api, client, mailer):
    _, h = api.register("anna@example.com", verify=False)
    api.login("anna@example.com", LAPTOP)
    assert mailer.new_devices == []
    assert _count("account_events", "WHERE kind = 'new_device'") == 1


def test_mail_failure_does_not_block_login(api, mailer, monkeypatch):
    api.register("anna@example.com")

    def boom(*a, **k):
        raise RuntimeError("smtp down")

    monkeypatch.setattr(mailer, "send_new_device", boom)
    api.login("anna@example.com", LAPTOP)
    assert _count("account_events", "WHERE kind = 'new_device'") == 1


def test_employee_new_device_goes_to_officers(api, client, corp):
    api.login("emp@corp.com", LAPTOP, user_agent=FIREFOX_LINUX)
    events = _security(client, corp["org"], corp["h_owner"])
    assert [(e["kind"], e["user_id"], e["device_name"]) for e in events] == [
        ("new_device", corp["emp"], "Firefox, Linux"),
    ]
    # Сотрудник события безопасности не видит.
    assert client.get(f"/orgs/{corp['org']}/security-events", headers=corp["h_emp"]).status_code == 403


def test_owner_new_device_also_goes_to_officers(api, client, corp):
    """«Всегда» — и о владельце: офицеры видят его новое устройство."""
    api.login("owner@corp.com", LAPTOP)
    events = _security(client, corp["org"], corp["h_owner"])
    assert [(e["kind"], e["user_id"]) for e in events] == [("new_device", corp["owner"])]


def test_personal_account_new_device_only_user(api, client, corp):
    api.login("someone@gmail.com", LAPTOP)
    assert len(_events(client, corp["h_ext"])) == 1
    assert _count("security_events") == 0


# --------- Свои сеансы ---------


def test_own_sessions_list(api, client):
    _, h = api.register("anna@example.com")
    api.login("anna@example.com", LAPTOP, user_agent=FIREFOX_LINUX)
    sessions = client.get("/auth/sessions", headers=h).json()["sessions"]
    assert len(sessions) == 2
    assert sum(s["current"] for s in sessions) == 1
    names = {s["device_name"] for s in sessions}
    assert names == {"Firefox, Linux", "Неизвестная программа, неизвестная система"}
    with db.transaction() as conn:
        today = conn.execute("SELECT utc_today() AS d").fetchone()["d"].isoformat()
    for s in sessions:
        assert s["created_on"] == s["last_used_on"] == today  # только даты, без времени
        assert set(s) == {
            "session_id", "device_id", "device_name", "created_on", "last_used_on",
            "expires_on", "current",
        }


def test_close_one_own_session(api, client):
    _, h = api.register("anna@example.com")
    h_laptop = api.login("anna@example.com", LAPTOP)
    sessions = client.get("/auth/sessions", headers=h).json()["sessions"]
    laptop = next(s for s in sessions if not s["current"])
    r = client.delete(f"/auth/sessions/{laptop['session_id']}", headers=h)
    assert r.status_code == 200 and r.json()["was_current"] is False
    assert client.get("/auth/me", headers=h_laptop).status_code == 401
    assert client.get("/auth/me", headers=h).status_code == 200
    assert client.delete(f"/auth/sessions/{laptop['session_id']}", headers=h).status_code == 404


def test_cannot_close_someone_elses_session(api, client):
    _, h_anna = api.register("anna@example.com")
    _, h_bob = api.register("bob@example.com")
    bob_session = client.get("/auth/sessions", headers=h_bob).json()["sessions"][0]["session_id"]
    assert client.delete(f"/auth/sessions/{bob_session}", headers=h_anna).status_code == 404
    assert client.get("/auth/me", headers=h_bob).status_code == 200


def test_close_current_session_is_logout(api, client):
    _, h = api.register("anna@example.com")
    current = client.get("/auth/sessions", headers=h).json()["sessions"][0]["session_id"]
    r = client.delete(f"/auth/sessions/{current}", headers=h)
    assert r.json()["was_current"] is True
    assert client.get("/auth/me", headers=h).status_code == 401


def test_close_other_sessions(api, client):
    _, h = api.register("anna@example.com")
    h_laptop = api.login("anna@example.com", LAPTOP)
    h_phone = api.login("anna@example.com", PHONE)
    r = client.post("/auth/sessions/close-others", headers=h)
    assert r.json()["closed"] == 2
    assert client.get("/auth/me", headers=h_laptop).status_code == 401
    assert client.get("/auth/me", headers=h_phone).status_code == 401
    assert client.get("/auth/me", headers=h).status_code == 200


def test_last_used_is_updated_once_a_day(api, client):
    _, h = api.register("anna@example.com")
    with db.transaction() as conn:
        conn.execute("UPDATE sessions SET last_used_on = utc_today() - 3")
    client.get("/auth/me", headers=h)
    with db.transaction() as conn:
        row = conn.execute("SELECT last_used_on = utc_today() AS today FROM sessions").fetchone()
    assert row["today"]


def test_password_change_keeps_devices(api, client):
    """Смена пароля закрывает остальные сеансы, но устройства остаются
    знакомыми: вход с них снова — не «новое устройство»."""
    _, h = api.register("anna@example.com")
    api.login("anna@example.com", LAPTOP)
    client.post(
        "/auth/password", json={"current_password": PASSWORD, "new_password": PASSWORD + "x"},
        headers=h,
    )
    assert _count("login_devices") == 2
    assert len(client.get("/auth/sessions", headers=h).json()["sessions"]) == 1


# --------- Чужие устройства и сеансы: лестница ролей ---------


def test_officer_sees_employee_devices(api, client, corp):
    h_laptop = api.login("emp@corp.com", LAPTOP, user_agent=FIREFOX_LINUX)
    # Сеанс на ноутбуке закрыт — устройство всё равно видно, с отметкой.
    current = next(
        s for s in client.get("/auth/sessions", headers=h_laptop).json()["sessions"] if s["current"]
    )
    client.delete(f"/auth/sessions/{current['session_id']}", headers=h_laptop)

    r = client.get(f"/orgs/{corp['org']}/members/{corp['emp']}/devices", headers=corp["h_owner"])
    assert r.status_code == 200
    devices = {d["name"]: d for d in r.json()["devices"]}
    assert devices["Firefox, Linux"]["has_open_session"] is False
    assert devices["Неизвестная программа, неизвестная система"]["has_open_session"] is True
    for d in devices.values():
        assert set(d) == {"device_id", "name", "last_login_on", "has_open_session"}


def test_officer_closes_all_employee_sessions(api, client, corp):
    h_laptop = api.login("emp@corp.com", LAPTOP)
    r = client.post(
        f"/orgs/{corp['org']}/members/{corp['emp']}/sessions/close", headers=corp["h_owner"],
    )
    assert r.status_code == 200 and r.json()["closed"] == 2
    assert client.get("/auth/me", headers=corp["h_emp"]).status_code == 401
    assert client.get("/auth/me", headers=h_laptop).status_code == 401

    # След: событие аккаунта человеку и событие безопасности — с автором.
    h_emp = api.login("emp@corp.com")
    closed = [e for e in _events(client, h_emp) if e["kind"] == "sessions_closed"]
    assert [e["actor_id"] for e in closed] == [corp["owner"]]
    sec = [e for e in _security(client, corp["org"], corp["h_owner"]) if e["kind"] == "sessions_closed"]
    assert [(e["user_id"], e["actor_id"]) for e in sec] == [(corp["emp"], corp["owner"])]


def _make_officer(client, corp, user_key):
    r = client.post(
        f"/orgs/{corp['org']}/officers", json={"user_id": corp[user_key]}, headers=corp["h_owner"],
    )
    assert r.status_code == 200, r.text


def _devices(client, corp, target_key, headers):
    return client.get(f"/orgs/{corp['org']}/members/{corp[target_key]}/devices", headers=headers)


def _close(client, corp, target_key, headers):
    return client.post(
        f"/orgs/{corp['org']}/members/{corp[target_key]}/sessions/close", headers=headers,
    )


def test_ladder_employee_cannot_see_colleague(client, corp):
    assert _devices(client, corp, "emp2", corp["h_emp"]).status_code == 403
    assert _close(client, corp, "emp2", corp["h_emp"]).status_code == 403


def test_ladder_officer_not_owner_sees_employee(client, corp):
    _make_officer(client, corp, "emp2")
    assert _devices(client, corp, "emp", corp["h_emp2"]).status_code == 200


def test_ladder_officer_and_deputy_only_by_owner(client, corp):
    _make_officer(client, corp, "emp2")
    r = client.put(f"/orgs/{corp['org']}/deputy", json={"user_id": corp["emp"]}, headers=corp["h_owner"])
    assert r.status_code == 200, r.text
    # Офицер не видит заместителя, заместитель не видит офицера.
    assert _devices(client, corp, "emp", corp["h_emp2"]).status_code == 403
    assert _close(client, corp, "emp", corp["h_emp2"]).status_code == 403
    assert _devices(client, corp, "emp2", corp["h_emp"]).status_code == 403
    # Владелец видит обоих.
    assert _devices(client, corp, "emp", corp["h_owner"]).status_code == 200
    assert _devices(client, corp, "emp2", corp["h_owner"]).status_code == 200
    assert _close(client, corp, "emp2", corp["h_owner"]).status_code == 200


def test_ladder_nobody_sees_owner(client, corp):
    _make_officer(client, corp, "emp2")
    assert _devices(client, corp, "owner", corp["h_emp2"]).status_code == 403
    assert _close(client, corp, "owner", corp["h_emp2"]).status_code == 403


def test_ladder_not_self(client, corp):
    assert _devices(client, corp, "owner", corp["h_owner"]).status_code == 403


def test_ladder_only_members_of_this_org(client, corp):
    assert _devices(client, corp, "ext", corp["h_owner"]).status_code == 404


def test_ladder_isolated_officer_sees_nothing(client, corp):
    _make_officer(client, corp, "emp2")
    deps.isolation_store.isolate(corp["emp2"], ["тест"])
    assert _devices(client, corp, "emp", corp["h_emp2"]).status_code == 403


# --------- Хранение и неизменность ---------


def test_events_cannot_be_edited(api, corp):
    api.login("emp@corp.com", LAPTOP)
    for table in ("account_events", "security_events"):
        with pytest.raises(psycopg.Error):
            with db.transaction() as conn:
                # Имя таблицы — константа теста.
                conn.execute(f"UPDATE {table} SET device_name = 'x'")  # nosemgrep


def test_erasure_removes_devices_and_events_about_the_person(api, client, corp):
    """Принцип 7 дней (Р-1.8): устройства, события аккаунта и события
    безопасности о человеке стираются вместе с аккаунтом. Запись, где он —
    автор действия над другим, остаётся."""
    _make_officer(client, corp, "emp2")
    api.login("emp2@corp.com", LAPTOP)
    assert _close(client, corp, "emp", corp["h_emp2"]).status_code == 200  # emp2 — автор
    assert client.post(
        f"/orgs/{corp['org']}/members/{corp['emp2']}/remove", headers=corp["h_owner"],
    ).status_code == 200
    with db.transaction() as conn:
        conn.execute(
            "UPDATE membership_removals SET erase_after = now() - interval '1 second' "
            "WHERE user_id = %s", (corp["emp2"],),
        )
    assert deps.offboarding.erase_due() == 1

    assert _count("login_devices", "WHERE user_id = %s", (corp["emp2"],)) == 0
    assert _count("account_events", "WHERE user_id = %s", (corp["emp2"],)) == 0
    assert _count("security_events", "WHERE user_id = %s", (corp["emp2"],)) == 0
    assert _count("security_events", "WHERE actor_id = %s", (corp["emp2"],)) == 1
    assert _count("login_devices", "WHERE user_id = %s", (corp["emp"],)) == 1


def test_owner_sessions_hidden_from_other_orgs(api, client, corp):
    """Офицер другой организации не видит устройства чужого сотрудника."""
    _, h_other = api.register("boss@other.com")
    other_org = api.create_org(h_other, "Other")
    assert client.get(
        f"/orgs/{other_org}/members/{corp['emp']}/devices", headers=h_other,
    ).status_code == 404
