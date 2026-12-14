"""Б19: исключение и выход из организации, отмена, стирание через 7 дней
(core/offboarding.py, миграция 008)."""

import pytest

from api import deps
from core import db
from tests.conftest import DEVICE_KEY, PASSWORD


def _remove(client, corp, user_key, actor_headers):
    return client.post(f"/orgs/{corp['org']}/members/{corp[user_key]}/remove", headers=actor_headers)


def _login(client, email):
    return client.post("/auth/login", json={"email": email, "password": PASSWORD, "device_key": DEVICE_KEY})


def _make_due(user_id):
    with db.transaction() as conn:
        conn.execute(
            "UPDATE membership_removals SET erase_after = now() - interval '1 second' "
            "WHERE user_id = %s AND restored_at IS NULL AND erased_at IS NULL",
            (user_id,),
        )


def _member_ids(client, corp):
    r = client.get(f"/orgs/{corp['org']}/members", headers=corp["h_owner"])
    return {m["user_id"] for m in r.json()["memberships"]}


# --------- Исключение: доступ закрывается сразу ---------

def test_officer_removes_employee_access_closed_at_once(client, corp):
    r = _remove(client, corp, "emp", corp["h_owner"])
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["self_initiated"] is False
    assert body["erase_after"] - body["removed_at"] == pytest.approx(7 * 24 * 3600, abs=5)

    assert client.get("/auth/me", headers=corp["h_emp"]).status_code == 401, "сессии отозваны"
    r = _login(client, "emp@corp.com")
    assert r.status_code == 401 and "закрыт" in r.json()["detail"]
    assert corp["emp"] not in _member_ids(client, corp)
    removals = client.get(f"/orgs/{corp['org']}/removals", headers=corp["h_owner"]).json()["removals"]
    assert [x["user_id"] for x in removals] == [corp["emp"]]


def test_wrong_password_does_not_reveal_closed_account(client, corp):
    _remove(client, corp, "emp", corp["h_owner"])
    r = client.post("/auth/login", json={"email": "emp@corp.com", "password": "wrong-password", "device_key": DEVICE_KEY})
    assert r.status_code == 401 and "закрыт" not in r.json()["detail"]


def test_removal_lifts_isolation(api, client, corp):
    api.send(corp["h_ext"], [corp["emp"]], "жми http://evil-phish.example/login")
    assert deps.isolation_store.is_isolated(corp["emp"])
    assert _remove(client, corp, "emp", corp["h_owner"]).status_code == 200
    assert not deps.isolation_store.is_isolated(corp["emp"])


# --------- Кто кого может исключить ---------

def test_employee_cannot_remove(client, corp):
    assert _remove(client, corp, "emp2", corp["h_emp"]).status_code == 403


def test_owner_cannot_be_removed_or_leave(client, corp):
    client.put(f"/orgs/{corp['org']}/deputy", json={"user_id": corp["emp"]}, headers=corp["h_owner"])
    assert _remove(client, corp, "owner", corp["h_emp"]).status_code == 403
    assert client.post(f"/orgs/{corp['org']}/leave", headers=corp["h_owner"]).status_code == 403


def test_no_decision_about_self_via_remove(client, corp):
    assert _remove(client, corp, "owner", corp["h_owner"]).status_code == 403


def test_officer_cannot_remove_officer_deputy_can(client, corp):
    org = corp["org"]
    client.post(f"/orgs/{org}/officers", json={"user_id": corp["emp"]}, headers=corp["h_owner"])
    client.post(f"/orgs/{org}/officers", json={"user_id": corp["emp2"]}, headers=corp["h_owner"])
    assert _remove(client, corp, "emp2", corp["h_emp"]).status_code == 403

    client.put(f"/orgs/{org}/deputy", json={"user_id": corp["emp"]}, headers=corp["h_owner"])
    assert _remove(client, corp, "emp2", corp["h_emp"]).status_code == 200
    with db.transaction() as conn:
        row = conn.execute(
            "SELECT rc.old_role, rc.new_role, rc.changed_by FROM role_changes rc "
            "JOIN memberships m ON m.membership_id = rc.membership_id "
            "WHERE m.user_id = %s ORDER BY rc.changed_at DESC LIMIT 1",
            (corp["emp2"],),
        ).fetchone()
    assert (row["old_role"], row["new_role"], row["changed_by"]) == (
        "security_officer", "member", corp["emp"]), "снятие роли записано в журнал"


def test_only_owner_removes_deputy_and_deputy_is_revoked(client, corp):
    org = corp["org"]
    client.post(f"/orgs/{org}/officers", json={"user_id": corp["emp2"]}, headers=corp["h_owner"])
    client.put(f"/orgs/{org}/deputy", json={"user_id": corp["emp"]}, headers=corp["h_owner"])
    assert _remove(client, corp, "emp", corp["h_emp2"]).status_code == 403
    assert _remove(client, corp, "emp", corp["h_owner"]).status_code == 200
    assert client.get(f"/orgs/{org}/deputy", headers=corp["h_owner"]).json()["user_id"] is None


# --------- Выход ---------

def test_employee_leaves(client, corp):
    r = client.post(f"/orgs/{corp['org']}/leave", headers=corp["h_emp"])
    assert r.status_code == 200 and r.json()["self_initiated"] is True
    assert client.get("/auth/me", headers=corp["h_emp"]).status_code == 401
    assert corp["emp"] not in _member_ids(client, corp)


def test_isolated_cannot_leave(api, client, corp):
    api.send(corp["h_ext"], [corp["emp"]], "жми http://evil-phish.example/login")
    assert client.post(f"/orgs/{corp['org']}/leave", headers=corp["h_emp"]).status_code == 403
    assert corp["emp"] in _member_ids(client, corp)


# --------- Отмена ---------

def test_restore_within_window(api, client, corp):
    api.send(corp["h_emp"], [corp["emp2"]], "договорённость")
    _remove(client, corp, "emp", corp["h_owner"])
    r = client.post(f"/orgs/{corp['org']}/members/{corp['emp']}/restore", headers=corp["h_owner"])
    assert r.status_code == 200 and r.json()["role"] == "member" and r.json()["status"] == "approved"

    r = _login(client, "emp@corp.com")
    assert r.status_code == 200
    h = {"Authorization": f"Bearer {r.json()['token']}"}
    assert [m["text"] for m in api.inbox(h)] == ["договорённость"], "переписка на месте"
    assert client.get(f"/orgs/{corp['org']}/removals", headers=corp["h_owner"]).json()["removals"] == []


def test_restore_rights_follow_former_role(client, corp):
    """Офицера, исключённого владельцем, другой офицер вернуть не может."""
    org = corp["org"]
    client.post(f"/orgs/{org}/officers", json={"user_id": corp["emp"]}, headers=corp["h_owner"])
    client.post(f"/orgs/{org}/officers", json={"user_id": corp["emp2"]}, headers=corp["h_owner"])
    _remove(client, corp, "emp", corp["h_owner"])
    assert client.post(f"/orgs/{org}/members/{corp['emp']}/restore", headers=corp["h_emp2"]).status_code == 403
    assert client.post(f"/orgs/{org}/members/{corp['emp']}/restore", headers=corp["h_owner"]).status_code == 200


def test_restore_impossible_after_deadline(client, corp):
    _remove(client, corp, "emp", corp["h_owner"])
    _make_due(corp["emp"])
    r = client.post(f"/orgs/{corp['org']}/members/{corp['emp']}/restore", headers=corp["h_owner"])
    assert r.status_code == 400


def test_removed_again_after_restore_keeps_history(client, corp):
    org = corp["org"]
    _remove(client, corp, "emp", corp["h_owner"])
    client.post(f"/orgs/{org}/members/{corp['emp']}/restore", headers=corp["h_owner"])
    assert _remove(client, corp, "emp", corp["h_owner"]).status_code == 200
    with db.transaction() as conn:
        n = conn.execute(
            "SELECT count(*) AS n FROM membership_removals WHERE user_id = %s", (corp["emp"],),
        ).fetchone()["n"]
    assert n == 2


# --------- Стирание через 7 дней ---------

@pytest.fixture
def busy_emp(api, client, corp):
    """emp переписывается с emp2 (с вложением), состоит в группе, держит
    удержанное сообщение и адресную книгу; его вердикт по модерации уже в
    журнале."""
    rival, _ = api.register("x@rival.com")
    client.post(f"/orgs/{corp['org']}/watchlist", json={"domain": "rival.com"}, headers=corp["h_owner"])
    decided = api.send(corp["h_emp"], [rival], "разобранное").json()["hold_id"]
    client.post(f"/moderation/{decided}/reject", headers=corp["h_owner"])
    open_hold = api.send(corp["h_emp"], [rival], "висящее").json()["hold_id"]

    api.send(corp["h_emp"], [corp["emp2"]], "от emp", files=[("files", ("a.txt", b"data", "text/plain"))])
    api.send(corp["h_emp2"], [corp["emp"]], "для emp")
    api.send(corp["h_owner"], [corp["emp"], corp["emp2"]], "группа")
    api.send(corp["h_owner"], [corp["emp2"]], "без emp")
    client.post("/contacts/sync", json={"contacts": [{"name": "Друг", "email": "friend@x.com"}]},
                headers=corp["h_emp"])
    client.post("/contacts/sync", json={"contacts": [{"name": "Emp", "email": "emp@corp.com"}]},
                headers=corp["h_emp2"])
    return {**corp, "rival": rival, "open_hold": open_hold}


def test_nothing_erased_before_deadline(client, busy_emp):
    _remove(client, busy_emp, "emp", busy_emp["h_owner"])
    assert deps.offboarding.erase_due() == 0
    texts = [m["text"] for m in client.get("/messages/inbox", headers=busy_emp["h_emp2"]).json()["messages"]]
    assert "от emp" in texts


def test_erase_after_deadline(api, client, busy_emp):
    c = busy_emp
    _remove(client, c, "emp", c["h_owner"])
    with db.transaction() as conn:
        decisions_before = conn.execute("SELECT count(*) AS n FROM moderation_decisions").fetchone()["n"]
        dlp_before = conn.execute(
            "SELECT count(*) AS n FROM dlp_event_records WHERE subject_user_id = %s", (c["emp"],),
        ).fetchone()["n"]
    _make_due(c["emp"])
    assert deps.offboarding.erase_due() == 1

    # Переписка стёрта у всех участников; чужая переписка без него — на месте.
    assert [m["text"] for m in api.inbox(c["h_emp2"])] == ["без emp"]
    with db.transaction() as conn:
        rows = conn.execute(
            "SELECT m.text, m.content_purged_at FROM messages m WHERE m.sender_id = %s "
            "OR EXISTS (SELECT 1 FROM message_recipients r WHERE r.message_id = m.message_id "
            "AND r.recipient_id = %s)",
            (c["emp"], c["emp"]),
        ).fetchall()
        attachments = conn.execute(
            "SELECT a.content, a.purged_at FROM attachments a JOIN messages m USING (message_id) "
            "WHERE m.sender_id = %s", (c["emp"],),
        ).fetchall()
        user = conn.execute("SELECT * FROM users WHERE user_id = %s", (c["emp"],)).fetchone()
        decisions_after = conn.execute("SELECT count(*) AS n FROM moderation_decisions").fetchone()["n"]
        dlp_after = conn.execute(
            "SELECT count(*) AS n FROM dlp_event_records WHERE subject_user_id = %s", (c["emp"],),
        ).fetchone()["n"]
        own_contacts = conn.execute(
            "SELECT count(*) AS n FROM contacts WHERE owner_user_id = %s", (c["emp"],),
        ).fetchone()["n"]
        linked = conn.execute(
            "SELECT count(*) AS n FROM contacts WHERE linked_user_id = %s", (c["emp"],),
        ).fetchone()["n"]
    assert rows and all(r["text"] is None and r["content_purged_at"] for r in rows)
    assert attachments and all(a["content"] is None and a["purged_at"] for a in attachments)

    # Висевшее удержание закрыто, в очереди его нет.
    assert c["open_hold"] not in [
        p["hold_id"] for p in client.get("/moderation/pending", headers=c["h_owner"]).json()["pending"]
    ]

    # Данные аккаунта стёрты, журналы — нет.
    assert user["erased_at"] is not None and user["name"] == "" and user["password_hash"] == ""
    assert "emp@corp.com" not in user["email"]
    assert decisions_after == decisions_before
    assert dlp_after == dlp_before
    assert own_contacts == 0 and linked == 0

    # Войти нельзя; адрес свободен; писать стёртому — как несуществующему.
    assert _login(client, "emp@corp.com").status_code == 401
    assert client.post("/auth/register", json={"email": "emp@corp.com", "password": PASSWORD, "device_key": DEVICE_KEY}).status_code == 200
    assert api.send(c["h_emp2"], [c["emp"]], "ау").status_code == 400
    assert client.get(f"/orgs/{c['org']}/removals", headers=c["h_owner"]).json()["removals"] == []


def test_restored_member_not_erased(client, busy_emp):
    _remove(client, busy_emp, "emp", busy_emp["h_owner"])
    client.post(f"/orgs/{busy_emp['org']}/members/{busy_emp['emp']}/restore", headers=busy_emp["h_owner"])
    with db.transaction() as conn:
        conn.execute("UPDATE membership_removals SET erase_after = now() - interval '1 second'")
    assert deps.offboarding.erase_due() == 0
