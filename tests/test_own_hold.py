"""Б16: своё удержанное сообщение разбирает не отправитель.

Правило (api/deps.hold_decision_denial):
  - отправитель не одобряет, не отклоняет, не открывает вложения своего
    удержанного сообщения и не видит его в очереди;
  - удержанное сообщение обычного сотрудника разбирает security_officer;
  - удержанное сообщение офицера/владельца/заместителя разбирает другой
    офицер, а также владелец или заместитель (даже не будучи офицером);
  - если разобрать некому — сообщение висит до назначения.
"""

import pytest


@pytest.fixture
def rival(api, client, corp):
    user, headers = api.register("x@rival.com")
    client.post(f"/orgs/{corp['org']}/watchlist", json={"domain": "rival.com"}, headers=corp["h_owner"])
    corp["h_rival"] = headers
    return user


def _hold(api, headers, rival, text="секрет", files=None):
    r = api.send(headers, [rival], text, files=files)
    assert r.status_code == 200, r.text
    hold_id = r.json()["hold_id"]
    assert hold_id
    return hold_id


def _queue(client, headers):
    return [p["hold_id"] for p in client.get("/moderation/pending", headers=headers).json()["pending"]]


def test_sole_officer_owner_cannot_resolve_own_hold(api, client, corp, rival):
    """Владелец — единственный офицер. Своё удержанное он не видит и не разбирает."""
    hold = _hold(api, corp["h_owner"], rival)
    assert hold not in _queue(client, corp["h_owner"])
    for action in ("approve", "reject"):
        r = client.post(f"/moderation/{hold}/{action}", headers=corp["h_owner"])
        assert r.status_code == 403
        assert "не отправитель" in r.json()["detail"]
    # Без заместителя и второго офицера сообщение висит, никто его не видит.
    assert hold not in _queue(client, corp["h_emp"])


def test_own_hold_attachment_hidden_from_sender(api, client, corp, rival):
    hold = _hold(api, corp["h_owner"], rival, files=[("files", ("a.txt", b"data", "text/plain"))])
    client.put(f"/orgs/{corp['org']}/deputy", json={"user_id": corp["emp"]}, headers=corp["h_owner"])
    pending = client.get("/moderation/pending", headers=corp["h_emp"]).json()["pending"]
    att = next(p for p in pending if p["hold_id"] == hold)["message"]["attachments"][0]["attachment_id"]
    assert client.get(f"/moderation/{hold}/attachments/{att}", headers=corp["h_owner"]).status_code == 404
    assert client.get(f"/moderation/{hold}/attachments/{att}", headers=corp["h_emp"]).status_code == 200


def test_deputy_resolves_owner_hold_even_without_officer_role(api, client, corp, rival):
    hold = _hold(api, corp["h_owner"], rival)
    client.put(f"/orgs/{corp['org']}/deputy", json={"user_id": corp["emp"]}, headers=corp["h_owner"])
    assert hold in _queue(client, corp["h_emp"])
    assert client.post(f"/moderation/{hold}/approve", headers=corp["h_emp"]).status_code == 200
    assert len(api.inbox(corp["h_rival"])) == 1


def test_second_officer_resolves_first_officer_hold(api, client, corp, rival):
    org = corp["org"]
    client.post(f"/orgs/{org}/officers", json={"user_id": corp["emp2"]}, headers=corp["h_owner"])
    hold = _hold(api, corp["h_emp2"], rival)
    assert hold not in _queue(client, corp["h_emp2"])
    assert client.post(f"/moderation/{hold}/reject", headers=corp["h_emp2"]).status_code == 403
    assert hold in _queue(client, corp["h_owner"])
    assert client.post(f"/moderation/{hold}/reject", headers=corp["h_owner"]).status_code == 200


def test_non_officer_deputy_resolves_officer_hold(api, client, corp, rival):
    """Удержанное офицера emp2 разбирает заместитель emp, не будучи офицером."""
    org = corp["org"]
    client.post(f"/orgs/{org}/officers", json={"user_id": corp["emp2"]}, headers=corp["h_owner"])
    client.put(f"/orgs/{org}/deputy", json={"user_id": corp["emp"]}, headers=corp["h_owner"])
    hold = _hold(api, corp["h_emp2"], rival)
    assert hold in _queue(client, corp["h_emp"])
    assert client.post(f"/moderation/{hold}/approve", headers=corp["h_emp"]).status_code == 200


def test_officer_still_resolves_employee_holds(api, client, corp, rival):
    hold = _hold(api, corp["h_emp"], rival)
    assert hold in _queue(client, corp["h_owner"])
    assert client.post(f"/moderation/{hold}/approve", headers=corp["h_owner"]).status_code == 200


def test_non_officer_deputy_cannot_resolve_employee_hold(api, client, corp, rival):
    client.put(f"/orgs/{corp['org']}/deputy", json={"user_id": corp["emp"]}, headers=corp["h_owner"])
    hold = _hold(api, corp["h_emp2"], rival)
    assert hold not in _queue(client, corp["h_emp"])
    r = client.post(f"/moderation/{hold}/approve", headers=corp["h_emp"])
    assert r.status_code == 403
    assert "security_officer" in r.json()["detail"]
