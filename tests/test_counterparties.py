"""Доверенные контрагенты (mimir_external_counterparty_v1.md §3)."""

from api import deps
from core import db


def _add(client, corp, name="ООО Поставщик", contacts=None, headers=None):
    return client.post(
        f"/orgs/{corp['org']}/counterparties",
        json={"name": name, "contacts": contacts or []},
        headers=headers or corp["h_owner"],
    )


def test_officer_adds_counterparty_with_contacts(client, corp):
    r = _add(client, corp, contacts=[
        {"email": "Petrov@Supplier.ru", "name": "Петров"},
        {"email": "ivanov@gmail.com", "name": "Иванов"},
    ])
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["name"] == "ООО Поставщик"
    assert [c["email"] for c in body["contacts"]] == ["petrov@supplier.ru", "ivanov@gmail.com"], \
        "адрес нормализуется; публичный домен как точный адрес — можно"

    listed = client.get(f"/orgs/{corp['org']}/counterparties", headers=corp["h_owner"]).json()
    assert len(listed["counterparties"]) == 1
    assert len(listed["counterparties"][0]["contacts"]) == 2


def test_only_officer_sees_and_manages(api, client, corp):
    cp = _add(client, corp, contacts=[{"email": "petrov@supplier.ru"}]).json()
    base = f"/orgs/{corp['org']}/counterparties"
    for headers in (corp["h_emp"], corp["h_ext"]):
        assert client.get(base, headers=headers).status_code == 403, "список видит только офицер"
        assert _add(client, corp, headers=headers).status_code == 403
        assert client.delete(f"{base}/{cp['counterparty_id']}", headers=headers).status_code == 403
        assert client.post(f"{base}/{cp['counterparty_id']}/contacts",
                           json={"email": "x@y.ru"}, headers=headers).status_code == 403

    _, h_other = api.register("boss@other.com")
    other_org = api.create_org(h_other, "Other")
    assert client.get(base, headers=h_other).status_code == 403, "офицер чужой организации"
    assert client.get(f"/orgs/{other_org}/counterparties", headers=h_other).json() == \
        {"counterparties": []}, "списки организаций не пересекаются"


def test_one_active_trust_per_address(api, client, corp):
    assert _add(client, corp, contacts=[{"email": "petrov@supplier.ru"}]).status_code == 200
    dup = _add(client, corp, name="Другой", contacts=[{"email": "PETROV@supplier.ru"}])
    assert dup.status_code == 400 and "уже внесён" in dup.json()["detail"]
    assert len(client.get(f"/orgs/{corp['org']}/counterparties", headers=corp["h_owner"])
               .json()["counterparties"]) == 1, "при ошибке не внесено ничего"

    _, h_other = api.register("boss@other.com")
    other_org = api.create_org(h_other, "Other")
    r = client.post(f"/orgs/{other_org}/counterparties",
                    json={"name": "Тот же поставщик", "contacts": [{"email": "petrov@supplier.ru"}]},
                    headers=h_other)
    assert r.status_code == 200, "в другой организации — своё доверие"


def test_empty_name_rejected(client, corp):
    assert _add(client, corp, name="").status_code == 422
    assert _add(client, corp, name="   ").status_code == 400


def test_revoke_contact_and_readd(client, corp):
    cp = _add(client, corp, contacts=[{"email": "petrov@supplier.ru"}]).json()
    base = f"/orgs/{corp['org']}/counterparties/{cp['counterparty_id']}"
    contact_id = cp["contacts"][0]["contact_id"]

    assert client.delete(f"{base}/contacts/{contact_id}", headers=corp["h_owner"]).status_code == 200
    assert client.delete(f"{base}/contacts/{contact_id}", headers=corp["h_owner"]).status_code == 404
    listed = client.get(f"/orgs/{corp['org']}/counterparties", headers=corp["h_owner"]).json()
    assert listed["counterparties"][0]["contacts"] == []

    r = client.post(f"{base}/contacts", json={"email": "petrov@supplier.ru", "name": "Петров"},
                    headers=corp["h_owner"])
    assert r.status_code == 200, "отозванного можно внести снова"
    with db.transaction() as conn:
        rows = conn.execute("SELECT revoked_at FROM trusted_contacts ORDER BY added_at").fetchall()
    assert [r["revoked_at"] is None for r in rows] == [False, True], "мягкое удаление: история осталась"


def test_revoke_counterparty_revokes_its_contacts(client, corp):
    cp = _add(client, corp, contacts=[{"email": "a@supplier.ru"}, {"email": "b@supplier.ru"}]).json()
    base = f"/orgs/{corp['org']}/counterparties/{cp['counterparty_id']}"
    assert client.delete(base, headers=corp["h_owner"]).status_code == 200
    assert client.get(f"/orgs/{corp['org']}/counterparties", headers=corp["h_owner"]).json() == \
        {"counterparties": []}
    assert client.post(f"{base}/contacts", json={"email": "c@supplier.ru"},
                       headers=corp["h_owner"]).status_code == 404, "в отозванного не добавить"
    with db.transaction() as conn:
        n = conn.execute("SELECT count(*) AS n FROM trusted_contacts WHERE revoked_at IS NOT NULL").fetchone()["n"]
    assert n == 2


def test_trusted_only_with_verified_account(api, client, corp):
    """Окно «внесли адрес — человек ещё не зарегистрировался» закрыто:
    доверие действует только для подтверждённого аккаунта (Б15)."""
    _add(client, corp, contacts=[{"email": "petrov@supplier.ru"}])
    org = corp["org"]
    assert not deps.counterparties_store.is_trusted(org, "petrov@supplier.ru"), "аккаунта ещё нет"

    _, h = api.register("petrov@supplier.ru", verify=False)
    assert not deps.counterparties_store.is_trusted(org, "petrov@supplier.ru"), "не подтвердил email"

    from tests.conftest import fake_mailer
    client.post("/auth/verify-email", json={"code": fake_mailer.codes["petrov@supplier.ru"]}, headers=h)
    assert deps.counterparties_store.is_trusted(org, "PETROV@supplier.ru")
    assert not deps.counterparties_store.is_trusted(org, "sidorov@supplier.ru"), \
        "доверие лицам, а не домену"


def test_revoked_is_not_trusted(api, client, corp):
    api.register("petrov@supplier.ru")
    cp = _add(client, corp, contacts=[{"email": "petrov@supplier.ru"}]).json()
    assert deps.counterparties_store.is_trusted(corp["org"], "petrov@supplier.ru")
    client.delete(f"/orgs/{corp['org']}/counterparties/{cp['counterparty_id']}", headers=corp["h_owner"])
    assert not deps.counterparties_store.is_trusted(corp["org"], "petrov@supplier.ru")
