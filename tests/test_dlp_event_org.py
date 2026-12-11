"""Б22: снимок организации в DLP-событиях (миграция 009).

ANOMALY-сводка показывает события организации офицера по снимку org_id
на момент проверки, а не по текущему членству: события исключённого
видны 7 дней, пока аккаунт не стёрт (Б19)."""

from api import deps
from core import db

MARKER = "направляю проект, договор № 15"


def _summary_ids(client, headers):
    r = client.get("/moderation/anomaly-summary", headers=headers)
    assert r.status_code == 200, r.text
    return [s["user_id"] for s in r.json()["summary"]]


def _anomaly_from_emp(api, client, corp):
    petrov, _ = api.register("petrov@supplier.ru")
    client.post(f"/orgs/{corp['org']}/counterparties",
                json={"name": "Поставщик", "contacts": [{"email": "petrov@supplier.ru"}]},
                headers=corp["h_owner"])
    r = api.send(corp["h_emp"], [petrov], MARKER)
    assert "hold_id" not in r.json(), r.text
    return r.json()["message_id"]


def test_event_carries_org_snapshot(api, client, corp):
    message_id = _anomaly_from_emp(api, client, corp)
    events = deps.dlp_events_store.list_for_message(message_id)
    assert events and all(e.org_id == corp["org"] for e in events)


def test_incoming_event_carries_recipient_org(api, corp):
    r = api.send(corp["h_ext"], [corp["emp"]], "привет")
    events = deps.dlp_events_store.list_for_message(r.json()["message_id"])
    assert [(e.subject_user_id, e.org_id) for e in events] == [(corp["emp"], corp["org"])]


def test_removed_member_stays_in_summary_until_erased(api, client, corp):
    _anomaly_from_emp(api, client, corp)
    assert corp["emp"] in _summary_ids(client, corp["h_owner"])

    client.post(f"/orgs/{corp['org']}/members/{corp['emp']}/remove", headers=corp["h_owner"])
    assert corp["emp"] in _summary_ids(client, corp["h_owner"]), "7 дней на разбор"

    with db.transaction() as conn:
        conn.execute("UPDATE membership_removals SET erase_after = now() - interval '1 second'")
    deps.offboarding.erase_due()
    assert corp["emp"] not in _summary_ids(client, corp["h_owner"])
    assert deps.dlp_events_store.list_for_subject(corp["emp"]), "события в журнале остаются"


def test_other_org_officer_does_not_see_summary(api, client, corp):
    _anomaly_from_emp(api, client, corp)
    _, h_other = api.register("boss@other.com")
    api.create_org(h_other, "Other")
    assert _summary_ids(client, h_other) == []
