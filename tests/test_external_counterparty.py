"""Внешний и доверенный контрагент в DLP (аудит Б1,
mimir_external_counterparty_v1.md §2, §4).

Признак «внешний» включает два правила, оба на исходящие:
- маркер конфиденциальности + внешний -> THREAT (удержание);
- вложение + внешний + нет в контактах -> ANOMALY.
Доверенному внешнему: маркер -> ANOMALY, «новый внешний» и «личная
почта» не срабатывают, остальные правила — как обычно.
"""

from api import deps
from core import db
from core.message_parser import DEFAULT_LOOKUPS, RawMessage, parse_raw_message

MARKER = "направляю проект, договор № 15"
DOCX = [("files", ("contract.docx", b"PK-document", "application/octet-stream"))]


def _events(message_id):
    return [e for e in deps.dlp_events_store.list_for_message(message_id) if not e.is_incoming]


def _grant_legit(client, corp, user):
    r = client.post(f"/orgs/{corp['org']}/access/legitimate", json={"user_id": user},
                    headers=corp["h_owner"])
    assert r.status_code == 200, r.text


def _trust(client, corp, email, name="Контрагент"):
    r = client.post(f"/orgs/{corp['org']}/counterparties",
                    json={"name": name, "contacts": [{"email": email}]}, headers=corp["h_owner"])
    assert r.status_code == 200, r.text
    return r.json()


def _all_reasons(message_id):
    return [reason for e in _events(message_id) for reason in e.threat_reasons + e.anomaly_reasons]


# --------- Кто внутренний ---------

def test_marker_to_colleague_is_not_a_leak(api, corp):
    r = api.send(corp["h_emp"], [corp["emp2"]], MARKER)
    assert "hold_id" not in r.json(), r.text
    (event,) = _events(r.json()["message_id"])
    assert event.event.counterparty_external is False
    assert event.level.value == "normal"


def test_marker_to_external_is_held(api, corp):
    rival, _ = api.register("x@rival.com")
    r = api.send(corp["h_emp"], [rival], MARKER)
    assert r.json()["status"] == "pending_moderation", r.text
    assert "маркер конфиденциальности в исходящем сообщении внешнему контрагенту" \
        in r.json()["threat_reasons"]


def test_pending_applicant_is_external(api, client, corp):
    newbie, h_newbie = api.register("newbie@corp.com")
    client.post(f"/orgs/{corp['org']}/join", headers=h_newbie)  # заявка не одобрена
    r = api.send(corp["h_emp"], [newbie], MARKER)
    assert r.json()["status"] == "pending_moderation", "заявка pending — ещё не свой"


def test_member_of_another_org_with_same_domain_is_external(api, corp):
    """Домен почты ничего не значит: свой — только одобренный член ЭТОЙ
    организации."""
    boss, h_boss = api.register("boss@corp.com")
    api.create_org(h_boss, "Другая Corp")
    r = api.send(corp["h_emp"], [boss], MARKER)
    assert r.json()["status"] == "pending_moderation"


def test_isolated_colleague_stays_internal(api, corp):
    rival, h_rival = api.register("x@rival.com")
    api.send(h_rival, [corp["emp2"]], "срочно http://evil.example/login")  # emp2 изолирован
    r = api.send(corp["h_emp"], [corp["emp2"]], MARKER)
    assert "hold_id" not in r.json(), "изоляция ограничивает действия, а не делает чужим"


def test_group_message_held_as_a_whole(api, corp):
    rival, _ = api.register("x@rival.com")
    r = api.send(corp["h_emp"], [corp["emp2"], rival], MARKER)
    assert r.json()["status"] == "pending_moderation"
    assert api.inbox(corp["h_emp2"]) == [], "коллега тоже не получает — удержано целиком"


def test_default_lookup_is_external():
    """Источник «внутренний» не подключён -> «внешний»: лишняя тревога
    лучше молчаливого пропуска."""
    raw = RawMessage(
        sender_address="emp@corp.com", recipient_addresses=["colleague@corp.com"],
        employee_address="emp@corp.com", text=MARKER, attachments=[],
    )
    (event,) = parse_raw_message(raw, DEFAULT_LOOKUPS)
    assert event.counterparty_external is True
    assert event.counterparty_trusted is False


# --------- Доверенный контрагент ---------

def test_marker_to_trusted_is_anomaly_not_hold(api, client, corp):
    petrov, _ = api.register("petrov@supplier.ru")
    _trust(client, corp, "petrov@supplier.ru")
    r = api.send(corp["h_emp"], [petrov], MARKER)
    assert "hold_id" not in r.json(), r.text
    (event,) = _events(r.json()["message_id"])
    assert event.event.counterparty_external and event.event.counterparty_trusted
    assert event.level.value == "anomaly"
    assert event.anomaly_reasons == [
        "маркер конфиденциальности в исходящем сообщении доверенному контрагенту"
    ]


def test_trusted_person_on_gmail_gets_documents(api, client, corp):
    """Доверенное физлицо на публичном домене: документ с маркером —
    одна ANOMALY, не две (личная почта и «новый внешний» не срабатывают)."""
    ivanov, _ = api.register("ivanov@gmail.com")
    _trust(client, corp, "ivanov@gmail.com", "ИП Иванов")
    _grant_legit(client, corp, corp["emp"])
    r = api.send(corp["h_emp"], [ivanov], MARKER, files=DOCX)
    assert "hold_id" not in r.json(), r.text
    assert _all_reasons(r.json()["message_id"]) == [
        "маркер конфиденциальности в исходящем сообщении доверенному контрагенту"
    ]


def test_same_gmail_not_trusted_is_held(api, client, corp):
    ivanov, _ = api.register("ivanov@gmail.com")
    _grant_legit(client, corp, corp["emp"])
    r = api.send(corp["h_emp"], [ivanov], MARKER, files=DOCX)
    assert r.json()["status"] == "pending_moderation"
    held = deps.moderation_store.get(r.json()["hold_id"]).message
    reasons = _all_reasons(held.message_id)
    assert "маркер конфиденциальности в исходящем сообщении внешнему контрагенту" in reasons
    assert "вложение отправлено на личный (некорпоративный) адрес" in reasons
    assert "вложение отправлено новому внешнему контрагенту" in reasons


def test_trusted_still_escalates_with_a_second_signal(api, client, corp):
    """Доверие — не слепой канал: маркер (ANOMALY) + нет легитимного
    доступа (ANOMALY) = THREAT."""
    petrov, _ = api.register("petrov@supplier.ru")
    _trust(client, corp, "petrov@supplier.ru")
    r = api.send(corp["h_emp"], [petrov], MARKER, files=DOCX)  # гранта нет
    assert r.json()["status"] == "pending_moderation"
    assert set(r.json()["threat_reasons"]) == {
        "маркер конфиденциальности в исходящем сообщении доверенному контрагенту",
        "исходящее вложение без зафиксированного легитимного доступа к данным",
    }


def test_new_external_rule_skips_trusted(api, client, corp):
    petrov, _ = api.register("petrov@supplier.ru")
    sidorov, _ = api.register("sidorov@supplier.ru")
    _trust(client, corp, "petrov@supplier.ru")
    _grant_legit(client, corp, corp["emp"])

    trusted = api.send(corp["h_emp"], [petrov], "файл", files=DOCX).json()
    assert _all_reasons(trusted["message_id"]) == []

    same_domain = api.send(corp["h_emp"], [sidorov], "файл", files=DOCX).json()
    assert _all_reasons(same_domain["message_id"]) == [
        "вложение отправлено новому внешнему контрагенту"
    ], "доверие выдано лицу, а не домену"


def test_revoked_trust_returns_to_threat(api, client, corp):
    petrov, _ = api.register("petrov@supplier.ru")
    cp = _trust(client, corp, "petrov@supplier.ru")
    assert "hold_id" not in api.send(corp["h_emp"], [petrov], MARKER).json()
    client.delete(f"/orgs/{corp['org']}/counterparties/{cp['counterparty_id']}", headers=corp["h_owner"])
    assert api.send(corp["h_emp"], [petrov], MARKER).json()["status"] == "pending_moderation"


def test_incoming_records_trusted_flag_for_dataset(api, client, corp):
    petrov, h_petrov = api.register("petrov@supplier.ru")
    _trust(client, corp, "petrov@supplier.ru")
    r = api.send(h_petrov, [corp["emp"]], "добрый день")
    (incoming,) = [e for e in deps.dlp_events_store.list_for_message(r.json()["message_id"])
                   if e.is_incoming]
    assert incoming.event.counterparty_external and incoming.event.counterparty_trusted


def test_dataset_view_has_trusted_column(api, client, corp):
    petrov, _ = api.register("petrov@supplier.ru")
    _trust(client, corp, "petrov@supplier.ru")
    api.send(corp["h_emp"], [petrov], MARKER)
    with db.transaction() as conn:
        row = conn.execute(
            "SELECT counterparty_external, counterparty_trusted, label FROM dlp_dataset "
            "WHERE NOT is_incoming"
        ).fetchone()
        boundary = conn.execute(
            "SELECT applied_at FROM schema_migrations WHERE version = '007_counterparty_trusted'"
        ).fetchone()
    assert row["counterparty_external"] and row["counterparty_trusted"]
    assert boundary is not None, "граница достоверности старых записей — время миграции 007"
