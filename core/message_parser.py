"""
core/message_parser.py — парсер "сырое сообщение мессенджера" -> DLPEvent(-ы).

Реализует контракт RawMessage, зафиксированный при обсуждении архитектуры
(см. mimir_architecture_v2.md, раздел 7): парсер не зависит от того, как
именно слой 1 (транспорт) хранит сообщения внутри себя — только от этого
контракта. Когда транспортный слой будет реализован полностью, он обязан
уметь превращать своё внутреннее сообщение в RawMessage перед вызовом
parse_raw_message().

Признаки, зависящие от трёх баз, зафиксированных как долг в
mimir_architecture_v2.md §7 (список наблюдаемых доменов, реестр
устройств, роли доступа) — подставляются нейтральным значением 0/False
ТОЛЬКО когда соответствующий стор не подключён к ParserLookups (нет
org_id в точке вызова; standalone-аккаунты без организации до парсера
не доходят вообще — мост их отсекает, Р4/Р5) — см. make_lookups_from_watchlist_store()/
make_lookups_from_access_store() ниже и core/message_bridge._lookups_for().
Статус на 2026-09-16: watchlist доменов (core/watchlist_store.py) и
устройства+роли (core/access_store.py) реализованы и подключены — долг
по ним закрыт минимально, как и планировалось (mimir_architecture_v2.md
§7: "продукт не выходит в реальную эксплуатацию, пока эти базы не готовы
хотя бы в минимальном виде"). HR-справочник (near_termination,
on_official_leave — блок 3) по-прежнему не реализован, решение
2026-09-01 (MIMIR_development_plan.md) — отложен за пилот, не блокирует.

Групповые сообщения: один RawMessage с несколькими получателями порождает
по одному DLPEvent на каждого получателя-контрагента (кроме самого
сотрудника, если он есть среди адресатов) — так каждый контрагент
оценивается отдельно, а не "усредняется" в одно событие.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable

from core.dlp_features import AttachmentCategory, DLPEvent

# ---------------------------------------------------------------------------
# Контракт входных данных
# ---------------------------------------------------------------------------


@dataclass
class RawAttachment:
    filename: str
    content: bytes | None = None  # если недоступно — используем size_bytes
    size_bytes: int | None = None

    def resolved_size(self) -> int:
        if self.content is not None:
            return len(self.content)
        return self.size_bytes or 0


@dataclass
class RawMessage:
    sender_address: str
    recipient_addresses: list[str]
    employee_address: str  # фиксированная точка отсчёта — какая сторона сотрудник
    text: str = ""
    attachments: list[RawAttachment] = field(default_factory=list)
    sent_at: datetime = field(default_factory=datetime.now)
    device_id: str | None = None
    """Устройство СОТРУДНИКА (employee_address), а не устройство "стороны,
    которая физически прислала этот RawMessage" — для исходящих это одно и
    то же (сотрудник и есть отправитель), но для входящих это НЕ device_id
    отправителя-контрагента (см. core/message_bridge.py: там сознательно
    не пробрасывается Message.device_id во входящую проверку, потому что
    там device_id принадлежит атакующему/контрагенту, а не получателю-
    сотруднику, чьё устройство единственное имеет смысл проверять на
    регистрацию). None — данных нет (клиент не прислал/не применимо для
    этого направления) -> признак остаётся нейтральным, см.
    parse_raw_message() ниже, а не трактуется как "не зарегистрировано"."""


# ---------------------------------------------------------------------------
# Внешние проверки (lookups) — точки расширения под будущие базы данных.
# По умолчанию все, кроме известности контакта, возвращают "нет данных" (0).
# ---------------------------------------------------------------------------


@dataclass
class ParserLookups:
    """Функции проверки, зависящие от баз данных, которых частично ещё нет.

    Дефолты соответствуют решению "0 до готовности баз" — см. docstring
    модуля. Реальные реализации подключаются извне (см.
    make_lookups_from_contacts_store/make_lookups_from_watchlist_store/
    make_lookups_from_access_store, make_lookups_from_membership,
    make_lookups_from_counterparties_store ниже).

    is_internal_employee по умолчанию — «ВНЕШНИЙ» (False): если источник
    забыли подключить, система лишний раз тревожит, а не молча
    пропускает утечку («при сомнении — вне», mimir_dlp_features_v1.md;
    mimir_external_counterparty_v1.md §2). До 2026-11-26 было наоборот —
    заглушка «внутри», и правила против утечки наружу не срабатывали
    никогда (аудит Б1).
    """

    is_known_contact: Callable[[str], bool] = lambda address: False
    is_internal_employee: Callable[[str], bool] = lambda address: False  # «при сомнении — вне»
    is_trusted_counterparty: Callable[[str], bool] = lambda address: False  # нейтрален, если counterparties_store не подключён
    is_domain_watchlisted: Callable[[str], bool] = lambda domain: False  # нейтрален, если watchlist_store не подключён (см. core/watchlist_store.py)
    is_link_whitelisted: Callable[[str], bool] = lambda domain: True  # нейтрален, если watchlist_store не подключён
    is_device_registered: Callable[[str], bool] = lambda device_id: True  # нейтрален, если access_store не подключён (см. core/access_store.py)
    has_legitimate_access: Callable[[str, str], bool] = lambda user, resource: True  # нейтрален, если access_store не подключён
    has_elevated_rights: Callable[[str], bool] = lambda user: False  # нейтрален, если access_store не подключён


def make_lookups_from_contacts_store(contacts_store, owner_user_id: str) -> ParserLookups:
    """Единственная уже существующая реальная проверка — известность контакта
    через core/contacts_store.py. Остальные lookups остаются дефолтными
    (нейтральными), пока соответствующих баз нет.
    """
    known_emails = {
        c.email.lower()
        for c in contacts_store.list_contacts(owner_user_id)
        if c.email
    }
    return ParserLookups(is_known_contact=lambda address: address.lower() in known_emails)


def make_lookups_from_watchlist_store(watchlist_store, org_id: str) -> ParserLookups:
    """Watchlist доменов + белый список ссылок — первая из трёх баз,
    закрывающих долг mimir_architecture_v2.md §7 (см. docstring
    core/watchlist_store.py). org_id фиксирован в замыкании тем же
    способом, что owner_user_id в make_lookups_from_contacts_store —
    один WatchlistStore инстанс обслуживает все организации разом,
    изоляция данных клиента достигается тем, что каждый вызов здесь
    привязан к одному конкретному org_id.
    """
    return ParserLookups(
        is_domain_watchlisted=lambda domain: watchlist_store.is_domain_watchlisted(org_id, domain),
        is_link_whitelisted=lambda domain: watchlist_store.is_link_whitelisted(org_id, domain),
    )


def make_lookups_from_access_store(access_store, org_id: str, subject_user_id: str) -> ParserLookups:
    """Устройства + роли — третья и последняя из трёх баз, закрывающих
    долг mimir_architecture_v2.md §7 (см. docstring core/access_store.py).

    has_legitimate_access/has_elevated_rights ИГНОРИРУЮТ аргумент `user`,
    который им передаёт message_parser.py (это message.employee_address —
    EMAIL), и вместо этого используют subject_user_id, зафиксированный в
    замыкании: гранты в core/access_store.py заведены по внутреннему
    user_id (тот же canonical id, что в org_store/isolation_store/
    moderation_store), а не по email. Раньше здесь была реальная ошибка
    рассинхрона пространств идентификаторов (нашлась на тестировании
    2026-09-16, тот же класс проблемы, что и device_id до этого) —
    subject_user_id уже известен в точке вызова (message_bridge._lookups_for
    получает его от check_outgoing()/check_incoming()), поэтому подмена
    безопасна и однозначна: за один вызов parse_raw_message() "сотрудник"
    всегда один и тот же человек, а не переменная сторона, как контрагент.

    has_legitimate_access игнорирует ещё и resource целиком (сигнатура
    ParserLookups не меняется — resource остаётся вторым аргументом, но
    здесь не используется): по уточнению 2026-09-16 "легитимный доступ" —
    это согласованный security_officer доступ сотрудника к данным
    организации в целом, не per-контрагент/per-дело грант (такого понятия
    в системе нет)."""
    return ParserLookups(
        is_device_registered=lambda device_id: access_store.is_device_registered(org_id, device_id),
        has_legitimate_access=lambda user, resource: access_store.has_legitimate_access(
            org_id, subject_user_id
        ),
        has_elevated_rights=lambda user: access_store.has_elevated_rights(org_id, subject_user_id),
    )


def make_lookups_from_membership(auth_store, org_store, org_id: str) -> ParserLookups:
    """Кто внутренний (аудит Б1, В6): адрес принадлежит аккаунту с
    одобренным членством в ТОЙ ЖЕ организации org_id — на момент проверки.
    Внешние: нет аккаунта, нет членства, заявка pending, другая
    организация (даже с тем же доменом почты), standalone. Не по домену
    почты — адрес можно зарегистрировать любой; членство подтверждает
    офицер. Не по контактам — их ведёт сам сотрудник."""

    def is_internal(address: str) -> bool:
        user = auth_store.user_by_email(address)
        if user is None:
            return False
        membership = org_store.get_active_membership(user.user_id)
        return membership is not None and membership.org_id == org_id

    return ParserLookups(is_internal_employee=is_internal)


def make_lookups_from_counterparties_store(counterparties_store, org_id: str) -> ParserLookups:
    """Доверенные контрагенты организации (core/counterparties_store.py):
    адрес внесён офицером и аккаунт с ним подтвердил email."""
    return ParserLookups(
        is_trusted_counterparty=lambda address: counterparties_store.is_trusted(org_id, address),
    )


DEFAULT_LOOKUPS = ParserLookups()


# ---------------------------------------------------------------------------
# Справочники для эвристик, не зависящих от внешних баз
# ---------------------------------------------------------------------------

_PERSONAL_EMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "icloud.com",
    "mail.ru", "yandex.ru", "yandex.com", "bk.ru", "list.ru", "inbox.ru",
    "protonmail.com", "aol.com",
}

_EXECUTABLE_EXTENSIONS = {"exe", "bat", "cmd", "sh", "ps1", "vbs", "js", "msi", "scr"}
_MACRO_EXTENSIONS = {"docm", "xlsm", "pptm"}

_ARCHIVE_EXTENSIONS = {"zip", "rar", "7z", "tar", "gz"}
_IMAGE_EXTENSIONS = {"jpg", "jpeg", "png", "gif", "bmp", "webp", "svg"}
_DOCUMENT_EXTENSIONS = {
    "doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf", "txt", "rtf", "odt", "csv",
}
# Голосовые сообщения между пользователями (не путать с voice/*.py — это
# отдельный, личный голосовой цикл Mimir-ассистента). Используется ТОЛЬКО
# гейтингом изоляции в core/dlp_gate.py (см. is_audio_attachment ниже) —
# DLP-классификация (AttachmentCategory) это множество не различает.
_AUDIO_EXTENSIONS = {"mp3", "wav", "ogg", "m4a", "opus", "flac", "aac"}

# Маркеры конфиденциальности. Две группы с разной границей справа:
# - слова и фразы — с \b с обеих сторон, чтобы не ловить их внутри других
#   слов ("nda" в "agenda", "confidential" в "confidentiality");
# - "договор №" — БЕЗ \b после "№": "№" не буква и не цифра, поэтому \b
#   после него есть только перед цифрой вплотную ("№15"), а обычное
#   написание "№ 15", "№" в конце строки или перед переносом раньше не
#   находилось (аудит, Б2). Сам "№" и есть правая граница маркера.
#   Падежные формы ("по договору №", "в договоре №", "договора №") — тоже
#   маркер; "договорённость" — нет (после основы должен идти "№").
_CONFIDENTIALITY_PATTERN = re.compile(
    r"\b(?:"
    r"(?:confidential|конфиденциально|коммерческая тайна|nda|не для распространения|"
    r"contract\s*no\.?)\b"
    r"|договор(?:а|у|ом|е|ы|ов|ам|ами|ах)?\s*№"
    r")",
    re.IGNORECASE,
)

_URL_PATTERN = re.compile(r"https?://([^\s/]+)", re.IGNORECASE)

# Домены, повсеместно ассоциируемые с публичными файлообменниками —
# отдельно от списка watchlist-доменов (ведётся отдельной базой,
# core/watchlist_store.py, с 2026-09-16), это узкий и стабильный список, не требующий отдельной БД.
_FILE_SHARING_DOMAINS = {
    "wetransfer.com", "mega.nz", "mediafire.com", "sendspace.com",
    "dropbox.com", "drive.google.com",
}


def _extension_of(filename: str) -> str:
    return filename.rsplit(".", 1)[-1].lower() if "." in filename else ""


def _attachment_category(filename: str) -> AttachmentCategory:
    ext = _extension_of(filename)
    if ext in _ARCHIVE_EXTENSIONS:
        return AttachmentCategory.ARCHIVE
    if ext in _IMAGE_EXTENSIONS:
        return AttachmentCategory.IMAGE
    if ext in _EXECUTABLE_EXTENSIONS:
        return AttachmentCategory.EXECUTABLE
    if ext in _DOCUMENT_EXTENSIONS or ext in _MACRO_EXTENSIONS:
        return AttachmentCategory.DOCUMENT
    return AttachmentCategory.DOCUMENT  # неизвестное расширение — консервативно как документ


def _has_macro_or_executable(filename: str) -> bool:
    ext = _extension_of(filename)
    return ext in _EXECUTABLE_EXTENSIONS or ext in _MACRO_EXTENSIONS


def _is_password_protected(attachment: RawAttachment) -> bool:
    """Best-effort проверка для zip-подобных вложений (включая docx/xlsx,
    которые внутри тоже zip). Требует реального содержимого — если есть
    только размер (content is None), проверка невозможна, возвращаем False.
    """
    if attachment.content is None:
        return False
    ext = _extension_of(attachment.filename)
    if ext not in _ARCHIVE_EXTENSIONS and ext not in {"docx", "xlsx", "pptx"}:
        return False
    import io
    import zipfile

    try:
        with zipfile.ZipFile(io.BytesIO(attachment.content)) as zf:
            for info in zf.infolist():
                if info.flag_bits & 0x1:  # бит шифрования в ZIP-заголовке
                    return True
        return False
    except (zipfile.BadZipFile, RuntimeError):
        # не zip (rar/7z и т.п.) или повреждён — best-effort, не считаем угрозой
        return False


def _primary_attachment(attachments: list[RawAttachment]) -> RawAttachment | None:
    """Вложение с наибольшим размером — как более рискованное по умолчанию."""
    if not attachments:
        return None
    return max(attachments, key=lambda a: a.resolved_size())


def _is_non_working_day(dt: datetime) -> bool:
    # weekday(): 0=понедельник ... 6=воскресенье. Праздники не учитываются —
    # отдельный, более мелкий долг (нужен календарь праздников).
    return dt.weekday() >= 5


def _extract_first_link_domain(text: str) -> str | None:
    match = _URL_PATTERN.search(text)
    if not match:
        return None
    return match.group(1).lower()


def is_audio_attachment(filename: str) -> bool:
    """Публичная проверка — используется ТОЛЬКО гейтингом изоляции в
    core/dlp_gate.py (проверка перед доставкой), не DLP-классификацией событий
    (та работает через AttachmentCategory в core/dlp_features.py,
    множество расширений там другое и не пересекается по смыслу)."""
    return _extension_of(filename) in _AUDIO_EXTENSIONS


def contains_link(text: str) -> bool:
    """Публичная проверка — есть ли в тексте http(s)-ссылка. Использует
    тот же _URL_PATTERN, что и основной парсер (has_external_link внутри
    parse_raw_message), но как отдельная функция: гейтингу изоляции в
    core/dlp_gate.py не нужен полный RawMessage/DLPEvent, только да/нет."""
    return _URL_PATTERN.search(text) is not None


def _domain_of(address: str) -> str:
    return address.rsplit("@", 1)[-1].lower() if "@" in address else ""


# ---------------------------------------------------------------------------
# Основной парсер
# ---------------------------------------------------------------------------


def parse_raw_message(
    message: RawMessage,
    lookups: ParserLookups = DEFAULT_LOOKUPS,
) -> list[DLPEvent]:
    """RawMessage -> список DLPEvent (по одному на контрагента-получателя).

    Отправитель или получатель, совпадающий с employee_address, определяет
    направление; сам сотрудник как получатель (например, при массовой
    рассылке "себе и клиенту") не порождает отдельное событие.
    """
    employee_lower = message.employee_address.lower()
    is_outgoing = message.sender_address.lower() == employee_lower

    if is_outgoing:
        counterparties = [
            addr for addr in message.recipient_addresses
            if addr.lower() != employee_lower
        ]
    else:
        # входящее: единственный контрагент — отправитель
        counterparties = [message.sender_address]

    # Общие для всех получателей вычисления делаем один раз
    primary_attachment = _primary_attachment(message.attachments)
    has_attachment = primary_attachment is not None
    attachment_size = primary_attachment.resolved_size() if primary_attachment else 0
    attachment_category = (
        _attachment_category(primary_attachment.filename) if primary_attachment
        else AttachmentCategory.NONE
    )
    has_macro = any(_has_macro_or_executable(a.filename) for a in message.attachments)
    password_protected = any(_is_password_protected(a) for a in message.attachments)
    confidentiality_marker = bool(_CONFIDENTIALITY_PATTERN.search(message.text))
    link_domain = _extract_first_link_domain(message.text)
    has_link = link_domain is not None
    link_not_whitelisted = (
        (not lookups.is_link_whitelisted(link_domain)) or link_domain in _FILE_SHARING_DOMAINS
        if has_link else False
    )
    is_non_working_day = _is_non_working_day(message.sent_at)

    events: list[DLPEvent] = []
    for counterparty in counterparties:
        domain = _domain_of(counterparty)
        external = not lookups.is_internal_employee(counterparty)
        events.append(
            DLPEvent(
                is_incoming=not is_outgoing,
                counterparty_external=external,
                # «Доверенный» имеет смысл только для внешнего: коллега,
                # случайно внесённый в доверенные, остаётся просто коллегой.
                counterparty_trusted=external and lookups.is_trusted_counterparty(counterparty),
                counterparty_new=not lookups.is_known_contact(counterparty),
                counterparty_address_personal=domain in _PERSONAL_EMAIL_DOMAINS,
                counterparty_domain_watchlisted=lookups.is_domain_watchlisted(domain),
                has_attachment=has_attachment,
                attachment_size_bytes=attachment_size,
                attachment_category=attachment_category,
                has_macro_or_executable_code=has_macro,
                confidentiality_marker_found=confidentiality_marker,
                attachment_password_protected=password_protected,
                has_external_link=has_link,
                link_not_whitelisted=link_not_whitelisted,
                event_time=message.sent_at,
                is_non_working_day=is_non_working_day,
                near_termination=None,   # ждёт HR-интеграции
                on_official_leave=None,  # ждёт HR-интеграции
                device_unregistered=(
                    message.device_id is not None
                    and not lookups.is_device_registered(message.device_id)
                ),
                lacks_legitimate_access=not lookups.has_legitimate_access(
                    message.employee_address, counterparty
                ),
                has_elevated_rights=lookups.has_elevated_rights(message.employee_address),
            )
        )
    return events
