"""
api/schemas.py — модели запросов и ответов API (pydantic) и функции
перевода объектов сторов в эти модели.

Здесь только форма данных на границе HTTP: никакой логики и проверок
прав (они в api/deps.py и api/routes/*).
"""

from __future__ import annotations

from datetime import date
from typing import Annotated

from pydantic import BaseModel, EmailStr, Field

from core.contacts_store import Contact
from core.isolation_decisions_store import IsolationVerdict
from core.messages_store import Message
from core.moderation_decisions_store import ReviewerConfidence
from core.org_store import Membership, Organization
# --------- Схемы запросов/ответов ---------

# Ключ устройства входа (claude/mimir_account_protection_v1.md §3.2):
# случайная строка, которую создаёт и хранит браузер или приложение. Без
# него вход и регистрация отклоняются (решение Р-1.1).
DeviceKey = Annotated[str, Field(min_length=32, max_length=128, pattern=r"^[A-Za-z0-9_-]+$")]


class RegisterRequest(BaseModel):
    email: EmailStr
    # Длину проверяет core/auth_store.py (MIN_PASSWORD_LENGTH) — одно
    # правило и один ответ для регистрации и смены пароля.
    password: str
    name: str = ""
    device_key: DeviceKey


class VerifyEmailRequest(BaseModel):
    code: str = Field(..., pattern=r"^\d{6}$")


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=1)
    device_key: DeviceKey


class AuthResponse(BaseModel):
    """Ответ /auth/register и второго шага входа: сеанс открыт."""

    user: dict
    token: str


class LoginResponse(BaseModel):
    """Ответ /auth/login. Если второй фактор выключен — сеанс сразу (user,
    token). Если включён — second_factor_required и временный пропуск на
    expires_in секунд: им можно только пройти второй шаг
    (POST /auth/login/second-factor)."""

    user: dict | None = None
    token: str | None = None
    second_factor_required: bool = False
    pass_token: str | None = None
    expires_in: int | None = None


# Код второго фактора: 6 цифр из приложения или резервный код xxxxx-xxxxx
# (проверяет core/two_factor.py).
SecondFactorCode = Annotated[str, Field(min_length=6, max_length=20)]


class SecondFactorLoginRequest(BaseModel):
    pass_token: str = Field(..., min_length=1, max_length=200)
    code: SecondFactorCode


class PasswordRequest(BaseModel):
    password: str = Field(..., min_length=1)


class PasswordAndCodeRequest(BaseModel):
    """Действия над своей защитой: пароль и текущий код (из приложения или
    резервный) — claude/mimir_account_protection_v1.md §3.5."""

    password: str = Field(..., min_length=1)
    code: SecondFactorCode


class TotpConfirmRequest(BaseModel):
    code: str = Field(..., pattern=r"^\d{6}$")


class TotpSetupResponse(BaseModel):
    """Секрет показывается один раз; otpauth_uri — для QR-кода (картинку
    рисует приложение)."""

    secret: str
    otpauth_uri: str


class BackupCodesResponse(BaseModel):
    """Резервные коды — показываются один раз, в базе только отпечатки."""

    backup_codes: list[str]


class TwoFactorStatusOut(BaseModel):
    """Свой второй фактор: включён ли, обязателен ли (рабочий аккаунт),
    тип и сколько резервных кодов осталось."""

    enabled: bool
    required: bool
    method: str | None
    backup_codes_left: int


class TwoFactorSummaryOut(BaseModel):
    """Второй фактор человека, как его видит офицер или владелец (Р-Б2.6):
    настроен ли, тип, сколько резервных кодов осталось. Ни даты, ни
    секрета, ни кодов."""

    configured: bool
    method: str | None
    backup_codes_left: int | None


class ContactIn(BaseModel):
    """Один контакт из телефонной книги клиента."""

    name: str = Field(..., min_length=1)
    phone: str | None = None
    email: str | None = None


class ContactsSyncRequest(BaseModel):
    contacts: list[ContactIn]


class ContactOut(BaseModel):
    contact_id: str
    name: str
    phone: str | None
    email: str | None
    is_mimir_user: bool
    linked_user_id: str | None


class ContactsListResponse(BaseModel):
    contacts: list[ContactOut]


class AttachmentOut(BaseModel):
    attachment_id: str
    filename: str
    size_bytes: int


class MessageOut(BaseModel):
    message_id: str
    sender_id: str
    recipient_ids: list[str]
    text: str
    attachments: list[AttachmentOut]
    sent_at: float


class MessagesListResponse(BaseModel):
    messages: list[MessageOut]
    # Курсор следующей (более старой) страницы: передать как ?before=...
    # None — старее сообщений нет.
    next_before: str | None = None


class ConversationOut(BaseModel):
    conversation_key: str
    participant_ids: list[str]
    last_message_id: str
    last_sender_id: str
    last_text_preview: str
    last_sent_at: float
    last_has_attachments: bool
    message_count: int


class ConversationsListResponse(BaseModel):
    conversations: list[ConversationOut]
    next_before: str | None = None


class UserPublicOut(BaseModel):
    user_id: str
    email: str
    name: str


class UsersListResponse(BaseModel):
    users: list[UserPublicOut]


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str


class MessagePendingModerationOut(BaseModel):
    """Ответ на /messages/send, когда исходящая эвристика вернула THREAT
    хотя бы для одного события — сообщение НЕ доставлено, удержано в
    core/moderation_store.py до решения человека."""

    status: str = "pending_moderation"
    hold_id: str
    threat_reasons: list[str]


class PendingModerationOut(BaseModel):
    hold_id: str
    message: MessageOut
    threat_reasons: list[str]
    held_at: float


class ModerationQueueResponse(BaseModel):
    pending: list[PendingModerationOut]


class ModerationDecisionRequest(BaseModel):
    """Необязательное тело approve/reject. Без тела (как раньше) —
    reviewer_confidence = None. Самооценка проверяющего, не оценка
    человека машиной (MIMIR_reviewer_consistency.md)."""

    reviewer_confidence: ReviewerConfidence | None = None


class ModerationResolveResponse(BaseModel):
    status: str
    message: MessageOut
    decision_id: str


class ModerationDecisionOut(BaseModel):
    decision_id: str
    hold_id: str
    message_id: str
    sender_id: str
    org_id: str | None
    decided_by: str
    decision: str
    reviewer_confidence: str | None
    threat_reasons: list[str]
    held_at: float
    decided_at: float


class ModerationDecisionsListResponse(BaseModel):
    decisions: list[ModerationDecisionOut]


class AnomalySubjectSummary(BaseModel):
    """Сводка по одному отправителю — агрегация вместо карточки на
    каждое событие, в отличие от THREAT-модерации по одной карточке."""

    user_id: str
    email: str
    name: str
    count: int
    reason_counts: dict[str, int]
    last_recorded_at: float


class AnomalySummaryResponse(BaseModel):
    summary: list[AnomalySubjectSummary]


class IsolatedUserOut(BaseModel):
    """Один изолированный пользователь — с резолвнутым email/именем,
    тем же паттерном, что и AnomalySubjectSummary выше."""

    user_id: str
    email: str
    name: str
    threat_reasons: list[str]
    isolated_at: float


class IsolatedListResponse(BaseModel):
    isolated: list[IsolatedUserOut]


class LiftIsolationResponse(BaseModel):
    status: str = "lifted"
    user_id: str
    decision_id: str


class CreateOrgRequest(BaseModel):
    name: str = Field(..., min_length=1)


class OrgOut(BaseModel):
    org_id: str
    name: str
    created_by: str


class MembershipOut(BaseModel):
    membership_id: str
    user_id: str
    org_id: str
    role: str
    status: str
    requested_at: float
    decided_by: str | None
    decided_at: float | None


class MembershipsListResponse(BaseModel):
    memberships: list[MembershipOut]


class RemovalOut(BaseModel):
    removal_id: str
    user_id: str
    org_id: str
    removed_by: str
    self_initiated: bool
    removed_at: float
    erase_after: float  # после этого момента данные стираются, вернуть нельзя


class RemovalsListResponse(BaseModel):
    removals: list[RemovalOut]


class AddDomainRequest(BaseModel):
    domain: str = Field(..., min_length=1)
    reason: str = ""


class WatchlistDomainOut(BaseModel):
    entry_id: str
    org_id: str
    domain: str
    reason: str
    added_by: str
    added_at: float


class WatchlistListResponse(BaseModel):
    domains: list[WatchlistDomainOut]


# --------- Доверенные контрагенты (mimir_external_counterparty_v1.md §3) ---------

class TrustedContactIn(BaseModel):
    email: EmailStr
    name: str = ""


class AddCounterpartyRequest(BaseModel):
    name: str = Field(..., min_length=1)
    contacts: list[TrustedContactIn] = []


class TrustedContactOut(BaseModel):
    contact_id: str
    counterparty_id: str
    email: str
    name: str
    added_by: str
    added_at: float


class CounterpartyOut(BaseModel):
    counterparty_id: str
    org_id: str
    name: str
    added_by: str
    added_at: float
    contacts: list[TrustedContactOut]


class CounterpartiesListResponse(BaseModel):
    counterparties: list[CounterpartyOut]


class WhitelistDomainOut(BaseModel):
    entry_id: str
    org_id: str
    domain: str
    reason: str
    added_by: str
    added_at: float


class WhitelistListResponse(BaseModel):
    domains: list[WhitelistDomainOut]


class RegisterDeviceRequest(BaseModel):
    """Рабочее устройство: device_id — номер одного из устройств входа
    этого сотрудника (GET /orgs/{org_id}/members/{user_id}/devices).
    label — необязательная подпись; по умолчанию — название устройства."""

    device_id: str = Field(..., min_length=1)
    user_id: str = Field(..., min_length=1)
    label: str = ""


class DeviceOut(BaseModel):
    entry_id: str
    org_id: str
    device_id: str
    user_id: str
    label: str
    registered_by: str
    registered_at: float


class DevicesListResponse(BaseModel):
    devices: list[DeviceOut]


class WorkDevicesPolicy(BaseModel):
    """Политика организации «только рабочие устройства» (аудит Б25)."""

    enabled: bool


# --------- Сеансы, устройства входа, события (шаг 2, блок 1) ---------
# Даты — с точностью до дня (claude/mimir_account_protection_v1.md §3.2).


class SessionOut(BaseModel):
    session_id: str
    device_id: str
    device_name: str
    created_on: date
    last_used_on: date
    expires_on: date
    current: bool


class SessionsListResponse(BaseModel):
    sessions: list[SessionOut]


class LoginDeviceOut(BaseModel):
    """Устройство входа, как его видит офицер или владелец: название, дата
    последнего входа и открыт ли сеанс. Больше ничего (§3.3)."""

    device_id: str
    name: str
    last_login_on: date
    has_open_session: bool


class LoginDevicesListResponse(BaseModel):
    devices: list[LoginDeviceOut]
    two_factor: TwoFactorSummaryOut


class AccountEventOut(BaseModel):
    event_id: str
    kind: str
    occurred_on: date
    device_name: str | None = None
    actor_id: str | None = None


class AccountEventsListResponse(BaseModel):
    events: list[AccountEventOut]


class SecurityEventOut(BaseModel):
    event_id: str
    kind: str
    occurred_on: date
    user_id: str | None = None
    device_name: str | None = None
    actor_id: str | None = None


class SecurityEventsListResponse(BaseModel):
    events: list[SecurityEventOut]


class GrantAccessRequest(BaseModel):
    user_id: str = Field(..., min_length=1)
    note: str = ""


class AccessGrantOut(BaseModel):
    entry_id: str
    org_id: str
    user_id: str
    granted_by: str
    note: str
    granted_at: float


class AccessGrantsListResponse(BaseModel):
    grants: list[AccessGrantOut]


# --------- Снятие изоляции с вердиктом (миграция 002) ---------

class LiftIsolationRequest(BaseModel):
    """Вердикт обязателен: это метка датасета для входящих событий.
    reviewer_confidence — необязательна, та же шкала, что при модерации."""
    verdict: IsolationVerdict
    reviewer_confidence: ReviewerConfidence | None = None


class IsolationDecisionOut(BaseModel):
    decision_id: str
    isolation_id: str
    user_id: str
    org_id: str
    decided_by: str
    verdict: str
    reviewer_confidence: str | None
    threat_reasons: list[str]
    isolated_at: float
    decided_at: float


class IsolationDecisionsListResponse(BaseModel):
    decisions: list[IsolationDecisionOut]


# --------- Роли: officer'ы и заместитель владельца ---------

class UserRefRequest(BaseModel):
    user_id: str


class DeputyOut(BaseModel):
    org_id: str
    user_id: str | None


def contact_to_out(contact: Contact) -> ContactOut:
    return ContactOut(**contact.to_public_dict())


def message_to_out(message: Message) -> MessageOut:
    return MessageOut(**message.to_public_dict())


def org_to_out(org: Organization) -> OrgOut:
    return OrgOut(**org.to_public_dict())


def membership_to_out(membership: Membership) -> MembershipOut:
    return MembershipOut(**membership.to_public_dict())


def removal_to_out(removal) -> RemovalOut:
    return RemovalOut(
        removal_id=removal.removal_id,
        user_id=removal.user_id,
        org_id=removal.org_id,
        removed_by=removal.removed_by,
        self_initiated=removal.self_initiated,
        removed_at=removal.removed_at,
        erase_after=removal.erase_after,
    )
