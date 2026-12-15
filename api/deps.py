"""
api/deps.py — общее для всех маршрутов: экземпляры сторов (один набор на
процесс), текущий пользователь по токену и проверки прав.

Проверки прав собраны здесь, а не в каждом маршруте, чтобы правило
"кто что может" было в одном месте:
- require_not_isolated      — изолированный аккаунт не трогает данные организации;
- require_security_officer  — officer этой организации (и не изолирован);
- require_officer_for_user  — officer организации, где состоит этот пользователь;
- require_hold_decision_access — кто разбирает удержание: организация из
  удержания (снимок, [РЕШЕНИЕ 7]); не отправитель; офицер; для
  привилегированного отправителя — и владелец или заместитель (аудит Б16);
- require_owner_or_deputy   — владелец или его заместитель (роли, миграция 002);
- require_sessions_authority — кто видит устройства и второй фактор
  человека, закрывает его сеансы и сбрасывает второй фактор: лестница
  ролей (шаг 2, блоки 1–2).

Текущий пользователь — три ступени (get_current_user*):
- только токен — «кто я», подтверждение почты;
- подтверждённая почта — плюс настройка второго фактора и смена пароля;
- полный доступ — почта подтверждена, пароль не требует смены, у рабочего
  аккаунта настроен второй фактор (claude/mimir_account_protection_v1.md
  §3.5, решения Р-Б2.1, Р-Б2.3).
"""

from __future__ import annotations

from fastapi import Header, HTTPException

from core.access_store import AccessStore
from core.auth_store import AuthStore, User
from core.config import get_settings
from core.contacts_store import ContactsStore
from core.counterparties_store import CounterpartiesStore
from core.delivery_gate import DeliveryGate
from core.dlp_events_store import DLPEventsStore
from core.dlp_gate import DLPGate
from core.events_store import EventsStore
from core.mailer import Mailer, make_mailer
from core.isolation_decisions_store import IsolationDecisionsStore
from core.isolation_store import IsolationStore
from core.messages_store import MessagesStore
from core.offboarding import Offboarding
from core.moderation_decisions_store import ModerationDecisionsStore
from core.moderation_store import ModerationStore
from core.org_store import OrgStore
from core.two_factor import SecretCipher, TwoFactorStore, load_secret_key
from core.watchlist_store import WatchlistStore

settings = get_settings()

# Без ключа шифрования секретов второго фактора сервер не запускается
# (решение Р-Б2.7): load_secret_key() поднимает ошибку с подсказкой.
two_factor_store = TwoFactorStore(SecretCipher(load_secret_key()))
events_store = EventsStore()
auth_store = AuthStore(two_factor_store, events_store)
contacts_store = ContactsStore(auth_store)
messages_store = MessagesStore()
org_store = OrgStore()
dlp_events_store = DLPEventsStore()
moderation_store = ModerationStore(messages_store)
moderation_decisions_store = ModerationDecisionsStore()
isolation_store = IsolationStore()
watchlist_store = WatchlistStore()
access_store = AccessStore()
isolation_decisions_store = IsolationDecisionsStore()
counterparties_store = CounterpartiesStore()
offboarding = Offboarding(
    org_store, auth_store, isolation_store, messages_store, moderation_store,
    contacts_store, access_store, events_store,
)
mailer: Mailer = make_mailer(settings.mail)

# Проверяющий перед доставкой (core/delivery_gate.py). Транспорт получает
# его только через get_delivery_gate() и не знает, что это DLP. None —
# мессенджер без DLP (DLP_ENABLED=false, Продукт 3).
delivery_gate: DeliveryGate | None = (
    DLPGate(
        org_store=org_store,
        auth_store=auth_store,
        contacts_store=contacts_store,
        watchlist_store=watchlist_store,
        access_store=access_store,
        isolation_store=isolation_store,
        counterparties_store=counterparties_store,
        moderation_store=moderation_store,
        dlp_events_store=dlp_events_store,
    )
    if settings.server.dlp_enabled
    else None
)


def get_mailer() -> Mailer:
    """FastAPI-зависимость: кто отправляет письма. Автотесты подменяют
    её своим отправителем, который запоминает коды."""
    return mailer


def get_delivery_gate() -> DeliveryGate | None:
    """FastAPI-зависимость для транспорта. Тесты подменяют её через
    app.dependency_overrides (например, на None — проверка Продукта 3)."""
    return delivery_gate


EMAIL_NOT_VERIFIED_DETAIL = (
    "Email не подтверждён — введите код из письма (POST /auth/verify-email)"
)


def get_current_user_unverified_ok(authorization: str | None = Header(default=None)) -> User:
    """Пользователь по заголовку Authorization: Bearer <token> — в том числе
    с неподтверждённым email. Только для /auth/me и подтверждения почты:
    всё остальное — через get_current_user."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Не передан токен авторизации")

    token = authorization.removeprefix("Bearer ").strip()
    user = auth_store.user_by_token(token)
    if user is None:
        raise HTTPException(status_code=401, detail="Недействительный токен")
    return user


def get_current_user_protection_ok(authorization: str | None = Header(default=None)) -> User:
    """Пользователь с подтверждённым email (аудит, Б15). Неподтверждённый
    аккаунт может лишь войти, подтвердить почту и выйти — для системы его
    ещё нет: ни сообщений, ни организаций, ни контактов, ни профилей
    (mimir_external_counterparty_v1.md §5). Ответ 403, а не 401: токен
    настоящий, клиенту нужно показать экран ввода кода, а не экран входа.

    Только для настройки своей защиты — второй фактор и смена пароля:
    они открыты и тогда, когда остальное закрыто (get_current_user)."""
    user = get_current_user_unverified_ok(authorization)
    if not user.email_verified:
        raise HTTPException(status_code=403, detail=EMAIL_NOT_VERIFIED_DETAIL)
    return user


MUST_CHANGE_DETAIL = (
    "Попытки входа были исчерпаны — смените пароль (POST /auth/password); "
    "до этого доступ закрыт"
)
TWO_FACTOR_REQUIRED_DETAIL = (
    "Рабочему аккаунту нужен второй фактор — настройте его "
    "(POST /auth/2fa/totp/setup); до этого доступ закрыт"
)


def get_current_user(authorization: str | None = Header(default=None)) -> User:
    """Пользователь с полным доступом. Закрыто всё, кроме «кто я», выхода и
    настройки своей защиты, если:
    - email не подтверждён (Б15);
    - попытки входа были исчерпаны и пароль ещё не сменён (Р-Б2.3);
    - человек состоит в организации, а второй фактор не настроен (Р-Б2.1) —
      так же, как без подтверждённой почты: переписка с коллегами — тоже
      данные организации.
    Ответ 403 с объяснением — клиент показывает нужный экран."""
    user = get_current_user_protection_ok(authorization)
    if user.must_change_password:
        raise HTTPException(status_code=403, detail=MUST_CHANGE_DETAIL)
    if user.two_factor_required and not user.two_factor_enabled:
        raise HTTPException(status_code=403, detail=TWO_FACTOR_REQUIRED_DETAIL)
    return user


def require_not_isolated(current_user: User) -> None:
    """Изолированный аккаунт теряет доступ не только к отправке файлов и
    ссылок (core/dlp_gate.py), но и ко всему уровня организации:
    заявки на членство, DLP-базы (watchlist, whitelist ссылок, устройства,
    гранты), роли, модерация. Личные данные (контакты, свои сообщения,
    чат с Мимиром) не org-scoped и сюда не входят."""
    if isolation_store.is_isolated(current_user.user_id):
        raise HTTPException(
            status_code=403,
            detail=(
                "Аккаунт изолирован — доступ к данным организации ограничен, "
                "пока security_officer не снимет изоляцию"
            ),
        )


def require_officer_for_user(target_user_id: str, current_user: User) -> None:
    """Общая проверка прав: current_user должен быть security_officer
    организации, где target_user_id состоит (approved membership), И САМ
    НЕ ИЗОЛИРОВАН (изоляция закрывает доступ ко
    ВСЕМУ в организации, включая собственные officer-права — иначе
    скомпрометированный officer снимает изоляцию сам с себя одним вызовом
    API, и весь механизм бессмысленен). Используется и для модерации
    исходящих holds (target = отправитель), и для снятия изоляции
    (target = изолированный получатель) — в обоих случаях право
    разбирать принадлежит НЕ-изолированному officer'у той же организации.

    Изолированного officer'а снимает не другой officer, а владелец или его
    заместитель — см. api/routes/moderation.py, lift_isolation()."""
    if isolation_store.is_isolated(current_user.user_id):
        raise HTTPException(
            status_code=403,
            detail=(
                "Аккаунт изолирован — officer-права недоступны, пока другой "
                "security_officer этой организации не снимет изоляцию"
            ),
        )
    membership = org_store.get_active_membership(target_user_id)
    if membership is None or not org_store.is_security_officer(
        current_user.user_id, membership.org_id
    ):
        raise HTTPException(
            status_code=403,
            detail="Только security_officer организации этого пользователя может это сделать",
        )


OWN_HOLD_DETAIL = (
    "Своё удержанное сообщение разбирает не отправитель: другой security_officer, "
    "владелец или заместитель организации"
)


def hold_decision_denial(org_id: str, sender_id: str, current_user: User) -> str | None:
    """Может ли current_user разобрать удержание (approve/reject, открыть
    вложение). None — может; иначе — текст отказа.

    Правило «никто не решает о себе» (аудит Б16, модель угроз §4.3):
    1. Отправитель своё удержанное сообщение не разбирает — какая бы роль
       у него ни была. Иначе офицер (а создатель организации по умолчанию
       офицер) одобрил бы собственную утечку.
    2. Изолированный аккаунт ничего не разбирает.
    3. Разбирает любой другой security_officer организации из удержания
       (снимок, [РЕШЕНИЕ 7]).
    4. Удержанное сообщение привилегированного отправителя — офицера,
       владельца или заместителя — может разобрать и владелец или
       заместитель, даже если сам не офицер: это случай «единственный
       офицер отправил сам».
    Если подходящего человека нет (единственный офицер — он же владелец,
    заместителя нет), сообщение остаётся удержанным, пока не назначат
    второго офицера или заместителя. Это сознательно: лучше подождать,
    чем пропустить."""
    user_id = current_user.user_id
    if user_id == sender_id:
        return OWN_HOLD_DETAIL
    if isolation_store.is_isolated(user_id):
        return (
            "Аккаунт изолирован — officer-права недоступны, пока другой "
            "security_officer этой организации не снимет изоляцию"
        )
    if org_store.is_security_officer(user_id, org_id):
        return None
    sender_is_privileged = (
        org_store.is_security_officer(sender_id, org_id)
        or org_store.is_owner_or_deputy(sender_id, org_id)
    )
    if sender_is_privileged and org_store.is_owner_or_deputy(user_id, org_id):
        return None
    return "Только security_officer организации отправителя может это сделать"


def require_hold_decision_access(org_id: str, sender_id: str, current_user: User) -> None:
    """403, если current_user не может разобрать это удержание
    (hold_decision_denial)."""
    denial = hold_decision_denial(org_id, sender_id, current_user)
    if denial is not None:
        raise HTTPException(status_code=403, detail=denial)


def officer_org_ids(current_user: User) -> list[str]:
    """Организации, где current_user — security_officer. Сейчас у
    пользователя не больше одного активного членства (инвариант БД
    memberships_one_active_per_user), поэтому список из 0 или 1 элемента."""
    membership = org_store.get_active_membership(current_user.user_id)
    if membership is None or not org_store.is_security_officer(
        current_user.user_id, membership.org_id
    ):
        return []
    return [membership.org_id]


def require_security_officer(org_id: str, current_user: User) -> None:
    """Гейтинг для org-scoped ресурсов DLP-баз: watchlist/link-whitelist
    доменов (core/watchlist_store.py) и устройства/роли доступа
    (core/access_store.py) — та же роль, что уже переиспользуется для
    всего DLP-контура (mimir_architecture_v2.md,
    org_store.MembershipRole.SECURITY_OFFICER, без отдельной DLP-роли).
    Изолированный аккаунт тоже не должен менять org-данные — см.
    require_not_isolated."""
    require_not_isolated(current_user)
    if not org_store.is_security_officer(current_user.user_id, org_id):
        raise HTTPException(
            status_code=403,
            detail="Только security_officer этой организации может это сделать",
        )


def require_owner_or_deputy(org_id: str, current_user: User) -> None:
    """Действия "только владелец": назначение/снятие security_officer,
    разблокировка изолированного officer'а. Владелец или его заместитель,
    сам не изолированный."""
    require_not_isolated(current_user)
    if not org_store.is_owner_or_deputy(current_user.user_id, org_id):
        raise HTTPException(
            status_code=403,
            detail="Только владелец организации или его заместитель может это сделать",
        )


def require_sessions_authority(org_id: str, target_user_id: str, current_user: User) -> None:
    """Кто видит устройства и второй фактор человека, закрывает его сеансы
    и сбрасывает второй фактор (claude/mimir_account_protection_v1.md
    §3.3, §3.6; решения Р-1.5, Р-Б2.6) — лестница ролей:
    - сотрудника — security_officer его организации;
    - офицера и заместителя — только владелец;
    - владельца — никто: свои сеансы он видит и закрывает сам (/auth/sessions);
    - себя через этот путь — никто;
    - изолированный аккаунт — ничего.
    Человек должен состоять в этой организации (действующее членство)."""
    require_not_isolated(current_user)
    if target_user_id == current_user.user_id:
        raise HTTPException(
            status_code=403, detail="Свои сеансы — в своём списке (/auth/sessions)",
        )
    membership = org_store.get_active_membership(target_user_id)
    if membership is None or membership.org_id != org_id:
        raise HTTPException(status_code=404, detail="Пользователь не состоит в этой организации")
    if org_store.is_owner(target_user_id, org_id):
        raise HTTPException(
            status_code=403, detail="Устройства и сеансы владельца видит и закрывает только он сам",
        )
    target_privileged = (
        org_store.is_security_officer(target_user_id, org_id)
        or org_store.get_deputy(org_id) == target_user_id
    )
    if target_privileged:
        if not org_store.is_owner(current_user.user_id, org_id):
            raise HTTPException(
                status_code=403,
                detail="Устройства и сеансы офицера и заместителя — только у владельца",
            )
        return
    if not org_store.is_security_officer(current_user.user_id, org_id):
        raise HTTPException(
            status_code=403,
            detail="Только security_officer этой организации может это сделать",
        )
