"""
api/routes/auth.py — регистрация, вход, выход, текущий пользователь,
смена пароля. Пароли — bcrypt, сессии — 30 дней, перебор паролей
ограничен (core/auth_store.py).

IP-адрес клиента сервер не читает и не записывает (аудит Б24): лимит
неудачных входов — только по адресу почты.

ПОДТВЕРЖДЕНИЕ EMAIL (аудит Б15): после регистрации на адрес уходит код из
6 цифр; пока он не введён (POST /auth/verify-email), аккаунт может только
войти, посмотреть /auth/me, подтвердить почту и выйти. Новый код —
POST /auth/verify-email/resend. В ответах /auth/* поле
user.email_verified говорит клиенту, какой экран показать.

УСТРОЙСТВО ВХОДА (шаг 2, блок 1; claude/mimir_account_protection_v1.md
§3.2, §3.4): вход и регистрация требуют device_key — случайного ключа,
который создаёт и хранит браузер или приложение; без него — отказ (422).
Название устройства — из заголовка User-Agent, сам заголовок не хранится.
Вход с нового устройства не блокируется — о нём сообщают: событие
аккаунта и письмо (на подтверждённый адрес) — человеку; событие
безопасности — офицерам организации, где он состоит. Первое устройство
аккаунта (регистрация) — без уведомления. Сеансы и события — в
api/routes/sessions.py.
"""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, Header, HTTPException

from api.deps import (
    auth_store, events_store, get_current_user, get_current_user_unverified_ok, get_mailer,
    org_store,
)
from api.schemas import (
    AuthResponse, ChangePasswordRequest, LoginRequest, RegisterRequest, VerifyEmailRequest,
)
from core.auth_store import AuthError, LoginResult, LoginThrottled, User, VerificationThrottled
from core.device_name import device_name
from core.events_store import NEW_DEVICE
from core.mailer import Mailer

logger = logging.getLogger("mimir.api")

router = APIRouter()


def _send_code(user: User, mailer: Mailer) -> None:
    """Выдаёт код и отправляет письмо. Сбой ОТПРАВКИ не отменяет
    регистрацию: аккаунт создан, код можно запросить ещё раз
    (/auth/verify-email/resend), — поэтому здесь только лог."""
    code = auth_store.issue_verification_code(user)
    try:
        mailer.send_verification_code(user.email, code)
    except Exception:
        logger.exception("Не удалось отправить код подтверждения на %s", user.email)


def _record_new_device(result: LoginResult) -> None:
    """В транзакции входа (AuthStore.login, within=): событие аккаунта и,
    если человек состоит в организации, событие безопасности для её
    офицеров. У личного аккаунта офицера нет — только событие аккаунта."""
    if not result.new_device:
        return
    user_id = result.user.user_id
    events_store.add_account_event(user_id, NEW_DEVICE, device_name=result.device_name)
    membership = org_store.get_active_membership(user_id)
    if membership is not None:
        events_store.add_security_event(
            membership.org_id, NEW_DEVICE, user_id=user_id, device_name=result.device_name,
        )


def _mail_new_device(result: LoginResult, mailer: Mailer) -> None:
    """Письмо о новом устройстве — после записи сеанса и только на
    подтверждённый адрес (на неподтверждённый — нельзя: он мог быть
    чужим). Сбой отправки вход не отменяет — событие аккаунта уже есть."""
    if not result.new_device or not result.user.email_verified:
        return
    try:
        mailer.send_new_device(result.user.email, result.device_name, result.day)
    except Exception:
        logger.exception("Не удалось отправить письмо о новом устройстве на %s", result.user.email)


@router.post("/auth/register", response_model=AuthResponse)
def register(
    req: RegisterRequest,
    user_agent: str | None = Header(default=None),
    mailer: Mailer = Depends(get_mailer),
):
    try:
        user = auth_store.register(req.email, req.password, req.name)
        # Автологин сразу после регистрации: токен нужен, чтобы ввести код.
        # Это первое устройство аккаунта — уведомлять не о чем.
        result = auth_store.login(
            req.email, req.password, req.device_key, device_name(user_agent),
        )
    except AuthError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _send_code(user, mailer)
    return AuthResponse(user=user.to_self_dict(), token=result.token)


@router.post("/auth/login", response_model=AuthResponse)
def login(
    req: LoginRequest,
    user_agent: str | None = Header(default=None),
    mailer: Mailer = Depends(get_mailer),
):
    try:
        result = auth_store.login(
            req.email, req.password, req.device_key, device_name(user_agent),
            within=_record_new_device,
        )
    except LoginThrottled as exc:
        raise HTTPException(
            status_code=429, detail=str(exc), headers={"Retry-After": str(exc.retry_after)},
        ) from exc
    except AuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    _mail_new_device(result, mailer)
    return AuthResponse(user=result.user.to_self_dict(), token=result.token)


@router.post("/auth/logout")
def logout(authorization: str | None = Header(default=None)):
    if authorization and authorization.startswith("Bearer "):
        auth_store.logout(authorization.removeprefix("Bearer ").strip())
    return {"status": "logged_out"}


@router.get("/auth/me")
def me(current_user: User = Depends(get_current_user_unverified_ok)):
    """Работает и для неподтверждённого аккаунта — по email_verified
    клиент решает, показать экран ввода кода или основной."""
    return current_user.to_self_dict()


@router.post("/auth/verify-email")
def verify_email(
    req: VerifyEmailRequest, current_user: User = Depends(get_current_user_unverified_ok),
):
    """Код из письма. Неверный — 400 (попытка засчитана); после 5 неудач
    или через 15 минут код не принимается — нужен новый."""
    try:
        auth_store.verify_email(current_user, req.code)
    except AuthError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"status": "email_verified"}


@router.post("/auth/verify-email/resend")
def resend_verification_code(
    current_user: User = Depends(get_current_user_unverified_ok),
    mailer: Mailer = Depends(get_mailer),
):
    """Новый код (старый перестаёт действовать). Не чаще раза в минуту —
    иначе 429 с заголовком Retry-After."""
    try:
        _send_code(current_user, mailer)
    except VerificationThrottled as exc:
        raise HTTPException(
            status_code=429, detail=str(exc), headers={"Retry-After": str(exc.retry_after)},
        ) from exc
    except AuthError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"status": "code_sent"}


@router.post("/auth/password")
def change_password(
    req: ChangePasswordRequest,
    authorization: str = Header(...),
    current_user: User = Depends(get_current_user),
):
    """Смена пароля: нужен текущий пароль. Все ОСТАЛЬНЫЕ сессии
    пользователя завершаются (если старый пароль утёк и кто-то уже вошёл
    — его выкинет), текущая остаётся."""
    token = authorization.removeprefix("Bearer ").strip()
    try:
        revoked = auth_store.change_password(
            current_user, req.current_password, req.new_password,
            keep_token=token,
        )
    except LoginThrottled as exc:
        raise HTTPException(
            status_code=429, detail=str(exc), headers={"Retry-After": str(exc.retry_after)},
        ) from exc
    except AuthError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"status": "password_changed", "other_sessions_revoked": revoked}
