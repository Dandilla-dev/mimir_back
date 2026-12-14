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
"""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, Header, HTTPException

from api.deps import auth_store, get_current_user, get_current_user_unverified_ok, get_mailer
from api.schemas import (
    AuthResponse, ChangePasswordRequest, LoginRequest, RegisterRequest, VerifyEmailRequest,
)
from core.auth_store import AuthError, LoginThrottled, User, VerificationThrottled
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


@router.post("/auth/register", response_model=AuthResponse)
def register(req: RegisterRequest, mailer: Mailer = Depends(get_mailer)):
    try:
        user = auth_store.register(req.email, req.password, req.name)
        # Автологин сразу после регистрации: токен нужен, чтобы ввести код.
        _, token = auth_store.login(req.email, req.password)
    except AuthError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _send_code(user, mailer)
    return AuthResponse(user=user.to_self_dict(), token=token)


@router.post("/auth/login", response_model=AuthResponse)
def login(req: LoginRequest):
    try:
        user, token = auth_store.login(req.email, req.password)
    except LoginThrottled as exc:
        raise HTTPException(
            status_code=429, detail=str(exc), headers={"Retry-After": str(exc.retry_after)},
        ) from exc
    except AuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    return AuthResponse(user=user.to_self_dict(), token=token)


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
