"""
api/routes/two_factor.py — второй фактор TOTP: свой и сброс по праву роли
(шаг 2, блок 2; аудит Б20; claude/mimir_account_protection_v1.md §3.5–§3.6).

СВОЙ ВТОРОЙ ФАКТОР — открыт и тогда, когда остальное закрыто (рабочий
аккаунт без второго фактора, отметка «пароль надо сменить»):
- GET  /auth/2fa                — включён ли, обязателен ли, тип, сколько
  резервных кодов осталось;
- POST /auth/2fa/totp/setup     — пароль → секрет и ссылка для QR-кода
  (Р-Б2.2: украденный токен без пароля не привяжет чужой телефон);
- POST /auth/2fa/totp/confirm   — первый код из приложения → второй фактор
  включён, 10 резервных кодов (показываются один раз);
- POST /auth/2fa/backup-codes   — пароль и текущий код → новые резервные
  коды, старые перестают действовать;
- POST /auth/2fa/disable        — пароль и текущий код → выключить; только
  личный аккаунт (Р-Б2.5). Рабочий не выключает и приложение не меняет —
  только сброс по лестнице ролей.
«Текущий код» — из приложения или резервный: владельцу, потерявшему
телефон, второй фактор не сбрасывает никто. Неверный пароль или код —
неудача входа (общий лимит 5 за 15 минут, Р-Б2.3).

ЧУЖОЙ — по лестнице ролей (api/deps.require_sessions_authority): сотрудника —
офицер, офицера и заместителя — только владелец, владельца — никто, себя —
никто:
- POST /orgs/{org_id}/members/{user_id}/two-factor/reset — секрет и
  резервные коды удаляются, все сеансы закрываются; событие аккаунта и
  событие безопасности, с автором; письмо человеку (Р-Б2.6). При следующем
  входе рабочему аккаунту открыта только настройка второго фактора.
Что офицер видит о втором факторе человека — в списке его устройств
(api/routes/sessions.py).
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from api.deps import (
    auth_store, events_store, get_current_user, get_current_user_protection_ok, get_mailer,
    require_sessions_authority, two_factor_store,
)
from api.notices import (
    mail_backup_code_used, mail_if_exhausted, mail_two_factor_reset, record_backup_code_used,
)
from api.schemas import (
    BackupCodesResponse, PasswordAndCodeRequest, PasswordRequest, TotpConfirmRequest,
    TotpSetupResponse, TwoFactorStatusOut,
)
from core import db
from core.auth_store import AuthError, LoginThrottled, User
from core.events_store import (
    BACKUP_CODES_REGENERATED, TWO_FACTOR_DISABLED, TWO_FACTOR_ENABLED, TWO_FACTOR_RESET,
)
from core.mailer import Mailer
from core.two_factor import VIA_BACKUP

router = APIRouter()

WORK_ACCOUNT_DISABLE_DETAIL = (
    "Рабочий аккаунт не выключает второй фактор и не меняет приложение сам — "
    "при смене или потере телефона обратитесь к офицеру безопасности (сброс)"
)


def _auth_error(exc: AuthError, mailer: Mailer) -> HTTPException:
    if isinstance(exc, LoginThrottled):
        return HTTPException(
            status_code=429, detail=str(exc), headers={"Retry-After": str(exc.retry_after)},
        )
    mail_if_exhausted(exc, mailer)
    return HTTPException(status_code=400, detail=str(exc))


def _check_password_and_code(user: User, password: str, code: str, mailer: Mailer) -> bool:
    """Пароль и текущий код (из приложения или резервный). Вызывается ВНЕ
    транзакции действия: неудача записывается и должна остаться, даже
    когда ниже поднимается ошибка, — иначе откат стёр бы её и перебор стал
    бы бесконечным. Израсходованный резервный код — событие (вместе с
    расходом кода) и письмо. True — подтверждено резервным кодом."""
    try:
        auth_store.check_password(user, password)
        auth_store.check_throttle(user)
        with db.transaction():
            via = two_factor_store.verify(user.user_id, code)
            if via == VIA_BACKUP:
                record_backup_code_used(user.user_id)
        if via is None:
            auth_store.record_code_failure(user)
    except AuthError as exc:
        raise _auth_error(exc, mailer) from exc
    if via == VIA_BACKUP:
        mail_backup_code_used(user, mailer)
    return via == VIA_BACKUP


# --------- Свой второй фактор ---------


@router.get("/auth/2fa", response_model=TwoFactorStatusOut)
def my_two_factor(current_user: User = Depends(get_current_user_protection_ok)):
    status = two_factor_store.status(current_user.user_id)
    return TwoFactorStatusOut(
        enabled=status.enabled, required=current_user.two_factor_required,
        method=status.method, backup_codes_left=status.backup_codes_left,
    )


@router.post("/auth/2fa/totp/setup", response_model=TotpSetupResponse)
def setup_totp(
    req: PasswordRequest,
    current_user: User = Depends(get_current_user_protection_ok),
    mailer: Mailer = Depends(get_mailer),
):
    """Новый секрет. Второй фактор начнёт действовать после первого
    верного кода (/auth/2fa/totp/confirm). Повторный вызов до подтверждения
    выдаёт новый секрет; если второй фактор уже включён — 409."""
    try:
        auth_store.check_password(current_user, req.password)
    except AuthError as exc:
        raise _auth_error(exc, mailer) from exc
    try:
        setup = two_factor_store.begin_totp(current_user.user_id, current_user.email)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return TotpSetupResponse(secret=setup.secret, otpauth_uri=setup.otpauth_uri)


@router.post("/auth/2fa/totp/confirm", response_model=BackupCodesResponse)
def confirm_totp(
    req: TotpConfirmRequest,
    current_user: User = Depends(get_current_user_protection_ok),
    mailer: Mailer = Depends(get_mailer),
):
    """Первый код из приложения. Неверный — 400 и неудача входа."""
    try:
        auth_store.check_throttle(current_user)
    except AuthError as exc:
        raise _auth_error(exc, mailer) from exc
    with db.transaction():
        codes = two_factor_store.confirm_totp(current_user.user_id, req.code)
        if codes is not None:
            events_store.add_account_event(current_user.user_id, TWO_FACTOR_ENABLED)
    if codes is None:
        try:
            auth_store.record_code_failure(current_user)
        except AuthError as exc:
            raise _auth_error(exc, mailer) from exc
    return BackupCodesResponse(backup_codes=codes)


@router.post("/auth/2fa/backup-codes", response_model=BackupCodesResponse)
def regenerate_backup_codes(
    req: PasswordAndCodeRequest,
    current_user: User = Depends(get_current_user_protection_ok),
    mailer: Mailer = Depends(get_mailer),
):
    if not two_factor_store.is_enabled(current_user.user_id):
        raise HTTPException(status_code=409, detail="Второй фактор не включён")
    _check_password_and_code(current_user, req.password, req.code, mailer)
    with db.transaction():
        codes = two_factor_store.regenerate_backup_codes(current_user.user_id)
        events_store.add_account_event(current_user.user_id, BACKUP_CODES_REGENERATED)
    return BackupCodesResponse(backup_codes=codes)


@router.post("/auth/2fa/disable")
def disable_two_factor(
    req: PasswordAndCodeRequest,
    current_user: User = Depends(get_current_user_protection_ok),
    mailer: Mailer = Depends(get_mailer),
):
    if current_user.two_factor_required:
        raise HTTPException(status_code=403, detail=WORK_ACCOUNT_DISABLE_DETAIL)
    if not two_factor_store.is_enabled(current_user.user_id):
        raise HTTPException(status_code=409, detail="Второй фактор не включён")
    _check_password_and_code(current_user, req.password, req.code, mailer)
    with db.transaction():
        two_factor_store.remove(current_user.user_id)
        events_store.add_account_event(current_user.user_id, TWO_FACTOR_DISABLED)
    return {"status": "two_factor_disabled"}


# --------- Сброс по праву роли ---------


@router.post("/orgs/{org_id}/members/{user_id}/two-factor/reset")
def reset_member_two_factor(
    org_id: str, user_id: str,
    current_user: User = Depends(get_current_user),
    mailer: Mailer = Depends(get_mailer),
):
    """Сброс второго фактора человека (потерян телефон и резервные коды).
    409 — второй фактор не настроен, сбрасывать нечего."""
    require_sessions_authority(org_id, user_id, current_user)
    with db.transaction():
        if not auth_store.reset_two_factor(user_id):
            raise HTTPException(status_code=409, detail="Второй фактор не настроен")
        events_store.add_account_event(user_id, TWO_FACTOR_RESET, actor_id=current_user.user_id)
        events_store.add_security_event(
            org_id, TWO_FACTOR_RESET, user_id=user_id, actor_id=current_user.user_id,
        )
    target = auth_store.user_by_id(user_id)
    if target is not None:
        mail_two_factor_reset(target, mailer)
    return {"status": "two_factor_reset"}
