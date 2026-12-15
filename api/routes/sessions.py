"""
api/routes/sessions.py — сеансы, устройства входа и события (шаг 2, блок 1;
аудит Б12; claude/mimir_account_protection_v1.md §3.2–§3.4).

СВОИ — каждому пользователю:
- GET    /auth/sessions                 — свои действующие сеансы: устройство,
  дата входа, дата последнего использования, отметка «текущий»;
- DELETE /auth/sessions/{session_id}    — закрыть любой свой сеанс (текущий —
  то же, что выйти);
- POST   /auth/sessions/close-others    — закрыть все, кроме текущего;
- GET    /auth/events                   — события своего аккаунта.

ЧУЖИЕ — по лестнице ролей (api/deps.require_sessions_authority):
сотрудника — офицер, офицера и заместителя — только владелец, владельца —
никто. Кто может закрыть — тот и видит:
- GET  /orgs/{org_id}/members/{user_id}/devices        — все устройства
  человека: название, дата последнего входа, открыт ли сеанс; и его второй
  фактор — настроен ли, тип, сколько резервных кодов осталось (Р-Б2.6);
- POST /orgs/{org_id}/members/{user_id}/sessions/close — закрыть все его
  сеансы. След — событие аккаунта человеку и событие безопасности, с
  автором.

СОБЫТИЯ БЕЗОПАСНОСТИ организации — её офицерам:
- GET /orgs/{org_id}/security-events.

Все даты — с точностью до дня. Мимир сообщает, решений не принимает:
ни один из этих маршрутов ничего не блокирует сам.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query

from api.deps import (
    auth_store, events_store, get_current_user, require_security_officer,
    require_sessions_authority, two_factor_store,
)
from api.schemas import (
    AccountEventOut, AccountEventsListResponse, LoginDeviceOut, LoginDevicesListResponse,
    SecurityEventOut, SecurityEventsListResponse, SessionOut, SessionsListResponse,
    TwoFactorSummaryOut,
)
from core import db
from core.auth_store import User
from core.events_store import MAX_LIST, SESSIONS_CLOSED

router = APIRouter()


# --------- Свои сеансы и события ---------


@router.get("/auth/sessions", response_model=SessionsListResponse)
def list_my_sessions(current_user: User = Depends(get_current_user)):
    sessions = auth_store.list_sessions(current_user.user_id)
    return SessionsListResponse(sessions=[
        SessionOut(
            session_id=s.session_id, device_id=s.device_id, device_name=s.device_name,
            created_on=s.created_on, last_used_on=s.last_used_on, expires_on=s.expires_on,
            current=s.session_id == current_user.session_id,
        )
        for s in sessions
    ])


@router.delete("/auth/sessions/{session_id}")
def close_my_session(session_id: str, current_user: User = Depends(get_current_user)):
    if not auth_store.close_session(current_user.user_id, session_id):
        raise HTTPException(status_code=404, detail="Сеанс не найден")
    return {"status": "closed", "was_current": session_id == current_user.session_id}


@router.post("/auth/sessions/close-others")
def close_my_other_sessions(current_user: User = Depends(get_current_user)):
    closed = auth_store.close_other_sessions(current_user.user_id, current_user.session_id)
    return {"status": "closed", "closed": closed}


@router.get("/auth/events", response_model=AccountEventsListResponse)
def list_my_events(
    limit: int = Query(default=100, ge=1, le=MAX_LIST),
    current_user: User = Depends(get_current_user),
):
    events = events_store.list_account_events(current_user.user_id, limit)
    return AccountEventsListResponse(events=[
        AccountEventOut(
            event_id=e.event_id, kind=e.kind, occurred_on=e.occurred_on,
            device_name=e.device_name, actor_id=e.actor_id,
        )
        for e in events
    ])


# --------- Чужие устройства и сеансы — по лестнице ролей ---------


@router.get(
    "/orgs/{org_id}/members/{user_id}/devices", response_model=LoginDevicesListResponse,
)
def list_member_devices(org_id: str, user_id: str, current_user: User = Depends(get_current_user)):
    require_sessions_authority(org_id, user_id, current_user)
    devices = auth_store.list_devices(user_id)
    tf = two_factor_store.status(user_id)
    return LoginDevicesListResponse(
        devices=[
            LoginDeviceOut(
                device_id=d.device_id, name=d.name, last_login_on=d.last_login_on,
                has_open_session=d.has_open_session,
            )
            for d in devices
        ],
        two_factor=TwoFactorSummaryOut(
            configured=tf.enabled, method=tf.method,
            backup_codes_left=tf.backup_codes_left if tf.enabled else None,
        ),
    )


@router.post("/orgs/{org_id}/members/{user_id}/sessions/close")
def close_member_sessions(
    org_id: str, user_id: str, current_user: User = Depends(get_current_user),
):
    """Закрывает все сеансы человека. Вход ему не закрыт — он может
    войти снова (закрыть вход — исключение или заморозка). Событие
    записывается, даже если открытых сеансов не было: след действия
    остаётся всегда."""
    require_sessions_authority(org_id, user_id, current_user)
    with db.transaction():
        closed = auth_store.close_all_sessions(user_id)
        events_store.add_account_event(user_id, SESSIONS_CLOSED, actor_id=current_user.user_id)
        events_store.add_security_event(
            org_id, SESSIONS_CLOSED, user_id=user_id, actor_id=current_user.user_id,
        )
    return {"status": "closed", "closed": closed}


# --------- События безопасности организации ---------


@router.get("/orgs/{org_id}/security-events", response_model=SecurityEventsListResponse)
def list_security_events(
    org_id: str,
    limit: int = Query(default=100, ge=1, le=MAX_LIST),
    current_user: User = Depends(get_current_user),
):
    require_security_officer(org_id, current_user)
    events = events_store.list_security_events(org_id, limit)
    return SecurityEventsListResponse(events=[
        SecurityEventOut(
            event_id=e.event_id, kind=e.kind, occurred_on=e.occurred_on,
            user_id=e.user_id, device_name=e.device_name, actor_id=e.actor_id,
        )
        for e in events
    ])
