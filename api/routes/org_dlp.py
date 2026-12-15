"""
api/routes/org_dlp.py — DLP-базы организации, которые ведёт
security_officer: домены под наблюдением (блок 1), белый список ссылок
(блок 2), реестр устройств (блок 5), согласованный доступ и повышенные
права (блок 6), доверенные контрагенты (mimir_external_counterparty_v1.md
§3). Удаление везде мягкое ([РЕШЕНИЕ 11]).

Рабочие устройства (аудит Б25, claude/mimir_account_protection_v1.md
§3.8): офицер выбирает устройство из устройств входа сотрудника своей
организации — произвольную строку вписать нельзя. Правило DLP по
устройству работает только при включённой политике «только рабочие
устройства»; включение и выключение — событие безопасности с автором.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from api.deps import (
    access_store, auth_store, counterparties_store, events_store, get_current_user, org_store,
    require_security_officer, watchlist_store,
)
from api.schemas import (
    AccessGrantOut,
    AccessGrantsListResponse,
    AddCounterpartyRequest,
    AddDomainRequest,
    CounterpartiesListResponse,
    CounterpartyOut,
    TrustedContactIn,
    TrustedContactOut,
    DeviceOut,
    DevicesListResponse,
    GrantAccessRequest,
    RegisterDeviceRequest,
    WatchlistDomainOut,
    WatchlistListResponse,
    WhitelistDomainOut,
    WhitelistListResponse,
    WorkDevicesPolicy,
)
from core.access_store import AccessError
from core.auth_store import User
from core import db
from core.counterparties_store import CounterpartiesError
from core.events_store import WORK_DEVICES_POLICY_OFF, WORK_DEVICES_POLICY_ON
from core.watchlist_store import WatchlistError

router = APIRouter()


@router.post("/orgs/{org_id}/watchlist", response_model=WatchlistDomainOut)
def add_watchlisted_domain(
    org_id: str, req: AddDomainRequest, current_user: User = Depends(get_current_user)
):
    """Блок 1 (mimir_dlp_features_v1.md) — домен под наблюдением: конкурент
    для исходящих, известный источник фишинга для входящих. Только
    security_officer организации — см. require_security_officer."""
    require_security_officer(org_id, current_user)
    try:
        entry = watchlist_store.add_watchlisted(org_id, req.domain, current_user.user_id, req.reason)
    except WatchlistError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return WatchlistDomainOut(**entry.to_public_dict())


@router.get("/orgs/{org_id}/watchlist", response_model=WatchlistListResponse)
def list_watchlisted_domains(org_id: str, current_user: User = Depends(get_current_user)):
    require_security_officer(org_id, current_user)
    domains = watchlist_store.list_watchlisted(org_id)
    return WatchlistListResponse(domains=[WatchlistDomainOut(**e.to_public_dict()) for e in domains])


@router.delete("/orgs/{org_id}/watchlist/{entry_id}")
def remove_watchlisted_domain(
    org_id: str, entry_id: str, current_user: User = Depends(get_current_user)
):
    require_security_officer(org_id, current_user)
    try:
        watchlist_store.remove_watchlisted(org_id, entry_id, current_user.user_id)
    except WatchlistError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"status": "removed"}


@router.get("/link-whitelist/default", response_model=list[str])
def default_whitelisted_link_domains(current_user: User = Depends(get_current_user)):
    """Общий read-only список для всех организаций (см. docstring
    core/watchlist_store.py, "проблема холодного старта") — фронтенду
    нужен отдельно от org-специфичного /orgs/{org_id}/link-whitelist,
    чтобы показать officer'у, что уже разрешено, а что можно добавить."""
    return watchlist_store.list_default_whitelisted()


@router.post("/orgs/{org_id}/link-whitelist", response_model=WhitelistDomainOut)
def add_whitelisted_link_domain(
    org_id: str, req: AddDomainRequest, current_user: User = Depends(get_current_user)
):
    """Блок 2 (mimir_dlp_features_v1.md) — одобренный домен для внешних
    ссылок в сообщениях. Полярность обратная watchlist: домен, НЕ
    внесённый сюда, трактуется парсером как "не в белом списке" (см.
    docstring core/watchlist_store.py)."""
    require_security_officer(org_id, current_user)
    try:
        entry = watchlist_store.add_whitelisted_link(org_id, req.domain, current_user.user_id, req.reason)
    except WatchlistError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return WhitelistDomainOut(**entry.to_public_dict())


@router.get("/orgs/{org_id}/link-whitelist", response_model=WhitelistListResponse)
def list_whitelisted_link_domains(org_id: str, current_user: User = Depends(get_current_user)):
    require_security_officer(org_id, current_user)
    domains = watchlist_store.list_whitelisted(org_id)
    return WhitelistListResponse(domains=[WhitelistDomainOut(**e.to_public_dict()) for e in domains])


@router.delete("/orgs/{org_id}/link-whitelist/{entry_id}")
def remove_whitelisted_link_domain(
    org_id: str, entry_id: str, current_user: User = Depends(get_current_user)
):
    require_security_officer(org_id, current_user)
    try:
        watchlist_store.remove_whitelisted_link(org_id, entry_id, current_user.user_id)
    except WatchlistError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"status": "removed"}


# --------- Устройства + роли доступа (core/access_store.py, блоки 5 и 6) ---------


@router.post("/orgs/{org_id}/devices", response_model=DeviceOut)
def register_device(
    org_id: str, req: RegisterDeviceRequest, current_user: User = Depends(get_current_user)
):
    """Блок 5 — рабочее устройство. Регистрирует только security_officer
    (самостоятельная регистрация сотрудником не предусмотрена, см.
    docstring core/access_store.py). Устройство — одно из устройств входа
    сотрудника этой организации (аудит Б25)."""
    require_security_officer(org_id, current_user)
    membership = org_store.get_active_membership(req.user_id)
    if membership is None or membership.org_id != org_id:
        raise HTTPException(status_code=400, detail="Пользователь не состоит в этой организации")
    name = auth_store.device_name_of(req.user_id, req.device_id)
    if name is None:
        raise HTTPException(
            status_code=400, detail="Это не устройство входа этого сотрудника",
        )
    try:
        entry = access_store.register_device(
            org_id, req.device_id, req.user_id, current_user.user_id, req.label or name,
        )
    except AccessError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return DeviceOut(**entry.to_public_dict())


@router.get("/orgs/{org_id}/devices", response_model=DevicesListResponse)
def list_devices(org_id: str, current_user: User = Depends(get_current_user)):
    require_security_officer(org_id, current_user)
    devices = access_store.list_devices(org_id)
    return DevicesListResponse(devices=[DeviceOut(**d.to_public_dict()) for d in devices])


@router.delete("/orgs/{org_id}/devices/{entry_id}")
def unregister_device(org_id: str, entry_id: str, current_user: User = Depends(get_current_user)):
    require_security_officer(org_id, current_user)
    try:
        access_store.unregister_device(org_id, entry_id, current_user.user_id)
    except AccessError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"status": "removed"}


@router.get("/orgs/{org_id}/policy/work-devices-only", response_model=WorkDevicesPolicy)
def get_work_devices_policy(org_id: str, current_user: User = Depends(get_current_user)):
    require_security_officer(org_id, current_user)
    return WorkDevicesPolicy(enabled=access_store.work_devices_only(org_id))


@router.put("/orgs/{org_id}/policy/work-devices-only", response_model=WorkDevicesPolicy)
def set_work_devices_policy(
    org_id: str, req: WorkDevicesPolicy, current_user: User = Depends(get_current_user),
):
    """Включено — вложение не с рабочего устройства даёт сигнал DLP
    (аномалию); выключено (по умолчанию) — правило по устройству молчит."""
    require_security_officer(org_id, current_user)
    with db.transaction():
        if access_store.set_work_devices_only(org_id, req.enabled, current_user.user_id):
            events_store.add_security_event(
                org_id,
                WORK_DEVICES_POLICY_ON if req.enabled else WORK_DEVICES_POLICY_OFF,
                actor_id=current_user.user_id,
            )
    return WorkDevicesPolicy(enabled=req.enabled)


@router.post("/orgs/{org_id}/access/legitimate", response_model=AccessGrantOut)
def grant_legitimate_access(
    org_id: str, req: GrantAccessRequest, current_user: User = Depends(get_current_user)
):
    """Блок 6 — согласованный security_officer доступ сотрудника к данным
    организации (уточнено в чате 2026-09-16, см. docstring
    core/access_store.py: грант на уровне сотрудника, не на конкретное
    дело/контрагента — такого понятия в системе нет)."""
    require_security_officer(org_id, current_user)
    try:
        grant = access_store.grant_legitimate_access(org_id, req.user_id, current_user.user_id, req.note)
    except AccessError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return AccessGrantOut(**grant.to_public_dict())


@router.get("/orgs/{org_id}/access/legitimate", response_model=AccessGrantsListResponse)
def list_legitimate_access(org_id: str, current_user: User = Depends(get_current_user)):
    require_security_officer(org_id, current_user)
    grants = access_store.list_legitimate_access(org_id)
    return AccessGrantsListResponse(grants=[AccessGrantOut(**g.to_public_dict()) for g in grants])


@router.delete("/orgs/{org_id}/access/legitimate/{entry_id}")
def revoke_legitimate_access(
    org_id: str, entry_id: str, current_user: User = Depends(get_current_user)
):
    require_security_officer(org_id, current_user)
    try:
        access_store.revoke_legitimate_access(org_id, entry_id, current_user.user_id)
    except AccessError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"status": "removed"}


@router.post("/orgs/{org_id}/access/elevated", response_model=AccessGrantOut)
def grant_elevated_rights(
    org_id: str, req: GrantAccessRequest, current_user: User = Depends(get_current_user)
):
    require_security_officer(org_id, current_user)
    try:
        grant = access_store.grant_elevated_rights(org_id, req.user_id, current_user.user_id, req.note)
    except AccessError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return AccessGrantOut(**grant.to_public_dict())


@router.get("/orgs/{org_id}/access/elevated", response_model=AccessGrantsListResponse)
def list_elevated_rights(org_id: str, current_user: User = Depends(get_current_user)):
    require_security_officer(org_id, current_user)
    grants = access_store.list_elevated_rights(org_id)
    return AccessGrantsListResponse(grants=[AccessGrantOut(**g.to_public_dict()) for g in grants])


@router.delete("/orgs/{org_id}/access/elevated/{entry_id}")
def revoke_elevated_rights(
    org_id: str, entry_id: str, current_user: User = Depends(get_current_user)
):
    require_security_officer(org_id, current_user)
    try:
        access_store.revoke_elevated_rights(org_id, entry_id, current_user.user_id)
    except AccessError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"status": "removed"}

# --------- Доверенные контрагенты (mimir_external_counterparty_v1.md §3) ---------
#
# Офицер при заключении договора опрашивает контрагента и вносит названных
# им лиц. Всё — только security_officer, в том числе просмотр: рядовой
# сотрудник не должен знать, куда слать незаметнее.


@router.post("/orgs/{org_id}/counterparties", response_model=CounterpartyOut)
def add_counterparty(
    org_id: str, req: AddCounterpartyRequest, current_user: User = Depends(get_current_user),
):
    """Новый доверенный контрагент, сразу с лицами (необязательно).
    Повтор адреса, уже доверенного в этой организации, — 400, и не
    вносится ничего."""
    require_security_officer(org_id, current_user)
    try:
        counterparty = counterparties_store.add_counterparty(
            org_id, req.name, current_user.user_id,
            contacts=[(c.email, c.name) for c in req.contacts],
        )
    except CounterpartiesError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return CounterpartyOut(**counterparty.to_public_dict())


@router.get("/orgs/{org_id}/counterparties", response_model=CounterpartiesListResponse)
def list_counterparties(org_id: str, current_user: User = Depends(get_current_user)):
    require_security_officer(org_id, current_user)
    return CounterpartiesListResponse(counterparties=[
        CounterpartyOut(**c.to_public_dict())
        for c in counterparties_store.list_counterparties(org_id)
    ])


@router.delete("/orgs/{org_id}/counterparties/{counterparty_id}")
def revoke_counterparty(
    org_id: str, counterparty_id: str, current_user: User = Depends(get_current_user),
):
    """Отозвать доверие контрагенту целиком — вместе со всеми его лицами.
    Решение принимает руководство на месте, исполняет офицер."""
    require_security_officer(org_id, current_user)
    try:
        counterparties_store.revoke_counterparty(org_id, counterparty_id, current_user.user_id)
    except CounterpartiesError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"status": "revoked"}


@router.post(
    "/orgs/{org_id}/counterparties/{counterparty_id}/contacts", response_model=TrustedContactOut,
)
def add_trusted_contact(
    org_id: str, counterparty_id: str, req: TrustedContactIn,
    current_user: User = Depends(get_current_user),
):
    require_security_officer(org_id, current_user)
    try:
        contact = counterparties_store.add_contact(
            org_id, counterparty_id, req.email, req.name, current_user.user_id,
        )
    except CounterpartiesError as exc:
        status = 404 if "не найден" in str(exc) else 400
        raise HTTPException(status_code=status, detail=str(exc)) from exc
    return TrustedContactOut(**contact.to_public_dict())


@router.delete("/orgs/{org_id}/counterparties/{counterparty_id}/contacts/{contact_id}")
def revoke_trusted_contact(
    org_id: str, counterparty_id: str, contact_id: str,
    current_user: User = Depends(get_current_user),
):
    """Отозвать доверие одному лицу (например, уволился у контрагента)."""
    require_security_officer(org_id, current_user)
    try:
        counterparties_store.revoke_contact(org_id, counterparty_id, contact_id, current_user.user_id)
    except CounterpartiesError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"status": "revoked"}
