"""
api/routes/messages.py — отправка сообщений и их чтение (транспорт, слой 1).

Транспорт ничего не знает про DLP, модерацию, изоляцию и организации.
Перед доставкой может стоять проверяющий (core/delivery_gate.py; для
организаций это DLP — core/dlp_gate.py). Транспорт выполняет его ответ:
- DELIVER — сохранить как доставленное;
- HOLD    — сохранить невидимым до решения человека, вернуть hold_id;
- REFUSE  — ничего не сохранять, вернуть отправителю ошибку.
Проверяющего нет (мессенджер без DLP, Продукт 3) — доставляется всегда.
Граница проверяется tests/test_layer_boundary.py; подробно —
mimir_layer_separation_v1.md.

Вся отправка — одна транзакция БД: решение проверяющего, сообщение и всё,
что проверяющий у себя записал, — либо записано всё, либо ничего.

/messages/send принимает multipart/form-data: вложения — настоящие файлы
(UploadFile), recipient_ids — повторяющееся поле формы
(recipient_ids=u2&recipient_ids=u3). Размер вложений ограничен
(UPLOAD_MAX_* в .env): превышение — 413, ничего не сохраняется.

Устройство отправителя определяет сервер — по сеансу, с которого пришёл
запрос (аудит Б25). Поле device_id от клиента отклоняется (400): раньше
сервер ему верил, и любой мог назвать зарегистрированное рабочее
устройство, чтобы обойти правило DLP.
"""

from __future__ import annotations

import mimetypes
from urllib.parse import quote

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Response, UploadFile
from fastapi.concurrency import run_in_threadpool

from api.deps import get_current_user, get_delivery_gate, messages_store, settings
from api.schemas import (
    ConversationOut, ConversationsListResponse, MessageOut, MessagePendingModerationOut,
    MessagesListResponse, message_to_out,
)
from core import db
from core.auth_store import User
from core.config import MB
from core.delivery_gate import DeliveryGate, GateAction, GateDecision
from core.messages_store import Attachment, MessagesError, MessageStatus

router = APIRouter()

DEVICE_FROM_CLIENT_DETAIL = (
    "Устройство отправителя определяет сервер по сеансу — поле device_id не принимается"
)


@router.post("/messages/send", response_model=MessageOut | MessagePendingModerationOut)
async def send_message(
    recipient_ids: list[str] = Form(...),
    text: str = Form(""),
    files: list[UploadFile] = File(default=[]),
    device_id: str | None = Form(default=None),
    current_user: User = Depends(get_current_user),
    gate: DeliveryGate | None = Depends(get_delivery_gate),
):
    if device_id is not None:
        raise HTTPException(status_code=400, detail=DEVICE_FROM_CLIENT_DETAIL)
    attachments = await _read_attachments(files)

    # Чтение файлов — асинхронное; всё остальное (запросы к БД) — в
    # отдельном потоке, чтобы не блокировать event loop на время запросов.
    return await run_in_threadpool(
        _send_message_sync, current_user, recipient_ids, text, attachments,
        current_user.device_id, gate,
    )


READ_CHUNK = 64 * 1024


def _too_large(detail: str) -> HTTPException:
    return HTTPException(status_code=413, detail=detail)


async def _read_attachments(files: list[UploadFile]) -> list[dict]:
    """Читает вложения кусками и обрывает чтение на первом превышении
    лимита (аудит, Б6): ни один файл не попадает в память целиком сверх
    лимита, а при отказе ничего не сохраняется — до БД дело не доходит.
    Общий потолок тела запроса держит api/upload_limit.py."""
    limits = settings.uploads
    if len(files) > limits.max_files:
        raise _too_large(f"Не больше {limits.max_files} файлов в одном сообщении")

    attachments: list[dict] = []
    total = 0
    for f in files:
        chunks: list[bytes] = []
        size = 0
        while chunk := await f.read(READ_CHUNK):
            size += len(chunk)
            total += len(chunk)
            if size > limits.max_file_bytes:
                raise _too_large(
                    f"Файл {f.filename!r} больше {limits.max_file_bytes // MB} МБ"
                )
            if total > limits.max_message_bytes:
                raise _too_large(
                    f"Вложения сообщения больше {limits.max_message_bytes // MB} МБ вместе"
                )
            chunks.append(chunk)
        attachments.append({"filename": f.filename, "content": b"".join(chunks)})
    return attachments


def _send_message_sync(
    current_user: User,
    recipient_ids: list[str],
    text: str,
    attachments: list[dict],
    device_id: str | None,
    gate: DeliveryGate | None,
) -> MessageOut | MessagePendingModerationOut:
    # HTTPException внутри блока откатывает всю транзакцию.
    with db.transaction():
        try:
            message = messages_store.build_message(
                sender_id=current_user.user_id,
                recipient_ids=recipient_ids,
                text=text,
                attachments=attachments,
                device_id=device_id,
            )
        except MessagesError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        decision = gate.inspect(message) if gate is not None else GateDecision.deliver()

        if decision.action == GateAction.REFUSE:
            raise HTTPException(
                status_code=decision.refusal_status, detail=decision.refusal_detail,
            )

        status = (
            MessageStatus.PENDING_MODERATION if decision.action == GateAction.HOLD
            else MessageStatus.DELIVERED
        )
        messages_store.store(message, status=status)
        receipt = gate.record(message, decision) if gate is not None else None

        if decision.action == GateAction.HOLD:
            return MessagePendingModerationOut(
                hold_id=receipt.hold_id, threat_reasons=decision.reasons,
            )
        return message_to_out(message)


# --------- Чтение ---------
#
# Все списки — постранично: ?limit=N (по умолчанию 50, максимум 200) и
# ?before=<курсор из next_before предыдущего ответа>. Внутри страницы —
# от старых к новым, первая страница — самые свежие.

PAGE_LIMIT = Query(50, ge=1, le=200)


def _messages_page(page) -> MessagesListResponse:
    return MessagesListResponse(
        messages=[message_to_out(m) for m in page.messages],
        next_before=page.next_before,
    )


@router.get("/messages/history/{other_user_id}", response_model=MessagesListResponse)
def message_history(
    other_user_id: str,
    limit: int = PAGE_LIMIT,
    before: str | None = None,
    current_user: User = Depends(get_current_user),
):
    """История 1-на-1 переписки. Для групп — /conversations/{key}/messages."""
    return _messages_page(messages_store.conversation_history(
        [current_user.user_id, other_user_id], limit=limit, before=before,
    ))


@router.get("/messages/inbox", response_model=MessagesListResponse)
def message_inbox(
    limit: int = PAGE_LIMIT,
    before: str | None = None,
    current_user: User = Depends(get_current_user),
):
    """Все доставленные сообщения пользователя (входящие и исходящие) —
    общая лента. Для экрана чатов удобнее /conversations."""
    return _messages_page(messages_store.inbox(current_user.user_id, limit=limit, before=before))


@router.get("/conversations", response_model=ConversationsListResponse)
def list_conversations(
    limit: int = PAGE_LIMIT,
    before: str | None = None,
    current_user: User = Depends(get_current_user),
):
    """Список чатов: по одному на каждый набор участников (1-на-1 или
    группа), с последним сообщением, свежие первыми. Имена участников —
    через /users?ids=..."""
    page = messages_store.conversations(current_user.user_id, limit=limit, before=before)
    return ConversationsListResponse(
        conversations=[ConversationOut(**vars(c)) for c in page.conversations],
        next_before=page.next_before,
    )


@router.get("/conversations/{conversation_key}/messages", response_model=MessagesListResponse)
def conversation_messages(
    conversation_key: str,
    limit: int = PAGE_LIMIT,
    before: str | None = None,
    current_user: User = Depends(get_current_user),
):
    """Сообщения одного чата по conversation_key из /conversations —
    работает и для групп. Только для участника этого чата."""
    participants = conversation_key.split(":")
    if current_user.user_id not in participants:
        raise HTTPException(status_code=404, detail="Чат не найден")
    return _messages_page(messages_store.conversation_history(
        participants, limit=limit, before=before,
    ))


# --------- Вложения ---------

ATTACHMENT_NOT_FOUND = "Вложение не найдено"


def load_attachment(message_id: str, attachment_id: str):
    """(message, attachment) или HTTPException: 410 — содержимое стёрто,
    404 — нет такого. Общая часть для транспорта и для модерации
    (api/routes/moderation.py — офицер скачивает вложение удержанного)."""
    try:
        return messages_store.get_attachment(message_id, attachment_id)
    except MessagesError as exc:
        if "удалено" in str(exc):
            raise HTTPException(status_code=410, detail=str(exc)) from exc
        raise HTTPException(status_code=404, detail=ATTACHMENT_NOT_FOUND) from exc


def attachment_response(attachment: Attachment) -> Response:
    """Файл всегда отдаётся на скачивание (Content-Disposition: attachment),
    а не открывается в браузере: иначе присланный HTML/SVG выполнился бы
    как страница нашего сайта."""
    media_type = mimetypes.guess_type(attachment.filename)[0] or "application/octet-stream"
    return Response(
        content=attachment.content,
        media_type=media_type,
        headers={
            "Content-Disposition": f"attachment; filename*=UTF-8''{quote(attachment.filename)}",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/messages/{message_id}/attachments/{attachment_id}")
def download_attachment(
    message_id: str, attachment_id: str, current_user: User = Depends(get_current_user),
):
    """Содержимое вложения. Кто может скачать:
    - отправитель — своё сообщение в любом статусе, пока содержимое не
      стёрто ([РЕШЕНИЕ 10]);
    - получатель — только доставленного сообщения (удержанное или
      отклонённое он не должен видеть даже по прямой ссылке).
    Всем остальным — 404, как будто вложения нет (не подтверждаем, что
    такой id существует).

    Офицер скачивает вложение удержанного сообщения не здесь, а через
    /moderation/{hold_id}/attachments/{attachment_id} — транспорт не
    знает про модерацию (mimir_layer_separation_v1.md §7)."""
    message, attachment = load_attachment(message_id, attachment_id)
    me = current_user.user_id
    allowed = (
        message.sender_id == me
        or (me in message.recipient_ids and message.status == MessageStatus.DELIVERED)
    )
    if not allowed:
        raise HTTPException(status_code=404, detail=ATTACHMENT_NOT_FOUND)
    return attachment_response(attachment)
