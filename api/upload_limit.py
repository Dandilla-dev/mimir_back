"""
api/upload_limit.py — потолок размера тела для POST /messages/send (аудит, Б6).

Starlette разбирает multipart до того, как запрос попадает в обработчик,
и складывает файлы во временные файлы на диске. Без потолка один запрос
на десятки гигабайт заполнил бы диск сервера раньше любой проверки в коде
маршрута. Поэтому проверка стоит здесь, на уровне ASGI:

  - заявленный Content-Length больше потолка — 413 сразу, тело не читается;
  - тело без Content-Length (chunked) или с ложным Content-Length — байты
    считаются по мере чтения, на превышении чтение обрывается и
    возвращается 413.

Потолок — UploadLimits.max_request_bytes (файлы сообщения плюс 1 МБ на
текст и служебные части формы). Пофайловые лимиты и число файлов
проверяет сам маршрут (api/routes/messages.py).
"""

from __future__ import annotations

import json
from typing import Callable

from starlette.exceptions import HTTPException

from core.config import UploadLimits

LIMITED_PATHS = frozenset({"/messages/send"})

DETAIL = "Сообщение слишком большое"


class _BodyTooLarge(HTTPException):
    """HTTPException, а не просто Exception: FastAPI превращает любую другую
    ошибку при разборе тела в 400, а HTTPException пропускает как есть —
    и клиент получает 413 от обработчика исключений приложения."""

    def __init__(self) -> None:
        super().__init__(status_code=413, detail=DETAIL)


class UploadLimitMiddleware:
    def __init__(self, app, limits: Callable[[], UploadLimits]):
        self.app = app
        # Функция, а не значение: лимиты читаются на каждом запросе
        # (тесты подменяют их на маленькие).
        self.limits = limits

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] != "POST" or scope["path"] not in LIMITED_PATHS:
            await self.app(scope, receive, send)
            return

        ceiling = self.limits().max_request_bytes

        declared = dict(scope.get("headers") or []).get(b"content-length")
        if declared is not None:
            try:
                if int(declared) > ceiling:
                    await _send_413(send)
                    return
            except ValueError:
                await _send_413(send)
                return

        received = 0
        response_started = False

        async def counting_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > ceiling:
                    raise _BodyTooLarge
            return message

        async def tracking_send(message):
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, counting_receive, tracking_send)
        except _BodyTooLarge:
            if response_started:
                raise
            await _send_413(send)


async def _send_413(send) -> None:
    body = json.dumps({"detail": DETAIL}, ensure_ascii=False).encode("utf-8")
    await send({
        "type": "http.response.start",
        "status": 413,
        "headers": [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode()),
            (b"connection", b"close"),
        ],
    })
    await send({"type": "http.response.body", "body": body})
