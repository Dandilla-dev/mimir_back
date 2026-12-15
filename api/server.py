"""
api/server.py — FastAPI-приложение, единая точка входа для всех клиентов
(веб, мобильное, Telegram и т.д. через прямой HTTP).

Здесь только сборка: жизненный цикл (фоновые задачи, пул БД), CORS и
подключение маршрутов. Маршруты — api/routes/*, общие проверки прав и
экземпляры сторов — api/deps.py, модели запросов/ответов — api/schemas.py.

Запуск:
    uvicorn api.server:app --host 0.0.0.0 --port 8000 --reload --no-access-log

ЖУРНАЛ ЗАПРОСОВ ВЫКЛЮЧЕН (аудит Б24, принцип «без IP»): uvicorn пишет
адрес клиента в каждую строку журнала запросов. Флаг --no-access-log
выключает его при запуске, а lifespan выключает ещё раз — на случай, если
флаг забыли. Обратный прокси при деплое (шаг 6) тоже настраивается без
записи адресов.
"""

from __future__ import annotations

import asyncio
import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from api.deps import auth_store, messages_store, offboarding, settings
from api.upload_limit import UploadLimitMiddleware
from api.routes import (
    auth, contacts, messages, moderation, org_dlp, orgs, sessions, two_factor, users,
)
from core import db

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("mimir.api")

# Как часто фоновая задача убирает просроченное: содержимое сообщений,
# отклонённых модерацией больше суток назад ([РЕШЕНИЕ 10]), просроченные
# сессии, временные пропуска входа, старые записи попыток входа и аккаунты исключённых, чей 7-дневный
# срок вышел (core/offboarding.py, Б19).
PURGE_INTERVAL_SECONDS = int(os.getenv("PURGE_INTERVAL_SECONDS", "3600"))


async def _purge_loop() -> None:
    """Раз в PURGE_INTERVAL_SECONDS. Синхронные запросы к БД — в отдельном
    потоке, чтобы не блокировать event loop. Сбой одной итерации
    логируется и не останавливает цикл."""
    while True:
        for job in (
            messages_store.purge_rejected_content,
            auth_store.purge_expired_sessions,
            auth_store.purge_expired_passes,
            auth_store.purge_old_login_attempts,
            offboarding.erase_due,
        ):
            try:
                await asyncio.to_thread(job)
            except Exception:
                logger.exception("Фоновая уборка не удалась: %s", job.__name__)
        await asyncio.sleep(PURGE_INTERVAL_SECONDS)


ACCESS_LOGGER = "uvicorn.access"


def disable_access_log() -> None:
    """Выключает журнал запросов uvicorn: в нём IP-адрес клиента (Б24).
    Вызывается при старте приложения, когда uvicorn уже настроил журналы."""
    logging.getLogger(ACCESS_LOGGER).disabled = True


@asynccontextmanager
async def lifespan(_app: FastAPI):
    disable_access_log()
    if settings.mail.backend == "log":
        logger.warning(
            "MAIL_BACKEND=log: коды подтверждения email пишутся в лог, письма не "
            "отправляются. Для боевого сервера задайте MAIL_BACKEND=smtp (core/mailer.py)."
        )
    purge_task = asyncio.create_task(_purge_loop())
    try:
        yield
    finally:
        purge_task.cancel()
        db.close_pool()


app = FastAPI(title="Mimir API", version="0.2.0", lifespan=lifespan)

# CORS: браузер пускает к API только фронтенд с этих адресов
# (CORS_ORIGINS в .env, по умолчанию — Vite dev-сервер).
app.add_middleware(
    CORSMiddleware,
    allow_origins=list(settings.server.cors_origins),
    allow_methods=["*"],
    allow_headers=["*"],
)

# Потолок тела POST /messages/send — до разбора формы (аудит, Б6).
app.add_middleware(UploadLimitMiddleware, limits=lambda: settings.uploads)

for module in (auth, sessions, two_factor, users, contacts, messages, moderation, orgs, org_dlp):
    app.include_router(module.router)


@app.get("/health")
def health():
    return {"status": "ok"}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "api.server:app",
        host=settings.server.host,
        port=settings.server.port,
        reload=settings.server.debug,
        access_log=False,  # в журнале запросов — IP клиента (Б24)
    )
