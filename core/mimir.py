"""
core/mimir.py — чат-ассистент: конфиг, память разговора, роутер, Claude.
"""

from __future__ import annotations

import logging

from core.config import Settings, get_settings
from core.memory import MemoryStore
from core.router import Router
from models.claude_adapter import ClaudeAdapter

logger = logging.getLogger("mimir.core")


class Mimir:
    """Главная точка входа для приложений: один Mimir на процесс/сервер."""

    def __init__(self, settings: Settings | None = None):
        self.settings = settings or get_settings()
        self.memory = MemoryStore()

        self.claude = ClaudeAdapter(self.settings.claude)
        self.router = Router(claude=self.claude)

        logger.info("Мимир инициализирован (модель: %s)", self.settings.claude.model)

    async def chat(self, session_id: str, user_message: str) -> str:
        """Обычное текстовое сообщение от пользователя -> ответ Мимира."""
        session = self.memory.get(session_id)
        session.add("user", user_message)

        result = await self.router.route_text(session.to_api_messages())

        session.add("assistant", result.text)
        return result.text

    def reset_session(self, session_id: str) -> None:
        self.memory.drop(session_id)
