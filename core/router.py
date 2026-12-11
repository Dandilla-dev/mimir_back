"""
core/router.py — роутер чат-ассистента: текстовое сообщение -> Claude.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

from models.claude_adapter import ClaudeAdapter

logger = logging.getLogger("mimir.router")


@dataclass
class RouteResult:
    source: str  # "claude"
    text: str


class Router:
    def __init__(self, claude: ClaudeAdapter):
        self._claude = claude

    async def route_text(self, session_messages: list[dict]) -> RouteResult:
        """Обычное текстовое сообщение пользователя -> Claude."""
        text = await self._claude.reply(session_messages)
        return RouteResult(source="claude", text=text)
