"""
Удалённые маршруты не возвращаются (аудит Б11, Б10: лишний чужой код —
лишняя поверхность атаки, модель угроз П7.3).
"""

from __future__ import annotations

import pytest

from api.server import app

REMOVED_PATHS = [
    "/sensor-event",  # Б11: классификация «сенсоров» PyTorch-сетью на случайных весах
    # Б10: старый чат — текст любого аккаунта уходил в Claude, история в памяти сервера
    "/chat",
    "/ws/chat",
    "/session/reset",
]


@pytest.mark.parametrize("path", REMOVED_PATHS)
def test_removed_route_is_not_registered(path):
    assert path not in {getattr(route, "path", None) for route in app.routes}
