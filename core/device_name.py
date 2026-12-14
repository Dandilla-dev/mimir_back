"""
core/device_name.py — название устройства входа из заголовка User-Agent.

Решение (claude/mimir_account_protection_v1.md §3.2): в списке сеансов
устройство называется типом программы и системы, БЕЗ ВЕРСИЙ — «Firefox,
Linux». Сам заголовок не хранится: в нём версии и подробности сборки,
которые по отдельности мало что значат, а вместе почти однозначно
выделяют один компьютер. Название — только для человека, по нему ничего
не решается: «новое устройство» определяется ключом устройства, а не
названием.

Своя небольшая разборка вместо библиотеки: нужны две грубые категории,
а лишняя зависимость — лишняя поверхность атаки (модель угроз П7.3).

Порядок проверок важен: заголовки браузеров «притворяются» друг другом.
Edge и Opera пишут в заголовке «Chrome», Chrome пишет «Safari», Android
пишет «Linux», iPad пишет «Mac OS X».
"""

from __future__ import annotations

MAX_USER_AGENT = 512

UNKNOWN_PROGRAM = "Неизвестная программа"
UNKNOWN_SYSTEM = "неизвестная система"

# (признак в заголовке, название) — первый совпавший побеждает.
_PROGRAMS = (
    ("Mimir/", "Мимир"),
    ("Edg", "Edge"),            # Edg/, EdgA/, EdgiOS/
    ("OPR/", "Opera"),
    ("Opera", "Opera"),
    ("YaBrowser/", "Яндекс Браузер"),
    ("Firefox/", "Firefox"),
    ("FxiOS/", "Firefox"),
    ("CriOS/", "Chrome"),
    ("Chrome/", "Chrome"),
    ("Chromium/", "Chromium"),
    ("Safari/", "Safari"),
)

_SYSTEMS = (
    ("Windows", "Windows"),
    ("iPhone", "iOS"),
    ("iPad", "iPadOS"),
    ("Android", "Android"),
    ("CrOS", "ChromeOS"),
    ("Macintosh", "macOS"),
    ("Mac OS X", "macOS"),
    ("Linux", "Linux"),
)


def _first_match(user_agent: str, table: tuple[tuple[str, str], ...]) -> str | None:
    for marker, name in table:
        if marker in user_agent:
            return name
    return None


def device_name(user_agent: str | None) -> str:
    """«Программа, система» без версий. Пустой или нераспознанный
    заголовок — «Неизвестная программа, неизвестная система»."""
    ua = (user_agent or "")[:MAX_USER_AGENT]
    program = _first_match(ua, _PROGRAMS) or UNKNOWN_PROGRAM
    system = _first_match(ua, _SYSTEMS) or UNKNOWN_SYSTEM
    return f"{program}, {system}"
