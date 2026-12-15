"""Название устройства входа из User-Agent — без версий
(core/device_name.py, claude/mimir_account_protection_v1.md §3.2)."""

import pytest

from core.device_name import device_name

CASES = [
    ("Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0", "Firefox, Linux"),
    ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
     "Chrome/131.0.0.0 Safari/537.36", "Chrome, Windows"),
    ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
     "Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0", "Edge, Windows"),
    ("Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) "
     "Version/18.1 Safari/605.1.15", "Safari, macOS"),
    ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 "
     "(KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1", "Safari, iOS"),
    ("Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) "
     "Chrome/131.0.0.0 Mobile Safari/537.36", "Chrome, Android"),
    ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
     "Chrome/131.0.0.0 YaBrowser/24.10.0.0 Safari/537.36", "Яндекс Браузер, Linux"),
    ("Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 (KHTML, like Gecko) "
     "Chrome/131.0.0.0 Safari/537.36 OPR/114.0.0.0", "Opera, Windows"),
    ("Mimir/0.1 (Android 14)", "Мимир, Android"),
    ("", "Неизвестная программа, неизвестная система"),
    (None, "Неизвестная программа, неизвестная система"),
    ("curl/8.5.0", "Неизвестная программа, неизвестная система"),
]


@pytest.mark.parametrize("user_agent, expected", CASES)
def test_device_name(user_agent, expected):
    assert device_name(user_agent) == expected


def test_no_versions_in_name():
    for user_agent, _ in CASES:
        assert not any(ch.isdigit() for ch in device_name(user_agent))
