"""
core/two_factor.py — второй фактор TOTP и резервные коды (шаг 2, блок 2;
аудит Б20; claude/mimir_account_protection_v1.md §3.5–§3.6).

TOTP — одноразовый 6-значный код из приложения на телефоне. При включении
сервер создаёт СЕКРЕТ TOTP (случайная строка, своя у каждого человека) и
показывает его один раз — ссылкой для QR-кода. Приложение каждые 30 секунд
вычисляет из секрета и времени 6 цифр; сервер вычисляет то же и сверяет.

СЕКРЕТ В БАЗЕ — ЗАШИФРОВАН (решение Р-Б2.7): AES-256-GCM из библиотеки
cryptography. Шифр заодно проверяет подлинность записи; номер человека
входит в проверку (associated data), поэтому запись, перенесённую к
другому человеку, сервер не расшифрует. КЛЮЧ ШИФРОВАНИЯ СЕКРЕТОВ — один
на установку, в настройках сервера (TOTP_ENCRYPTION_KEY в .env), не в
базе: украденная копия базы без ключа бесполезна. Ключ читается в одном
месте — load_secret_key(); в группе 3 ключ будет приходить от отдельного
держателя (§3.9), и меняется только эта функция. Без ключа сервер не
запускается.

ОДИН КОД ДВАЖДЫ НЕ ПРИНИМАЕТСЯ: last_step — номер последнего принятого
30-секундного шага; код того же или более раннего шага отклоняется.
Допуск — один шаг в обе стороны (часы телефона спешат или отстают).

РЕЗЕРВНЫЕ КОДЫ — 10 одноразовых кодов вида xxxxx-xxxxx. В базе только
отпечаток HMAC-SHA256 с секретом сервера (выведенным из того же ключа):
по одной украденной базе коды не подобрать. Использованный код удаляется.

Здесь нет решений о правах (кому обязателен второй фактор, кто сбрасывает) —
они в api/deps.py и api/routes/two_factor.py.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os
import re
import secrets
import time
from dataclasses import dataclass

import pyotp
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from core import db

KEY_ENV = "TOTP_ENCRYPTION_KEY"
KEY_HELP = (
    "Создайте ключ командой\n"
    "    python -c \"import base64, secrets; "
    "print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())\"\n"
    f"и запишите его в .env строкой {KEY_ENV}=<ключ>. Копию ключа храните "
    "отдельно от базы: без него секреты второго фактора не расшифровать (README)."
)

ISSUER = "Mimir"
BACKUP_CODES_COUNT = 10
# Без похожих знаков (0/o, 1/l/i): код переписывают с бумаги.
BACKUP_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"
BACKUP_HALF = 5
TOTP_RE = re.compile(r"^\d{6}$")
METHOD_TOTP = "totp"


class SecretKeyError(RuntimeError):
    """Ключ шифрования секретов не задан или неверного вида."""


def now() -> float:
    """Текущее время для кодов TOTP. Автотесты подменяют его своими
    часами (tests/conftest.py, totp_clock)."""
    return time.time()


def load_secret_key() -> bytes:
    """Единственное место, откуда сервер берёт ключ шифрования секретов.
    Сейчас — из .env (переменная окружения); источник меняется только здесь."""
    raw = (os.getenv(KEY_ENV) or "").strip()
    if not raw:
        raise SecretKeyError(f"Не задан {KEY_ENV} — ключ шифрования секретов второго фактора.\n{KEY_HELP}")
    try:
        key = base64.urlsafe_b64decode(raw)
    except (binascii.Error, ValueError) as exc:
        raise SecretKeyError(f"{KEY_ENV} — не base64.\n{KEY_HELP}") from exc
    if len(key) != 32:
        raise SecretKeyError(f"{KEY_ENV} должен содержать 32 байта, а не {len(key)}.\n{KEY_HELP}")
    return key


def _derive(master: bytes, purpose: bytes) -> bytes:
    """Отдельный подключ на каждое назначение: шифрование секретов и
    отпечатки резервных кодов не делят один и тот же ключ."""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=purpose).derive(master)


class SecretCipher:
    """Шифрование секретов TOTP и отпечатки резервных кодов."""

    def __init__(self, master_key: bytes):
        self._aead = AESGCM(_derive(master_key, b"mimir totp secret v1"))
        self._mac_key = _derive(master_key, b"mimir backup code v1")

    @staticmethod
    def _aad(user_id: str) -> bytes:
        return b"mimir totp v1:" + user_id.encode("utf-8")

    def encrypt(self, user_id: str, secret: str) -> bytes:
        nonce = secrets.token_bytes(12)
        return nonce + self._aead.encrypt(nonce, secret.encode("ascii"), self._aad(user_id))

    def decrypt(self, user_id: str, blob: bytes) -> str:
        blob = bytes(blob)
        try:
            return self._aead.decrypt(blob[:12], blob[12:], self._aad(user_id)).decode("ascii")
        except InvalidTag as exc:
            raise SecretKeyError(
                "Секрет второго фактора не расшифровывается: другой ключ или запись подменена"
            ) from exc

    def backup_hash(self, normalized_code: str) -> str:
        return hmac.new(self._mac_key, normalized_code.encode("ascii"), hashlib.sha256).hexdigest()


def new_backup_code() -> str:
    raw = "".join(secrets.choice(BACKUP_ALPHABET) for _ in range(2 * BACKUP_HALF))
    return f"{raw[:BACKUP_HALF]}-{raw[BACKUP_HALF:]}"


def normalize_backup_code(code: str) -> str | None:
    """Резервный код без дефиса, пробелов и регистра; None — не похоже на код."""
    value = re.sub(r"[\s-]", "", code).lower()
    if len(value) != 2 * BACKUP_HALF or any(c not in BACKUP_ALPHABET for c in value):
        return None
    return value


@dataclass
class TwoFactorStatus:
    enabled: bool
    method: str | None
    backup_codes_left: int


@dataclass
class TotpSetup:
    secret: str
    otpauth_uri: str


# Чем подтверждено: кодом из приложения или резервным кодом.
VIA_TOTP = "totp"
VIA_BACKUP = "backup"


class TwoFactorStore:
    """Секрет TOTP и резервные коды в PostgreSQL (миграция 012)."""

    def __init__(self, cipher: SecretCipher):
        self._cipher = cipher

    # --------- Состояние ---------

    def status(self, user_id: str) -> TwoFactorStatus:
        with db.transaction() as conn:
            row = conn.execute(
                "SELECT EXISTS (SELECT 1 FROM two_factor_totp WHERE user_id = %(u)s AND confirmed) "
                "AS enabled, (SELECT count(*) FROM two_factor_backup_codes WHERE user_id = %(u)s) "
                "AS codes_left",
                {"u": user_id},
            ).fetchone()
        enabled = row["enabled"]
        return TwoFactorStatus(
            enabled=enabled,
            method=METHOD_TOTP if enabled else None,
            backup_codes_left=row["codes_left"] if enabled else 0,
        )

    def is_enabled(self, user_id: str) -> bool:
        return self.status(user_id).enabled

    # --------- Включение ---------

    def begin_totp(self, user_id: str, email: str) -> TotpSetup:
        """Новый секрет, ещё не действующий (confirmed = false): второй
        фактор начнёт действовать после первого верного кода (confirm_totp).
        Повторный вызов заменяет невведённый секрет. Если второй фактор уже
        включён — ValueError."""
        secret = pyotp.random_base32()
        with db.transaction() as conn:
            cur = conn.execute(
                "INSERT INTO two_factor_totp (user_id, secret_enc) VALUES (%s, %s) "
                "ON CONFLICT (user_id) DO UPDATE SET secret_enc = EXCLUDED.secret_enc, "
                "last_step = 0 WHERE NOT two_factor_totp.confirmed",
                (user_id, self._cipher.encrypt(user_id, secret)),
            )
            if cur.rowcount == 0:
                raise ValueError("Второй фактор уже включён")
        uri = pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=ISSUER)
        return TotpSetup(secret=secret, otpauth_uri=uri)

    def confirm_totp(self, user_id: str, code: str) -> list[str] | None:
        """Первый код из приложения: верный — второй фактор включён,
        возвращаются 10 резервных кодов (показать один раз). None — код
        неверный или секрет не выдавался."""
        with db.transaction() as conn:
            row = conn.execute(
                "SELECT secret_enc, last_step FROM two_factor_totp "
                "WHERE user_id = %s AND NOT confirmed FOR UPDATE",
                (user_id,),
            ).fetchone()
            if row is None:
                return None
            step = self._match_totp(user_id, row, code)
            if step is None:
                return None
            conn.execute(
                "UPDATE two_factor_totp SET confirmed = true, last_step = %s WHERE user_id = %s",
                (step, user_id),
            )
            return self._replace_backup_codes(conn, user_id)

    # --------- Проверка кода ---------

    def verify(self, user_id: str, code: str) -> str | None:
        """Код из приложения или резервный код. VIA_TOTP / VIA_BACKUP —
        принят (резервный код при этом израсходован); None — нет."""
        code = code.strip()
        with db.transaction() as conn:
            if TOTP_RE.match(code):
                row = conn.execute(
                    "SELECT secret_enc, last_step FROM two_factor_totp "
                    "WHERE user_id = %s AND confirmed FOR UPDATE",
                    (user_id,),
                ).fetchone()
                if row is None:
                    return None
                step = self._match_totp(user_id, row, code)
                if step is None:
                    return None
                conn.execute(
                    "UPDATE two_factor_totp SET last_step = %s WHERE user_id = %s",
                    (step, user_id),
                )
                return VIA_TOTP
            normalized = normalize_backup_code(code)
            if normalized is None:
                return None
            cur = conn.execute(
                "DELETE FROM two_factor_backup_codes WHERE user_id = %s AND code_hash = %s "
                "AND EXISTS (SELECT 1 FROM two_factor_totp t WHERE t.user_id = %s AND t.confirmed)",
                (user_id, self._cipher.backup_hash(normalized), user_id),
            )
            return VIA_BACKUP if cur.rowcount else None

    def _match_totp(self, user_id: str, row: dict, code: str) -> int | None:
        """Номер шага, которому соответствует код, — если он новее
        последнего принятого. Допуск — шаг в обе стороны."""
        code = code.strip()
        if not TOTP_RE.match(code):
            return None
        totp = pyotp.TOTP(self._cipher.decrypt(user_id, row["secret_enc"]))
        current = int(now()) // totp.interval
        for step in (current - 1, current, current + 1):
            if step > row["last_step"] and hmac.compare_digest(totp.generate_otp(step), code):
                return step
        return None

    # --------- Резервные коды, выключение, сброс ---------

    def regenerate_backup_codes(self, user_id: str) -> list[str]:
        with db.transaction() as conn:
            return self._replace_backup_codes(conn, user_id)

    def _replace_backup_codes(self, conn, user_id: str) -> list[str]:
        codes = [new_backup_code() for _ in range(BACKUP_CODES_COUNT)]
        conn.execute("DELETE FROM two_factor_backup_codes WHERE user_id = %s", (user_id,))
        with conn.cursor() as cur:
            cur.executemany(
                "INSERT INTO two_factor_backup_codes (user_id, code_hash) VALUES (%s, %s)",
                [(user_id, self._cipher.backup_hash(normalize_backup_code(c))) for c in codes],
            )
        return codes

    def remove(self, user_id: str) -> bool:
        """Удаляет секрет и резервные коды (выключение, сброс, стирание
        аккаунта). True — второй фактор был включён."""
        with db.transaction() as conn:
            cur = conn.execute(
                "DELETE FROM two_factor_totp WHERE user_id = %s RETURNING confirmed", (user_id,),
            )
            row = cur.fetchone()
            conn.execute("DELETE FROM two_factor_backup_codes WHERE user_id = %s", (user_id,))
        return bool(row and row["confirmed"])
