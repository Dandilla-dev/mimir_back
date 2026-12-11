"""
core/config.py — настройки и переменные окружения.

Читает:
- config.yaml  (общие, не секретные параметры)
- .env         (секреты и то, что отличается между машинами: API-ключи,
                DATABASE_URL, CORS_ORIGINS, LOAD_LOCAL_MODEL)
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
CONFIG_PATH = BASE_DIR / "config.yaml"

load_dotenv(BASE_DIR / ".env")


@dataclass
class ClaudeConfig:
    model: str = "claude-sonnet-4-6"
    max_tokens: int = 2048
    temperature: float = 0.7
    api_key: str | None = None
    # Режим заглушки: не ходит в Claude API, отвечает канонными фразами.
    # Включается автоматически, если нет ключа, либо явно через MOCK_CLAUDE=true в .env
    mock: bool = False


@dataclass
class WhisperConfig:
    model: str = "small"
    language: str = "auto"


@dataclass
class VoiceConfig:
    provider: str = "pyttsx3"
    elevenlabs_api_key: str | None = None
    elevenlabs_voice_id: str | None = None


DEFAULT_CORS_ORIGINS = ("http://localhost:5173", "http://127.0.0.1:5173")


def _env_flag(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None or not value.strip():
        return default
    return value.strip().lower() in ("1", "true", "yes")


@dataclass
class ServerConfig:
    host: str = "0.0.0.0"
    port: int = 8000
    debug: bool = False
    # Адреса фронтенда, которым браузер разрешит обращаться к API.
    # CORS_ORIGINS в .env — через запятую. По умолчанию — Vite dev-сервер
    # фронтенда (npm run dev). Раньше было "*" — любой сайт мог слать
    # запросы от имени вошедшего пользователя.
    cors_origins: tuple[str, ...] = DEFAULT_CORS_ORIGINS
    # Локальная нейросеть (models/local_model.py). Нужен PyTorch
    # (requirements-ml.txt). По умолчанию выключена: обученных весов ещё
    # нет, со случайными весами она только тратит память и время запуска.
    load_local_model: bool = False
    # DLP-проверка сообщений перед доставкой (core/dlp_gate.py). false —
    # мессенджер без DLP (Продукт 3): сообщения доставляются всегда.
    # Маршруты /moderation/* и /orgs/* при этом остаются (см.
    # mimir_layer_separation_v1.md §6).
    dlp_enabled: bool = True


@dataclass
class MailConfig:
    """Отправка писем (core/mailer.py). Всё — из .env: это секреты и то,
    что отличается между машинами."""
    backend: str = "log"  # log — код в лог сервера (разработка); smtp — настоящая почта
    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_user: str | None = None
    smtp_password: str | None = None
    smtp_from: str | None = None
    smtp_starttls: bool = True


MB = 1024 * 1024


def _env_int(name: str, default: int) -> int:
    value = os.getenv(name)
    if value is None or not value.strip():
        return default
    return int(value)


@dataclass
class UploadLimits:
    """Лимиты вложений в POST /messages/send (аудит, Б6). Превышение — 413,
    сообщение не сохраняется. Значения — в .env, в мегабайтах."""
    max_file_bytes: int = 25 * MB      # UPLOAD_MAX_FILE_MB — один файл
    max_files: int = 10                # UPLOAD_MAX_FILES — файлов в сообщении
    max_message_bytes: int = 50 * MB   # UPLOAD_MAX_MESSAGE_MB — все файлы сообщения вместе

    @property
    def max_request_bytes(self) -> int:
        """Потолок всего тела запроса: файлы плюс 1 МБ на текст, поля формы
        и разделители multipart. Starlette сам не пускает текстовое поле
        больше 1 МБ, так что честный запрос в этот потолок укладывается."""
        return self.max_message_bytes + MB


@dataclass
class Settings:
    claude: ClaudeConfig = field(default_factory=ClaudeConfig)
    whisper: WhisperConfig = field(default_factory=WhisperConfig)
    voice: VoiceConfig = field(default_factory=VoiceConfig)
    server: ServerConfig = field(default_factory=ServerConfig)
    mail: MailConfig = field(default_factory=MailConfig)
    uploads: UploadLimits = field(default_factory=UploadLimits)

    @classmethod
    def load(cls, path: Path = CONFIG_PATH) -> "Settings":
        raw: dict[str, Any] = {}
        if path.exists():
            with open(path, "r", encoding="utf-8") as f:
                raw = yaml.safe_load(f) or {}

        claude_raw = raw.get("claude", {})
        whisper_raw = raw.get("whisper", {})
        voice_raw = raw.get("voice", {})
        server_raw = raw.get("server", {})

        return cls(
            claude=ClaudeConfig(
                model=claude_raw.get("model", ClaudeConfig.model),
                max_tokens=claude_raw.get("max_tokens", ClaudeConfig.max_tokens),
                temperature=claude_raw.get("temperature", ClaudeConfig.temperature),
                api_key=os.getenv("ANTHROPIC_API_KEY"),
                mock=os.getenv("MOCK_CLAUDE", "").lower() in ("1", "true", "yes"),
            ),
            whisper=WhisperConfig(
                model=whisper_raw.get("model", WhisperConfig.model),
                language=whisper_raw.get("language", WhisperConfig.language),
            ),
            voice=VoiceConfig(
                provider=voice_raw.get("provider", VoiceConfig.provider),
                elevenlabs_api_key=os.getenv("ELEVENLABS_API_KEY"),
                elevenlabs_voice_id=os.getenv("ELEVENLABS_VOICE_ID"),
            ),
            server=ServerConfig(
                host=server_raw.get("host", ServerConfig.host),
                port=server_raw.get("port", ServerConfig.port),
                debug=server_raw.get("debug", ServerConfig.debug),
                cors_origins=tuple(
                    o.strip() for o in os.getenv("CORS_ORIGINS", "").split(",") if o.strip()
                ) or DEFAULT_CORS_ORIGINS,
                load_local_model=_env_flag("LOAD_LOCAL_MODEL", ServerConfig.load_local_model),
                dlp_enabled=_env_flag("DLP_ENABLED", ServerConfig.dlp_enabled),
            ),
            mail=MailConfig(
                backend=os.getenv("MAIL_BACKEND", MailConfig.backend).strip().lower(),
                smtp_host=os.getenv("SMTP_HOST") or None,
                smtp_port=int(os.getenv("SMTP_PORT", str(MailConfig.smtp_port))),
                smtp_user=os.getenv("SMTP_USER") or None,
                smtp_password=os.getenv("SMTP_PASSWORD") or None,
                smtp_from=os.getenv("SMTP_FROM") or None,
                smtp_starttls=_env_flag("SMTP_STARTTLS", MailConfig.smtp_starttls),
            ),
            uploads=UploadLimits(
                max_file_bytes=_env_int("UPLOAD_MAX_FILE_MB", 25) * MB,
                max_files=_env_int("UPLOAD_MAX_FILES", UploadLimits.max_files),
                max_message_bytes=_env_int("UPLOAD_MAX_MESSAGE_MB", 50) * MB,
            ),
        )


@lru_cache
def get_settings() -> Settings:
    """Кэшированный доступ к настройкам (singleton на процесс)."""
    return Settings.load()
