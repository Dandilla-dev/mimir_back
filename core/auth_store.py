"""
core/auth_store.py — пользователи и сессионные токены (PostgreSQL).

Таблицы: users, sessions (migrations/001_initial_schema.sql, раздел 1).
Интерфейс (методы, User, AuthError) не изменился с in-memory версии —
вызывающий код (api/server.py, message_bridge.py, contacts_store.py) не
трогается.

ПАРОЛИ — bcrypt (с 2026-10-01). Соль bcrypt хранится внутри самого
хэша, поэтому users.salt для новых пользователей NULL. Пользователи,
зарегистрированные раньше (sha256 + отдельная соль в users.salt),
входят как прежде; при первом успешном входе их хэш прозрачно
пересчитывается в bcrypt, а salt обнуляется — без принудительной смены
пароля. Минимальная длина нового пароля — MIN_PASSWORD_LENGTH; старым
коротким паролям вход не закрывается, требование действует при
регистрации.

СЕССИИ: клиенту отдаётся сам токен, в БД хранится только его sha256
([РЕШЕНИЕ 3]) — утечка дампа БД не даёт войти под чужой сессией. Сеанс
действует до конца SESSION_LIFETIME_DAYS-го дня после дня входа
(sessions.expires_on), потом нужен повторный вход. Просроченные строки
чистит purge_expired_sessions() из той же фоновой задачи, что и стирание
отклонённых сообщений (api/server.py). Смена пароля завершает все
остальные сессии пользователя — текущая (с которой меняли) остаётся.
У сеанса есть публичный номер (session_id) — по нему человек видит и
закрывает свои сеансы; токен в списках не показывается.

УСТРОЙСТВА ВХОДА (миграция 011, шаг 2 блок 1, аудит Б12;
claude/mimir_account_protection_v1.md §3.2–§3.3): браузер или приложение
создаёт случайный ключ устройства и присылает его при входе. Ключ —
секрет: в БД только его sha256 (key_hash), а в списках — свой случайный
номер устройства (device_id). Устройство принадлежит аккаунту: один
браузер у двух аккаунтов — два устройства. Название («Firefox, Linux») —
из заголовка User-Agent, без версий (core/device_name.py). Устройство,
которого у аккаунта ещё не было, — «новое»; кроме самого первого
устройства аккаунта (регистрация — это всегда сам человек).

ДАТЫ, А НЕ ВРЕМЯ: дата входа, последнего использования и срок сеанса
хранятся с точностью до дня (utc_today() в БД) — по ним нельзя
восстановить распорядок человека (модель угроз §4.0, решение 2).
Последнее использование обновляется не чаще раза в день на сеанс.

ПЕРЕБОР ПАРОЛЕЙ (миграции 003, 010): каждая попытка входа пишется в
login_attempts — адрес почты, удачна ли, время. За LOGIN_WINDOW
допускается MAX_FAILURES_PER_EMAIL неудач по одному email (считаются
после последнего удачного входа) — дальше LoginThrottled (HTTP 429) до
тех пор, пока старые неудачи не выйдут из окна. Неверный текущий пароль
при смене пароля считается такой же неудачей — иначе перебор можно было
бы вести через украденную сессию.

IP НЕ ЗАПИСЫВАЕТСЯ (аудит Б24, модель угроз §6 «без IP»): лимит «20
неудач с одного IP» убран вместе с колонкой (миграция 010). Перебор
утёкших паролей по многим адресам сразу останавливает второй фактор
(шаг 2 плана, claude/mimir_account_protection_v1.md §3.1).

ПОДТВЕРЖДЕНИЕ EMAIL (миграция 005, аудит Б15,
mimir_external_counterparty_v1.md §5): после регистрации на адрес
уходит код из 6 цифр. Пока адрес не подтверждён (email_verified_at NULL),
аккаунт может только войти, подтвердить почту и выйти — это проверяет
api/deps.get_current_user. Код живёт CODE_LIFETIME, на ввод —
MAX_CODE_ATTEMPTS попыток, новый код — не чаще RESEND_INTERVAL. В БД
хранится только bcrypt-хэш кода. Зачем это системе безопасности: без
подтверждения любой может завести аккаунт с чужим адресом
(director@supplier.ru) — а адресу доверяют профили, правила DLP по домену
и база доверенных контрагентов.
"""

from __future__ import annotations

import hashlib
import logging
import os
import secrets
import time
from dataclasses import dataclass, field
from datetime import date, timedelta

import bcrypt

from core import db
from core.events_store import ATTEMPTS_EXHAUSTED, EventsStore
from core.two_factor import TwoFactorStore

logger = logging.getLogger("mimir.auth")


MIN_PASSWORD_LENGTH = 8
# Сеанс живёт до конца N-го дня после дня входа (то есть N–N+1 суток).
SESSION_LIFETIME_DAYS = int(os.getenv("SESSION_LIFETIME_DAYS", "30"))
# Стоимость bcrypt (2^rounds итераций). 12 — разумно для сервера; автотесты
# ставят 4, чтобы не ждать по ~0.3 с на каждую регистрацию.
BCRYPT_ROUNDS = int(os.getenv("BCRYPT_ROUNDS", "12"))


LOGIN_WINDOW = timedelta(minutes=15)
MAX_FAILURES_PER_EMAIL = 5

CODE_LIFETIME = timedelta(minutes=15)
MAX_CODE_ATTEMPTS = 5
RESEND_INTERVAL = timedelta(seconds=60)

# Временный пропуск между паролем и кодом (§3.5).
LOGIN_PASS_LIFETIME = timedelta(minutes=5)


class AuthError(Exception):
    """Ошибка регистрации/логина (email занят, неверный пароль и т.д.).
    exhausted_user — эта неудача исчерпала лимит попыток, и аккаунту
    поставлена отметка «пароль надо сменить»: маршрут отправляет письмо.
    Ответ клиенту от этого не меняется."""

    def __init__(self, message: str, exhausted_user: "User | None" = None):
        super().__init__(message)
        self.exhausted_user = exhausted_user


class LoginThrottled(AuthError):
    """Слишком много неудачных попыток — вход временно закрыт.
    retry_after — через сколько секунд можно пробовать снова."""

    def __init__(self, retry_after: int):
        super().__init__(
            f"Слишком много неудачных попыток входа. Попробуйте через {retry_after} с"
        )
        self.retry_after = retry_after


class VerificationThrottled(AuthError):
    """Новый код запрошен слишком рано. retry_after — через сколько
    секунд можно запросить снова."""

    def __init__(self, retry_after: int):
        super().__init__(f"Новый код можно запросить через {retry_after} с")
        self.retry_after = retry_after


@dataclass
class User:
    user_id: str
    email: str
    name: str
    password_hash: str
    salt: str | None
    created_at: float = field(default_factory=time.time)
    # Когда подтверждён email; None — не подтверждён (миграция 005).
    email_verified_at: float | None = None
    # Миграция 008 (Б19): вход закрыт — исключён из организации и ждёт
    # стирания; erased_at — аккаунт стёрт (email, имя, пароль удалены).
    login_disabled_at: float | None = None
    erased_at: float | None = None
    # Миграция 012 (Р-Б2.3): попытки входа исчерпаны — открыта только
    # смена пароля.
    must_change_password: bool = False
    # Заполняет только user_by_token(): включён ли второй фактор и состоит
    # ли человек в организации (рабочий аккаунт — второй фактор обязателен).
    two_factor_enabled: bool = False
    in_org: bool = False
    # Сеанс и устройство входа, с которых пришёл запрос. Заполняет только
    # user_by_token(); у пользователя, найденного по id или email, — None.
    session_id: str | None = None
    device_id: str | None = None

    @property
    def email_verified(self) -> bool:
        return self.email_verified_at is not None

    def to_public_dict(self) -> dict:
        """Данные о пользователе, безопасные для отдачи клиенту (без хэша/соли)."""
        return {"user_id": self.user_id, "email": self.email, "name": self.name}

    @property
    def two_factor_required(self) -> bool:
        """Рабочему аккаунту второй фактор обязателен (Р-Б2.1)."""
        return self.in_org

    def to_self_dict(self) -> dict:
        """То же плюс то, что нужно знать только самому пользователю: какой
        экран показать — ввод кода из письма, настройка второго фактора,
        смена пароля или основной (ответы /auth/*)."""
        return {
            **self.to_public_dict(),
            "email_verified": self.email_verified,
            "two_factor_enabled": self.two_factor_enabled,
            "two_factor_required": self.two_factor_required,
            "must_change_password": self.must_change_password,
        }


@dataclass
class LoginResult:
    """Итог успешного входа. new_device — устройство, которого у аккаунта
    не было, и оно не первое (о нём уведомляют пользователя и офицера)."""

    user: User
    token: str
    session_id: str
    device_id: str
    device_name: str
    new_device: bool
    day: date
    # Второй шаг пройден резервным кодом (о нём — событие и письмо).
    used_backup_code: bool = False


@dataclass
class SecondFactorRequired:
    """Итог первого шага входа, когда включён второй фактор: временный
    пропуск (отдаётся клиенту, в БД — sha256) и сколько он живёт."""

    pass_token: str
    expires_in: int


@dataclass
class SessionInfo:
    session_id: str
    device_id: str
    device_name: str
    created_on: date
    last_used_on: date
    expires_on: date


@dataclass
class LoginDevice:
    device_id: str
    name: str
    last_login_on: date
    has_open_session: bool


def _hash_password(password: str) -> str:
    """bcrypt: медленный намеренно — перебор утёкших хэшей становится
    дорогим. Соль генерируется и хранится внутри результата."""
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=BCRYPT_ROUNDS)).decode("ascii")


def _legacy_hash(password: str, salt: str) -> str:
    """Старая схема (до 2026-10-01): sha256(соль + пароль). Только для
    проверки паролей пользователей, ещё не перешедших на bcrypt."""
    return hashlib.sha256((salt + password).encode("utf-8")).hexdigest()


def _password_matches(user: "User", password: str) -> bool:
    if user.salt is not None:
        return secrets.compare_digest(user.password_hash, _legacy_hash(password, user.salt))
    return bcrypt.checkpw(password.encode("utf-8"), user.password_hash.encode("ascii"))


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _device_key_hash(device_key: str) -> str:
    """Ключ устройства — длинная случайная строка, как токен: перебором
    его не подобрать, поэтому хватает sha256 (bcrypt не нужен)."""
    return hashlib.sha256(device_key.encode("utf-8")).hexdigest()


def _row_to_user(row: dict) -> User:
    return User(
        user_id=row["user_id"],
        email=row["email"],
        name=row["name"],
        password_hash=row["password_hash"],
        salt=row["salt"],
        created_at=db.from_db_time(row["created_at"]),
        email_verified_at=db.from_db_time(row["email_verified_at"]),
        login_disabled_at=db.from_db_time(row["login_disabled_at"]),
        erased_at=db.from_db_time(row["erased_at"]),
        must_change_password=row["must_change_password"],
    )


_USER_COLUMNS = (
    "user_id, email, name, password_hash, salt, created_at, email_verified_at, "
    "login_disabled_at, erased_at, must_change_password"
)

LOGIN_DISABLED_DETAIL = "Доступ к аккаунту закрыт: вы больше не состоите в организации"


def erased_email(user_id: str) -> str:
    """Email стёртого аккаунта: уникальный, проходит CHECK формата и не
    может принадлежать живому человеку (домен .invalid зарезервирован)."""
    return f"erased-{user_id}@erased.invalid"


class AuthStore:
    """Реестр пользователей и токенов сессий — PostgreSQL."""

    def __init__(self, two_factor: TwoFactorStore, events: EventsStore | None = None):
        self.two_factor = two_factor
        self._events = events or EventsStore()

    def register(self, email: str, password: str, name: str = "") -> User:
        email = email.strip().lower()
        if not email or "@" not in email:
            raise AuthError("Некорректный email")
        if len(password) < MIN_PASSWORD_LENGTH:
            raise AuthError(f"Пароль слишком короткий (мин. {MIN_PASSWORD_LENGTH} символов)")

        user = User(
            user_id=secrets.token_hex(8),
            email=email,
            name=name.strip() or email.split("@")[0],
            password_hash=_hash_password(password),
            salt=None,
        )
        try:
            with db.transaction() as conn:
                conn.execute(
                    "INSERT INTO users (user_id, email, name, password_hash, salt, created_at) "
                    "VALUES (%s, %s, %s, %s, %s, %s)",
                    (user.user_id, user.email, user.name, user.password_hash,
                     user.salt, db.to_db_time(user.created_at)),
                )
        except db.UniqueViolation as exc:
            # UNIQUE(email) — проверка на уровне БД, без гонки двух
            # одновременных регистраций (раньше: if email in dict).
            raise AuthError("Пользователь с таким email уже зарегистрирован") from exc
        logger.info("Зарегистрирован пользователь: %s (%s)", user.email, user.user_id)
        return user

    def login(
        self, email: str, password: str, device_key: str, device_name: str,
        within=None,
    ) -> "LoginResult | SecondFactorRequired":
        """Первый шаг входа: пароль и устройство device_key. device_name —
        название для нового устройства (core/device_name.py); у знакомого
        устройства название не меняется.

        Если второй фактор включён — SecondFactorRequired с временным
        пропуском; сеанс откроет complete_second_factor(). Иначе — сеанс
        сразу (LoginResult).

        within(result) — если передан, вызывается в той же транзакции, что
        создаёт сеанс: события о новом устройстве (api/routes/auth.py)
        записываются вместе с сеансом или не записываются вовсе. Иначе
        сбой между ними оставил бы устройство «знакомым» без события — и о
        нём не узнал бы никто."""
        email = email.strip().lower()
        self._check_throttle(email)
        user = self._user_by_email(email)
        if user is None or user.erased_at is not None or not _password_matches(user, password):
            # Намеренно одна и та же ошибка для "нет юзера" и "неверный пароль",
            # чтобы не палить, какие email зарегистрированы.
            self._fail(email, "Неверный email или пароль")
        # Только после верного пароля: посторонний не узнает, что аккаунт
        # существует и закрыт.
        if user.login_disabled_at is not None:
            self._record_attempt(email, succeeded=True)
            raise AuthError(LOGIN_DISABLED_DETAIL)
        if user.salt is not None:
            # Пароль только что проверен по старой схеме — пересчитываем
            # хэш в bcrypt, пока открытый пароль у нас в руках.
            with db.transaction() as conn:
                conn.execute(
                    "UPDATE users SET password_hash = %s, salt = NULL WHERE user_id = %s",
                    (_hash_password(password), user.user_id),
                )
            logger.info("Хэш пароля переведён на bcrypt: %s", user.email)

        key_hash = _device_key_hash(device_key)
        if self.two_factor.is_enabled(user.user_id):
            # Удачей это не считается: счётчик неудач обнуляет только
            # полный вход, иначе коды можно было бы перебирать бесконечно.
            pass_token = secrets.token_urlsafe(24)
            with db.transaction() as conn:
                conn.execute(
                    "INSERT INTO login_passes (pass_hash, user_id, key_hash, device_name, "
                    "expires_at) VALUES (%s, %s, %s, %s, now() + %s)",
                    (_token_hash(pass_token), user.user_id, key_hash, device_name,
                     LOGIN_PASS_LIFETIME),
                )
            return SecondFactorRequired(
                pass_token=pass_token, expires_in=int(LOGIN_PASS_LIFETIME.total_seconds()),
            )

        self._record_attempt(email, succeeded=True)
        return self._open_session(user, key_hash, device_name, within)

    def complete_second_factor(self, pass_token: str, code: str, within=None) -> LoginResult:
        """Второй шаг входа: пропуск и код из приложения или резервный код.
        Неверный код — неудача, как неверный пароль; пропуск при этом
        остаётся до своего срока. Верный — пропуск удаляется, сеанс
        открывается на устройстве первого шага."""
        with db.transaction() as conn:
            row = conn.execute(
                "SELECT user_id, key_hash, device_name FROM login_passes "
                "WHERE pass_hash = %s AND expires_at > now()",
                (_token_hash(pass_token),),
            ).fetchone()
        if row is None:
            raise AuthError("Пропуск истёк или недействителен — войдите заново")
        user = self.user_by_id(row["user_id"])
        if user is None or user.erased_at is not None or user.login_disabled_at is not None:
            raise AuthError("Пропуск истёк или недействителен — войдите заново")
        self._check_throttle(user.email)
        via = self.two_factor.verify(user.user_id, code)
        if via is None:
            self._fail(user.email, "Неверный код")
        with db.transaction() as conn:
            cur = conn.execute(
                "DELETE FROM login_passes WHERE pass_hash = %s", (_token_hash(pass_token),),
            )
            if cur.rowcount == 0:
                # Тот же пропуск только что использован параллельным запросом.
                raise AuthError("Пропуск истёк или недействителен — войдите заново")
            self._record_attempt(user.email, succeeded=True)
            result = self._open_session(
                user, row["key_hash"], row["device_name"], within,
                used_backup_code=(via == "backup"),
            )
        return result

    def _open_session(
        self, user: User, key_hash: str, device_name: str, within,
        used_backup_code: bool = False,
    ) -> LoginResult:
        token = secrets.token_urlsafe(24)
        session_id = secrets.token_hex(8)
        with db.transaction() as conn:
            had_devices = conn.execute(
                "SELECT 1 FROM login_devices WHERE user_id = %s LIMIT 1", (user.user_id,),
            ).fetchone() is not None
            # Знакомое устройство — только дата входа; незнакомое —
            # вставка. ON CONFLICT: два одновременных первых входа с одного
            # ключа не падают на уникальности. inserted (xmax = 0) — строка
            # только что создана.
            device = conn.execute(
                "INSERT INTO login_devices (device_id, user_id, key_hash, name) "
                "VALUES (%s, %s, %s, %s) "
                "ON CONFLICT (user_id, key_hash) DO UPDATE SET last_login_on = utc_today() "
                "RETURNING device_id, name, (xmax = 0) AS inserted",
                (secrets.token_hex(8), user.user_id, key_hash, device_name),
            ).fetchone()
            # Первое устройство аккаунта — не «новое»: это регистрация.
            new_device = device["inserted"] and had_devices
            day = conn.execute(
                "INSERT INTO sessions (token_hash, user_id, session_id, device_id, expires_on) "
                "VALUES (%s, %s, %s, %s, utc_today() + %s::integer) RETURNING created_on",
                (_token_hash(token), user.user_id, session_id, device["device_id"],
                 SESSION_LIFETIME_DAYS),
            ).fetchone()["created_on"]
            result = LoginResult(
                user=user, token=token, session_id=session_id,
                device_id=device["device_id"], device_name=device["name"],
                new_device=new_device, day=day, used_backup_code=used_backup_code,
            )
            if within is not None:
                within(result)
        logger.info("Вход выполнен: %s", user.email)
        return result

    def check_password(self, user: User, password: str) -> None:
        """Пароль для действий над своей защитой (включить или выключить
        второй фактор, новые резервные коды). Неверный — неудача входа:
        иначе пароль перебирали бы через украденный сеанс."""
        self._check_throttle(user.email)
        fresh = self.user_by_id(user.user_id)
        if fresh is None or not _password_matches(fresh, password):
            self._fail(user.email, "Неверный пароль")

    def record_code_failure(self, user: User) -> None:
        """Неверный код в действии над своей защитой — неудача входа."""
        self._fail(user.email, "Неверный код")

    def check_throttle(self, user: User) -> None:
        self._check_throttle(user.email)

    def user_by_token(self, token: str) -> User | None:
        """Пользователь по токену действующего сеанса, с номерами сеанса
        и устройства. Заодно отмечает последнее использование сеанса —
        не чаще раза в день (UPDATE без совпадений ничего не пишет)."""
        token_hash = _token_hash(token)
        with db.transaction() as conn:
            conn.execute(
                "UPDATE sessions SET last_used_on = utc_today() "
                "WHERE token_hash = %s AND last_used_on < utc_today() "
                "AND expires_on >= utc_today()",
                (token_hash,),
            )
            row = conn.execute(
                f"SELECT {', '.join('u.' + c for c in _USER_COLUMNS.split(', '))}, "
                "s.session_id, s.device_id, "
                "EXISTS (SELECT 1 FROM two_factor_totp t WHERE t.user_id = u.user_id "
                "  AND t.confirmed) AS two_factor_enabled, "
                "EXISTS (SELECT 1 FROM memberships m WHERE m.user_id = u.user_id "
                "  AND m.status = 'approved') AS in_org "
                "FROM sessions s JOIN users u ON u.user_id = s.user_id "
                "WHERE s.token_hash = %s AND s.expires_on >= utc_today() "
                "AND u.login_disabled_at IS NULL AND u.erased_at IS NULL",
                (token_hash,),
            ).fetchone()
        if row is None:
            return None
        user = _row_to_user(row)
        user.session_id = row["session_id"]
        user.device_id = row["device_id"]
        user.two_factor_enabled = row["two_factor_enabled"]
        user.in_org = row["in_org"]
        return user

    def user_by_id(self, user_id: str) -> User | None:
        """Нужен мосту (core/message_bridge.py) — чтобы превратить внутренний
        user_id из messages_store в реальный email-адрес для RawMessage."""
        with db.transaction() as conn:
            row = conn.execute(
                f"SELECT {_USER_COLUMNS} FROM users WHERE user_id = %s", (user_id,),
            ).fetchone()
        return _row_to_user(row) if row else None

    def user_by_email(self, email: str) -> User | None:
        """Поиск по email — нужен contacts_store (сопоставление контакта с
        пользователем Мимира) вместо перебора all_users()."""
        return self._user_by_email(email.strip().lower())

    def _user_by_email(self, email: str) -> User | None:
        with db.transaction() as conn:
            row = conn.execute(
                f"SELECT {_USER_COLUMNS} FROM users WHERE email = %s", (email,),
            ).fetchone()
        return _row_to_user(row) if row else None

    def logout(self, token: str) -> None:
        with db.transaction() as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash = %s", (_token_hash(token),))

    # --------- Сеансы и устройства входа (шаг 2, блок 1) ---------

    def list_sessions(self, user_id: str) -> list[SessionInfo]:
        """Действующие сеансы пользователя, свежие первыми."""
        with db.transaction() as conn:
            rows = conn.execute(
                "SELECT s.session_id, s.device_id, d.name AS device_name, s.created_on, "
                "s.last_used_on, s.expires_on "
                "FROM sessions s JOIN login_devices d ON d.device_id = s.device_id "
                "WHERE s.user_id = %s AND s.expires_on >= utc_today() "
                "ORDER BY s.created_on DESC, s.session_id",
                (user_id,),
            ).fetchall()
        return [SessionInfo(**r) for r in rows]

    def close_session(self, user_id: str, session_id: str) -> bool:
        """Закрывает один свой сеанс. False — такого сеанса у пользователя
        нет (чужой номер не отличается от несуществующего)."""
        with db.transaction() as conn:
            cur = conn.execute(
                "DELETE FROM sessions WHERE user_id = %s AND session_id = %s",
                (user_id, session_id),
            )
            closed = cur.rowcount
        return closed > 0

    def close_other_sessions(self, user_id: str, keep_session_id: str) -> int:
        """Закрывает все сеансы пользователя, кроме keep_session_id.
        Возвращает число закрытых."""
        with db.transaction() as conn:
            cur = conn.execute(
                "DELETE FROM sessions WHERE user_id = %s AND session_id <> %s",
                (user_id, keep_session_id),
            )
            return cur.rowcount

    def close_all_sessions(self, user_id: str) -> int:
        """Закрывает все сеансы пользователя (действие по праву роли,
        api/routes/sessions.py). Возвращает число закрытых."""
        with db.transaction() as conn:
            cur = conn.execute("DELETE FROM sessions WHERE user_id = %s", (user_id,))
            return cur.rowcount

    def list_devices(self, user_id: str) -> list[LoginDevice]:
        """Все устройства входа пользователя — и те, где он давно не
        входил: название, дата последнего входа, открыт ли сеанс."""
        with db.transaction() as conn:
            rows = conn.execute(
                "SELECT d.device_id, d.name, d.last_login_on, EXISTS ("
                "  SELECT 1 FROM sessions s WHERE s.device_id = d.device_id "
                "  AND s.expires_on >= utc_today()) AS has_open_session "
                "FROM login_devices d WHERE d.user_id = %s "
                "ORDER BY d.last_login_on DESC, d.first_login_on DESC, d.device_id",
                (user_id,),
            ).fetchall()
        return [LoginDevice(**r) for r in rows]

    def device_name_of(self, user_id: str, device_id: str) -> str | None:
        """Название устройства, если оно принадлежит пользователю; иначе
        None (реестр рабочих устройств, аудит Б25)."""
        with db.transaction() as conn:
            row = conn.execute(
                "SELECT name FROM login_devices WHERE user_id = %s AND device_id = %s",
                (user_id, device_id),
            ).fetchone()
        return row["name"] if row else None

    # --------- Смена пароля ---------

    def change_password(
        self, user: User, current_password: str, new_password: str,
        keep_token: str,
    ) -> int:
        """Меняет пароль и завершает все ОСТАЛЬНЫЕ сессии пользователя
        (на случай, если старый пароль утёк и кто-то уже вошёл). Сессия
        keep_token, с которой меняли пароль, остаётся. Снимает отметку
        «пароль надо сменить». Возвращает число завершённых сессий."""
        self._check_throttle(user.email)
        fresh = self.user_by_id(user.user_id)  # хэш из БД, а не из кэша запроса
        if fresh is None or not _password_matches(fresh, current_password):
            self._fail(user.email, "Неверный текущий пароль")
        if len(new_password) < MIN_PASSWORD_LENGTH:
            raise AuthError(f"Пароль слишком короткий (мин. {MIN_PASSWORD_LENGTH} символов)")
        if new_password == current_password:
            raise AuthError("Новый пароль совпадает с текущим")

        with db.transaction() as conn:
            # Смена пароля снимает отметку «пароль надо сменить» (Р-Б2.3).
            conn.execute(
                "UPDATE users SET password_hash = %s, salt = NULL, must_change_password = false "
                "WHERE user_id = %s",
                (_hash_password(new_password), user.user_id),
            )
            cur = conn.execute(
                "DELETE FROM sessions WHERE user_id = %s AND token_hash <> %s",
                (user.user_id, _token_hash(keep_token)),
            )
            revoked = cur.rowcount
        logger.info("Пароль изменён: %s (завершено других сессий: %d)", user.email, revoked)
        return revoked

    # --------- Подтверждение email ---------

    def issue_verification_code(self, user: User) -> str:
        """Создаёт новый код (старый, если был, перестаёт действовать) и
        возвращает его — отправить письмом должен вызывающий код
        (api/routes/auth.py, через core/mailer.py). Не чаще
        RESEND_INTERVAL — иначе VerificationThrottled: по кнопке «выслать
        ещё раз» нельзя забить чужой почтовый ящик или обнулять счётчик
        попыток бесконечно."""
        if user.email_verified:
            raise AuthError("Email уже подтверждён")
        code = f"{secrets.randbelow(10**6):06d}"
        with db.transaction() as conn:
            row = conn.execute(
                "SELECT GREATEST(0, EXTRACT(EPOCH FROM (sent_at + %s - now()))) AS wait "
                "FROM email_verification_codes WHERE user_id = %s FOR UPDATE",
                (RESEND_INTERVAL, user.user_id),
            ).fetchone()
            if row is not None and row["wait"] > 0:
                raise VerificationThrottled(int(row["wait"]) + 1)
            conn.execute(
                "INSERT INTO email_verification_codes (user_id, code_hash, sent_at, expires_at) "
                "VALUES (%s, %s, now(), now() + %s) "
                "ON CONFLICT (user_id) DO UPDATE SET code_hash = EXCLUDED.code_hash, "
                "sent_at = EXCLUDED.sent_at, expires_at = EXCLUDED.expires_at, attempts = 0",
                (user.user_id, _hash_password(code), CODE_LIFETIME),
            )
        logger.info("Выдан код подтверждения email: %s", user.email)
        return code

    def verify_email(self, user: User, code: str) -> None:
        """Проверяет код. Верный — email подтверждён, код удаляется.
        Неверный — счётчик попыток +1 (запись сохраняется, даже если ниже
        поднимается ошибка). После MAX_CODE_ATTEMPTS неудач код больше не
        принимается даже верный — нужен новый."""
        if user.email_verified:
            raise AuthError("Email уже подтверждён")
        error: str | None = None
        with db.transaction() as conn:
            row = conn.execute(
                "SELECT code_hash, attempts, expires_at > now() AS alive "
                "FROM email_verification_codes WHERE user_id = %s FOR UPDATE",
                (user.user_id,),
            ).fetchone()
            if row is None or not row["alive"]:
                error = "Код истёк или не запрашивался — запросите новый"
            elif row["attempts"] >= MAX_CODE_ATTEMPTS:
                error = "Слишком много неверных попыток — запросите новый код"
            elif not bcrypt.checkpw(code.strip().encode("utf-8"), row["code_hash"].encode("ascii")):
                conn.execute(
                    "UPDATE email_verification_codes SET attempts = attempts + 1 WHERE user_id = %s",
                    (user.user_id,),
                )
                error = "Неверный код"
            else:
                conn.execute(
                    "UPDATE users SET email_verified_at = now() WHERE user_id = %s",
                    (user.user_id,),
                )
                conn.execute(
                    "DELETE FROM email_verification_codes WHERE user_id = %s", (user.user_id,),
                )
        # Ошибка поднимается ПОСЛЕ выхода из транзакции — иначе откатился
        # бы и счётчик попыток, и перебор кода стал бы бесконечным.
        if error is not None:
            raise AuthError(error)
        logger.info("Email подтверждён: %s", user.email)

    # --------- Защита от перебора ---------

    def _record_attempt(self, email: str, succeeded: bool) -> None:
        with db.transaction() as conn:
            conn.execute(
                "INSERT INTO login_attempts (email, succeeded) VALUES (%s, %s)",
                (email, succeeded),
            )

    def _fail(self, email: str, message: str) -> None:
        """Записывает неудачу и поднимает AuthError(message). Если этой
        неудачей исчерпан лимит — отметка «пароль надо сменить» и событие
        аккаунта в той же транзакции (Р-Б2.3); пользователь — в
        AuthError.exhausted_user, чтобы маршрут отправил письмо. Ответ
        клиенту тот же, что при обычной неудаче: по нему не узнать, есть ли
        такой аккаунт."""
        exhausted: User | None = None
        with db.transaction() as conn:
            conn.execute(
                "INSERT INTO login_attempts (email, succeeded) VALUES (%s, false)", (email,),
            )
            if len(self._recent_failures(conn, email)) >= MAX_FAILURES_PER_EMAIL:
                row = conn.execute(
                    "UPDATE users SET must_change_password = true "
                    "WHERE email = %s AND NOT must_change_password AND erased_at IS NULL "
                    "RETURNING user_id",
                    (email,),
                ).fetchone()
                if row is not None:
                    self._events.add_account_event(row["user_id"], ATTEMPTS_EXHAUSTED)
                    exhausted = self._user_by_email(email)
        if exhausted is not None:
            logger.warning("Попытки входа исчерпаны, нужна смена пароля: %s", email)
        raise AuthError(message, exhausted_user=exhausted)

    @staticmethod
    def _recent_failures(conn, email: str) -> list[dict]:
        return conn.execute(
            """
            SELECT attempted_at FROM login_attempts
            WHERE email = %(email)s AND NOT succeeded
              AND attempted_at > now() - %(window)s
              AND attempted_at > COALESCE(
                  (SELECT max(attempted_at) FROM login_attempts
                   WHERE email = %(email)s AND succeeded), '-infinity')
            ORDER BY attempted_at
            """,
            {"email": email, "window": LOGIN_WINDOW},
        ).fetchall()

    def _check_throttle(self, email: str) -> None:
        with db.transaction() as conn:
            by_email = conn.execute(
                """
                SELECT attempted_at FROM login_attempts
                WHERE email = %(email)s AND NOT succeeded
                  AND attempted_at > now() - %(window)s
                  AND attempted_at > COALESCE(
                      (SELECT max(attempted_at) FROM login_attempts
                       WHERE email = %(email)s AND succeeded), '-infinity')
                ORDER BY attempted_at
                """,
                {"email": email, "window": LOGIN_WINDOW},
            ).fetchall()
            now = conn.execute("SELECT now() AS now").fetchone()["now"]

        limit = MAX_FAILURES_PER_EMAIL
        if len(by_email) >= limit:
            # Вход откроется, когда из окна выйдет столько старых неудач,
            # чтобы их осталось меньше лимита.
            unlock_at = by_email[len(by_email) - limit]["attempted_at"] + LOGIN_WINDOW
            retry_after = int((unlock_at - now).total_seconds()) + 1
            logger.warning("Вход временно заблокирован: email=%s", email)
            raise LoginThrottled(retry_after)

    def purge_old_login_attempts(self) -> int:
        """Попытки входа старше суток для блокировки уже не нужны."""
        with db.transaction() as conn:
            cur = conn.execute(
                "DELETE FROM login_attempts WHERE attempted_at < now() - interval '1 day'"
            )
            return cur.rowcount

    def purge_expired_sessions(self) -> int:
        """Удаляет просроченные сессии. Возвращает их число. Сами по себе
        просроченные токены и так не работают (user_by_token проверяет
        expires_at) — это только уборка таблицы."""
        with db.transaction() as conn:
            cur = conn.execute("DELETE FROM sessions WHERE expires_on < utc_today()")
            count = cur.rowcount
        if count:
            logger.info("Удалено просроченных сессий: %d", count)
        return count

    def purge_expired_passes(self) -> int:
        """Удаляет просроченные временные пропуска (они и так не работают)."""
        with db.transaction() as conn:
            cur = conn.execute("DELETE FROM login_passes WHERE expires_at <= now()")
            return cur.rowcount

    # --------- Второй фактор: сброс по праву роли ---------

    def reset_two_factor(self, user_id: str) -> bool:
        """Сброс по лестнице ролей (api/routes/two_factor.py): секрет и
        резервные коды удаляются, все сеансы и пропуска закрываются. False —
        второй фактор не был включён (ничего не изменено)."""
        with db.transaction():
            if not self.two_factor.remove(user_id):
                return False
            with db.transaction() as conn:
                conn.execute("DELETE FROM login_passes WHERE user_id = %s", (user_id,))
                conn.execute("DELETE FROM sessions WHERE user_id = %s", (user_id,))
        return True

    # --------- Исключение из организации и стирание (Б19) ---------

    def disable_login(self, user_id: str) -> int:
        """Закрывает вход и завершает все сессии. Возвращает число
        завершённых сессий. Вызывается из core/offboarding.py в общей
        транзакции исключения."""
        with db.transaction() as conn:
            conn.execute(
                "UPDATE users SET login_disabled_at = now() "
                "WHERE user_id = %s AND login_disabled_at IS NULL",
                (user_id,),
            )
            conn.execute("DELETE FROM login_passes WHERE user_id = %s", (user_id,))
            cur = conn.execute("DELETE FROM sessions WHERE user_id = %s", (user_id,))
            return cur.rowcount

    def enable_login(self, user_id: str) -> None:
        """Отмена исключения: вход снова открыт (сессии не возвращаются —
        нужно войти заново)."""
        with db.transaction() as conn:
            conn.execute(
                "UPDATE users SET login_disabled_at = NULL WHERE user_id = %s AND erased_at IS NULL",
                (user_id,),
            )

    def erase_account(self, user_id: str) -> None:
        """Стирает данные аккаунта: email, имя, пароль, сессии, пропуска,
        устройства входа, второй фактор, коды подтверждения, попытки входа. Строка users остаётся —
        на неё ссылаются журналы, которые не трогаются (миграция 008)."""
        with db.transaction() as conn:
            row = conn.execute(
                "SELECT email FROM users WHERE user_id = %s AND erased_at IS NULL", (user_id,),
            ).fetchone()
            if row is None:
                return
            conn.execute("DELETE FROM sessions WHERE user_id = %s", (user_id,))
            conn.execute("DELETE FROM login_passes WHERE user_id = %s", (user_id,))
            conn.execute("DELETE FROM login_devices WHERE user_id = %s", (user_id,))
            self.two_factor.remove(user_id)
            conn.execute("DELETE FROM email_verification_codes WHERE user_id = %s", (user_id,))
            conn.execute("DELETE FROM login_attempts WHERE email = %s", (row["email"],))
            conn.execute(
                "UPDATE users SET email = %s, name = '', password_hash = '', salt = NULL, "
                "email_verified_at = NULL, must_change_password = false, erased_at = now() "
                "WHERE user_id = %s",
                (erased_email(user_id), user_id),
            )

    def all_users(self) -> list[User]:
        """Для отладки/тестов — список всех зарегистрированных пользователей."""
        with db.transaction() as conn:
            # Подставляется только константа колонок, значений пользователя нет.
            rows = conn.execute(  # nosemgrep
                f"SELECT {_USER_COLUMNS} FROM users WHERE erased_at IS NULL ORDER BY created_at"
            ).fetchall()
        return [_row_to_user(r) for r in rows]
