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
([РЕШЕНИЕ 3]) — утечка дампа БД не даёт войти под чужой сессией. Токен
действует SESSION_LIFETIME с момента входа (sessions.expires_at), потом
нужен повторный вход. Просроченные строки чистит
purge_expired_sessions() из той же фоновой задачи, что и стирание
отклонённых сообщений (api/server.py). Смена пароля завершает все
остальные сессии пользователя — текущая (с которой меняли) остаётся.

ПЕРЕБОР ПАРОЛЕЙ (миграция 003): каждая попытка входа пишется в
login_attempts. За LOGIN_WINDOW допускается MAX_FAILURES_PER_EMAIL
неудач по одному email (считаются после последнего удачного входа) и
MAX_FAILURES_PER_IP неудач с одного IP — дальше LoginThrottled (HTTP 429)
до тех пор, пока старые неудачи не выйдут из окна. Неверный текущий
пароль при смене пароля считается такой же неудачей — иначе перебор
можно было бы вести через украденную сессию.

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
from datetime import timedelta

import bcrypt

from core import db

logger = logging.getLogger("mimir.auth")


MIN_PASSWORD_LENGTH = 8
SESSION_LIFETIME = timedelta(days=int(os.getenv("SESSION_LIFETIME_DAYS", "30")))
# Стоимость bcrypt (2^rounds итераций). 12 — разумно для сервера; автотесты
# ставят 4, чтобы не ждать по ~0.3 с на каждую регистрацию.
BCRYPT_ROUNDS = int(os.getenv("BCRYPT_ROUNDS", "12"))


LOGIN_WINDOW = timedelta(minutes=15)
MAX_FAILURES_PER_EMAIL = 5
MAX_FAILURES_PER_IP = 20

CODE_LIFETIME = timedelta(minutes=15)
MAX_CODE_ATTEMPTS = 5
RESEND_INTERVAL = timedelta(seconds=60)


class AuthError(Exception):
    """Ошибка регистрации/логина (email занят, неверный пароль и т.д.)."""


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

    @property
    def email_verified(self) -> bool:
        return self.email_verified_at is not None

    def to_public_dict(self) -> dict:
        """Данные о пользователе, безопасные для отдачи клиенту (без хэша/соли)."""
        return {"user_id": self.user_id, "email": self.email, "name": self.name}

    def to_self_dict(self) -> dict:
        """То же плюс то, что нужно знать только самому пользователю —
        подтверждён ли его email (ответы /auth/*)."""
        return {**self.to_public_dict(), "email_verified": self.email_verified}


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
    )


_USER_COLUMNS = (
    "user_id, email, name, password_hash, salt, created_at, email_verified_at, "
    "login_disabled_at, erased_at"
)

LOGIN_DISABLED_DETAIL = "Доступ к аккаунту закрыт: вы больше не состоите в организации"


def erased_email(user_id: str) -> str:
    """Email стёртого аккаунта: уникальный, проходит CHECK формата и не
    может принадлежать живому человеку (домен .invalid зарезервирован)."""
    return f"erased-{user_id}@erased.invalid"


class AuthStore:
    """Реестр пользователей и токенов сессий — PostgreSQL."""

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

    def login(self, email: str, password: str, ip: str | None = None) -> tuple[User, str]:
        email = email.strip().lower()
        self._check_throttle(email, ip)
        user = self._user_by_email(email)
        if user is None or user.erased_at is not None or not _password_matches(user, password):
            self._record_attempt(email, ip, succeeded=False)
            # Намеренно одна и та же ошибка для "нет юзера" и "неверный пароль",
            # чтобы не палить, какие email зарегистрированы.
            raise AuthError("Неверный email или пароль")
        self._record_attempt(email, ip, succeeded=True)
        # Только после верного пароля: посторонний не узнает, что аккаунт
        # существует и закрыт.
        if user.login_disabled_at is not None:
            raise AuthError(LOGIN_DISABLED_DETAIL)

        token = secrets.token_urlsafe(24)
        with db.transaction() as conn:
            if user.salt is not None:
                # Пароль только что проверен по старой схеме — пересчитываем
                # хэш в bcrypt, пока открытый пароль у нас в руках.
                conn.execute(
                    "UPDATE users SET password_hash = %s, salt = NULL WHERE user_id = %s",
                    (_hash_password(password), user.user_id),
                )
                logger.info("Хэш пароля переведён на bcrypt: %s", user.email)
            conn.execute(
                "INSERT INTO sessions (token_hash, user_id, expires_at) "
                "VALUES (%s, %s, now() + %s)",
                (_token_hash(token), user.user_id, SESSION_LIFETIME),
            )
        logger.info("Вход выполнен: %s", user.email)
        return user, token

    def user_by_token(self, token: str) -> User | None:
        with db.transaction() as conn:
            row = conn.execute(
                f"SELECT {', '.join('u.' + c for c in _USER_COLUMNS.split(', '))} "
                "FROM sessions s JOIN users u ON u.user_id = s.user_id "
                "WHERE s.token_hash = %s AND (s.expires_at IS NULL OR s.expires_at > now()) "
                "AND u.login_disabled_at IS NULL AND u.erased_at IS NULL",
                (_token_hash(token),),
            ).fetchone()
        return _row_to_user(row) if row else None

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

    # --------- Смена пароля ---------

    def change_password(
        self, user: User, current_password: str, new_password: str,
        keep_token: str, ip: str | None = None,
    ) -> int:
        """Меняет пароль и завершает все ОСТАЛЬНЫЕ сессии пользователя
        (на случай, если старый пароль утёк и кто-то уже вошёл). Сессия
        keep_token, с которой меняли пароль, остаётся. Возвращает число
        завершённых сессий."""
        self._check_throttle(user.email, ip)
        fresh = self.user_by_id(user.user_id)  # хэш из БД, а не из кэша запроса
        if fresh is None or not _password_matches(fresh, current_password):
            self._record_attempt(user.email, ip, succeeded=False)
            raise AuthError("Неверный текущий пароль")
        if len(new_password) < MIN_PASSWORD_LENGTH:
            raise AuthError(f"Пароль слишком короткий (мин. {MIN_PASSWORD_LENGTH} символов)")
        if new_password == current_password:
            raise AuthError("Новый пароль совпадает с текущим")

        with db.transaction() as conn:
            conn.execute(
                "UPDATE users SET password_hash = %s, salt = NULL WHERE user_id = %s",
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

    def _record_attempt(self, email: str, ip: str | None, succeeded: bool) -> None:
        with db.transaction() as conn:
            conn.execute(
                "INSERT INTO login_attempts (email, ip, succeeded) VALUES (%s, %s, %s)",
                (email, ip, succeeded),
            )

    def _check_throttle(self, email: str, ip: str | None) -> None:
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
            by_ip = []
            if ip is not None:
                by_ip = conn.execute(
                    "SELECT attempted_at FROM login_attempts "
                    "WHERE ip = %s AND NOT succeeded AND attempted_at > now() - %s "
                    "ORDER BY attempted_at",
                    (ip, LOGIN_WINDOW),
                ).fetchall()
            now = conn.execute("SELECT now() AS now").fetchone()["now"]

        retry_after = 0
        for rows, limit in ((by_email, MAX_FAILURES_PER_EMAIL), (by_ip, MAX_FAILURES_PER_IP)):
            if len(rows) >= limit:
                # Вход откроется, когда из окна выйдет столько старых
                # неудач, чтобы их осталось меньше лимита.
                unlock_at = rows[len(rows) - limit]["attempted_at"] + LOGIN_WINDOW
                retry_after = max(retry_after, int((unlock_at - now).total_seconds()) + 1)
        if retry_after > 0:
            logger.warning("Вход временно заблокирован: email=%s ip=%s", email, ip)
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
            cur = conn.execute("DELETE FROM sessions WHERE expires_at <= now()")
            count = cur.rowcount
        if count:
            logger.info("Удалено просроченных сессий: %d", count)
        return count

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
        """Стирает данные аккаунта: email, имя, пароль, сессии, коды
        подтверждения, попытки входа. Строка users остаётся — на неё
        ссылаются журналы, которые не трогаются (миграция 008)."""
        with db.transaction() as conn:
            row = conn.execute(
                "SELECT email FROM users WHERE user_id = %s AND erased_at IS NULL", (user_id,),
            ).fetchone()
            if row is None:
                return
            conn.execute("DELETE FROM sessions WHERE user_id = %s", (user_id,))
            conn.execute("DELETE FROM email_verification_codes WHERE user_id = %s", (user_id,))
            conn.execute("DELETE FROM login_attempts WHERE email = %s", (row["email"],))
            conn.execute(
                "UPDATE users SET email = %s, name = '', password_hash = '', salt = NULL, "
                "email_verified_at = NULL, erased_at = now() WHERE user_id = %s",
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
