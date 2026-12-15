"""
Общие фикстуры автотестов.

Тесты работают с НАСТОЯЩИМ PostgreSQL, но с отдельной базой
(TEST_DATABASE_URL), которая полностью очищается перед каждым тестом —
рабочая база не затрагивается. Создать её один раз:
    docker compose exec db createdb -U mimir mimir_test

Запуск из корня репозитория:
    pip install -r requirements-dev.txt
    pytest
"""

from __future__ import annotations

import os
from datetime import datetime

import pytest
from dotenv import load_dotenv

load_dotenv()  # .env из корня репозитория — там TEST_DATABASE_URL

TEST_DATABASE_URL = os.getenv(
    "TEST_DATABASE_URL", "postgresql://mimir:mimir@localhost:5432/mimir_test"
)
# Подменить ДО импорта приложения: core/db.py читает DATABASE_URL при
# первом подключении, core/config.py не перезаписывает уже заданные
# переменные окружения значениями из .env.
os.environ["DATABASE_URL"] = TEST_DATABASE_URL
os.environ["BCRYPT_ROUNDS"] = "4"
# Ключ шифрования секретов второго фактора — тестовый, не секретный.
os.environ["TOTP_ENCRYPTION_KEY"] = "dGVzdC1rZXktZm9yLW1pbWlyLWF1dG90ZXN0cy0zMmI="

import pyotp  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from api.deps import get_mailer  # noqa: E402
from api.server import app  # noqa: E402
from core import db, message_bridge, two_factor  # noqa: E402
from core.migrate import migrate  # noqa: E402

PASSWORD = "password123"
# Ключ устройства по умолчанию: «тот же браузер» для всех входов в тестах.
# Другое устройство — другой ключ (Api.login(..., device_key=...)).
DEVICE_KEY = "test-device-key-0123456789abcdefghijklmnop"


class FakeMailer:
    """Вместо настоящей почты: запоминает последний код для каждого
    адреса, чтобы тест мог его «прочитать из письма»."""

    def __init__(self):
        self.codes: dict[str, str] = {}
        # Письма о новом устройстве: (адрес, название устройства).
        self.new_devices: list[tuple[str, str]] = []
        # Письма о резервном коде: (адрес, сколько кодов осталось).
        self.backup_codes_used: list[tuple[str, int]] = []
        self.two_factor_resets: list[str] = []
        self.attempts_exhausted: list[str] = []

    def send_verification_code(self, email: str, code: str) -> None:
        self.codes[email] = code

    def send_new_device(self, email: str, device_name: str, day) -> None:
        self.new_devices.append((email, device_name))

    def send_backup_code_used(self, email: str, day, codes_left: int) -> None:
        self.backup_codes_used.append((email, codes_left))

    def send_two_factor_reset(self, email: str, day) -> None:
        self.two_factor_resets.append(email)

    def send_attempts_exhausted(self, email: str) -> None:
        self.attempts_exhausted.append(email)

    def clear(self) -> None:
        self.codes.clear()
        self.new_devices.clear()
        self.backup_codes_used.clear()
        self.two_factor_resets.clear()
        self.attempts_exhausted.clear()


fake_mailer = FakeMailer()


@pytest.fixture(scope="session", autouse=True)
def _schema():
    migrate()
    yield
    db.close_pool()


@pytest.fixture(autouse=True)
def _clean_db():
    """Каждый тест — с пустой базой. TRUNCATE не запускает построчные
    триггеры, поэтому журналы "только добавление" тоже очищаются."""
    with db.transaction() as conn:
        tables = [
            r["tablename"]
            for r in conn.execute(
                "SELECT tablename FROM pg_tables WHERE schemaname = 'public' "
                "AND tablename <> 'schema_migrations'"
            ).fetchall()
        ]
        conn.execute(f"TRUNCATE {', '.join(tables)} CASCADE")
    fake_mailer.clear()
    yield


# Время DLP-события по умолчанию — будний день, полдень (аудит Б23).
DLP_DEFAULT_TIME = datetime(2026, 12, 9, 12, 0)  # среда


class DlpClock:
    """Часы, по которым DLP считает время события (день недели, время
    суток). Без фиксации тесты зависели бы от дня запуска: в выходной
    правило «вложение в нерабочий день» удерживает сообщения, которые
    тест ждёт доставленными. Время хранения сообщения (sent_at) не
    меняется — подменяется только то, что видит DLP."""

    def __init__(self):
        self.now = DLP_DEFAULT_TIME

    def set(self, moment: datetime) -> None:
        self.now = moment


@pytest.fixture(autouse=True)
def dlp_clock(monkeypatch) -> DlpClock:
    clock = DlpClock()
    monkeypatch.setattr(message_bridge, "_to_datetime", lambda _sent_at: clock.now)
    return clock


# Часы второго фактора: один код TOTP дважды не принимается, поэтому каждый
# новый код в тестах — на следующем 30-секундном шаге.
TOTP_START = 1_800_000_000.0


class TotpClock:
    def __init__(self):
        self.now = TOTP_START

    def code(self, secret: str) -> str:
        """Код следующего шага: часы сдвигаются на 30 секунд."""
        self.now += 30
        return pyotp.TOTP(secret).at(self.now)


@pytest.fixture(autouse=True)
def totp_clock(monkeypatch) -> TotpClock:
    clock = TotpClock()
    monkeypatch.setattr(two_factor, "now", lambda: clock.now)
    return clock


@pytest.fixture(scope="session")
def client():
    app.dependency_overrides[get_mailer] = lambda: fake_mailer
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.pop(get_mailer, None)


@pytest.fixture
def mailer() -> FakeMailer:
    return fake_mailer


class Api:
    """Короткие обёртки над частыми вызовами, чтобы тесты читались как
    сценарии, а не как набор HTTP-запросов."""

    def __init__(self, client: TestClient, clock: TotpClock):
        self.c = client
        self.clock = clock
        # Второй фактор, включённый через enable_2fa(): адрес → секрет и
        # резервные коды. login() проходит второй шаг сам.
        self.secrets: dict[str, str] = {}
        self.backup_codes: dict[str, list[str]] = {}

    def enable_2fa(self, headers: dict) -> str:
        """Включает второй фактор TOTP тем же путём, что пользователь:
        пароль → секрет, первый код → резервные коды. Возвращает секрет."""
        email = self.c.get("/auth/me", headers=headers).json()["email"]
        r = self.c.post("/auth/2fa/totp/setup", json={"password": PASSWORD}, headers=headers)
        assert r.status_code == 200, r.text
        secret = r.json()["secret"]
        r = self.c.post(
            "/auth/2fa/totp/confirm", json={"code": self.clock.code(secret)}, headers=headers,
        )
        assert r.status_code == 200, r.text
        self.secrets[email] = secret
        self.backup_codes[email] = r.json()["backup_codes"]
        return secret

    def code(self, email: str) -> str:
        """Свежий код из «приложения» человека."""
        return self.clock.code(self.secrets[email])

    def login_first_step(
        self, email: str, device_key: str = DEVICE_KEY, user_agent: str | None = None,
        password: str = PASSWORD,
    ):
        extra = {"User-Agent": user_agent} if user_agent else {}
        return self.c.post(
            "/auth/login",
            json={"email": email, "password": password, "device_key": device_key},
            headers=extra,
        )

    def register(self, email: str, name: str = "", verify: bool = True) -> tuple[str, dict]:
        """Регистрация. По умолчанию сразу подтверждает email кодом «из
        письма» (FakeMailer) — тем же путём, что пользователь. verify=False
        — оставить аккаунт неподтверждённым (tests/test_email_verification.py)."""
        r = self.c.post(
            "/auth/register",
            json={"email": email, "password": PASSWORD, "name": name, "device_key": DEVICE_KEY},
        )
        assert r.status_code == 200, r.text
        body = r.json()
        headers = {"Authorization": f"Bearer {body['token']}"}
        if verify:
            code = fake_mailer.codes[body["user"]["email"]]
            v = self.c.post("/auth/verify-email", json={"code": code}, headers=headers)
            assert v.status_code == 200, v.text
        return body["user"]["user_id"], headers

    def login(
        self, email: str, device_key: str = DEVICE_KEY, user_agent: str | None = None,
    ) -> dict:
        """Вход с устройства device_key; если второй фактор включён через
        enable_2fa() — и второй шаг. Возвращает заголовки с токеном."""
        r = self.login_first_step(email, device_key, user_agent)
        assert r.status_code == 200, r.text
        body = r.json()
        if body["second_factor_required"]:
            r = self.c.post(
                "/auth/login/second-factor",
                json={"pass_token": body["pass_token"], "code": self.code(email)},
            )
            assert r.status_code == 200, r.text
            body = r.json()
        return {"Authorization": f"Bearer {body['token']}"}

    def create_org(self, headers: dict, name: str = "Corp", enable_2fa: bool = True) -> str:
        """Создатель становится владельцем — рабочим аккаунтом, которому
        второй фактор обязателен. По умолчанию сразу его включает."""
        r = self.c.post("/orgs", json={"name": name}, headers=headers)
        assert r.status_code == 200, r.text
        if enable_2fa and not self.c.get("/auth/2fa", headers=headers).json()["enabled"]:
            self.enable_2fa(headers)
        return r.json()["org_id"]

    def join(
        self, org_id: str, member_headers: dict, officer_headers: dict, enable_2fa: bool = True,
    ) -> None:
        """Заявка и одобрение. Одобренный — рабочий аккаунт: по умолчанию
        сразу включает второй фактор."""
        r = self.c.post(f"/orgs/{org_id}/join", headers=member_headers)
        assert r.status_code == 200, r.text
        r = self.c.post(
            f"/orgs/memberships/{r.json()['membership_id']}/approve", headers=officer_headers,
        )
        assert r.status_code == 200, r.text
        if enable_2fa and not self.c.get("/auth/2fa", headers=member_headers).json()["enabled"]:
            self.enable_2fa(member_headers)

    def send(self, headers: dict, recipients: list[str], text: str = "", files=None):
        return self.c.post(
            "/messages/send",
            data={"recipient_ids": recipients, "text": text},
            files=files or [],
            headers=headers,
        )

    def inbox(self, headers: dict) -> list[dict]:
        return self.c.get("/messages/inbox", headers=headers).json()["messages"]


@pytest.fixture
def api(client, totp_clock) -> Api:
    return Api(client, totp_clock)


@pytest.fixture
def corp(api):
    """Типовая организация: владелец (officer), два сотрудника и внешний
    пользователь с личной почтой."""
    owner, h_owner = api.register("owner@corp.com", "Owner")
    emp, h_emp = api.register("emp@corp.com", "Emp")
    emp2, h_emp2 = api.register("emp2@corp.com", "Emp2")
    ext, h_ext = api.register("someone@gmail.com", "External")
    org = api.create_org(h_owner)
    api.join(org, h_emp, h_owner)
    api.join(org, h_emp2, h_owner)
    return {
        "org": org,
        "owner": owner, "h_owner": h_owner,
        "emp": emp, "h_emp": h_emp,
        "emp2": emp2, "h_emp2": h_emp2,
        "ext": ext, "h_ext": h_ext,
    }
