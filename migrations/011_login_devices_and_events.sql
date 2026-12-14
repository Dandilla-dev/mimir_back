-- =============================================================================
-- Mimir — миграция 011: устройства входа, сеансы с устройством, события
-- аккаунта и события безопасности, рабочие устройства из устройств входа.
-- Шаг 2, блок 1 (аудит Б12, Б25; claude/mimir_account_protection_v1.md
-- §3.2–§3.4, §3.8).
--
-- Решения (2026-12-14):
--   - устройство входа — случайный ключ, который создаёт и хранит браузер
--     или приложение; сервер хранит только его отпечаток (key_hash) и свой
--     случайный номер устройства (device_id), который видят списки;
--   - все даты — с точностью до дня, по всемирному времени (utc_today()):
--     по ним нельзя восстановить распорядок человека;
--   - сеанс живёт до конца 30-го дня после дня входа (expires_on);
--   - сеансы, открытые до этой миграции, не имеют устройства — закрываются
--     все, каждый входит заново;
--   - события аккаунта и события безопасности о человеке удаляются при
--     стирании аккаунта (принцип 7 дней, core/offboarding.py); изменять
--     их нельзя;
--   - реестр рабочих устройств хранил произвольные строки, которые
--     присылал клиент, — они не соответствуют ни одному устройству входа
--     и снимаются с учёта; номера устройств в старых сообщениях — тоже
--     строки клиента, они очищаются;
--   - правило «вложение с незарегистрированного устройства» работает только
--     при включённой политике организации «только рабочие устройства».
-- =============================================================================

-- Сегодняшняя дата по всемирному времени — одна для всех таблиц ниже.
CREATE FUNCTION utc_today() RETURNS date
    LANGUAGE sql STABLE
    AS $$ SELECT (now() AT TIME ZONE 'UTC')::date $$;

-- -----------------------------------------------------------------------------
-- Устройства входа (core/auth_store.py)
-- -----------------------------------------------------------------------------
CREATE TABLE login_devices (
    device_id       TEXT PRIMARY KEY,                           -- случайный номер сервера
    user_id         TEXT NOT NULL REFERENCES users (user_id),
    key_hash        TEXT NOT NULL,                              -- sha256 ключа устройства
    name            TEXT NOT NULL CHECK (btrim(name) <> ''),    -- «Firefox, Linux»
    first_login_on  DATE NOT NULL DEFAULT utc_today(),
    last_login_on   DATE NOT NULL DEFAULT utc_today(),
    -- Один браузер у двух аккаунтов — два устройства: ключ уникален в аккаунте.
    CONSTRAINT login_devices_key_unique UNIQUE (user_id, key_hash)
);

-- -----------------------------------------------------------------------------
-- Сеансы: устройство, публичный номер, даты вместо точного времени.
-- TRUNCATE до DROP COLUMN: одно удаление колонки оставило бы точное время
-- прежних входов в файлах таблицы (как в миграции 010).
-- -----------------------------------------------------------------------------
TRUNCATE sessions;
ALTER TABLE sessions DROP COLUMN created_at;
ALTER TABLE sessions DROP COLUMN expires_at;
ALTER TABLE sessions
    ADD COLUMN session_id    TEXT NOT NULL,
    ADD COLUMN device_id     TEXT NOT NULL REFERENCES login_devices (device_id) ON DELETE CASCADE,
    ADD COLUMN created_on    DATE NOT NULL DEFAULT utc_today(),
    ADD COLUMN last_used_on  DATE NOT NULL DEFAULT utc_today(),
    ADD COLUMN expires_on    DATE NOT NULL;
ALTER TABLE sessions ADD CONSTRAINT sessions_session_id_unique UNIQUE (session_id);
CREATE INDEX sessions_device_idx ON sessions (device_id);

-- -----------------------------------------------------------------------------
-- События аккаунта — видит только сам человек.
-- seq — порядок записей внутри одного дня (не время).
-- -----------------------------------------------------------------------------
CREATE TABLE account_events (
    event_id     TEXT PRIMARY KEY,
    seq          BIGINT GENERATED ALWAYS AS IDENTITY,
    user_id      TEXT NOT NULL REFERENCES users (user_id),
    kind         TEXT NOT NULL CHECK (kind IN ('new_device', 'sessions_closed')),
    device_name  TEXT NULL,
    actor_id     TEXT NULL REFERENCES users (user_id),      -- кто закрыл сеансы
    occurred_on  DATE NOT NULL DEFAULT utc_today(),
    CONSTRAINT account_events_actor CHECK ((kind = 'sessions_closed') = (actor_id IS NOT NULL))
);
CREATE INDEX account_events_user_idx ON account_events (user_id, seq);

CREATE TRIGGER account_events_no_update
    BEFORE UPDATE ON account_events
    FOR EACH ROW EXECUTE FUNCTION forbid_modification();

-- -----------------------------------------------------------------------------
-- События безопасности организации — видят её офицеры.
-- org_id — снимок: организация, в которой человек состоял в момент события.
-- -----------------------------------------------------------------------------
CREATE TABLE security_events (
    event_id     TEXT PRIMARY KEY,
    seq          BIGINT GENERATED ALWAYS AS IDENTITY,
    org_id       TEXT NOT NULL REFERENCES organizations (org_id),
    kind         TEXT NOT NULL CHECK (kind IN (
                     'new_device', 'sessions_closed',
                     'work_devices_policy_on', 'work_devices_policy_off')),
    user_id      TEXT NULL REFERENCES users (user_id),      -- о ком событие
    device_name  TEXT NULL,
    actor_id     TEXT NULL REFERENCES users (user_id),      -- кто совершил действие
    occurred_on  DATE NOT NULL DEFAULT utc_today(),
    CONSTRAINT security_events_subject CHECK (
        (kind IN ('new_device', 'sessions_closed')) = (user_id IS NOT NULL)),
    CONSTRAINT security_events_actor CHECK ((kind = 'new_device') = (actor_id IS NULL))
);
CREATE INDEX security_events_org_idx ON security_events (org_id, seq);
CREATE INDEX security_events_user_idx ON security_events (user_id);

CREATE TRIGGER security_events_no_update
    BEFORE UPDATE ON security_events
    FOR EACH ROW EXECUTE FUNCTION forbid_modification();

-- -----------------------------------------------------------------------------
-- Рабочие устройства (аудит Б25)
-- -----------------------------------------------------------------------------
ALTER TABLE organizations ADD COLUMN work_devices_only BOOLEAN NOT NULL DEFAULT false;

UPDATE registered_devices SET revoked_at = now(), revoked_by = registered_by
WHERE revoked_at IS NULL;

UPDATE messages SET device_id = NULL WHERE device_id IS NOT NULL;
