-- =============================================================================
-- Mimir — миграция 012: второй фактор TOTP, вход в два шага, резервные коды,
-- отметка «пароль надо сменить». Шаг 2, блок 2 (аудит Б20;
-- claude/mimir_account_protection_v1.md §3.5–§3.6, решения Р-Б2.1–Р-Б2.7).
--
-- Решения (2026-12-15):
--   - секрет TOTP хранится зашифрованным (AES-256-GCM, core/two_factor.py);
--     ключ шифрования — в настройках сервера (.env), не в базе. Запись
--     привязана к человеку: перенесённую к другому сервер не расшифрует;
--   - один код дважды не принимается: last_step — номер последнего
--     принятого 30-секундного шага;
--   - резервные коды — только отпечатки с секретом сервера (HMAC);
--     использованный код удаляется;
--   - временный пропуск между паролем и кодом живёт 5 минут; в базе —
--     отпечаток пропуска, отпечаток ключа устройства и название устройства;
--     после использования или по сроку строка удаляется. Точное время
--     здесь — только срок пропуска, сама строка живёт минуты;
--   - исчерпаны попытки входа — отметка must_change_password: при
--     следующем входе открыта только смена пароля (Р-Б2.3);
--   - новые события аккаунта и события безопасности; даты — с точностью
--     до дня, как в миграции 011.
-- =============================================================================

ALTER TABLE users ADD COLUMN must_change_password BOOLEAN NOT NULL DEFAULT false;

-- -----------------------------------------------------------------------------
-- Секрет TOTP. confirmed = false — секрет выдан, но человек ещё не ввёл
-- первый код: второй фактор не действует.
-- -----------------------------------------------------------------------------
CREATE TABLE two_factor_totp (
    user_id     TEXT PRIMARY KEY REFERENCES users (user_id),
    secret_enc  BYTEA   NOT NULL,                   -- nonce (12 байт) || шифротекст
    confirmed   BOOLEAN NOT NULL DEFAULT false,
    last_step   BIGINT  NOT NULL DEFAULT 0          -- последний принятый шаг (30 с)
);

-- -----------------------------------------------------------------------------
-- Резервные коды: отпечаток HMAC-SHA256 с секретом сервера.
-- -----------------------------------------------------------------------------
CREATE TABLE two_factor_backup_codes (
    user_id    TEXT NOT NULL REFERENCES users (user_id),
    code_hash  TEXT NOT NULL,
    PRIMARY KEY (user_id, code_hash)
);

-- -----------------------------------------------------------------------------
-- Временный пропуск между первым шагом входа (пароль) и вторым (код).
-- Это не сеанс: им нельзя сделать ничего, кроме второго шага.
-- -----------------------------------------------------------------------------
CREATE TABLE login_passes (
    pass_hash    TEXT PRIMARY KEY,                  -- sha256 пропуска
    user_id      TEXT NOT NULL REFERENCES users (user_id),
    key_hash     TEXT NOT NULL,                     -- sha256 ключа устройства первого шага
    device_name  TEXT NOT NULL,
    expires_at   TIMESTAMPTZ NOT NULL
);
CREATE INDEX login_passes_user_idx ON login_passes (user_id);

-- -----------------------------------------------------------------------------
-- События аккаунта: новые виды. Автор — у «сеансы закрыты» и «второй
-- фактор сброшен» (действие другого человека по праву роли).
-- -----------------------------------------------------------------------------
ALTER TABLE account_events DROP CONSTRAINT account_events_kind_check;
ALTER TABLE account_events DROP CONSTRAINT account_events_actor;
ALTER TABLE account_events ADD CONSTRAINT account_events_kind_check CHECK (kind IN (
    'new_device', 'sessions_closed',
    'two_factor_enabled', 'two_factor_disabled', 'backup_codes_regenerated',
    'backup_code_used', 'two_factor_reset', 'attempts_exhausted'));
ALTER TABLE account_events ADD CONSTRAINT account_events_actor CHECK (
    (kind IN ('sessions_closed', 'two_factor_reset')) = (actor_id IS NOT NULL));

-- -----------------------------------------------------------------------------
-- События безопасности: «второй фактор сброшен» (с автором) и
-- «использован резервный код» (без автора) — оба о человеке.
-- -----------------------------------------------------------------------------
ALTER TABLE security_events DROP CONSTRAINT security_events_kind_check;
ALTER TABLE security_events DROP CONSTRAINT security_events_subject;
ALTER TABLE security_events DROP CONSTRAINT security_events_actor;
ALTER TABLE security_events ADD CONSTRAINT security_events_kind_check CHECK (kind IN (
    'new_device', 'sessions_closed',
    'work_devices_policy_on', 'work_devices_policy_off',
    'two_factor_reset', 'backup_code_used'));
ALTER TABLE security_events ADD CONSTRAINT security_events_subject CHECK (
    (kind IN ('new_device', 'sessions_closed', 'two_factor_reset', 'backup_code_used'))
    = (user_id IS NOT NULL));
ALTER TABLE security_events ADD CONSTRAINT security_events_actor CHECK (
    (kind IN ('new_device', 'backup_code_used')) = (actor_id IS NULL));
