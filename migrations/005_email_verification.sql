-- =============================================================================
-- Mimir — миграция 005: подтверждение email (аудит, Б15;
-- mimir_external_counterparty_v1.md §5).
--
-- users.email_verified_at — когда пользователь подтвердил адрес кодом из
-- письма. NULL — не подтверждён: такой аккаунт может только войти,
-- подтвердить почту и выйти (api/deps.get_current_user). Колонка новая,
-- поэтому ВСЕ существующие аккаунты после миграции неподтверждённые —
-- сознательно, единое правило без исключений: подтвердят при следующем
-- входе. Сообщения, организации и датасет не затрагиваются.
--
-- email_verification_codes — не больше одного действующего кода на
-- пользователя (новый запрос заменяет старый). Хранится только bcrypt-хэш
-- кода: код из 6 цифр — всего миллион вариантов, простой sha256 из
-- утёкшего дампа перебирался бы за доли секунды.
-- =============================================================================

ALTER TABLE users ADD COLUMN email_verified_at TIMESTAMPTZ NULL;

CREATE TABLE email_verification_codes (
    user_id     TEXT        PRIMARY KEY REFERENCES users (user_id) ON DELETE CASCADE,
    code_hash   TEXT        NOT NULL,
    sent_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL,
    attempts    INTEGER     NOT NULL DEFAULT 0 CHECK (attempts >= 0)
);
