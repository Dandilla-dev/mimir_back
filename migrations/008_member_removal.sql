-- =============================================================================
-- Mimir — миграция 008: исключение и выход из организации (аудит, Б19).
--
-- Решения (2026-12-11):
--   - исключают security_officer, владелец и заместитель (кого именно —
--     core/offboarding.py); сотрудник может выйти сам; владелец не
--     уходит и не исключается;
--   - доступ закрывается сразу: членство снимается, сессии отзываются,
--     вход закрыт, изоляция снимается вместе с членством; офицер теряет
--     роль, заместитель — назначение;
--   - через 7 дней стираются данные аккаунта и вся его переписка — у всех
--     участников; за эти 7 дней организация собирает и анализирует, что
--     нужно;
--   - в течение 7 дней исключение можно отменить — человек возвращается
--     рядовым сотрудником со всей перепиской;
--   - журналы (moderation_decisions, isolation_decisions, role_changes,
--     dlp_event_records) не трогаются: в них остаётся user_id, но имя,
--     email и пароль аккаунта стёрты.
-- =============================================================================

-- users: вход закрыт (исключён, ждёт стирания) и момент стирания аккаунта.
ALTER TABLE users ADD COLUMN login_disabled_at TIMESTAMPTZ NULL;
ALTER TABLE users ADD COLUMN erased_at         TIMESTAMPTZ NULL;

-- memberships: новый статус removed — исключён или вышел сам.
ALTER TABLE memberships DROP CONSTRAINT memberships_status_check;
ALTER TABLE memberships ADD CONSTRAINT memberships_status_check
    CHECK (status IN ('pending', 'approved', 'rejected', 'removed'));

-- Исключения: кто, кого, когда, когда стереть; отмена или стирание.
-- История сохраняется и после отмены (новое исключение — новая строка).
CREATE TABLE membership_removals (
    removal_id       TEXT        PRIMARY KEY,
    membership_id    TEXT        NOT NULL REFERENCES memberships (membership_id),
    user_id          TEXT        NOT NULL REFERENCES users (user_id),
    org_id           TEXT        NOT NULL REFERENCES organizations (org_id),
    -- кем был в момент исключения: от этого зависит, кто может отменить
    role_at_removal  TEXT        NOT NULL CHECK (role_at_removal IN ('member', 'security_officer')),
    was_deputy       BOOLEAN     NOT NULL,
    removed_by       TEXT        NOT NULL REFERENCES users (user_id),  -- = user_id, если вышел сам
    removed_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    erase_after      TIMESTAMPTZ NOT NULL,
    restored_at      TIMESTAMPTZ NULL,
    restored_by      TEXT        NULL REFERENCES users (user_id),
    erased_at        TIMESTAMPTZ NULL,

    CONSTRAINT membership_removals_restore_consistent
        CHECK ((restored_at IS NULL) = (restored_by IS NULL)),
    CONSTRAINT membership_removals_restored_or_erased
        CHECK (restored_at IS NULL OR erased_at IS NULL)
);
-- Не больше одного открытого исключения на пользователя.
CREATE UNIQUE INDEX membership_removals_one_open
    ON membership_removals (user_id) WHERE restored_at IS NULL AND erased_at IS NULL;
-- Очередь фоновой задачи стирания.
CREATE INDEX membership_removals_erase_queue
    ON membership_removals (erase_after) WHERE restored_at IS NULL AND erased_at IS NULL;
CREATE INDEX membership_removals_org_idx ON membership_removals (org_id, removed_at DESC);

-- messages: стирать теперь можно не только отклонённые, но и переписку
-- стёртого аккаунта в любом статусе. Инвариант «стёрто <=> текста нет»
-- остаётся. Стёртое доставленное сообщение из переписки пропадает
-- (core/messages_store.py фильтрует content_purged_at IS NULL).
ALTER TABLE messages DROP CONSTRAINT messages_purge_consistent;
ALTER TABLE messages ADD CONSTRAINT messages_purge_consistent
    CHECK ((content_purged_at IS NULL) = (text IS NOT NULL));
