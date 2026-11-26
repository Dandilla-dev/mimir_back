-- =============================================================================
-- Mimir — миграция 006: доверенные контрагенты организации
-- (mimir_external_counterparty_v1.md §3).
--
-- Порядок: при заключении договора security_officer опрашивает контрагента
-- (поставщика, клиента, подрядчика, партнёра), тот называет лиц, с которыми
-- будет переписка; офицер вносит их сюда. Доверие выдаётся ЛИЦАМ (точным
-- адресам), а не доменам: новый сотрудник контрагента остаётся внешним,
-- пока офицер его не внесёт.
--
-- trusted_counterparties — карточка контрагента (только название).
-- trusted_contacts       — доверенные лица контрагента (имя и адрес).
--
-- Срока действия нет: доверие действует, пока офицер его не отзовёт —
-- весь контрагент или одно лицо. Удаление мягкое ([РЕШЕНИЕ 11], как у
-- watchlist): revoked_at/revoked_by, история нужна для датасета и разбора
-- инцидентов. Отзыв контрагента отзывает и всех его лиц.
--
-- Один адрес — не больше одного ДЕЙСТВУЮЩЕГО доверия в организации
-- (уникальность только среди действующих: отозванного можно внести снова).
-- org_id в trusted_contacts повторяет org_id контрагента — ради этой
-- уникальности и быстрой проверки «доверен ли адрес в организации».
-- =============================================================================

CREATE TABLE trusted_counterparties (
    counterparty_id  TEXT        PRIMARY KEY,
    org_id           TEXT        NOT NULL REFERENCES organizations (org_id),
    name             TEXT        NOT NULL CHECK (btrim(name) <> ''),
    added_by         TEXT        NOT NULL REFERENCES users (user_id),
    added_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_by       TEXT        NULL REFERENCES users (user_id),
    revoked_at       TIMESTAMPTZ NULL,
    CONSTRAINT trusted_counterparties_revoked_pair
        CHECK ((revoked_at IS NULL) = (revoked_by IS NULL))
);
CREATE INDEX trusted_counterparties_org_idx
    ON trusted_counterparties (org_id) WHERE revoked_at IS NULL;

CREATE TABLE trusted_contacts (
    contact_id       TEXT        PRIMARY KEY,
    counterparty_id  TEXT        NOT NULL REFERENCES trusted_counterparties (counterparty_id),
    org_id           TEXT        NOT NULL REFERENCES organizations (org_id),
    email            TEXT        NOT NULL,
    name             TEXT        NOT NULL DEFAULT '',
    added_by         TEXT        NOT NULL REFERENCES users (user_id),
    added_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_by       TEXT        NULL REFERENCES users (user_id),
    revoked_at       TIMESTAMPTZ NULL,
    CONSTRAINT trusted_contacts_email_normalized
        CHECK (email = lower(btrim(email)) AND email LIKE '_%@_%'),
    CONSTRAINT trusted_contacts_revoked_pair
        CHECK ((revoked_at IS NULL) = (revoked_by IS NULL))
);
CREATE UNIQUE INDEX trusted_contacts_one_active_per_email
    ON trusted_contacts (org_id, email) WHERE revoked_at IS NULL;
CREATE INDEX trusted_contacts_counterparty_idx
    ON trusted_contacts (counterparty_id) WHERE revoked_at IS NULL;
