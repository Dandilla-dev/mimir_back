-- =============================================================================
-- Mimir — миграция 007: признак «контрагент доверенный» в DLP-событиях
-- (аудит Б1, mimir_external_counterparty_v1.md §2, §4).
--
-- dlp_event_records.counterparty_trusted — получатель (для исходящих) или
-- отправитель (для входящих) внешний и внесён офицером в доверенные
-- контрагенты (миграция 006). Для старых записей — false.
--
-- ГРАНИЦА ДОСТОВЕРНОСТИ СТАРЫХ ЗАПИСЕЙ. Вместе с этой миграцией признак
-- counterparty_external впервые вычисляется по-настоящему (одобренное
-- членство в той же организации); раньше он был всегда false.
-- Записи с recorded_at раньше, чем
--     SELECT applied_at FROM schema_migrations WHERE version = '007_counterparty_trusted'
-- по признакам counterparty_external и counterparty_trusted НЕДОСТОВЕРНЫ —
-- при обучении их нужно отфильтровать. Пересчёт не делается: членство на
-- момент тех событий не сохранялось.
--
-- Представление dlp_dataset пересоздаётся с прежним определением: в нём
-- e.* раскрыт в момент создания (миграция 002), новая колонка таблицы
-- сама в него не попадает.
-- =============================================================================

ALTER TABLE dlp_event_records
    ADD COLUMN counterparty_trusted BOOLEAN NOT NULL DEFAULT false;

DROP VIEW dlp_dataset;

CREATE VIEW dlp_dataset AS
SELECT
    e.*,
    CASE
        WHEN NOT e.is_incoming AND md.decision = 'rejected'           THEN 'threat'
        WHEN NOT e.is_incoming AND md.decision = 'approved'           THEN 'not_threat'
        WHEN e.is_incoming     AND idc.verdict = 'threat_confirmed'   THEN 'threat'
        WHEN e.is_incoming     AND idc.verdict = 'false_positive'     THEN 'not_threat'
    END AS label,
    CASE
        WHEN NOT e.is_incoming AND md.decision_id  IS NOT NULL THEN 'moderation'
        WHEN e.is_incoming     AND idc.decision_id IS NOT NULL THEN 'isolation_lift'
    END AS label_source,
    COALESCE(md.reviewer_confidence, idc.reviewer_confidence) AS label_confidence
FROM dlp_event_records e
LEFT JOIN moderation_decisions md
       ON NOT e.is_incoming AND md.message_id = e.message_id
LEFT JOIN LATERAL (
    SELECT d.decision_id, d.verdict, d.reviewer_confidence
    FROM isolation_triggers t
    JOIN isolation_records r   ON r.isolation_id = t.isolation_id
    JOIN isolation_decisions d ON d.isolation_id = t.isolation_id
    WHERE e.is_incoming
      AND t.message_id = e.message_id
      AND r.user_id = e.subject_user_id
    LIMIT 1
) idc ON true;
