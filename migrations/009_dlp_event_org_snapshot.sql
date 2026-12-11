-- =============================================================================
-- Mimir — миграция 009: снимок организации в DLP-событиях (аудит, Б22).
--
-- dlp_event_records.org_id — организация, чья DLP-политика применялась к
-- событию, в момент проверки (как moderation_holds.org_id, [РЕШЕНИЕ 7]).
-- Раньше ANOMALY-сводка находила организацию по ТЕКУЩЕМУ членству
-- субъекта, и события исключённого (миграция 008) пропадали из неё сразу,
-- а не через 7 дней, отведённые организации на разбор.
--
-- Заполнение старых записей: членство субъекта, заявленное не позже
-- события (самое позднее из таких). До миграции 008 одобренное членство
-- не заканчивалось, а DLP-события пишутся только сотрудникам (004),
-- поэтому у каждого субъекта ровно одна такая организация — заполнение
-- точное.
--
-- Представление dlp_dataset пересоздаётся с прежним определением: в нём
-- e.* раскрыт в момент создания, новая колонка сама в него не попадает.
-- =============================================================================

ALTER TABLE dlp_event_records
    ADD COLUMN org_id TEXT NULL REFERENCES organizations (org_id);

UPDATE dlp_event_records e
   SET org_id = (
       SELECT m.org_id FROM memberships m
        WHERE m.user_id = e.subject_user_id
          AND m.status IN ('approved', 'removed')
          AND m.requested_at <= e.recorded_at
        ORDER BY m.requested_at DESC
        LIMIT 1
   );

ALTER TABLE dlp_event_records ALTER COLUMN org_id SET NOT NULL;

-- ANOMALY-сводка офицера: события его организации.
CREATE INDEX dlp_events_org_level_idx ON dlp_event_records (org_id, level, recorded_at);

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
