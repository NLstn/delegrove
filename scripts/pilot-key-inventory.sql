-- Count-only inventory for one configured key ID, never actual key material.
-- All explicit key_id references count, even expired receipts. The inventory
-- is not proof that a key can be destroyed: other systems, backups, implicit
-- tag dependencies and live processes are outside this query. No mutation.
WITH gate AS MATERIALIZED (
    SELECT COALESCE(
        current_database() = current_setting('delegrove.retention_database', true)
        AND current_schema() = current_setting('delegrove.retention_schema', true)
        AND EXISTS (SELECT 1 FROM schema_revisions WHERE id = 1 AND revision = 34)
        AND current_setting('delegrove.retention_key_id', true) COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$'
        AND (SELECT array_agg(c.relname::text ORDER BY c.relname::text COLLATE "C")
             FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
             JOIN pg_catalog.pg_attribute a ON a.attrelid=c.oid
             WHERE n.nspname=current_schema() AND c.relkind IN ('r','p')
               AND a.attname='key_id' AND a.attnum>0 AND NOT a.attisdropped)
            = ARRAY[
          'execution_artifacts',
          'interactive_commands',
          'interactive_events',
          'interactive_native_checkpoints',
          'interactive_native_sessions',
          'interactive_permissions',
          'interactive_resume_activation_proofs',
          'interactive_resume_deliveries',
          'interactive_resume_delivery_sents',
          'interactive_resume_import_proofs',
          'interactive_resume_intents',
          'interactive_runtime_grants',
          'interactive_suspend_intents',
          'interactive_suspend_stop_proofs',
          'interactive_workspace_checkpoint_proofs',
          'interactive_workspace_checkpoints'
        ]::text[], false) AS correct_target,
        current_setting('delegrove.retention_key_id', true) AS key_id,
        floor(extract(epoch FROM CURRENT_TIMESTAMP)*1000)::bigint AS now_millis
), counts AS (
    SELECT 'execution_artifacts'::text AS data_class, COUNT(*) AS remaining_references,
           COUNT(*) FILTER (WHERE r.expires_millis <= g.now_millis) AS past_payload_retention
    FROM execution_artifacts r CROSS JOIN gate g
    WHERE g.correct_target AND r.key_id = g.key_id
    UNION ALL
    SELECT 'interactive_events'::text AS data_class, COUNT(*) AS remaining_references,
           COUNT(*) FILTER (WHERE r.expires_millis <= g.now_millis) AS past_payload_retention
    FROM interactive_events r CROSS JOIN gate g
    WHERE g.correct_target AND r.key_id = g.key_id
    UNION ALL
    SELECT 'interactive_commands'::text AS data_class, COUNT(*) AS remaining_references,
           COUNT(*) FILTER (WHERE r.retain_until_millis <= g.now_millis) AS past_payload_retention
    FROM interactive_commands r CROSS JOIN gate g
    WHERE g.correct_target AND r.key_id = g.key_id
    UNION ALL
    SELECT 'interactive_permissions'::text AS data_class, COUNT(*) AS remaining_references,
           COUNT(*) FILTER (WHERE r.retain_until_millis <= g.now_millis) AS past_payload_retention
    FROM interactive_permissions r CROSS JOIN gate g
    WHERE g.correct_target AND r.key_id = g.key_id
    UNION ALL
    SELECT 'interactive_native_sessions'::text AS data_class, COUNT(*) AS remaining_references,
           COUNT(*) FILTER (WHERE r.retain_until_millis <= g.now_millis) AS past_payload_retention
    FROM interactive_native_sessions r CROSS JOIN gate g
    WHERE g.correct_target AND r.key_id = g.key_id
    UNION ALL
    SELECT 'interactive_native_checkpoints'::text AS data_class, COUNT(*) AS remaining_references,
           COUNT(*) FILTER (WHERE r.expires_millis <= g.now_millis) AS past_payload_retention
    FROM interactive_native_checkpoints r CROSS JOIN gate g
    WHERE g.correct_target AND r.key_id = g.key_id
    UNION ALL
    SELECT 'interactive_workspace_checkpoints'::text AS data_class, COUNT(*) AS remaining_references,
           COUNT(*) FILTER (WHERE r.expires_millis <= g.now_millis) AS past_payload_retention
    FROM interactive_workspace_checkpoints r CROSS JOIN gate g
    WHERE g.correct_target AND r.key_id = g.key_id
    UNION ALL
    SELECT 'interactive_runtime_grants'::text AS data_class, COUNT(*) AS remaining_references,
           NULL::bigint AS past_payload_retention
    FROM interactive_runtime_grants r CROSS JOIN gate g
    WHERE g.correct_target AND r.key_id = g.key_id
    UNION ALL
    SELECT 'interactive_suspend_intents'::text AS data_class, COUNT(*) AS remaining_references,
           NULL::bigint AS past_payload_retention
    FROM interactive_suspend_intents r CROSS JOIN gate g
    WHERE g.correct_target AND r.key_id = g.key_id
    UNION ALL
    SELECT 'interactive_suspend_stop_proofs'::text AS data_class, COUNT(*) AS remaining_references,
           NULL::bigint AS past_payload_retention
    FROM interactive_suspend_stop_proofs r CROSS JOIN gate g
    WHERE g.correct_target AND r.key_id = g.key_id
    UNION ALL
    SELECT 'interactive_workspace_checkpoint_proofs'::text AS data_class, COUNT(*) AS remaining_references,
           NULL::bigint AS past_payload_retention
    FROM interactive_workspace_checkpoint_proofs r CROSS JOIN gate g
    WHERE g.correct_target AND r.key_id = g.key_id
    UNION ALL
    SELECT 'interactive_resume_intents'::text AS data_class, COUNT(*) AS remaining_references,
           NULL::bigint AS past_payload_retention
    FROM interactive_resume_intents r CROSS JOIN gate g
    WHERE g.correct_target AND r.key_id = g.key_id
    UNION ALL
    SELECT 'interactive_resume_deliveries'::text AS data_class, COUNT(*) AS remaining_references,
           NULL::bigint AS past_payload_retention
    FROM interactive_resume_deliveries r CROSS JOIN gate g
    WHERE g.correct_target AND r.key_id = g.key_id
    UNION ALL
    SELECT 'interactive_resume_delivery_sents'::text AS data_class, COUNT(*) AS remaining_references,
           NULL::bigint AS past_payload_retention
    FROM interactive_resume_delivery_sents r CROSS JOIN gate g
    WHERE g.correct_target AND r.key_id = g.key_id
    UNION ALL
    SELECT 'interactive_resume_import_proofs'::text AS data_class, COUNT(*) AS remaining_references,
           NULL::bigint AS past_payload_retention
    FROM interactive_resume_import_proofs r CROSS JOIN gate g
    WHERE g.correct_target AND r.key_id = g.key_id
    UNION ALL
    SELECT 'interactive_resume_activation_proofs'::text AS data_class, COUNT(*) AS remaining_references,
           NULL::bigint AS past_payload_retention
    FROM interactive_resume_activation_proofs r CROSS JOIN gate g
    WHERE g.correct_target AND r.key_id = g.key_id
)
SELECT g.correct_target, c.data_class,
       CASE WHEN g.correct_target THEN c.remaining_references END AS remaining_references,
       CASE WHEN g.correct_target THEN c.past_payload_retention END AS past_payload_retention
FROM gate g LEFT JOIN counts c ON g.correct_target
ORDER BY c.data_class;
