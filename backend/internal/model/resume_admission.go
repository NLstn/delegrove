package model

import "gorm.io/gorm"

// migrateResumePreparation installs a deliberately narrow security-definer
// operation. The private control role must not acquire general INSERT on
// executions. This function can only insert an exact, non-claimable pending
// successor from an existing qualified intent and positively reclaimed
// predecessor. It never queues the session, grants authority or charges
// capacity. Before invoking it the trusted control must authenticate the
// intent tag and requalify actual source/model/native/workspace evidence.
// A later admission operation still needs fresh authorization and capacity.
func migrateResumePreparation(tx *gorm.DB) error {
	var schema string
	if e := tx.Raw("SELECT pg_catalog.quote_ident(pg_catalog.current_schema())").Scan(&schema).Error; e != nil || schema == "" {
		return ErrManagedSchema
	}
	// The schema comes only from PostgreSQL quote_ident, never caller input.
	// Pin search_path to this trusted schema, pg_catalog first and pg_temp
	// last, preventing untrusted temporary objects from shadowing tables.
	fn := schema + ".prepare_interactive_resume_execution"
	if e := tx.Exec(`CREATE OR REPLACE FUNCTION ` + fn + `(p_predecessor uuid,p_request uuid,p_tag text) RETURNS uuid
 LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, ` + schema + `, pg_temp
 AS $resume$
 DECLARE r interactive_resume_intents%ROWTYPE;
         at_time timestamptz;
         at_ms bigint;
 BEGIN
   PERFORM 1 FROM access_policies WHERE id=1 FOR UPDATE;
   IF NOT FOUND THEN RAISE EXCEPTION 'resume preparation denied' USING ERRCODE='42501'; END IF;
   at_time := clock_timestamp();
   at_ms := floor(extract(epoch FROM at_time)*1000)::bigint;
   SELECT * INTO r FROM interactive_resume_intents WHERE predecessor_execution_id=p_predecessor;
   IF NOT FOUND OR r.request_id IS DISTINCT FROM p_request OR r.intent_tag IS DISTINCT FROM p_tag
      OR length(p_tag)<>64 OR r.segment_ordinal<>1 OR r.created_millis>at_ms OR r.expires_millis<=at_ms
      OR r.successor_execution_id=r.predecessor_execution_id THEN
     RAISE EXCEPTION 'resume preparation denied' USING ERRCODE='42501';
   END IF;
   PERFORM 1 FROM sessions WHERE id=r.session_id AND owner_id=r.owner_id AND team_id=r.team_id
      AND status='suspended' AND runner_mode='shared' AND execution_adapter='kubernetes-workspace' AND execution_binding=r.installation FOR UPDATE;
   IF NOT FOUND THEN RAISE EXCEPTION 'resume preparation denied' USING ERRCODE='42501'; END IF;
   IF NOT EXISTS (SELECT 1 FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.user_id=r.owner_id AND m.team_id=r.team_id
       AND NOT u.suspended AND (m.manual_role IN ('member','team_admin') OR (m.managed_role IN ('member','team_admin') AND m.managed_until>at_time)))
      OR NOT EXISTS (SELECT 1 FROM access_epochs WHERE key='global')
      OR (SELECT max(revision) FROM access_epochs WHERE key IN ('global','user:'||r.owner_id::text,'scope:'||r.owner_id::text||':'||r.team_id::text)) IS DISTINCT FROM r.access_epoch THEN
     RAISE EXCEPTION 'resume preparation denied' USING ERRCODE='42501';
   END IF;
   PERFORM 1 FROM executions WHERE id=r.predecessor_execution_id AND session_id=r.session_id AND owner_id=r.owner_id AND team_id=r.team_id
      AND status='suspended' AND started_at IS NOT NULL AND finished_at IS NOT NULL FOR UPDATE;
   IF NOT FOUND THEN RAISE EXCEPTION 'resume preparation denied' USING ERRCODE='42501'; END IF;
   PERFORM 1 FROM worker_leases WHERE execution_id=r.predecessor_execution_id AND session_id=r.session_id AND owner_id=r.owner_id AND team_id=r.team_id
      AND fence=r.predecessor_fence AND binding=r.installation AND phase='terminal' AND result='suspended' FOR UPDATE;
   IF NOT FOUND OR EXISTS (SELECT 1 FROM worker_leases WHERE session_id=r.session_id AND phase<>'terminal')
      OR EXISTS (SELECT 1 FROM worker_leases WHERE execution_id=r.successor_execution_id) THEN
     RAISE EXCEPTION 'resume preparation denied' USING ERRCODE='42501';
   END IF;
   IF NOT EXISTS (SELECT 1 FROM interactive_segment_cursors c WHERE c.execution_id=r.predecessor_execution_id AND c.session_id=r.session_id
       AND c.owner_id=r.owner_id AND c.team_id=r.team_id AND c.fence=r.predecessor_fence AND c.ordinal=r.segment_ordinal
       AND c.last_sequence=r.event_sequence AND c.last_command_sequence=r.command_sequence)
      OR EXISTS (SELECT 1 FROM interactive_segment_cursors c WHERE c.session_id=r.session_id AND c.execution_id<>r.predecessor_execution_id)
      OR NOT EXISTS (SELECT 1 FROM interactive_workspace_checkpoint_proofs p JOIN execution_workspaces w ON w.execution_id=p.execution_id
       JOIN interactive_native_checkpoints n ON n.execution_id=p.execution_id
       WHERE p.execution_id=r.predecessor_execution_id AND p.session_id=r.session_id AND p.owner_id=r.owner_id AND p.team_id=r.team_id
       AND p.fence=r.predecessor_fence AND p.grant_generation=r.grant_generation AND p.checkpoint_id=r.checkpoint_id
       AND p.receipt_tag=r.receipt_tag AND p.reservation_tag=r.reservation_tag AND p.native_content_tag=r.native_content_tag
       AND p.expires_millis>=r.expires_millis AND n.session_id=r.session_id AND n.owner_id=r.owner_id AND n.team_id=r.team_id
       AND n.fence=r.predecessor_fence AND n.grant_generation=r.grant_generation AND n.checkpoint_id=r.checkpoint_id AND n.content_tag=r.native_content_tag
       AND n.expires_millis>=r.expires_millis AND w.session_id=r.session_id AND w.owner_id=r.owner_id AND w.team_id=r.team_id
       AND w.launch_fence=r.predecessor_fence AND w.binding=r.installation AND w.suspend_receipt_tag=r.receipt_tag
       AND w.suspend_verified_at IS NOT NULL AND w.reclaimed_at IS NOT NULL AND w.finalized_at IS NOT NULL AND w.aborted_at IS NULL)
      OR NOT EXISTS (SELECT 1 FROM interactive_runtime_grants g JOIN connections c ON c.id=g.model_connection_id JOIN vault_generations v ON v.id=g.model_generation_id
       WHERE g.execution_id=r.predecessor_execution_id AND g.session_id=r.session_id AND g.owner_id=r.owner_id AND g.team_id=r.team_id
       AND g.fence=r.predecessor_fence AND g.generation=r.grant_generation AND g.installation=r.installation AND g.access_epoch=r.access_epoch
       AND c.owner_id=r.owner_id AND c.team_id=r.team_id AND c.generation_id::text=g.model_generation_id::text AND c.revision=g.model_connection_revision
       AND c.policy_digest=g.model_policy_digest AND v.owner_id=r.owner_id AND v.team_id=r.team_id AND v.state='active' AND v.retired_at IS NULL)
      OR EXISTS (SELECT 1 FROM executions WHERE session_id=r.session_id AND id NOT IN (r.predecessor_execution_id,r.successor_execution_id)) THEN
     RAISE EXCEPTION 'resume preparation denied' USING ERRCODE='42501';
   END IF;
   IF EXISTS (SELECT 1 FROM executions WHERE id=r.successor_execution_id) THEN
     IF NOT EXISTS (SELECT 1 FROM executions WHERE id=r.successor_execution_id AND session_id=r.session_id AND owner_id=r.owner_id AND team_id=r.team_id
       AND status='resume_pending' AND started_at IS NULL AND finished_at IS NULL) THEN
       RAISE EXCEPTION 'resume preparation denied' USING ERRCODE='42501';
     END IF;
     RETURN r.successor_execution_id;
   END IF;
   INSERT INTO executions (id,session_id,owner_id,team_id,status,created_at,updated_at)
   VALUES (r.successor_execution_id,r.session_id,r.owner_id,r.team_id,'resume_pending',at_time,at_time);
   RETURN r.successor_execution_id;
 END;
 $resume$`).Error; e != nil {
		return e
	}
	return tx.Exec("REVOKE ALL ON FUNCTION " + fn + "(uuid,uuid,text) FROM PUBLIC").Error
}
