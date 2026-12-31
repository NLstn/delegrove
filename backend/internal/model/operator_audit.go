package model

import (
	"errors"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// AuditExportEvent is a deliberately bounded, typed security record for a
// separate operator audit identity, not browser users. It contains internal
// identifiers for incident correlation, but never names, email, arbitrary
// text, prompts, credentials, provider IDs, URL, encrypted payload, or token
// digests. A recorded intent/decision is not an observed external outcome.
type AuditExportEvent struct {
	OccurredAt     time.Time  `json:"occurredAt"`
	Category       string     `json:"category"`
	EventKind      string     `json:"eventKind"`
	ActorType      string     `json:"actorType"`
	ActorID        *uuid.UUID `json:"actorId"`
	UserID         *uuid.UUID `json:"userId"`
	TeamID         *uuid.UUID `json:"teamId"`
	ExecutionID    *uuid.UUID `json:"executionId"`
	RequestID      *uuid.UUID `json:"requestId"`
	AccessSequence *int64     `json:"accessSequence"`
	PreviousState  *string    `json:"previousState"`
	NewState       *string    `json:"newState"`
	Revocation     *bool      `json:"revocation"`
	BeforeDigest   *string    `json:"policyBeforeSha256"`
	AfterDigest    *string    `json:"policyAfterSha256"`
	DraftNumber    *int64     `json:"draftNumber"`
}

func migrateOperatorAuditView(tx *gorm.DB) error {
	if err := tx.Exec(auditExportViewSQL).Error; err != nil {
		return err
	}
	return tx.Exec("REVOKE ALL ON operator_audit_events FROM PUBLIC").Error
}

// The normal API, worker and trusted non-audit services must not gain the
// consolidated private view, including through broad schema grants.
func CheckAuditViewDenied(db *gorm.DB) error {
	var allowed bool
	if db == nil || db.Dialector.Name() != "postgres" {
		return ErrManagedSchema
	}
	e := db.Raw(`SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname=current_schema() AND c.relname='operator_audit_events' AND
  (has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR
   has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER,MAINTAIN')))`).Scan(&allowed).Error
	if e != nil || allowed {
		return errors.New("normal runtime must not access the operator audit export")
	}
	return nil
}

// CheckAuditExportRole admits only a dedicated direct read-only login with
// SELECT on the view and schema marker. It rejects even a single extra
// column privilege in the selected schema, including the underlying records.
func CheckAuditExportRole(db *gorm.DB, expectedLogin string) error {
	denied := errors.New("dedicated read-only operator audit PostgreSQL role required")
	if expectedLogin == "" || checkManagedNonDDLRole(db) != nil {
		return denied
	}
	var same bool
	if e := db.Raw("SELECT current_user=?", expectedLogin).Scan(&same).Error; e != nil || !same {
		return denied
	}
	var cols []struct {
		TableName                                string
		ReadAllowed, WriteAllowed, ModifyAllowed bool
	}
	err := db.Raw(`SELECT c.relname AS table_name,
 has_column_privilege(current_user,c.oid,a.attnum,'SELECT') AS read_allowed,
 has_column_privilege(current_user,c.oid,a.attnum,'INSERT,UPDATE,REFERENCES') AS write_allowed,
 has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER,MAINTAIN') AS modify_allowed
 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 JOIN pg_catalog.pg_attribute a ON a.attrelid=c.oid
 WHERE n.nspname=current_schema() AND c.relkind IN ('r','p','v','m','f') AND a.attnum>0 AND NOT a.attisdropped`).Scan(&cols).Error
	if err != nil || len(cols) == 0 {
		return denied
	}
	seen := map[string]bool{}
	for _, c := range cols {
		want := c.TableName == "schema_revisions" || c.TableName == "operator_audit_events"
		if c.ReadAllowed != want || c.WriteAllowed || c.ModifyAllowed {
			return denied
		}
		seen[c.TableName] = true
	}
	if !seen["schema_revisions"] || !seen["operator_audit_events"] {
		return denied
	}
	var extra bool
	err = db.Raw(`SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname=current_schema() AND pg_catalog.has_function_privilege(current_user,p.oid,'EXECUTE'))
 OR EXISTS (SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=current_schema() AND c.relkind='S' AND pg_catalog.has_sequence_privilege(current_user,c.oid,'USAGE,SELECT,UPDATE'))`).Scan(&extra).Error
	if err != nil || extra {
		return denied
	}
	return nil
}

const auditExportViewSQL = `CREATE OR REPLACE VIEW operator_audit_events WITH (security_barrier = true) AS
WITH events AS (
  SELECT a.created_at AS occurred_at, 'access'::text AS category,
    CASE WHEN a.kind IN ('team_created','manual_role','idp_role','account_status','platform_role','platform_quota','team_quota','user_quota','member_quota','restore_quarantined') THEN a.kind ELSE 'other_access_change' END::text AS event_kind,
    CASE WHEN a.actor ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN 'account'
         WHEN a.actor LIKE 'operator:%' THEN 'operator'
         WHEN a.actor LIKE 'oidc:%' THEN 'identity_provider' ELSE 'system' END::text AS actor_type,
    CASE WHEN a.actor ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN a.actor::uuid END AS actor_id,
    a.user_id,a.team_id,NULL::uuid AS execution_id,NULL::uuid AS request_id,a.sequence::bigint AS access_sequence,
    CASE WHEN a.kind IN ('manual_role','idp_role','account_status','platform_role') AND a.before IN ('','member','team_admin','active','suspended','platform_admin') THEN a.before END::text AS previous_state,
    CASE WHEN a.kind IN ('manual_role','idp_role','account_status','platform_role') AND a.after IN ('','member','team_admin','active','suspended','platform_admin') THEN a.after END::text AS new_state,
    a.revocation AS revocation,
    CASE WHEN a.kind IN ('platform_quota','team_quota','user_quota','member_quota') THEN encode(sha256(convert_to(a.before,'UTF8')),'hex') END AS before_digest,
    CASE WHEN a.kind IN ('platform_quota','team_quota','user_quota','member_quota') THEN encode(sha256(convert_to(a.after,'UTF8')),'hex') END AS after_digest,
    NULL::bigint AS draft_number
  FROM access_events a
  UNION ALL
  SELECT g.event_at,'workspace_grant',g.kind,'controller',NULL::uuid,w.owner_id,w.team_id,w.execution_id,NULL::uuid,NULL::bigint,
    NULL::text,NULL::text,g.kind='grant_revoked',NULL::text,NULL::text,NULL::bigint
  FROM workspace_capability_grants c JOIN execution_workspaces w ON w.execution_id=c.execution_id
  CROSS JOIN LATERAL (VALUES (c.token_requested_at,'grant_requested'),(c.token_issued_at,'grant_issued'),
    (c.revoke_requested_at,'grant_revoke_requested'),(c.revoked_at,'grant_revoked')) AS g(event_at,kind)
  WHERE g.event_at IS NOT NULL
  UNION ALL
  SELECT to_timestamp(g.event_millis/1000.0),'permission',g.kind,'account',c.owner_id,c.owner_id,c.team_id,c.execution_id,c.id,NULL::bigint,
    NULL::text,CASE WHEN c.kind='PermissionOnce' THEN 'allow_once' ELSE 'reject' END,false,NULL::text,NULL::text,NULL::bigint
  FROM interactive_commands c JOIN interactive_permissions p ON p.session_id=c.session_id AND p.decision_id=c.id AND p.execution_id=c.execution_id AND p.owner_id=c.owner_id AND p.team_id=c.team_id AND p.fence=c.fence
  CROSS JOIN LATERAL (VALUES (c.created_millis,'decision_recorded'),(c.acknowledged_millis,'decision_acknowledged')) AS g(event_millis,kind)
  WHERE c.kind IN ('PermissionOnce','PermissionReject') AND g.event_millis>0
  UNION ALL
  SELECT to_timestamp(a.created_millis/1000.0),'publication','approval_recorded','account',a.owner_id,a.owner_id,a.team_id,a.execution_id,a.request_id,NULL::bigint,NULL::text,NULL::text,false,NULL::text,NULL::text,NULL::bigint
  FROM publication_approvals a
  UNION ALL
  SELECT to_timestamp(o.claimed_millis/1000.0),'publication','approval_claimed','publisher',NULL::uuid,o.owner_id,o.team_id,o.execution_id,o.request_id,NULL::bigint,NULL::text,NULL::text,false,NULL::text,NULL::text,NULL::bigint
  FROM publication_operations o JOIN publication_approvals a ON a.request_id=o.request_id AND a.execution_id=o.execution_id AND a.session_id=o.session_id AND a.owner_id=o.owner_id AND a.team_id=o.team_id AND a.intent_digest=o.intent_digest
  UNION ALL
  SELECT to_timestamp(i.reserved_millis/1000.0),'publication',CASE WHEN i.kind='branch' THEN 'branch_intended' ELSE 'draft_intended' END,'publisher',NULL::uuid,i.owner_id,i.team_id,i.execution_id,i.request_id,NULL::bigint,NULL::text,NULL::text,false,NULL::text,NULL::text,NULL::bigint
  FROM publication_step_intents i WHERE i.kind IN ('branch','pull')
  UNION ALL
  SELECT to_timestamp(r.observed_millis/1000.0),'publication',CASE WHEN r.kind='branch' THEN 'branch_observed' ELSE 'draft_observed' END,'publisher',NULL::uuid,r.owner_id,r.team_id,r.execution_id,r.request_id,NULL::bigint,NULL::text,NULL::text,false,NULL::text,NULL::text,CASE WHEN r.kind='pull' AND r.pull_number>0 THEN r.pull_number END
  FROM publication_step_receipts r JOIN publication_step_intents i ON i.execution_id=r.execution_id AND i.ordinal=r.ordinal AND i.request_id=r.request_id AND i.owner_id=r.owner_id AND i.team_id=r.team_id AND i.plan_digest=r.plan_digest AND i.kind=r.kind AND i.expected_sha=r.expected_sha AND i.request_digest=r.request_digest
  WHERE r.kind IN ('branch','pull') AND r.observed_millis>=i.reserved_millis
)
SELECT * FROM events WHERE occurred_at >= CURRENT_TIMESTAMP - INTERVAL '720 hours' AND occurred_at <= CURRENT_TIMESTAMP`
