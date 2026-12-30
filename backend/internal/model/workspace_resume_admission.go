package model

import (
	"github.com/google/uuid"
	"gorm.io/gorm"
	"time"
)

// WorkspaceResumeAdmission carries nonsecret eligibility for the exact queued
// successor. It is not a launch grant; the worker must recheck the current
// policy and capacity, and the controller must still qualify restored source.
// Only the narrow security-definer transaction can create this immutable row.
type WorkspaceResumeAdmission struct {
	ExecutionID            uuid.UUID `gorm:"type:uuid;primaryKey" json:"-"`
	PredecessorExecutionID uuid.UUID `gorm:"type:uuid;not null;uniqueIndex" json:"-"`
	SessionID              uuid.UUID `gorm:"type:uuid;not null;index" json:"-"`
	OwnerID                uuid.UUID `gorm:"type:uuid;not null" json:"-"`
	TeamID                 uuid.UUID `gorm:"type:uuid;not null" json:"-"`
	PredecessorFence       int64     `gorm:"not null;check:resume_admission_fence,predecessor_fence > 0" json:"-"`
	Installation           string    `gorm:"size:71;not null" json:"-"`
	AccessEpoch            uint64    `gorm:"not null" json:"-"`
	CheckpointID           uuid.UUID `gorm:"type:uuid;not null" json:"-"`
	ExpiresMillis          int64     `gorm:"not null" json:"-"`
	CreatedAt              time.Time `json:"-"`
}

func (WorkspaceResumeAdmission) String() string   { return "[private workspace resume admission]" }
func (WorkspaceResumeAdmission) GoString() string { return "[private workspace resume admission]" }

func migrateResumeAdmission(tx *gorm.DB) error {
	var schema string
	if e := tx.Raw("SELECT pg_catalog.quote_ident(pg_catalog.current_schema())").Scan(&schema).Error; e != nil || schema == "" {
		return ErrManagedSchema
	}
	fn := schema + ".admit_interactive_resume_execution"
	// Reuse preparation's exact checks, locked predecessor and expiry. The
	// function is not a substitute for the control's keyed source checks.
	if e := tx.Exec(`CREATE OR REPLACE FUNCTION ` + fn + `(p_predecessor uuid,p_request uuid,p_tag text) RETURNS uuid
 LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, ` + schema + `, pg_temp
 AS $admit$
 DECLARE r interactive_resume_intents%ROWTYPE;
         xid uuid;
         at_time timestamptz;
 BEGIN
   -- Require an already prepared pending successor; this operation does
   -- not itself expose arbitrary preparation or allocate capacity.
   PERFORM 1 FROM access_policies WHERE id=1 FOR UPDATE;
   IF NOT FOUND THEN RAISE EXCEPTION 'resume admission denied' USING ERRCODE='42501'; END IF;
   SELECT * INTO r FROM interactive_resume_intents WHERE predecessor_execution_id=p_predecessor;
   IF NOT FOUND OR NOT EXISTS (SELECT 1 FROM executions WHERE id=r.successor_execution_id AND status='resume_pending') THEN
      RAISE EXCEPTION 'resume admission denied' USING ERRCODE='42501';
   END IF;
   xid := prepare_interactive_resume_execution(p_predecessor,p_request,p_tag);
   at_time := clock_timestamp();
   IF xid IS DISTINCT FROM r.successor_execution_id OR r.expires_millis <= floor(extract(epoch FROM at_time)*1000)::bigint THEN
      RAISE EXCEPTION 'resume admission denied' USING ERRCODE='42501';
   END IF;
   INSERT INTO workspace_resume_admissions (execution_id,predecessor_execution_id,session_id,owner_id,team_id,predecessor_fence,installation,access_epoch,checkpoint_id,expires_millis,created_at)
   VALUES (xid,r.predecessor_execution_id,r.session_id,r.owner_id,r.team_id,r.predecessor_fence,r.installation,r.access_epoch,r.checkpoint_id,r.expires_millis,at_time);
   UPDATE executions SET status='queued',created_at=at_time,updated_at=at_time WHERE id=xid AND status='resume_pending' AND started_at IS NULL AND finished_at IS NULL;
   IF NOT FOUND THEN RAISE EXCEPTION 'resume admission denied' USING ERRCODE='42501'; END IF;
   UPDATE sessions SET status='queued',queue_reason='',updated_at=at_time WHERE id=r.session_id AND status='suspended';
   IF NOT FOUND THEN RAISE EXCEPTION 'resume admission denied' USING ERRCODE='42501'; END IF;
   RETURN xid;
 END;
 $admit$`).Error; e != nil {
		return e
	}
	return tx.Exec("REVOKE ALL ON FUNCTION " + fn + "(uuid,uuid,text) FROM PUBLIC").Error
}
