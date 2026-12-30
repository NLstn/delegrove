package model

import (
	"errors"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// PublicationApproval is an immutable private owner-approval record. Its
// bounded canonical intent contains only identifiers/digests, never a token,
// patch, prompt or raw provider response. It is not registered with OData.
// A future dedicated service must authenticate, authorize, insert and consume
// these records; no existing API, control or worker role can access them.
type PublicationApproval struct {
	RequestID     uuid.UUID `gorm:"type:uuid;primaryKey"`
	ExecutionID   uuid.UUID `gorm:"type:uuid;not null;index:idx_publication_execution_expiry,priority:1"`
	SessionID     uuid.UUID `gorm:"type:uuid;not null"`
	OwnerID       uuid.UUID `gorm:"type:uuid;not null;index:idx_publication_owner_scope,priority:1"`
	TeamID        uuid.UUID `gorm:"type:uuid;not null;index:idx_publication_owner_scope,priority:2"`
	IntentDigest  string    `gorm:"not null;size:64;check:publication_approval_digest_length,length(intent_digest)=64"`
	IntentJSON    []byte    `gorm:"not null;check:publication_approval_intent_bounds,length(intent_json)>0 AND length(intent_json)<=4096"`
	CreatedMillis int64     `gorm:"not null;check:publication_approval_created_positive,created_millis>0"`
	ExpiresMillis int64     `gorm:"not null;index:idx_publication_execution_expiry,priority:2;check:publication_approval_time_bounds,expires_millis>created_millis AND expires_millis-created_millis<=300000"`
}

// PublicationOperation is the immutable one-use claim on a result. The
// execution primary key and unique approval ID prevent concurrent attempts
// from creating multiple branches/PRs. Its existence does NOT prove a remote
// write occurred or succeeded. Reconciliation receipts will be separate.
// Never delete a claim simply because a provider response was lost.
type PublicationOperation struct {
	ExecutionID   uuid.UUID `gorm:"type:uuid;primaryKey"`
	RequestID     uuid.UUID `gorm:"type:uuid;not null;uniqueIndex"`
	SessionID     uuid.UUID `gorm:"type:uuid;not null"`
	OwnerID       uuid.UUID `gorm:"type:uuid;not null;index:idx_publication_operation_scope,priority:1"`
	TeamID        uuid.UUID `gorm:"type:uuid;not null;index:idx_publication_operation_scope,priority:2"`
	IntentDigest  string    `gorm:"not null;size:64;check:publication_operation_digest_length,length(intent_digest)=64"`
	ClaimedMillis int64     `gorm:"not null;check:publication_operation_claimed_positive,claimed_millis>0"`
}

// CheckPublicationTablesDenied is used by existing managed runtime roles.
// Effective column privileges are checked as well as table privileges. A
// future dedicated publisher must have a distinct narrowly checked role.
func CheckPublicationTablesDenied(db *gorm.DB) error {
	if db == nil || db.Dialector.Name() != "postgres" {
		return ErrManagedSchema
	}
	for _, table := range []string{"publication_approvals", "publication_operations", "publication_plan_pins", "publication_step_intents", "publication_step_receipts"} {
		var allowed bool
		if e := db.Raw(`SELECT has_any_column_privilege(current_user, ?, 'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user, ?, 'DELETE,TRUNCATE,TRIGGER')`, table, table).Scan(&allowed).Error; e != nil || allowed {
			return errors.New("existing runtime must not access private publication authority")
		}
	}
	return nil
}

// PublicationPlanPin immutably binds a claim to the exact content-addressed
// object/branch/PR plan and verified publishing actor before the first
// repository-side mutation. It authorizes no provider request by itself.
type PublicationPlanPin struct {
	ExecutionID   uuid.UUID `gorm:"type:uuid;primaryKey"`
	RequestID     uuid.UUID `gorm:"type:uuid;not null;uniqueIndex"`
	SessionID     uuid.UUID `gorm:"type:uuid;not null"`
	OwnerID       uuid.UUID `gorm:"type:uuid;not null;index:idx_publication_plan_scope,priority:1"`
	TeamID        uuid.UUID `gorm:"type:uuid;not null;index:idx_publication_plan_scope,priority:2"`
	IntentDigest  string    `gorm:"not null;size:64;check:publication_plan_intent_length,length(intent_digest)=64"`
	PlanDigest    string    `gorm:"not null;size:64;check:publication_plan_digest_length,length(plan_digest)=64"`
	CommitSHA     string    `gorm:"not null;size:40;check:publication_plan_commit_length,length(commit_sha)=40"`
	AppID         int64     `gorm:"not null;check:publication_plan_app_positive,app_id>0"`
	BotUserID     int64     `gorm:"not null;check:publication_plan_bot_positive,bot_user_id>0"`
	AppSlug       string    `gorm:"not null;size:63"`
	StepCount     int       `gorm:"not null;check:publication_plan_step_bounds,step_count>=3 AND step_count<=1539"`
	CreatedMillis int64     `gorm:"not null;check:publication_plan_created_positive,created_millis>0"`
}

// PublicationStepIntent is committed before the exact external POST. A
// surviving intent without a receipt means its outcome may be unknown.
// A retry may reconcile it by exact provider GET but never blindly repeat
// the mutation. No body, installation token, prompt or provider URL is stored.
type PublicationStepIntent struct {
	ExecutionID    uuid.UUID `gorm:"type:uuid;primaryKey"`
	Ordinal        int       `gorm:"primaryKey;autoIncrement:false;check:publication_step_intent_ordinal,ordinal>=1 AND ordinal<=1539"`
	RequestID      uuid.UUID `gorm:"type:uuid;not null"`
	OwnerID        uuid.UUID `gorm:"type:uuid;not null"`
	TeamID         uuid.UUID `gorm:"type:uuid;not null"`
	PlanDigest     string    `gorm:"not null;size:64;check:publication_step_intent_plan_length,length(plan_digest)=64"`
	Kind           string    `gorm:"not null;size:8;check:publication_step_intent_kind,kind IN ('blob','tree','commit','branch','pull')"`
	ExpectedSHA    string    `gorm:"not null;size:40;check:publication_step_intent_sha_length,length(expected_sha)=40"`
	RequestDigest  string    `gorm:"not null;size:64;check:publication_step_intent_request_length,length(request_digest)=64"`
	ReservedMillis int64     `gorm:"not null;check:publication_step_intent_reserved_positive,reserved_millis>0"`
}

// PublicationStepReceipt is an independent immutable positive witness of
// the exact expected provider object/ref/draft PR. A PR number is retained
// only for the final pull step, never a caller/provider-supplied URL.
type PublicationStepReceipt struct {
	ExecutionID    uuid.UUID `gorm:"type:uuid;primaryKey"`
	Ordinal        int       `gorm:"primaryKey;autoIncrement:false;check:publication_step_receipt_ordinal,ordinal>=1 AND ordinal<=1539"`
	RequestID      uuid.UUID `gorm:"type:uuid;not null"`
	OwnerID        uuid.UUID `gorm:"type:uuid;not null"`
	TeamID         uuid.UUID `gorm:"type:uuid;not null"`
	PlanDigest     string    `gorm:"not null;size:64;check:publication_step_receipt_plan_length,length(plan_digest)=64"`
	Kind           string    `gorm:"not null;size:8;check:publication_step_receipt_kind,kind IN ('blob','tree','commit','branch','pull')"`
	ExpectedSHA    string    `gorm:"not null;size:40;check:publication_step_receipt_sha_length,length(expected_sha)=40"`
	RequestDigest  string    `gorm:"not null;size:64;check:publication_step_receipt_request_length,length(request_digest)=64"`
	ObservedMillis int64     `gorm:"not null;check:publication_step_receipt_observed_positive,observed_millis>0"`
	PullNumber     int64     `gorm:"not null;check:publication_step_receipt_pull_number,(kind='pull' AND pull_number>0) OR (kind<>'pull' AND pull_number=0)"`
}
