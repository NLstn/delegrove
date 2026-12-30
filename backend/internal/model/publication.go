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
	for _, table := range []string{"publication_approvals", "publication_operations"} {
		var allowed bool
		if e := db.Raw(`SELECT has_any_column_privilege(current_user, ?, 'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user, ?, 'DELETE,TRUNCATE,TRIGGER')`, table, table).Scan(&allowed).Error; e != nil || allowed {
			return errors.New("existing runtime must not access private publication authority")
		}
	}
	return nil
}
