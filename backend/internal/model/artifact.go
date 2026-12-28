package model

import "github.com/google/uuid"

// ExecutionArtifact contains an authenticated encrypted result for one
// completed execution. Only the trusted result service may read or write it.
// No OData entity or worker database grant exposes this table.
type ExecutionArtifact struct {
	ExecutionID   uuid.UUID `gorm:"type:uuid;primaryKey"`
	SessionID     uuid.UUID `gorm:"type:uuid;not null"`
	OwnerID       uuid.UUID `gorm:"type:uuid;not null;index:idx_artifact_scope_expiry,priority:1"`
	TeamID        uuid.UUID `gorm:"type:uuid;not null;index:idx_artifact_scope_expiry,priority:2"`
	KeyID         string    `gorm:"not null;size:64"`
	CreatedMillis int64     `gorm:"not null"`
	ExpiresMillis int64     `gorm:"not null;index;index:idx_artifact_scope_expiry,priority:3"`
	Ciphertext    []byte    `gorm:"not null"`
}
