package model

import (
	"github.com/google/uuid"
	"time"
)

// Private capability for an activated, fenced execution. The raw capability
// is never persisted. Only the trusted controller may issue it, and each
// inference request independently authenticates the workload's certificate.
type InferenceTicket struct {
	Digest             string    `gorm:"primaryKey;size:64"`
	ConnectionID       uuid.UUID `gorm:"type:uuid;not null"`
	ConnectionRevision int64     `gorm:"not null"`
	GenerationID       uuid.UUID `gorm:"type:uuid;not null"`
	PolicyDigest       string    `gorm:"not null"`
	AccessRevision     uint64    `gorm:"not null"`
	OwnerID            uuid.UUID `gorm:"type:uuid;not null"`
	TeamID             uuid.UUID `gorm:"type:uuid;not null"`
	ExecutionID        uuid.UUID `gorm:"type:uuid;not null;index"`
	SessionID          uuid.UUID `gorm:"type:uuid;not null"`
	HolderID           uuid.UUID `gorm:"type:uuid;not null"`
	Fence              int64     `gorm:"not null"`
	PodUID             string    `gorm:"not null"`
	ExecutionBinding   string    `gorm:"not null"`
	ModelAlias         string    `gorm:"not null"`
	ExpiresAt          time.Time `gorm:"not null;index"`
}

// InferenceAttempt is a status-only receipt, not a spend report. Retain the
// validated gateway call ID for future usage reconciliation. No prompts,
// responses, tokens, provider headers, auth material, or traces.
type InferenceAttempt struct {
	ID            uuid.UUID  `gorm:"type:uuid;primaryKey"`
	OwnerID       uuid.UUID  `gorm:"type:uuid;not null;index:idx_inference_owner,priority:1"`
	TeamID        uuid.UUID  `gorm:"type:uuid;not null;index:idx_inference_owner,priority:2"`
	ExecutionID   uuid.UUID  `gorm:"type:uuid;not null;index"`
	SessionID     uuid.UUID  `gorm:"type:uuid;not null"`
	ModelAlias    string     `gorm:"not null"`
	State         string     `gorm:"not null"`
	GatewayCallID *uuid.UUID `gorm:"type:uuid;index"`
	StartedAt     time.Time
	FinishedAt    *time.Time
}
