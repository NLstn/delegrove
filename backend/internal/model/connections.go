package model

import (
	"github.com/google/uuid"
	"time"
)

// These private tables are intentionally absent from OData and worker grants.
// A connection refers to a random vault path, never a reusable credential.
type Connection struct {
	ID           uuid.UUID `gorm:"type:uuid;primaryKey"`
	OwnerID      uuid.UUID `gorm:"type:uuid;not null;uniqueIndex:idx_connection_scope,priority:1"`
	TeamID       uuid.UUID `gorm:"type:uuid;not null;uniqueIndex:idx_connection_scope,priority:2"`
	Name         string    `gorm:"not null;uniqueIndex:idx_connection_scope,priority:3"`
	Revision     int64     `gorm:"not null"`
	PolicyDigest string    `gorm:"not null"`
	GenerationID *uuid.UUID
	VerifiedAt   *time.Time
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// VaultGeneration records an intent before writing an immutable secret.
// Retired/abandoned generations are never eligible for use; cleanup can be
// retried after a process crash without losing the vault path.
type VaultGeneration struct {
	StoreBinding   string    `gorm:"not null;index"`
	ID             uuid.UUID `gorm:"type:uuid;primaryKey"`
	OwnerID        uuid.UUID `gorm:"type:uuid;not null"`
	TeamID         uuid.UUID `gorm:"type:uuid;not null"`
	ConnectionName string    `gorm:"not null"`
	State          string    `gorm:"not null;index:idx_vault_cleanup,priority:1"`
	PendingUntil   time.Time `gorm:"not null;index:idx_vault_cleanup,priority:2"`
	RetiredAt      *time.Time
	PurgedAt       *time.Time
	CreatedAt      time.Time
}

// ConnectionGrant holds only a hash of a random one-use capability.
// None of its contents are used as client-provided authority.
type ConnectionGrant struct {
	Digest             string    `gorm:"primaryKey;size:64"`
	ConnectionID       uuid.UUID `gorm:"type:uuid;not null"`
	ConnectionRevision int64     `gorm:"not null"`
	GenerationID       uuid.UUID `gorm:"type:uuid;not null"`
	PolicyDigest       string    `gorm:"not null"`
	OwnerID            uuid.UUID `gorm:"type:uuid;not null"`
	TeamID             uuid.UUID `gorm:"type:uuid;not null"`
	ExecutionID        uuid.UUID `gorm:"type:uuid;not null;index"`
	SessionID          uuid.UUID `gorm:"type:uuid;not null"`
	HolderID           uuid.UUID `gorm:"type:uuid;not null"`
	Fence              int64     `gorm:"not null"`
	PodUID             string    `gorm:"not null"`
	ExecutionBinding   string    `gorm:"not null"`
	AccessRevision     uint64    `gorm:"not null"`
	Audience           string    `gorm:"not null"`
	Operation          string    `gorm:"not null"`
	ArgumentDigest     string    `gorm:"not null;default:''"`
	ExpiresAt          time.Time `gorm:"not null;index"`
	ConsumedAt         *time.Time
}
