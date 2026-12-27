package model

import (
	"time"

	"github.com/google/uuid"
)

// WorkerLease is internal scheduler state, deliberately not registered with OData.
// A lease belongs to one concrete execution attempt, not a browser session.
type WorkerLease struct {
	ExecutionID uuid.UUID `gorm:"type:uuid;primaryKey"`
	SessionID   uuid.UUID `gorm:"type:uuid;not null;index"`
	HolderID    uuid.UUID `gorm:"type:uuid;not null"`
	Fence       int64     `gorm:"not null"`
	Adapter     string    `gorm:"not null"`
	Phase       string    `gorm:"not null;index:idx_lease_expiry"`
	ExpiresAt   time.Time `gorm:"not null;index:idx_lease_expiry"`
	Deadline    time.Time `gorm:"not null"`
	Result      string    `gorm:"not null;default:''"`
	OutputCount int       `gorm:"not null;default:0"`
}
