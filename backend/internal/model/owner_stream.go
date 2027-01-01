package model

import (
	"time"

	"github.com/google/uuid"
)

// OwnerStreamLease is ephemeral capacity, not authentication or a workspace
// cleanup receipt. Only the trusted browser API may access it; do not register
// it with OData. An exact process-held holder UUID fences replacement/release.
type OwnerStreamLease struct {
	OwnerID   uuid.UUID `gorm:"type:uuid;primaryKey" json:"-"`
	HolderID  uuid.UUID `gorm:"type:uuid;not null;uniqueIndex" json:"-"`
	ExpiresAt time.Time `gorm:"not null;index" json:"-"`
}
