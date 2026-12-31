package model

import (
	"time"

	"github.com/google/uuid"
)

// DesktopPairingAttempt is private, ephemeral API-owned state. A socket
// proof is generated and retained by the trusted API process, not sent to
// the desktop or browser. The stored digest cannot be used as that proof.
// No provider credential or projected conversation content is stored here.
// Do not register this model in OData or grant it to workers/control.
type DesktopPairingAttempt struct {
	ID            uuid.UUID `gorm:"type:uuid;primaryKey" json:"-"`
	SessionID     uuid.UUID `gorm:"type:uuid;not null" json:"-"`
	AfterSequence int64     `gorm:"not null;check:desktop_pairing_cursor,after_sequence >= 0 AND after_sequence <= 9007199254740991" json:"-"`
	SocketDigest  string    `gorm:"not null;size:64;uniqueIndex" json:"-"`
	CodeDigest    string    `gorm:"not null;size:64" json:"-"`
	Attempts      int       `gorm:"not null;default:0;check:desktop_pairing_attempts_limit,attempts >= 0 AND attempts <= 5" json:"-"`
	ExpiresAt     time.Time `gorm:"not null;index" json:"-"`

	OwnerID        *uuid.UUID `gorm:"type:uuid" json:"-"`
	TeamID         *uuid.UUID `gorm:"type:uuid" json:"-"`
	ExecutionID    *uuid.UUID `gorm:"type:uuid" json:"-"`
	LoginID        *uuid.UUID `gorm:"type:uuid" json:"-"`
	AccessRevision *uint64    `json:"-"`
	LoginVersion   *uint64    `json:"-"`
	Binding        *string    `json:"-"`
	Fence          *int64     `json:"-"`
	ApprovedAt     *time.Time `gorm:"check:desktop_pairing_state,(approved_at IS NULL AND owner_id IS NULL AND team_id IS NULL AND execution_id IS NULL AND login_id IS NULL AND login_version IS NULL AND access_revision IS NULL AND binding IS NULL AND fence IS NULL AND claimed_at IS NULL) OR (approved_at IS NOT NULL AND owner_id IS NOT NULL AND team_id IS NOT NULL AND execution_id IS NOT NULL AND login_id IS NOT NULL AND login_version IS NOT NULL AND access_revision IS NOT NULL AND binding IS NOT NULL AND fence IS NOT NULL AND fence > 0)" json:"-"`
	ClaimedAt      *time.Time `json:"-"`
}
