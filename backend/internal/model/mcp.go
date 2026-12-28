package model

import (
	"github.com/google/uuid"
	"time"
)

// Private bounded tool-call reservation, one per execution. It records no
// tool arguments, issue data or credentials and survives ticket renewal.
type MCPBudget struct {
	ExecutionID uuid.UUID  `gorm:"type:uuid;primaryKey"`
	Calls       int64      `gorm:"not null"`
	ActiveID    *uuid.UUID `gorm:"type:uuid"`
	ActiveUntil *time.Time
}

// MCPInvocation is a private, bounded per-reservation audit receipt. It
// never stores tool arguments, issue keys, payloads, endpoints or credentials.
// A started receipt past ExpiresAt without final evidence is unknown; a
// successor reservation marks it interrupted rather than replay the call.
type MCPInvocation struct {
	ID          uuid.UUID `gorm:"type:uuid;primaryKey"`
	ExecutionID uuid.UUID `gorm:"type:uuid;not null;index"`
	SessionID   uuid.UUID `gorm:"type:uuid;not null"`
	OwnerID     uuid.UUID `gorm:"type:uuid;not null;index"`
	TeamID      uuid.UUID `gorm:"type:uuid;not null;index"`
	Fence       int64     `gorm:"not null"`
	Tool        string    `gorm:"not null;size:64"`
	Outcome     string    `gorm:"not null;size:32"`
	StartedAt   time.Time `gorm:"not null"`
	ExpiresAt   time.Time `gorm:"not null"`
	FinishedAt  *time.Time
}
