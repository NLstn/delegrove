package model

import (
	"time"

	"github.com/google/uuid"
)

// WorkerLease is internal scheduler state, deliberately not registered with OData.
// A lease belongs to one concrete execution attempt, not a browser session.
type WorkerLease struct {
	ExecutionID       uuid.UUID  `gorm:"type:uuid;primaryKey"`
	SessionID         uuid.UUID  `gorm:"type:uuid;not null;index"`
	HolderID          uuid.UUID  `gorm:"type:uuid;not null"`
	Fence             int64      `gorm:"not null"`
	Adapter           string     `gorm:"not null"`
	Phase             string     `gorm:"not null;index:idx_lease_expiry;index:idx_lease_owner_phase,priority:2;index:idx_lease_team_phase,priority:2"`
	ExpiresAt         time.Time  `gorm:"not null;index:idx_lease_expiry"`
	Deadline          time.Time  `gorm:"not null"`
	Result            string     `gorm:"not null;default:''"`
	OutputCount       int        `gorm:"not null;default:0"`
	OwnerID           *uuid.UUID `gorm:"type:uuid;index;index:idx_lease_owner_phase,priority:1"`
	TeamID            *uuid.UUID `gorm:"type:uuid;index;index:idx_lease_team_phase,priority:1"`
	ReservedSize      string     `gorm:"not null;default:''"`
	ReservedCPUMilli  int64      `gorm:"column:reserved_cpu_milli;not null;default:0"`
	ReservedMemoryMiB int64      `gorm:"column:reserved_memory_mib;not null;default:0"`
}

// SchedulingCursor remembers fair turns across teams and then their members.
// A nil UUID value for OwnerID denotes the aggregate team turn.
type SchedulingCursor struct {
	TeamID        uuid.UUID `gorm:"type:uuid;primaryKey"`
	OwnerID       uuid.UUID `gorm:"type:uuid;primaryKey"`
	LastClaimedAt time.Time `gorm:"not null"`
}
