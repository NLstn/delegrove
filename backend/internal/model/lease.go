package model

import (
	"time"

	"github.com/google/uuid"
)

// WorkerLease is internal scheduler state, deliberately not registered with OData.
// A lease belongs to one concrete execution attempt, not a browser session.
type WorkerLease struct {
	ExecutionID   uuid.UUID `gorm:"type:uuid;primaryKey"`
	SessionID     uuid.UUID `gorm:"type:uuid;not null;index"`
	HolderID      uuid.UUID `gorm:"type:uuid;not null"`
	Fence         int64     `gorm:"not null"`
	Adapter       string    `gorm:"not null"`
	Binding       string    `gorm:"not null;default:''"`
	Phase         string    `gorm:"not null;index:idx_lease_expiry;index:idx_lease_owner_phase,priority:2;index:idx_lease_team_phase,priority:2"`
	ExpiresAt     time.Time `gorm:"not null;index:idx_lease_expiry"`
	Deadline      time.Time `gorm:"not null"`
	WorkStartedAt *time.Time
	// Optional bounded monotonic measurement from the verified preclaim guard.
	PreclaimCheckMicros *int64
	EndReason           string     `gorm:"not null;default:''"`
	Result              string     `gorm:"not null;default:''"`
	OutputCount         int        `gorm:"not null;default:0"`
	OwnerID             *uuid.UUID `gorm:"type:uuid;index;index:idx_lease_owner_phase,priority:1"`
	TeamID              *uuid.UUID `gorm:"type:uuid;index;index:idx_lease_team_phase,priority:1"`
	ReservedSize        string     `gorm:"not null;default:''"`
	ReservedCPUMilli    int64      `gorm:"column:reserved_cpu_milli;not null;default:0"`
	ReservedMemoryMiB   int64      `gorm:"column:reserved_memory_mib;not null;default:0"`
}

// SchedulingCursor remembers fair turns across teams and then their members.
// A nil UUID value for OwnerID denotes the aggregate team turn.
type SchedulingCursor struct {
	TeamID        uuid.UUID `gorm:"type:uuid;primaryKey"`
	OwnerID       uuid.UUID `gorm:"type:uuid;primaryKey"`
	LastClaimedAt time.Time `gorm:"not null"`
}

// ExternalWorkload is private durable evidence for a single Kubernetes probe
// attempt. The installation binding, original launch fence and identity survive worker takeover.
// It deliberately contains no task prompt, provider credential or output.
type ExternalWorkload struct {
	ExecutionID           uuid.UUID `gorm:"type:uuid;primaryKey"`
	SessionID             uuid.UUID `gorm:"type:uuid;not null;index"`
	Binding               string    `gorm:"not null;default:''"`
	LaunchFence           int64     `gorm:"not null"`
	Namespace             string    `gorm:"not null"`
	NamespaceUID          string    `gorm:"not null;uniqueIndex:idx_external_name,priority:1;uniqueIndex:idx_external_uid,priority:1,where:pod_uid <> ''"`
	Name                  string    `gorm:"not null;uniqueIndex:idx_external_name,priority:2"`
	PlanDigest            string    `gorm:"not null"`
	RunSeconds            int64     `gorm:"not null"`
	PodUID                string    `gorm:"not null;default:'';uniqueIndex:idx_external_uid,priority:2,where:pod_uid <> ''"`
	PlannedAt             time.Time `gorm:"not null"`
	CreateRequestedAt     *time.Time
	BoundAt               *time.Time
	ActivationRequestedAt *time.Time
	ActivatedAt           *time.Time
	TerminalObservedAt    *time.Time
	TerminalDigest        string `gorm:"not null;default:''"`
	ContainerID           string `gorm:"not null;default:''"`
	ContainerStartedAt    *time.Time
	ContainerFinishedAt   *time.Time
	ContainerPhase        string `gorm:"not null;default:''"`
	ContainerReason       string `gorm:"not null;default:''"`
	ContainerNode         string `gorm:"not null;default:''"`
	MeasuredCPUUsec       *int64
	PeakMemoryBytes       *int64
	UsageObservedAt       *time.Time
	ContainerExitCode     int32 `gorm:"not null;default:0"`
	CleanupConfirmedAt    *time.Time
}
