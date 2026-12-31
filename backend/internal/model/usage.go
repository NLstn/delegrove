package model

import (
	"errors"
	"math"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// ExecutionUsage is an append-only, private compute receipt. It is not a
// billing charge, OData entity, or model-spend report. No prompt, output,
// provider information, credentials or profile content is stored.
type ExecutionUsage struct {
	ExecutionID         uuid.UUID `gorm:"type:uuid;primaryKey"`
	SessionID           uuid.UUID `gorm:"type:uuid;not null;index"`
	OwnerID             uuid.UUID `gorm:"type:uuid;not null;index:idx_usage_owner_team_end,priority:1"`
	TeamID              uuid.UUID `gorm:"type:uuid;not null;index:idx_usage_owner_team_end,priority:2;index:idx_usage_team_end,priority:1"`
	Adapter             string    `gorm:"not null"`
	SizeName            string
	SizeRevision        string
	WeightMilli         int64
	LegacySize          bool
	ReservedAt          *time.Time
	WorkStartedAt       *time.Time
	ReleasedAt          time.Time `gorm:"not null;index:idx_usage_owner_team_end,priority:3;index:idx_usage_team_end,priority:2"`
	QueueWaitMicros     *int64
	PreclaimCheckMicros *int64
	AllocatedMicros     *int64
	// Weighted nanoseconds = allocated microseconds * factor in thousandths.
	// Integer storage is exact, with no rounding at the attempt boundary.
	WeightedNanoseconds   *int64
	MeasuredCPUUsec       *int64
	PeakMemoryBytes       *int64
	Outcome               string `gorm:"not null"`
	EndReason             string `gorm:"not null"`
	FailedStart           bool
	InfrastructureFailure bool
}

func (ExecutionUsage) TableName() string { return "execution_usage" }

const (
	UsageCompleted                = "completed"
	UsageSuspended                = "suspended"
	UsageCancelled                = "cancelled"
	UsageCancelledBeforeClaim     = "cancelled_before_claim"
	UsageAccessRevoked            = "access_revoked"
	UsageAccessRevokedBeforeClaim = "access_revoked_before_claim"
	UsageDeadline                 = "deadline_exceeded"
	UsageWorkerLost               = "worker_lost"
	UsageFailedStart              = "failed_start"
	UsageInfrastructureFailure    = "infrastructure_failure"
	UsageExecutionFailed          = "execution_failed"
	UsageResourceLimit            = "resource_limit"
)

type UsageEnd struct {
	Reserved                         bool
	WorkStartedAt                    *time.Time
	At                               time.Time
	Outcome, Reason                  string
	MeasuredCPUUsec, PeakMemoryBytes *int64
	PreclaimCheckMicros              *int64
}

// A diagnostic measurement never authorizes or blocks work. A lost or
// invalid monotonic observation remains unknown; valid values are copied.
const MaxPreclaimCheckMicros int64 = int64(time.Hour / time.Microsecond)

func BoundedPreclaimCheckMicros(v *int64) *int64 {
	if v == nil || *v < 0 || *v > MaxPreclaimCheckMicros {
		return nil
	}
	n := *v
	return &n
}

func usageMicros(start, end time.Time) *int64 {
	if start.IsZero() || end.IsZero() || end.Before(start) {
		return nil
	}
	n := end.Sub(start).Microseconds()
	return &n
}

func usageReasonValid(r string) bool {
	switch r {
	case UsageCompleted, UsageSuspended, UsageCancelled, UsageCancelledBeforeClaim, UsageAccessRevoked, UsageAccessRevokedBeforeClaim, UsageDeadline, UsageWorkerLost, UsageFailedStart, UsageInfrastructureFailure, UsageExecutionFailed, UsageResourceLimit:
		return true
	default:
		return false
	}
}

// RecordExecutionUsage runs in the same terminal transaction as execution,
// session, event and lease release; a unique execution key cannot be charged
// twice. A pre-claim cancellation/revocation records zero allocated time.
// Missing old timestamps or measurements remain NULL, never a guessed zero.
func RecordExecutionUsage(tx *gorm.DB, s Session, e Execution, end UsageEnd) error {
	if s.RunnerMode != "shared" {
		return nil
	}
	if s.OwnerID == nil || s.TeamID == nil || e.SessionID != s.ID || e.OwnerID == nil || e.TeamID == nil || *e.OwnerID != *s.OwnerID || *e.TeamID != *s.TeamID ||
		e.ID == uuid.Nil || end.At.IsZero() || !usageReasonValid(end.Reason) || (end.Outcome != Succeeded && end.Outcome != Suspended && end.Outcome != Failed && end.Outcome != Cancelled) {
		return errors.New("invalid execution usage receipt")
	}
	if (end.Outcome == Suspended) != (end.Reason == UsageSuspended) || (end.Outcome == Suspended && (!end.Reserved || end.WorkStartedAt == nil || s.ExecutionAdapter != WorkspaceAdapter)) {
		return errors.New("invalid suspended usage receipt")
	}
	if end.MeasuredCPUUsec != nil && *end.MeasuredCPUUsec < 0 || end.PeakMemoryBytes != nil && *end.PeakMemoryBytes < 0 {
		return errors.New("invalid trusted resource measurement")
	}
	u := ExecutionUsage{ExecutionID: e.ID, SessionID: s.ID, OwnerID: *s.OwnerID, TeamID: *s.TeamID, Adapter: s.ExecutionAdapter,
		SizeName: s.RunnerSize, SizeRevision: s.RunnerSizeRevision, WeightMilli: s.RunnerWeightMilli, ReleasedAt: end.At.UTC(),
		WorkStartedAt: end.WorkStartedAt, MeasuredCPUUsec: end.MeasuredCPUUsec, PeakMemoryBytes: end.PeakMemoryBytes,
		Outcome: end.Outcome, EndReason: end.Reason,
		FailedStart:           end.Reserved && end.WorkStartedAt == nil && end.Outcome == Failed,
		InfrastructureFailure: end.Reason == UsageWorkerLost || end.Reason == UsageFailedStart || end.Reason == UsageInfrastructureFailure}
	// Legacy size fields are exact physical snapshots when present. Legacy
	// allocation weight was unspecified, so use the explicit migration
	// default of one, mark provenance and never follow a changed policy.
	if u.SizeName != "" && (u.SizeRevision == "" || u.WeightMilli <= 0) {
		if s.CPUMilli > 0 && s.MemoryMiB > 0 && s.ScratchMiB > 0 && s.Processes > 0 {
			size := RunnerSize{Name: s.RunnerSize, CPUMilli: s.CPUMilli, MemoryMiB: s.MemoryMiB, ScratchMiB: s.ScratchMiB, Processes: s.Processes, WeightMilli: 1000}
			u.SizeRevision = size.RevisionDigest()
			u.WeightMilli = 1000
			u.LegacySize = true
		}
	}
	if end.Reserved {
		if s.ExecutionAdapter == WorkspaceAdapter {
			u.PreclaimCheckMicros = BoundedPreclaimCheckMicros(end.PreclaimCheckMicros)
		}
		u.ReservedAt = e.StartedAt
		if e.StartedAt != nil {
			// Queue time belongs to this concrete attempt; a resumed
			// session may have been suspended for days before it was requeued.
			u.QueueWaitMicros = usageMicros(e.CreatedAt, *e.StartedAt)
			u.AllocatedMicros = usageMicros(*e.StartedAt, end.At)
		}
	} else {
		zero := int64(0)
		u.AllocatedMicros = &zero
		u.QueueWaitMicros = usageMicros(e.CreatedAt, end.At)
		if e.StartedAt != nil {
			return errors.New("unreserved execution has a start timestamp")
		}
	}
	if u.AllocatedMicros != nil {
		if *u.AllocatedMicros == 0 {
			zero := int64(0)
			u.WeightedNanoseconds = &zero
		} else if u.WeightMilli > 0 && *u.AllocatedMicros <= math.MaxInt64/u.WeightMilli {
			weighted := *u.AllocatedMicros * u.WeightMilli
			u.WeightedNanoseconds = &weighted
		}
	}
	return tx.Session(&gorm.Session{NewDB: true}).Create(&u).Error
}
