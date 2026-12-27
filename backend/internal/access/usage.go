package access

import (
	"context"
	"database/sql"
	"math/big"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

type UsageSummary struct {
	Executions             int64    `json:"executions"`
	FailedStarts           int64    `json:"failedStarts"`
	InfrastructureFailures int64    `json:"infrastructureFailures"`
	AllocationKnown        int64    `json:"allocationKnown"`
	WeightedKnown          int64    `json:"weightedKnown"`
	QueueKnown             int64    `json:"queueKnown"`
	CPUObserved            int64    `json:"cpuObserved"`
	MemoryObserved         int64    `json:"memoryObserved"`
	AllocatedSeconds       *float64 `json:"allocatedSeconds"`
	WeightedMinutes        *float64 `json:"weightedMinutes"`
	QueueWaitSeconds       *float64 `json:"queueWaitSeconds"`
	MeasuredCPUSeconds     *float64 `json:"measuredCPUSeconds"`
	PeakMemoryBytes        *int64   `json:"peakMemoryBytes"`
}
type UsageEntry struct {
	ExecutionID           uuid.UUID `json:"executionId"`
	SessionID             uuid.UUID `json:"sessionId"`
	Adapter               string    `json:"adapter"`
	SizeName              string    `json:"sizeName"`
	SizeRevision          string    `json:"sizeRevision"`
	WeightMilli           int64     `json:"weightMilli"`
	LegacySize            bool      `json:"legacySize"`
	ReleasedAt            time.Time `json:"releasedAt"`
	AllocatedSeconds      *float64  `json:"allocatedSeconds"`
	WeightedMinutes       *float64  `json:"weightedMinutes"`
	QueueWaitSeconds      *float64  `json:"queueWaitSeconds"`
	MeasuredCPUSeconds    *float64  `json:"measuredCPUSeconds"`
	PeakMemoryBytes       *int64    `json:"peakMemoryBytes"`
	Outcome               string    `json:"outcome"`
	EndReason             string    `json:"endReason"`
	FailedStart           bool      `json:"failedStart"`
	InfrastructureFailure bool      `json:"infrastructureFailure"`
}
type UsageView struct {
	From     time.Time     `json:"from"`
	Through  time.Time     `json:"through"`
	Personal UsageSummary  `json:"personal"`
	Team     *UsageSummary `json:"team,omitempty"`
	Recent   []UsageEntry  `json:"recent"`
}

func ratio(v *big.Int, divisor int64, known int64) *float64 {
	if known == 0 {
		return nil
	}
	f, _ := new(big.Rat).SetFrac(v, big.NewInt(divisor)).Float64()
	return &f
}
func oneRatio(v *int64, divisor int64) *float64 {
	if v == nil {
		return nil
	}
	return ratio(big.NewInt(*v), divisor, 1)
}

// Stream the indexed 30-day terminal receipts, adding exact integer units
// across both PostgreSQL and SQLite without a database-specific float SUM.
// Counts expose partial/missing measurement coverage, not guessed zeros.
func summarizeUsage(q *gorm.DB) (UsageSummary, error) {
	var s UsageSummary
	var alloc, weighted, queue, cpu big.Int
	rows, err := q.Select("allocated_micros", "weighted_nanoseconds", "queue_wait_micros", "measured_cpu_usec", "peak_memory_bytes", "failed_start", "infrastructure_failure").Rows()
	if err != nil {
		return s, err
	}
	defer rows.Close()
	for rows.Next() {
		var a, w, q, c, m sql.NullInt64
		var failed, infra bool
		if err = rows.Scan(&a, &w, &q, &c, &m, &failed, &infra); err != nil {
			return s, err
		}
		s.Executions++
		if failed {
			s.FailedStarts++
		}
		if infra {
			s.InfrastructureFailures++
		}
		add := func(v sql.NullInt64, total *big.Int, count *int64) {
			if v.Valid {
				total.Add(total, big.NewInt(v.Int64))
				(*count)++
			}
		}
		add(a, &alloc, &s.AllocationKnown)
		add(w, &weighted, &s.WeightedKnown)
		add(q, &queue, &s.QueueKnown)
		add(c, &cpu, &s.CPUObserved)
		if m.Valid {
			s.MemoryObserved++
			if s.PeakMemoryBytes == nil || m.Int64 > *s.PeakMemoryBytes {
				x := m.Int64
				s.PeakMemoryBytes = &x
			}
		}
	}
	if err = rows.Err(); err != nil {
		return s, err
	}
	s.AllocatedSeconds = ratio(&alloc, 1000000, s.AllocationKnown)
	s.WeightedMinutes = ratio(&weighted, 60_000_000_000, s.WeightedKnown)
	s.QueueWaitSeconds = ratio(&queue, 1000000, s.QueueKnown)
	s.MeasuredCPUSeconds = ratio(&cpu, 1000000, s.CPUObserved)
	return s, nil
}

func (s *Store) Usage(ctx context.Context, actor, team uuid.UUID) (UsageView, error) {
	var out UsageView
	if actor == uuid.Nil || team == uuid.Nil {
		return out, ErrInvalid
	}
	scope := model.Scope{Owner: actor, Team: team}
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		// Lock the same access-policy row as role revocation. A team admin sees
		// only team aggregates, never another owner's individual session details.
		if err := scope.CheckMembership(tx, true); err != nil {
			return ErrDenied
		}
		user, err := activeUser(tx, actor)
		if err != nil {
			return err
		}
		grant, err := membership(tx, actor, team)
		if err != nil {
			return ErrDenied
		}
		now := time.Now().UTC()
		out.From = now.Add(-30 * 24 * time.Hour)
		out.Through = now
		out.Recent = []UsageEntry{}
		q := func() *gorm.DB {
			return tx.Session(&gorm.Session{NewDB: true}).Model(&model.ExecutionUsage{}).Where("team_id = ? AND released_at >= ? AND released_at <= ?", team, out.From, now)
		}
		out.Personal, err = summarizeUsage(q().Where("owner_id = ?", actor))
		if err != nil {
			return err
		}
		if user.PlatformAdmin || effectiveRole(grant, now) == model.TeamAdmin {
			total, e := summarizeUsage(q())
			if e != nil {
				return e
			}
			out.Team = &total
		}
		var receipts []model.ExecutionUsage
		if err = q().Where("owner_id = ?", actor).Order("released_at DESC, execution_id DESC").Limit(50).Find(&receipts).Error; err != nil {
			return err
		}
		for _, u := range receipts {
			out.Recent = append(out.Recent, UsageEntry{ExecutionID: u.ExecutionID, SessionID: u.SessionID, Adapter: u.Adapter, SizeName: u.SizeName, SizeRevision: u.SizeRevision, WeightMilli: u.WeightMilli, LegacySize: u.LegacySize, ReleasedAt: u.ReleasedAt,
				AllocatedSeconds: oneRatio(u.AllocatedMicros, 1000000), WeightedMinutes: oneRatio(u.WeightedNanoseconds, 60_000_000_000), QueueWaitSeconds: oneRatio(u.QueueWaitMicros, 1000000), MeasuredCPUSeconds: oneRatio(u.MeasuredCPUUsec, 1000000), PeakMemoryBytes: u.PeakMemoryBytes,
				Outcome: u.Outcome, EndReason: u.EndReason, FailedStart: u.FailedStart, InfrastructureFailure: u.InfrastructureFailure})
		}
		return nil
	})
	return out, err
}
