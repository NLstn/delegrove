// Package leaseworker implements the shared, resource-free demo worker. Real
// sandbox execution is intentionally not supported until workload reconciliation
// can prove the external workload is gone, independently of a database lease.
package leaseworker

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/access"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	"github.com/nlstn/delegrove/backend/internal/model"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	Starting  = "starting"
	Executing = "executing"
	Cleaning  = "cleaning"
	Terminal  = "terminal"
)

var (
	ErrStale = errors.New("execution lease is no longer current")
	ErrIdle  = errors.New("no eligible execution")
)

type Claim struct {
	Session   model.Session
	Execution model.Execution
	Lease     model.WorkerLease
	RunBudget time.Duration
}
type candidate struct {
	SessionID, ExecutionID uuid.UUID
	CreatedAt              time.Time
}
type Store struct {
	db                *gorm.DB
	holder            uuid.UUID
	ttl, timeout      time.Duration
	probeBinding      string
	workspaceBinding  string
	workspacePlan     kube.WorkspacePlan
	restoredWorkspace bool
}

func NewStore(db *gorm.DB, holder uuid.UUID, ttl, timeout time.Duration) (*Store, error) {
	if db == nil || db.Dialector.Name() != "postgres" || holder == uuid.Nil || ttl < time.Second || timeout < time.Second {
		return nil, errors.New("a PostgreSQL worker requires an identity, positive lease and timeout")
	}
	return &Store{db: db, holder: holder, ttl: ttl, timeout: timeout}, nil
}

// NewProbeStore binds a trusted worker to exactly one verified installation.
// A binding is an identity, not proof: only a live-verified controller may be
// exposed by an external worker command.
func NewProbeStore(db *gorm.DB, holder uuid.UUID, ttl, timeout time.Duration, binding string) (*Store, error) {
	if !model.ValidExecutionBinding(binding) {
		return nil, errors.New("verified installation binding required")
	}
	s, err := NewStore(db, holder, ttl, timeout)
	if err != nil {
		return nil, err
	}
	s.probeBinding = binding
	return s, nil
}
func (s *Store) bindingFor(adapter string) (string, error) {
	if adapter == model.DemoAdapter {
		return "", nil
	}
	if adapter == model.WorkspaceAdapter && model.ValidExecutionBinding(s.workspaceBinding) {
		return s.workspaceBinding, nil
	}
	if adapter == KubernetesProbeAdapter && model.ValidExecutionBinding(s.probeBinding) {
		return s.probeBinding, nil
	}
	return "", ErrStale
}
func dbNow(tx *gorm.DB) (time.Time, error) {
	var now time.Time
	err := tx.Raw("SELECT clock_timestamp()").Scan(&now).Error
	return now, err
}

// The shared simulation needs no prompt, repository URL, profile, or model.
func sessionMetadata(tx *gorm.DB) *gorm.DB {
	return tx.Select("id", "owner_id", "team_id", "status", "runner_mode", "execution_adapter", "execution_binding", "created_at", "runner_size", "runner_size_revision", "runner_weight_milli", "cpu_milli", "memory_mib", "scratch_mib", "processes", "queue_reason")
}

func scopeOf(s model.Session) (model.Scope, error) {
	if s.OwnerID == nil || s.TeamID == nil {
		return model.Scope{}, errors.New("shared execution has no owner or team")
	}
	scope := model.Scope{Owner: *s.OwnerID, Team: *s.TeamID}
	if !scope.Valid() || scope.Local() {
		return model.Scope{}, errors.New("invalid shared execution scope")
	}
	return scope, nil
}
func (s *Store) candidates(ctx context.Context, expired bool) ([]candidate, error) {
	q := s.db.WithContext(ctx).Table("sessions").Select("sessions.id AS session_id, executions.id AS execution_id").Joins("JOIN executions ON executions.session_id = sessions.id").Where("sessions.runner_mode = ? AND sessions.execution_adapter = ? AND sessions.execution_binding = ? AND sessions.owner_id IS NOT NULL AND sessions.team_id IS NOT NULL", "shared", model.DemoAdapter, "")
	if expired {
		q = q.Joins("JOIN worker_leases ON worker_leases.execution_id = executions.id AND worker_leases.session_id=sessions.id").Where("worker_leases.adapter = ? AND worker_leases.phase <> ? AND worker_leases.expires_at <= clock_timestamp()", "demo", Terminal).Order("worker_leases.expires_at, executions.id")
	} else {
		q = q.Where("sessions.status = ? AND executions.status = ?", model.Queued, model.Queued).Order("sessions.created_at, sessions.id")
	}
	var rows []candidate
	err := q.Limit(64).Scan(&rows).Error
	return rows, err
}

// Hold a PostgreSQL session advisory lock on a dedicated connection while the
// demo is running/cleaning. A live connection blocks recovery even past expiry.
// The UUID hash can only cause conservative contention (not an incorrect claim).
// Never treat this lock alone as proof that an external container or VM stopped.
type Guard struct {
	conn        *sql.Conn
	key         int64
	executionID uuid.UUID
}

func (s *Store) tryGuard(ctx context.Context, id uuid.UUID) (*Guard, error) {
	pool, err := s.db.DB()
	if err != nil {
		return nil, err
	}
	conn, err := pool.Conn(ctx)
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256(id[:])
	key := int64(binary.BigEndian.Uint64(hash[:8]))
	var ok bool
	if err = conn.QueryRowContext(ctx, "SELECT pg_try_advisory_lock($1)", key).Scan(&ok); err != nil {
		_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		_ = conn.Close()
		return nil, err
	}
	if !ok {
		_ = conn.Close()
		return nil, ErrIdle
	}
	return &Guard{conn: conn, key: key, executionID: id}, nil
}
func (g *Guard) Close() {
	if g == nil || g.conn == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var ok bool
	if err := g.conn.QueryRowContext(ctx, "SELECT pg_advisory_unlock($1)", g.key).Scan(&ok); err != nil || !ok {
		// Do not return a possibly locked connection to the pool.
		_ = g.conn.Raw(func(any) error { return driver.ErrBadConn })
	}
	_ = g.conn.Close()
	g.conn = nil
}
func (g *Guard) alive(ctx context.Context) error { return g.conn.PingContext(ctx) }

// ClaimNext serializes candidate ordering and allocations under AccessPolicy.
// A guarded candidate is selected by least recently served team then member,
// with oldest work first after the aging threshold. The guard remains held
// until terminal cleanup. Skip quota-blocked candidates without head-of-line
// blocking unrelated teams; an older feasible job reserves its conflicting
// quota scopes from newer claims until capacity drains.
const agingThreshold = 2 * time.Minute

type agingHold struct {
	kind  capacity.ScopeKind
	scope model.Scope
}

func conflicts(h agingHold, scope model.Scope) bool {
	switch h.kind {
	case capacity.User:
		return h.scope.Owner == scope.Owner
	case capacity.Team:
		return h.scope.Team == scope.Team
	case capacity.Member:
		return h.scope == scope
	default:
		return true
	}
}
func (s *Store) fairCandidates(tx *gorm.DB, now time.Time, offset int, adapter, binding string) ([]candidate, error) {
	var rows []candidate
	age := "sessions.created_at"
	query := tx.Session(&gorm.Session{NewDB: true}).Table("sessions").Joins("JOIN executions ON executions.session_id = sessions.id")
	if adapter == model.WorkspaceAdapter && s.restoredWorkspace {
		query = query.Joins("LEFT JOIN workspace_resume_admissions AS a ON a.execution_id=executions.id")
		age = "COALESCE(a.created_at, sessions.created_at)"
	}
	err := query.Select("sessions.id AS session_id, executions.id AS execution_id, "+age+" AS created_at").Joins("LEFT JOIN scheduling_cursors AS t ON t.team_id = sessions.team_id AND t.owner_id = ?", uuid.Nil).Joins("LEFT JOIN scheduling_cursors AS m ON m.team_id = sessions.team_id AND m.owner_id = sessions.owner_id").Where("sessions.runner_mode = ? AND sessions.execution_adapter = ? AND sessions.execution_binding = ? AND sessions.status = ? AND executions.status = ? AND sessions.owner_id IS NOT NULL AND sessions.team_id IS NOT NULL", "shared", adapter, binding, model.Queued, model.Queued).Order(clause.OrderBy{Expression: clause.Expr{SQL: "CASE WHEN " + age + " <= ? THEN " + age + " END ASC NULLS LAST, t.last_claimed_at ASC NULLS FIRST, m.last_claimed_at ASC NULLS FIRST, " + age + " ASC, sessions.id ASC", Vars: []any{now.Add(-agingThreshold)}, WithoutParentheses: true}}).Offset(offset).Limit(64).Scan(&rows).Error
	return rows, err
}
func (s *Store) ClaimNext(ctx context.Context) (*Claim, *Guard, error) {
	return s.claimNextForAdapter(ctx, "demo")
}

// claimNextForAdapter is deliberately internal; the ordinary worker always
// claims only demo attempts, while a verified synthetic coordinator uses its own partition.
func (s *Store) claimNextForAdapter(ctx context.Context, adapter string) (*Claim, *Guard, error) {
	return s.claimNextForAdapterMeasured(ctx, adapter, nil)
}
func (s *Store) claimNextForAdapterMeasured(ctx context.Context, adapter string, preclaim *int64) (*Claim, *Guard, error) {
	if adapter != model.WorkspaceAdapter {
		preclaim = nil
	}
	preclaim = model.BoundedPreclaimCheckMicros(preclaim)
	binding, err := s.bindingFor(adapter)
	if err != nil {
		return nil, nil, err
	}
	var claim *Claim
	var guard *Guard
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		// Avoid taking the global lock on an idle installation with no submissions.
		var n int64
		if err := tx.Model(&model.Session{}).Where("runner_mode = ? AND execution_adapter = ? AND execution_binding = ? AND status = ?", "shared", adapter, binding, model.Queued).Count(&n).Error; err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
		if err := model.LockAccessPolicy(tx.Session(&gorm.Session{NewDB: true})); err != nil {
			return err
		}
		now, err := dbNow(tx)
		if err != nil {
			return err
		}
		holds := []agingHold{}
		offset := 0
		for {
			candidates, err := s.fairCandidates(tx, now, offset, adapter, binding)
			if err != nil {
				return err
			}
			if len(candidates) == 0 {
				return nil
			}
			removed := 0
			for _, c := range candidates {
				g, err := s.tryGuard(ctx, c.ExecutionID)
				if errors.Is(err, ErrIdle) {
					continue
				}
				if err != nil {
					return err
				}
				result, ended, blocked, scope, err := s.claimCandidate(tx, c, now, holds, adapter, binding, preclaim)
				if err != nil {
					g.Close()
					return err
				}
				if result != nil {
					claim = result
					guard = g
					return nil
				}
				g.Close()
				if ended {
					removed++
					continue
				}
				if len(blocked) > 0 && !c.CreatedAt.After(now.Add(-agingThreshold)) {
					temporary := true
					for _, b := range blocked {
						if !b.Transient {
							temporary = false
						}
					}
					if temporary {
						for _, b := range blocked {
							h := agingHold{kind: b.Kind, scope: scope}
							known := false
							for _, old := range holds {
								if old == h {
									known = true
								}
							}
							if !known {
								holds = append(holds, h)
							}
						}
					}
				}
			}
			if len(candidates) < 64 {
				return nil
			}
			offset += len(candidates) - removed
		}
	})
	if err != nil {
		if guard != nil {
			guard.Close()
		}
		return nil, nil, err
	}
	if claim == nil {
		return nil, nil, ErrIdle
	}
	return claim, guard, nil
}
func setReason(tx *gorm.DB, s model.Session, reason string) error {
	if s.QueueReason == reason {
		return nil
	}
	return tx.Model(&model.Session{}).Where("id = ? AND status = ?", s.ID, model.Queued).Update("queue_reason", reason).Error
}
func (s *Store) claimCandidate(tx *gorm.DB, c candidate, now time.Time, holds []agingHold, adapter, binding string, preclaim *int64) (*Claim, bool, []capacity.Block, model.Scope, error) {
	var session model.Session
	empty := model.Scope{}
	if err := sessionMetadata(tx).Clauses(clause.Locking{Strength: "UPDATE"}).Take(&session, "id = ?", c.SessionID).Error; err != nil {
		return nil, false, nil, empty, err
	}
	scope, err := scopeOf(session)
	if err != nil {
		return nil, false, nil, empty, err
	}
	if session.Status != model.Queued || session.RunnerMode != "shared" || session.ExecutionAdapter != adapter || session.ExecutionBinding != binding || !scope.Owns(&session) {
		return nil, false, nil, scope, nil
	}
	var execution model.Execution
	if err = tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&execution, "id = ? AND session_id = ?", c.ExecutionID, session.ID).Error; err != nil {
		return nil, false, nil, scope, err
	}
	if execution.Status != model.Queued || execution.OwnerID == nil || execution.TeamID == nil || *execution.OwnerID != scope.Owner || *execution.TeamID != scope.Team {
		return nil, false, nil, scope, nil
	}
	q, err := access.ResolveQuota(tx.Session(&gorm.Session{NewDB: true}), scope, now)
	if errors.Is(err, access.ErrDenied) {
		return nil, true, nil, scope, finishRows(tx, session, execution.ID, model.Cancelled, "Team access removed before execution", now, model.UsageEnd{Reason: model.UsageAccessRevokedBeforeClaim})
	}
	if err != nil {
		return nil, false, nil, scope, err
	}
	var existing model.WorkerLease
	err = tx.Take(&existing, "execution_id = ?", execution.ID).Error
	if err == nil {
		return nil, false, nil, scope, setReason(tx, session, "Waiting for existing execution lease to be reconciled")
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, false, nil, scope, err
	}
	size, err := capacity.SelectSize(q, session.RunnerSize)
	if capacity.IsRejection(err) {
		return nil, false, nil, scope, setReason(tx, session, capacity.PolicyBlocked)
	}
	if err != nil {
		return nil, false, nil, scope, err
	}
	if adapter == model.WorkspaceAdapter {
		// An ordinary worker must never claim a resume. Even an explicitly
		// restored installation needs exact admitted, reclaimed history; no
		// checkpoint bytes or private intent are visible to the scheduler.
		var predecessors int64
		if err := tx.Model(&model.Execution{}).Where("session_id = ? AND id <> ?", session.ID, execution.ID).Count(&predecessors).Error; err != nil {
			return nil, false, nil, scope, err
		}
		if predecessors == 0 {
			var admitted int64
			if e := tx.Model(&model.WorkspaceResumeAdmission{}).Where("execution_id = ? OR session_id = ?", execution.ID, session.ID).Count(&admitted).Error; e != nil {
				return nil, false, nil, scope, e
			}
			if admitted != 0 {
				return nil, false, nil, scope, setReason(tx, session, unqualifiedResume)
			}
		} else {
			if !s.restoredWorkspace {
				return nil, false, nil, scope, setReason(tx, session, waitingResumeSupport)
			}
			if predecessors != 1 || session.RunnerSize == "" {
				return nil, false, nil, scope, setReason(tx, session, unqualifiedResume)
			}
			ok, reason, e := qualifyResumeClaim(tx, session, execution, scope, binding, now)
			if e != nil {
				return nil, false, nil, scope, e
			}
			if !ok {
				return nil, false, nil, scope, setReason(tx, session, reason)
			}
			if session.RunnerSizeRevision != size.RevisionDigest() || session.RunnerWeightMilli != size.EffectiveWeightMilli() {
				return nil, false, nil, scope, setReason(tx, session, capacity.SizeChanged)
			}
		}
	}
	if session.RunnerSize == "" { // Legacy unallocated preview sessions get their first snapshot under the current policy.
		capacity.Snapshot(&session, size)
		if err = tx.Model(&model.Session{}).Where("id = ? AND status = ?", session.ID, model.Queued).Updates(map[string]any{"runner_size": size.Name, "runner_size_revision": session.RunnerSizeRevision, "runner_weight_milli": session.RunnerWeightMilli, "cpu_milli": size.CPUMilli, "memory_mib": size.MemoryMiB, "scratch_mib": size.ScratchMiB, "processes": size.Processes}).Error; err != nil {
			return nil, false, nil, scope, err
		}
	} else if !capacity.Matches(session, size) {
		return nil, false, nil, scope, setReason(tx, session, capacity.SizeChanged)
	}
	if adapter == model.WorkspaceAdapter {
		if _, err := model.CheckSessionEnvironment(tx.Session(&gorm.Session{NewDB: true}), session.ID, scope); err != nil {
			return nil, false, nil, scope, setReason(tx, session, "Frozen workspace environment unavailable")
		}
		if size.ScratchMiB < 2 {
			return nil, false, nil, scope, setReason(tx, session, "Insufficient workspace and ephemeral scratch capacity")
		}
	}
	for _, h := range holds {
		if conflicts(h, scope) {
			return nil, false, nil, scope, setReason(tx, session, "Waiting for capacity to drain for an older task")
		}
	}
	blocked, err := capacity.Blockers(tx.Session(&gorm.Session{NewDB: true}), scope, q, size)
	if err != nil {
		return nil, false, nil, scope, err
	}
	if len(blocked) > 0 {
		return nil, false, blocked, scope, setReason(tx, session, capacity.Reason(blocked))
	}
	deadline := now.Add(s.timeout)
	runtime := q.Binding["runtimeSeconds"].Value
	if budget := time.Duration(runtime) * time.Second; budget < s.timeout {
		deadline = now.Add(budget)
	}
	lease := model.WorkerLease{ExecutionID: execution.ID, SessionID: session.ID, HolderID: s.holder, Fence: 1, Adapter: adapter, Binding: binding, Phase: Starting, ExpiresAt: now.Add(s.ttl), Deadline: deadline, OwnerID: &scope.Owner, TeamID: &scope.Team, ReservedSize: size.Name, ReservedCPUMilli: size.CPUMilli, ReservedMemoryMiB: size.MemoryMiB, PreclaimCheckMicros: preclaim}
	if err = tx.Create(&lease).Error; err != nil {
		return nil, false, nil, scope, err
	}
	if err = tx.Model(&session).Updates(map[string]any{"status": model.Running, "queue_reason": ""}).Error; err != nil {
		return nil, false, nil, scope, err
	}
	if err = tx.Model(&execution).Updates(map[string]any{"status": model.Running, "started_at": now}).Error; err != nil {
		return nil, false, nil, scope, err
	}
	for _, owner := range []uuid.UUID{uuid.Nil, scope.Owner} {
		if err = tx.Clauses(clause.OnConflict{UpdateAll: true}).Create(&model.SchedulingCursor{TeamID: scope.Team, OwnerID: owner, LastClaimedAt: now}).Error; err != nil {
			return nil, false, nil, scope, err
		}
	}
	message := "Demo worker claimed execution and reserved capacity"
	if adapter == model.WorkspaceAdapter {
		// Freeze the authorized allocation in the same transaction as the
		// reservation. No lease can be committed without its journal row.
		plan := s.workspacePlan
		plan.ExecutionID, plan.LaunchFence = execution.ID, lease.Fence
		// Keep at least half the reserved scratch for ephemeral runner data.
		plan.SizeMiB = size.ScratchMiB / 2
		if plan.SizeMiB > plan.Storage.MaxMiB {
			plan.SizeMiB = plan.Storage.MaxMiB
		}
		ref := workspace.Ref{ExecutionID: execution.ID, SessionID: session.ID, HolderID: s.holder, Fence: lease.Fence, Binding: binding}
		if err = workspace.New(tx.Session(&gorm.Session{NewDB: true})).PlanAllocation(tx.Statement.Context, ref, plan); err != nil {
			return nil, false, nil, scope, err
		}
		message = "Workspace attempt claimed; capacity and allocation reserved"
	} else if adapter == KubernetesProbeAdapter {
		message = "External probe attempt claimed; capacity reserved"
	}
	if err = model.Event(tx, session.ID, execution.ID, "status", message); err != nil {
		return nil, false, nil, scope, err
	}
	return &Claim{Session: session, Execution: execution, Lease: lease, RunBudget: deadline.Sub(now)}, false, nil, scope, nil
}

// Lock in session -> lease order, as Cancel locks the session first. All writes
// verify the execution, worker identity, fencing generation and DB-clock expiry.
func (s *Store) withLease(ctx context.Context, c *Claim, change func(*gorm.DB, model.Session, *model.WorkerLease, time.Time) error) error {
	return s.withLeaseAdapter(ctx, c, "demo", change)
}

func (s *Store) withLeaseAdapter(ctx context.Context, c *Claim, adapter string, change func(*gorm.DB, model.Session, *model.WorkerLease, time.Time) error) error {
	binding, err := s.bindingFor(adapter)
	if err != nil {
		return err
	}
	if c == nil || c.Lease.Adapter != adapter || c.Lease.Binding != binding || c.Lease.ExecutionID != c.Execution.ID || c.Lease.SessionID != c.Session.ID || c.Lease.HolderID != s.holder {
		return ErrStale
	}
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var session model.Session
		if err := sessionMetadata(tx).Clauses(clause.Locking{Strength: "UPDATE"}).Take(&session, "id = ?", c.Session.ID).Error; err != nil {
			return err
		}
		var lease model.WorkerLease
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&lease, "execution_id = ? AND session_id = ?", c.Execution.ID, session.ID).Error; err != nil {
			return err
		}
		now, err := dbNow(tx)
		if err != nil {
			return err
		}
		if lease.Adapter != adapter || lease.Binding != binding || lease.HolderID != s.holder || lease.Fence != c.Lease.Fence || lease.Phase == Terminal || !now.Before(lease.ExpiresAt) || session.RunnerMode != "shared" || session.ExecutionAdapter != adapter || session.ExecutionBinding != binding || (session.Status != model.Running && session.Status != model.CancelRequested) {
			return ErrStale
		}
		return change(tx, session, &lease, now)
	})
}
func stopDisposition(tx *gorm.DB, session model.Session, lease *model.WorkerLease, now time.Time) (string, string, error) {
	if session.Status == model.CancelRequested {
		return model.Cancelled, model.UsageCancelled, nil
	}
	scope, err := scopeOf(session)
	if err != nil {
		return "", "", err
	}
	err = scope.CheckMembership(tx.Session(&gorm.Session{NewDB: true}), false)
	if errors.Is(err, model.ErrTeamAccessDenied) {
		return model.Cancelled, model.UsageAccessRevoked, nil
	}
	if err != nil {
		return "", "", err
	}
	if !now.Before(lease.Deadline) {
		return model.Failed, model.UsageDeadline, nil
	}
	return "", "", nil
}
func stopReason(tx *gorm.DB, session model.Session, lease *model.WorkerLease, now time.Time) (string, error) {
	status, _, err := stopDisposition(tx, session, lease, now)
	return status, err
}
func defaultUsageReason(result string, started bool) string {
	switch result {
	case model.Succeeded:
		return model.UsageCompleted
	case model.Cancelled:
		return model.UsageCancelled
	}
	if !started {
		return model.UsageFailedStart
	}
	return model.UsageExecutionFailed
}
func (s *Store) Start(ctx context.Context, c *Claim) (string, error) {
	var stop string
	err := s.withLease(ctx, c, func(tx *gorm.DB, session model.Session, l *model.WorkerLease, now time.Time) error {
		if l.Phase != Starting {
			return ErrStale
		}
		var err error
		stop, err = stopReason(tx, session, l, now)
		if err != nil {
			return err
		}
		if stop != "" {
			return nil
		}
		return tx.Model(l).Updates(map[string]any{"phase": Executing, "work_started_at": now, "expires_at": now.Add(s.ttl)}).Error
	})
	return stop, err
}
func (s *Store) Heartbeat(ctx context.Context, c *Claim) (string, error) {
	var stop string
	err := s.withLease(ctx, c, func(tx *gorm.DB, session model.Session, l *model.WorkerLease, now time.Time) error {
		var err error
		stop, err = stopReason(tx, session, l, now)
		if err != nil {
			return err
		}
		return tx.Model(l).Update("expires_at", now.Add(s.ttl)).Error
	})
	return stop, err
}
func (s *Store) Emit(ctx context.Context, c *Claim, message string) error {
	return s.withLease(ctx, c, func(tx *gorm.DB, session model.Session, l *model.WorkerLease, now time.Time) error {
		if l.Phase != Executing {
			return ErrStale
		}
		stop, err := stopReason(tx, session, l, now)
		if err != nil {
			return err
		}
		if stop != "" {
			return ErrStale
		}
		if l.OutputCount >= 500 {
			return nil
		}
		if err = tx.Model(l).UpdateColumn("output_count", gorm.Expr("output_count + 1")).Error; err != nil {
			return err
		}
		return model.Event(tx, session.ID, c.Execution.ID, "output", message)
	})
}
func (s *Store) BeginCleanup(ctx context.Context, c *Claim, result string) error {
	if result != model.Succeeded && result != model.Failed && result != model.Cancelled {
		return errors.New("invalid demo result")
	}
	return s.withLease(ctx, c, func(tx *gorm.DB, session model.Session, l *model.WorkerLease, now time.Time) error {
		if l.Phase == Cleaning {
			return nil
		}
		if l.Phase != Starting && l.Phase != Executing {
			return ErrStale
		}
		stop, reason, err := stopDisposition(tx, session, l, now)
		if err != nil {
			return err
		}
		if stop != "" {
			result = stop
		}
		if reason == "" {
			reason = defaultUsageReason(result, l.WorkStartedAt != nil)
		}
		return tx.Model(l).Updates(map[string]any{"phase": Cleaning, "result": result, "end_reason": reason, "expires_at": now.Add(s.ttl)}).Error
	})
}

// Finish may be called only after the resource-free demo runner has returned.
// The worker goroutine joins it before calling BeginCleanup and Finish. Real
// workload adapters must implement external cleanup confirmation before use.
func (s *Store) Finish(ctx context.Context, c *Claim) error {
	return s.withLease(ctx, c, func(tx *gorm.DB, session model.Session, l *model.WorkerLease, now time.Time) error {
		if l.Phase != Cleaning {
			return ErrStale
		}
		result := l.Result
		stop, reason, err := stopDisposition(tx, session, l, now)
		if err != nil {
			return err
		}
		if stop != "" {
			result = stop
		}
		if reason == "" {
			reason = l.EndReason
		}
		if reason == "" {
			reason = defaultUsageReason(result, l.WorkStartedAt != nil)
		}
		if result != model.Succeeded && result != model.Failed && result != model.Cancelled {
			return errors.New("invalid final result")
		}
		if err = tx.Model(l).Updates(map[string]any{"phase": Terminal, "result": result, "end_reason": reason}).Error; err != nil {
			return err
		}
		return finishRows(tx, session, c.Execution.ID, result, "Demo execution "+result, now, model.UsageEnd{Reserved: true, WorkStartedAt: l.WorkStartedAt, Reason: reason})
	})
}
func finishRows(tx *gorm.DB, session model.Session, executionID uuid.UUID, status, message string, now time.Time, end model.UsageEnd) error {
	var execution model.Execution
	if err := tx.Session(&gorm.Session{NewDB: true}).Take(&execution, "id = ? AND session_id = ?", executionID, session.ID).Error; err != nil {
		return err
	}
	result := tx.Model(&model.Session{}).Where("id = ? AND status = ?", session.ID, session.Status).Updates(map[string]any{"status": status, "queue_reason": ""})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return ErrStale
	}
	result = tx.Model(&model.Execution{}).Where("id = ? AND session_id = ? AND status IN ?", executionID, session.ID, []string{model.Queued, model.Running}).Updates(map[string]any{"status": status, "finished_at": now})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return ErrStale
	}
	end.At = now
	end.Outcome = status
	if err := model.RecordExecutionUsage(tx, session, execution, end); err != nil {
		return err
	}
	return model.Event(tx, session.ID, executionID, "status", message)
}

// Reconcile expired, abandoned demo attempts. The advisory guard must be free;
// no external process or workspace exists for this adapter. Fence the abandoned
// attempt and finish once, never automatically retry it. An external workload
// would require provider-specific stop confirmation before this transition.
func (s *Store) ReconcileOne(ctx context.Context) error {
	candidates, err := s.candidates(ctx, true)
	if err != nil {
		return err
	}
	for _, c := range candidates {
		guard, err := s.tryGuard(ctx, c.ExecutionID)
		if errors.Is(err, ErrIdle) {
			continue
		}
		if err != nil {
			return err
		}
		err = s.reconcile(ctx, c)
		guard.Close()
		if errors.Is(err, ErrIdle) {
			continue
		}
		return err
	}
	return ErrIdle
}
func (s *Store) reconcile(ctx context.Context, c candidate) error {
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var session model.Session
		if err := sessionMetadata(tx).Clauses(clause.Locking{Strength: "UPDATE"}).Take(&session, "id = ?", c.SessionID).Error; err != nil {
			return err
		}
		var lease model.WorkerLease
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&lease, "execution_id = ? AND session_id = ?", c.ExecutionID, c.SessionID).Error; err != nil {
			return err
		}
		now, err := dbNow(tx)
		if err != nil {
			return err
		}
		if lease.Adapter != "demo" || lease.Binding != "" || lease.Phase == Terminal || now.Before(lease.ExpiresAt) || session.RunnerMode != "shared" || session.ExecutionAdapter != model.DemoAdapter || session.ExecutionBinding != "" || (session.Status != model.Running && session.Status != model.CancelRequested) {
			return ErrIdle
		}
		stop, reason, err := stopDisposition(tx, session, &lease, now)
		if err != nil {
			return err
		}
		status := model.Failed
		if stop == model.Cancelled {
			status = model.Cancelled
		}
		if reason == "" {
			reason = model.UsageWorkerLost
		}
		// This is a new fencing generation. Do not retain an expired worker's result.
		if err = tx.Model(&lease).Updates(map[string]any{"phase": Terminal, "fence": gorm.Expr("fence + 1"), "holder_id": s.holder, "result": status, "end_reason": reason}).Error; err != nil {
			return err
		}
		return finishRows(tx, session, c.ExecutionID, status, fmt.Sprintf("Abandoned demo execution reconciled (%s); no workload to clean up", status), now, model.UsageEnd{Reserved: true, WorkStartedAt: lease.WorkStartedAt, Reason: reason})
	})
}
