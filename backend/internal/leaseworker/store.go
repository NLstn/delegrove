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
	"github.com/nlstn/delegrove/backend/internal/model"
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
}
type candidate struct{ SessionID, ExecutionID uuid.UUID }
type Store struct {
	db           *gorm.DB
	holder       uuid.UUID
	ttl, timeout time.Duration
}

func NewStore(db *gorm.DB, holder uuid.UUID, ttl, timeout time.Duration) (*Store, error) {
	if db == nil || db.Dialector.Name() != "postgres" || holder == uuid.Nil || ttl < time.Second || timeout < time.Second {
		return nil, errors.New("a PostgreSQL worker requires an identity, positive lease and timeout")
	}
	return &Store{db: db, holder: holder, ttl: ttl, timeout: timeout}, nil
}
func dbNow(tx *gorm.DB) (time.Time, error) {
	var now time.Time
	err := tx.Raw("SELECT clock_timestamp()").Scan(&now).Error
	return now, err
}

// The shared simulation needs no prompt, repository URL, profile, or model.
func sessionMetadata(tx *gorm.DB) *gorm.DB {
	return tx.Select("id", "owner_id", "team_id", "status", "runner_mode")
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
	q := s.db.WithContext(ctx).Table("sessions").Select("sessions.id AS session_id, executions.id AS execution_id").Joins("JOIN executions ON executions.session_id = sessions.id").Where("sessions.runner_mode = ? AND sessions.owner_id IS NOT NULL AND sessions.team_id IS NOT NULL", "shared")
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
	conn *sql.Conn
	key  int64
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
	return &Guard{conn: conn, key: key}, nil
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

// ClaimNext returns a guarded claim with the first persisted fencing token.
// Membership authorization is checked under the same access-policy lock used
// by account suspension and cancellation before the session row is locked.
func (s *Store) ClaimNext(ctx context.Context) (*Claim, *Guard, error) {
	candidates, err := s.candidates(ctx, false)
	if err != nil {
		return nil, nil, err
	}
	for _, c := range candidates {
		guard, err := s.tryGuard(ctx, c.ExecutionID)
		if errors.Is(err, ErrIdle) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		claim, err := s.claim(ctx, c)
		if errors.Is(err, ErrIdle) {
			guard.Close()
			continue
		}
		if err != nil {
			guard.Close()
			return nil, nil, err
		}
		return claim, guard, nil
	}
	return nil, nil, ErrIdle
}
func (s *Store) claim(ctx context.Context, c candidate) (*Claim, error) {
	var out Claim
	denied := false
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var session model.Session
		if err := sessionMetadata(tx).Take(&session, "id = ?", c.SessionID).Error; err != nil {
			return err
		}
		scope, err := scopeOf(session)
		if err != nil {
			return err
		}
		accessErr := scope.CheckMembership(tx.Session(&gorm.Session{NewDB: true}), true)
		if accessErr != nil && !errors.Is(accessErr, model.ErrTeamAccessDenied) {
			return accessErr
		}
		if err = sessionMetadata(tx).Clauses(clause.Locking{Strength: "UPDATE"}).Take(&session, "id = ?", c.SessionID).Error; err != nil {
			return err
		}
		if session.Status != model.Queued || session.RunnerMode != "shared" || !scope.Owns(&session) {
			return ErrIdle
		}
		var execution model.Execution
		if err = tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&execution, "id = ? AND session_id = ?", c.ExecutionID, session.ID).Error; err != nil {
			return err
		}
		if execution.Status != model.Queued || execution.OwnerID == nil || execution.TeamID == nil || *execution.OwnerID != scope.Owner || *execution.TeamID != scope.Team {
			return ErrIdle
		}
		now, err := dbNow(tx)
		if err != nil {
			return err
		}
		if accessErr != nil {
			denied = true
			return finishRows(tx, session, execution.ID, model.Cancelled, "Team access removed before execution", now)
		}
		var existing model.WorkerLease
		err = tx.Take(&existing, "execution_id = ?", execution.ID).Error
		if err == nil {
			return ErrIdle
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		lease := model.WorkerLease{ExecutionID: execution.ID, SessionID: session.ID, HolderID: s.holder, Fence: 1, Adapter: "demo", Phase: Starting, ExpiresAt: now.Add(s.ttl), Deadline: now.Add(s.timeout)}
		if err = tx.Create(&lease).Error; err != nil {
			return err
		}
		if err = tx.Model(&session).Update("status", model.Running).Error; err != nil {
			return err
		}
		if err = tx.Model(&execution).Updates(map[string]any{"status": model.Running, "started_at": now}).Error; err != nil {
			return err
		}
		if err = model.Event(tx, session.ID, execution.ID, "status", "Demo worker claimed execution"); err != nil {
			return err
		}
		out = Claim{Session: session, Execution: execution, Lease: lease}
		return nil
	})
	if err == nil && denied {
		return nil, ErrIdle
	}
	return &out, err
}

// Lock in session -> lease order, as Cancel locks the session first. All writes
// verify the execution, worker identity, fencing generation and DB-clock expiry.
func (s *Store) withLease(ctx context.Context, c *Claim, change func(*gorm.DB, model.Session, *model.WorkerLease, time.Time) error) error {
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
		if lease.Adapter != "demo" || lease.HolderID != s.holder || lease.Fence != c.Lease.Fence || lease.Phase == Terminal || !now.Before(lease.ExpiresAt) || session.RunnerMode != "shared" || (session.Status != model.Running && session.Status != model.CancelRequested) {
			return ErrStale
		}
		return change(tx, session, &lease, now)
	})
}
func stopReason(tx *gorm.DB, session model.Session, lease *model.WorkerLease, now time.Time) (string, error) {
	if session.Status == model.CancelRequested {
		return model.Cancelled, nil
	}
	scope, err := scopeOf(session)
	if err != nil {
		return "", err
	}
	err = scope.CheckMembership(tx.Session(&gorm.Session{NewDB: true}), false)
	if errors.Is(err, model.ErrTeamAccessDenied) {
		return model.Cancelled, nil
	}
	if err != nil {
		return "", err
	}
	if !now.Before(lease.Deadline) {
		return model.Failed, nil
	}
	return "", nil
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
		return tx.Model(l).Updates(map[string]any{"phase": Executing, "expires_at": now.Add(s.ttl)}).Error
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
		stop, err := stopReason(tx, session, l, now)
		if err != nil {
			return err
		}
		if stop != "" {
			result = stop
		}
		return tx.Model(l).Updates(map[string]any{"phase": Cleaning, "result": result, "expires_at": now.Add(s.ttl)}).Error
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
		stop, err := stopReason(tx, session, l, now)
		if err != nil {
			return err
		}
		if stop != "" {
			result = stop
		}
		if result != model.Succeeded && result != model.Failed && result != model.Cancelled {
			return errors.New("invalid final result")
		}
		if err = tx.Model(l).Updates(map[string]any{"phase": Terminal, "result": result}).Error; err != nil {
			return err
		}
		return finishRows(tx, session, c.Execution.ID, result, "Demo execution "+result, now)
	})
}
func finishRows(tx *gorm.DB, session model.Session, executionID uuid.UUID, status, message string, now time.Time) error {
	result := tx.Model(&model.Session{}).Where("id = ? AND status = ?", session.ID, session.Status).Update("status", status)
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
		if lease.Adapter != "demo" || lease.Phase == Terminal || now.Before(lease.ExpiresAt) || session.RunnerMode != "shared" || (session.Status != model.Running && session.Status != model.CancelRequested) {
			return ErrIdle
		}
		reason, err := stopReason(tx, session, &lease, now)
		if err != nil {
			return err
		}
		status := model.Failed
		if reason == model.Cancelled {
			status = model.Cancelled
		}
		// This is a new fencing generation. Do not retain an expired worker's result.
		if err = tx.Model(&lease).Updates(map[string]any{"phase": Terminal, "fence": gorm.Expr("fence + 1"), "holder_id": s.holder, "result": status}).Error; err != nil {
			return err
		}
		return finishRows(tx, session, c.ExecutionID, status, fmt.Sprintf("Abandoned demo execution reconciled (%s); no workload to clean up", status), now)
	})
}
