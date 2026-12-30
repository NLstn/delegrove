package artifact

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	"github.com/nlstn/delegrove/backend/internal/model"
)

// PublicationWorker is a bounded private background scanner for explicitly
// approved operations. Its PostgreSQL session advisory lock is coordination
// only; the actual claim, login, plan and step journals remain authority.
// Use a direct/session-affine PostgreSQL connection, not transaction pooling.
type PublicationWorker struct {
	p            *PublicationProcessor
	mu           sync.Mutex
	cursorMillis int64
	cursorID     uuid.UUID
	cooldown     map[uuid.UUID]time.Time
}

func NewPublicationWorker(p *PublicationProcessor) (*PublicationWorker, error) {
	if p == nil || p.store == nil || p.store.role != model.PublicationPublisher || p.store.results.db.Dialector.Name() != "postgres" {
		return nil, ErrArtifactUnavailable
	}
	db, e := p.store.results.db.DB()
	if e != nil || db.Stats().MaxOpenConnections == 1 {
		return nil, ErrArtifactUnavailable
	}
	return &PublicationWorker{p: p, cooldown: map[uuid.UUID]time.Time{}}, nil
}

type publicationCandidate struct {
	ExecutionID, RequestID, OwnerID, TeamID uuid.UUID
	CreatedMillis                           int64
}

func (w *PublicationWorker) candidates(ctx context.Context) ([]publicationCandidate, error) {
	db := w.p.store.results.db.WithContext(ctx)
	now, e := capacity.Now(db)
	if e != nil {
		return nil, ErrArtifactUnavailable
	}
	var rows []publicationCandidate
	w.mu.Lock()
	millis, id := w.cursorMillis, w.cursorID
	w.mu.Unlock()
	// Do not consume a new request for an already claimed result and don't
	// keep reprocessing a final provider receipt. Every candidate is only a
	// hint intentionally untrusted until scoped load/claim/authorization.
	e = db.Raw(`SELECT a.execution_id,a.request_id,a.owner_id,a.team_id,a.created_millis
 FROM publication_approvals a LEFT JOIN publication_operations o ON o.execution_id=a.execution_id
 WHERE a.created_millis<=? AND a.expires_millis>?
 AND (o.execution_id IS NULL OR (o.request_id=a.request_id AND NOT EXISTS (
   SELECT 1 FROM publication_step_receipts r WHERE r.execution_id=a.execution_id AND r.request_id=a.request_id AND r.kind='pull')))
 AND (a.created_millis>? OR (a.created_millis=? AND a.request_id>?))
 ORDER BY a.created_millis,a.request_id LIMIT 32`, now.UnixMilli(), now.UnixMilli(), millis, millis, id).Scan(&rows).Error
	if e != nil {
		return nil, ErrArtifactUnavailable
	}
	w.mu.Lock()
	if len(rows) == 0 {
		w.cursorMillis, w.cursorID = 0, uuid.Nil
	}
	for req, until := range w.cooldown {
		if !now.Before(until) {
			delete(w.cooldown, req)
		}
	}
	w.mu.Unlock()
	return rows, nil
}
func (w *PublicationWorker) advance(c publicationCandidate) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.cursorMillis, w.cursorID = c.CreatedMillis, c.RequestID
}
func (w *PublicationWorker) ready(id uuid.UUID) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return !time.Now().Before(w.cooldown[id])
}
func (w *PublicationWorker) deferCandidate(id uuid.UUID) {
	w.mu.Lock()
	defer w.mu.Unlock()
	// Fixed memory bound. Old entries are short lived beyond a scan cycle.
	if len(w.cooldown) >= 256 {
		for k := range w.cooldown {
			delete(w.cooldown, k)
			break
		}
	}
	w.cooldown[id] = time.Now().Add(20 * time.Second)
}

// Hold an advisory lock on a dedicated database/sql connection. No SQL row
// or policy transaction is held across provider HTTP. Discard the connection
// if acquisition/unlock is ambiguous so a pooled session cannot leak a lock.
func publicationWorkerLock(ctx context.Context, db *sql.DB, id uuid.UUID) (func(), bool, error) {
	conn, e := db.Conn(ctx)
	if e != nil {
		return nil, false, ErrArtifactUnavailable
	}
	discard := func() { _ = conn.Raw(func(any) error { return driver.ErrBadConn }) }
	var locked bool
	e = conn.QueryRowContext(ctx, "SELECT pg_try_advisory_lock(hashtext('delegrove-publication:'||current_schema()), hashtext($1))", id.String()).Scan(&locked)
	if e != nil {
		discard()
		_ = conn.Close()
		return nil, false, ErrArtifactUnavailable
	}
	if !locked {
		_ = conn.Close()
		return nil, false, nil
	}
	release := func() {
		c, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		var ok bool
		if e := conn.QueryRowContext(c, "SELECT pg_advisory_unlock(hashtext('delegrove-publication:'||current_schema()), hashtext($1))", id.String()).Scan(&ok); e != nil || !ok {
			discard()
		}
		_ = conn.Close()
	}
	return release, true, nil
}

// RunOne processes at most one candidate. A lost provider reply retains
// its exact committed intent; later scans may re-read it but the journal
// never grants a second POST. Current/expired/revoked approvals never regain
// a lifetime. Errors are fixed categories, not provider payloads or secrets.
func (w *PublicationWorker) RunOne(ctx context.Context) (bool, error) {
	if w == nil || w.p == nil {
		return false, ErrArtifactUnavailable
	}
	rows, e := w.candidates(ctx)
	if e != nil {
		return false, e
	}
	sqlDB, e := w.p.store.results.db.DB()
	if e != nil {
		return false, ErrArtifactUnavailable
	}
	for _, c := range rows {
		w.advance(c)
		if !w.ready(c.RequestID) {
			continue
		}
		scope := model.Scope{Owner: c.OwnerID, Team: c.TeamID}
		if !scope.Valid() || scope.Local() || c.ExecutionID == uuid.Nil || c.RequestID == uuid.Nil {
			continue
		}
		release, locked, e := publicationWorkerLock(ctx, sqlDB, c.ExecutionID)
		if e != nil {
			return false, e
		}
		if !locked {
			continue
		}
		processed, err := func() (bool, error) {
			defer release()
			if _, _, e := w.p.load(ctx, scope, c.ExecutionID, c.RequestID); e != nil {
				if errors.Is(e, ErrArtifactDenied) || errors.Is(e, ErrPublicationClaimed) {
					return false, nil
				}
				return false, ErrArtifactUnavailable
			}
			_, e := w.p.process(ctx, scope, c.ExecutionID, c.RequestID)
			switch {
			case e == nil:
				return true, nil
			case errors.Is(e, ErrArtifactDenied):
				return true, ErrArtifactDenied
			case errors.Is(e, ErrPublicationClaimed) || errors.Is(e, ErrPublicationConflict):
				return true, ErrPublicationConflict
			case errors.Is(e, ErrPublicationUncertain):
				return true, ErrPublicationUncertain
			default:
				return true, ErrArtifactUnavailable
			}
		}()
		if err != nil || !processed {
			w.deferCandidate(c.RequestID)
		}
		if processed || err != nil {
			return processed, err
		}
	}
	return false, nil
}
