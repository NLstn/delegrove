package interactive

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
)

const (
	sessionEventLimit = 512
	ownerEventLimit   = 2048
	sessionByteLimit  = 16 << 20
	ownerByteLimit    = 64 << 20
	replayLimit       = 32
)

var (
	ErrConflict = errors.New("interactive source conflict")
	ErrCapacity = errors.New("interactive journal capacity reached")
	ErrDenied   = errors.New("interactive journal access denied")
)

// Journal deliberately has no public HTTP route. Its caller supplies the
// operation-specific authenticated workload / repository / owner guard. The
// callback runs under the same access-policy transaction before any lookup.
// Never supply scope or a guard based on raw runtime claims or client input.
type Journal struct {
	db             *gorm.DB
	keys           *Keyring
	resumeActivity ActivatedResumeActivityGuard
}

func NewJournal(db *gorm.DB, keys *Keyring) (*Journal, error) {
	if db == nil || keys == nil || len(keys.keys) == 0 {
		return nil, ErrUnavailable
	}
	return &Journal{db: db.Session(&gorm.Session{Logger: logger.Default.LogMode(logger.Silent)}), keys: keys}, nil
}

type LiveGuard func(*gorm.DB) (Scope, error)
type OwnerGuard func(*gorm.DB, model.Scope, uuid.UUID) error

type AppendResult struct {
	Sequence  int64
	Duplicate bool
}

type ReplayItem struct {
	Sequence int64
	Event    Event
}
type ReplayPage struct {
	ReplayFloor, LastSequence int64
	Items                     []ReplayItem
	Gap                       bool
}

func scrub(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrDenied):
		return ErrDenied
	case errors.Is(err, ErrConflict):
		return ErrConflict
	case errors.Is(err, ErrCapacity):
		return ErrCapacity
	case errors.Is(err, ErrAmbiguous):
		return ErrAmbiguous
	default:
		return ErrUnavailable
	}
}

// Maintain the existing global policy -> session -> lease lock order. That
// first row also serializes owner-wide storage caps across sessions. No
// external dispatch, network flush or provider action belongs in this tx.
func (j *Journal) transaction(ctx context.Context, fn func(*gorm.DB) error) error {
	return scrub(j.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if model.LockAccessPolicy(tx) != nil {
			return ErrUnavailable
		}
		return fn(tx)
	}))
}

func scopedSession(tx *gorm.DB, sessionID uuid.UUID, owner model.Scope, requireMembership bool) (model.Session, error) {
	var session model.Session
	if sessionID == uuid.Nil || owner.Local() || !owner.Valid() {
		return session, ErrDenied
	}
	if requireMembership && owner.CheckMembership(tx, false) != nil {
		return session, ErrDenied
	}
	if tx.Clauses(clause.Locking{Strength: "UPDATE"}).Select("id", "owner_id", "team_id", "status", "runner_mode", "execution_adapter", "execution_binding").Take(&session, "id = ? AND owner_id = ? AND team_id = ?", sessionID, owner.Owner, owner.Team).Error != nil ||
		session.OwnerID == nil || *session.OwnerID != owner.Owner || session.TeamID == nil || *session.TeamID != owner.Team || session.RunnerMode != "shared" || session.ExecutionAdapter != model.WorkspaceAdapter {
		return session, ErrDenied
	}
	return session, nil
}

func checkLiveScope(tx *gorm.DB, scope Scope, now time.Time) error {
	// Defense in depth: the trusted guard must also verify exact attested
	// workload/holder/ref, phase, pinned environment and upstream entitlement.
	// These independent DB checks prevent an accidentally stale scope from
	// appending, and no "running" state is manufactured by this journal.
	s, err := scopedSession(tx, scope.SessionID, model.Scope{Owner: scope.OwnerID, Team: scope.TeamID}, true)
	if err != nil || s.Status != model.Running {
		return ErrDenied
	}
	var lease model.WorkerLease
	if tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&lease, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ?", scope.ExecutionID, scope.SessionID, scope.OwnerID, scope.TeamID).Error != nil ||
		lease.Fence != scope.Fence || lease.Adapter != s.ExecutionAdapter || lease.Binding != s.ExecutionBinding || lease.Phase != "executing" || !now.Before(lease.ExpiresAt) || !now.Before(lease.Deadline) {
		return ErrDenied
	}
	var x model.Execution
	if tx.Select("id", "status", "finished_at").Take(&x, "id = ? AND session_id = ? AND owner_id = ? AND team_id = ?", scope.ExecutionID, scope.SessionID, scope.OwnerID, scope.TeamID).Error != nil || x.Status != model.Running || x.FinishedAt != nil {
		return ErrDenied
	}
	return nil
}

func cursor(tx *gorm.DB, sessionID uuid.UUID, owner model.Scope, create bool) (model.InteractiveCursor, error) {
	// Maintenance has no live scope. It must never create or rebind.
	if create {
		return model.InteractiveCursor{}, ErrDenied
	}
	return cursorForScope(tx, sessionID, owner, nil, false)
}

func scopedCursor(tx *gorm.DB, scope Scope, create bool) (model.InteractiveCursor, error) {
	if !scope.valid() {
		return model.InteractiveCursor{}, ErrDenied
	}
	return cursorForScope(tx, scope.SessionID, model.Scope{Owner: scope.OwnerID, Team: scope.TeamID}, &scope, create)
}

func cursorForScope(tx *gorm.DB, sessionID uuid.UUID, owner model.Scope, expected *Scope, create bool) (model.InteractiveCursor, error) {
	var c model.InteractiveCursor
	// This migration step permits exactly one root segment. A successor
	// is never created implicitly by a runtime or replay lookup. The
	// subsequent admission implementation must explicitly prove lineage.
	var rows []model.InteractiveCursor
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("session_id = ?", sessionID).Limit(2).Find(&rows).Error; err != nil {
		return c, ErrUnavailable
	}
	if len(rows) > 1 {
		return c, ErrDenied
	}
	if len(rows) == 1 {
		c = rows[0]
	} else {
		// An unmigrated/quarantined legacy row is not a new conversation.
		var count int64
		if tx.Model(&model.LegacyInteractiveCursor{}).Where("session_id = ?", sessionID).Count(&count).Error != nil {
			return c, ErrUnavailable
		}
		if count != 0 {
			return c, ErrDenied
		}
		// A missing cursor alongside retained data indicates inconsistent
		// storage, not a fresh stream. Never reset an existing sequence.
		for _, table := range []any{&model.InteractiveEvent{}, &model.InteractiveCommand{}, &model.InteractivePermission{}, &model.InteractiveFinish{}, &model.InteractiveNativeSession{}} {
			if tx.Model(table).Where("session_id = ?", sessionID).Count(&count).Error != nil || count != 0 {
				return c, ErrUnavailable
			}
		}
		c = model.InteractiveCursor{SessionID: sessionID, OwnerID: owner.Owner, TeamID: owner.Team, Ordinal: 1}
		if expected != nil {
			id := expected.ExecutionID
			c.ExecutionID = &id
			c.Fence = expected.Fence
		}
		if create && (expected == nil || tx.Create(&c).Error != nil) {
			return c, ErrUnavailable
		}
	}
	if c.OwnerID != owner.Owner || c.TeamID != owner.Team || c.Ordinal != 1 || c.PredecessorExecutionID != nil || c.CheckpointID != nil || c.OriginSequence != 0 || c.OriginCommandSequence != 0 || c.ReplayFloor < 0 || c.LastSequence < c.ReplayFloor || c.LastCommandSequence < 0 {
		return c, ErrDenied
	}
	if len(rows) != 0 && (c.ExecutionID == nil || *c.ExecutionID == uuid.Nil || c.Fence <= 0) {
		return c, ErrDenied
	}
	if expected != nil && (c.ExecutionID == nil || *c.ExecutionID != expected.ExecutionID || c.Fence != expected.Fence) {
		return c, ErrDenied
	}
	return c, nil
}

func toModel(r Record) model.InteractiveEvent {
	return model.InteractiveEvent{SessionID: r.Scope.SessionID, Sequence: r.Sequence, ExecutionID: r.Scope.ExecutionID, OwnerID: r.Scope.OwnerID, TeamID: r.Scope.TeamID, Fence: r.Scope.Fence, KeyID: r.Source.KeyID, SourceTag: r.Source.Value, ContentTag: r.ContentTag, CreatedMillis: r.CreatedMillis, ExpiresMillis: r.ExpiresMillis, CipherBytes: int64(len(r.Ciphertext)), Ciphertext: r.Ciphertext}
}
func fromModel(r model.InteractiveEvent) (Record, error) {
	if r.CipherBytes != int64(len(r.Ciphertext)) || r.CipherBytes <= 0 || r.CipherBytes > maxCiphertext {
		return Record{}, ErrUnavailable
	}
	return Record{Scope: Scope{r.SessionID, r.ExecutionID, r.OwnerID, r.TeamID, r.Fence}, Sequence: r.Sequence, Source: Tag{r.KeyID, r.SourceTag}, ContentTag: r.ContentTag, CreatedMillis: r.CreatedMillis, ExpiresMillis: r.ExpiresMillis, Ciphertext: r.Ciphertext}, nil
}

func (j *Journal) capacity(tx *gorm.DB, scope Scope, size int64) error {
	for _, bucket := range []struct {
		where                 string
		id                    uuid.UUID
		countLimit, byteLimit int64
	}{
		{"owner_id = ?", scope.OwnerID, ownerEventLimit, ownerByteLimit}, {"session_id = ?", scope.SessionID, sessionEventLimit, sessionByteLimit},
	} {
		var usage struct{ Count, Bytes int64 }
		if tx.Model(&model.InteractiveEvent{}).Where(bucket.where, bucket.id).Select("COUNT(*) AS count, COALESCE(SUM(cipher_bytes),0) AS bytes").Scan(&usage).Error != nil || usage.Count < 0 || usage.Bytes < 0 {
			return ErrUnavailable
		}
		if usage.Count >= bucket.countLimit || size > bucket.byteLimit-usage.Bytes {
			return ErrCapacity
		}
	}
	return nil
}

// AppendCompleted is transactionally idempotent on an immutable namespaced
// source ID. The guard must come from the trusted private ingress, never a
// runtime event; a different content under that source fails closed. Source
// dedupe covers retained old keys, current running execution and fence.
func (j *Journal) AppendCompleted(ctx context.Context, guard LiveGuard, source string, parts []string, canaries [][]byte) (AppendResult, error) {
	var out AppendResult
	if guard == nil || !validOpaqueID(source) {
		return out, ErrDenied
	}
	err := j.transaction(ctx, func(tx *gorm.DB) error {
		scope, err := guard(tx)
		if err != nil || !scope.valid() {
			return ErrDenied
		}
		now, err := capacity.Now(tx)
		if err != nil {
			return ErrUnavailable
		}
		if err = checkLiveScope(tx, scope, now); err != nil {
			return err
		}
		c, err := j.activityCursor(tx, scope, true)
		if err != nil {
			return err
		}
		tags, err := j.keys.SourceTags(scope, source)
		if err != nil {
			return err
		}
		// Key retirement while a row is retained makes safe dedupe
		// impossible. Do not silently treat an old source as new.
		var retainedKeys []string
		if tx.Model(&model.InteractiveEvent{}).Where("session_id = ?", scope.SessionID).Distinct("key_id").Pluck("key_id", &retainedKeys).Error != nil {
			return ErrUnavailable
		}
		for _, id := range retainedKeys {
			if _, ok := j.keys.keys[id]; !ok {
				return ErrUnavailable
			}
		}
		if j.resumeActivity != nil {
			if err := j.rejectPredecessorEventSource(tx, scope, c, source); err != nil {
				return err
			}
		}
		values := make([]string, 0, len(tags))
		for _, tag := range tags {
			values = append(values, tag.Value)
		}
		var matches []model.InteractiveEvent
		if tx.Where("session_id = ? AND execution_id = ? AND owner_id = ? AND team_id = ? AND fence = ? AND source_tag IN ?", scope.SessionID, scope.ExecutionID, scope.OwnerID, scope.TeamID, scope.Fence, values).Limit(2).Find(&matches).Error != nil {
			return ErrUnavailable
		}
		if len(matches) > 1 {
			return ErrUnavailable
		}
		if len(matches) == 1 {
			r, err := fromModel(matches[0])
			if err != nil || r.Sequence <= c.ReplayFloor || r.Sequence > c.LastSequence {
				return ErrUnavailable
			}
			if !j.keys.MatchesCompletedText(r, scope, source, parts, now) {
				return ErrConflict
			}
			out = AppendResult{r.Sequence, true}
			return nil
		}
		if err = j.activityAllowsNew(tx, scope, c); err != nil {
			return err
		}
		if c.LastSequence == math.MaxInt64 {
			return ErrUnavailable
		}
		r, err := j.keys.SealCompletedText(scope, c.LastSequence+1, source, now, now.Add(time.Duration(maxRetention)*time.Millisecond), parts, canaries)
		if err != nil {
			return err
		}
		if err = j.capacity(tx, scope, int64(len(r.Ciphertext))); err != nil {
			return err
		}
		row := toModel(r)
		if tx.Create(&row).Error != nil {
			return ErrUnavailable
		}
		res := tx.Model(&model.InteractiveCursor{}).Where("session_id = ? AND owner_id = ? AND team_id = ? AND execution_id = ? AND fence = ? AND last_sequence = ? AND replay_floor = ?", c.SessionID, c.OwnerID, c.TeamID, scope.ExecutionID, scope.Fence, c.LastSequence, c.ReplayFloor).UpdateColumn("last_sequence", r.Sequence)
		if res.Error != nil || res.RowsAffected != 1 {
			return ErrUnavailable
		}
		out = AppendResult{r.Sequence, false}
		return nil
	})
	if err != nil {
		return AppendResult{}, err
	}
	return out, nil
}

// Replay creates a bounded authorized snapshot, not an SSE connection. The
// caller must provide a current repository/access guard on every batch and
// recheck authorization before delivery; do not hold tx across a network write.
// Replay requires the exact independently authorized execution/fence even
// while the old cursor is session-scoped. A mixed history stays unavailable
// until explicit immutable execution segments are introduced. A caller
// cannot authorize an older segment by presenting a later session scope.
func (j *Journal) Replay(ctx context.Context, scope Scope, after int64, guard OwnerGuard) (ReplayPage, error) {
	var out ReplayPage
	if after < 0 || guard == nil || !scope.valid() {
		return out, ErrDenied
	}
	owner := model.Scope{Owner: scope.OwnerID, Team: scope.TeamID}
	sessionID := scope.SessionID
	err := j.transaction(ctx, func(tx *gorm.DB) error {
		if _, err := scopedSession(tx, sessionID, owner, true); err != nil {
			return err
		}
		if guard(tx, owner, sessionID) != nil {
			return ErrDenied
		}
		c, err := scopedCursor(tx, scope, false)
		if err != nil {
			return err
		}
		// A session-wide legacy cursor may contain more than one historical
		// execution or fence. Detect that before opening ciphertext or
		// returning replay metadata, even if the caller's after position
		// would skip the foreign row.
		var foreign int64
		if tx.Model(&model.InteractiveEvent{}).Where("session_id = ? AND (execution_id <> ? OR fence <> ? OR owner_id <> ? OR team_id <> ?)", sessionID, scope.ExecutionID, scope.Fence, scope.OwnerID, scope.TeamID).Count(&foreign).Error != nil || foreign != 0 {
			return ErrDenied
		}
		out.ReplayFloor, out.LastSequence = c.ReplayFloor, c.LastSequence
		if after > c.LastSequence {
			return ErrConflict
		}
		if after < c.ReplayFloor {
			out.Gap = true
			return nil
		}
		now, err := capacity.Now(tx)
		if err != nil {
			return ErrUnavailable
		}
		var rows []model.InteractiveEvent
		if tx.Where("session_id = ? AND owner_id = ? AND team_id = ? AND execution_id = ? AND fence = ? AND sequence > ?", sessionID, owner.Owner, owner.Team, scope.ExecutionID, scope.Fence, after).Order("sequence").Limit(replayLimit).Find(&rows).Error != nil {
			return ErrUnavailable
		}
		next := after
		for _, row := range rows {
			if next == math.MaxInt64 || row.Sequence != next+1 || row.Sequence > c.LastSequence {
				return ErrUnavailable
			}
			r, err := fromModel(row)
			if err != nil {
				return err
			}
			if now.UnixMilli() >= r.ExpiresMillis {
				// Do not open expired data, invent a cursor, or silently
				// omit a gap. Wait for explicit contiguous pruning.
				out.Items = nil
				out.Gap = true
				return nil
			}
			if r.Scope != scope {
				return ErrDenied
			}
			event, err := j.keys.Open(scope, r, now)
			if err != nil {
				return err
			}
			out.Items = append(out.Items, ReplayItem{row.Sequence, event})
			next = row.Sequence
		}
		if len(rows) < replayLimit && next != c.LastSequence {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return ReplayPage{}, err
	}
	return out, nil
}

// PruneExpired is a bounded trusted maintenance primitive. It never deletes
// the cursor and only removes an expired contiguous prefix from a terminal
// session with no live lease. It is not exposed through the owner API.
func (j *Journal) PruneExpired(ctx context.Context, owner model.Scope, sessionID uuid.UUID) (int, error) {
	deleted := 0
	err := j.transaction(ctx, func(tx *gorm.DB) error {
		session, err := scopedSession(tx, sessionID, owner, false)
		if err != nil {
			return err
		}
		if session.Status != model.Succeeded && session.Status != model.Failed && session.Status != model.Cancelled {
			return ErrDenied
		}
		var active int64
		if tx.Model(&model.WorkerLease{}).Where("session_id = ? AND phase <> ?", sessionID, "terminal").Count(&active).Error != nil || active != 0 {
			return ErrDenied
		}
		c, err := cursor(tx, sessionID, owner, false)
		if err != nil {
			return err
		}
		now, err := capacity.Now(tx)
		if err != nil {
			return ErrUnavailable
		}
		var rows []model.InteractiveEvent
		if tx.Select("session_id", "sequence", "owner_id", "team_id", "expires_millis").Where("session_id = ? AND owner_id = ? AND team_id = ? AND execution_id = ? AND fence = ? AND sequence > ?", sessionID, owner.Owner, owner.Team, c.ExecutionID, c.Fence, c.ReplayFloor).Order("sequence").Limit(replayLimit).Find(&rows).Error != nil {
			return ErrUnavailable
		}
		floor := c.ReplayFloor
		for _, row := range rows {
			if floor == math.MaxInt64 || row.Sequence != floor+1 || row.Sequence > c.LastSequence || row.ExpiresMillis <= 0 {
				return ErrUnavailable
			}
			if row.ExpiresMillis > now.UnixMilli() {
				break
			}
			floor = row.Sequence
		}
		if len(rows) == 0 && c.ReplayFloor != c.LastSequence {
			return ErrUnavailable
		}
		if floor == c.ReplayFloor {
			return nil
		}
		res := tx.Where("session_id = ? AND owner_id = ? AND team_id = ? AND execution_id = ? AND fence = ? AND sequence > ? AND sequence <= ? AND expires_millis <= ?", sessionID, owner.Owner, owner.Team, c.ExecutionID, c.Fence, c.ReplayFloor, floor, now.UnixMilli()).Delete(&model.InteractiveEvent{})
		if res.Error != nil || res.RowsAffected != floor-c.ReplayFloor {
			return ErrUnavailable
		}
		update := tx.Model(&model.InteractiveCursor{}).Where("session_id = ? AND owner_id = ? AND team_id = ? AND execution_id = ? AND fence = ? AND replay_floor = ? AND last_sequence = ?", sessionID, owner.Owner, owner.Team, c.ExecutionID, c.Fence, c.ReplayFloor, c.LastSequence).UpdateColumn("replay_floor", floor)
		if update.Error != nil || update.RowsAffected != 1 {
			return ErrUnavailable
		}
		deleted = int(res.RowsAffected)
		return nil
	})
	if err != nil {
		return 0, err
	}
	return deleted, nil
}
