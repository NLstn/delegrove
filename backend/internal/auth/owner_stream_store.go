package auth

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

const (
	ownerLeaseTTL      = 45 * time.Second
	ownerLeaseMargin   = time.Second
	ownerLeaseLimit    = 64
	ownerLeaseDBBudget = 3 * time.Second
)

// The process-local gate still protects its private client connection pool.
// This separate private lease prevents another API replica from taking the
// same owner's slot, regardless of team or transport. It grants no access to
// a transcript. Recheck the existing owner authorization on every read/write.
type ownerStreamStore struct{ db *gorm.DB }

type ownerStreamLease struct {
	store         *ownerStreamStore
	owner, holder uuid.UUID
	until         time.Time // conservative process-monotonic deadline, not DB wall time
}

func newOwnerStreamStore(db *gorm.DB) (*ownerStreamStore, error) {
	if db == nil || model.CheckManagedManagementRole(db) != nil {
		return nil, interactive.ErrUnavailable
	}
	var allowed bool
	if e := db.Raw(`SELECT has_table_privilege(current_user,'owner_stream_leases','SELECT')
 AND has_table_privilege(current_user,'owner_stream_leases','INSERT')
 AND has_table_privilege(current_user,'owner_stream_leases','UPDATE')
 AND has_table_privilege(current_user,'owner_stream_leases','DELETE')
 AND NOT has_table_privilege(current_user,'owner_stream_leases','TRUNCATE,TRIGGER,MAINTAIN')
 AND NOT has_any_column_privilege(current_user,'owner_stream_leases','REFERENCES')`).Scan(&allowed).Error; e != nil || !allowed {
		return nil, interactive.ErrUnavailable
	}
	return &ownerStreamStore{db: db.Session(&gorm.Session{Logger: logger.Discard})}, nil
}

func (s *ownerStreamStore) acquire(ctx context.Context, owner uuid.UUID) (*ownerStreamLease, error) {
	if owner == uuid.Nil || ctx.Err() != nil {
		return nil, interactive.ErrUnavailable
	}
	holder, e := uuid.NewRandom()
	if e != nil {
		return nil, interactive.ErrUnavailable
	}
	start := time.Now()
	bounded, cancel := context.WithTimeout(ctx, ownerLeaseDBBudget)
	defer cancel()
	var busy bool
	e = s.db.WithContext(bounded).Transaction(func(tx *gorm.DB) error {
		// Serialize only the short reservation operation, not polling or I/O.
		if e := tx.Exec("SELECT pg_advisory_xact_lock(hashtext('delegrove-owner-streams'),hashtext(current_schema()))").Error; e != nil {
			return e
		}
		if e := tx.Exec("DELETE FROM owner_stream_leases WHERE expires_at<=clock_timestamp()").Error; e != nil {
			return e
		}
		var count int64
		if e := tx.Model(&model.OwnerStreamLease{}).Count(&count).Error; e != nil {
			return e
		}
		if count >= ownerLeaseLimit {
			busy = true
			return nil
		}
		r := tx.Exec(`INSERT INTO owner_stream_leases(owner_id,holder_id,expires_at) VALUES (?,?,clock_timestamp()+(? * interval '1 second')) ON CONFLICT(owner_id) DO NOTHING`, owner, holder, int(ownerLeaseTTL/time.Second))
		busy = r.RowsAffected == 0
		return r.Error
	})
	if e != nil || bounded.Err() != nil {
		return nil, interactive.ErrUnavailable
	}
	if busy {
		return nil, interactive.ErrCapacity
	}
	return &ownerStreamLease{store: s, owner: owner, holder: holder, until: start.Add(ownerLeaseTTL - ownerLeaseMargin)}, nil
}

// Renewal is deliberately conditional on still owning a live lease. It never
// recreates expired rows, extends a lost holder, or holds a transaction across
// private HTTP. Bound local writes by the conservative monotonic deadline;
// a process pause or lost DB response cannot safely extend that deadline.
func (l *ownerStreamLease) renew(ctx context.Context) error {
	if l == nil || !time.Now().Before(l.until) || ctx.Err() != nil {
		return interactive.ErrUnavailable
	}
	start := time.Now()
	bounded, cancel := context.WithDeadline(ctx, earlierOwnerDeadline(l.until, start.Add(ownerLeaseDBBudget)))
	defer cancel()
	r := l.store.db.WithContext(bounded).Exec(`UPDATE owner_stream_leases SET expires_at=clock_timestamp()+(? * interval '1 second') WHERE owner_id=? AND holder_id=? AND expires_at>clock_timestamp()`, int(ownerLeaseTTL/time.Second), l.owner, l.holder)
	if r.Error != nil || r.RowsAffected != 1 || bounded.Err() != nil || !time.Now().Before(l.until) {
		return interactive.ErrUnavailable
	}
	l.until = start.Add(ownerLeaseTTL - ownerLeaseMargin)
	return nil
}

func (l *ownerStreamLease) release() {
	if l == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), ownerLeaseDBBudget)
	defer cancel()
	// Never retire a replacement acquired by a different replica.
	_ = l.store.db.WithContext(ctx).Where("owner_id=? AND holder_id=?", l.owner, l.holder).Delete(&model.OwnerStreamLease{}).Error
}

func earlierOwnerDeadline(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
