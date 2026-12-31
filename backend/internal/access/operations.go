package access

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
)

var ErrOperationsUnavailable = errors.New("operations reporting is unavailable")

// Operations returns the fixed non-identifying database aggregate. The
// runtime identity is not given table-level permissions to make this work.
// A deployment without the opt-in aggregate grant must not silently fall
// back to selecting individual records or presenting missing data as zero.
func (s *Store) Operations(ctx context.Context, actor uuid.UUID) (model.OperationsSnapshot, error) {
	var snapshot model.OperationsSnapshot
	if actor == uuid.Nil {
		return snapshot, ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	db := s.db.WithContext(ctx)
	authorized := func() bool {
		user, err := activeUser(db, actor)
		return err == nil && user.PlatformAdmin
	}
	if !authorized() {
		return snapshot, ErrDenied
	}
	if db.Dialector.Name() != "postgres" {
		return snapshot, ErrOperationsUnavailable
	}
	result := db.Raw("SELECT * FROM operator_operations").Scan(&snapshot)
	if result.Error != nil || result.RowsAffected != 1 || snapshot.ObservedAt.IsZero() || snapshot.WindowFrom.IsZero() {
		return model.OperationsSnapshot{}, ErrOperationsUnavailable
	}
	// Recheck after the potentially costly snapshot, without holding the
	// global mutation/admission lock while aggregating operational history.
	if !authorized() {
		return model.OperationsSnapshot{}, ErrDenied
	}
	return snapshot, nil
}
