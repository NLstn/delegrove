package model

import (
	"errors"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// AccessEpoch is private authorization state, not the audit history. All
// revisions come from the same serialized AccessPolicy counter. Tombstones
// survive removal/recreation of memberships. No token, role or credential is
// stored here, and restricted workers/controllers have read-only access.
type AccessEpoch struct {
	Key      string `gorm:"primaryKey;size:100"`
	Revision uint64 `gorm:"not null"`
}

func (AccessEpoch) TableName() string { return "access_epochs" }

const globalEpochKey = "global"

var errAccessEpoch = errors.New("authorization epoch unavailable")

func accessEpochKey(owner, team uuid.UUID) (string, error) {
	if owner == uuid.Nil {
		if team == uuid.Nil {
			return globalEpochKey, nil
		}
		return "", errAccessEpoch
	}
	if team == uuid.Nil {
		return "user:" + owner.String(), nil
	}
	return "scope:" + owner.String() + ":" + team.String(), nil
}

// AccessEpoch reads the exact scope's current authorization revision. The
// caller must already hold the global policy lock and check live membership
// where required. Cleanup can read the epoch even for a removed member.
// Missing global evidence is an error, never a fallback to an old revision.
func (s Scope) AccessEpoch(tx *gorm.DB) (uint64, error) {
	if !s.Valid() || s.Local() {
		return 0, errAccessEpoch
	}
	scope, _ := accessEpochKey(s.Owner, s.Team)
	user, _ := accessEpochKey(s.Owner, uuid.Nil)
	var rows []AccessEpoch
	if err := tx.Where("key IN ?", []string{globalEpochKey, user, scope}).Find(&rows).Error; err != nil {
		return 0, errAccessEpoch
	}
	var revision uint64
	global := false
	for _, row := range rows {
		if row.Key == globalEpochKey {
			global = true
		}
		revision = max(revision, row.Revision)
	}
	if !global {
		return 0, errAccessEpoch
	}
	return revision, nil
}

// StampAccessEpoch invalidates a scope, an account's scopes, or all scopes
// (both IDs nil). Call only inside a trusted access-change transaction after
// acquiring the lock AND advancing AccessPolicy.Revision. The shared counter
// makes max(global, account, scope) monotonic across different mutations.
func StampAccessEpoch(tx *gorm.DB, owner, team uuid.UUID) error {
	key, err := accessEpochKey(owner, team)
	if err != nil {
		return err
	}
	var policy AccessPolicy
	if err = tx.Select("id", "revision").Take(&policy, "id = ?", 1).Error; err != nil || policy.Revision == 0 {
		return errAccessEpoch
	}
	var global AccessEpoch
	if err = tx.Take(&global, "key = ?", globalEpochKey).Error; err != nil || global.Revision > policy.Revision {
		return errAccessEpoch
	}
	// A backwards counter must never lower a durable tombstone; reject it.
	var previous AccessEpoch
	err = tx.Take(&previous, "key = ?", key).Error
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) || err == nil && previous.Revision > policy.Revision {
		return errAccessEpoch
	}
	return tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "key"}}, DoUpdates: clause.AssignmentColumns([]string{"revision"})}).Create(&AccessEpoch{Key: key, Revision: policy.Revision}).Error
}

// AdvanceGlobalAccessEpoch is an explicit trusted, transactionally serialized
// invalidation for an installation-wide policy transition. It must not be
// called by controller/worker credentials (their epoch rows are read-only).
func AdvanceGlobalAccessEpoch(tx *gorm.DB) error {
	return tx.Transaction(func(db *gorm.DB) error {
		if err := LockAccessPolicy(db); err != nil {
			return err
		}
		if err := db.Model(&AccessPolicy{}).Where("id = ?", 1).UpdateColumn("revision", gorm.Expr("revision + 1")).Error; err != nil {
			return err
		}
		return StampAccessEpoch(db, uuid.Nil, uuid.Nil)
	})
}

// initAccessEpoch is idempotent on an already migrated database. When
// introducing scoped epochs into an older database, advance beyond every
// formerly issued global revision before creating the durable global floor.
// All old grants/workspaces stay denied for new operations, but can clean up.
// This also fences old SQLite databases and never requires a live worker.
func initAccessEpoch(db *gorm.DB) error {
	return db.Transaction(func(tx *gorm.DB) error {
		var global AccessEpoch
		err := tx.Take(&global, "key = ?", globalEpochKey).Error
		if err == nil {
			return nil
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		var policy AccessPolicy
		err = tx.Take(&policy, "id = ?", 1).Error
		if err == nil {
			if err = LockAccessPolicy(tx); err != nil {
				return err
			}
			// A concurrent initializer may have completed before the lock.
			if err = tx.Take(&global, "key = ?", globalEpochKey).Error; err == nil {
				return nil
			}
			if !errors.Is(err, gorm.ErrRecordNotFound) {
				return err
			}
			if err = tx.Model(&AccessPolicy{}).Where("id = ?", 1).UpdateColumn("revision", gorm.Expr("revision + 1")).Error; err != nil {
				return err
			}
			if err = tx.Select("id", "revision").Take(&policy, "id = ?", 1).Error; err != nil || policy.Revision == 0 {
				return errAccessEpoch
			}
		} else if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		// Verify the migration floor, including unusual restored/inconsistent
		// databases. Every legacy evidence revision must be lower. In a
		// fresh database the floor is zero and none of these rows exists.
		for _, evidence := range []any{&ConnectionGrant{}, &InferenceTicket{}, &SourceStageReceipt{}, &ExecutionWorkspace{}} {
			var count int64
			if err = tx.Model(evidence).Where("access_revision >= ?", policy.Revision).Count(&count).Error; err != nil || count != 0 {
				return errAccessEpoch
			}
		}
		var newerEpochs int64
		if err = tx.Model(&AccessEpoch{}).Where("revision >= ?", policy.Revision).Count(&newerEpochs).Error; err != nil || newerEpochs != 0 {
			return errAccessEpoch
		}
		return tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&AccessEpoch{Key: globalEpochKey, Revision: policy.Revision}).Error
	})
}
