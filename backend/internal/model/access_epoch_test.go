package model

import (
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestAccessEpochMigrationFencesLegacyEvidence(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "legacy.db")), &gorm.Config{})
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(err)
	// Model only the old access counter. Legacy receipts never exceeded it.
	must(db.AutoMigrate(&AccessPolicy{}))
	must(db.Create(&AccessPolicy{ID: 1, Revision: 41}).Error)
	must(Migrate(db))
	scope := Scope{Owner: uuid.New(), Team: uuid.New()}
	epoch := func(s Scope) uint64 {
		t.Helper()
		var value uint64
		must(db.Transaction(func(tx *gorm.DB) error {
			if err := LockAccessPolicy(tx); err != nil {
				return err
			}
			value, err = s.AccessEpoch(tx)
			return err
		}))
		return value
	}
	if got := epoch(scope); got != 42 {
		t.Fatalf("legacy migration did not fence all old revisions, got %d", got)
	}
	must(Migrate(db))
	if got := epoch(scope); got != 42 {
		t.Fatalf("idempotent migration invalidated current evidence, got %d", got)
	}
	// An unrelated write increments the serialization sequence but not
	// the scope's authorization epoch.
	must(db.Model(&AccessPolicy{}).Where("id = ?", 1).UpdateColumn("revision", gorm.Expr("revision+1")).Error)
	if got := epoch(scope); got != 42 {
		t.Fatalf("bare sequence advance invalidated scope: %d", got)
	}
	must(AdvanceGlobalAccessEpoch(db))
	if got := epoch(scope); got != 44 {
		t.Fatalf("explicit global invalidation not observed: %d", got)
	}
	must(db.Delete(&AccessEpoch{}, "key = ?", globalEpochKey).Error)
	if _, err := scope.AccessEpoch(db); err == nil {
		t.Fatal("missing global floor accepted")
	}
}

func TestAccessEpochMigrationRejectsInconsistentLegacyFloor(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "inconsistent.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err = db.AutoMigrate(&AccessPolicy{}, &InferenceTicket{}); err != nil {
		t.Fatal(err)
	}
	if err = db.Create(&AccessPolicy{ID: 1, Revision: 7}).Error; err != nil {
		t.Fatal(err)
	}
	// Simulate an inconsistent restore: a previously issued receipt is
	// at the would-be new epoch. Never let it become valid by coincidence.
	if err = db.Create(&InferenceTicket{Digest: "legacy-fixture", AccessRevision: 8}).Error; err != nil {
		t.Fatal(err)
	}
	if err = Migrate(db); err == nil {
		t.Fatal("migration accepted legacy evidence at the new floor")
	}
	var policy AccessPolicy
	if err = db.Take(&policy, "id = ?", 1).Error; err != nil || policy.Revision != 7 {
		t.Fatalf("failed migration advanced sequence: %d %v", policy.Revision, err)
	}
	scope := Scope{Owner: uuid.New(), Team: uuid.New()}
	if _, err = scope.AccessEpoch(db); err == nil {
		t.Fatal("failed migration established usable epoch")
	}
}
