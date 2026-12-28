package leaseworker

import (
	"testing"
	"time"

	"github.com/nlstn/delegrove/backend/internal/sandbox/verification"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestDisposableWorkspaceWorkerRequiresActualVerification(t *testing.T) {
	db, e := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if e != nil {
		t.Fatal(e)
	}
	pool, e := db.DB()
	if e != nil {
		t.Fatal(e)
	}
	defer pool.Close()
	for _, v := range []*verification.Verified{nil, {}} {
		if w, e := NewDisposableWorkspaceWorker(t.Context(), db, DisposableWorkspaceOptions{Verification: v, LeaseTTL: time.Minute, RuntimeTimeout: time.Minute}); e == nil || w != nil {
			t.Fatal("static verification accepted")
		}
	}
	var empty DisposableWorkspaceWorker
	if e = empty.Run(t.Context()); e == nil {
		t.Fatal("unconfigured worker loop ran")
	}
	if e = empty.Close(); e != nil {
		t.Fatal(e)
	}
}
