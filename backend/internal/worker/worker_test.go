package worker

import (
	"bytes"
	"context"
	"errors"
	"log"
	"path/filepath"
	"testing"
	"time"

	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type recordingRunner struct{ calls int }

func (r *recordingRunner) Mode() string { return "demo" }
func (r *recordingRunner) Run(_ context.Context, _ model.Session, _ model.Execution, emit func(string)) error {
	r.calls++
	emit("simulated")
	return nil
}

func TestLocalWorkerIdleAndScope(t *testing.T) {
	var logs bytes.Buffer
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "local.db")), &gorm.Config{Logger: logger.New(log.New(&logs, "", 0), logger.Config{LogLevel: logger.Error})})
	if err != nil {
		t.Fatal(err)
	}
	sql, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	sql.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = sql.Close() })
	if err := model.Migrate(db); err != nil {
		t.Fatal(err)
	}
	profile := model.Profile{ID: model.ID(), Name: "local", Model: "demo", Version: 1}
	if err := db.Create(&profile).Error; err != nil {
		t.Fatal(err)
	}
	owner, team := model.ID(), model.ID()
	for _, session := range []model.Session{
		{ID: model.ID(), ProfileID: profile.ID, OwnerID: &owner, TeamID: &team, RunnerMode: "shared", Status: model.Queued},
		// Inconsistent imported data must not be claimed by the local adapter.
		{ID: model.ID(), ProfileID: profile.ID, OwnerID: &owner, TeamID: &team, RunnerMode: "demo", Status: model.Queued},
	} {
		// Construct isolated persistence fixtures without the normal admission
		// hook, including an intentionally inconsistent imported row.
		if err := db.Session(&gorm.Session{SkipHooks: true}).Create(&session).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Create(&model.Execution{ID: model.ID(), SessionID: session.ID, OwnerID: session.OwnerID, TeamID: session.TeamID, Status: model.Queued}).Error; err != nil {
			t.Fatal(err)
		}
	}
	r := &recordingRunner{}
	w := Worker{DB: db, Runner: r, Timeout: time.Second}
	logs.Reset()
	if err := w.step(t.Context()); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("idle step: %v", err)
	}
	if logs.Len() != 0 || r.calls != 0 {
		t.Fatalf("idle polling produced an error or ran a nonlocal task: %q, %d", logs.String(), r.calls)
	}
	local := model.Session{ID: model.ID(), ProfileID: profile.ID, Repository: "https://github.com/NLstn/delegrove", Title: "local", Prompt: "simulated", RunnerMode: "demo", Status: model.Queued}
	if err := db.Create(&local).Error; err != nil {
		t.Fatal(err)
	}
	if err := w.step(t.Context()); err != nil {
		t.Fatal(err)
	}
	if r.calls != 1 {
		t.Fatalf("local runner called %d times", r.calls)
	}
	var saved model.Session
	if err := db.First(&saved, "id = ?", local.ID).Error; err != nil || saved.Status != model.Succeeded {
		t.Fatalf("local session not completed: %v (%s)", err, saved.Status)
	}
	var untouched int64
	if err := db.Model(&model.Session{}).Where("owner_id = ? AND status = ?", owner, model.Queued).Count(&untouched).Error; err != nil || untouched != 2 {
		t.Fatalf("nonlocal sessions changed: %d (%v)", untouched, err)
	}
	// A real query failure must still be reported, not treated as idle.
	if err := db.Migrator().DropTable(&model.Session{}); err != nil {
		t.Fatal(err)
	}
	if err := w.step(t.Context()); err == nil || errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("database error was hidden: %v", err)
	}
}
