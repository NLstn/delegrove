package leaseworker

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

// Catch a stale operator schema pin even on test runs without PostgreSQL.
// The PostgreSQL suite below still proves actual old/new revision rejection.
func TestPilotRetentionScriptMatchesManagedSchema(t *testing.T) {
	want := fmt.Sprintf("AND EXISTS (SELECT 1 FROM schema_revisions WHERE id = 1 AND revision = %d)", model.ManagedSchemaRevision)
	for _, script := range []string{"pilot-expire-events.sql", "pilot-key-inventory.sql"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "..", "scripts", script))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(string(raw), want) != 1 {
			t.Fatalf("%s must pin exactly managed schema revision %d", script, model.ManagedSchemaRevision)
		}
	}
}

// The operator script is validated on a real, disposable PostgreSQL schema.
// It must be dry-run by default, bounded and never remove recovery evidence.
func TestPilotTerminalEventRetention(t *testing.T) {
	db, _ := pgDB(t)
	f := newFixture(t, db)
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	must(model.MigrateManaged(db))
	setPlatform(t, db, func(p *model.PlatformQuotaConfig) {
		p.UserCeiling.RatePerMinute = n(30)
		p.TeamCeiling.RatePerMinute = n(30)
		p.MemberDefault.RatePerMinute = n(30)
	})
	old := time.Now().UTC().Add(-45 * 24 * time.Hour)
	store := makeStore(t, db, 20*time.Second, time.Minute)
	done, dx := f.queue(t, "Old completed")
	c, g := claim(t, store)
	if c == nil || c.Execution.ID != dx.ID {
		t.Fatal("unexpected old claim")
	}
	stop, e := store.Start(t.Context(), c)
	must(e)
	if stop != "" {
		t.Fatal(stop)
	}
	finishClaim(t, store, c, g)
	cancelled, cx := f.queue(t, "Old cancelled")
	cancelQueued(t, f, cancelled.ID)
	recent, _ := f.queue(t, "Recent")
	cancelQueued(t, f, recent.ID)
	// These are intentionally inconsistent synthetic fixtures. A terminal
	// demo lease and usage receipt are insufficient for a workspace that
	// lacks positive reclamation evidence or a workload with an unrevoked grant.
	unknown, ux := f.queue(t, "Synthetic unknown workspace evidence")
	c, g = claim(t, store)
	if c.Execution.ID != ux.ID {
		t.Fatal("unexpected unknown fixture claim")
	}
	stop, e = store.Start(t.Context(), c)
	must(e)
	if stop != "" {
		t.Fatal(stop)
	}
	finishClaim(t, store, c, g)
	must(db.Model(&model.Session{}).Where("id = ?", unknown.ID).Update("execution_adapter", model.WorkspaceAdapter).Error)
	must(db.Model(&model.WorkerLease{}).Where("execution_id = ?", ux.ID).Update("adapter", model.WorkspaceAdapter).Error)
	must(db.Model(&model.ExecutionUsage{}).Where("execution_id = ?", ux.ID).Update("adapter", model.WorkspaceAdapter).Error)
	must(db.Model(&model.Execution{}).Where("id = ?", ux.ID).Update("finished_at", old).Error)
	held, hx := f.queue(t, "Synthetic unrevoked grant")
	c, g = claim(t, store)
	if c.Execution.ID != hx.ID {
		t.Fatal("unexpected grant fixture claim")
	}
	stop, e = store.Start(t.Context(), c)
	must(e)
	if stop != "" {
		t.Fatal(stop)
	}
	finishClaim(t, store, c, g)
	must(db.Create(&model.WorkspaceCapabilityGrant{Digest: "synthetic-grant", ExecutionID: hx.ID, HolderID: model.ID(), Fence: 1, Generation: 1, Actor: "agent", Mode: "launch", PlanJSON: "{}", ProgressJSON: "{}"}).Error)
	must(db.Model(&model.Execution{}).Where("id = ?", hx.ID).Update("finished_at", old).Error)
	// A finalized pre-creation abort is a different normal terminal case:
	// there cannot be a reclaim receipt for a volume never requested.
	aborted, ax := f.queue(t, "Synthetic finalized before-create abort")
	c, g = claim(t, store)
	if c.Execution.ID != ax.ID {
		t.Fatal("unexpected abort fixture claim")
	}
	finishClaim(t, store, c, g)
	binding := "sha256:synthetic-abort"
	must(db.Model(&model.Session{}).Where("id = ?", aborted.ID).Updates(map[string]any{"execution_adapter": model.WorkspaceAdapter, "execution_binding": binding, "status": model.Failed}).Error)
	must(db.Model(&model.Execution{}).Where("id = ?", ax.ID).Updates(map[string]any{"status": model.Failed, "finished_at": old}).Error)
	must(db.Model(&model.WorkerLease{}).Where("execution_id = ?", ax.ID).Updates(map[string]any{"adapter": model.WorkspaceAdapter, "binding": binding, "result": model.Failed}).Error)
	must(db.Model(&model.ExecutionUsage{}).Where("execution_id = ?", ax.ID).Updates(map[string]any{"adapter": model.WorkspaceAdapter, "outcome": model.Failed, "end_reason": model.UsageFailedStart, "released_at": old}).Error)
	must(db.Create(&model.ExecutionWorkspace{ExecutionID: ax.ID, SessionID: aborted.ID, OwnerID: *aborted.OwnerID, TeamID: *aborted.TeamID, LaunchHolderID: model.ID(), LaunchFence: 1, Binding: binding, NamespaceUID: uuid.NewString(), ClaimName: "synthetic-abort", AbortedAt: &old, FinalizedAt: &old}).Error)
	running, runx := f.queue(t, "Active lease")
	c, g = claim(t, store)
	defer g.Close()
	if c.Execution.ID != runx.ID {
		t.Fatal("unexpected active claim")
	}
	stop, e = store.Start(t.Context(), c)
	must(e)
	if stop != "" {
		t.Fatal(stop)
	}
	queued, qx := f.queue(t, "Still queued")
	for _, x := range []model.Execution{dx, cx, runx, qx, ux, hx, ax} {
		must(db.Model(&model.SessionEvent{}).Where("execution_id = ?", x.ID).Update("created_at", old).Error)
	}
	must(db.Model(&model.Execution{}).Where("id IN ?", []uuid.UUID{dx.ID, cx.ID}).Update("finished_at", old).Error)
	must(db.Model(&model.ExecutionUsage{}).Where("execution_id IN ?", []uuid.UUID{dx.ID, cx.ID, ux.ID, hx.ID}).Update("released_at", old).Error)
	// One old completed task has more than one batch of events.
	events := make([]model.SessionEvent, 501)
	for i := range events {
		events[i] = model.SessionEvent{ID: model.ID(), OwnerID: done.OwnerID, TeamID: done.TeamID, SessionID: done.ID, ExecutionID: dx.ID, Kind: "output", Message: "synthetic log", CreatedAt: old}
	}
	must(db.CreateInBatches(&events, 100).Error)
	// Mismatched event ownership must never be treated as valid cleanup.
	foreign := model.ID()
	bad := model.SessionEvent{ID: model.ID(), OwnerID: &foreign, TeamID: done.TeamID, SessionID: done.ID, ExecutionID: dx.ID, Kind: "output", Message: "synthetic mismatched owner", CreatedAt: old}
	must(db.Create(&bad).Error)
	// Retain security/usage/leases entirely, including the active reservation.
	checkCounts := func() [7]int64 {
		var v [7]int64
		for i, m := range []any{&model.Session{}, &model.Execution{}, &model.ExecutionUsage{}, &model.WorkerLease{}, &model.AccessEvent{}, &model.WorkspaceCapabilityGrant{}, &model.ExecutionWorkspace{}} {
			must(db.Model(m).Count(&v[i]).Error)
		}
		return v
	}
	before := checkCounts()
	var dbName, schemaName string
	must(db.Raw("SELECT current_database()").Scan(&dbName).Error)
	must(db.Raw("SELECT current_schema()").Scan(&schemaName).Error)
	raw, e := os.ReadFile(filepath.Join("..", "..", "..", "scripts", "pilot-expire-events.sql"))
	must(e)
	type result struct {
		CorrectTarget, ApplyRequested   bool
		EligibleInBatch, RemovedInBatch int64
	}
	run := func(database, target, apply string) result {
		t.Helper()
		var r result
		must(db.Transaction(func(tx *gorm.DB) error {
			for key, value := range map[string]string{"delegrove.retention_database": database, "delegrove.retention_schema": target, "delegrove.retention_apply": apply} {
				if e := tx.Exec("SELECT set_config(?, ?, true)", key, value).Error; e != nil {
					return e
				}
			}
			return tx.Raw(string(raw)).Scan(&r).Error
		}))
		return r
	}
	wrong := run(dbName, "not_this_disposable_schema", "apply-30d")
	if wrong.CorrectTarget || wrong.EligibleInBatch != 0 || wrong.RemovedInBatch != 0 {
		t.Fatalf("wrong target accepted: %+v", wrong)
	}
	wrong = run("not_this_disposable_database", schemaName, "apply-30d")
	if wrong.CorrectTarget || wrong.EligibleInBatch != 0 || wrong.RemovedInBatch != 0 {
		t.Fatalf("wrong database accepted: %+v", wrong)
	}
	must(db.Exec("UPDATE schema_revisions SET revision=? WHERE id=1", model.ManagedSchemaRevision+1).Error)
	wrong = run(dbName, schemaName, "apply-30d")
	if wrong.CorrectTarget || wrong.RemovedInBatch != 0 {
		t.Fatal("unsupported revision accepted")
	}
	must(db.Exec("UPDATE schema_revisions SET revision=? WHERE id=1", model.ManagedSchemaRevision-1).Error)
	wrong = run(dbName, schemaName, "apply-30d")
	if wrong.CorrectTarget || wrong.RemovedInBatch != 0 {
		t.Fatal("prior revision accepted")
	}
	must(db.Exec("UPDATE schema_revisions SET revision=? WHERE id=1", model.ManagedSchemaRevision).Error)
	dry := run(dbName, schemaName, "")
	if !dry.CorrectTarget || dry.ApplyRequested || dry.EligibleInBatch != 500 || dry.RemovedInBatch != 0 {
		t.Fatalf("bad default dry run: %+v", dry)
	}
	first := run(dbName, schemaName, "apply-30d")
	if !first.CorrectTarget || !first.ApplyRequested || first.EligibleInBatch != 500 || first.RemovedInBatch != 500 {
		t.Fatalf("bad bounded deletion: %+v", first)
	}
	last := run(dbName, schemaName, "apply-30d")
	if last.RemovedInBatch <= 0 || last.RemovedInBatch >= 500 || last.RemovedInBatch != last.EligibleInBatch {
		t.Fatalf("bad second batch: %+v", last)
	}
	final := run(dbName, schemaName, "apply-30d")
	if final.EligibleInBatch != 0 || final.RemovedInBatch != 0 {
		t.Fatalf("unexpected second deletion: %+v", final)
	}
	if checkCounts() != before {
		t.Fatal("deleted non-event evidence")
	}
	for _, s := range []model.Session{recent, running, queued, unknown, held} {
		var count int64
		must(db.Model(&model.SessionEvent{}).Where("session_id = ?", s.ID).Count(&count).Error)
		if count == 0 {
			t.Fatalf("deleted ineligible task events (%s)", s.Status)
		}
	}
	var mismatched int64
	must(db.Model(&model.SessionEvent{}).Where("id = ?", bad.ID).Count(&mismatched).Error)
	if mismatched != 1 {
		t.Fatal("deleted mismatched owner event")
	}
	// Eligible rows for the ended tasks should have disappeared, except the
	// deliberately mismatched fixture above.
	var remaining int64
	must(db.Model(&model.SessionEvent{}).Where("execution_id IN ? AND id <> ?", []uuid.UUID{dx.ID, cx.ID, ax.ID}, bad.ID).Count(&remaining).Error)
	if remaining != 0 {
		t.Fatalf("eligible events remain: %d", remaining)
	}
}
