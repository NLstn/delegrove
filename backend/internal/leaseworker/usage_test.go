package leaseworker

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/access"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/sandbox/hostlimits"
	"gorm.io/gorm"
)

func TestUsageLedgerLifecycle(t *testing.T) {
	db, _ := pgDB(t)
	f := newFixture(t, db)
	// Select medium with the explicit 2x weight, then edit weight after
	// submission. The original size definition and factor remain frozen.
	setPlatform(t, db, func(q *model.PlatformQuotaConfig) { q.Sizes[1].WeightMilli = 2000; q.UserCeiling.Active = n(4) })
	resp := submit(f, "metered medium", "medium")
	if resp.Code != 201 {
		t.Fatal(resp.Body.String())
	}
	var session model.Session
	if err := json.Unmarshal(resp.Body.Bytes(), &session); err != nil || session.RunnerWeightMilli != 2000 || session.RunnerSizeRevision == "" {
		t.Fatal("missing admission snapshot", err)
	}
	var e model.Execution
	if err := db.Take(&e, "session_id = ?", session.ID).Error; err != nil {
		t.Fatal(err)
	}
	setPlatform(t, db, func(q *model.PlatformQuotaConfig) { q.Sizes[1].WeightMilli = 3000; q.UserCeiling.Active = n(4) })
	store := externalStore(t, db)
	c, g := claim(t, store)
	defer g.Close()
	if c.Session.ID != session.ID || c.Session.RunnerWeightMilli != 2000 || c.Session.RunnerSizeRevision != session.RunnerSizeRevision {
		t.Fatal("changed weight replaced accepted snapshot")
	}
	if _, err := store.Start(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	// Synthetic clock fixture: make the reservation interval exactly ten
	// minutes (within test execution overhead), queue interval five minutes.
	if err := db.Model(&model.Execution{}).Where("id = ?", e.ID).Update("started_at", gorm.Expr("clock_timestamp() - interval '600 seconds'")).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&model.Session{}).Where("id = ?", session.ID).Update("created_at", gorm.Expr("clock_timestamp() - interval '900 seconds'")).Error; err != nil {
		t.Fatal(err)
	}
	if err := store.BeginCleanup(t.Context(), c, model.Succeeded); err != nil {
		t.Fatal(err)
	}
	if err := db.Callback().Create().Before("gorm:create").Register("test:usage-fail-event", func(tx *gorm.DB) {
		if tx.Statement.Table == "session_events" {
			tx.AddError(errors.New("synthetic event failure"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Finish(t.Context(), c); err == nil {
		t.Fatal("usage finalization ignored event failure")
	}
	var count int64
	if err := db.Model(&model.ExecutionUsage{}).Count(&count).Error; err != nil || count != 0 {
		t.Fatal("usage survived rolled-back terminal transition", err)
	}
	if err := db.Callback().Create().Remove("test:usage-fail-event"); err != nil {
		t.Fatal(err)
	}
	if err := store.Finish(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	if err := store.Finish(t.Context(), c); !errors.Is(err, ErrStale) {
		t.Fatal("duplicate finish was not rejected", err)
	}
	var u model.ExecutionUsage
	if err := db.Take(&u, "execution_id = ?", e.ID).Error; err != nil || u.AllocatedMicros == nil || *u.AllocatedMicros < 599_000_000 || *u.AllocatedMicros > 605_000_000 || u.WeightedNanoseconds == nil || *u.WeightedNanoseconds != *u.AllocatedMicros*2000 || u.WeightMilli != 2000 || u.SizeRevision != session.RunnerSizeRevision || u.EndReason != model.UsageCompleted || u.PeakMemoryBytes != nil || u.MeasuredCPUUsec != nil {
		t.Fatal("incorrect metered receipt", err, u)
	}
	if u.QueueWaitMicros == nil || *u.QueueWaitMicros < 295_000_000 || *u.QueueWaitMicros > 305_000_000 {
		t.Fatal("queue interval included in allocation", u)
	}
	g.Close()

	queued, qe := f.queue(t, "cancel before claim")
	f.request(t, "POST", "/odata/Sessions("+queued.ID.String()+")/Delegrove.Cancel", `{}`, 204)
	var cancelled model.ExecutionUsage
	if err := db.Take(&cancelled, "execution_id = ?", qe.ID).Error; err != nil || cancelled.AllocatedMicros == nil || *cancelled.AllocatedMicros != 0 || cancelled.WeightedNanoseconds == nil || *cancelled.WeightedNanoseconds != 0 || cancelled.ReservedAt != nil || cancelled.EndReason != model.UsageCancelledBeforeClaim {
		t.Fatal("queued task was charged capacity", err, cancelled)
	}
	_, failedE := f.queue(t, "failed start")
	fc, fg := claim(t, store)
	if err := store.BeginCleanup(t.Context(), fc, model.Failed); err != nil {
		t.Fatal(err)
	}
	if err := store.Finish(t.Context(), fc); err != nil {
		t.Fatal(err)
	}
	fg.Close()
	var failed model.ExecutionUsage
	if err := db.Take(&failed, "execution_id = ?", failedE.ID).Error; err != nil || !failed.FailedStart || !failed.InfrastructureFailure || failed.EndReason != model.UsageFailedStart {
		t.Fatal("failed start not separate", err)
	}
	_, lostE := f.queue(t, "lost worker")
	lc, lg := claim(t, store)
	if _, err := store.Start(t.Context(), lc); err != nil {
		t.Fatal(err)
	}
	expireExternal(t, db, lc)
	lg.Close()
	if err := externalStore(t, db).ReconcileOne(t.Context()); err != nil {
		t.Fatal(err)
	}
	var lost model.ExecutionUsage
	if err := db.Take(&lost, "execution_id = ?", lostE.ID).Error; err != nil || lost.EndReason != model.UsageWorkerLost || !lost.InfrastructureFailure || lost.FailedStart {
		t.Fatal("worker loss not identified", err)
	}
	if err := db.Model(&model.ExecutionUsage{}).Count(&count).Error; err != nil || count != 4 {
		t.Fatal("wrong number of durable terminal receipts", err, count)
	}
	// Personal/team totals and no individual other-owner receipts.
	admin := model.User{ID: model.ID(), Issuer: "https://fixture.example.test", Subject: uuid.NewString(), Email: "admin@example.test"}
	if err := db.Create(&admin).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&model.Membership{UserID: admin.ID, TeamID: f.scope.Team, ManualRole: model.TeamAdmin}).Error; err != nil {
		t.Fatal(err)
	}
	member, err := access.New(db).Usage(t.Context(), f.scope.Owner, f.scope.Team)
	if err != nil || member.Personal.Executions != 4 || len(member.Recent) != 4 || member.Team != nil || member.Personal.MeasuredCPUSeconds != nil || member.Personal.PeakMemoryBytes != nil {
		t.Fatal("incorrect member view", err, member)
	}
	if member.Personal.WeightedMinutes == nil || *member.Personal.WeightedMinutes < 19.9 || *member.Personal.WeightedMinutes > 20.2 {
		t.Fatal("expected ten minutes medium at factor two plus negligible short attempts", member.Personal)
	}
	team, err := access.New(db).Usage(t.Context(), admin.ID, f.scope.Team)
	if err != nil || team.Team == nil || team.Team.Executions != 4 || team.Personal.Executions != 0 || len(team.Recent) != 0 {
		t.Fatal("team admin saw private detail or missing aggregate", err, team)
	}
	if _, err = access.New(db).Usage(t.Context(), admin.ID, model.ID()); err == nil {
		t.Fatal("foreign team usage accessible")
	}
}

func TestExternalUsageReceiptMeasurement(t *testing.T) {
	db, _ := pgDB(t)
	f := newFixture(t, db)
	_, execution := f.queueProbe(t, "trusted host measurement")
	store := externalStore(t, db)
	c, g := claimExternal(t, store)
	defer g.Close()
	plan := externalPlan(c)
	id := externalID(c, plan)
	if err := store.planExternal(t.Context(), c, plan); err != nil {
		t.Fatal(err)
	}
	if err := store.createExternalIntent(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	if err := store.bindExternalUID(t.Context(), c, id); err != nil {
		t.Fatal(err)
	}
	if err := store.activateExternalIntent(t.Context(), c, id); err != nil {
		t.Fatal(err)
	}
	if err := store.recordExternalActivation(t.Context(), c, id); err != nil {
		t.Fatal(err)
	}
	e := syntheticTerminal(id, "Succeeded", 0)
	e.NodeName = "fixture-node"
	cpu, mem := int64(4300000), int64(73400320)
	e.Usage = &hostlimits.UsageObservation{PodUID: id.PodUID, Node: e.NodeName, ObservedAt: time.Now().UTC(), CPUUsec: &cpu, MemoryPeakBytes: &mem}
	digest, err := store.recordExternalTermination(t.Context(), c, e)
	if err != nil {
		t.Fatal(err)
	}
	// Reobserving the same terminal status but a new sample may not overwrite
	// the first durable usage measurement or change terminal proof identity.
	changed := int64(9000000)
	sample := *e.Usage
	sample.CPUUsec = &changed
	e.Usage = &sample
	if again, err := store.recordExternalTermination(t.Context(), c, e); err != nil || again != digest {
		t.Fatal("sample changed terminal identity", err)
	}
	if err = store.confirmExternalCleanup(t.Context(), c, CleanupEvidence{Identity: id, TerminalDigest: digest}); err != nil {
		t.Fatal(err)
	}
	if err = store.finishExternal(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	var u model.ExecutionUsage
	if err = db.Take(&u, "execution_id = ?", execution.ID).Error; err != nil || u.MeasuredCPUUsec == nil || *u.MeasuredCPUUsec != cpu || u.PeakMemoryBytes == nil || *u.PeakMemoryBytes != mem || u.WorkStartedAt == nil {
		t.Fatal("trusted usage not transferred exactly", err, u)
	}
}
