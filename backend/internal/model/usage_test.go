package model

import (
	"github.com/google/uuid"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"testing"
	"time"
)

func TestUsageExactWeightedMinutes(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:"+uuid.NewString()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err = db.AutoMigrate(&ExecutionUsage{}); err != nil {
		t.Fatal(err)
	}
	owner, team := ID(), ID()
	start := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	end := start.Add(10 * time.Minute)
	size := RunnerSize{Name: "medium", CPUMilli: 2000, MemoryMiB: 4096, ScratchMiB: 10240, Processes: 256, WeightMilli: 2000}
	s := Session{ID: ID(), OwnerID: &owner, TeamID: &team, RunnerMode: "shared", ExecutionAdapter: DemoAdapter, RunnerSize: size.Name, RunnerSizeRevision: size.RevisionDigest(), RunnerWeightMilli: 2000, CreatedAt: start.Add(-5 * time.Minute)}
	e := Execution{ID: ID(), SessionID: s.ID, OwnerID: &owner, TeamID: &team, StartedAt: &start}
	cpu, mem := int64(240_000_000), int64(512*1024*1024)
	if err = db.Transaction(func(tx *gorm.DB) error {
		return RecordExecutionUsage(tx, s, e, UsageEnd{Reserved: true, WorkStartedAt: &start, At: end, Outcome: Succeeded, Reason: UsageCompleted, MeasuredCPUUsec: &cpu, PeakMemoryBytes: &mem})
	}); err != nil {
		t.Fatal(err)
	}
	var u ExecutionUsage
	if err = db.Take(&u, "execution_id = ?", e.ID).Error; err != nil {
		t.Fatal(err)
	}
	if u.AllocatedMicros == nil || *u.AllocatedMicros != 600_000_000 || u.WeightedNanoseconds == nil || *u.WeightedNanoseconds != 1_200_000_000_000 || u.QueueWaitMicros == nil || *u.QueueWaitMicros != 300_000_000 || u.MeasuredCPUUsec == nil || *u.MeasuredCPUUsec != cpu || u.PeakMemoryBytes == nil || *u.PeakMemoryBytes != mem || u.SizeRevision != s.RunnerSizeRevision || u.WeightMilli != 2000 {
		t.Fatalf("incorrect exact receipt %+v", u)
	}
	if err = db.Transaction(func(tx *gorm.DB) error {
		return RecordExecutionUsage(tx, s, e, UsageEnd{Reserved: true, At: end, Outcome: Succeeded, Reason: UsageCompleted})
	}); err == nil {
		t.Fatal("duplicate execution ledger entry accepted")
	}
	var n int64
	db.Model(&ExecutionUsage{}).Count(&n)
	if n != 1 {
		t.Fatal("duplicate usage")
	}
	// Unknown measurements in a legacy receipt must remain NULL.
	legacy := s
	legacy.ID = ID()
	legacy.RunnerSizeRevision = ""
	legacy.RunnerWeightMilli = 0
	legacy.CPUMilli = size.CPUMilli
	legacy.MemoryMiB = size.MemoryMiB
	legacy.ScratchMiB = size.ScratchMiB
	legacy.Processes = size.Processes
	e2 := e
	e2.ID = ID()
	e2.SessionID = legacy.ID
	e2.StartedAt = nil
	if err = db.Transaction(func(tx *gorm.DB) error {
		return RecordExecutionUsage(tx, legacy, e2, UsageEnd{At: end, Outcome: Cancelled, Reason: UsageCancelledBeforeClaim})
	}); err != nil {
		t.Fatal(err)
	}
	var c ExecutionUsage
	if err = db.Take(&c, "execution_id = ?", e2.ID).Error; err != nil || !c.LegacySize || c.WeightMilli != 1000 || c.AllocatedMicros == nil || *c.AllocatedMicros != 0 || c.MeasuredCPUUsec != nil || c.PeakMemoryBytes != nil || c.FailedStart {
		t.Fatal("bad legacy cancellation", err)
	}
}
