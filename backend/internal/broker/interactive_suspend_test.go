package broker

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

type suspendFixture struct {
	*interactive.Journal
	scope     interactive.Scope
	live      interactive.NativeGuard
	owner     interactive.MessageOwnerGuard
	ready     interactive.FinishStatus
	challenge interactive.FinishChallenge
	runtime   string
}

func makeSuspendFixture(t *testing.T, f *brokerFixture, db *gorm.DB) suspendFixture {
	t.Helper()
	ctx := t.Context()
	scope := interactiveFixture(t, f, f.alice, uuid.Nil, 1)
	ns := interactive.NativeScope{Scope: scope, Generation: uuid.New()}
	var lease model.WorkerLease
	combinedMust(t, f.db.Take(&lease, "execution_id = ?", scope.ExecutionID).Error)
	now := time.Now()
	grant := model.InteractiveRuntimeGrant{ExecutionID: scope.ExecutionID, SessionID: scope.SessionID, OwnerID: scope.OwnerID, TeamID: scope.TeamID, Fence: scope.Fence, HolderID: lease.HolderID, PodID: uuid.New(), Installation: f.bind, InputDigest: strings.Repeat("a", 64), PhasePlanDigest: strings.Repeat("b", 64), CertificateDigest: strings.Repeat("c", 64), Mode: env.WorkspaceInteractiveV1, Generation: ns.Generation, KeyID: "fixture", IssuedMillis: now.Add(-time.Second).UnixMilli(), ExpiresMillis: now.Add(5 * time.Minute).UnixMilli()}
	grant.BindModel(model.InteractiveModelPin{ConnectionID: uuid.New(), GenerationID: uuid.New(), ConnectionRevision: 1, PolicyDigest: strings.Repeat("e", 64), Alias: "small"})
	combinedMust(t, f.db.Create(&grant).Error)
	guard := func(*gorm.DB) (interactive.NativeScope, error) { return ns, nil }
	owner := fixtureMessageOwner(scope)
	keys, _ := interactiveKeys(t)
	j := interactiveJournal(t, db, keys)
	creation, e := j.BeginNativeSession(ctx, guard)
	combinedMust(t, e)
	runtime := "ses_suspend_fixture"
	_, e = j.BindNativeSession(ctx, guard, creation, runtime)
	combinedMust(t, e)
	initial, e := j.AdmitInitialMessage(ctx, func(*gorm.DB) (interactive.Scope, string, error) {
		return scope, "synthetic initial checkpoint task", nil
	})
	combinedMust(t, e)
	claim, e := j.ClaimMessage(ctx, j.BoundNativeGuard(guard, runtime, false))
	combinedMust(t, e)
	if claim == nil || claim.ID != initial.ID {
		t.Fatal("initial command missing")
	}
	_, e = j.ObserveMessageAdmission(ctx, j.BoundNativeGuard(guard, runtime, false), claim.ID, claim.RuntimeMessageID, claim.Text)
	combinedMust(t, e)
	v, e := j.EnsureNativeAnchor(ctx, guard, runtime)
	combinedMust(t, e)
	receipt, e := j.AppendCompleted(ctx, j.BoundNativeGuard(guard, runtime, true), "assistant-message:msg_suspend_output", []string{"synthetic result"}, [][]byte{[]byte("synthetic-control-canary")})
	combinedMust(t, e)
	v, e = j.AdvanceBoundNativeAnchor(ctx, guard, runtime, interactive.NativeAdvance{Revision: v.Revision, OldAnchor: v.Anchor, NewAnchor: "msg_suspend_idle", Receipts: []interactive.NativeEventReceipt{{MessageID: "msg_suspend_output", Sequence: receipt.Sequence}}})
	combinedMust(t, e)
	probe, e := j.ProbeFinish(ctx, guard, runtime)
	combinedMust(t, e)
	if probe == nil || probe.Status != nil {
		t.Fatal("bad pre-observation checkpoint")
	}
	if _, e = j.ReserveSuspend(ctx, owner, uuid.New(), uuid.New()); !errors.Is(e, interactive.ErrConflict) {
		t.Fatal("unwitnessed suspend accepted", e)
	}
	ready, e := j.ObserveIdle(ctx, guard, runtime, probe.Challenge)
	combinedMust(t, e)
	return suspendFixture{j, scope, guard, owner, ready, probe.Challenge, runtime}
}

func TestBrokerInteractiveSuspendReservation(t *testing.T) {
	f := makeBrokerFixture(t)
	db := f.db
	if os.Getenv("DELEGROVE_TEST_POSTGRES") != "" {
		db, _ = processControlDB(t, f.db)
	}
	ctx := t.Context()
	v := makeSuspendFixture(t, f, db)
	if _, e := v.ReserveSuspend(ctx, v.owner, uuid.New(), uuid.New()); !errors.Is(e, interactive.ErrConflict) {
		t.Fatal("wrong readiness accepted", e)
	}
	foreign := v.scope
	foreign.OwnerID = f.bob.Owner
	if _, e := v.ReserveSuspend(ctx, fixtureMessageOwner(foreign), v.ready.ReadyID, uuid.New()); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("foreign owner accepted", e)
	}
	// Concurrent identical requests must recover the same reservation.
	req := uuid.New()
	var wg sync.WaitGroup
	type outcome struct {
		r interactive.SuspendReservation
		e error
	}
	results := make(chan outcome, 6)
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, e := v.ReserveSuspend(ctx, v.owner, v.ready.ReadyID, req)
			results <- outcome{r, e}
		}()
	}
	wg.Wait()
	close(results)
	var expected interactive.SuspendReservation
	for result := range results {
		if result.e != nil {
			t.Fatal("exact reservation retry failed", result.e)
		}
		if expected.CheckpointID == uuid.Nil {
			expected = result.r
		}
		if expected != result.r {
			t.Fatal("reservation was replaced or extended")
		}
	}
	if expected.CheckpointID == uuid.Nil || expected.RequestID != req || expected.CaptureByMillis <= time.Now().UnixMilli() {
		t.Fatal("bad reservation window")
	}
	if _, e := v.ReserveSuspend(ctx, v.owner, v.ready.ReadyID, uuid.New()); !errors.Is(e, interactive.ErrConflict) {
		t.Fatal("competing reservation accepted", e)
	}
	if _, e := v.RequestFinish(ctx, v.owner, v.ready.ReadyID, uuid.New()); !errors.Is(e, interactive.ErrConflict) {
		t.Fatal("Finish raced past suspend freeze", e)
	}
	if p, e := v.ProbeFinish(ctx, v.live, v.runtime); e != nil || p != nil {
		t.Fatal("finish readiness leaked after suspend", e)
	}
	if p, e := v.ReadFinishStatus(ctx, v.owner); e != nil || p != nil {
		t.Fatal("owner finish readiness leaked after suspend", e)
	}
	if _, e := v.ObserveIdle(ctx, v.live, v.runtime, v.challenge); !errors.Is(e, interactive.ErrConflict) {
		t.Fatal("ready refresh bypassed freeze", e)
	}
	if _, e := v.AdmitMessage(ctx, v.owner, uuid.New(), "late prompt"); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("late prompt accepted", e)
	}
	if d, e := v.ClaimMessage(ctx, v.BoundNativeGuard(v.live, v.runtime, false)); !errors.Is(e, interactive.ErrDenied) || d != nil {
		t.Fatal("late claim accepted", e)
	}
	if _, e := v.AppendCompleted(ctx, v.BoundNativeGuard(v.live, v.runtime, true), "assistant-message:msg_late", []string{"late output"}, nil); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("late output accepted", e)
	}
	if _, e := v.RegisterReadPermission(ctx, v.BoundNativeGuard(v.live, v.runtime, true), interactive.ReadPermission{RuntimeID: "per_late", Resources: []string{"marker.txt"}}, [][]byte{[]byte("synthetic-control-canary")}); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("late permission registered", e)
	}
	if e := interactive.CheckInteractiveActivity(db, v.scope); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("late inference admitted", e)
	}
	page, e := v.Replay(ctx, v.scope, 0, fixtureOwner)
	combinedMust(t, e)
	if len(page.Items) != 1 || page.Items[0].Event.Text != "synthetic result" {
		t.Fatal("retained replay lost")
	}
	var row model.InteractiveSuspendIntent
	combinedMust(t, f.db.Take(&row, "execution_id = ?", v.scope.ExecutionID).Error)
	if row.CheckpointID != expected.CheckpointID || row.RequestID != req || row.NativeRevision != v.challenge.NativeRevision || row.CommandSequence != v.challenge.CommandSequence || row.EventSequence != v.challenge.EventSequence {
		t.Fatal("wrong reservation watermark")
	}
	raw, e := json.Marshal(row)
	combinedMust(t, e)
	if !bytes.Equal(raw, []byte("{}")) {
		t.Fatal("private reservation JSON exposed")
	}
	var n int64
	combinedMust(t, f.db.Model(&model.InteractiveNativeCheckpoint{}).Count(&n).Error)
	if n != 0 {
		t.Fatal("reserve fabricated captured checkpoint")
	}
	combinedMust(t, f.db.Model(&model.InteractiveFinishProof{}).Where("execution_id = ?", v.scope.ExecutionID).Count(&n).Error)
	if n != 0 {
		t.Fatal("reserve fabricated successful finish")
	}
	if db.Dialector.Name() == "postgres" {
		for _, sql := range []string{"UPDATE interactive_suspend_intents SET capture_by_millis=0 WHERE FALSE", "DELETE FROM interactive_suspend_intents WHERE FALSE"} {
			if db.Exec(sql).Error == nil {
				t.Fatal("control rewrites immutable intent")
			}
		}
	}
	// A corrupted intent must never authorize capture or reopen activity.
	combinedMust(t, f.db.Model(&row).Update("intent_tag", strings.Repeat("a", 64)).Error)
	if _, e := v.ReserveSuspend(ctx, v.owner, v.ready.ReadyID, req); !errors.Is(e, interactive.ErrConflict) {
		t.Fatal("tampered reservation recovered", e)
	}
	if _, e := v.AdmitMessage(ctx, v.owner, uuid.New(), "late after tamper"); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("tampered reservation reopened admission", e)
	}
}

func TestBrokerInteractiveSuspendFinishRace(t *testing.T) {
	f := makeBrokerFixture(t)
	db := f.db
	if os.Getenv("DELEGROVE_TEST_POSTGRES") != "" {
		db, _ = processControlDB(t, f.db)
	}
	v := makeSuspendFixture(t, f, db)
	ctx := t.Context()
	start := make(chan struct{})
	results := make(chan error, 2)
	go func() { <-start; _, e := v.ReserveSuspend(ctx, v.owner, v.ready.ReadyID, uuid.New()); results <- e }()
	go func() { <-start; _, e := v.RequestFinish(ctx, v.owner, v.ready.ReadyID, uuid.New()); results <- e }()
	close(start)
	a, b := <-results, <-results
	if !((a == nil && errors.Is(b, interactive.ErrConflict)) || (b == nil && errors.Is(a, interactive.ErrConflict))) {
		t.Fatal("Finish/Suspend did not admit exactly one", a, b)
	}
	var count int64
	combinedMust(t, f.db.Model(&model.InteractiveSuspendIntent{}).Where("execution_id = ?", v.scope.ExecutionID).Count(&count).Error)
	var finish model.InteractiveFinish
	combinedMust(t, f.db.Take(&finish, "execution_id = ?", v.scope.ExecutionID).Error)
	if (count == 1 && finish.State != "ready") || (count == 0 && finish.State != "requested") {
		t.Fatal("inconsistent mutual exclusion")
	}
}

func TestBrokerInteractiveSuspendFreshQuietAndExpiry(t *testing.T) {
	f := makeBrokerFixture(t)
	db := f.db
	if os.Getenv("DELEGROVE_TEST_POSTGRES") != "" {
		db, _ = processControlDB(t, f.db)
	}
	v := makeSuspendFixture(t, f, db)
	ctx := t.Context()
	id := uuid.New()
	_, e := v.AdmitMessage(ctx, v.owner, id, "synthetic follow-up")
	combinedMust(t, e)
	if _, e = v.ReserveSuspend(ctx, v.owner, v.ready.ReadyID, uuid.New()); !errors.Is(e, interactive.ErrConflict) {
		t.Fatal("queued command suspended", e)
	}
	claimed, e := v.ClaimMessage(ctx, v.BoundNativeGuard(v.live, v.runtime, false))
	combinedMust(t, e)
	if claimed == nil || claimed.ID != id {
		t.Fatal("follow-up missing")
	}
	if _, e = v.ReserveSuspend(ctx, v.owner, v.ready.ReadyID, uuid.New()); !errors.Is(e, interactive.ErrConflict) {
		t.Fatal("ambiguous claim suspended", e)
	}
	_, e = v.ObserveMessageAdmission(ctx, v.BoundNativeGuard(v.live, v.runtime, false), id, claimed.RuntimeMessageID, claimed.Text)
	combinedMust(t, e)
	if _, e = v.ReserveSuspend(ctx, v.owner, v.ready.ReadyID, uuid.New()); !errors.Is(e, interactive.ErrConflict) {
		t.Fatal("stale ready admitted after new prompt", e)
	}
	// A real latest-idle witness is bound to the second command.
	_, e = v.AdvanceBoundNativeAnchor(ctx, v.live, v.runtime, interactive.NativeAdvance{Revision: v.challenge.NativeRevision, OldAnchor: v.challenge.Anchor, NewAnchor: "msg_suspend_new_idle"})
	combinedMust(t, e)
	probe, e := v.ProbeFinish(ctx, v.live, v.runtime)
	combinedMust(t, e)
	if probe == nil || probe.Status != nil {
		t.Fatal("new quiet state reused old readiness")
	}
	ready, e := v.ObserveIdle(ctx, v.live, v.runtime, probe.Challenge)
	combinedMust(t, e)
	if ready.ReadyID == v.ready.ReadyID {
		t.Fatal("ready ID was not refreshed")
	}
	// Capture reservation is bounded by the current immutable deadline.
	// Renewal afterwards cannot extend the already admitted intent.
	combinedMust(t, f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", v.scope.ExecutionID).Update("deadline", time.Now().Add(2*time.Second)).Error)
	request := uuid.New()
	reservation, e := v.ReserveSuspend(ctx, v.owner, ready.ReadyID, request)
	combinedMust(t, e)
	if reservation.CaptureByMillis > time.Now().Add(3*time.Second).UnixMilli() {
		t.Fatal("reservation escaped lease deadline")
	}
	combinedMust(t, f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", v.scope.ExecutionID).Update("deadline", time.Now().Add(time.Hour)).Error)
	if delay := time.Until(time.UnixMilli(reservation.CaptureByMillis).Add(50 * time.Millisecond)); delay > 0 {
		time.Sleep(delay)
	}
	recovered, e := v.ReserveSuspend(ctx, v.owner, ready.ReadyID, request)
	combinedMust(t, e)
	if recovered != reservation {
		t.Fatal("expired reservation renewed")
	}
	if _, e = v.AdmitMessage(ctx, v.owner, uuid.New(), "late after timeout"); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("expired reservation reopened activity", e)
	}
	if _, e = v.RequestFinish(ctx, v.owner, ready.ReadyID, uuid.New()); !errors.Is(e, interactive.ErrConflict) {
		t.Fatal("expired reservation fell back to Finish", e)
	}
}

// A narrow quiet text-only native export matching the actual independently
// recorded bridge witness. Actual pinned OpenCode export/import schema and
// encrypted restore are separately exercised by the runner contract.
func suspendExport(t *testing.T, v suspendFixture) map[string]any {
	t.Helper()
	tokens := func() map[string]any {
		return map[string]any{"input": 0, "output": 0, "reasoning": 0, "cache": map[string]any{"read": 0, "write": 0}}
	}
	mdl := func() map[string]any {
		return map[string]any{"id": "small", "providerID": "delegrove", "variant": "default"}
	}
	return map[string]any{
		"info": map[string]any{"id": v.runtime, "projectID": strings.Repeat("a", 40), "model": mdl(), "cost": 0, "tokens": tokens(), "outcome": "succeeded", "time": map[string]any{"created": 1, "updated": 8, "idle": 9}, "title": "Synthetic checkpoint", "location": map[string]any{"directory": "/workspace/source"}},
		"messages": []any{
			map[string]any{"id": fixtureRuntimeID(interactive.InitialMessageID(v.scope)), "type": "user", "time": map[string]any{"created": 2}, "text": "synthetic initial checkpoint task"},
			map[string]any{"id": "msg_suspend_output", "type": "assistant", "time": map[string]any{"created": 3, "streamed": 4, "completed": 8}, "agent": "build", "model": mdl(), "content": []any{map[string]any{"type": "text", "text": "synthetic result"}}, "finish": "stop", "rawFinish": "stop", "cost": 0, "tokens": tokens()},
			map[string]any{"id": v.challenge.Anchor, "type": "idle", "time": map[string]any{"created": 9}, "outcome": "succeeded"},
		},
	}
}
func marshalSuspend(t *testing.T, doc map[string]any) []byte {
	t.Helper()
	raw, e := json.Marshal(doc)
	combinedMust(t, e)
	return raw
}
func TestBrokerInteractiveSuspendCapture(t *testing.T) {
	f := makeBrokerFixture(t)
	db := f.db
	if os.Getenv("DELEGROVE_TEST_POSTGRES") != "" {
		db, _ = processControlDB(t, f.db)
	}
	v := makeSuspendFixture(t, f, db)
	ctx := t.Context()
	raw := marshalSuspend(t, suspendExport(t, v))
	canaries := [][]byte{[]byte("synthetic-control-canary")}
	if _, e := v.CaptureSuspendCheckpoint(ctx, v.live, v.runtime, uuid.New(), uuid.New(), raw, canaries); e == nil {
		t.Fatal("capture without reservation")
	}
	req := uuid.New()
	reserved, e := v.ReserveSuspend(ctx, v.owner, v.ready.ReadyID, req)
	combinedMust(t, e)
	deny := func(rt string, request, checkpoint uuid.UUID, raw []byte, canaries [][]byte) {
		t.Helper()
		if got, e := v.CaptureSuspendCheckpoint(ctx, v.live, rt, request, checkpoint, raw, canaries); e == nil || got.CheckpointID != uuid.Nil {
			t.Fatal("invalid capture accepted", e)
		}
		var n int64
		combinedMust(t, f.db.Model(&model.InteractiveNativeCheckpoint{}).Where("execution_id = ?", v.scope.ExecutionID).Count(&n).Error)
		if n != 0 {
			t.Fatal("invalid capture wrote durable candidate")
		}
	}
	deny("ses_foreign", req, reserved.CheckpointID, raw, canaries)
	deny(v.runtime, uuid.New(), reserved.CheckpointID, raw, canaries)
	deny(v.runtime, req, uuid.New(), raw, canaries)
	deny(v.runtime, req, reserved.CheckpointID, raw, nil)
	deny(v.runtime, req, reserved.CheckpointID, bytes.Repeat([]byte("x"), interactive.NativeCheckpointLimit+1), canaries)
	for _, change := range []func(map[string]any){
		func(x map[string]any) { x["info"].(map[string]any)["id"] = "ses_foreign" },
		func(x map[string]any) { x["info"].(map[string]any)["model"].(map[string]any)["id"] = "large" },
		func(x map[string]any) {
			x["info"].(map[string]any)["location"].(map[string]any)["directory"] = "/different"
		},
		func(x map[string]any) { x["messages"].([]any)[0].(map[string]any)["text"] = "unadmitted task" },
		func(x map[string]any) { x["messages"].([]any)[1].(map[string]any)["id"] = "msg_other_output" },
		func(x map[string]any) {
			x["messages"].([]any)[1].(map[string]any)["content"].([]any)[0].(map[string]any)["text"] = "edited history"
		},
		func(x map[string]any) {
			x["messages"].([]any)[1].(map[string]any)["content"].([]any)[0].(map[string]any)["text"] = "synthetic-control-canary"
		},
		func(x map[string]any) { x["messages"].([]any)[2].(map[string]any)["id"] = "msg_wrong_idle" },
	} {
		changed := suspendExport(t, v)
		change(changed)
		deny(v.runtime, req, reserved.CheckpointID, marshalSuspend(t, changed), canaries)
	}
	// A qualified export cannot substitute for missing/tampered
	// independently authenticated text journal evidence.
	var event model.InteractiveEvent
	combinedMust(t, f.db.Take(&event, "execution_id = ? AND sequence = 1", v.scope.ExecutionID).Error)
	originalCipher := bytes.Clone(event.Ciphertext)
	bad := bytes.Clone(originalCipher)
	bad[len(bad)-1] ^= 1
	combinedMust(t, f.db.Model(&event).Update("ciphertext", bad).Error)
	deny(v.runtime, req, reserved.CheckpointID, raw, canaries)
	combinedMust(t, f.db.Model(&event).Update("ciphertext", originalCipher).Error)
	var wg sync.WaitGroup
	type outcome struct {
		r interactive.SuspendCaptureReceipt
		e error
	}
	results := make(chan outcome, 6)
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, e := v.CaptureSuspendCheckpoint(ctx, v.live, v.runtime, req, reserved.CheckpointID, raw, canaries)
			results <- outcome{r, e}
		}()
	}
	wg.Wait()
	close(results)
	var receipt interactive.SuspendCaptureReceipt
	for result := range results {
		if result.e != nil {
			t.Fatal("capture failed", result.e)
		}
		if receipt.CheckpointID == uuid.Nil {
			receipt = result.r
		}
		if receipt != result.r {
			t.Fatal("candidate was overwritten or extended")
		}
	}
	if receipt.CheckpointID != reserved.CheckpointID || receipt.CapturedMillis >= reserved.CaptureByMillis || receipt.ExpiresMillis > reserved.RetainUntilMillis {
		t.Fatal("invalid capture receipt")
	}
	var row model.InteractiveNativeCheckpoint
	combinedMust(t, f.db.Take(&row, "execution_id = ?", v.scope.ExecutionID).Error)
	if row.CheckpointID != receipt.CheckpointID || row.CreatedMillis != receipt.CapturedMillis || row.ExpiresMillis != receipt.ExpiresMillis || len(row.Ciphertext) == 0 || bytes.Contains(row.Ciphertext, []byte("synthetic initial checkpoint task")) {
		t.Fatal("bad encrypted candidate")
	}
	// Candidate acceptance does not represent stop or cleanup authority.
	var n int64
	combinedMust(t, f.db.Model(&model.InteractiveFinishProof{}).Where("execution_id = ?", v.scope.ExecutionID).Count(&n).Error)
	if n != 0 {
		t.Fatal("capture fabricated finish")
	}
	var lease model.WorkerLease
	combinedMust(t, f.db.Take(&lease, "execution_id = ?", v.scope.ExecutionID).Error)
	if lease.Phase != "executing" {
		t.Fatal("capture advanced lease")
	}
	if _, e = v.AdmitMessage(ctx, v.owner, uuid.New(), "late after capture"); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("captured candidate unfroze runtime", e)
	}
	if db.Dialector.Name() == "postgres" {
		for _, sql := range []string{"UPDATE interactive_native_checkpoints SET ciphertext=NULL WHERE FALSE", "DELETE FROM interactive_native_checkpoints WHERE FALSE"} {
			if db.Exec(sql).Error == nil {
				t.Fatal("control rewrites immutable candidate")
			}
		}
	}
	changed := suspendExport(t, v)
	changed["info"].(map[string]any)["title"] = "changed during retry"
	if _, e = v.CaptureSuspendCheckpoint(ctx, v.live, v.runtime, req, reserved.CheckpointID, marshalSuspend(t, changed), canaries); e == nil {
		t.Fatal("changed but otherwise qualified retry accepted")
	}
	// Retained candidate tampering cannot recover a receipt.
	bad = bytes.Clone(row.Ciphertext)
	bad[len(bad)-1] ^= 1
	combinedMust(t, f.db.Model(&row).Update("ciphertext", bad).Error)
	if _, e = v.CaptureSuspendCheckpoint(ctx, v.live, v.runtime, req, reserved.CheckpointID, raw, canaries); e == nil {
		t.Fatal("tampered capture recovered")
	}
}

func TestBrokerInteractiveSuspendCaptureTimeout(t *testing.T) {
	f := makeBrokerFixture(t)
	db := f.db
	if os.Getenv("DELEGROVE_TEST_POSTGRES") != "" {
		db, _ = processControlDB(t, f.db)
	}
	ctx := t.Context()
	for _, captureFirst := range []bool{false, true} {
		v := makeSuspendFixture(t, f, db)
		raw := marshalSuspend(t, suspendExport(t, v))
		canaries := [][]byte{[]byte("synthetic-control-canary")}
		combinedMust(t, f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", v.scope.ExecutionID).Update("deadline", time.Now().Add(2*time.Second)).Error)
		req := uuid.New()
		r, e := v.ReserveSuspend(ctx, v.owner, v.ready.ReadyID, req)
		combinedMust(t, e)
		combinedMust(t, f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", v.scope.ExecutionID).Update("deadline", time.Now().Add(time.Hour)).Error)
		var first interactive.SuspendCaptureReceipt
		if captureFirst {
			first, e = v.CaptureSuspendCheckpoint(ctx, v.live, v.runtime, req, r.CheckpointID, raw, canaries)
			combinedMust(t, e)
		}
		if delay := time.Until(time.UnixMilli(r.CaptureByMillis).Add(50 * time.Millisecond)); delay > 0 {
			time.Sleep(delay)
		}
		got, e := v.CaptureSuspendCheckpoint(ctx, v.live, v.runtime, req, r.CheckpointID, raw, canaries)
		if captureFirst {
			if e != nil || got != first {
				t.Fatal("exact receipt lost after capture window", e)
			}
		} else if !errors.Is(e, interactive.ErrConflict) || got.CheckpointID != uuid.Nil {
			t.Fatal("new capture accepted after deadline", e)
		}
		if _, e = v.AdmitMessage(ctx, v.owner, uuid.New(), "late after timeout"); !errors.Is(e, interactive.ErrDenied) {
			t.Fatal("capture timeout reopened runtime", e)
		}
	}
}

func TestBrokerInteractiveSuspendStopAuthorization(t *testing.T) {
	f := makeBrokerFixture(t)
	db := f.db
	if os.Getenv("DELEGROVE_TEST_POSTGRES") != "" {
		db, _ = processControlDB(t, f.db)
	}
	ctx := t.Context()
	v := makeSuspendFixture(t, f, db)
	canaries := [][]byte{[]byte("synthetic-control-canary")}
	req := uuid.New()
	reservation, e := v.ReserveSuspend(ctx, v.owner, v.ready.ReadyID, req)
	combinedMust(t, e)
	auth := func(guard interactive.NativeGuard, runtime string, request uuid.UUID, captured interactive.SuspendCaptureReceipt, ch interactive.FinishChallenge) (interactive.SuspendStopAuthorization, error) {
		return v.AuthorizeSuspendStop(ctx, guard, runtime, request, captured, ch, canaries)
	}
	deny := func(guard interactive.NativeGuard, runtime string, request uuid.UUID, captured interactive.SuspendCaptureReceipt, ch interactive.FinishChallenge) {
		t.Helper()
		if got, e := auth(guard, runtime, request, captured, ch); e == nil || got.CheckpointID != uuid.Nil {
			t.Fatal("invalid stop authorization", e)
		}
	}
	deny(v.live, v.runtime, req, interactive.SuspendCaptureReceipt{CheckpointID: reservation.CheckpointID, CapturedMillis: time.Now().UnixMilli(), ExpiresMillis: reservation.RetainUntilMillis}, v.challenge)
	captured, e := v.CaptureSuspendCheckpoint(ctx, v.live, v.runtime, req, reservation.CheckpointID, marshalSuspend(t, suspendExport(t, v)), canaries)
	combinedMust(t, e)
	deny(v.live, "ses_foreign", req, captured, v.challenge)
	deny(v.live, v.runtime, uuid.New(), captured, v.challenge)
	badReceipt := captured
	badReceipt.CheckpointID = uuid.New()
	deny(v.live, v.runtime, req, badReceipt, v.challenge)
	badReceipt = captured
	badReceipt.ExpiresMillis++
	deny(v.live, v.runtime, req, badReceipt, v.challenge)
	badChallenge := v.challenge
	badChallenge.Anchor = "msg_stale"
	deny(v.live, v.runtime, req, captured, badChallenge)
	badChallenge = v.challenge
	badChallenge.CommandSequence++
	deny(v.live, v.runtime, req, captured, badChallenge)
	deny(func(*gorm.DB) (interactive.NativeScope, error) {
		return interactive.NativeScope{}, interactive.ErrDenied
	}, v.runtime, req, captured, v.challenge)
	var row model.InteractiveNativeCheckpoint
	combinedMust(t, f.db.Take(&row, "execution_id = ?", v.scope.ExecutionID).Error)
	original := bytes.Clone(row.Ciphertext)
	bad := bytes.Clone(original)
	bad[len(bad)-1] ^= 1
	combinedMust(t, f.db.Model(&row).Update("ciphertext", bad).Error)
	deny(v.live, v.runtime, req, captured, v.challenge)
	combinedMust(t, f.db.Model(&row).Update("ciphertext", original).Error)
	var count int64
	combinedMust(t, f.db.Model(&model.InteractiveSuspendStopProof{}).Where("execution_id = ?", v.scope.ExecutionID).Count(&count).Error)
	if count != 0 {
		t.Fatal("invalid requests fabricated stop proof")
	}
	// Bound the authorization by a fresh shorter lease deadline. The
	// exact authenticated retry cannot renew it after deadline extension.
	combinedMust(t, f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", v.scope.ExecutionID).Update("deadline", time.Now().Add(4*time.Second)).Error)
	type outcome struct {
		r interactive.SuspendStopAuthorization
		e error
	}
	results := make(chan outcome, 6)
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, e := auth(v.live, v.runtime, req, captured, v.challenge)
			results <- outcome{r, e}
		}()
	}
	wg.Wait()
	close(results)
	var expected interactive.SuspendStopAuthorization
	for x := range results {
		combinedMust(t, x.e)
		if expected.CheckpointID == uuid.Nil {
			expected = x.r
		}
		if expected != x.r {
			t.Fatal("stop proof renewed")
		}
	}
	if expected.CheckpointID != captured.CheckpointID || expected.AuthorizedMillis < captured.CapturedMillis || expected.StopByMillis > time.Now().Add(4*time.Second).UnixMilli() || expected.StopByMillis > reservation.CaptureByMillis {
		t.Fatal("invalid stop window")
	}
	var proof model.InteractiveSuspendStopProof
	combinedMust(t, f.db.Take(&proof, "execution_id = ?", v.scope.ExecutionID).Error)
	raw, e := json.Marshal(proof)
	combinedMust(t, e)
	if !bytes.Equal(raw, []byte("{}")) {
		t.Fatal("private stop proof exposed")
	}
	if db.Dialector.Name() == "postgres" {
		for _, sql := range []string{"UPDATE interactive_suspend_stop_proofs SET stop_tag='' WHERE FALSE", "DELETE FROM interactive_suspend_stop_proofs WHERE FALSE"} {
			if db.Exec(sql).Error == nil {
				t.Fatal("control can rewrite stop authority")
			}
		}
	}
	originalTag := proof.StopTag
	combinedMust(t, f.db.Model(&proof).Update("stop_tag", strings.Repeat("a", 64)).Error)
	deny(v.live, v.runtime, req, captured, v.challenge)
	combinedMust(t, f.db.Model(&proof).Update("stop_tag", originalTag).Error)
	recovered, e := auth(v.live, v.runtime, req, captured, v.challenge)
	combinedMust(t, e)
	if recovered != expected {
		t.Fatal("exact authorization recovery changed")
	}
	combinedMust(t, f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", v.scope.ExecutionID).Update("deadline", time.Now().Add(time.Hour)).Error)
	if d := time.Until(time.UnixMilli(expected.StopByMillis).Add(50 * time.Millisecond)); d > 0 {
		time.Sleep(d)
	}
	deny(v.live, v.runtime, req, captured, v.challenge)
	if _, e = v.AdmitMessage(ctx, v.owner, uuid.New(), "late after expired stop"); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("expired stop resumed admission", e)
	}
	combinedMust(t, f.db.Model(&model.InteractiveFinishProof{}).Where("execution_id = ?", v.scope.ExecutionID).Count(&count).Error)
	if count != 0 {
		t.Fatal("stop authorization forged Finish")
	}
	combinedMust(t, f.db.Model(&model.InteractiveWorkspaceCheckpoint{}).Where("execution_id = ?", v.scope.ExecutionID).Count(&count).Error)
	if count != 0 {
		t.Fatal("stop authorization forged collected workspace")
	}
	var lease model.WorkerLease
	combinedMust(t, f.db.Take(&lease, "execution_id = ?", v.scope.ExecutionID).Error)
	if lease.Phase != "executing" {
		t.Fatal("stop authorization advanced actual lease")
	}
}

func TestBrokerStoppedSuspendEvidence(t *testing.T) {
	f := makeBrokerFixture(t)
	db := f.db
	if os.Getenv("DELEGROVE_TEST_POSTGRES") != "" {
		db, _ = processControlDB(t, f.db)
	}
	v := makeSuspendFixture(t, f, db)
	ctx := t.Context()
	canaries := [][]byte{[]byte("synthetic-control-canary")}
	req := uuid.New()
	reserve, e := v.ReserveSuspend(ctx, v.owner, v.ready.ReadyID, req)
	combinedMust(t, e)
	receipt, e := v.CaptureSuspendCheckpoint(ctx, v.live, v.runtime, req, reserve.CheckpointID, marshalSuspend(t, suspendExport(t, v)), canaries)
	combinedMust(t, e)
	authorization, e := v.AuthorizeSuspendStop(ctx, v.live, v.runtime, req, receipt, v.challenge, canaries)
	combinedMust(t, e)
	// The guard is deliberately synthetic. This test exercises the
	// historical verifier against independently seeded private phase rows;
	// it does not pretend a real provider observed a terminal pod.
	guard := interactive.StoppedSuspendGuard(v.live)
	deny := func(g interactive.StoppedSuspendGuard) {
		t.Helper()
		if got, err := v.VerifyStoppedSuspendForCollection(ctx, g, canaries); err == nil || got.CheckpointID != uuid.Nil {
			t.Fatal("unqualified stopped evidence", err)
		}
	}
	deny(guard)
	var grant model.InteractiveRuntimeGrant
	combinedMust(t, f.db.Take(&grant, "execution_id = ?", v.scope.ExecutionID).Error)
	ns := uuid.NewString()
	w := model.ExecutionWorkspace{ExecutionID: v.scope.ExecutionID, SessionID: v.scope.SessionID, OwnerID: v.scope.OwnerID, TeamID: v.scope.TeamID, LaunchHolderID: grant.HolderID, LaunchFence: v.scope.Fence, Binding: grant.Installation, AccessRevision: grant.AccessEpoch, AgentInputDigest: grant.InputDigest, AgentRunMode: grant.Mode, NamespaceUID: ns, ClaimName: "synthetic-checkpoint-claim", StageSenderDigest: strings.Repeat("3", 64), StageReceiverDigest: strings.Repeat("3", 64)}
	combinedMust(t, f.db.Create(&w).Error)
	now := time.Now().UTC()
	term := time.UnixMilli(authorization.AuthorizedMillis).UTC()
	// Simulate positive provider evidence in the already-verified journal
	// shape. All actual provider mutation remains outside this fixture.
	issued := time.UnixMilli(grant.IssuedMillis).UTC()
	expiry := time.UnixMilli(grant.ExpiresMillis).UTC()
	p := model.WorkspacePhase{ExecutionID: v.scope.ExecutionID, Phase: "agent", LaunchFence: v.scope.Fence, NamespaceUID: ns, PodName: "synthetic-checkpoint-agent", PodUID: grant.PodID.String(), PlanDigest: grant.PhasePlanDigest, CredentialDigest: grant.CertificateDigest, RunSeconds: 60, CreateRequestedAt: &issued, BoundAt: &issued, ActivationRequestedAt: &issued, ActivatedAt: &issued, CredentialIssuedAt: &issued, CredentialExpiresAt: &expiry, SecretObservedAt: &issued, SecretRemovedAt: &issued, TerminalSuccess: true, TerminalFinishedAt: &term, TerminalObservedAt: &now, TerminalDigest: strings.Repeat("d", 64), AbsentAt: &now}
	combinedMust(t, f.db.Create(&p).Error)
	// Even complete historical-looking rows are not authority while the
	// execution is still running or an ordinary successful Finish.
	deny(guard)
	leaseUpdate := func(fields map[string]any) {
		combinedMust(t, f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", v.scope.ExecutionID).Updates(fields).Error)
	}
	leaseUpdate(map[string]any{"phase": "cleaning", "result": model.Succeeded})
	deny(guard)
	leaseUpdate(map[string]any{"result": model.Suspended})
	phaseUpdate := func(fields map[string]any) {
		combinedMust(t, f.db.Model(&model.WorkspacePhase{}).Where("execution_id = ? AND phase = ?", v.scope.ExecutionID, "agent").Updates(fields).Error)
	}
	phaseUpdate(map[string]any{"absent_at": nil})
	deny(guard)
	phaseUpdate(map[string]any{"absent_at": now})
	phaseUpdate(map[string]any{"terminal_finished_at": time.UnixMilli(authorization.StopByMillis)})
	deny(guard)
	phaseUpdate(map[string]any{"terminal_finished_at": term, "terminal_success": false})
	deny(guard)
	phaseUpdate(map[string]any{"terminal_success": true, "pod_uid": uuid.NewString()})
	deny(guard)
	phaseUpdate(map[string]any{"pod_uid": grant.PodID.String()})
	// Different current owner/lease context cannot make use of old capture.
	deny(func(*gorm.DB) (interactive.NativeScope, error) {
		return interactive.NativeScope{}, interactive.ErrDenied
	})
	ev, e := v.VerifyStoppedSuspendForCollection(ctx, guard, canaries)
	combinedMust(t, e)
	var proof model.InteractiveSuspendStopProof
	combinedMust(t, f.db.Take(&proof, "execution_id = ?", v.scope.ExecutionID).Error)
	if ev.Scope.Scope != v.scope || ev.Scope.Generation != grant.Generation || ev.CheckpointID != reserve.CheckpointID || ev.Installation != grant.Installation ||
		ev.TerminalDigest != p.TerminalDigest || ev.ReservationTag != proof.IntentTag || ev.NativeContentTag != proof.NativeTag || ev.RetainUntilMillis != receipt.ExpiresMillis {
		t.Fatal("wrong exact checkpoint lineage")
	}
	again, e := v.VerifyStoppedSuspendForCollection(ctx, guard, canaries)
	combinedMust(t, e)
	if again != ev {
		t.Fatal("read-only evidence changed")
	}
	var candidate model.InteractiveNativeCheckpoint
	combinedMust(t, f.db.Take(&candidate, "execution_id = ?", v.scope.ExecutionID).Error)
	original := bytes.Clone(candidate.Ciphertext)
	bad := bytes.Clone(original)
	bad[len(bad)-1] ^= 1
	combinedMust(t, f.db.Model(&candidate).Update("ciphertext", bad).Error)
	deny(guard)
	combinedMust(t, f.db.Model(&candidate).Update("ciphertext", original).Error)
	combinedMust(t, f.db.Model(&w).Update("reclaim_requested_at", now).Error)
	deny(guard)
	combinedMust(t, f.db.Model(&w).Update("reclaim_requested_at", nil).Error)
	combinedMust(t, f.db.Model(&model.Session{}).Where("id = ?", v.scope.SessionID).Update("status", model.CancelRequested).Error)
	deny(guard)
	combinedMust(t, f.db.Model(&model.Session{}).Where("id = ?", v.scope.SessionID).Update("status", model.Running).Error)
	combinedMust(t, f.db.Model(&model.User{}).Where("id = ?", v.scope.OwnerID).Update("suspended", true).Error)
	deny(guard)
	var count int64
	combinedMust(t, f.db.Model(&model.InteractiveWorkspaceCheckpoint{}).Where("execution_id = ?", v.scope.ExecutionID).Count(&count).Error)
	if count != 0 {
		t.Fatal("historical verifier manufactured a full-tree candidate")
	}
}
