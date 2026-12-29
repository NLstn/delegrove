package broker

import (
	"bytes"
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

func TestBrokerInteractiveExplicitFinish(t *testing.T) {
	f := makeBrokerFixture(t)
	db := f.db
	if os.Getenv("DELEGROVE_TEST_POSTGRES") != "" {
		db, _ = processControlDB(t, f.db)
	}
	ctx := t.Context()
	scope := interactiveFixture(t, f, f.alice, uuid.Nil, 1)
	ns := interactive.NativeScope{Scope: scope, Generation: uuid.New()}
	var lease model.WorkerLease
	combinedMust(t, f.db.Take(&lease, "execution_id = ?", scope.ExecutionID).Error)
	now := time.Now()
	grant := model.InteractiveRuntimeGrant{ExecutionID: scope.ExecutionID, SessionID: scope.SessionID, OwnerID: scope.OwnerID, TeamID: scope.TeamID, Fence: scope.Fence, HolderID: lease.HolderID, PodID: uuid.New(), Installation: f.bind, InputDigest: strings.Repeat("a", 64), PhasePlanDigest: strings.Repeat("b", 64), CertificateDigest: strings.Repeat("c", 64), Mode: env.WorkspaceInteractiveV1, Generation: ns.Generation, KeyID: "fixture", IssuedMillis: now.Add(-time.Second).UnixMilli(), ExpiresMillis: now.Add(5 * time.Minute).UnixMilli()}
	combinedMust(t, f.db.Create(&grant).Error)
	guard := func(*gorm.DB) (interactive.NativeScope, error) { return ns, nil }
	owner := fixtureMessageOwner(scope)
	keys, _ := interactiveKeys(t)
	j := interactiveJournal(t, db, keys)
	creation, e := j.BeginNativeSession(ctx, guard)
	combinedMust(t, e)
	_, e = j.BindNativeSession(ctx, guard, creation, "ses_finish_fixture")
	combinedMust(t, e)
	if p, e := j.ProbeFinish(ctx, guard, "ses_finish_fixture"); e != nil || p != nil {
		t.Fatal("empty native session ready", e)
	}
	ackMessage := func(id uuid.UUID, text string) {
		t.Helper()
		_, e := j.AdmitMessage(ctx, owner, id, text)
		combinedMust(t, e)
		d, e := j.ClaimMessage(ctx, j.BoundNativeGuard(guard, "ses_finish_fixture", false))
		if e != nil || d == nil || d.ID != id {
			t.Fatal("claim", e)
		}
		_, e = j.ObserveMessageAdmission(ctx, j.BoundNativeGuard(guard, "ses_finish_fixture", false), id, d.RuntimeMessageID, d.Text)
		combinedMust(t, e)
	}
	first := uuid.New()
	ackMessage(first, "synthetic first owner prompt")
	v, e := j.EnsureNativeAnchor(ctx, guard, "ses_finish_fixture")
	combinedMust(t, e)
	if p, e := j.ProbeFinish(ctx, guard, "ses_finish_fixture"); e != nil || p != nil {
		t.Fatal("admitted but unsettled prompt ready", e)
	}
	receipt, e := j.AppendCompleted(ctx, j.BoundNativeGuard(guard, "ses_finish_fixture", true), "assistant-message:msg_finish_response", []string{"synthetic result"}, [][]byte{[]byte("synthetic-control-canary")})
	combinedMust(t, e)
	v, e = j.AdvanceBoundNativeAnchor(ctx, guard, "ses_finish_fixture", interactive.NativeAdvance{Revision: v.Revision, OldAnchor: v.Anchor, NewAnchor: "msg_finish_idle", Receipts: []interactive.NativeEventReceipt{{MessageID: "msg_finish_response", Sequence: receipt.Sequence}}})
	combinedMust(t, e)
	probe, e := j.ProbeFinish(ctx, guard, "ses_finish_fixture")
	if e != nil || probe == nil || probe.Status != nil {
		t.Fatal("probe before positive native witness", e)
	}
	if _, e = j.RequestFinish(ctx, owner, uuid.New(), uuid.New()); !errors.Is(e, interactive.ErrConflict) {
		t.Fatal("finish without witness", e)
	}
	if _, e = j.ObserveIdle(ctx, guard, "ses_foreign", probe.Challenge); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("foreign runtime readiness", e)
	}
	stale := probe.Challenge
	stale.CommandSequence++
	if _, e = j.ObserveIdle(ctx, guard, "ses_finish_fixture", stale); !errors.Is(e, interactive.ErrConflict) {
		t.Fatal("wrong command watermark", e)
	}
	ready, e := j.ObserveIdle(ctx, guard, "ses_finish_fixture", probe.Challenge)
	combinedMust(t, e)
	if ready.State != "ready" || ready.RequestID != nil {
		t.Fatal("idle is not explicit finish")
	}
	if status, e := j.ReadFinishStatus(ctx, owner); e != nil || status == nil || status.ReadyID != ready.ReadyID {
		t.Fatal("owner readiness status", e)
	}
	foreignOwner := scope
	foreignOwner.OwnerID = f.bob.Owner
	if status, e := j.ReadFinishStatus(ctx, fixtureMessageOwner(foreignOwner)); e == nil || status != nil {
		t.Fatal("foreign owner saw readiness", e)
	}

	repeated, e := j.ObserveIdle(ctx, guard, "ses_finish_fixture", probe.Challenge)
	combinedMust(t, e)
	if repeated.ReadyID != ready.ReadyID {
		t.Fatal("duplicate observation replaced readiness")
	}
	second := uuid.New()
	ackMessage(second, "synthetic second owner prompt")
	if _, e = j.RequestFinish(ctx, owner, ready.ReadyID, uuid.New()); !errors.Is(e, interactive.ErrConflict) {
		t.Fatal("stale readiness allowed", e)
	}
	if status, e := j.ReadFinishStatus(ctx, owner); e != nil || status != nil {
		t.Fatal("owner saw stale readiness", e)
	}

	// Simulate actual latest idle after the second native command.
	v, e = j.AdvanceBoundNativeAnchor(ctx, guard, "ses_finish_fixture", interactive.NativeAdvance{Revision: v.Revision, OldAnchor: v.Anchor, NewAnchor: "msg_finish_idle2", Receipts: []interactive.NativeEventReceipt{}})
	combinedMust(t, e)
	probe, e = j.ProbeFinish(ctx, guard, "ses_finish_fixture")
	if e != nil || probe == nil || probe.Status != nil {
		t.Fatal("stale ready still appears active", e)
	}
	ready, e = j.ObserveIdle(ctx, guard, "ses_finish_fixture", probe.Challenge)
	combinedMust(t, e)
	foreign := scope
	foreign.OwnerID = f.bob.Owner
	if _, e = j.RequestFinish(ctx, fixtureMessageOwner(foreign), ready.ReadyID, uuid.New()); e == nil {
		t.Fatal("foreign owner finished")
	}
	// Several concurrent different explicit finish requests: exactly one.
	var wg sync.WaitGroup
	type result struct {
		id uuid.UUID
		e  error
	}
	ch := make(chan result, 6)
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id := uuid.New()
			_, e := j.RequestFinish(ctx, owner, ready.ReadyID, id)
			ch <- result{id, e}
		}()
	}
	wg.Wait()
	close(ch)
	var requested uuid.UUID
	for r := range ch {
		if r.e == nil {
			if requested != uuid.Nil {
				t.Fatal("duplicate finish request")
			}
			requested = r.id
		} else if !errors.Is(r.e, interactive.ErrConflict) {
			t.Fatal("unexpected finish error", r.e)
		}
	}
	if requested == uuid.Nil {
		t.Fatal("no finish request admitted")
	}
	if _, e = j.AdmitMessage(ctx, owner, uuid.New(), "late prompt"); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("new prompt after explicit finish", e)
	}
	if _, e = j.AppendCompleted(ctx, j.BoundNativeGuard(guard, "ses_finish_fixture", true), "assistant-message:msg_late", []string{"late output"}, nil); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("new native output after request", e)
	}
	if _, e = j.AdvanceBoundNativeAnchor(ctx, guard, "ses_finish_fixture", interactive.NativeAdvance{Revision: v.Revision, OldAnchor: v.Anchor, NewAnchor: "msg_late_idle", Receipts: []interactive.NativeEventReceipt{}}); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("new native checkpoint after request", e)
	}
	if _, e = j.AcceptFinish(ctx, guard, "ses_finish_fixture", probe.Challenge, ready.ReadyID, uuid.New()); !errors.Is(e, interactive.ErrConflict) {
		t.Fatal("wrong finish ack", e)
	}
	accepted, e := j.AcceptFinish(ctx, guard, "ses_finish_fixture", probe.Challenge, ready.ReadyID, requested)
	combinedMust(t, e)
	if accepted.State != "accepted" || accepted.RequestID == nil || *accepted.RequestID != requested {
		t.Fatal("wrong accepted finish")
	}
	recovered, e := j.AcceptFinish(ctx, guard, "ses_finish_fixture", probe.Challenge, ready.ReadyID, requested)
	combinedMust(t, e)
	if recovered.State != "accepted" || *recovered.RequestID != requested {
		t.Fatal("lost finish acceptance not recovered")
	}
	var stored model.InteractiveFinish
	combinedMust(t, f.db.Take(&stored, "execution_id = ?", scope.ExecutionID).Error)
	var proof model.InteractiveFinishProof
	combinedMust(t, f.db.Take(&proof, "execution_id = ?", scope.ExecutionID).Error)
	if proof.Digest != stored.AcceptDigest || proof.AcceptedMillis != stored.AcceptedMillis || proof.GrantGeneration != ns.Generation || bytes.Contains([]byte(stored.CheckpointTag), []byte("msg_finish_idle2")) {
		t.Fatal("wrong or plaintext finish proof")
	}
	if _, e = j.PruneFinishes(ctx, model.Scope{Owner: scope.OwnerID, Team: scope.TeamID}, scope.SessionID); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("active finish pruned", e)
	}
	if db.Dialector.Name() == "postgres" {
		if e = db.Exec("UPDATE interactive_finish_proofs SET digest='' WHERE FALSE").Error; e == nil {
			t.Fatal("control can rewrite accepted proof")
		}
		if e = db.Exec("UPDATE interactive_finishes SET grant_generation=NULL WHERE FALSE").Error; e == nil {
			t.Fatal("control can replace finish scope")
		}
	}
	// Terminal lease-free retention removes only the private readiness
	// state; the nonsecret accepted proof and monotonic cursor remain.
	combinedMust(t, f.db.Model(&model.Session{}).Where("id = ?", scope.SessionID).Update("status", model.Succeeded).Error)
	combinedMust(t, f.db.Model(&model.Execution{}).Where("id = ?", scope.ExecutionID).Updates(map[string]any{"status": model.Succeeded, "finished_at": time.Now().UTC()}).Error)
	combinedMust(t, f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", scope.ExecutionID).Updates(map[string]any{"phase": "terminal", "result": model.Succeeded}).Error)
	combinedMust(t, f.db.Model(&model.InteractiveFinish{}).Where("execution_id = ?", scope.ExecutionID).Update("retain_until_millis", time.Now().Add(-time.Second).UnixMilli()).Error)
	n, e := j.PruneFinishes(ctx, model.Scope{Owner: scope.OwnerID, Team: scope.TeamID}, scope.SessionID)
	if e != nil || n != 1 {
		t.Fatal("terminal bounded finish retention", n, e)
	}
	var count int64
	combinedMust(t, f.db.Model(&model.InteractiveFinishProof{}).Where("execution_id = ?", scope.ExecutionID).Count(&count).Error)
	if count != 1 {
		t.Fatal("positive receipt removed with readiness")
	}
	var cursor model.InteractiveCursor
	combinedMust(t, f.db.Take(&cursor, "session_id = ?", scope.SessionID).Error)
	if cursor.LastSequence != 1 || cursor.LastCommandSequence != 2 {
		t.Fatal("finish pruning reset monotonic cursor")
	}

}
