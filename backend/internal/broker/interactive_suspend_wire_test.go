package broker

import (
	"errors"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	wire "github.com/nlstn/delegrove/backend/internal/interactivewire"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"gorm.io/gorm"
)

// The actual private mTLS handler, provider/source rechecks and restricted
// database role are exercised; the native JSON is synthetic schema fixture
// content. The separate pinned runner test compares actual direct HTTP
// export to the CLI. This test never stops a real or installed workload.
func testTypedSuspendCapture(t *testing.T, client *wire.Client, j *interactive.Journal, b *Broker, keys *runtimegrant.RuntimeCapabilityKeyring, proof interactiveOwnerProof, scope interactive.Scope, f *githubBrokerFixture, admin *gorm.DB, drop *atomic.Bool, management *managementNativeFixture) {
	t.Helper()
	ctx := t.Context()
	create, e := client.BeginNative(ctx)
	combinedMust(t, e)
	runtime := "ses_suspend_wire_fixture"
	_, e = client.BindNative(ctx, wire.Binding{ID: create, SessionID: runtime})
	combinedMust(t, e)
	bound, e := client.ForNativeSession(runtime)
	combinedMust(t, e)
	if p, e := bound.ProbeSuspend(ctx); e != nil || p != nil {
		t.Fatal("unreserved runtime saw suspend", e)
	}
	initial, e := bound.AdmitInitialMessage(ctx)
	combinedMust(t, e)
	d, e := bound.Claim(ctx)
	combinedMust(t, e)
	if d == nil || d.Message == nil || d.Message.ID != initial.ID {
		t.Fatal("initial prompt identity lost")
	}
	_, e = bound.ObserveMessage(ctx, wire.MessageReceipt{ID: d.Message.ID, RuntimeMessageID: d.Message.RuntimeMessageID, Text: d.Message.Text})
	combinedMust(t, e)
	anchor, e := bound.EnsureAnchor(ctx)
	combinedMust(t, e)
	receipt, e := bound.Append(ctx, wire.Completed{MessageID: "msg_suspend_output", Parts: []string{"synthetic result"}})
	combinedMust(t, e)
	_, e = bound.AdvanceAnchor(ctx, wire.Advance{Revision: anchor.Revision, OldAnchor: anchor.Anchor, NewAnchor: "msg_suspend_wire_idle", Receipts: []wire.EventReceipt{{MessageID: "msg_suspend_output", Sequence: receipt.Sequence}}})
	combinedMust(t, e)
	// The retained root includes an actual authenticated, acknowledged
	// read decision. A future restored runtime must not reopen that ID.
	oldRead := wire.ReadRequest{RuntimeID: "per_fixture", Action: "read", Resources: []string{"marker.txt"}}
	pending, e := bound.RegisterPermission(ctx, oldRead)
	combinedMust(t, e)
	decision, e := b.ownerDecidePermission(ctx, j, keys, proof, pending.ID, uuid.New(), "once")
	combinedMust(t, e)
	permissionClaim, e := bound.Claim(ctx)
	combinedMust(t, e)
	if permissionClaim == nil || permissionClaim.Permission == nil || permissionClaim.Permission.ID != decision.ID || permissionClaim.Permission.PermissionID != pending.ID {
		t.Fatal("old qualified permission was not claimed")
	}
	combinedMust(t, bound.CheckClaim(ctx, wire.ClaimCheck{ID: decision.ID, Kind: "permission"}))
	_, e = bound.ObservePermission(ctx, wire.PermissionReceipt{ID: decision.ID, PermissionID: pending.ID, Request: oldRead, Decision: "once"})
	combinedMust(t, e)
	probe, e := bound.ProbeFinish(ctx)
	combinedMust(t, e)
	if probe == nil {
		t.Fatal("missing ready witness")
	}
	ready, e := bound.ObserveIdle(ctx, probe.Challenge)
	combinedMust(t, e)
	request := uuid.New()
	var reservation interactive.SuspendReservation
	if management == nil {
		reservation, e = b.ownerReserveSuspend(ctx, j, keys, proof, ready.ReadyID, request)
		combinedMust(t, e)
	} else {
		m := management
		if _, e := m.client.Suspend(ctx, m.foreignLogin, m.foreignScope, ready.ReadyID, request); !errors.Is(e, interactive.ErrDenied) {
			t.Fatal("foreign owner suspended", e)
		}
		got, e := m.client.Suspend(ctx, m.login, m.scope, ready.ReadyID, request)
		combinedMust(t, e)
		same, e := m.client.Suspend(ctx, m.login, m.scope, ready.ReadyID, request)
		combinedMust(t, e)
		if got != same || !got.Valid(request) {
			t.Fatal("non-idempotent typed suspend acknowledgement")
		}
		if _, e := m.client.Suspend(ctx, m.login, m.scope, ready.ReadyID, uuid.New()); !errors.Is(e, interactive.ErrConflict) {
			t.Fatal("different suspend request accepted", e)
		}
		var intent model.InteractiveSuspendIntent
		combinedMust(t, admin.Take(&intent, "execution_id=?", scope.ExecutionID).Error)
		reservation = interactive.SuspendReservation{ReadyID: intent.ReadyID, RequestID: intent.RequestID, CheckpointID: intent.CheckpointID, CaptureByMillis: intent.CaptureByMillis, RetainUntilMillis: intent.RetainUntilMillis}
	}
	p, e := bound.ProbeSuspend(ctx)
	combinedMust(t, e)
	if p == nil || p.Reservation.CheckpointID != reservation.CheckpointID || p.Reservation.RequestID != request || p.Challenge != probe.Challenge {
		t.Fatal("wrong authenticated suspend probe")
	}
	wrong, e := client.ForNativeSession("ses_wrong")
	combinedMust(t, e)
	if p, e = wrong.ProbeSuspend(ctx); !errors.Is(e, interactive.ErrDenied) || p != nil {
		t.Fatal("foreign native ID received capture authority", e)
	}
	vf := suspendFixture{scope: scope, runtime: runtime, challenge: probe.Challenge.Journal()}
	doc := suspendExport(t, vf)
	doc["messages"].([]any)[0].(map[string]any)["text"] = d.Message.Text
	raw := marshalSuspend(t, doc)
	defer clear(raw)
	capture := wire.SuspendCapture{RequestID: request, CheckpointID: reservation.CheckpointID, Export: raw}
	if _, e = bound.CaptureSuspend(ctx, wire.SuspendCapture{RequestID: uuid.New(), CheckpointID: capture.CheckpointID, Export: raw}); !errors.Is(e, interactive.ErrConflict) {
		t.Fatal("wrong mTLS capture request ID accepted", e)
	}
	if _, e = wrong.CaptureSuspend(ctx, capture); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("wrong runtime submitted export", e)
	}
	drop.Store(true)
	if _, e = bound.CaptureSuspend(ctx, capture); !errors.Is(e, interactive.ErrUnavailable) {
		t.Fatal("lost capture response incorrectly succeeded", e)
	}
	var row model.InteractiveNativeCheckpoint
	combinedMust(t, admin.Take(&row, "execution_id = ?", scope.ExecutionID).Error)
	result, e := bound.CaptureSuspend(ctx, capture)
	combinedMust(t, e)
	if result.CheckpointID != row.CheckpointID || result.CapturedMillis != row.CreatedMillis || result.ExpiresMillis != row.ExpiresMillis {
		t.Fatal("lost candidate receipt did not recover exact immutable record")
	}
	// The separate stop proof requires the durable receipt plus current
	// positive idle challenge, not the capture request by itself.
	stop := wire.SuspendStopRequest{RequestID: request, Capture: result, Challenge: probe.Challenge}
	bad := stop
	bad.Challenge.Anchor = "msg_stale_idle"
	if _, e = bound.AuthorizeSuspendStop(ctx, bad); !errors.Is(e, interactive.ErrConflict) {
		t.Fatal("stale idle permitted stop", e)
	}
	if _, e = wrong.AuthorizeSuspendStop(ctx, stop); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("foreign runtime permitted stop", e)
	}
	drop.Store(true)
	if _, e = bound.AuthorizeSuspendStop(ctx, stop); !errors.Is(e, interactive.ErrUnavailable) {
		t.Fatal("lost stop authorization response incorrectly succeeded", e)
	}
	var stopProof model.InteractiveSuspendStopProof
	combinedMust(t, admin.Take(&stopProof, "execution_id = ?", scope.ExecutionID).Error)
	stopped, e := bound.AuthorizeSuspendStop(ctx, stop)
	combinedMust(t, e)
	if stopped.CheckpointID != stopProof.CheckpointID || stopped.AuthorizedMillis != stopProof.AuthorizedMillis || stopped.StopByMillis != stopProof.StopByMillis {
		t.Fatal("lost stop authorization did not recover exact immutable record")
	}
	f.mode.Store("revoked")
	if _, e = bound.AuthorizeSuspendStop(ctx, stop); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("revoked source received stop authorization", e)
	}
	if _, e = bound.CaptureSuspend(ctx, capture); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("revoked upstream received checkpoint receipt", e)
	}
	if p, e = bound.ProbeSuspend(ctx); !errors.Is(e, interactive.ErrDenied) || p != nil {
		t.Fatal("revoked upstream received probe", e)
	}
	f.mode.Store("")
	if d, e = bound.Claim(ctx); !errors.Is(e, interactive.ErrDenied) || d != nil {
		t.Fatal("capture reopened command admission", e)
	}
	var n int64
	combinedMust(t, admin.Model(&model.InteractiveFinishProof{}).Where("execution_id = ?", scope.ExecutionID).Count(&n).Error)
	if n != 0 {
		t.Fatal("capture signaled finish")
	}
}
