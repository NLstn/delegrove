package broker

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	wire "github.com/nlstn/delegrove/backend/internal/interactivewire"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runner"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
)

// Real pinned native process and actual sidecar loop on the same disposable
// host, with separate fixed numeric listeners. Production binaries invoke
// these same wrappers. No installed interactive Pod is implied.
func testActualInteractiveProcessLoop(t *testing.T, binary string, in runner.WorkspaceAgentInput, control *wire.Client, journal *interactive.Journal, scope interactive.Scope, secrets runtimegrant.RuntimeGrantSecrets, x *inferenceFixture, handler http.Handler, b *Broker, keys *runtimegrant.RuntimeCapabilityKeyring, proof interactiveOwnerProof, management *managementNativeFixture) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	root, scratch := t.TempDir(), t.TempDir()
	source := filepath.Join(root, "source", "nested")
	combinedMust(t, os.MkdirAll(source, 0700))
	file := filepath.Join(source, "source.txt")
	marker := "Synthetic interactive process source"
	edit := "INTERACTIVE_PROCESS_EDITED\n"
	combinedMust(t, os.WriteFile(file, []byte(marker+"\n"), 0600))
	_, digest, e := runner.EncodeWorkspaceAgentInput(in)
	combinedMust(t, e)
	fixture := &interactivePilotModel{initial: in.Prompt, path: file, source: marker, edit: edit}
	hook := fixture.hook
	x.interactiveChat.Store(&hook)
	defer x.interactiveChat.Store(nil)
	ownerDrive := interactiveFixtureOwnerDrive{}
	agentDone, bridgeDone := make(chan error, 1), make(chan error, 1)
	go func() {
		bridgeDone <- runner.RunPrivateInteractiveBridge(ctx, handler, control, digest, secrets.LocalCapability, secrets.ServerPassword, "small")
	}()
	// Deliberately start the sidecar first. It must not consume creation
	// intent during the missing native runtime window.
	select {
	case e := <-bridgeDone:
		t.Fatal("bridge stopped before native launch", e)
	case <-time.After(300 * time.Millisecond):
	}
	if view, e := control.ReadNative(ctx); e != nil || view != nil {
		t.Fatal("startup raced durable native creation", e)
	}
	go func() {
		agentDone <- runner.RunPrivateInteractiveAgent(ctx, in, digest, root, scratch, binary, secrets.LocalCapability, secrets.ServerPassword)
	}()
	var bound *wire.Client
	for ownerDrive.finish == uuid.Nil {
		select {
		case e := <-agentDone:
			t.Fatal("agent stopped before explicit finish", e)
		case e := <-bridgeDone:
			t.Fatal("sidecar stopped before explicit finish", e)
		default:
		}
		if management != nil {
			ownerDrive.stepManagement(t, ctx, x.f.db, management)
		} else {
			ownerDrive.stepAuthorized(t, ctx, x.f.db, journal, b, keys, proof, x.f.bob)
		}
		if ctx.Err() != nil {
			t.Fatal("process loop did not finish")
		}
		time.Sleep(250 * time.Millisecond)
	}
	v, e := control.ReadNative(ctx)
	if e != nil || v == nil {
		t.Fatal("missing bound native view", e)
	}
	bound, e = control.ForNativeSession(v.SessionID)
	combinedMust(t, e)
	select {
	case e := <-agentDone:
		if e != nil {
			t.Fatal("agent failed after positive owner finish", e)
		}
	case <-ctx.Done():
		t.Fatal("agent did not stop after explicit finish")
	}
	// The actual pinned process has just stopped. A Kubernetes API
	// receipt rounds its FinishedAt to whole seconds. Keep the
	// coordinator's strict proof-before-exit check intact.
	observedFinishedMillis := time.Now().UTC().Truncate(time.Second).UnixMilli()
	var finishProof model.InteractiveFinishProof
	combinedMust(t, x.f.db.Take(&finishProof, "execution_id = ?", scope.ExecutionID).Error)
	if observedFinishedMillis < finishProof.AcceptedMillis {
		t.Fatal("actual native exit rounds before control finish acceptance")
	}
	probe, e := bound.ProbeFinish(ctx)
	if e != nil || probe == nil || probe.Status == nil || probe.Status.State != "accepted" || probe.Status.RequestID == nil || *probe.Status.RequestID != ownerDrive.finish {
		t.Fatal("process loop has no durable accepted finish", e)
	}
	initial, e := bound.AdmitInitialMessage(ctx)
	if e != nil || initial.ID != interactive.InitialMessageID(scope) || initial.State != "acknowledged" || initial.Sequence != 1 {
		t.Fatal("original submission did not reconcile idempotently", e)
	}
	cancel()
	select {
	case e := <-bridgeDone:
		if e != nil {
			t.Fatal("sidecar did not drain normally", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("sidecar did not stop")
	}
	actual, e := os.ReadFile(file)
	combinedMust(t, e)
	if !bytes.Equal(actual, []byte(edit)) || fixture.initialCalls.Load() != 1 || fixture.reads.Load() != 1 || fixture.writes.Load() != 1 || fixture.followups.Load() != 1 || fixture.failures.Load() != 0 || x.chatCalls.Load() != 4 {
		t.Fatalf("interactive native edit or owner sequence was not exact: initial=%d read=%d write=%d followup=%d failures=%d calls=%d", fixture.initialCalls.Load(), fixture.reads.Load(), fixture.writes.Load(), fixture.followups.Load(), fixture.failures.Load(), x.chatCalls.Load())
	}
	t.Log("Actual native agent and trusted sidecar loops: sidecar-before-agent readiness, exact original prompt, owner-approved native read, actual edit, follow-up, explicit finish, positive local termination and drained bridge.")
}
