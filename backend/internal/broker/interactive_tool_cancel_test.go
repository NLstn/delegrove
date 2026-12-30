package broker

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/api"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	wire "github.com/nlstn/delegrove/backend/internal/interactivewire"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runner"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"github.com/nlstn/delegrove/backend/internal/workspace"
)

// A real pinned native server starts a read tool call and must wait for the
// owner permission. Cancel through the ordinary transactional bound API,
// then try to authorize the waiting tool with actual signed owner mTLS.
// Local context cancellation witnesses real process stop; the worker's
// cleanup-only journal deliberately retains capacity without Kubernetes
// positive provider/reclaim evidence. Do not fabricate terminal receipts.
func testActualInteractiveToolCancellation(t *testing.T, binary string, in runner.WorkspaceAgentInput, control *wire.Client, scope interactive.Scope, secrets runtimegrant.RuntimeGrantSecrets, x *inferenceFixture, handler http.Handler, management *managementNativeFixture, worker *workspace.Journal, ref workspace.Ref) {
	t.Helper()
	if management == nil || worker == nil {
		t.Fatal("requires independent management and worker roles")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	root, scratch := t.TempDir(), t.TempDir()
	source := filepath.Join(root, "source", "nested")
	combinedMust(t, os.MkdirAll(source, 0700))
	file := filepath.Join(source, "source.txt")
	marker := "Synthetic cancellation before native read"
	original := []byte(marker + "\n")
	combinedMust(t, os.WriteFile(file, original, 0600))
	_, digest, e := runner.EncodeWorkspaceAgentInput(in)
	combinedMust(t, e)
	fixture := &interactivePilotModel{initial: in.Prompt, path: file, source: marker, edit: "CANCELLED_TOOL_MUST_NOT_WRITE\n"}
	hook := fixture.hook
	x.interactiveChat.Store(&hook)
	defer x.interactiveChat.Store(nil)
	agentDone, bridgeDone := make(chan error, 1), make(chan error, 1)
	go func() {
		bridgeDone <- runner.RunPrivateInteractiveBridge(ctx, handler, control, digest, secrets.LocalCapability, secrets.ServerPassword, "small")
	}()
	select {
	case e := <-bridgeDone:
		t.Fatal("bridge stopped before native launch", e)
	case <-time.After(300 * time.Millisecond):
	}
	go func() {
		agentDone <- runner.RunPrivateInteractiveAgent(ctx, in, digest, root, scratch, binary, secrets.LocalCapability, secrets.ServerPassword)
	}()
	db := x.f.db
	var permission model.InteractivePermission
	for {
		select {
		case e := <-agentDone:
			t.Fatal("native agent stopped before tool request", e)
		case e := <-bridgeDone:
			t.Fatal("bridge stopped before tool request", e)
		case <-ctx.Done():
			t.Fatal("no actual tool permission appeared")
		default:
		}
		var n int64
		combinedMust(t, db.Model(&model.InteractiveCommand{}).Where("execution_id=? AND sequence=1 AND state=?", scope.ExecutionID, "acknowledged").Count(&n).Error)
		if n == 1 {
			rows := []model.InteractivePermission{}
			combinedMust(t, db.Where("execution_id=? AND decision_id IS NULL", scope.ExecutionID).Limit(2).Find(&rows).Error)
			if len(rows) > 1 {
				t.Fatal("unexpected tool requests")
			}
			if len(rows) == 1 {
				permission = rows[0]
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	list, e := management.client.PendingPermissions(ctx, management.login, management.scope)
	combinedMust(t, e)
	if !list.Valid() || len(list.Items) != 1 || list.Items[0].ID != permission.ID || len(list.Items[0].Resources) != 1 || list.Items[0].Resources[0] != "nested/source.txt" || fixture.initialCalls.Load() != 1 || fixture.reads.Load() != 0 || fixture.writes.Load() != 0 {
		t.Fatal("native tool was not actually pending owner approval")
	}
	// Cancel through the real bound action with the authenticated synthetic
	// scope. The action changes only logical state until provider cleanup.
	gateway, e := api.NewShared(db)
	combinedMust(t, e)
	req := httptest.NewRequest(http.MethodPost, "/odata/Sessions("+scope.SessionID.String()+")/Delegrove.Cancel", strings.NewReader("{}"))
	req = req.WithContext(model.WithScope(req.Context(), model.Scope{Owner: scope.OwnerID, Team: scope.TeamID}))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	gateway.ServeHTTP(w, req)
	if w.Code != 204 {
		t.Fatalf("actual bound tool cancellation %d", w.Code)
	}
	var s model.Session
	var lease model.WorkerLease
	combinedMust(t, db.Take(&s, "id=?", scope.SessionID).Error)
	combinedMust(t, db.Take(&lease, "execution_id=?", scope.ExecutionID).Error)
	if s.Status != model.CancelRequested || lease.Phase != workspace.Executing {
		t.Fatal("cancel incorrectly released or altered provider allocation")
	}
	if _, e = management.client.DecidePermission(ctx, management.login, management.scope, permission.ID, uuid.New(), "once"); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("cancelled native tool accepted late owner approval", e)
	}
	if _, e = management.client.Message(ctx, management.login, management.scope, uuid.New(), "late synthetic message"); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("cancelled native session accepted follow-up", e)
	}
	// The actual restricted worker heartbeat must convert the active lease to
	// cancellation cleanup-only, without inventing terminal provider evidence.
	cleaning, e := worker.Heartbeat(t.Context(), ref, time.Minute)
	combinedMust(t, e)
	if !cleaning {
		t.Fatal("worker did not observe cancellation")
	}
	combinedMust(t, db.Take(&lease, "execution_id=?", scope.ExecutionID).Error)
	if lease.Phase != workspace.Cleaning || lease.Result != model.Cancelled || lease.EndReason != model.UsageCancelled {
		t.Fatal("worker performed incorrect cancelled lifecycle transition")
	}
	cancel()
	select {
	case e := <-agentDone:
		if e == nil {
			t.Fatal("cancelled native agent reported success")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("actual native agent did not stop")
	}
	select {
	case <-bridgeDone:
	case <-time.After(10 * time.Second):
		t.Fatal("cancelled native bridge did not stop")
	}
	data, e := os.ReadFile(file)
	combinedMust(t, e)
	if !bytes.Equal(data, original) || fixture.initialCalls.Load() != 1 || fixture.reads.Load() != 0 || fixture.writes.Load() != 0 || fixture.followups.Load() != 0 || x.chatCalls.Load() != 1 {
		t.Fatal("cancelled tool executed or native prompt repeated")
	}
	combinedMust(t, db.Take(&permission, "execution_id=? AND id=?", scope.ExecutionID, permission.ID).Error)
	if permission.DecisionID != nil {
		t.Fatal("late approval persisted")
	}
	for _, table := range []any{&model.InteractiveFinishProof{}, &model.ExecutionArtifact{}, &model.ExecutionUsage{}} {
		var n int64
		combinedMust(t, db.Model(table).Where("execution_id=?", scope.ExecutionID).Count(&n).Error)
		if n != 0 {
			t.Fatalf("cancelled tool created false result or released capacity: %T", table)
		}
	}
	t.Log("Actual pinned native read tool remained pending at scoped cancellation; late approval and follow-up denied, native process stopped without edit, worker retained cleanup-only capacity pending provider proof")
}
