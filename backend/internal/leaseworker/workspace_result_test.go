package leaseworker

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/nlstn/delegrove/backend/internal/model"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
)

type resultControllerFixture struct {
	journal            *workspace.Journal
	observes, finishes int
	loseAck            bool
	falseAck           bool
}

func (r *resultControllerFixture) ObserveWorkspaceResult(context.Context, workspace.Ref) error {
	r.observes++
	return errors.New("no successful synthetic artifact")
}
func (r *resultControllerFixture) FinishWorkspace(ctx context.Context, ref workspace.Ref) error {
	r.finishes++
	if r.falseAck {
		return nil
	}
	if e := r.journal.Finish(ctx, ref); e != nil {
		return e
	}
	if r.loseAck {
		return errors.New("synthetic lost result acknowledgement")
	}
	return nil
}

func TestWorkspaceCompletionBeforeAllocationAndLostReply(t *testing.T) {
	db, _ := pgDB(t)
	f, template := workspaceFixture(t, db)
	s := wsStore(t, db, "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", template)
	session, _ := queueWorkspace(t, f, s.workspaceBinding)
	ctx := t.Context()
	c, g, e := s.claimWorkspace(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	j := workspace.New(db)
	result := &resultControllerFixture{journal: j, loseAck: true}
	var provider kube.WorkspaceReclaimAPI
	if done, e := s.completeWorkspace(ctx, c, g, result, provider); done || e == nil || result.observes != 0 || result.finishes != 0 {
		t.Fatal("unstarted workspace reached result controller", e)
	}
	f.request(t, "POST", "/odata/Sessions("+session.ID.String()+")/Delegrove.Cancel", `{}`, 204)
	if cleaning, e := s.heartbeatWorkspace(ctx, c, g); e != nil || !cleaning {
		t.Fatal("cancellation", e)
	}
	result.falseAck = true
	if done, e := s.completeWorkspace(ctx, c, g, result, provider); done || e == nil || result.finishes != 1 {
		t.Fatal("uncommitted acknowledgement accepted", e)
	}
	result.falseAck = false
	if done, e := s.completeWorkspace(ctx, c, g, result, provider); !done || e != nil || result.observes != 0 || result.finishes != 2 {
		t.Fatal("lost reply not reconciled", e)
	}
	if done, e := s.completeWorkspace(ctx, c, g, result, provider); !done || e != nil || result.finishes != 2 {
		t.Fatal("terminal transaction repeated", e)
	}
}

func TestWorkspaceCompletionWaitsForExactReclamation(t *testing.T) {
	db, _ := pgDB(t)
	f, template := workspaceFixture(t, db)
	s := wsStore(t, db, "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", template)
	session, exec := queueWorkspace(t, f, s.workspaceBinding)
	ctx := t.Context()
	c, g, e := s.claimWorkspace(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	j := workspace.New(db)
	w, _, e := j.Inspect(ctx, workspaceRef(c))
	if e != nil {
		t.Fatal(e)
	}
	var plan kube.WorkspacePlan
	if e = json.Unmarshal([]byte(w.PlanJSON), &plan); e != nil {
		t.Fatal(e)
	}
	api, reclaimer, claims, pv := workspaceProviderFixture(t, plan)
	claims.loseCreate = false
	if _, e = s.provisionWorkspace(ctx, c, g, api); e != nil {
		t.Fatal(e)
	}
	result := &resultControllerFixture{journal: j, loseAck: true}
	f.request(t, "POST", "/odata/Sessions("+session.ID.String()+")/Delegrove.Cancel", `{}`, 204)
	if cleaning, e := s.heartbeatWorkspace(ctx, c, g); !cleaning || e != nil {
		t.Fatal(e)
	}
	if done, e := s.completeWorkspace(ctx, c, g, result, reclaimer); done || e == nil || result.finishes != 0 || claims.deletes != 1 {
		t.Fatal("lost delete unexpectedly finalized", e)
	}
	if done, e := s.completeWorkspace(ctx, c, g, result, reclaimer); done || e != nil || result.finishes != 0 || claims.patches != 1 {
		t.Fatal("deletion still pending unexpectedly finalized", e)
	}
	claims.obj = nil
	if done, e := s.completeWorkspace(ctx, c, g, result, reclaimer); done || e != nil || result.finishes != 0 {
		t.Fatal("PV still present unexpectedly finalized", e)
	}
	*pv = nil
	if done, e := s.completeWorkspace(ctx, c, g, result, reclaimer); !done || e != nil || result.finishes != 1 || result.observes != 0 {
		t.Fatal("reclaimed cancellation not finalized", e)
	}
	assertStatus(t, db, session.ID, exec.ID, model.Cancelled)
}
