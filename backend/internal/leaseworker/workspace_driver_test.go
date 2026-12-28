package leaseworker

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/workspace"
)

func TestWorkspaceDriverSelectsOnlyAuthorizedShape(t *testing.T) {
	now := time.Now()
	r := workspace.Ref{ExecutionID: uuid.New(), SessionID: uuid.New(), HolderID: uuid.New(), Fence: 1, Binding: "fixture"}
	w := model.ExecutionWorkspace{ExecutionID: r.ExecutionID, SessionID: r.SessionID, LaunchHolderID: r.HolderID, LaunchFence: r.Fence, Binding: r.Binding}
	check := func(w model.ExecutionWorkspace, rows []model.WorkspacePhase, ref workspace.Ref, want workspaceStep, reject bool) {
		t.Helper()
		got, e := chooseWorkspaceStep(w, rows, ref)
		if (e != nil) != reject || !reject && got != want {
			t.Fatalf("step=%+v want=%+v reject=%t err=%v", got, want, reject, e)
		}
	}
	check(w, nil, r, workspaceStep{action: workspaceProvision}, false)
	aborted := w
	aborted.AbortedAt = &now
	check(aborted, nil, r, workspaceStep{action: workspaceComplete}, false)
	aborted.ClaimCreateRequestedAt = &now
	check(aborted, nil, r, workspaceStep{action: workspaceProvision}, false)
	next := r
	next.HolderID = uuid.New()
	next.Fence++
	check(w, nil, next, workspaceStep{}, true)
	w.ClaimCreateRequestedAt = &now
	w.BoundAt = &now
	stage := model.WorkspacePhase{ExecutionID: r.ExecutionID, Phase: workspace.Stage}
	check(w, nil, r, workspaceStep{workspaceStart, workspace.Stage}, false)
	check(w, []model.WorkspacePhase{stage}, r, workspaceStep{workspaceStart, workspace.Stage}, false)
	stage.CreateRequestedAt = &now
	stage.CredentialIssuedAt = &now
	check(w, []model.WorkspacePhase{stage}, r, workspaceStep{action: workspaceAbort}, false)
	stage.SecretCreateRequestedAt = &now
	check(w, []model.WorkspacePhase{stage}, r, workspaceStep{workspaceStart, workspace.Stage}, false)
	stage.SecretObservedAt = &now
	check(w, []model.WorkspacePhase{stage}, r, workspaceStep{workspaceStop, workspace.Stage}, false)
	stage.TerminalObservedAt = &now
	stage.TerminalSuccess = true
	stage.AbsentAt = &now
	check(w, []model.WorkspacePhase{stage}, r, workspaceStep{workspaceStart, workspace.Agent}, false)
	check(w, []model.WorkspacePhase{stage}, next, workspaceStep{}, true)
	agent := stage
	agent.Phase = workspace.Agent
	check(w, []model.WorkspacePhase{stage, agent}, r, workspaceStep{workspaceStart, workspace.Collector}, false)
	collector := agent
	collector.Phase = workspace.Collector
	check(w, []model.WorkspacePhase{stage, agent, collector}, next, workspaceStep{action: workspaceComplete}, false)
	aborted.BoundAt = &now
	stage.AbsentAt = nil
	check(aborted, []model.WorkspacePhase{stage}, next, workspaceStep{workspaceStop, workspace.Stage}, false)
	stage.CreateRequestedAt = nil
	check(aborted, []model.WorkspacePhase{stage}, next, workspaceStep{action: workspaceComplete}, false)
}

func TestWorkspaceDriverCancelDuringLostAllocation(t *testing.T) {
	for _, recovered := range []bool{false, true} {
		t.Run(map[bool]string{false: "original", true: "successor"}[recovered], func(t *testing.T) {
			db, _ := pgDB(t)
			f, template := workspaceFixture(t, db)
			a := wsStore(t, db, "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", template)
			session, exec := queueWorkspace(t, f, a.workspaceBinding)
			ctx := t.Context()
			c, g, e := a.claimWorkspace(ctx)
			if e != nil {
				t.Fatal(e)
			}
			defer g.Close()
			w, _, p, e := a.workspaceRecord(ctx, c, g)
			if e != nil {
				t.Fatal(e)
			}
			api, reclaimer, claims, pv := workspaceProviderFixture(t, p)
			result := &resultControllerFixture{journal: workspace.New(db)}
			d := workspaceDriver{store: a, storage: api, reclaimer: reclaimer, result: result}
			// Exact create occurred but its response was lost. No further
			// phase may be launched, and no new allocation is ever made.
			if done, e := d.step(ctx, c, g); done || e == nil || claims.creates != 1 {
				t.Fatal("lost create was not held", e)
			}
			f.request(t, "POST", "/odata/Sessions("+session.ID.String()+")/Delegrove.Cancel", `{}`, 204)
			if recovered {
				expireExternal(t, db, c)
				g.Close()
				b := wsStore(t, db, a.workspaceBinding, template)
				c2, g2, e := b.recoverWorkspace(ctx)
				if e != nil {
					t.Fatal(e)
				}
				defer g2.Close()
				if done, e := d.step(ctx, c, g); done || e == nil {
					t.Fatal("stale worker authorized")
				}
				d.store = b
				c, g = c2, g2
			}
			// NotFound is ambiguous and retains capacity.
			exact := claims.obj.DeepCopy()
			claims.obj = nil
			if done, e := d.step(ctx, c, g); done || e == nil || claims.creates != 1 || result.finishes != 0 {
				t.Fatal("ambiguous create released", e)
			}
			claims.obj = exact
			if done, e := d.step(ctx, c, g); done || e != nil || claims.creates != 1 {
				t.Fatal("exact allocation recovery failed", e)
			}
			// A mismatched proof must not act on another allocation.
			got, rows, _, e := d.store.workspaceRecord(ctx, c, g)
			if e != nil || got.BoundAt == nil || got.AbortedAt == nil || len(rows) != 0 || got.ClaimName != w.ClaimName {
				t.Fatal("incorrect recovery state", e)
			}
			if done, e := d.step(ctx, c, g); done || e == nil || claims.deletes != 1 || result.finishes != 0 {
				t.Fatal("lost reclaim prematurely finalized", e)
			}
			if done, e := d.step(ctx, c, g); done || e != nil || claims.patches != 1 {
				t.Fatal("cleanup not reconciled", e)
			}
			claims.obj = nil
			if done, e := d.step(ctx, c, g); done || e != nil || result.finishes != 0 {
				t.Fatal("PV still present released", e)
			}
			*pv = nil
			if done, e := d.step(ctx, c, g); !done || e != nil || result.finishes != 1 || result.observes != 0 {
				t.Fatal("terminal transaction missing", e)
			}
			if done, e := d.step(ctx, c, g); !done || e != nil || result.finishes != 1 {
				t.Fatal("terminal duplicate", e)
			}
			assertStatus(t, db, session.ID, exec.ID, model.Cancelled)
		})
	}
}

// A queued, already-cancelled claim with no provider intent must finish
// without constructing or contacting any Kubernetes clients.
func TestWorkspaceDriverCancelBeforeAllocation(t *testing.T) {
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
	r := &resultControllerFixture{journal: j}
	d := workspaceDriver{store: s, result: r}
	f.request(t, "POST", "/odata/Sessions("+session.ID.String()+")/Delegrove.Cancel", `{}`, 204)
	if done, e := d.step(ctx, c, g); !done || e != nil || r.finishes != 1 {
		t.Fatal("cancel before allocation", e)
	}
	assertStatus(t, db, session.ID, exec.ID, model.Cancelled)
}
