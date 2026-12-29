package workspace

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"gorm.io/gorm"
	"k8s.io/apimachinery/pkg/types"
)

func capabilityPlan(f *fixture, actor, mode string) kube.WorkspaceCapabilityPlan {
	return kube.WorkspaceCapabilityPlan{Workspace: f.plan, Bound: f.bound, ControlNamespace: "delegrove-workspace-control-synthetic", ControlNamespaceUID: types.UID(uuid.NewString()), HolderID: f.ref.HolderID, Fence: f.ref.Fence, Generation: 1, Actor: actor, Mode: mode}
}
func grantDigestForTest(t *testing.T, p kube.WorkspaceCapabilityPlan) string {
	t.Helper()
	d, e := p.Digest()
	ok(t, e)
	return d
}
func observeGrantForTest(t *testing.T, f *fixture, p kube.WorkspaceCapabilityPlan) []kube.WorkspaceCapabilityObjectReceipt {
	t.Helper()
	j, r, ctx := f.j, f.ref, f.ctx
	d := grantDigestForTest(t, p)
	ids, e := p.ExpectedCapabilityObjects()
	ok(t, e)
	for i := range ids {
		denied(t, j.CheckCapabilityObjectCreate(ctx, r, d, i))
		ok(t, j.RequestCapabilityObjectCreate(ctx, r, d, i))
		denied(t, j.RequestCapabilityObjectCreate(ctx, r, d, i))
		ok(t, j.CheckCapabilityObjectCreate(ctx, r, d, i))
		ids[i].UID = types.UID(uuid.NewString())
		ok(t, j.ObserveCapabilityObject(ctx, r, d, i, ids[i]))
		ok(t, j.ObserveCapabilityObject(ctx, r, d, i, ids[i]))
		bad := ids[i]
		bad.UID = types.UID(uuid.NewString())
		denied(t, j.ObserveCapabilityObject(ctx, r, d, i, bad))
		denied(t, j.CheckCapabilityObjectCreate(ctx, r, d, i))
	}
	return ids
}
func revokeGrantForTest(t *testing.T, f *fixture, r Ref, d string, ids []kube.WorkspaceCapabilityObjectReceipt) {
	t.Helper()
	j, ctx := f.j, f.ctx
	ok(t, j.BeginCapabilityRevocation(ctx, r, d))
	denied(t, j.RequestCapabilityToken(ctx, r, d))
	denied(t, j.FinishCapabilityRevocation(ctx, r, d, strings.Repeat("a", 64), func(*gorm.DB, CapabilityState, string) error { return nil }))
	denied(t, j.RequestCapabilityObjectDelete(ctx, r, d, 0, ids[0]))
	for i := len(ids) - 1; i >= 0; i-- {
		denied(t, j.ObserveCapabilityObjectAbsent(ctx, r, d, i, ids[i]))
		ok(t, j.RequestCapabilityObjectDelete(ctx, r, d, i, ids[i]))
		ok(t, j.CheckCapabilityObjectDelete(ctx, r, d, i, ids[i]))
		bad := ids[i]
		bad.UID = types.UID(uuid.NewString())
		denied(t, j.ObserveCapabilityObjectAbsent(ctx, r, d, i, bad))
		ok(t, j.ObserveCapabilityObjectAbsent(ctx, r, d, i, ids[i]))
		ok(t, j.ObserveCapabilityObjectAbsent(ctx, r, d, i, ids[i]))
	}
	proof := strings.Repeat("a", 64)
	denied(t, j.FinishCapabilityRevocation(ctx, r, d, proof, nil))
	denied(t, j.FinishCapabilityRevocation(ctx, r, d, proof, func(*gorm.DB, CapabilityState, string) error { return ErrUncertain }))
	verify := func(_ *gorm.DB, s CapabilityState, got string) error {
		if s.Grant.Digest != d || got != proof {
			return ErrUncertain
		}
		for _, o := range s.Objects {
			if o.AbsentAt == nil {
				return ErrUncertain
			}
		}
		return nil
	}
	ok(t, j.FinishCapabilityRevocation(ctx, r, d, proof, verify))
	ok(t, j.FinishCapabilityRevocation(ctx, r, d, proof, verify))
	denied(t, j.FinishCapabilityRevocation(ctx, r, d, strings.Repeat("b", 64), verify))
}

func TestWorkspaceCapabilityJournalOneShotRotation(t *testing.T) {
	testDatabases(t, func(t *testing.T, db *gorm.DB) {
		f := makeFixture(t, db)
		j, r, ctx := f.j, f.ref, f.ctx
		f.allocate()
		p := capabilityPlan(f, kube.WorkspaceTransferActor, kube.WorkspaceLaunchCapability)
		foreign := p
		foreign.Bound.Claim.UID = types.UID(uuid.NewString())
		denied(t, j.PlanControllerCapability(ctx, r, foreign))
		agent := p
		agent.Actor = kube.WorkspaceAgentActor
		denied(t, j.PlanControllerCapability(ctx, r, agent))
		clean := p
		clean.Mode = kube.WorkspaceCleanupCapability
		denied(t, j.PlanControllerCapability(ctx, r, clean))
		next := p
		next.Generation++
		denied(t, j.PlanControllerCapability(ctx, r, next))
		ok(t, j.PlanControllerCapability(ctx, r, p))
		ok(t, j.PlanControllerCapability(ctx, r, p))
		d := grantDigestForTest(t, p)
		denied(t, j.PlanControllerCapability(ctx, r, next))
		denied(t, j.RequestCapabilityObjectCreate(ctx, r, d, 1))
		denied(t, j.RequestCapabilityToken(ctx, r, d))
		ids := observeGrantForTest(t, f, p)
		denied(t, j.CheckCapabilityToken(ctx, r, d))
		ok(t, j.RequestCapabilityToken(ctx, r, d))
		ok(t, j.CheckCapabilityToken(ctx, r, d))
		denied(t, j.RequestCapabilityToken(ctx, r, d))
		denied(t, j.ObserveCapabilityToken(ctx, r, d, time.Now().Add(time.Hour)))
		ok(t, j.ObserveCapabilityToken(ctx, r, d, time.Now().Add(10*time.Minute)))
		denied(t, j.CheckCapabilityToken(ctx, r, d))
		denied(t, j.ObserveCapabilityToken(ctx, r, d, time.Now().Add(time.Minute)))
		revokeGrantForTest(t, f, r, d, ids)
		denied(t, j.PlanControllerCapability(ctx, r, p))
		ok(t, j.PlanControllerCapability(ctx, r, next))
		// No create intent on the new generation: it may be revoked only
		// after the trusted verifier sees no capability objects/rights.
		nd := grantDigestForTest(t, next)
		ok(t, j.BeginCapabilityRevocation(ctx, r, nd))
		ok(t, j.FinishCapabilityRevocation(ctx, r, nd, strings.Repeat("c", 64), func(*gorm.DB, CapabilityState, string) error { return nil }))
		ok(t, j.Abort(ctx, r, model.Cancelled))
		ok(t, j.RequestReclaim(ctx, r, f.reclaimProof(f.bound)))
		ok(t, j.ObserveReclaimed(ctx, r, f.reclaimProof(f.bound)))
		ok(t, j.Finish(ctx, r))
		f.assertFinished(model.Cancelled, model.UsageCancelled)
	})
}
func TestWorkspaceCapabilityJournalLostCreateAndTakeover(t *testing.T) {
	testDatabases(t, func(t *testing.T, db *gorm.DB) {
		f := makeFixture(t, db)
		j, r, ctx := f.j, f.ref, f.ctx
		f.allocate()
		p := capabilityPlan(f, kube.WorkspaceTransferActor, kube.WorkspaceLaunchCapability)
		d := grantDigestForTest(t, p)
		ok(t, j.PlanControllerCapability(ctx, r, p))
		// Only the account create intent was recorded; API response lost.
		ok(t, j.RequestCapabilityObjectCreate(ctx, r, d, 0))
		next := r
		next.HolderID = uuid.New()
		next.Fence++
		ok(t, db.Model(&model.WorkerLease{}).Where("execution_id = ?", r.ExecutionID).Updates(map[string]any{"holder_id": next.HolderID, "fence": next.Fence, "expires_at": time.Now().Add(time.Minute)}).Error)
		ok(t, j.Recover(ctx, next))
		denied(t, j.CheckCapabilityObjectCreate(ctx, r, d, 0))
		denied(t, j.CheckCapabilityObjectCreate(ctx, next, d, 0))
		ok(t, j.BeginCapabilityRevocation(ctx, next, d))
		denied(t, j.RequestCapabilityToken(ctx, next, d))
		// All later objects never requested; the account is still
		// ambiguous. Storage can be reclaimed, but capacity is not released.
		ok(t, j.RequestReclaim(ctx, next, f.reclaimProof(f.bound)))
		ok(t, j.ObserveReclaimed(ctx, next, f.reclaimProof(f.bound)))
		denied(t, j.FinalizationReady(ctx, next))
		denied(t, j.Finish(ctx, next))
		ids, e := p.ExpectedCapabilityObjects()
		ok(t, e)
		ids[0].UID = types.UID(uuid.NewString())
		denied(t, j.ObserveCapabilityObject(ctx, r, d, 0, ids[0]))
		ok(t, j.ObserveCapabilityObject(ctx, next, d, 0, ids[0]))
		ok(t, j.RequestCapabilityObjectDelete(ctx, next, d, 0, ids[0]))
		ok(t, j.CheckCapabilityObjectDelete(ctx, next, d, 0, ids[0]))
		ok(t, j.ObserveCapabilityObjectAbsent(ctx, next, d, 0, ids[0]))
		ok(t, j.FinishCapabilityRevocation(ctx, next, d, strings.Repeat("a", 64), func(*gorm.DB, CapabilityState, string) error { return nil }))
		ok(t, j.FinalizationReady(ctx, next))
		ok(t, j.Finish(ctx, next))
		f.assertFinished(model.Failed, model.UsageWorkerLost)
	})
}

func TestWorkspaceCapabilityJournalSuccessorCleanupOnly(t *testing.T) {
	testDatabases(t, func(t *testing.T, db *gorm.DB) {
		f := makeFixture(t, db)
		j, r, ctx := f.j, f.ref, f.ctx
		f.allocate()
		p := capabilityPlan(f, kube.WorkspaceTransferActor, kube.WorkspaceLaunchCapability)
		d := grantDigestForTest(t, p)
		ok(t, j.PlanControllerCapability(ctx, r, p))
		ids := observeGrantForTest(t, f, p)
		ok(t, j.RequestCapabilityToken(ctx, r, d))
		ok(t, j.ObserveCapabilityToken(ctx, r, d, time.Now().Add(10*time.Minute)))
		stage := f.start(Stage)
		next := r
		next.HolderID = uuid.New()
		next.Fence++
		ok(t, db.Model(&model.WorkerLease{}).Where("execution_id = ?", r.ExecutionID).Updates(map[string]any{"holder_id": next.HolderID, "fence": next.Fence, "expires_at": time.Now().Add(time.Minute)}).Error)
		ok(t, j.Recover(ctx, next))
		denied(t, j.RequestCapabilityToken(ctx, r, d))
		cleanup := p
		cleanup.HolderID, cleanup.Fence = next.HolderID, next.Fence
		denied(t, j.PlanControllerCapability(ctx, next, cleanup))
		cleanup.Mode = kube.WorkspaceCleanupCapability
		denied(t, j.PlanControllerCapability(ctx, next, cleanup)) // old grant still live
		revokeGrantForTest(t, f, next, d, ids)
		foreignActor := cleanup
		foreignActor.Actor = kube.WorkspaceAgentActor
		denied(t, j.PlanControllerCapability(ctx, next, foreignActor))
		ok(t, j.PlanControllerCapability(ctx, next, cleanup))
		cleanDigest := grantDigestForTest(t, cleanup)
		f.ref = next
		cleanIDs := observeGrantForTest(t, f, cleanup)
		ok(t, j.RequestCapabilityToken(ctx, next, cleanDigest))
		ok(t, j.ObserveCapabilityToken(ctx, next, cleanDigest, time.Now().Add(10*time.Minute)))
		// Repeated cleanup aborts and a later actual terminal observation
		// must not erase the already established worker-loss disposition.
		ok(t, j.Abort(ctx, next, model.Failed))
		f.stop(stage, false)
		var lease model.WorkerLease
		ok(t, db.Take(&lease, "execution_id = ?", r.ExecutionID).Error)
		if lease.Result != model.Failed || lease.EndReason != model.UsageWorkerLost {
			t.Fatalf("cleanup overwrote worker-loss disposition: %s / %s", lease.Result, lease.EndReason)
		}
		// Exact phase positive stop allows normal reclamation, but a
		// live controller grant still prevents finalization.
		ok(t, j.RequestReclaim(ctx, next, f.reclaimProof(f.bound)))
		ok(t, j.ObserveReclaimed(ctx, next, f.reclaimProof(f.bound)))
		denied(t, j.Finish(ctx, next))
		revokeGrantForTest(t, f, next, cleanDigest, cleanIDs)
		ok(t, j.Finish(ctx, next))
		f.assertFinished(model.Failed, model.UsageWorkerLost)
	})
}
