package workspace

import (
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

func TestWorkspaceJournalAgentExternalReceipt(t *testing.T) {
	testDatabases(t, func(t *testing.T, db *gorm.DB) {
		f := makeFixture(t, db)
		f.allocate()
		j, r, ctx := f.j, f.ref, f.ctx
		f.stageDone()
		var count int64
		ok(t, db.Model(&model.ExternalWorkload{}).Where("execution_id = ?", r.ExecutionID).Count(&count).Error)
		if count != 0 {
			t.Fatal("stage created agent receipt")
		}
		p, id := f.phase(Agent)
		ok(t, j.PlanPhase(ctx, r, p))
		var ext model.ExternalWorkload
		ok(t, db.Take(&ext, "execution_id = ?", r.ExecutionID).Error)
		if ext.Name != p.Name || ext.PlanDigest != p.Digest || ext.NamespaceUID != id.NamespaceUID || ext.LaunchFence != r.Fence || ext.CreateRequestedAt != nil {
			t.Fatal("planned receipt incorrect")
		}
		denied(t, j.CheckAgentExecution(ctx, r, id.PodUID))
		// If either projection is damaged, no further launch state may
		// advance. Restore only in this disposable fault-injection fixture.
		ok(t, db.Model(&model.ExternalWorkload{}).Where("execution_id = ?", r.ExecutionID).Update("binding", "sha256:"+strings.Repeat("0", 64)).Error)
		denied(t, j.RequestPhaseCreate(ctx, r, p))
		var row model.WorkspacePhase
		ok(t, db.Take(&row, "execution_id = ? AND phase = ?", r.ExecutionID, Agent).Error)
		if row.CreateRequestedAt != nil {
			t.Fatal("one projection advanced after mismatch")
		}
		ok(t, db.Model(&model.ExternalWorkload{}).Where("execution_id = ?", r.ExecutionID).Update("binding", r.Binding).Error)
		ok(t, j.RequestPhaseCreate(ctx, r, p))
		ok(t, j.ObservePod(ctx, r, id))
		ok(t, db.Take(&ext, "execution_id = ?", r.ExecutionID).Error)
		if ext.CreateRequestedAt == nil || ext.BoundAt == nil || ext.PodUID != id.PodUID {
			t.Fatal("bound receipt not mirrored")
		}
		ok(t, j.RequestActivate(ctx, r, id))
		denied(t, j.CheckAgentExecution(ctx, r, id.PodUID))
		ok(t, j.ConfirmActivation(ctx, r, id))
		ok(t, j.CheckAgentExecution(ctx, r, id.PodUID))
		denied(t, j.CheckAgentExecution(ctx, r, uuid.NewString()))
		other := r
		other.Fence++
		denied(t, j.CheckAgentExecution(ctx, other, id.PodUID))
		ok(t, db.Take(&ext, "execution_id = ?", r.ExecutionID).Error)
		if ext.ActivatedAt == nil || ext.ActivationRequestedAt == nil {
			t.Fatal("activation not mirrored")
		}
		te := terminalEvidence(id, true)
		d, e := j.ObserveTerminal(ctx, r, te)
		ok(t, e)
		denied(t, j.CheckAgentExecution(ctx, r, id.PodUID))
		ok(t, db.Take(&ext, "execution_id = ?", r.ExecutionID).Error)
		if ext.TerminalDigest != d || ext.ContainerID != te.ContainerID || ext.ContainerNode != te.NodeName || ext.ContainerFinishedAt == nil || !ext.ContainerFinishedAt.Equal(te.FinishedAt) || ext.CleanupConfirmedAt != nil {
			t.Fatal("terminal receipt mismatch")
		}
		ok(t, j.ObserveAbsent(ctx, r, id, d))
		ok(t, db.Take(&ext, "execution_id = ?", r.ExecutionID).Error)
		if ext.CleanupConfirmedAt == nil {
			t.Fatal("cleanup not mirrored")
		}
		pc, _ := f.phase(Collector)
		ok(t, j.PlanPhase(ctx, r, pc))
	})
}
