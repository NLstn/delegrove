package workspace

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

func TestPrivateSuspendedTerminalGuard(t *testing.T) {
	testDatabases(t, func(t *testing.T, db *gorm.DB) {
		f := makeFixture(t, db)
		f.allocate()
		f.stageDone()
		_, e := f.j.PrepareInteractiveAgentInput(f.ctx, f.ref, func(r env.Resolution, prompt string) ([]byte, string, error) {
			raw, e := json.Marshal(struct {
				RunMode    string         `json:"runMode"`
				Resolution env.Resolution `json:"resolution"`
				Prompt     string         `json:"prompt"`
			}{env.WorkspaceInteractiveV1, r, prompt})
			h := sha256.Sum256(raw)
			return raw, hex.EncodeToString(h[:]), e
		}, func(*gorm.DB, model.Scope, env.Resolution) error { return nil })
		ok(t, e)
		plan, id := f.phase(Agent)
		now := time.Now().UTC().Truncate(time.Microsecond)
		created := now.Add(-time.Second)
		expiry := now.Add(time.Minute)
		certDigest := strings.Repeat("a", 64)
		// Provider rows are synthetic; exercise actual coordinator DB checks
		// without claiming live Pod stop evidence or enabling dispatch.
		p := model.WorkspacePhase{ExecutionID: f.ref.ExecutionID, Phase: Agent, LaunchFence: f.ref.Fence, NamespaceUID: id.NamespaceUID, PodName: id.Name, PlanDigest: id.PlanDigest, RunSeconds: plan.RunSeconds, PodUID: id.PodUID, CreateRequestedAt: &created, BoundAt: &created, ActivationRequestedAt: &created, ActivatedAt: &created, AgentCredentialRequestedAt: &created, CredentialIssuedAt: &created, CredentialExpiresAt: &expiry, CredentialDigest: certDigest}
		mirror := model.ExternalWorkload{ExecutionID: f.ref.ExecutionID, SessionID: f.ref.SessionID, Binding: f.ref.Binding, LaunchFence: f.ref.Fence, Namespace: f.plan.Namespace, NamespaceUID: id.NamespaceUID, Name: id.Name, PlanDigest: id.PlanDigest, RunSeconds: plan.RunSeconds, PodUID: id.PodUID, PlannedAt: created, CreateRequestedAt: &created, BoundAt: &created, ActivationRequestedAt: &created, ActivatedAt: &created}
		ok(t, db.Create(&p).Error)
		ok(t, db.Create(&mirror).Error)
		ok(t, db.Model(&model.WorkerLease{}).Where("execution_id = ?", f.ref.ExecutionID).Updates(map[string]any{"phase": Executing, "work_started_at": created}).Error)
		evidence := terminalEvidence(id, true)
		evidence.FinishedAt = now
		evidence.StartedAt = created
		qualify := func(ev TerminalEvidence) error { return f.j.QualifySuspendedAgentTerminal(f.ctx, f.ref, ev) }
		denied(t, qualify(evidence))
		// Trusted control authors opaque nonsecret stop evidence; separate
		// cryptographic/candidate tests exercise real creation, never worker.
		proof := model.InteractiveSuspendStopProof{ExecutionID: f.ref.ExecutionID, SessionID: f.ref.SessionID, OwnerID: f.scope.Owner, TeamID: f.scope.Team, Fence: f.ref.Fence, GrantGeneration: uuid.New(), CheckpointID: uuid.New(), RequestID: uuid.New(), Installation: f.ref.Binding, IntentTag: strings.Repeat("b", 64), NativeTag: strings.Repeat("c", 64), StopTag: strings.Repeat("d", 64), KeyID: "fixture", CapturedMillis: now.Add(-time.Second).UnixMilli(), AuthorizedMillis: now.Add(-500 * time.Millisecond).UnixMilli(), StopByMillis: now.Add(8 * time.Second).UnixMilli(), RetainUntilMillis: now.Add(time.Hour).UnixMilli()}
		ok(t, db.Create(&proof).Error)
		bad := evidence
		bad.Identity.PodUID = uuid.NewString()
		denied(t, qualify(bad))
		bad = evidence
		bad.Phase = "Failed"
		bad.ExitCode = 1
		denied(t, qualify(bad))
		bad = evidence
		bad.FinishedAt = time.UnixMilli(proof.AuthorizedMillis - 1)
		denied(t, qualify(bad))
		bad = evidence
		bad.FinishedAt = time.UnixMilli(proof.StopByMillis)
		denied(t, qualify(bad))
		update := func(fields map[string]any) {
			ok(t, db.Model(&model.InteractiveSuspendStopProof{}).Where("execution_id = ?", f.ref.ExecutionID).Updates(fields).Error)
		}
		update(map[string]any{"installation": "sha256:" + strings.Repeat("2", 64)})
		denied(t, qualify(evidence))
		update(map[string]any{"installation": f.ref.Binding, "fence": f.ref.Fence + 1})
		denied(t, qualify(evidence))
		update(map[string]any{"fence": f.ref.Fence, "owner_id": uuid.New()})
		denied(t, qualify(evidence))
		update(map[string]any{"owner_id": f.scope.Owner, "stop_tag": "bad"})
		denied(t, qualify(evidence))
		update(map[string]any{"stop_tag": proof.StopTag})
		finish := model.InteractiveFinishProof{ExecutionID: f.ref.ExecutionID, SessionID: f.ref.SessionID, OwnerID: f.scope.Owner, TeamID: f.scope.Team, Fence: f.ref.Fence, Installation: f.ref.Binding, GrantGeneration: proof.GrantGeneration, Digest: strings.Repeat("a", 64), AcceptedMillis: proof.AuthorizedMillis}
		ok(t, db.Create(&finish).Error)
		denied(t, qualify(evidence))
		ok(t, db.Delete(&finish).Error)
		ok(t, qualify(evidence))
		ok(t, qualify(evidence))
		// This guard is deliberately non-mutating until the dedicated
		// suspended collector/settlement path is ready.
		var lease model.WorkerLease
		ok(t, db.Take(&lease, "execution_id = ?", f.ref.ExecutionID).Error)
		if lease.Phase != Executing || lease.Result != "" {
			t.Fatal("guard manufactured terminal result")
		}
		ok(t, db.Take(&p, "execution_id = ? AND phase = ?", f.ref.ExecutionID, Agent).Error)
		if p.TerminalObservedAt != nil || p.AbsentAt != nil {
			t.Fatal("guard recorded unobserved provider stop")
		}
		ok(t, db.Model(&model.Session{}).Where("id = ?", f.ref.SessionID).Update("status", model.CancelRequested).Error)
		denied(t, qualify(evidence))
	})
}
