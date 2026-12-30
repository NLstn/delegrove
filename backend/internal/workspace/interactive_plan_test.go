package workspace

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"gorm.io/gorm"
	node "k8s.io/api/node/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

func TestPrivateInteractivePhasePlan(t *testing.T) {
	testDatabases(t, func(t *testing.T, db *gorm.DB) {
		f := makeFixture(t, db)
		f.allocate()
		f.stageDone()
		input, e := f.j.PrepareInteractiveAgentInput(f.ctx, f.ref, func(r env.Resolution, prompt string) ([]byte, string, error) {
			raw, e := json.Marshal(struct {
				RunMode    string
				Resolution env.Resolution
				Prompt     string
			}{env.WorkspaceInteractiveV1, r, prompt})
			d := sha256.Sum256(raw)
			return raw, hex.EncodeToString(d[:]), e
		}, func(*gorm.DB, model.Scope, env.Resolution) error { return nil })
		ok(t, e)
		var session model.Session
		ok(t, db.Take(&session, "id = ?", f.ref.SessionID).Error)
		policy := kube.WorkspaceInteractivePolicy{WorkspaceAgentPolicy: kube.WorkspaceAgentPolicy{
			Sandbox:    kube.Policy{Namespace: f.plan.Namespace, RuntimeClass: "runsc", Handler: "runsc", Pool: "fixture", ProbeImage: "registry.example.test/probe@sha256:" + strings.Repeat("a", 64), PIDLimit: 16, Routes: []kube.Route{{Name: "broker", Namespace: "delegrove-control", Port: 8443}}},
			AgentImage: input.Pin.Image, BridgeImage: "registry.example.test/bridge@sha256:" + strings.Repeat("e", 64), BrokerOrigin: "https://10.42.0.4:8443", ModelAlias: input.Pin.ModelAlias, ManifestDigest: session.EnvironmentDigest, InputDigest: input.Pin.Digest, RunMode: input.Pin.RunMode},
			Installation: f.ref.Binding, InteractiveIssuerDigest: strings.Repeat("f", 64)}
		rc := &node.RuntimeClass{ObjectMeta: meta.ObjectMeta{Name: "runsc", UID: types.UID(uuid.NewString())}, Handler: "runsc", Scheduling: &node.Scheduling{NodeSelector: map[string]string{kube.PoolLabel: "fixture"}}}
		bad := policy
		bad.InputDigest = strings.Repeat("0", 64)
		_, e = f.j.PlanInteractiveAgentPhase(f.ctx, f.ref, bad, rc, 60)
		denied(t, e)
		bad = policy
		bad.Installation = "sha256:" + strings.Repeat("0", 64)
		_, e = f.j.PlanInteractiveAgentPhase(f.ctx, f.ref, bad, rc, 60)
		denied(t, e)
		_, e = f.j.PlanRestoredInteractiveAgentPhase(f.ctx, f.ref, policy, rc, 60)
		denied(t, e)
		_, e = f.j.RequestRestoredInteractiveAgentCreate(f.ctx, f.ref, policy, rc, 60)
		denied(t, e)
		plan, e := f.j.PlanInteractiveAgentPhase(f.ctx, f.ref, policy, rc, 60)
		ok(t, e)
		if plan.Attempt.CPUMilli != session.CPUMilli || plan.Attempt.MemoryMiB != session.MemoryMiB || plan.Attempt.ScratchMiB != session.ScratchMiB || plan.Attempt.Processes != session.Processes {
			t.Fatal("attempt differs from admitted quota")
		}
		_, e = f.j.PlanInteractiveAgentPhase(f.ctx, f.ref, policy, rc, 60)
		ok(t, e)
		denied(t, f.j.PlanPhase(f.ctx, f.ref, plan.Phase))
		denied(t, f.j.RequestPhaseCreate(f.ctx, f.ref, plan.Phase))
		bad = policy
		bad.InteractiveIssuerDigest = strings.Repeat("1", 64)
		_, e = f.j.RequestInteractiveAgentCreate(f.ctx, f.ref, bad, rc, 60)
		denied(t, e)
		extra := model.Execution{ID: uuid.New(), SessionID: f.ref.SessionID, OwnerID: &f.scope.Owner, TeamID: &f.scope.Team, Status: model.Suspended}
		ok(t, db.Create(&extra).Error)
		_, e = f.j.PlanInteractiveAgentPhase(f.ctx, f.ref, policy, rc, 60)
		denied(t, e)
		_, e = f.j.RequestInteractiveAgentCreate(f.ctx, f.ref, policy, rc, 60)
		denied(t, e)
		ok(t, db.Delete(&extra).Error)
		created, e := f.j.RequestInteractiveAgentCreate(f.ctx, f.ref, policy, rc, 60)
		ok(t, e)
		if created != plan {
			t.Fatal("changed qualified plan before create")
		}
		_, e = f.j.RequestInteractiveAgentCreate(f.ctx, f.ref, policy, rc, 60)
		denied(t, e)
		ok(t, f.j.CheckPhaseCreate(f.ctx, f.ref, plan.Phase))
	})
}
