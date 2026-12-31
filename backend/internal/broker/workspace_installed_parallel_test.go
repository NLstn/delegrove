package broker

// A distinct hosted qualification case: two independently issued trusted
// workers, each chart-installed, sharing only the existing controlled
// scheduler/database/runner installation. No production assignment or
// provider credential is involved.
import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/model"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
)

func positiveOverlap(aStart, aEnd, bStart, bEnd time.Time) time.Duration {
	if aStart.IsZero() || bStart.IsZero() || !aEnd.After(aStart) || !bEnd.After(bStart) {
		return 0
	}
	start, end := aStart, aEnd
	if bStart.After(start) {
		start = bStart
	}
	if bEnd.Before(end) {
		end = bEnd
	}
	if !end.After(start) {
		return 0
	}
	return end.Sub(start)
}

// Only the synthetic migration-owner fixture can choose the private
// adapter. Release both exact queued assignments under the scheduler's
// access-policy lock; never mutate a claimed attempt or a foreign scope.
func transitionParallelFixtureAssignments(db *gorm.DB, first, second liveTeamCase, park bool) error {
	denied := errors.New("parallel fixture assignments not exact")
	if db == nil || !first.Scope.Valid() || !second.Scope.Valid() || first.Scope.Local() || second.Scope.Local() ||
		first.Scope.Owner == second.Scope.Owner || first.Scope.Team == second.Scope.Team ||
		first.Ref.ExecutionID == uuid.Nil || second.Ref.ExecutionID == uuid.Nil || first.Ref.ExecutionID == second.Ref.ExecutionID ||
		first.Ref.SessionID == uuid.Nil || second.Ref.SessionID == uuid.Nil || first.Ref.SessionID == second.Ref.SessionID ||
		!model.ValidExecutionBinding(first.Ref.Binding) || first.Ref.Binding != second.Ref.Binding {
		return denied
	}
	return db.Transaction(func(tx *gorm.DB) error {
		if e := model.LockAccessPolicy(tx); e != nil {
			return e
		}
		from, fromBinding, to, toBinding := model.DemoAdapter, "", model.WorkspaceAdapter, first.Ref.Binding
		if park {
			from, fromBinding, to, toBinding = to, toBinding, from, fromBinding
		}
		for _, c := range []liveTeamCase{first, second} {
			var n int64
			if e := tx.Model(&model.WorkerLease{}).Where("execution_id = ?", c.Ref.ExecutionID).Count(&n).Error; e != nil || n != 0 {
				return denied
			}
			if e := tx.Model(&model.Execution{}).Where("id = ? AND session_id = ? AND owner_id = ? AND team_id = ? AND status = ?", c.Ref.ExecutionID, c.Ref.SessionID, c.Scope.Owner, c.Scope.Team, model.Queued).Count(&n).Error; e != nil || n != 1 {
				return denied
			}
			r := tx.Model(&model.Session{}).Where("id = ? AND owner_id = ? AND team_id = ? AND status = ? AND execution_adapter = ? AND execution_binding = ?", c.Ref.SessionID, c.Scope.Owner, c.Scope.Team, model.Queued, from, fromBinding).Updates(map[string]any{"execution_adapter": to, "execution_binding": toBinding})
			if r.Error != nil || r.RowsAffected != 1 {
				return denied
			}
		}
		return nil
	})
}

func verifyInstalledParallelPilot(t *testing.T, ctx context.Context, admin *kubernetes.Clientset, policy kube.Policy, node string, f *githubBrokerFixture, m *mcpFixture, results *artifact.ResultStore, receiptsPath string, first, second liveTeamCase, browserAPI *installedAPI, primary, secondary uuid.UUID, ready func()) {
	t.Helper()
	if primary == uuid.Nil || secondary == uuid.Nil || primary == secondary {
		t.Fatal("independent holder identities required")
	}
	cases := []*liveTeamCase{&first, &second}
	bridges := map[uuid.UUID]string{}
	holders := map[uuid.UUID]uuid.UUID{}
	peak := 0
	lastReady := time.Time{}
	for {
		if ctx.Err() != nil {
			t.Fatal("parallel fixture did not complete")
		}
		if time.Since(lastReady) > 3*time.Second {
			ready()
			lastReady = time.Now()
		}
		active, done := 0, 0
		for _, c := range cases {
			ref := &c.Ref
			agent := workspace.ExpectedPhaseName(ref.ExecutionID, ref.Fence, workspace.Agent)
			pod, e := admin.CoreV1().Pods(policy.Namespace).Get(ctx, agent, meta.GetOptions{})
			if e == nil {
				for _, status := range pod.Status.InitContainerStatuses {
					if status.Name == "inference-bridge" && status.ContainerID != "" {
						id := strings.TrimPrefix(status.ContainerID, "containerd://")
						if old := bridges[ref.ExecutionID]; old != "" && old != id {
							t.Fatal("exact agent bridge identity changed")
						}
						bridges[ref.ExecutionID] = id
					}
				}
			} else if !apierrors.IsNotFound(e) {
				combinedMust(t, e)
			}
			var lease model.WorkerLease
			e = f.f.db.Take(&lease, "execution_id = ?", ref.ExecutionID).Error
			if errors.Is(e, gorm.ErrRecordNotFound) {
				continue
			}
			combinedMust(t, e)
			if (lease.HolderID != primary && lease.HolderID != secondary) || lease.SessionID != ref.SessionID || lease.Fence != ref.Fence || lease.Binding != ref.Binding || lease.OwnerID == nil || *lease.OwnerID != c.Scope.Owner || lease.TeamID == nil || *lease.TeamID != c.Scope.Team || lease.ReservedCPUMilli <= 0 || lease.ReservedMemoryMiB <= 0 {
				t.Fatal("parallel claim resource or scoped holder witness incorrect")
			}
			if old := holders[ref.ExecutionID]; old != uuid.Nil && old != lease.HolderID {
				t.Fatal("parallel attempt switched holder")
			}
			holders[ref.ExecutionID] = lease.HolderID
			ref.HolderID = lease.HolderID
			if lease.Phase == "terminal" {
				if lease.Result != model.Succeeded {
					t.Fatal("parallel synthetic execution failed")
				}
				done++
			} else {
				active++
			}
		}
		if active > peak {
			peak = active
		}
		if done == 2 {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if len(holders) != 2 || holders[first.Ref.ExecutionID] == holders[second.Ref.ExecutionID] || peak != 2 {
		t.Fatal("two independent worker reservations did not overlap")
	}
	a, ua := verifyLiveTeamResult(t, ctx, admin, policy, node, f, results, first, second.Scope, bridges[first.Ref.ExecutionID])
	b, ub := verifyLiveTeamResult(t, ctx, admin, policy, node, f, results, second, first.Scope, bridges[second.Ref.ExecutionID])
	browserAPI.verifyCompleted(t, first, second, results, ctx)
	allocatedOverlap := positiveOverlap(*ua.ReservedAt, ua.ReleasedAt, *ub.ReservedAt, ub.ReleasedAt)
	if allocatedOverlap <= 0 {
		t.Fatal("durable reservation intervals did not overlap")
	}
	phases := func(c liveTeamCase) ([]kube.WorkspacePhaseStopReceipt, model.ExecutionWorkspace) {
		t.Helper()
		var row model.ExecutionWorkspace
		combinedMust(t, f.f.db.Take(&row, "execution_id = ?", c.Ref.ExecutionID).Error)
		if row.LaunchHolderID != c.Ref.HolderID || row.LaunchFence != c.Ref.Fence {
			t.Fatal("parallel allocation lost exact holder")
		}
		var p []model.WorkspacePhase
		combinedMust(t, f.f.db.Where("execution_id = ?", c.Ref.ExecutionID).Find(&p).Error)
		var receipts []kube.WorkspacePhaseStopReceipt
		for _, phase := range p {
			var r kube.WorkspacePhaseStopReceipt
			combinedMust(t, json.Unmarshal([]byte(phase.ProviderStopJSON), &r))
			if !r.ValidFor(phase.PodName, types.UID(phase.PodUID), phase.PlanDigest) || r.NodeName != node || !phase.TerminalSuccess {
				t.Fatal("parallel provider receipt not exact")
			}
			receipts = append(receipts, r)
		}
		var grants []model.WorkspaceCapabilityGrant
		combinedMust(t, f.f.db.Where("execution_id = ?", c.Ref.ExecutionID).Find(&grants).Error)
		for _, grant := range grants {
			if grant.HolderID != c.Ref.HolderID || grant.Fence != c.Ref.Fence {
				t.Fatal("parallel capability attributed to wrong holder")
			}
		}
		return receipts, row
	}
	pa, wa := phases(first)
	pb, wb := phases(second)
	if len(pa) != 3 || len(pb) != 3 || wa.ClaimUID == wb.ClaimUID || wa.PVUID == wb.PVUID {
		t.Fatal("parallel tasks reused exact storage identity")
	}
	// Both exact terminated provider observations came from the same
	// disposable host clock. Do not mix DB and provider clocks.
	var overlap time.Duration
	for _, left := range pa {
		for _, right := range pb {
			if left.Handle.UID == right.Handle.UID || left.ContainerID == right.ContainerID {
				t.Fatal("parallel tasks reused workload identity")
			}
			overlap = max(overlap, positiveOverlap(left.StartedAt, left.FinishedAt, right.StartedAt, right.FinishedAt))
		}
	}
	if overlap <= 0 {
		t.Fatal("no positively observed concurrent provider runtime")
	}
	ids := append(a, b...)
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			t.Fatal("parallel tasks reused exact runsc container identity")
		}
		seen[id] = true
	}
	var count int64
	combinedMust(t, f.f.db.Model(&model.WorkerLease{}).Where("phase <> ?", "terminal").Count(&count).Error)
	if count != 0 {
		t.Fatal("parallel test retained live reservation")
	}
	combinedMust(t, f.f.db.Model(&model.ExecutionUsage{}).Count(&count).Error)
	if count != 2 {
		t.Fatal("parallel test did not produce exactly one receipt per attempt")
	}
	combinedMust(t, f.f.db.Model(&model.ExecutionArtifact{}).Count(&count).Error)
	if count != 2 {
		t.Fatal("parallel test did not retain both owner-only artifacts")
	}
	pods, e := admin.CoreV1().Pods(policy.Namespace).List(ctx, meta.ListOptions{})
	combinedMust(t, e)
	secrets, e := admin.CoreV1().Secrets(policy.Namespace).List(ctx, meta.ListOptions{})
	combinedMust(t, e)
	claims, e := admin.CoreV1().PersistentVolumeClaims(policy.Namespace).List(ctx, meta.ListOptions{})
	combinedMust(t, e)
	if len(pods.Items) != 0 || len(secrets.Items) != 0 || len(claims.Items) != 0 || len(seen) != 8 || f.unexpected.Load() != 0 || m.unexpected.Load() != 0 || m.aliceCalls.Load() < 1 || m.bobCalls.Load() < 1 {
		t.Fatal("parallel provider cleanup or synthetic scope evidence failed")
	}
	logLivePilotMeasurements(t, f.f.db, []struct {
		label     string
		execution uuid.UUID
	}{{"alpha-parallel", first.Ref.ExecutionID}, {"beta-parallel", second.Ref.ExecutionID}})
	// Only fixed aggregate durations, not provider timestamps or identifiers.
	t.Logf("Parallel synthetic workers: peak reservations=%d allocation overlap=%s provider-runtime overlap=%s", peak, allocatedOverlap, overlap)
	browserAPI.logout(t, second)
	combinedMust(t, os.WriteFile(receiptsPath, []byte(strings.Join(ids, "\n")+"\n"), 0600))
}

func TestParallelFixturePositiveOverlap(t *testing.T) {
	now := time.Now()
	d := time.Second
	for _, tc := range []struct {
		a, b, c, e time.Time
		want       time.Duration
	}{
		{now, now.Add(3 * d), now.Add(d), now.Add(4 * d), 2 * d},
		{now, now.Add(d), now.Add(d), now.Add(2 * d), 0},
		{now, now.Add(2 * d), now.Add(-d), now.Add(3 * d), 2 * d},
		{time.Time{}, now, now, now.Add(d), 0},
		{now, now.Add(-d), now, now.Add(d), 0},
	} {
		if got := positiveOverlap(tc.a, tc.b, tc.c, tc.e); got != tc.want {
			t.Fatalf("incorrect overlap %s want %s", got, tc.want)
		}
	}
}

func TestParallelFixtureAtomicAssignments(t *testing.T) {
	x := makeMCPFixture(t)
	x.f.b = x.broker
	f := makeGitHubBrokerFixtureOn(t, x.f)
	if f.f.db.Dialector.Name() == "postgres" {
		combinedMust(t, model.MigrateManaged(f.f.db))
	}
	alice, bob := twoTeamProfiles(t, x.f, "registry.example.test/runner@sha256:"+strings.Repeat("c", 64))
	a, b := liveTeamCases(f, alice, bob)
	a = queueLiveTeamCase(t, f, a, f.f.bind, uuid.New())
	b = queueLiveTeamCase(t, f, b, f.f.bind, uuid.New())
	check := func(adapter, binding string) {
		t.Helper()
		for _, c := range []liveTeamCase{a, b} {
			var row model.Session
			combinedMust(t, f.f.db.Take(&row, "id = ?", c.Ref.SessionID).Error)
			if row.ExecutionAdapter != adapter || row.ExecutionBinding != binding || !c.Scope.Owns(&row) {
				t.Fatal("partial or foreign fixture assignment changed")
			}
		}
	}
	foreign := b
	foreign.Scope.Owner = uuid.New()
	if transitionParallelFixtureAssignments(f.f.db, a, foreign, true) == nil {
		t.Fatal("foreign fixture accepted")
	}
	check(model.WorkspaceAdapter, f.f.bind)
	combinedMust(t, transitionParallelFixtureAssignments(f.f.db, a, b, true))
	check(model.DemoAdapter, "")
	combinedMust(t, transitionParallelFixtureAssignments(f.f.db, a, b, false))
	check(model.WorkspaceAdapter, f.f.bind)
	// A repeated release must not make an already assigned attempt new.
	if transitionParallelFixtureAssignments(f.f.db, a, b, false) == nil {
		t.Fatal("fixture release replay accepted")
	}
	check(model.WorkspaceAdapter, f.f.bind)
}
