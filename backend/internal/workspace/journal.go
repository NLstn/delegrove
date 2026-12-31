// Package workspace is the private, durable workspace lifecycle journal.
// No HTTP route or existing worker uses this package. The future trusted
// coordinator must validate live Kubernetes admission/UIDs and authenticate
// transfer evidence before recording it. The journal fences and sequences
// those observations, but cannot obtain provider evidence by itself.
package workspace

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"k8s.io/apimachinery/pkg/types"
)

var (
	ErrStale     = errors.New("workspace lease or authorization is stale")
	ErrUncertain = errors.New("workspace lifecycle evidence is incomplete or inconsistent")
)

const (
	Stage     = "stage"
	Agent     = "agent"
	Collector = "collector"
	Starting  = "starting"
	Executing = "executing"
	Cleaning  = "cleaning"
)

// Ref is the CURRENT lease holder identity, not the original launch fence.
// All methods re-read the lease using DB time and derive scope from its rows.
// A recovered holder may record cleanup of the original immutable identity,
// but cannot authorize a new create, activation or credential-bearing transfer.
type Ref struct {
	ExecutionID uuid.UUID
	SessionID   uuid.UUID
	HolderID    uuid.UUID
	Fence       int64
	Binding     string
}

type Journal struct{ db *gorm.DB }

func New(db *gorm.DB) *Journal { return &Journal{db: db} }

type locked struct {
	tx               *gorm.DB
	session          model.Session
	execution        model.Execution
	lease            model.WorkerLease
	scope            model.Scope
	revision         uint64
	resolutionDigest string
	now              time.Time
	row              *model.ExecutionWorkspace
	plan             kube.WorkspacePlan
}

func exactID(s string) bool {
	u, e := uuid.Parse(s)
	return e == nil && u != uuid.Nil && u.String() == s
}
func hashValid(s string, n int) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == n && hex.EncodeToString(b) == s
}
func digest(v any) (string, error) {
	raw, e := json.Marshal(v)
	if e != nil {
		return "", ErrUncertain
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:]), nil
}
func sameUUID(a *uuid.UUID, b uuid.UUID) bool { return a != nil && *a == b }
func validResult(v string) bool {
	return v == model.Succeeded || v == model.Suspended || v == model.Failed || v == model.Cancelled
}
func validRef(r Ref) bool {
	return r.ExecutionID != uuid.Nil && r.SessionID != uuid.Nil && r.HolderID != uuid.Nil && r.Fence > 0 && model.ValidExecutionBinding(r.Binding)
}
func loadPlan(w *model.ExecutionWorkspace) (kube.WorkspacePlan, error) {
	var p kube.WorkspacePlan
	if w == nil || len(w.PlanJSON) == 0 || len(w.PlanJSON) > 4096 || json.Unmarshal([]byte(w.PlanJSON), &p) != nil {
		return p, ErrUncertain
	}
	raw, e := json.Marshal(p)
	if e != nil || string(raw) != w.PlanJSON {
		return p, ErrUncertain
	}
	d, e := p.Digest()
	if e != nil || d != w.PlanDigest || p.ExecutionID != w.ExecutionID || p.LaunchFence != w.LaunchFence ||
		string(p.NamespaceUID) != w.NamespaceUID || p.ClaimName() != w.ClaimName {
		return p, ErrUncertain
	}
	return p, nil
}
func (j *Journal) transaction(ctx context.Context, r Ref, requireRow bool, fn func(*locked) error) error {
	if j == nil || j.db == nil || !validRef(r) {
		return ErrStale
	}
	return j.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		// Global lock order: policy -> session -> lease -> execution -> workspace
		// -> phase. Policy serialization also protects SQLite's write boundary.
		if e := model.LockAccessPolicy(tx); e != nil {
			return e
		}
		var s model.Session
		if e := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Select("id", "owner_id", "team_id", "status", "runner_mode", "execution_adapter", "execution_binding", "repository_commit", "environment_digest", "scratch_mib", "cpu_milli", "memory_mib", "runner_size", "runner_size_revision", "runner_weight_milli", "processes", "created_at").Take(&s, "id = ?", r.SessionID).Error; e != nil {
			return ErrStale
		}
		if s.OwnerID == nil || s.TeamID == nil || s.RunnerMode != "shared" || s.ExecutionAdapter != model.WorkspaceAdapter || s.ExecutionBinding != r.Binding ||
			(s.Status != model.Running && s.Status != model.CancelRequested) {
			return ErrStale
		}
		scope := model.Scope{Owner: *s.OwnerID, Team: *s.TeamID}
		if !scope.Valid() || scope.Local() {
			return ErrStale
		}
		var l model.WorkerLease
		if e := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&l, "execution_id = ? AND session_id = ?", r.ExecutionID, r.SessionID).Error; e != nil {
			return ErrStale
		}
		now, e := capacity.Now(tx)
		if e != nil {
			return e
		}
		if l.Adapter != model.WorkspaceAdapter || l.Binding != r.Binding || l.HolderID != r.HolderID || l.Fence != r.Fence ||
			!sameUUID(l.OwnerID, scope.Owner) || !sameUUID(l.TeamID, scope.Team) || !now.Before(l.ExpiresAt) ||
			(l.Phase != Starting && l.Phase != Executing && l.Phase != Cleaning) || l.ReservedSize == "" || l.ReservedCPUMilli <= 0 || l.ReservedMemoryMiB <= 0 ||
			l.ReservedCPUMilli != s.CPUMilli || l.ReservedMemoryMiB != s.MemoryMiB || s.ScratchMiB <= 0 || l.ReservedSize != s.RunnerSize {
			return ErrStale
		}
		var x model.Execution
		if e = scope.Rows(tx).Clauses(clause.Locking{Strength: "UPDATE"}).Select("id", "session_id", "owner_id", "team_id", "status", "created_at", "started_at", "finished_at").Take(&x, "id = ? AND session_id = ?", r.ExecutionID, r.SessionID).Error; e != nil || x.Status != model.Running || x.StartedAt == nil || x.FinishedAt != nil {
			return ErrStale
		}
		epoch, e := scope.AccessEpoch(tx)
		if e != nil {
			return e
		}
		lk := &locked{tx: tx, session: s, execution: x, lease: l, scope: scope, revision: epoch, now: now}
		var w model.ExecutionWorkspace
		e = tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&w, "execution_id = ?", r.ExecutionID).Error
		if e == nil {
			if w.ExecutionID != r.ExecutionID || w.SessionID != r.SessionID || w.Binding != r.Binding || w.OwnerID != scope.Owner || w.TeamID != scope.Team ||
				w.LaunchFence < 1 || w.LaunchFence > r.Fence || (w.LaunchFence == r.Fence && w.LaunchHolderID != r.HolderID) {
				return ErrUncertain
			}
			lk.plan, e = loadPlan(&w)
			if e != nil {
				return e
			}
			lk.row = &w
			if !validAgentInputPin(w) {
				return ErrUncertain
			}
			if w.FinalizedAt != nil || (w.ClaimUID == "") != (w.ClaimObservedAt == nil) ||
				(w.ClaimObservedAt != nil && w.ClaimCreateRequestedAt == nil) ||
				(w.ClaimUID != "" && !exactID(w.ClaimUID)) ||
				(w.BoundAt == nil && (w.PVUID != "" || w.PVName != "" || w.VolumeDigest != "")) ||
				(w.ReclaimRequestedAt != nil && w.BoundAt == nil) || (w.ReclaimedAt != nil && w.ReclaimRequestedAt == nil) ||
				(w.ReclaimRequestedAt == nil) != (w.ReclaimProofDigest == "") ||
				(w.ReclaimProofDigest != "" && !hashValid(w.ReclaimProofDigest, 32)) ||
				(w.ArtifactID == nil) != (w.ArtifactDigest == "") ||
				(w.ArtifactDigest != "" && (!hashValid(w.ArtifactDigest, 32) || w.ArtifactID == nil || *w.ArtifactID == uuid.Nil)) ||
				(w.StageSenderDigest != "" && !hashValid(w.StageSenderDigest, 32)) ||
				(w.StageReceiverDigest != "" && !hashValid(w.StageReceiverDigest, 32)) ||
				(w.StageSenderDigest != "" && w.StageReceiverDigest != "" && w.StageSenderDigest != w.StageReceiverDigest) ||
				(w.CollectorDigest != "" && !hashValid(w.CollectorDigest, 32)) ||
				(w.SuspendVerifiedAt == nil) != (w.SuspendReceiptTag == "") ||
				(w.SuspendVerifiedAt != nil && (w.AgentRunMode != env.WorkspaceInteractiveV1 || w.ArtifactID != nil || !hashValid(w.SuspendReceiptTag, 32) || !hashValid(w.CollectorDigest, 32))) {
				return ErrUncertain
			}
			if w.BoundAt != nil {
				b, be := lk.bound()
				if be != nil {
					return be
				}
				if w.ReclaimRequestedAt != nil && !(kube.ReclaimProof{Bound: b, Digest: w.ReclaimProofDigest}).Matches(lk.plan, b) {
					return ErrUncertain
				}
			}
		} else if !errors.Is(e, gorm.ErrRecordNotFound) {
			return e
		} else if requireRow {
			return ErrUncertain
		}
		return fn(lk)
	})
}
func (l *locked) original() bool {
	return l.row != nil && l.lease.Fence == l.row.LaunchFence && l.lease.HolderID == l.row.LaunchHolderID
}

// An ordinary agent input or runtime grant must never silently become
// the authorization for a different execution in the same session.
// A resumed execution requires its own restored-source and import
// proof path, even if the original prompt remains in the session.
func (l *locked) initialExecution() bool {
	var others int64
	return l.tx.Model(&model.Execution{}).Where("session_id = ? AND id <> ?", l.session.ID, l.execution.ID).Count(&others).Error == nil && others == 0
}

func (l *locked) authorize() error {
	// Only cleanup observations are allowed once access changes, a deadline
	// expires, cancellation is requested, or the original holder is gone.
	if l.session.Status != model.Running || !l.now.Before(l.lease.Deadline) ||
		!env.ValidateCommit(l.session.RepositoryCommit) || !model.ValidExecutionBinding(l.session.EnvironmentDigest) ||
		l.scope.CheckMembership(l.tx, false) != nil {
		return ErrStale
	}
	frozen, e := model.CheckSessionEnvironment(l.tx, l.session.ID, l.scope)
	if e != nil || frozen.ManifestDigest != l.session.EnvironmentDigest || !model.ValidExecutionBinding(frozen.ResolutionDigest) {
		return ErrStale
	}
	l.resolutionDigest = frozen.ResolutionDigest
	if l.row != nil && (!l.original() || l.row.AccessRevision != l.revision || l.row.AbortedAt != nil ||
		l.row.ReclaimRequestedAt != nil || l.row.RepositoryCommit != l.session.RepositoryCommit ||
		l.row.EnvironmentDigest != l.session.EnvironmentDigest || l.row.ResolutionDigest != l.resolutionDigest || l.plan.SizeMiB > l.session.ScratchMiB) {
		return ErrStale
	}
	return nil
}
func (l *locked) update(values map[string]any) error {
	res := l.tx.Model(&model.ExecutionWorkspace{}).Where("execution_id = ?", l.row.ExecutionID).Updates(values)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected != 1 {
		return ErrUncertain
	}
	return nil
}
func (l *locked) phaseUpdate(p *model.WorkspacePhase, values map[string]any) error {
	res := l.tx.Model(&model.WorkspacePhase{}).Where("execution_id = ? AND phase = ?", p.ExecutionID, p.Phase).Updates(values)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected != 1 {
		return ErrUncertain
	}
	return l.mirrorAgentFields(p, values)
}
func (l *locked) leaseUpdate(values map[string]any) error {
	res := l.tx.Model(&model.WorkerLease{}).Where("execution_id = ? AND holder_id = ? AND fence = ?", l.lease.ExecutionID, l.lease.HolderID, l.lease.Fence).Updates(values)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected != 1 {
		return ErrStale
	}
	return nil
}

// PlanAllocation freezes a single intended storage allocation before the
// external claim create. It never writes a provider object.
func (j *Journal) PlanAllocation(ctx context.Context, r Ref, p kube.WorkspacePlan) error {
	d, e := p.Digest()
	if e != nil || p.ExecutionID != r.ExecutionID || p.LaunchFence != r.Fence || !exactID(string(p.NamespaceUID)) {
		return ErrUncertain
	}
	raw, e := json.Marshal(p)
	if e != nil || len(raw) > 4096 {
		return ErrUncertain
	}
	return j.transaction(ctx, r, false, func(l *locked) error {
		if e := l.authorize(); e != nil {
			return e
		}
		if l.lease.Phase != Starting || l.lease.WorkStartedAt != nil || l.lease.Result != "" || p.SizeMiB > l.session.ScratchMiB {
			return ErrStale
		}
		if l.row != nil {
			if l.row.PlanDigest == d && l.row.PlanJSON == string(raw) {
				return nil
			}
			return ErrUncertain
		}
		return l.tx.Create(&model.ExecutionWorkspace{ExecutionID: r.ExecutionID, SessionID: r.SessionID, OwnerID: l.scope.Owner, TeamID: l.scope.Team,
			LaunchHolderID: r.HolderID, LaunchFence: r.Fence, Binding: r.Binding, AccessRevision: l.revision,
			RepositoryCommit: l.session.RepositoryCommit, EnvironmentDigest: l.session.EnvironmentDigest, ResolutionDigest: l.resolutionDigest, PlanJSON: string(raw), PlanDigest: d,
			NamespaceUID: string(p.NamespaceUID), ClaimName: p.ClaimName()}).Error
	})
}

// RequestClaimCreate is one-shot. The caller must commit this intent before
// issuing exactly one API create. An ambiguous response is reconciled by
// reading the same name; absence alone is never permission to retry.
func (j *Journal) RequestClaimCreate(ctx context.Context, r Ref) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		if e := l.authorize(); e != nil {
			return e
		}
		if l.lease.Phase != Starting || l.row.ClaimCreateRequestedAt != nil || l.row.ClaimUID != "" {
			return ErrUncertain
		}
		return l.update(map[string]any{"claim_create_requested_at": l.now})
	})
}

// ObserveClaim accepts only a previously admitted exact-UID claim from the
// trusted provider observer; recovery may bind a lost create response.
func (j *Journal) ObserveClaim(ctx context.Context, r Ref, receipt kube.ClaimReceipt) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		w := l.row
		if w.ClaimCreateRequestedAt == nil || w.ReclaimRequestedAt != nil || !l.plan.MatchesClaim(receipt) || !exactID(string(receipt.UID)) ||
			(w.ClaimUID != "" && w.ClaimUID != string(receipt.UID)) {
			return ErrUncertain
		}
		if w.ClaimUID != "" {
			if w.ClaimObservedAt == nil {
				return ErrUncertain
			}
			return nil
		}
		return l.update(map[string]any{"claim_uid": string(receipt.UID), "claim_observed_at": l.now})
	})
}
func (l *locked) bound() (kube.BoundWorkspace, error) {
	w := l.row
	p := kube.BoundWorkspace{Claim: kube.ClaimReceipt{Name: w.ClaimName, UID: types.UID(w.ClaimUID), PlanDigest: w.PlanDigest}, PVName: w.PVName, PVUID: types.UID(w.PVUID), VolumeDigest: w.VolumeDigest}
	if w.ClaimObservedAt == nil || w.BoundAt == nil || !l.plan.MatchesBound(p) || !exactID(w.ClaimUID) || !exactID(w.PVUID) {
		return kube.BoundWorkspace{}, ErrUncertain
	}
	return p, nil
}
func (j *Journal) ObserveBound(ctx context.Context, r Ref, b kube.BoundWorkspace) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		w := l.row
		if w.ClaimCreateRequestedAt == nil || w.ClaimObservedAt == nil || w.ReclaimRequestedAt != nil || w.ClaimUID != string(b.Claim.UID) ||
			!l.plan.MatchesBound(b) || !exactID(string(b.PVUID)) {
			return ErrUncertain
		}
		if w.BoundAt != nil {
			p, e := l.bound()
			if e != nil || p != b {
				return ErrUncertain
			}
			return nil
		}
		if w.PVUID != "" || w.PVName != "" || w.VolumeDigest != "" {
			return ErrUncertain
		}
		return l.update(map[string]any{"pv_name": b.PVName, "pv_uid": string(b.PVUID), "volume_digest": b.VolumeDigest, "bound_at": l.now})
	})
}

// PhasePlan's digest pins the complete trusted Pod spec/runtime, not any
// caller-supplied command. Provider admission must check the actual Pod
// against the plan before a UID may be recorded and a gate removed.
type PhasePlan struct {
	Phase      string
	Name       string
	Digest     string
	RunSeconds int64
}

func phaseName(id uuid.UUID, launchFence int64, phase string) string {
	base := fmt.Sprintf("dg-%s-%d", strings.ReplaceAll(id.String(), "-", ""), launchFence)
	switch phase {
	case Stage:
		return base + "-s"
	case Agent:
		return base
	case Collector:
		return base + "-c"
	}
	return ""
}
func ExpectedPhaseName(execution uuid.UUID, launchFence int64, phase string) string {
	return phaseName(execution, launchFence, phase)
}
func (l *locked) phases() (map[string]*model.WorkspacePhase, error) {
	var rows []model.WorkspacePhase
	if e := l.tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("execution_id = ?", l.row.ExecutionID).Order("phase").Find(&rows).Error; e != nil {
		return nil, e
	}
	out := map[string]*model.WorkspacePhase{}
	for i := range rows {
		p := &rows[i]
		if p.LaunchFence != l.row.LaunchFence || p.NamespaceUID != l.row.NamespaceUID || p.PodName != phaseName(p.ExecutionID, p.LaunchFence, p.Phase) ||
			p.PodName == "" || !hashValid(p.PlanDigest, 32) || p.RunSeconds < 1 || p.RunSeconds > 3600 || out[p.Phase] != nil {
			return nil, ErrUncertain
		}
		if p.PodUID != "" && !exactID(p.PodUID) {
			return nil, ErrUncertain
		}
		if (p.PodUID == "") != (p.BoundAt == nil) ||
			(p.BoundAt != nil && p.CreateRequestedAt == nil) ||
			(p.ActivationRequestedAt != nil && (p.BoundAt == nil || (transferPhase(p.Phase) && p.CredentialIssuedAt == nil))) ||
			(p.CredentialIssuedAt == nil) != (p.CredentialExpiresAt == nil) ||
			(p.CredentialIssuedAt == nil) != (p.CredentialDigest == "") ||
			(p.AgentCredentialRequestedAt != nil && (p.Phase != Agent || p.ActivatedAt == nil || p.AgentCredentialRequestedAt.Before(*p.ActivatedAt))) ||
			(p.CredentialIssuedAt != nil && (p.BoundAt == nil || !hashValid(p.CredentialDigest, 32) || !p.CredentialExpiresAt.After(*p.CredentialIssuedAt) ||
				p.CredentialIssuedAt.Before(*p.BoundAt) ||
				(transferPhase(p.Phase) && (p.ActivationRequestedAt != nil && p.CredentialIssuedAt.After(*p.ActivationRequestedAt))) ||
				(p.Phase == Agent && (p.AgentCredentialRequestedAt == nil || p.CredentialIssuedAt.Before(*p.AgentCredentialRequestedAt))))) ||
			(p.ActivatedAt != nil && p.ActivationRequestedAt == nil) ||
			(p.SecretCreateRequestedAt != nil && (p.ActivatedAt == nil || p.CredentialIssuedAt == nil)) ||
			(p.SecretObservedAt == nil) != (p.SecretUID == "") ||
			(p.SecretObservedAt == nil) != (p.SecretDataDigest == "") ||
			(p.SecretObservedAt != nil && (p.SecretCreateRequestedAt == nil || !exactID(p.SecretUID) || !hashValid(p.SecretDataDigest, 32))) ||
			(p.SecretDeleteRequestedAt != nil && (p.SecretObservedAt == nil || p.TerminalObservedAt == nil && p.NeverActivatedAt == nil)) ||
			(p.SecretRemovedAt != nil && p.SecretDeleteRequestedAt == nil) ||
			(p.AbsentAt != nil && p.SecretCreateRequestedAt != nil && p.SecretRemovedAt == nil) ||
			(p.TerminalObservedAt != nil && (p.ActivationRequestedAt == nil || p.TerminalFinishedAt == nil || !hashValid(p.TerminalDigest, 32))) ||
			(p.TerminalObservedAt == nil && (p.TerminalFinishedAt != nil || p.TerminalDigest != "" || p.TerminalSuccess)) ||
			(p.NeverActivatedAt != nil && (p.BoundAt == nil || p.ActivationRequestedAt != nil || p.TerminalObservedAt != nil || !hashValid(p.NeverActivatedDigest, 32))) ||
			(p.NeverActivatedAt == nil && p.NeverActivatedDigest != "") ||
			(p.AbsentAt != nil && p.TerminalObservedAt == nil && p.NeverActivatedAt == nil) {
			return nil, ErrUncertain
		}

		if p.ProviderStopJSON != "" {
			stop, e := loadProviderStop(p, l.identity(p))
			if e != nil || checkProviderStop(l, p, l.identity(p), stop) != nil {
				return nil, ErrUncertain
			}
		}

		out[p.Phase] = p
	}
	// Detect malformed or inconsistent phase graphs instead of letting
	// a partially persisted later observation bypass predecessor proof.
	w := l.row
	if (out[Agent] != nil && (!completed(out[Stage]) || !hashValid(w.StageSenderDigest, 32) || w.StageSenderDigest != w.StageReceiverDigest)) ||
		(out[Collector] != nil && !completed(out[Agent])) ||
		((w.StageSenderDigest != "" || w.StageReceiverDigest != "") && out[Stage] == nil) ||
		(w.CollectorDigest != "" && out[Collector] == nil) ||
		(w.ArtifactID != nil && !completed(out[Collector])) ||
		(w.SuspendVerifiedAt != nil && !completed(out[Collector])) ||
		(w.ReclaimRequestedAt != nil && !stopped(out)) {
		return nil, ErrUncertain
	}
	if e := l.checkAgentReceipt(out[Agent]); e != nil {
		return nil, e
	}
	return out, nil
}
func completed(p *model.WorkspacePhase) bool {
	return p != nil && p.CreateRequestedAt != nil && p.BoundAt != nil && p.ActivationRequestedAt != nil && p.ActivatedAt != nil && p.PodUID != "" &&
		p.TerminalObservedAt != nil && p.TerminalFinishedAt != nil && hashValid(p.TerminalDigest, 32) && p.TerminalSuccess && p.AbsentAt != nil
}

// The separate immutable proof table is SELECT-only for the worker.
// Even its legitimate workspace/phase INSERT privileges cannot forge it.
func (l *locked) interactiveFinishProven(before time.Time) bool {
	if l.row == nil || l.row.AgentRunMode != env.WorkspaceInteractiveV1 {
		return false
	}
	var proof model.InteractiveFinishProof
	e := l.tx.Take(&proof, "execution_id = ?", l.row.ExecutionID).Error
	return e == nil && proof.SessionID == l.row.SessionID && proof.OwnerID == l.row.OwnerID && proof.TeamID == l.row.TeamID && proof.Fence == l.row.LaunchFence && proof.Installation == l.row.Binding && proof.GrantGeneration != uuid.Nil && hashValid(proof.Digest, 32) && proof.AcceptedMillis > 0 && proof.AcceptedMillis <= before.UnixMilli()
}

func (l *locked) readyFor(phase string, all map[string]*model.WorkspacePhase) error {
	if e := l.authorize(); e != nil {
		return e
	}
	if _, e := l.bound(); e != nil {
		return e
	}
	w := l.row
	switch phase {
	case Stage:
		if l.lease.Phase != Starting || l.lease.WorkStartedAt != nil || all[Agent] != nil || all[Collector] != nil {
			return ErrUncertain
		}
	case Agent:
		if l.lease.Phase != Starting || l.lease.WorkStartedAt != nil || all[Collector] != nil || !completed(all[Stage]) ||
			!hashValid(w.StageSenderDigest, 32) || w.StageSenderDigest != w.StageReceiverDigest {
			return ErrUncertain
		}
	case Collector:
		if l.lease.Phase != Cleaning || !completed(all[Stage]) || !completed(all[Agent]) ||
			!hashValid(w.StageSenderDigest, 32) || w.StageSenderDigest != w.StageReceiverDigest {
			return ErrUncertain
		}
		if l.lease.Result == model.Suspended {
			// A suspend is not a successful ordinary Finish. Require
			// exact provider terminal and absence, including the removed
			// agent secret and the immutable stop authorization.
			p := all[Agent]
			if w.AgentRunMode != env.WorkspaceInteractiveV1 || w.ArtifactID != nil || w.ArtifactDigest != "" ||
				!l.suspendStopProven(*p.TerminalFinishedAt) || VerifyCompletedProviderPhase(l.identity(p), *p, l.now) != nil {
				return ErrUncertain
			}
		} else if l.lease.Result != model.Succeeded || (w.AgentRunMode == env.WorkspaceInteractiveV1 && !l.interactiveFinishProven(l.now)) {
			return ErrUncertain
		}
	default:
		return ErrUncertain
	}
	return nil
}
func (j *Journal) PlanPhase(ctx context.Context, r Ref, p PhasePlan) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		// The existing phase planner is one-shot. The reserved interactive
		// mode needs its own capability-bound plan before it can create a pod.
		if p.Phase == Agent && l.row.AgentRunMode != "" {
			return ErrUncertain
		}
		if p.Name != phaseName(r.ExecutionID, l.row.LaunchFence, p.Phase) || p.Name == "" || !hashValid(p.Digest, 32) ||
			p.RunSeconds < 1 || p.RunSeconds > 3600 || time.Duration(p.RunSeconds)*time.Second > l.lease.Deadline.Sub(l.now)+time.Second {
			return ErrUncertain
		}
		all, e := l.phases()
		if e != nil {
			return e
		}
		if e = l.readyFor(p.Phase, all); e != nil {
			return e
		}
		if old := all[p.Phase]; old != nil {
			if old.PodName == p.Name && old.PlanDigest == p.Digest && old.RunSeconds == p.RunSeconds {
				return nil
			}
			return ErrUncertain
		}
		if e := l.tx.Create(&model.WorkspacePhase{ExecutionID: r.ExecutionID, Phase: p.Phase, LaunchFence: l.row.LaunchFence,
			NamespaceUID: l.row.NamespaceUID, PodName: p.Name, PlanDigest: p.Digest, RunSeconds: p.RunSeconds}).Error; e != nil {
			return e
		}
		if p.Phase == Agent {
			return l.planAgentReceipt(p)
		}
		return nil
	})
}
func (j *Journal) RequestPhaseCreate(ctx context.Context, r Ref, p PhasePlan) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		if p.Phase == Agent && l.row.AgentRunMode != "" {
			return ErrUncertain
		}
		all, e := l.phases()
		if e != nil {
			return e
		}
		if e = l.readyFor(p.Phase, all); e != nil {
			return e
		}
		row := all[p.Phase]
		if row == nil || row.PodName != p.Name || row.PlanDigest != p.Digest || row.RunSeconds != p.RunSeconds || row.CreateRequestedAt != nil || row.PodUID != "" ||
			time.Duration(row.RunSeconds)*time.Second > l.lease.Deadline.Sub(l.now)+time.Second {
			return ErrUncertain
		}
		return l.phaseUpdate(row, map[string]any{"create_requested_at": l.now})
	})
}

// PhaseIdentity binds a provider Pod in the exact workspace and launch fence.
// It never contains service credentials, source bytes or the CSI volume handle.
type PhaseIdentity struct {
	ExecutionID  uuid.UUID
	Binding      string
	LaunchFence  int64
	NamespaceUID string
	ClaimUID     string
	PVUID        string
	VolumeDigest string
	Phase        string
	Name         string
	PlanDigest   string
	PodUID       string
}

func (l *locked) identity(row *model.WorkspacePhase) PhaseIdentity {
	w := l.row
	return PhaseIdentity{ExecutionID: w.ExecutionID, Binding: w.Binding, LaunchFence: w.LaunchFence, NamespaceUID: w.NamespaceUID, ClaimUID: w.ClaimUID, PVUID: w.PVUID,
		VolumeDigest: w.VolumeDigest, Phase: row.Phase, Name: row.PodName, PlanDigest: row.PlanDigest, PodUID: row.PodUID}
}
func (l *locked) phaseFor(id PhaseIdentity, allowBind bool) (*model.WorkspacePhase, map[string]*model.WorkspacePhase, error) {
	if _, e := l.bound(); e != nil {
		return nil, nil, e
	}
	all, e := l.phases()
	if e != nil {
		return nil, nil, e
	}
	p := all[id.Phase]
	if p == nil || p.CreateRequestedAt == nil || !exactID(id.PodUID) {
		return nil, nil, ErrUncertain
	}
	want := l.identity(p)
	if allowBind && want.PodUID == "" {
		want.PodUID = id.PodUID
	}
	if want != id {
		return nil, nil, ErrUncertain
	}
	return p, all, nil
}
func (j *Journal) ObservePod(ctx context.Context, r Ref, id PhaseIdentity) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		p, _, e := l.phaseFor(id, true)
		if e != nil {
			return e
		}
		if p.TerminalObservedAt != nil || p.NeverActivatedAt != nil || l.row.ReclaimRequestedAt != nil {
			return ErrUncertain
		}
		if p.PodUID != "" {
			if p.BoundAt == nil {
				return ErrUncertain
			}
			return nil
		}
		return l.phaseUpdate(p, map[string]any{"pod_uid": id.PodUID, "bound_at": l.now})
	})
}
func (j *Journal) RequestActivate(ctx context.Context, r Ref, id PhaseIdentity) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		p, all, e := l.phaseFor(id, false)
		if e != nil {
			return e
		}
		if e = l.readyFor(id.Phase, all); e != nil {
			return e
		}
		if p.BoundAt == nil || p.ActivationRequestedAt != nil || p.TerminalObservedAt != nil ||
			(transferPhase(p.Phase) && p.CredentialIssuedAt == nil) ||
			(p.CredentialExpiresAt != nil && !l.now.Before(*p.CredentialExpiresAt)) ||
			time.Duration(p.RunSeconds)*time.Second > l.lease.Deadline.Sub(l.now)+time.Second {
			return ErrUncertain
		}
		return l.phaseUpdate(p, map[string]any{"activation_requested_at": l.now})
	})
}
func (j *Journal) ConfirmActivation(ctx context.Context, r Ref, id PhaseIdentity) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		p, all, e := l.phaseFor(id, false)
		if e != nil {
			return e
		}
		if e = l.authorize(); e != nil {
			return e
		}
		if p.BoundAt == nil || p.ActivationRequestedAt == nil || p.TerminalObservedAt != nil || (transferPhase(p.Phase) && p.CredentialIssuedAt == nil) || (p.CredentialExpiresAt != nil && !l.now.Before(*p.CredentialExpiresAt)) {
			return ErrUncertain
		}
		if p.ActivatedAt != nil {
			return nil
		}
		if e = l.readyFor(id.Phase, all); e != nil {
			return e
		}
		if e = l.phaseUpdate(p, map[string]any{"activated_at": l.now}); e != nil {
			return e
		}
		if id.Phase == Agent {
			return l.leaseUpdate(map[string]any{"phase": Executing, "work_started_at": l.now})
		}
		return nil
	})
}

// TransferEvidence is accepted only from the trusted, authenticated transport
// boundary, after revalidating the exact phase Pod UID/lease and the source
// authorization or collector capability. It deliberately contains no bytes.
// Sender and receiver must report the SAME canonical proof and transfer ID.
type TransferEvidence struct {
	Identity     PhaseIdentity
	TransferID   uuid.UUID
	GitTree      string
	WireSHA256   string
	Files        int
	ContentBytes int64
	OutputSHA256 string `json:",omitempty"`
	OutputBytes  int    `json:",omitempty"`
}

const (
	SenderProof    = "stage-sender"
	ReceiverProof  = "stage-receiver"
	CollectorProof = "collector"
)

// Digest returns the canonical transfer receipt digest. It does not grant
// authority; the authenticated journal must still verify the phase and proof.
func (e TransferEvidence) Digest(sizeMiB int64) (string, error) { return e.digest(sizeMiB) }

func (e TransferEvidence) digest(sizeMiB int64) (string, error) {
	if e.TransferID == uuid.Nil || !hashValid(e.GitTree, 20) || !hashValid(e.WireSHA256, 32) ||
		e.Files < 0 || e.Files > 16384 || e.ContentBytes < 0 || e.ContentBytes > 256<<20 ||
		e.ContentBytes > sizeMiB<<20 || (e.Files == 0 && e.ContentBytes != 0) {
		return "", ErrUncertain
	}
	if e.Identity.Phase == Collector {
		if !hashValid(e.OutputSHA256, 32) || e.OutputBytes < 0 || e.OutputBytes > 1<<20 {
			return "", ErrUncertain
		}
	} else if e.OutputSHA256 != "" || e.OutputBytes != 0 {
		return "", ErrUncertain
	}
	return digest(e)
}

// TransferVerifier must recheck the authenticated transport receipt and
// current upstream/source authorization in the SAME trusted transaction.
// The eventual stage sender, receiver and collector use distinct capability
// bindings; this interface is not an authentication implementation.
type TransferVerifier func(tx *gorm.DB, scope model.Scope, sessionID uuid.UUID, kind string, evidence TransferEvidence) error

func (j *Journal) RecordTransfer(ctx context.Context, r Ref, kind string, evidence TransferEvidence, verify TransferVerifier) error {
	if verify == nil {
		return ErrUncertain
	}
	return j.transaction(ctx, r, true, func(l *locked) error {
		p, _, e := l.phaseFor(evidence.Identity, false)
		if e != nil {
			return e
		}
		// Sender proof is produced by the trusted control plane. Receiver
		// and collector evidence can ONLY enter with the authenticated,
		// committed per-phase certificate and independently validated receipt.
		if p.CredentialIssuedAt == nil || kind != SenderProof {
			return ErrStale
		}
		return l.recordTransfer(p, kind, evidence, verify)
	})
}
func (l *locked) recordTransfer(p *model.WorkspacePhase, kind string, evidence TransferEvidence, verify TransferVerifier) error {
	if verify == nil {
		return ErrUncertain
	}
	if e := l.authorize(); e != nil {
		return e
	}
	if p.ActivatedAt == nil || p.TerminalObservedAt != nil || p.AbsentAt != nil {
		return ErrUncertain
	}
	d, e := evidence.digest(l.plan.SizeMiB)
	if e != nil {
		return e
	}
	w := l.row
	var field, prior, other string
	switch kind {
	case SenderProof:
		if p.Phase != Stage || l.lease.Phase != Starting {
			return ErrUncertain
		}
		field, prior, other = "stage_sender_digest", w.StageSenderDigest, w.StageReceiverDigest
	case ReceiverProof:
		if p.Phase != Stage || l.lease.Phase != Starting {
			return ErrUncertain
		}
		field, prior, other = "stage_receiver_digest", w.StageReceiverDigest, w.StageSenderDigest
	case CollectorProof:
		if p.Phase != Collector || l.lease.Phase != Cleaning || (l.lease.Result != model.Succeeded && l.lease.Result != model.Suspended) {
			return ErrUncertain
		}
		field, prior = "collector_digest", w.CollectorDigest
	default:
		return ErrUncertain
	}
	if (prior != "" && prior != d) || (other != "" && other != d) {
		return ErrUncertain
	}
	if e = verify(l.tx, l.scope, w.SessionID, kind, evidence); e != nil {
		return ErrUncertain
	}
	if prior == d {
		return nil
	}
	return l.update(map[string]any{field: d})
}

// TerminalEvidence follows positive provider status for ALL expected
// containers (including any native sidecar). ProviderDigest pins that complete
// independently validated status receipt; never infer or construct this from
// workload logs, an expired lease, force deletion or a missing Pod. The
// journal independently checks monotonicity and exact identity.
type TerminalEvidence struct {
	Identity       PhaseIdentity
	ProviderDigest string
	ContainerID    string
	NodeName       string
	StartedAt      time.Time
	FinishedAt     time.Time
	Phase          string
	Reason         string
	ExitCode       int32
}

func (e TerminalEvidence) digest(now time.Time) (string, error) {
	if !hashValid(e.ProviderDigest, 32) || e.ContainerID == "" || len(e.ContainerID) > 512 ||
		e.NodeName == "" || len(e.NodeName) > 253 || e.StartedAt.IsZero() || e.FinishedAt.IsZero() ||
		e.FinishedAt.Before(e.StartedAt) || e.FinishedAt.After(now.Add(5*time.Second)) ||
		(e.Phase != "Succeeded" && e.Phase != "Failed") || e.Reason == "NodeLost" || e.Reason == "Unknown" ||
		e.Reason == "ContainerStatusUnknown" || len(e.Reason) > 128 || (e.Phase == "Succeeded" && e.ExitCode != 0) {
		return "", ErrUncertain
	}
	e.StartedAt = e.StartedAt.UTC().Truncate(time.Microsecond)
	e.FinishedAt = e.FinishedAt.UTC().Truncate(time.Microsecond)
	return digest(e)
}
func (l *locked) abort(result string) error {
	if result != model.Failed && result != model.Cancelled {
		return ErrUncertain
	}
	reason := model.UsageInfrastructureFailure
	if l.session.Status == model.CancelRequested {
		result = model.Cancelled
		reason = model.UsageCancelled
	} else if e := l.scope.CheckMembership(l.tx, false); errors.Is(e, model.ErrTeamAccessDenied) {
		result = model.Cancelled
		reason = model.UsageAccessRevoked
	} else if e != nil {
		return e
	} else if !l.now.Before(l.lease.Deadline) {
		result = model.Failed
		reason = model.UsageDeadline
	} else if result == model.Cancelled {
		reason = model.UsageCancelled
	} else if !l.original() && l.row.AbortedAt != nil && l.lease.Result == model.Failed && l.lease.EndReason == model.UsageWorkerLost {
		// Recovery already classified the abandoned attempt. Subsequent
		// positive stop evidence or retries of Abort establish cleanup;
		// they do not turn worker loss into an unrelated infrastructure
		// failure. Current cancellation, revocation and deadline retain
		// their precedence above.
		reason = model.UsageWorkerLost
	}
	if l.row.AbortedAt == nil {
		if e := l.update(map[string]any{"aborted_at": l.now}); e != nil {
			return e
		}
	}
	// A cancelled execution must never be reported as succeeded after a
	// later provider observation. Keep a previous cancellation definitive.
	if l.lease.Result == model.Cancelled {
		result = model.Cancelled
		if l.lease.EndReason != "" {
			reason = l.lease.EndReason
		}
	}
	return l.leaseUpdate(map[string]any{"phase": Cleaning, "result": result, "end_reason": reason})
}
func (j *Journal) Abort(ctx context.Context, r Ref, result string) error {
	return j.transaction(ctx, r, true, func(l *locked) error { return l.abort(result) })
}
func (j *Journal) ObserveTerminal(ctx context.Context, r Ref, evidence TerminalEvidence) (string, error) {
	var out string
	err := j.transaction(ctx, r, true, func(l *locked) error {
		p, all, e := l.phaseFor(evidence.Identity, false)
		if e != nil {
			return e
		}
		d, e := evidence.digest(l.now)
		if e != nil {
			return e
		}
		if p.TerminalObservedAt != nil {
			if p.TerminalDigest == d && p.TerminalFinishedAt != nil {
				out = d
				return nil
			}
			return ErrUncertain
		}
		if p.BoundAt == nil || p.ActivationRequestedAt == nil || p.NeverActivatedAt != nil || l.row.ReclaimRequestedAt != nil {
			return ErrUncertain
		}
		// If activation had an indeterminate response, positive terminal
		// evidence is still useful for cleanup, not authority to advance.
		success := evidence.Phase == "Succeeded" && evidence.ExitCode == 0
		w := l.row
		advance := success && p.ActivatedAt != nil && l.authorize() == nil
		suspended := false
		switch p.Phase {
		case Stage:
			advance = advance && l.lease.Phase == Starting && hashValid(w.StageSenderDigest, 32) && w.StageSenderDigest == w.StageReceiverDigest
		case Agent:
			advance = advance && l.lease.Phase == Executing
			if w.AgentRunMode == env.WorkspaceInteractiveV1 {
				finished := l.interactiveFinishProven(evidence.FinishedAt)
				suspended = !finished && l.suspendStopProven(evidence.FinishedAt) && completed(all[Stage]) && all[Collector] == nil && w.ArtifactID == nil && w.ArtifactDigest == ""
				advance = advance && (finished || suspended)
			}
		case Collector:
			advance = advance && l.lease.Phase == Cleaning && hashValid(w.CollectorDigest, 32)
			if l.lease.Result == model.Suspended {
				advance = advance && l.suspendCollectionProven(all, evidence.FinishedAt, true)
			} else {
				advance = advance && l.lease.Result == model.Succeeded
			}
		default:
			return ErrUncertain
		}
		if e = l.phaseUpdate(p, map[string]any{"terminal_observed_at": l.now, "terminal_digest": d, "terminal_finished_at": evidence.FinishedAt.UTC().Truncate(time.Microsecond), "terminal_success": success}); e != nil {
			return e
		}
		if e = l.mirrorAgentTerminal(p, evidence); e != nil {
			return e
		}
		out = d
		if !advance {
			return l.abort(model.Failed)
		}
		if p.Phase == Agent {
			if suspended {
				return l.leaseUpdate(map[string]any{"phase": Cleaning, "result": model.Suspended, "end_reason": model.UsageSuspended})
			}
			return l.leaseUpdate(map[string]any{"phase": Cleaning, "result": model.Succeeded, "end_reason": model.UsageCompleted})
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return out, nil
}

// ObserveNeverActivated records a positive, exact-UID gated-never-scheduled
// observation from the trusted provider (see kubernetes.GatedNeverScheduled).
// This path is only for an aborted execution with NO durable activation
// intent. A delayed or ambiguous activation call makes it ineligible even
// if a later GET still shows the gate. Persist this before requesting
// graceful deletion or removing a finalizer; never remove the scheduling
// gate on this path. Then confirm exact-object absence.
func (j *Journal) ObserveNeverActivated(ctx context.Context, r Ref, id PhaseIdentity, providerDigest string) (string, error) {
	if !hashValid(providerDigest, 32) {
		return "", ErrUncertain
	}
	d, e := digest(struct {
		Identity       PhaseIdentity
		ProviderDigest string
	}{id, providerDigest})
	if e != nil {
		return "", e
	}
	e = j.transaction(ctx, r, true, func(l *locked) error {
		p, _, e := l.phaseFor(id, false)
		if e != nil {
			return e
		}
		if l.row.AbortedAt == nil || l.lease.Phase != Cleaning || p.BoundAt == nil || p.ActivationRequestedAt != nil || p.ActivatedAt != nil ||
			p.TerminalObservedAt != nil || l.row.ReclaimRequestedAt != nil {
			return ErrUncertain
		}
		if p.NeverActivatedAt != nil {
			if p.NeverActivatedDigest == d {
				return nil
			}
			return ErrUncertain
		}
		return l.phaseUpdate(p, map[string]any{"never_activated_at": l.now, "never_activated_digest": d})
	})
	if e != nil {
		return "", e
	}
	return d, nil
}

// ObserveAbsent is a trusted observation only AFTER exact provider terminal
// or gated-never-activated evidence was committed and the same UID was
// gracefully released. A replacement UID or bare NotFound is not evidence.
func (j *Journal) ObserveAbsent(ctx context.Context, r Ref, id PhaseIdentity, evidenceDigest string) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		p, _, e := l.phaseFor(id, false)
		if e != nil {
			return e
		}
		if !hashValid(evidenceDigest, 32) || (p.SecretCreateRequestedAt != nil && p.SecretRemovedAt == nil) {
			return ErrUncertain
		}
		switch {
		case p.TerminalObservedAt != nil && p.TerminalFinishedAt != nil:
			if p.TerminalDigest != evidenceDigest || p.NeverActivatedAt != nil {
				return ErrUncertain
			}
		case p.NeverActivatedAt != nil && p.ActivationRequestedAt == nil:
			if p.NeverActivatedDigest != evidenceDigest {
				return ErrUncertain
			}
		default:
			return ErrUncertain
		}
		if p.AbsentAt != nil {
			return nil
		}
		if l.row.ReclaimRequestedAt != nil {
			return ErrUncertain
		}
		return l.phaseUpdate(p, map[string]any{"absent_at": l.now})
	})
}

// ResultEvidence is a reference to the already persisted encrypted artifact
// for this collector proof. The production integration MUST verify the
// actual private artifact record in the same trusted transaction; this
// journal does not yet connect to that store or expose a result publicly.
type ResultEvidence struct {
	Collector       PhaseIdentity
	CollectorDigest string
	ArtifactID      uuid.UUID
	ArtifactDigest  string
}

// ResultVerifier must check the actual persisted artifact in the caller's
// transaction and scope. No production verifier is connected on this draft.
type ResultVerifier func(tx *gorm.DB, scope model.Scope, sessionID uuid.UUID, evidence ResultEvidence) error

func (j *Journal) ObserveResult(ctx context.Context, r Ref, evidence ResultEvidence, verify ResultVerifier) error {
	if verify == nil {
		return ErrUncertain
	}
	return j.transaction(ctx, r, true, func(l *locked) error {
		p, all, e := l.phaseFor(evidence.Collector, false)
		if e != nil {
			return e
		}
		if e = l.authorize(); e != nil {
			return e
		}
		w := l.row
		if p.Phase != Collector || l.lease.Phase != Cleaning || l.lease.Result != model.Succeeded || !completed(p) || !completed(all[Agent]) ||
			!hashValid(w.CollectorDigest, 32) || w.CollectorDigest != evidence.CollectorDigest ||
			evidence.ArtifactID == uuid.Nil || !hashValid(evidence.ArtifactDigest, 32) {
			return ErrUncertain
		}
		if e = verify(l.tx, l.scope, w.SessionID, evidence); e != nil {
			return ErrUncertain
		}
		if w.ArtifactID != nil {
			if *w.ArtifactID == evidence.ArtifactID && w.ArtifactDigest == evidence.ArtifactDigest {
				return nil
			}
			return ErrUncertain
		}
		return l.update(map[string]any{"artifact_id": evidence.ArtifactID, "artifact_digest": evidence.ArtifactDigest})
	})
}

func stopped(all map[string]*model.WorkspacePhase) bool {
	for _, p := range all {
		if p.CreateRequestedAt == nil {
			// A durable planned-but-never-created record is safe, but no
			// provider evidence may exist without a create intent.
			if p.PodUID != "" || p.BoundAt != nil || p.ActivationRequestedAt != nil || p.ActivatedAt != nil || p.TerminalObservedAt != nil || p.TerminalDigest != "" || p.AbsentAt != nil {
				return false
			}
			continue
		}
		// Lost create, force deletion and unknown node remain uncertain.
		// A still-gated Pod counts only with durable positive no-launch
		// evidence, no activation intent, and confirmed graceful absence.
		if p.PodUID == "" || p.BoundAt == nil || p.AbsentAt == nil {
			return false
		}
		if p.NeverActivatedAt != nil && p.ActivationRequestedAt == nil && hashValid(p.NeverActivatedDigest, 32) {
			continue
		}
		if p.TerminalObservedAt == nil || p.TerminalFinishedAt == nil || !hashValid(p.TerminalDigest, 32) {
			return false
		}
	}
	return true
}
func (l *locked) completedAll(all map[string]*model.WorkspacePhase) bool {
	w := l.row
	return completed(all[Stage]) && completed(all[Agent]) && completed(all[Collector]) &&
		hashValid(w.StageSenderDigest, 32) && w.StageSenderDigest == w.StageReceiverDigest && hashValid(w.CollectorDigest, 32) &&
		w.ArtifactID != nil && *w.ArtifactID != uuid.Nil && hashValid(w.ArtifactDigest, 32)
}
func (l *locked) readyForReclaim(all map[string]*model.WorkspacePhase) error {
	if l.lease.Phase != Cleaning || !validResult(l.lease.Result) || !stopped(all) {
		return ErrUncertain
	}
	if l.row.AbortedAt == nil {
		if l.lease.Result == model.Suspended {
			// A live receipt is required before reclaim intent. After
			// intent, its exact historical proof permits completing
			// physical reclamation even if retention lapses; settlement
			// still reauthenticates and must not report expired success.
			if !l.completedSuspended(all, l.row.ReclaimRequestedAt == nil) || !l.suspendedVerified(all) {
				return ErrUncertain
			}
		} else if l.lease.Result != model.Succeeded || !l.completedAll(all) {
			return ErrUncertain
		}
	} else if l.lease.Result == model.Succeeded || l.lease.Result == model.Suspended {
		return ErrUncertain
	}
	return nil
}

// RequestReclaim is one-shot. The future provider controller must use exact
// UID/resourceVersion preconditions and positively confirm both the claim
// and provider volume are reclaimed. A missing object before this intent or
// a missing/unknown writer can never release scheduler capacity.
// CanReclaim verifies the same stopped evidence before the read-only
// provider witness is collected. It does not grant permission to mutate.
func (j *Journal) CanReclaim(ctx context.Context, r Ref, b kube.BoundWorkspace) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		actual, e := l.bound()
		if e != nil || actual != b || l.row.ReclaimRequestedAt != nil {
			return ErrUncertain
		}
		all, e := l.phases()
		if e != nil {
			return e
		}
		return l.readyForReclaim(all)
	})
}

func (j *Journal) RequestReclaim(ctx context.Context, r Ref, proof kube.ReclaimProof) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		b, e := l.bound()
		if e != nil || !proof.Matches(l.plan, b) {
			return ErrUncertain
		}
		all, e := l.phases()
		if e != nil {
			return e
		}
		if e = l.readyForReclaim(all); e != nil {
			return e
		}
		if l.row.ReclaimRequestedAt != nil || l.row.ReclaimedAt != nil {
			return ErrUncertain
		}
		return l.update(map[string]any{"reclaim_requested_at": l.now, "reclaim_proof_digest": proof.Digest})
	})
}

// CheckReclaim is called before and after each exact provider operation. The
// caller also has to hold the current execution's advisory guard.
func (j *Journal) CheckReclaim(ctx context.Context, r Ref, proof kube.ReclaimProof) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		b, e := l.bound()
		if e != nil || !proof.Matches(l.plan, b) || l.row.ReclaimRequestedAt == nil || l.row.ReclaimProofDigest != proof.Digest {
			return ErrUncertain
		}
		all, e := l.phases()
		if e != nil {
			return e
		}
		return l.readyForReclaim(all)
	})
}

// ObserveReclaimed is a trusted coordinator receipt, only after the actual
// provider has observed both exact identities absent.
func (j *Journal) ObserveReclaimed(ctx context.Context, r Ref, proof kube.ReclaimProof) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		b, e := l.bound()
		if e != nil || !proof.Matches(l.plan, b) || l.row.ReclaimRequestedAt == nil || l.row.ReclaimProofDigest != proof.Digest {
			return ErrUncertain
		}
		all, e := l.phases()
		if e != nil {
			return e
		}
		if e = l.readyForReclaim(all); e != nil {
			return e
		}
		if l.row.ReclaimedAt != nil {
			return nil
		}
		return l.update(map[string]any{"reclaimed_at": l.now})
	})
}

func (l *locked) finalizationEvidence(all map[string]*model.WorkspacePhase) error {
	if e := l.capabilitiesRevoked(); e != nil {
		return e
	}
	if e := l.readyForReclaim(all); e != nil {
		return e
	}
	w := l.row
	if w.FinalizedAt != nil {
		return ErrUncertain
	}
	if w.ClaimCreateRequestedAt == nil {
		if w.AbortedAt == nil || len(all) != 0 || w.ClaimUID != "" || w.ClaimObservedAt != nil || w.PVUID != "" || w.BoundAt != nil ||
			w.ReclaimRequestedAt != nil || w.ReclaimedAt != nil {
			return ErrUncertain
		}
		return nil
	}
	if _, e := l.bound(); e != nil || w.ReclaimRequestedAt == nil || w.ReclaimedAt == nil {
		return ErrUncertain
	}
	return nil
}

// FinalizationReady is an advisory read of durable evidence. Finish repeats
// these checks and records usage/release in the same transaction.
func (j *Journal) FinalizationReady(ctx context.Context, r Ref) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		all, e := l.phases()
		if e != nil {
			return e
		}
		return l.finalizationEvidence(all)
	})
}

// Finish releases capacity exactly once, in the same transaction as the
// session/execution status, usage, event and workspace finalization record.
// A successful status requires the matching artifact receipt, all three
// terminal-and-absent phases and exact storage reclamation. Revocation or
// cancellation during cleanup overrides success. This is still only a
// private primitive; the future real adapter is not assignable/claimable.
func (j *Journal) Finish(ctx context.Context, r Ref, verify ...ResultVerifier) error {
	return j.finish(ctx, r, verify, nil, false)
}
func (j *Journal) FinishSuspension(ctx context.Context, r Ref, verify SuspensionVerifier) error {
	if verify == nil {
		return ErrUncertain
	}
	return j.finish(ctx, r, nil, verify, true)
}
func (j *Journal) finish(ctx context.Context, r Ref, verify []ResultVerifier, suspendVerify SuspensionVerifier, suspension bool) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		all, e := l.phases()
		if e != nil {
			return e
		}
		if e = l.finalizationEvidence(all); e != nil {
			return e
		}
		result, reason := l.lease.Result, l.lease.EndReason
		// Separate trusted controller routes cannot be substituted
		// for one another, even on a failed or cancelled cleanup.
		if suspension != (result == model.Suspended) {
			return ErrUncertain
		}

		if l.session.Status == model.CancelRequested {
			result, reason = model.Cancelled, model.UsageCancelled
		} else if e = l.scope.CheckMembership(l.tx, false); errors.Is(e, model.ErrTeamAccessDenied) {
			result, reason = model.Cancelled, model.UsageAccessRevoked
		} else if e != nil {
			return e
		} else if !l.now.Before(l.lease.Deadline) && result != model.Cancelled {
			result, reason = model.Failed, model.UsageDeadline
		} else if result == model.Succeeded || result == model.Suspended {
			// A later policy change must not look like a successful export
			// under a no-longer-approved submission.
			frozen, e := model.CheckSessionEnvironment(l.tx, l.session.ID, l.scope)
			if e != nil || l.revision != l.row.AccessRevision || frozen.ManifestDigest != l.row.EnvironmentDigest || frozen.ResolutionDigest != l.row.ResolutionDigest {
				result, reason = model.Cancelled, model.UsageAccessRevoked
			}
		}
		if !validResult(result) {
			return ErrUncertain
		}
		// An expired, purged or corrupted candidate must not turn into
		// a successful execution merely because an earlier observation
		// attached a digest. Check persisted ciphertext again under this lock.
		if result == model.Succeeded {
			if len(verify) != 1 || verify[0] == nil || l.row.ArtifactID == nil {
				return ErrUncertain
			}
			ev := ResultEvidence{Collector: l.identity(all[Collector]), CollectorDigest: l.row.CollectorDigest, ArtifactID: *l.row.ArtifactID, ArtifactDigest: l.row.ArtifactDigest}
			if e = verify[0](l.tx, l.scope, l.session.ID, ev); e != nil {
				return ErrUncertain
			}
		}
		if result == model.Suspended {
			var receipt model.InteractiveWorkspaceCheckpointProof
			// A last reauthorization/AEAD verification can fail without
			// releasing prematurely. Expired checkpoints can never be
			// reported as suspended; after actual reclaim they settle
			// as failed rather than occupying quota indefinitely.
			if e = l.tx.Take(&receipt, "execution_id = ?", l.execution.ID).Error; e != nil {
				return ErrUncertain
			}
			if l.now.UnixMilli() >= receipt.ExpiresMillis {
				result, reason = model.Failed, model.UsageInfrastructureFailure
			} else if suspendVerify == nil {
				return ErrUncertain
			} else if e = suspendVerify(l.tx, l.scope, l.session.ID, receipt); e != nil {
				if errors.Is(e, ErrSuspensionAccessRevoked) {
					result, reason = model.Cancelled, model.UsageAccessRevoked
				} else if errors.Is(e, ErrSuspensionCandidateInvalid) {
					result, reason = model.Failed, model.UsageInfrastructureFailure
				} else {
					return ErrUncertain
				}
			}
		}
		if reason == "" {
			switch result {
			case model.Succeeded:
				reason = model.UsageCompleted
			case model.Cancelled:
				reason = model.UsageCancelled
			default:
				reason = model.UsageInfrastructureFailure
			}
		}
		workspaceUpdates := map[string]any{"finalized_at": l.now}
		if result != model.Succeeded && result != model.Suspended && l.row.AbortedAt == nil {
			workspaceUpdates["aborted_at"] = l.now
		}
		// A prefinal candidate is private and must not survive unsuccessful
		// finalization. Scope the deletion to the exact execution/owner/team.
		if result != model.Succeeded && result != model.Suspended {
			if e = l.tx.Where("execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ?", l.execution.ID, l.session.ID, l.scope.Owner, l.scope.Team).Delete(&model.ExecutionArtifact{}).Error; e != nil {
				return e
			}
		}
		if e = l.update(workspaceUpdates); e != nil {
			return e
		}
		if e = l.leaseUpdate(map[string]any{"phase": "terminal", "result": result, "end_reason": reason}); e != nil {
			return e
		}
		res := l.tx.Model(&model.Session{}).Where("id = ? AND status = ?", l.session.ID, l.session.Status).Updates(map[string]any{"status": result, "queue_reason": ""})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return ErrStale
		}
		res = l.tx.Model(&model.Execution{}).Where("id = ? AND session_id = ? AND status = ?", l.execution.ID, l.session.ID, model.Running).Updates(map[string]any{"status": result, "finished_at": l.now})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected != 1 {
			return ErrStale
		}
		if e = model.RecordExecutionUsage(l.tx, l.session, l.execution, model.UsageEnd{Reserved: true, WorkStartedAt: l.lease.WorkStartedAt, At: l.now, Outcome: result, Reason: reason, PreclaimCheckMicros: l.lease.PreclaimCheckMicros}); e != nil {
			return e
		}
		return model.Event(l.tx, l.session.ID, l.execution.ID, "status", "Workspace execution "+result+"; cleanup confirmed or never requested")
	})
}

// Inspect is read-only recovery state for the trusted coordinator. It does
// not authorize external calls or expose these records to browser users.
func (j *Journal) Inspect(ctx context.Context, r Ref) (model.ExecutionWorkspace, []model.WorkspacePhase, error) {
	var w model.ExecutionWorkspace
	var rows []model.WorkspacePhase
	e := j.transaction(ctx, r, true, func(l *locked) error {
		all, e := l.phases()
		if e != nil {
			return e
		}
		w = *l.row
		for _, phase := range []string{Stage, Agent, Collector} {
			if p := all[phase]; p != nil {
				rows = append(rows, *p)
			}
		}
		return nil
	})
	if e != nil {
		return model.ExecutionWorkspace{}, nil, e
	}
	return w, rows, nil
}

// Heartbeat renews only the current fenced allocation. A normal stop or an
// invalidated authorization enters cleanup atomically with the renewal. A
// successful attempt already in cleanup may continue only toward reclaim;
// Finish independently rechecks authorization.
func (j *Journal) Heartbeat(ctx context.Context, r Ref, ttl time.Duration) (bool, error) {
	if ttl < time.Second {
		return false, ErrStale
	}
	var cleaning bool
	err := j.transaction(ctx, r, true, func(l *locked) error {
		all, e := l.phases()
		if e != nil {
			return e
		}
		cleaning = l.lease.Phase == Cleaning
		// Cleaning includes the still-authorized collector after agent
		// success. It is not necessarily cleanup-only. Revoke/cancel or
		// deadline while it is active must transition to abort, preventing
		// new transfer and allowing guarded cancellation. After collector
		// absence or reclaim intent, finalization rechecks authorization.
		collectorPending := cleaning && (l.lease.Result == model.Succeeded || l.lease.Result == model.Suspended) && l.row.AbortedAt == nil && l.row.ReclaimRequestedAt == nil &&
			(all[Collector] == nil || all[Collector].AbsentAt == nil)
		// A suspended allocation still has a useful candidate only
		// while current and authentic. Before reclaim, revoke/deadline
		// or an expired/malformed completed receipt must enter abort
		// cleanup. Once reclaim has begun, allow the historical
		// proof to complete physical cleanup; finalization rechecks.
		suspendBeforeReclaim := cleaning && l.lease.Result == model.Suspended && l.row.AbortedAt == nil && l.row.ReclaimRequestedAt == nil
		suspendBad := suspendBeforeReclaim && completed(all[Collector]) && !l.completedSuspended(all, true)
		if cleaning && l.lease.Result == model.Suspended && l.row.AbortedAt == nil && l.row.ReclaimRequestedAt != nil && stopped(all) && (!l.completedSuspended(all, false) || !l.suspendedVerified(all)) {
			suspendBad = true
		}

		if ((!cleaning || collectorPending || suspendBeforeReclaim) && l.authorize() != nil) || suspendBad {
			result := model.Failed
			if l.session.Status == model.CancelRequested || l.scope.CheckMembership(l.tx, false) != nil ||
				l.row.AccessRevision != l.revision {
				result = model.Cancelled
			}
			if e := l.abort(result); e != nil {
				return e
			}
			// A changed policy invalidates the frozen approval; retain its
			// actual usage reason unless cancellation or deadline wins.
			if l.row.AccessRevision != l.revision && l.session.Status != model.CancelRequested && l.now.Before(l.lease.Deadline) {
				if e := l.leaseUpdate(map[string]any{"result": model.Cancelled, "end_reason": model.UsageAccessRevoked}); e != nil {
					return e
				}
			}
			cleaning = true
		}
		return l.leaseUpdate(map[string]any{"expires_at": l.now.Add(ttl)})
	})
	return cleaning, err
}

// Recover may only be called by the new current holder after a guarded,
// transactional fence increment. It cannot authorize a fresh allocation;
// original launch evidence and all reservations remain intact.
func (j *Journal) Recover(ctx context.Context, r Ref) error {
	return j.transaction(ctx, r, true, func(l *locked) error {
		if l.original() || l.lease.Fence <= l.row.LaunchFence {
			return ErrStale
		}
		all, e := l.phases()
		if e != nil {
			return e
		}
		// Preserve a previously completed result only when no writer
		// remains, and let Finish reauthorize it after exact reclamation.
		if l.lease.Phase == Cleaning && l.row.AbortedAt == nil && l.lease.Result == model.Succeeded &&
			l.completedAll(all) && stopped(all) {
			return nil
		}
		if e = l.abort(model.Failed); e != nil {
			return e
		}
		if l.session.Status != model.CancelRequested && l.now.Before(l.lease.Deadline) &&
			l.scope.CheckMembership(l.tx, false) == nil && l.lease.Result != model.Cancelled {
			return l.leaseUpdate(map[string]any{"end_reason": model.UsageWorkerLost})
		}
		return nil
	})
}
