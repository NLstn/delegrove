package broker

import (
	"bufio"
	"context"
	"errors"
	"io"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// SourceStageRef is a trusted coordinator's pre-launch fenced claim, not a
// browser input. For the private workspace adapter it additionally carries
// the opaque, authenticated stage Pod credential; only the trusted stage
// listener can supply that. External agent execution must not have started.
type SourceStageRef struct {
	ExecutionID, SessionID, HolderID uuid.UUID
	Fence                            int64
	Binding                          string
	phaseCredential                  workspace.PhaseCredential
}
type sourceAuthorization struct {
	ref                                      SourceStageRef
	scope                                    model.Scope
	github                                   githubSelection
	repository, commit, manifest, resolution string
	scratchMiB                               int64
	revision                                 uint64
	deadline                                 time.Time
	resume                                   sourceResumeLink
}

// A staged directory and its proof live only in trusted service memory. It
// contains no credential and must be released by the coordinator. A crash
// requires new authorization/staging; this is not yet a durable launch
// receipt or an authenticated workload endpoint.
type StagedGitHubSource struct {
	auth                    sourceAuthorization
	source                  *artifact.GitHubSource
	proof                   artifact.TransferProof
	baseProof               artifact.TransferProof
	limits                  artifact.Limits
	stageID                 uuid.UUID
	handedOff               atomic.Bool
	restored                *artifact.RestoredWorkspaceFrame
	restoreQualification    *resumeSourceQualification
	restoreKeys             *resumeStageKeys
	restoreTokenFingerprint [32]byte
}

func (s *StagedGitHubSource) Close() error {
	if s == nil {
		return nil
	}
	if s.restored != nil {
		s.restored.Close()
	}
	if s.source == nil {
		return nil
	}
	return s.source.Close()
}

// ArtifactSource is for the trusted result service, never a public response.
// Its base and authorization are immutable even after the staging directory
// is cleaned up. The stopped result is captured independently.
func (s *StagedGitHubSource) ArtifactSource() *artifact.GitHubSource {
	if s == nil || !s.handedOff.Load() {
		return nil
	}
	return s.source
}
func (s *StagedGitHubSource) Proof() artifact.TransferProof {
	if s == nil {
		return artifact.TransferProof{}
	}
	return s.proof
}

func (b *Broker) sourceLocked(tx *gorm.DB, ref SourceStageRef) (sourceAuthorization, error) {
	return b.sourceDestinationLocked(tx, ref, false)
}

// Source destination qualification alone is not resumed source authority.
// The only caller selecting the restore form must also verify the exact
// immutable predecessor intent, stopped native proof and retained ciphertext.
func (b *Broker) sourceDestinationLocked(tx *gorm.DB, ref SourceStageRef, restore bool) (sourceAuthorization, error) {
	var empty sourceAuthorization
	if ref.ExecutionID == uuid.Nil || ref.SessionID == uuid.Nil || ref.HolderID == uuid.Nil || ref.Fence < 1 || !model.ValidExecutionBinding(ref.Binding) {
		return empty, ErrDenied
	}
	// Same lock order as existing scheduler authority: policy, session, lease.
	var session model.Session
	if e := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Select("id", "owner_id", "team_id", "status", "runner_mode", "execution_adapter", "execution_binding", "repository", "repository_commit", "environment_digest", "scratch_mib").Take(&session, "id = ?", ref.SessionID).Error; e != nil {
		return empty, ErrDenied
	}
	if session.OwnerID == nil || session.TeamID == nil || session.RunnerMode != "shared" || session.Status != model.Running || session.ExecutionAdapter == model.DemoAdapter || session.ExecutionBinding != ref.Binding || session.ScratchMiB <= 0 || session.ScratchMiB > 1<<20 {
		return empty, ErrDenied
	}
	scope := model.Scope{Owner: *session.OwnerID, Team: *session.TeamID}
	if scope.Local() || !scope.Valid() || scope.CheckMembership(tx, false) != nil {
		return empty, ErrDenied
	}
	var lease model.WorkerLease
	if e := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&lease, "execution_id = ? AND session_id = ?", ref.ExecutionID, ref.SessionID).Error; e != nil {
		return empty, ErrDenied
	}
	if lease.OwnerID == nil || lease.TeamID == nil || *lease.OwnerID != scope.Owner || *lease.TeamID != scope.Team || lease.HolderID != ref.HolderID || lease.Fence != ref.Fence || lease.Adapter != session.ExecutionAdapter || lease.Binding != ref.Binding || lease.Phase != "starting" || lease.WorkStartedAt != nil || lease.Result != "" {
		return empty, ErrDenied
	}
	now, e := capacity.Now(tx)
	if e != nil {
		return empty, ErrUnavailable
	}
	if !now.Before(lease.ExpiresAt) || !now.Before(lease.Deadline) {
		return empty, ErrDenied
	}
	var execution model.Execution
	if e = scope.Rows(tx).Select("id", "session_id", "status", "started_at", "finished_at").Take(&execution, "id = ? AND session_id = ?", ref.ExecutionID, ref.SessionID).Error; e != nil || execution.Status != model.Running || execution.StartedAt == nil || execution.FinishedAt != nil {
		return empty, ErrDenied
	}
	// Planning metadata may already exist, but no external workload create or
	// activation may have been requested. Source is staged before launch.
	var planned model.ExternalWorkload
	if e = tx.Take(&planned, "execution_id = ?", ref.ExecutionID).Error; e == nil {
		if planned.SessionID != ref.SessionID || planned.Binding != ref.Binding || planned.LaunchFence != ref.Fence || planned.CreateRequestedAt != nil || planned.PodUID != "" || planned.BoundAt != nil || planned.ActivationRequestedAt != nil || planned.ActivatedAt != nil || planned.TerminalObservedAt != nil || planned.CleanupConfirmedAt != nil {
			return empty, ErrDenied
		}
	} else if !errors.Is(e, gorm.ErrRecordNotFound) {
		return empty, ErrUnavailable
	}
	// Only the opaque, positively admitted stage certificate opens this
	// reserved adapter. Never extend the public shared assignment predicate.
	contentMiB := session.ScratchMiB
	if session.ExecutionAdapter == model.WorkspaceAdapter {
		// Until an independently qualified resume-stage resolver is wired,
		// no successor may fall back to ordinary Git source staging even
		// if a worker were accidentally admitted. Preserve the old tree.
		var predecessors int64
		if tx.Model(&model.Execution{}).Where("session_id = ? AND id <> ?", ref.SessionID, ref.ExecutionID).Count(&predecessors).Error != nil || (!restore && predecessors != 0) || (restore && predecessors != 1) {
			return empty, ErrDenied
		}
		grant, e := workspace.New(tx).AuthorizePhase(tx.Statement.Context, ref.phaseCredential, workspace.SenderProof)
		if e != nil || grant.Ref != (workspace.Ref{ExecutionID: ref.ExecutionID, SessionID: ref.SessionID, HolderID: ref.HolderID, Fence: ref.Fence, Binding: ref.Binding}) || grant.Identity.Phase != workspace.Stage {
			return empty, ErrDenied
		}
		contentMiB = grant.ContentMiB
	} else if restore || !model.ValidSharedAssignment(session.ExecutionAdapter, session.ExecutionBinding) || ref.phaseCredential != (workspace.PhaseCredential{}) {
		return empty, ErrDenied
	}
	// Current policy and immutable environment/session repository commitment.
	resolved, e := model.CheckSessionEnvironment(tx, ref.SessionID, scope)
	if e != nil || resolved.ManifestDigest != session.EnvironmentDigest {
		return empty, ErrDenied
	}
	epoch, e := scope.AccessEpoch(tx)
	if e != nil {
		return empty, ErrUnavailable
	}
	selected, e := b.githubSelect(tx, scope, func(repo artifact.GitHubBinding) bool { return repo.MatchesRepositoryURL(session.Repository) })
	if e != nil {
		return empty, e
	}
	return sourceAuthorization{ref: ref, scope: scope, github: selected, repository: session.Repository, commit: session.RepositoryCommit, manifest: resolved.ManifestDigest, resolution: resolved.ResolutionDigest, scratchMiB: contentMiB, revision: epoch, deadline: lease.Deadline.UTC()}, nil
}
func (b *Broker) sourceCheck(ctx context.Context, ref SourceStageRef) (sourceAuthorization, error) {
	var auth sourceAuthorization
	e := b.trustedTx(ctx, func(tx *gorm.DB) error { var e error; auth, e = b.sourceLocked(tx, ref); return e })
	return auth, e
}

// StageGitHubSource uses the actual session's immutable repo URL and pinned
// commit and its unique approved GitHub user token. The lease is checked
// before vault access, around every GitHub GET and after the verified source
// exists. A changed identity, team, fence, policy, environment or connection
// aborts the stage. Caller must be a trusted controller; this is not exposed
// as an agent endpoint or a production dispatch path.
func (b *Broker) StageGitHubSource(ctx context.Context, ref SourceStageRef, parent string, limits artifact.Limits, canaries [][]byte) (*StagedGitHubSource, error) {
	auth, stage, until, e := b.reserveSource(ctx, ref, limits)
	if e != nil {
		return nil, e
	}
	completed := false
	defer func() {
		if !completed {
			b.failSource(ref.ExecutionID, stage)
		}
	}()
	work, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	guard := b.sourceStageGuard(auth, stage, sourceStaging)
	if e = guard(work); e != nil {
		return nil, e
	}
	token, e := b.GitHubCredentials().Read(work, auth.scope, auth.github.credential)
	if e != nil {
		return nil, e
	}
	if e = guard(work); e != nil {
		return nil, e
	}
	source, e := b.github.StageChecked(work, parent, auth.github.binding, auth.commit, token, limits, canaries, guard)
	if e != nil {
		return nil, mapGitHubError(e)
	}
	success := false
	defer func() {
		if !success {
			_ = source.Close()
		}
	}()
	checked := append(append([][]byte(nil), canaries...), []byte(token))
	proof, e := artifact.EncodeSnapshotTransfer(work, io.Discard, source.Base(), source.Authorization().Tree(), limits, checked)
	if e != nil {
		return nil, mapGitHubError(e)
	}
	if e = guard(work); e != nil {
		return nil, e
	}
	if e = b.markSourceReady(work, auth, stage, proof, proof); e != nil {
		return nil, e
	}
	success = true
	completed = true
	return &StagedGitHubSource{auth: auth, source: source, proof: proof, baseProof: proof, limits: limits, stageID: stage}, nil
}

type sourceGuardedWriter struct {
	ctx   context.Context
	dest  io.Writer
	guard func(context.Context) error
}

func (w sourceGuardedWriter) Write(data []byte) (int, error) {
	if e := w.guard(w.ctx); e != nil {
		return 0, e
	}
	return w.dest.Write(data)
}

// WriteStagedSource is a trusted-service handoff, not an HTTP endpoint. The
// recipient must be authenticated and fenced by the future coordinator, and
// must not mount/use the bytes until this call returns the authenticated
// matching proof. The staged directory is re-captured before streaming; the
// approved branch and exact pinned tree are independently re-authorized.
// In-flight bytes cannot be recalled after revocation, so an errored transfer
// is never an authorization, even if some bytes reached the receiver.
func (b *Broker) WriteStagedSource(ctx context.Context, ref SourceStageRef, staged *StagedGitHubSource, dest io.Writer, canaries [][]byte) (artifact.TransferProof, error) {
	var empty artifact.TransferProof
	if staged == nil || staged.source == nil || staged.auth.ref != ref || dest == nil || !staged.auth.resume.empty() || staged.restored != nil {
		return empty, ErrDenied
	}
	until, e := b.beginSourceHandoff(ctx, staged.auth, staged.stageID, staged.proof)
	if e != nil {
		// Revoked or changed local authority cannot leave usable staged
		// material. If authority is unchanged (e.g. another identical
		// handoff is in flight), do not touch the live reservation.
		current, checkErr := b.sourceCheck(ctx, ref)
		if checkErr != nil || current != staged.auth {
			b.failSource(ref.ExecutionID, staged.stageID)
			_ = staged.Close()
		}
		return empty, e
	}
	success := false
	defer func() {
		if !success {
			b.failSource(ref.ExecutionID, staged.stageID)
			_ = staged.Close()
		}
	}()
	guard := b.sourceStageGuard(staged.auth, staged.stageID, sourceTransferring)
	work, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	if e := guard(work); e != nil {
		return empty, e
	}
	token, e := b.GitHubCredentials().Read(work, staged.auth.scope, staged.auth.github.credential)
	if e != nil {
		return empty, e
	}
	if e = guard(work); e != nil {
		return empty, e
	}
	a, e := b.github.AuthorizeChecked(work, staged.auth.github.binding, staged.auth.commit, token, guard)
	if e != nil {
		return empty, mapGitHubError(e)
	}
	if a != staged.source.Authorization() {
		return empty, ErrDenied
	}
	checked := append(append([][]byte(nil), canaries...), []byte(token))
	actual, e := artifact.Capture(work, staged.source.WorkspacePath(), staged.limits, checked)
	if e != nil {
		return empty, mapGitHubError(e)
	}
	proof, e := artifact.EncodeSnapshotTransfer(work, io.Discard, actual, a.Tree(), staged.limits, checked)
	if e != nil || proof != staged.proof {
		return empty, ErrDenied
	}
	// Coalesce small frame headers, paths and source file bytes into
	// bounded writes. Recheck before each actual transport write rather
	// than acquiring the policy lock three times per tiny file.
	buffered := bufio.NewWriterSize(sourceGuardedWriter{ctx: work, dest: dest, guard: guard}, 64<<10)
	proof, e = artifact.EncodeSnapshotTransfer(work, buffered, actual, a.Tree(), staged.limits, checked)
	if e == nil {
		e = buffered.Flush()
	}
	if e != nil {
		return empty, mapGitHubError(e)
	}
	if proof != staged.proof {
		return empty, ErrDenied
	}
	if e = guard(work); e != nil {
		return empty, e
	}
	final, e := b.github.AuthorizeChecked(work, staged.auth.github.binding, staged.auth.commit, token, guard)
	if e != nil || final != a {
		return empty, ErrDenied
	}
	if e = guard(work); e != nil {
		return empty, e
	}
	if e = b.finishSourceHandoff(work, staged.auth, staged.stageID, proof); e != nil {
		return empty, e
	}
	staged.handedOff.Store(true)
	success = true
	return proof, nil
}

// DiscardStagedSource releases this trusted controller's own exact unfinished
// reservation and private directory. It cannot change a newer or handed-off
// receipt. The coordinator must also durably clean stale storage on crash.
func (b *Broker) DiscardStagedSource(ref SourceStageRef, staged *StagedGitHubSource) error {
	if staged == nil || staged.auth.ref != ref {
		return ErrDenied
	}
	b.failSource(ref.ExecutionID, staged.stageID)
	return staged.Close()
}

// SaveStagedExecutionArtifact is the trusted result-coordinator boundary for
// a verified source handoff. The source receipt must correspond to the exact
// launch fence (not a later recovery holder); the existing result service
// independently verifies terminal/cleanup evidence and current repo access.
// The caller must already have captured the immutable stopped workspace.
// Production dispatch and recovery are not wired by this method.
func (b *Broker) SaveStagedExecutionArtifact(ctx context.Context, store *artifact.ResultStore, ref SourceStageRef, staged *StagedGitHubSource, stopped artifact.Snapshot, rawLog []byte, canaries [][]byte) (artifact.ResultReceipt, error) {
	var empty artifact.ResultReceipt
	if store == nil || staged == nil || staged.auth.ref != ref || staged.ArtifactSource() == nil {
		return empty, ErrDenied
	}
	e := b.trustedTx(ctx, func(tx *gorm.DB) error {
		if staged.auth.scope.CheckMembership(tx, false) != nil {
			return ErrDenied
		}
		var receipt model.SourceStageReceipt
		if e := tx.Take(&receipt, "execution_id = ?", ref.ExecutionID).Error; e != nil {
			return ErrDenied
		}
		if !sourceReceiptMatches(receipt, staged.auth, staged.stageID) || receipt.State != sourceHandedOff || receipt.HandedOffAt == nil || receiptDeliveredProof(receipt) != staged.proof || receiptBaseProof(receipt) != staged.baseProof {
			return ErrDenied
		}
		// A later worker may finalize cleanup with a larger lease fence, but
		// the workload's original launch fence must still be the source fence.
		var workload model.ExternalWorkload
		if e := tx.Take(&workload, "execution_id = ? AND session_id = ?", ref.ExecutionID, ref.SessionID).Error; e != nil || workload.Binding != ref.Binding || workload.LaunchFence != ref.Fence || workload.TerminalObservedAt == nil || workload.CleanupConfirmedAt == nil {
			return ErrDenied
		}
		return nil
	})
	if e != nil {
		return empty, e
	}
	return store.Save(ctx, staged.auth.scope, ref.ExecutionID, staged.ArtifactSource(), stopped, rawLog, canaries)
}
