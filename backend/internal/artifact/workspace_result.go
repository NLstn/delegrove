package artifact

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
)

// WorkspaceCandidate is prepared in trusted memory from independently
// verified source and collector snapshots. No caller-supplied patch or
// artifact digest is accepted. It can only be persisted by the authenticated
// collector transaction before acknowledgement; it is not publicly readable.
type WorkspaceCandidate struct {
	payload               sealedResult
	base, result          TransferProof
	ref                   RepositoryCredentialRef
	output                WorkspaceOutputProof
	interactiveGeneration uuid.UUID
	resume                env.WorkspaceResumeBinding
}

func (s *ResultStore) PrepareWorkspaceCandidate(ctx context.Context, source *GitHubSource, stopped Snapshot, proof TransferProof, output []byte, reference RepositoryCredentialRef, token string) (*WorkspaceCandidate, error) {
	return s.prepareWorkspaceCandidate(ctx, source, stopped, proof, output, reference, token, nil, uuid.Nil)
}

// PrepareInteractiveWorkspaceCandidate adds the exact stopped runtime's
// independently retained canaries, even after expiry. They are never
// accepted from a collector and never persisted. The resulting private
// candidate is bound to the exact immutable finish grant generation.
func (s *ResultStore) PrepareInteractiveWorkspaceCandidate(ctx context.Context, source *GitHubSource, stopped Snapshot, proof TransferProof, output []byte, reference RepositoryCredentialRef, token string, pin runtimegrant.RuntimeGrantPin, keys *runtimegrant.RuntimeCapabilityKeyring) (*WorkspaceCandidate, error) {
	canaries, e := keys.StoppedArtifactCanaries(pin)
	if e != nil {
		return nil, ErrArtifactDenied
	}
	defer func() {
		for _, c := range canaries {
			clear(c)
		}
	}()
	return s.prepareWorkspaceCandidate(ctx, source, stopped, proof, output, reference, token, canaries, pin.Generation)
}

// PrepareRestoredInteractiveWorkspaceCandidate is distinct from ordinary
// completion. Both immutable stopped runtime generations are known only to
// trusted control; verify both sets of canaries and build the complete patch
// against the original Git base, never the resumed stage's modified tree.
// The journal independently checks the exact controller-authored resume
// pin before any candidate may be persisted.
func (s *ResultStore) PrepareRestoredInteractiveWorkspaceCandidate(ctx context.Context, source *GitHubSource, stopped Snapshot, proof TransferProof, output []byte, reference RepositoryCredentialRef, token string, bound env.WorkspaceResumeBinding, current, previous runtimegrant.RuntimeGrantPin, keys *runtimegrant.RuntimeCapabilityKeyring) (*WorkspaceCandidate, error) {
	if source == nil || keys == nil || !bound.Valid() || !current.Valid() || !previous.Valid() || current.Generation == previous.Generation {
		return nil, ErrArtifactDenied
	}
	c, o := current.Binding, previous.Binding
	if c.Scope.SessionID != bound.SessionID || c.Scope.ExecutionID != bound.ExecutionID || c.Scope.Fence != bound.Fence ||
		o.Scope.SessionID != bound.SessionID || o.Scope.ExecutionID != bound.PredecessorExecutionID || o.Scope.Fence != bound.PredecessorFence ||
		c.Scope.OwnerID != o.Scope.OwnerID || c.Scope.TeamID != o.Scope.TeamID || c.Installation != o.Installation || c.AccessEpoch != o.AccessEpoch ||
		source.Authorization().Commit() != bound.BaseCommit || source.Authorization().Tree() != bound.BaseTree {
		return nil, ErrArtifactDenied
	}
	successor, e := keys.StoppedArtifactCanaries(current)
	if e != nil {
		return nil, ErrArtifactDenied
	}
	defer func() {
		for _, v := range successor {
			clear(v)
		}
	}()
	prior, e := keys.StoppedArtifactCanaries(previous)
	if e != nil {
		return nil, ErrArtifactDenied
	}
	defer func() {
		for _, v := range prior {
			clear(v)
		}
	}()
	candidate, e := s.prepareWorkspaceCandidate(ctx, source, stopped, proof, output, reference, token, append(append([][]byte(nil), successor...), prior...), current.Generation)
	if e != nil {
		return nil, e
	}
	candidate.resume = bound
	return candidate, nil
}

func (s *ResultStore) prepareWorkspaceCandidate(ctx context.Context, source *GitHubSource, stopped Snapshot, proof TransferProof, output []byte, reference RepositoryCredentialRef, token string, extra [][]byte, generation uuid.UUID) (*WorkspaceCandidate, error) {
	if s == nil || source == nil || !reference.valid() || !validGithubToken(token) {
		return nil, ErrArtifactDenied
	}
	a := source.Authorization()
	canaries := append(append([][]byte(nil), extra...), []byte(token))
	defer clear(canaries[len(canaries)-1])
	base, err := EncodeSnapshotTransfer(ctx, io.Discard, source.Base(), a.tree, s.config.Limits, canaries)
	if err != nil {
		return nil, err
	}
	actual, err := EncodeSnapshotTransfer(ctx, io.Discard, stopped, proof.GitTree, s.config.Limits, canaries)
	if err != nil || actual != proof {
		return nil, ErrArtifactDenied
	}
	patch, err := BuildPatch(ctx, a.commit, a.tree, source.Base(), stopped, s.config.Limits, canaries)
	if err != nil {
		return nil, err
	}
	if err = checkArtifactSecretMaterial(ctx, source.Base(), stopped, patch, canaries); err != nil {
		return nil, err
	}
	if patch.ResultTree != proof.GitTree {
		return nil, ErrArtifactDenied
	}
	outProof, err := ProveWorkspaceOutput(output)
	if err != nil {
		return nil, err
	}
	log, redacted, err := redactTestOutput(output, canaries)
	if err != nil {
		return nil, err
	}
	return &WorkspaceCandidate{payload: sealedResult{Binding: a.binding, BaseCommit: patch.BaseCommit, BaseTree: patch.BaseTree, ResultTree: patch.ResultTree, Changes: patch.Changes, Patch: patch.Data, TestOutput: log, TestOutputRedacted: redacted}, base: base, result: actual, ref: reference, output: outProof, interactiveGeneration: generation}, nil
}

func phaseIdentity(w model.ExecutionWorkspace, p model.WorkspacePhase) workspace.PhaseIdentity {
	return workspace.PhaseIdentity{ExecutionID: w.ExecutionID, Binding: w.Binding, LaunchFence: w.LaunchFence, NamespaceUID: w.NamespaceUID, ClaimUID: w.ClaimUID, PVUID: w.PVUID, VolumeDigest: w.VolumeDigest, Phase: p.Phase, Name: p.PodName, PlanDigest: p.PlanDigest, PodUID: p.PodUID}
}

func phaseCompleted(p model.WorkspacePhase) bool {
	return p.CreateRequestedAt != nil && p.BoundAt != nil && p.ActivationRequestedAt != nil && p.ActivatedAt != nil &&
		p.PodUID != "" && p.TerminalObservedAt != nil && p.TerminalFinishedAt != nil && validSHA256Digest(p.TerminalDigest) && p.TerminalSuccess && p.AbsentAt != nil && p.SecretRemovedAt != nil
}

// workspaceResultSourceProof distinguishes the original Git base from the
// actual delivered stage bytes. The encrypted result binds the complete
// restored lineage and both proofs, so later metadata mutation cannot
// silently change the original source or replace the delivered snapshot.
// Only nonsecret receipt/lease evidence is needed by the read-only API.
func workspaceResultSourceProof(tx *gorm.DB, w model.ExecutionWorkspace, source model.SourceStageReceipt, stage model.WorkspacePhase) (env.WorkspaceResumeBinding, string, error) {
	var zero env.WorkspaceResumeBinding
	deny := func() (env.WorkspaceResumeBinding, string, error) { return zero, "", ErrArtifactDenied }
	identity := phaseIdentity(w, stage)
	base := TransferProof{GitTree: source.GitTree, WireSHA256: source.WireSHA256, Files: source.Files, ContentBytes: source.ContentBytes}
	restored := TransferProof{GitTree: source.RestoredGitTree, WireSHA256: source.RestoredWireSHA256, Files: source.RestoredFiles, ContentBytes: source.RestoredContentBytes}
	ev := workspace.TransferEvidence{Identity: identity, TransferID: source.StageID, GitTree: base.GitTree, WireSHA256: base.WireSHA256, Files: base.Files, ContentBytes: base.ContentBytes}
	baseDigest, e := ev.Digest(256)
	if e != nil {
		return deny()
	}
	if source.ResumePredecessorExecutionID == nil && source.ResumeCheckpointID == nil && source.ResumeIntentTag == "" {
		if restored != (TransferProof{}) || baseDigest != w.StageSenderDigest {
			return deny()
		}
		return zero, "", nil
	}
	if tx == nil || w.AgentRunMode != env.WorkspaceInteractiveV1 || source.ResumePredecessorExecutionID == nil || source.ResumeCheckpointID == nil {
		return deny()
	}
	prior := *source.ResumePredecessorExecutionID
	scope := model.Scope{Owner: w.OwnerID, Team: w.TeamID}
	var old model.Execution
	if scope.Rows(tx).Take(&old, "id = ? AND session_id = ?", prior, w.SessionID).Error != nil || old.Status != model.Suspended || old.FinishedAt == nil {
		return deny()
	}
	var lease model.WorkerLease
	if scope.Rows(tx).Take(&lease, "execution_id = ? AND session_id = ?", prior, w.SessionID).Error != nil || lease.Binding != w.Binding || lease.Adapter != model.WorkspaceAdapter || lease.Phase != "terminal" || lease.Result != model.Suspended {
		return deny()
	}
	ev.GitTree, ev.WireSHA256, ev.Files, ev.ContentBytes = restored.GitTree, restored.WireSHA256, restored.Files, restored.ContentBytes
	deliveredDigest, e := ev.Digest(256)
	if e != nil || deliveredDigest != w.StageSenderDigest {
		return deny()
	}
	bound := env.WorkspaceResumeBinding{SessionID: w.SessionID, ExecutionID: w.ExecutionID, Fence: w.LaunchFence, PredecessorExecutionID: prior, PredecessorFence: lease.Fence, CheckpointID: *source.ResumeCheckpointID, IntentTag: source.ResumeIntentTag, StageID: source.StageID, StageDigest: deliveredDigest, BaseCommit: source.BaseCommit, BaseTree: base.GitTree, RestoredTree: restored.GitTree, RestoredWireSHA256: restored.WireSHA256}
	if !bound.Valid() {
		return deny()
	}
	raw, e := json.Marshal(struct {
		Format          string
		Binding         env.WorkspaceResumeBinding
		Base, Delivered TransferProof
	}{"delegrove:workspace-result-resume:v1", bound, base, restored})
	if e != nil {
		return deny()
	}
	hash := sha256.Sum256(raw)
	return bound, hex.EncodeToString(hash[:]), nil
}

// These reads occur under the access-policy lock. Compare the canonical
// source receipt to both stage proofs, then correlate the positive terminal
// agent receipt to the independent ExternalWorkload mirror.
func workspaceFacts(tx *gorm.DB, scope model.Scope, id, session uuid.UUID, binding GitHubBinding, commit string) (model.ExecutionWorkspace, model.SourceStageReceipt, completedExecution, error) {
	var w model.ExecutionWorkspace
	var source model.SourceStageReceipt
	var finished completedExecution
	if !scope.Valid() || scope.Local() || id == uuid.Nil || session == uuid.Nil ||
		scope.Rows(tx).Take(&w, "execution_id = ? AND session_id = ?", id, session).Error != nil ||
		w.AbortedAt != nil || w.RepositoryCommit != commit ||
		!validSHA256Digest(w.StageSenderDigest) || w.StageSenderDigest != w.StageReceiverDigest ||
		scope.Rows(tx).Take(&source, "execution_id = ? AND session_id = ?", id, session).Error != nil ||
		source.StageID == uuid.Nil || source.State != "handed_off" || source.HandedOffAt == nil ||
		source.HolderID != w.LaunchHolderID || source.Fence != w.LaunchFence || source.Binding != w.Binding ||
		source.AccessRevision != w.AccessRevision || source.ManifestDigest != w.EnvironmentDigest || source.ResolutionDigest != w.ResolutionDigest ||
		source.BaseCommit != commit || source.RepositoryID != binding.RepositoryID || source.GitHubOwnerID != binding.OwnerID ||
		source.GitHubUserID != binding.UserID || source.GitHubAppID != binding.AppID || source.GitHubInstallationID != binding.InstallationID {
		return w, source, finished, ErrArtifactDenied
	}
	var stage, agent model.WorkspacePhase
	if tx.Take(&stage, "execution_id = ? AND phase = ?", id, workspace.Stage).Error != nil || !phaseCompleted(stage) ||
		tx.Take(&agent, "execution_id = ? AND phase = ?", id, workspace.Agent).Error != nil || !phaseCompleted(agent) ||
		stage.LaunchFence != w.LaunchFence || agent.LaunchFence != w.LaunchFence ||
		stage.NamespaceUID != w.NamespaceUID || agent.NamespaceUID != w.NamespaceUID {
		return w, source, finished, ErrArtifactDenied
	}
	now, err := capacity.Now(tx)
	if err != nil || workspace.VerifyCompletedProviderPhase(phaseIdentity(w, stage), stage, now) != nil ||
		workspace.VerifyCompletedProviderPhase(phaseIdentity(w, agent), agent, now) != nil {
		return w, source, finished, ErrArtifactDenied
	}
	resume, resumeDigest, err := workspaceResultSourceProof(tx, w, source, stage)
	if err != nil {
		return w, source, finished, ErrArtifactDenied
	}

	var receipt model.ExternalWorkload
	if tx.Take(&receipt, "execution_id = ? AND session_id = ?", id, session).Error != nil ||
		receipt.Binding != w.Binding || receipt.LaunchFence != w.LaunchFence || receipt.PodUID != agent.PodUID ||
		receipt.PlanDigest != agent.PlanDigest || receipt.NamespaceUID != agent.NamespaceUID || receipt.Name != agent.PodName ||
		receipt.ContainerID == "" || receipt.BoundAt == nil || receipt.ActivatedAt == nil || receipt.TerminalObservedAt == nil ||
		receipt.CleanupConfirmedAt == nil || receipt.ContainerStartedAt == nil || receipt.ContainerFinishedAt == nil ||
		receipt.ContainerFinishedAt.Before(*receipt.ContainerStartedAt) || !receipt.ContainerFinishedAt.Equal(*agent.TerminalFinishedAt) ||
		receipt.TerminalDigest != agent.TerminalDigest || receipt.ContainerPhase != "Succeeded" || receipt.ContainerExitCode != 0 {
		return w, source, finished, ErrArtifactDenied
	}
	finished = completedExecution{session: session, exit: 0, fence: w.LaunchFence, terminalDigest: receipt.TerminalDigest, workloadBinding: w.Binding, podUID: receipt.PodUID, finishedMillis: receipt.ContainerFinishedAt.UnixMilli(), workspaceResumeBinding: resume, workspaceResumeDigest: resumeDigest}
	return w, source, finished, nil
}

// PersistWorkspaceCandidate is a trusted journal verifier. The caller MUST
// invoke it within RecordAuthenticatedTransfer, after the broker revalidates
// the authenticated phase and current source authorization. The ciphertext
// and its matching collector digest commit in the same transaction.
func (s *ResultStore) PersistWorkspaceCandidate(tx *gorm.DB, scope model.Scope, session uuid.UUID, kind string, ev workspace.TransferEvidence, candidate *WorkspaceCandidate) error {
	if s == nil || tx == nil || candidate == nil || kind != workspace.CollectorProof || ev.Identity.Phase != workspace.Collector {
		return ErrArtifactDenied
	}
	id := ev.Identity.ExecutionID
	p := candidate.payload
	w, source, finished, err := workspaceFacts(tx, scope, id, session, p.Binding, p.BaseCommit)
	if err != nil || w.FinalizedAt != nil || w.ReclaimRequestedAt != nil || w.ArtifactID != nil ||
		candidate.resume != finished.workspaceResumeBinding || candidate.base != (TransferProof{GitTree: source.GitTree, WireSHA256: source.WireSHA256, Files: source.Files, ContentBytes: source.ContentBytes}) ||
		candidate.result != (TransferProof{GitTree: ev.GitTree, WireSHA256: ev.WireSHA256, Files: ev.Files, ContentBytes: ev.ContentBytes}) || candidate.output != (WorkspaceOutputProof{SHA256: ev.OutputSHA256, Bytes: ev.OutputBytes}) {
		return ErrArtifactDenied
	}
	if candidate.resume.Valid() {
		bound, e := workspace.New(tx).RestoredPlanBinding(tx.Statement.Context, workspace.Ref{ExecutionID: w.ExecutionID, SessionID: w.SessionID, HolderID: w.LaunchHolderID, Fence: w.LaunchFence, Binding: w.Binding})
		if e != nil || bound != candidate.resume || finished.workspaceResumeDigest == "" || candidate.interactiveGeneration == uuid.Nil {
			return ErrArtifactDenied
		}
	}

	if w.AgentRunMode == env.WorkspaceInteractiveV1 {
		var finish model.InteractiveFinishProof
		if candidate.interactiveGeneration == uuid.Nil || tx.Take(&finish, "execution_id = ?", id).Error != nil || finish.GrantGeneration != candidate.interactiveGeneration || finish.SessionID != session || finish.OwnerID != scope.Owner || finish.TeamID != scope.Team || finish.Fence != w.LaunchFence || finish.Installation != w.Binding || !validSHA256Digest(finish.Digest) || finish.AcceptedMillis <= 0 || finish.AcceptedMillis > finished.finishedMillis {
			return ErrArtifactDenied
		}
	} else if w.AgentRunMode != "" || candidate.interactiveGeneration != uuid.Nil {
		return ErrArtifactDenied
	}
	var collector model.WorkspacePhase
	if tx.Take(&collector, "execution_id = ? AND phase = ?", id, workspace.Collector).Error != nil ||
		phaseIdentity(w, collector) != ev.Identity || collector.ActivatedAt == nil || collector.TerminalObservedAt != nil ||
		collector.AbsentAt != nil || collector.SecretCreateRequestedAt == nil || collector.CredentialIssuedAt == nil {
		return ErrArtifactDenied
	}
	transfer, err := uuid.Parse(collector.PodUID)
	if err != nil || transfer == uuid.Nil || transfer != ev.TransferID {
		return ErrArtifactDenied
	}
	digest, err := ev.Digest(256)
	if err != nil || (w.CollectorDigest != "" && w.CollectorDigest != digest) {
		return ErrArtifactDenied
	}
	current, err := refFor(tx.Statement.Context, tx, s, scope, p.Binding)
	if err != nil || current != candidate.ref || current != (RepositoryCredentialRef{ConnectionID: source.ConnectionID, GenerationID: source.GenerationID, Revision: source.ConnectionRevision, PolicyDigest: source.PolicyDigest}) {
		return ErrArtifactDenied
	}
	p.ExitCode, p.TerminalFence, p.TerminalDigest, p.WorkloadBinding, p.PodUID, p.FinishedMillis = finished.exit, finished.fence, finished.terminalDigest, finished.workloadBinding, finished.podUID, finished.finishedMillis
	p.WorkspaceStageID = &source.StageID
	p.WorkspaceCollectorDigest = digest
	p.WorkspaceResumeDigest = finished.workspaceResumeDigest
	finished.workspaceStageID, finished.workspaceCollectorDigest = source.StageID, digest
	var previous model.ExecutionArtifact
	err = tx.Take(&previous, "execution_id = ?", id).Error
	if err == nil {
		// Idempotent exact replay only. Never replace a previously sealed row.
		if w.CollectorDigest != digest || previous.OwnerID != scope.Owner || previous.TeamID != scope.Team || previous.SessionID != session {
			return ErrArtifactConflict
		}
		now, e := capacity.Now(tx)
		if e != nil || previous.ExpiresMillis <= now.UnixMilli() {
			return ErrArtifactDenied
		}
		prior, e := s.cipher.open(previous)
		if e != nil || !prior.matchesFinished(finished) || prior.WorkspaceStageID == nil || *prior.WorkspaceStageID != source.StageID ||
			prior.WorkspaceCollectorDigest != digest || prior.Binding != p.Binding || prior.BaseCommit != p.BaseCommit ||
			prior.BaseTree != p.BaseTree || prior.ResultTree != p.ResultTree || !bytes.Equal(prior.Patch, p.Patch) || !slices.Equal(prior.Changes, p.Changes) || prior.TestOutput != p.TestOutput || prior.TestOutputRedacted != p.TestOutputRedacted {
			return ErrArtifactConflict
		}
		return nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) || w.CollectorDigest != "" {
		return ErrArtifactUnavailable
	}
	now, err := capacity.Now(tx)
	if err != nil {
		return ErrArtifactUnavailable
	}
	expires := finished.finishedMillis + s.config.Retention.Milliseconds()
	if now.UnixMilli() < finished.finishedMillis || expires <= now.UnixMilli() {
		return ErrArtifactDenied
	}
	row := model.ExecutionArtifact{ExecutionID: id, SessionID: session, OwnerID: scope.Owner, TeamID: scope.Team, CreatedMillis: now.UnixMilli(), ExpiresMillis: expires}
	if err = s.cipher.seal(&row, p); err != nil {
		return err
	}
	var total struct{ Count, Size int64 }
	if err = tx.Model(&model.ExecutionArtifact{}).Select("COUNT(*) AS count, COALESCE(SUM(length(ciphertext)),0) AS size").Where("owner_id = ?", scope.Owner).Scan(&total).Error; err != nil {
		return ErrArtifactUnavailable
	}
	if total.Count >= int64(s.config.MaxOwnerArtifacts) || total.Size < 0 || int64(len(row.Ciphertext)) > s.config.MaxOwnerBytes-total.Size {
		return ErrLimit
	}
	return tx.Create(&row).Error
}

// WorkspaceResultEvidence reads the precise candidate inside the journal's
// transaction and verifies its envelope and all stored receipts. It can be
// called by the trusted coordinator after collector stop and absence.
func (s *ResultStore) VerifyWorkspaceResult(tx *gorm.DB, scope model.Scope, session uuid.UUID, ev workspace.ResultEvidence) error {
	if s == nil || ev.Collector.Phase != workspace.Collector || ev.ArtifactID != ev.Collector.ExecutionID {
		return ErrArtifactDenied
	}
	row, err := s.rowLocked(tx, scope, ev.ArtifactID)
	if err != nil || row.SessionID != session || ArtifactDigest(row) != ev.ArtifactDigest {
		return ErrArtifactDenied
	}
	p, err := s.cipher.open(row)
	if err != nil {
		return err
	}
	w, source, finished, err := workspaceFacts(tx, scope, row.ExecutionID, session, p.Binding, p.BaseCommit)
	finished.workspaceStageID, finished.workspaceCollectorDigest = source.StageID, w.CollectorDigest
	if err != nil || !p.matchesFinished(finished) || p.WorkspaceStageID == nil || *p.WorkspaceStageID != source.StageID ||
		p.BaseTree != source.GitTree || p.WorkspaceCollectorDigest != w.CollectorDigest || w.CollectorDigest != ev.CollectorDigest {
		return ErrArtifactDenied
	}
	if w.FinalizedAt == nil {
		current, e := refFor(tx.Statement.Context, tx, s, scope, p.Binding)
		if e != nil || current != (RepositoryCredentialRef{ConnectionID: source.ConnectionID, GenerationID: source.GenerationID, Revision: source.ConnectionRevision, PolicyDigest: source.PolicyDigest}) {
			return ErrArtifactDenied
		}
	}
	var collector model.WorkspacePhase
	if tx.Take(&collector, "execution_id = ? AND phase = ?", row.ExecutionID, workspace.Collector).Error != nil ||
		!phaseCompleted(collector) || phaseIdentity(w, collector) != ev.Collector {
		return ErrArtifactDenied
	}
	now, e := capacity.Now(tx)
	if e != nil || workspace.VerifyCompletedProviderPhase(ev.Collector, collector, now) != nil {
		return ErrArtifactDenied
	}
	return nil
}

func (s *ResultStore) finalizedWorkspaceLocked(tx *gorm.DB, scope model.Scope, id, session uuid.UUID, binding GitHubBinding, commit string) (completedExecution, error) {
	var empty completedExecution
	w, source, finished, e := workspaceFacts(tx, scope, id, session, binding, commit)
	if e != nil || w.FinalizedAt == nil || w.ReclaimedAt == nil || w.ReclaimRequestedAt == nil ||
		!validSHA256Digest(w.ReclaimProofDigest) || w.ArtifactID == nil || *w.ArtifactID != id ||
		!validSHA256Digest(w.CollectorDigest) || !validSHA256Digest(w.ArtifactDigest) {
		return empty, ErrArtifactDenied
	}
	// The original read and final delivery transaction both check the
	// exact ciphertext digest. Intermediate authorization guards only need
	// the immutable journal metadata, avoiding repeated ciphertext loading
	// and decryption for every upstream repository permission GET.
	var collector model.WorkspacePhase
	now, e := capacity.Now(tx)
	if e != nil || tx.Take(&collector, "execution_id = ? AND phase = ?", id, workspace.Collector).Error != nil ||
		workspace.VerifyCompletedProviderPhase(phaseIdentity(w, collector), collector, now) != nil {
		return empty, ErrArtifactDenied
	}
	finished.workspaceStageID, finished.workspaceCollectorDigest, finished.artifactDigest = source.StageID, w.CollectorDigest, w.ArtifactDigest

	return finished, nil
}

// ObserveWorkspaceResult binds the exact persisted candidate to the private
// journal after positive collector termination and confirmed absence. The
// journal's locked verifier rechecks the envelope, source and agent receipts.
func (s *ResultStore) ObserveWorkspaceResult(ctx context.Context, ref workspace.Ref) error {
	if s == nil {
		return ErrArtifactUnavailable
	}
	j := workspace.New(s.db)
	w, phases, e := j.Inspect(ctx, ref)
	if e != nil {
		return e
	}
	var collector model.WorkspacePhase
	for _, p := range phases {
		if p.Phase == workspace.Collector {
			collector = p
		}
	}
	if !phaseCompleted(collector) {
		return ErrArtifactDenied
	}
	scope := model.Scope{Owner: w.OwnerID, Team: w.TeamID}
	var row model.ExecutionArtifact
	e = s.tx(ctx, scope, func(tx *gorm.DB) error { var err error; row, err = s.rowLocked(tx, scope, ref.ExecutionID); return err })
	if e != nil {
		return e
	}
	return j.ObserveResult(ctx, ref, workspace.ResultEvidence{Collector: phaseIdentity(w, collector), CollectorDigest: w.CollectorDigest, ArtifactID: row.ExecutionID, ArtifactDigest: ArtifactDigest(row)}, s.VerifyWorkspaceResult)
}

// FinishWorkspace validates the retained candidate once more at the exact
// terminal commit. The provider coordinator must already have reclaimed the
// workspace; this method never tries to delete a live volume.
func (s *ResultStore) FinishWorkspace(ctx context.Context, ref workspace.Ref) error {
	if s == nil {
		return ErrArtifactUnavailable
	}
	return workspace.New(s.db).Finish(ctx, ref, s.VerifyWorkspaceResult)
}
