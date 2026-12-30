package broker

import (
	"context"
	"encoding/hex"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
)

const maximumSourceStageAttempts int64 = 4
const sourceStageLifetime = 2 * time.Minute
const (
	sourceStaging      = "staging"
	sourceReady        = "ready"
	sourceTransferring = "transferring"
	sourceHandedOff    = "handed_off"
	sourceFailed       = "failed"
)

// sourceResumeLink is constructed only by a trusted qualified successor
// resolver (not yet installed). It is comparable so every current source
// guard can reject a changed predecessor or immutable intent.
type sourceResumeLink struct {
	Predecessor, Checkpoint uuid.UUID
	IntentTag               string
}

func (l sourceResumeLink) empty() bool { return l == (sourceResumeLink{}) }
func validSourceHex(value string, length int) bool {
	raw, e := hex.DecodeString(value)
	return e == nil && len(raw) == length && hex.EncodeToString(raw) == value
}
func (l sourceResumeLink) validFor(execution uuid.UUID) bool {
	return l.Predecessor != uuid.Nil && l.Predecessor != execution && l.Checkpoint != uuid.Nil && validSourceHex(l.IntentTag, 32)
}
func receiptResumeLink(r model.SourceStageReceipt) (sourceResumeLink, bool) {
	if r.ResumePredecessorExecutionID == nil && r.ResumeCheckpointID == nil && r.ResumeIntentTag == "" {
		return sourceResumeLink{}, true
	}
	if r.ResumePredecessorExecutionID == nil || r.ResumeCheckpointID == nil {
		return sourceResumeLink{}, false
	}
	l := sourceResumeLink{*r.ResumePredecessorExecutionID, *r.ResumeCheckpointID, r.ResumeIntentTag}
	return l, l.validFor(r.ExecutionID)
}
func validSourceProof(p artifact.TransferProof) bool {
	return validSourceHex(p.GitTree, 20) && validSourceHex(p.WireSHA256, 32) && p.Files >= 0 && p.Files <= 16384 && p.ContentBytes >= 0 && p.ContentBytes <= 256<<20 && (p.Files != 0 || p.ContentBytes == 0)
}

func sourceReceipt(auth sourceAuthorization, stage uuid.UUID, attempts int64, until time.Time) model.SourceStageReceipt {
	g, c := auth.github.binding, auth.github.credential
	r := model.SourceStageReceipt{
		ExecutionID: auth.ref.ExecutionID, SessionID: auth.ref.SessionID, OwnerID: auth.scope.Owner, TeamID: auth.scope.Team,
		HolderID: auth.ref.HolderID, Fence: auth.ref.Fence, Binding: auth.ref.Binding, StageID: stage,
		ConnectionID: c.ConnectionID, GenerationID: c.GenerationID, ConnectionRevision: c.Revision, PolicyDigest: c.PolicyDigest,
		AccessRevision: auth.revision, RepositoryID: g.RepositoryID, GitHubUserID: g.UserID, GitHubAppID: g.AppID,
		GitHubInstallationID: g.InstallationID, GitHubOwnerID: g.OwnerID, BaseCommit: auth.commit,
		ManifestDigest: auth.manifest, ResolutionDigest: auth.resolution, State: sourceStaging, Attempts: attempts, ReservedUntil: until,
	}
	if !auth.resume.empty() {
		old, checkpoint := auth.resume.Predecessor, auth.resume.Checkpoint
		r.ResumePredecessorExecutionID = &old
		r.ResumeCheckpointID = &checkpoint
		r.ResumeIntentTag = auth.resume.IntentTag
	}
	return r
}
func sourceReceiptMatches(r model.SourceStageReceipt, a sourceAuthorization, stage uuid.UUID) bool {
	wanted := sourceReceipt(a, stage, 0, time.Time{})
	link, ok := receiptResumeLink(r)
	if !ok || link != a.resume || !sourceReceiptProofShape(r, link) {
		return false
	}
	return r.ExecutionID == wanted.ExecutionID && r.SessionID == wanted.SessionID && r.OwnerID == wanted.OwnerID && r.TeamID == wanted.TeamID &&
		r.HolderID == wanted.HolderID && r.Fence == wanted.Fence && r.Binding == wanted.Binding && r.StageID == wanted.StageID &&
		r.ConnectionID == wanted.ConnectionID && r.GenerationID == wanted.GenerationID && r.ConnectionRevision == wanted.ConnectionRevision && r.PolicyDigest == wanted.PolicyDigest &&
		r.AccessRevision == wanted.AccessRevision && r.RepositoryID == wanted.RepositoryID && r.GitHubUserID == wanted.GitHubUserID && r.GitHubAppID == wanted.GitHubAppID &&
		r.GitHubInstallationID == wanted.GitHubInstallationID && r.GitHubOwnerID == wanted.GitHubOwnerID && r.BaseCommit == wanted.BaseCommit &&
		r.ManifestDigest == wanted.ManifestDigest && r.ResolutionDigest == wanted.ResolutionDigest
}

// The original Git base proof is used for later patch construction and
// native checkpoint qualification. The delivered proof instead describes
// actual stage bytes and must match the sender/receiver journal evidence.
func receiptBaseProof(r model.SourceStageReceipt) artifact.TransferProof {
	return artifact.TransferProof{GitTree: r.GitTree, WireSHA256: r.WireSHA256, Files: r.Files, ContentBytes: r.ContentBytes}
}
func receiptRestoredProof(r model.SourceStageReceipt) artifact.TransferProof {
	return artifact.TransferProof{GitTree: r.RestoredGitTree, WireSHA256: r.RestoredWireSHA256, Files: r.RestoredFiles, ContentBytes: r.RestoredContentBytes}
}
func receiptDeliveredProof(r model.SourceStageReceipt) artifact.TransferProof {
	link, ok := receiptResumeLink(r)
	if !ok {
		return artifact.TransferProof{}
	}
	if link.empty() {
		return receiptBaseProof(r)
	}
	return receiptRestoredProof(r)
}
func sourceReceiptProofShape(r model.SourceStageReceipt, link sourceResumeLink) bool {
	base, restored := receiptBaseProof(r), receiptRestoredProof(r)
	if link.empty() && restored != (artifact.TransferProof{}) {
		return false
	}
	ready := validSourceProof(base) && (link.empty() || validSourceProof(restored))
	empty := base == (artifact.TransferProof{}) && restored == (artifact.TransferProof{})
	switch r.State {
	case sourceStaging:
		return empty
	case sourceReady, sourceTransferring, sourceHandedOff:
		return ready
	case sourceFailed:
		return empty || ready
	default:
		return false
	}
}

// Both proofs are recorded together before a transfer is ready. Ordinary
// staging requires equality; restored content is never substituted for
// the immutable Git base even if its wire proof is valid.
func setSourceReadyProofs(r *model.SourceStageReceipt, auth sourceAuthorization, base, delivered artifact.TransferProof) error {
	if r == nil || !sourceReceiptMatches(*r, auth, r.StageID) || r.State != sourceStaging || !validSourceProof(base) || !validSourceProof(delivered) {
		return ErrDenied
	}
	if auth.resume.empty() && base != delivered {
		return ErrDenied
	}
	r.GitTree, r.WireSHA256, r.Files, r.ContentBytes = base.GitTree, base.WireSHA256, base.Files, base.ContentBytes
	if !auth.resume.empty() {
		r.RestoredGitTree, r.RestoredWireSHA256, r.RestoredFiles, r.RestoredContentBytes = delivered.GitTree, delivered.WireSHA256, delivered.Files, delivered.ContentBytes
	}
	r.State = sourceReady
	if !sourceReceiptMatches(*r, auth, r.StageID) {
		return ErrDenied
	}
	return nil
}

// Rebuild the original positively recorded stage transfer digest from the
// exact durable phase and actual delivered proof. This is not a new
// authorization or capacity check: the journal already enforced the plan's
// exact limit at transfer recording. The global hard ceiling still applies.
func sourceHandoffMatchesWorkspace(tx *gorm.DB, w model.ExecutionWorkspace, r model.SourceStageReceipt) bool {
	if tx == nil || w.ExecutionID != r.ExecutionID || w.SessionID != r.SessionID || w.OwnerID != r.OwnerID || w.TeamID != r.TeamID || w.LaunchFence != r.Fence || w.Binding != r.Binding || w.StageSenderDigest == "" || w.StageSenderDigest != w.StageReceiverDigest || r.State != sourceHandedOff || r.HandedOffAt == nil {
		return false
	}
	var phase model.WorkspacePhase
	if tx.Take(&phase, "execution_id = ? AND phase = ?", w.ExecutionID, workspace.Stage).Error != nil || phase.LaunchFence != w.LaunchFence || phase.NamespaceUID != w.NamespaceUID || phase.PodName == "" || phase.PodUID == "" || phase.PlanDigest == "" || phase.ActivatedAt == nil || phase.TerminalObservedAt == nil || !phase.TerminalSuccess || phase.AbsentAt == nil {
		return false
	}
	id := workspace.PhaseIdentity{ExecutionID: w.ExecutionID, Binding: w.Binding, LaunchFence: w.LaunchFence, NamespaceUID: w.NamespaceUID, ClaimUID: w.ClaimUID, PVUID: w.PVUID, VolumeDigest: w.VolumeDigest, Phase: phase.Phase, Name: phase.PodName, PlanDigest: phase.PlanDigest, PodUID: phase.PodUID}
	got, e := workspaceStageEvidence(id, r.StageID, receiptDeliveredProof(r)).Digest(256)
	return e == nil && got == w.StageSenderDigest
}

// A distinct trusted restore resolver must be supplied explicitly; the
// default remains the ordinary source guard, which rejects successors.
type sourceLocker func(*gorm.DB, SourceStageRef) (sourceAuthorization, error)

func (b *Broker) chooseSourceLocked(tx *gorm.DB, ref SourceStageRef, checks []sourceLocker) (sourceAuthorization, error) {
	if len(checks) == 0 {
		return b.sourceLocked(tx, ref)
	}
	if len(checks) != 1 || checks[0] == nil {
		return sourceAuthorization{}, ErrDenied
	}
	return checks[0](tx, ref)
}

func earlier(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// Reserve at most four source attempts per execution across worker takeovers.
// A live same-fence reservation or completed handoff cannot be duplicated.
// A crash expires the short reservation but never restores a spent attempt.
func (b *Broker) reserveSource(ctx context.Context, ref SourceStageRef, limits artifact.Limits, checks ...sourceLocker) (sourceAuthorization, uuid.UUID, time.Time, error) {
	var auth sourceAuthorization
	var stage uuid.UUID
	var until time.Time
	e := b.trustedTx(ctx, func(tx *gorm.DB) error {
		var e error
		auth, e = b.chooseSourceLocked(tx, ref, checks)
		if e != nil {
			return e
		}
		if !auth.resume.empty() && !auth.resume.validFor(ref.ExecutionID) {
			return ErrDenied
		}
		if !limits.Valid() || limits.TotalBytes <= 0 || limits.TotalBytes > auth.scratchMiB<<20 || limits.PatchBytes > auth.scratchMiB<<20 {
			return ErrInvalid
		}
		now, e := capacity.Now(tx)
		if e != nil {
			return e
		}
		var previous model.SourceStageReceipt
		e = tx.Take(&previous, "execution_id = ?", ref.ExecutionID).Error
		if e != nil && !errors.Is(e, gorm.ErrRecordNotFound) {
			return e
		}
		if e == nil {
			link, ok := receiptResumeLink(previous)
			if !ok || link != auth.resume || !sourceReceiptProofShape(previous, link) {
				return ErrDenied
			}
			if previous.SessionID != ref.SessionID || previous.OwnerID != auth.scope.Owner || previous.TeamID != auth.scope.Team || previous.Fence > ref.Fence || previous.Attempts < 1 || previous.Binding != ref.Binding || (previous.Fence == ref.Fence && previous.HolderID != ref.HolderID) {
				return ErrDenied
			}
			if previous.Fence == ref.Fence && (previous.State == sourceHandedOff || (previous.State != sourceFailed && now.Before(previous.ReservedUntil))) {
				return ErrConflict
			}
		}
		if previous.Attempts >= maximumSourceStageAttempts {
			return ErrDenied
		}
		stage = uuid.New()
		until = earlier(now.Add(sourceStageLifetime), auth.deadline)
		if !now.Before(until) {
			return ErrDenied
		}
		row := sourceReceipt(auth, stage, previous.Attempts+1, until)
		if e == nil {
			row.CreatedAt = previous.CreatedAt
			return tx.Save(&row).Error
		}
		return tx.Create(&row).Error
	})
	return auth, stage, until, e
}

func (b *Broker) activeSourceLocked(tx *gorm.DB, auth sourceAuthorization, stage uuid.UUID, state string, checks ...sourceLocker) (model.SourceStageReceipt, time.Time, error) {
	var row model.SourceStageReceipt
	current, e := b.chooseSourceLocked(tx, auth.ref, checks)
	if e != nil {
		return row, time.Time{}, e
	}
	if current != auth {
		return row, time.Time{}, ErrDenied
	}
	now, e := capacity.Now(tx)
	if e != nil {
		return row, time.Time{}, e
	}
	if e = tx.Take(&row, "execution_id = ?", auth.ref.ExecutionID).Error; e != nil {
		return row, time.Time{}, ErrDenied
	}
	if !sourceReceiptMatches(row, auth, stage) || row.State != state || !now.Before(row.ReservedUntil) || row.Attempts < 1 || row.Attempts > maximumSourceStageAttempts {
		return row, time.Time{}, ErrDenied
	}
	return row, now, nil
}
func (b *Broker) sourceStageGuard(auth sourceAuthorization, stage uuid.UUID, state string, checks ...sourceLocker) func(context.Context) error {
	return func(ctx context.Context) error {
		return b.trustedTx(ctx, func(tx *gorm.DB) error {
			_, _, e := b.activeSourceLocked(tx, auth, stage, state, checks...)
			return e
		})
	}
}
func (b *Broker) markSourceReady(ctx context.Context, auth sourceAuthorization, stage uuid.UUID, base, delivered artifact.TransferProof, checks ...sourceLocker) error {
	return b.trustedTx(ctx, func(tx *gorm.DB) error {
		row, now, e := b.activeSourceLocked(tx, auth, stage, sourceStaging, checks...)
		if e != nil {
			return e
		}
		if e := setSourceReadyProofs(&row, auth, base, delivered); e != nil {
			return e
		}
		row.ReservedUntil = earlier(now.Add(sourceStageLifetime), auth.deadline)
		return tx.Save(&row).Error
	})
}
func (b *Broker) beginSourceHandoff(ctx context.Context, auth sourceAuthorization, stage uuid.UUID, proof artifact.TransferProof, checks ...sourceLocker) (time.Time, error) {
	var until time.Time
	e := b.trustedTx(ctx, func(tx *gorm.DB) error {
		row, now, e := b.activeSourceLocked(tx, auth, stage, sourceReady, checks...)
		if e != nil {
			return e
		}
		if receiptDeliveredProof(row) != proof {
			return ErrDenied
		}
		until = earlier(now.Add(sourceStageLifetime), auth.deadline)
		row.State = sourceTransferring
		row.ReservedUntil = until
		return tx.Save(&row).Error
	})
	return until, e
}
func (b *Broker) finishSourceHandoff(ctx context.Context, auth sourceAuthorization, stage uuid.UUID, proof artifact.TransferProof, checks ...sourceLocker) error {
	return b.trustedTx(ctx, func(tx *gorm.DB) error {
		row, now, e := b.activeSourceLocked(tx, auth, stage, sourceTransferring, checks...)
		if e != nil {
			return e
		}
		if receiptDeliveredProof(row) != proof {
			return ErrDenied
		}
		row.State = sourceHandedOff
		row.HandedOffAt = &now
		return tx.Save(&row).Error
	})
}

// Clear only our exact unfinished reservation, even when the actor was
// revoked. Recovery never mutates a newer fence or completed handoff.
func (b *Broker) failSource(execution, stage uuid.UUID) {
	if execution == uuid.Nil || stage == uuid.Nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = b.trustedTx(ctx, func(tx *gorm.DB) error {
		return tx.Model(&model.SourceStageReceipt{}).Where("execution_id = ? AND stage_id = ? AND state IN ?", execution, stage, []string{sourceStaging, sourceReady, sourceTransferring}).Update("state", sourceFailed).Error
	})
}
