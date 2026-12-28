package broker

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	"github.com/nlstn/delegrove/backend/internal/model"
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

func sourceReceipt(auth sourceAuthorization, stage uuid.UUID, attempts int64, until time.Time) model.SourceStageReceipt {
	g, c := auth.github.binding, auth.github.credential
	return model.SourceStageReceipt{
		ExecutionID: auth.ref.ExecutionID, SessionID: auth.ref.SessionID, OwnerID: auth.scope.Owner, TeamID: auth.scope.Team,
		HolderID: auth.ref.HolderID, Fence: auth.ref.Fence, Binding: auth.ref.Binding, StageID: stage,
		ConnectionID: c.ConnectionID, GenerationID: c.GenerationID, ConnectionRevision: c.Revision, PolicyDigest: c.PolicyDigest,
		AccessRevision: auth.revision, RepositoryID: g.RepositoryID, GitHubUserID: g.UserID, GitHubAppID: g.AppID,
		GitHubInstallationID: g.InstallationID, GitHubOwnerID: g.OwnerID, BaseCommit: auth.commit,
		ManifestDigest: auth.manifest, ResolutionDigest: auth.resolution, State: sourceStaging, Attempts: attempts, ReservedUntil: until,
	}
}
func sourceReceiptMatches(r model.SourceStageReceipt, a sourceAuthorization, stage uuid.UUID) bool {
	wanted := sourceReceipt(a, stage, 0, time.Time{})
	return r.ExecutionID == wanted.ExecutionID && r.SessionID == wanted.SessionID && r.OwnerID == wanted.OwnerID && r.TeamID == wanted.TeamID &&
		r.HolderID == wanted.HolderID && r.Fence == wanted.Fence && r.Binding == wanted.Binding && r.StageID == wanted.StageID &&
		r.ConnectionID == wanted.ConnectionID && r.GenerationID == wanted.GenerationID && r.ConnectionRevision == wanted.ConnectionRevision && r.PolicyDigest == wanted.PolicyDigest &&
		r.AccessRevision == wanted.AccessRevision && r.RepositoryID == wanted.RepositoryID && r.GitHubUserID == wanted.GitHubUserID && r.GitHubAppID == wanted.GitHubAppID &&
		r.GitHubInstallationID == wanted.GitHubInstallationID && r.GitHubOwnerID == wanted.GitHubOwnerID && r.BaseCommit == wanted.BaseCommit &&
		r.ManifestDigest == wanted.ManifestDigest && r.ResolutionDigest == wanted.ResolutionDigest
}
func receiptProof(r model.SourceStageReceipt) artifact.TransferProof {
	return artifact.TransferProof{GitTree: r.GitTree, WireSHA256: r.WireSHA256, Files: r.Files, ContentBytes: r.ContentBytes}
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
func (b *Broker) reserveSource(ctx context.Context, ref SourceStageRef, limits artifact.Limits) (sourceAuthorization, uuid.UUID, time.Time, error) {
	var auth sourceAuthorization
	var stage uuid.UUID
	var until time.Time
	e := b.trustedTx(ctx, func(tx *gorm.DB) error {
		var e error
		auth, e = b.sourceLocked(tx, ref)
		if e != nil {
			return e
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

func (b *Broker) activeSourceLocked(tx *gorm.DB, auth sourceAuthorization, stage uuid.UUID, state string) (model.SourceStageReceipt, time.Time, error) {
	var row model.SourceStageReceipt
	current, e := b.sourceLocked(tx, auth.ref)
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
func (b *Broker) sourceStageGuard(auth sourceAuthorization, stage uuid.UUID, state string) func(context.Context) error {
	return func(ctx context.Context) error {
		return b.trustedTx(ctx, func(tx *gorm.DB) error {
			_, _, e := b.activeSourceLocked(tx, auth, stage, state)
			return e
		})
	}
}
func (b *Broker) markSourceReady(ctx context.Context, auth sourceAuthorization, stage uuid.UUID, proof artifact.TransferProof) error {
	return b.trustedTx(ctx, func(tx *gorm.DB) error {
		row, now, e := b.activeSourceLocked(tx, auth, stage, sourceStaging)
		if e != nil {
			return e
		}
		row.GitTree = proof.GitTree
		row.WireSHA256 = proof.WireSHA256
		row.Files = proof.Files
		row.ContentBytes = proof.ContentBytes
		row.State = sourceReady
		row.ReservedUntil = earlier(now.Add(sourceStageLifetime), auth.deadline)
		return tx.Save(&row).Error
	})
}
func (b *Broker) beginSourceHandoff(ctx context.Context, auth sourceAuthorization, stage uuid.UUID, proof artifact.TransferProof) (time.Time, error) {
	var until time.Time
	e := b.trustedTx(ctx, func(tx *gorm.DB) error {
		row, now, e := b.activeSourceLocked(tx, auth, stage, sourceReady)
		if e != nil {
			return e
		}
		if receiptProof(row) != proof {
			return ErrDenied
		}
		until = earlier(now.Add(sourceStageLifetime), auth.deadline)
		row.State = sourceTransferring
		row.ReservedUntil = until
		return tx.Save(&row).Error
	})
	return until, e
}
func (b *Broker) finishSourceHandoff(ctx context.Context, auth sourceAuthorization, stage uuid.UUID, proof artifact.TransferProof) error {
	return b.trustedTx(ctx, func(tx *gorm.DB) error {
		row, now, e := b.activeSourceLocked(tx, auth, stage, sourceTransferring)
		if e != nil {
			return e
		}
		if receiptProof(row) != proof {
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
