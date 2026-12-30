package artifact

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"time"

	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
)

func (c *WorkspaceCheckpointCipher) workspaceCheckpointProof(r WorkspaceCheckpointRecord, x WorkspaceCheckpointExpectation) (model.InteractiveWorkspaceCheckpointProof, bool) {
	var p model.InteractiveWorkspaceCheckpointProof
	if c == nil || !r.valid() || r.Scope != x.Scope {
		return p, false
	}
	key, ok := c.receiptKeys[r.KeyID]
	if !ok {
		return p, false
	}
	// The expectation includes exact source/base/result transfer proof and
	// terminal/collector/reservation/native lineage. Authenticate the
	// immutable ciphertext and all AEAD associated data in a separate domain.
	mac := hmac.New(sha256.New, key)
	mac.Write(workspaceCheckpointAAD(r, x))
	mac.Write(r.Ciphertext)
	mac.Write(r.ManifestCiphertext)
	p = model.InteractiveWorkspaceCheckpointProof{ExecutionID: r.Scope.ExecutionID, SessionID: r.Scope.SessionID, OwnerID: r.Scope.OwnerID, TeamID: r.Scope.TeamID, Fence: r.Scope.Fence, GrantGeneration: r.Scope.GrantGeneration, CheckpointID: r.Scope.CheckpointID, KeyID: r.KeyID, CollectorDigest: x.CollectorDigest, TerminalDigest: x.TerminalDigest, ReservationTag: x.ReservationTag, NativeContentTag: x.NativeContentTag, ReceiptTag: hex.EncodeToString(mac.Sum(nil)), CreatedMillis: r.CreatedMillis, ExpiresMillis: r.ExpiresMillis}
	return p, true
}

// PersistProvenWorkspaceCheckpoint atomically inserts the encrypted
// candidate and its separate immutable collection receipt. The caller
// must establish the actual stopped collector and source authorization
// under the same enclosing transaction, including all expected evidence.
// No installed path calls this primitive yet. An ambiguous retry must
// authenticate and return the exact previously committed row.
func (c *WorkspaceCheckpointCipher) PersistProvenWorkspaceCheckpoint(ctx context.Context, tx *gorm.DB, source *GitHubSource, stopped Snapshot, x WorkspaceCheckpointExpectation, now, expires time.Time, l Limits, canaries [][]byte) (model.InteractiveWorkspaceCheckpointProof, error) {
	var out model.InteractiveWorkspaceCheckpointProof
	if c == nil || tx == nil {
		return out, ErrArtifactDenied
	}
	tx = tx.WithContext(ctx).Session(&gorm.Session{Logger: logger.Default.LogMode(logger.Silent)})
	e := tx.Transaction(func(inner *gorm.DB) error {
		r, e := c.PersistWorkspaceCheckpointCandidate(ctx, inner, source, stopped, x, now, expires, l, canaries)
		if e != nil {
			return e
		}
		defer clear(r.Ciphertext)
		expected, ok := c.workspaceCheckpointProof(r, x)
		if !ok {
			return ErrArtifactUnavailable
		}
		created := inner.Clauses(clause.OnConflict{DoNothing: true}).Create(&expected)
		if created.Error != nil {
			return ErrArtifactUnavailable
		}
		var durable model.InteractiveWorkspaceCheckpointProof
		if e = inner.Take(&durable, "execution_id = ?", r.Scope.ExecutionID).Error; e != nil || durable != expected {
			return ErrArtifactConflict
		}
		out = durable
		return nil
	})
	if e != nil {
		return model.InteractiveWorkspaceCheckpointProof{}, e
	}
	return out, nil
}

// OpenProvenWorkspaceCheckpoint independently opens only a matching
// authenticated retained ciphertext and receipt. Fresh owner/source and
// destination execution checks are still mandatory in the caller.
func (c *WorkspaceCheckpointCipher) OpenProvenWorkspaceCheckpoint(ctx context.Context, tx *gorm.DB, source *GitHubSource, x WorkspaceCheckpointExpectation, now time.Time, l Limits, canaries [][]byte) ([]byte, error) {
	if c == nil || tx == nil || !x.valid(l) {
		return nil, ErrArtifactDenied
	}
	tx = tx.WithContext(ctx).Session(&gorm.Session{Logger: logger.Default.LogMode(logger.Silent)})
	row, e := lookupWorkspaceCheckpoint(tx, x)
	if e != nil {
		return nil, ErrArtifactDenied
	}
	defer clear(row.Ciphertext)
	r, ok := workspaceCheckpointRecord(row)
	defer clear(r.Ciphertext)
	if !ok {
		return nil, ErrArtifactDenied
	}
	expected, ok := c.workspaceCheckpointProof(r, x)
	if !ok {
		return nil, ErrArtifactDenied
	}
	var got model.InteractiveWorkspaceCheckpointProof
	if e = tx.Take(&got, "execution_id = ?", r.Scope.ExecutionID).Error; e != nil || got != expected {
		return nil, ErrArtifactDenied
	}
	return c.OpenWorkspaceCheckpoint(ctx, source, r, x, now, l, canaries)
}
