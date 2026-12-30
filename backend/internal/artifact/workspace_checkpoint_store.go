package artifact

import (
	"bytes"
	"context"
	"time"

	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
)

func workspaceCheckpointRow(r WorkspaceCheckpointRecord) model.InteractiveWorkspaceCheckpoint {
	return model.InteractiveWorkspaceCheckpoint{ExecutionID: r.Scope.ExecutionID, SessionID: r.Scope.SessionID, OwnerID: r.Scope.OwnerID, TeamID: r.Scope.TeamID, Fence: r.Scope.Fence, GrantGeneration: r.Scope.GrantGeneration, CheckpointID: r.Scope.CheckpointID, KeyID: r.KeyID, CreatedMillis: r.CreatedMillis, ExpiresMillis: r.ExpiresMillis, CipherBytes: int64(len(r.Ciphertext)), Ciphertext: bytes.Clone(r.Ciphertext), ManifestBytes: int64(len(r.ManifestCiphertext)), ManifestCiphertext: bytes.Clone(r.ManifestCiphertext)}
}
func workspaceCheckpointRecord(row model.InteractiveWorkspaceCheckpoint) (WorkspaceCheckpointRecord, bool) {
	r := WorkspaceCheckpointRecord{Scope: WorkspaceCheckpointScope{SessionID: row.SessionID, ExecutionID: row.ExecutionID, OwnerID: row.OwnerID, TeamID: row.TeamID, Fence: row.Fence, GrantGeneration: row.GrantGeneration, CheckpointID: row.CheckpointID}, KeyID: row.KeyID, CreatedMillis: row.CreatedMillis, ExpiresMillis: row.ExpiresMillis, Ciphertext: bytes.Clone(row.Ciphertext), ManifestCiphertext: bytes.Clone(row.ManifestCiphertext)}
	return r, row.CipherBytes == int64(len(row.Ciphertext)) && row.ManifestBytes == int64(len(row.ManifestCiphertext)) && r.valid()
}
func lookupWorkspaceCheckpoint(tx *gorm.DB, x WorkspaceCheckpointExpectation) (model.InteractiveWorkspaceCheckpoint, error) {
	var row model.InteractiveWorkspaceCheckpoint
	e := tx.Take(&row, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ? AND fence = ? AND grant_generation = ? AND checkpoint_id = ?", x.Scope.ExecutionID, x.Scope.SessionID, x.Scope.OwnerID, x.Scope.TeamID, x.Scope.Fence, x.Scope.GrantGeneration, x.Scope.CheckpointID).Error
	return row, e
}

// PersistWorkspaceCheckpointCandidate writes an immutable encrypted full
// candidate. It is an inactive storage primitive: future trusted collector
// must establish and lock exact source authorization, positive no-writer
// receipt, native capture and collector proof before invoking it. No
// worker or browser role may access this table. An exact retry authenticates the
// previously saved complete frame and never overwrites or renews it.
func (c *WorkspaceCheckpointCipher) PersistWorkspaceCheckpointCandidate(ctx context.Context, tx *gorm.DB, source *GitHubSource, stopped Snapshot, x WorkspaceCheckpointExpectation, now, expires time.Time, l Limits, canaries [][]byte) (WorkspaceCheckpointRecord, error) {
	if tx == nil || c == nil {
		return WorkspaceCheckpointRecord{}, ErrArtifactDenied
	}
	tx = tx.WithContext(ctx).Session(&gorm.Session{Logger: logger.Default.LogMode(logger.Silent)})
	sealed, e := c.SealWorkspaceCheckpoint(ctx, source, stopped, x, now, expires, l, canaries)
	if e != nil {
		return WorkspaceCheckpointRecord{}, e
	}
	row := workspaceCheckpointRow(sealed)
	defer clear(row.Ciphertext)
	result := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&row)
	if result.Error != nil {
		clear(sealed.Ciphertext)
		return WorkspaceCheckpointRecord{}, ErrArtifactUnavailable
	}
	if result.RowsAffected == 1 {
		return sealed, nil
	}
	clear(sealed.Ciphertext)
	existing, e := lookupWorkspaceCheckpoint(tx, x)
	if e != nil {
		return WorkspaceCheckpointRecord{}, ErrArtifactConflict
	}
	defer clear(existing.Ciphertext)
	retained, ok := workspaceCheckpointRecord(existing)
	if !ok {
		clear(retained.Ciphertext)
		return WorkspaceCheckpointRecord{}, ErrArtifactConflict
	}
	// Seal already verified the independently expected complete transfer
	// proof, including canonical wire SHA-256. Authenticate the winner
	// against that same proof and freshly authorized base before return.
	raw, e := c.OpenWorkspaceCheckpoint(ctx, source, retained, x, now, l, canaries)
	clear(raw)
	if e != nil {
		clear(retained.Ciphertext)
		return WorkspaceCheckpointRecord{}, ErrArtifactConflict
	}
	return retained, nil
}

// OpenStoredWorkspaceCheckpointCandidate returns exact canonical bytes
// only after the caller has independently authorized old lineage and
// fresh destination execution. This is not a restoration or staging API.
func (c *WorkspaceCheckpointCipher) OpenStoredWorkspaceCheckpointCandidate(ctx context.Context, tx *gorm.DB, source *GitHubSource, x WorkspaceCheckpointExpectation, now time.Time, l Limits, canaries [][]byte) ([]byte, error) {
	if c == nil || tx == nil || !x.valid(l) {
		return nil, ErrArtifactDenied
	}
	tx = tx.WithContext(ctx).Session(&gorm.Session{Logger: logger.Default.LogMode(logger.Silent)})
	row, e := lookupWorkspaceCheckpoint(tx, x)
	if e != nil {
		return nil, ErrArtifactDenied
	}
	defer clear(row.Ciphertext)
	record, ok := workspaceCheckpointRecord(row)
	defer clear(record.Ciphertext)
	if !ok {
		return nil, ErrArtifactDenied
	}
	return c.OpenWorkspaceCheckpoint(ctx, source, record, x, now, l, canaries)
}
