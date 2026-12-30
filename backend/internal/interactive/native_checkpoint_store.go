package interactive

import (
	"bytes"
	"time"

	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
)

func checkpointRow(r NativeCheckpointRecord) model.InteractiveNativeCheckpoint {
	return model.InteractiveNativeCheckpoint{
		ExecutionID: r.Scope.Scope.ExecutionID, SessionID: r.Scope.Scope.SessionID, OwnerID: r.Scope.Scope.OwnerID,
		TeamID: r.Scope.Scope.TeamID, Fence: r.Scope.Scope.Fence, GrantGeneration: r.Scope.Generation,
		CheckpointID: r.CheckpointID, KeyID: r.KeyID, ContentTag: r.ContentTag,
		CreatedMillis: r.CreatedMillis, ExpiresMillis: r.ExpiresMillis,
		CipherBytes: int64(len(r.Ciphertext)), Ciphertext: bytes.Clone(r.Ciphertext),
	}
}

func checkpointRecord(row model.InteractiveNativeCheckpoint) (NativeCheckpointRecord, bool) {
	r := NativeCheckpointRecord{
		Scope: NativeScope{Scope: Scope{SessionID: row.SessionID, ExecutionID: row.ExecutionID,
			OwnerID: row.OwnerID, TeamID: row.TeamID, Fence: row.Fence}, Generation: row.GrantGeneration},
		CheckpointID: row.CheckpointID, KeyID: row.KeyID, ContentTag: row.ContentTag,
		CreatedMillis: row.CreatedMillis, ExpiresMillis: row.ExpiresMillis,
		Ciphertext: bytes.Clone(row.Ciphertext),
	}
	return r, row.CipherBytes == int64(len(row.Ciphertext)) && r.valid()
}

// PersistNativeCheckpointCandidate is a private storage primitive, not a
// Suspend operation. The caller must independently verify owner and
// runtime authorization and reserve the quiet checkpoint before invoking
// it in that same guarded transaction. An immutable candidate is never
// a stopped/reclaimed receipt or permission to resume. The trusted control
// can only insert/read it; no browser, worker or agent role is granted it.
//
// On an ambiguous response, retry only the same scope, checkpoint ID,
// expected native state and canonical content. Authenticate the winner,
// even across key rotation, without replacing ciphertext or extending
// expiry. A different candidate for this execution cannot win.
func (k *Keyring) PersistNativeCheckpointCandidate(tx *gorm.DB, raw []byte, x NativeCheckpointExpectation, now, expires time.Time, canaries [][]byte) (NativeCheckpointRecord, error) {
	if tx == nil || k == nil || !x.valid() {
		return NativeCheckpointRecord{}, ErrUnavailable
	}
	tx = tx.Session(&gorm.Session{Logger: logger.Default.LogMode(logger.Silent)})
	sealed, err := k.SealNativeCheckpoint(raw, x, now, expires, canaries)
	if err != nil {
		return NativeCheckpointRecord{}, err
	}
	row := checkpointRow(sealed)
	defer clear(row.Ciphertext)
	result := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&row)
	if result.Error != nil {
		clear(sealed.Ciphertext)
		return NativeCheckpointRecord{}, ErrUnavailable
	}
	if result.RowsAffected == 1 {
		return sealed, nil
	}
	clear(sealed.Ciphertext)
	var existing model.InteractiveNativeCheckpoint
	if err := tx.Where("execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ? AND fence = ? AND grant_generation = ? AND checkpoint_id = ?",
		x.Scope.Scope.ExecutionID, x.Scope.Scope.SessionID, x.Scope.Scope.OwnerID, x.Scope.Scope.TeamID, x.Scope.Scope.Fence, x.Scope.Generation, x.CheckpointID).Take(&existing).Error; err != nil {
		return NativeCheckpointRecord{}, ErrUnavailable
	}
	defer clear(existing.Ciphertext)
	retained, ok := checkpointRecord(existing)
	if !ok || !k.MatchesNativeCheckpoint(retained, raw, x, now, canaries) {
		clear(retained.Ciphertext)
		return NativeCheckpointRecord{}, ErrUnavailable
	}
	return retained, nil
}

// OpenStoredNativeCheckpointCandidate loads an exact authenticated
// candidate only. Caller must independently authorize the old immutable
// scope, the current user, and the fresh execution before delivering any
// plaintext. Caller owns the short-lived returned plaintext.
func (k *Keyring) OpenStoredNativeCheckpointCandidate(tx *gorm.DB, x NativeCheckpointExpectation, now time.Time, canaries [][]byte) ([]byte, error) {
	if tx == nil || k == nil || !x.valid() {
		return nil, ErrUnavailable
	}
	tx = tx.Session(&gorm.Session{Logger: logger.Default.LogMode(logger.Silent)})
	var row model.InteractiveNativeCheckpoint
	if err := tx.Where("execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ? AND fence = ? AND grant_generation = ? AND checkpoint_id = ?",
		x.Scope.Scope.ExecutionID, x.Scope.Scope.SessionID, x.Scope.Scope.OwnerID, x.Scope.Scope.TeamID, x.Scope.Scope.Fence, x.Scope.Generation, x.CheckpointID).Take(&row).Error; err != nil {
		return nil, ErrUnavailable
	}
	defer clear(row.Ciphertext)
	r, ok := checkpointRecord(row)
	defer clear(r.Ciphertext)
	if !ok {
		return nil, ErrUnavailable
	}
	return k.OpenNativeCheckpoint(r, x, now, canaries)
}
