package interactive

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

func acknowledged(r model.InteractiveCommand) model.InteractiveCommand {
	r.State = "acknowledged"
	r.ClaimedMillis = r.CreatedMillis
	r.AcknowledgedMillis = r.CreatedMillis + 1
	return r
}

func TestNativeCheckpointReconstructAdmittedPrompts(t *testing.T) {
	for _, pg := range []bool{false, true} {
		t.Run(fmt.Sprintf("postgres=%t", pg), func(t *testing.T) {
			db := checkpointStoreFixture(t, pg)
			k, root, scope, now := fixture(t)
			c := [][]byte{[]byte("synthetic-control-canary-1234567")}
			first, e := k.sealMessage(scope, InitialMessageID(scope), 1, now, now.Add(messageLife), "Original synthetic task")
			if e != nil {
				t.Fatal(e)
			}
			first = acknowledged(first)
			perm, e := k.sealReadPermission(scope, uuid.New(), now, now.Add(permissionLife), ReadPermission{RuntimeID: "per_fixture", Resources: []string{"marker.txt"}}, c)
			if e != nil {
				t.Fatal(e)
			}
			decision, e := k.sealPermissionDecision(scope, uuid.New(), 2, now, now.Add(messageLife), perm, "once")
			if e != nil {
				t.Fatal(e)
			}
			decision = acknowledged(decision)
			p := permissionModel(perm)
			p.DecisionID = &decision.ID
			last, e := k.sealMessage(scope, uuid.New(), 3, now.Add(5*time.Second), now.Add(5*time.Second+messageLife), "Follow-up synthetic task")
			if e != nil {
				t.Fatal(e)
			}
			last = acknowledged(last)
			for _, r := range []any{&first, &decision, &p, &last} {
				if e = db.Create(r).Error; e != nil {
					t.Fatal("fixture insert", e)
				}
			}
			readAt := now.Add(2 * time.Minute)
			expected := []CheckpointPrompt{{runtimeMessageID(first.ID), "Original synthetic task"}, {runtimeMessageID(last.ID), "Follow-up synthetic task"}}
			got, e := k.reconstructCheckpointPrompts(db, scope, 3, readAt)
			if e != nil || !reflect.DeepEqual(got.Prompts, expected) || got.RetainUntilMillis != first.RetainUntilMillis {
				t.Fatal("admitted history mismatch", e)
			}
			if _, e = k.openMessage(first, scope, readAt); !errors.Is(e, ErrUnavailable) {
				t.Fatal("expired delivery was re-enabled")
			}
			if _, e = k.openPermissionDecision(decision, scope, readAt, perm); !errors.Is(e, ErrUnavailable) {
				t.Fatal("expired permission re-enabled")
			}
			root.Active = "rotated"
			root.Keys["rotated"] = bytes.Repeat([]byte{27}, 32)
			rotated, e := NewKeyring(root)
			if e != nil {
				t.Fatal(e)
			}
			if got, e = rotated.reconstructCheckpointPrompts(db, scope, 3, readAt); e != nil || !reflect.DeepEqual(got.Prompts, expected) || got.RetainUntilMillis != first.RetainUntilMillis {
				t.Fatal("rotation lost exact admitted history", e)
			}
			delete(root.Keys, first.KeyID)
			retired, e := NewKeyring(root)
			if e != nil {
				t.Fatal(e)
			}
			if got, e = retired.reconstructCheckpointPrompts(db, scope, 3, readAt); !errors.Is(e, ErrUnavailable) || len(got.Prompts) != 0 {
				t.Fatal("retired key history opened")
			}
			for _, n := range []int64{0, 1, 2, 4, 129} {
				if got, e = k.reconstructCheckpointPrompts(db, scope, n, readAt); !errors.Is(e, ErrUnavailable) || len(got.Prompts) != 0 {
					t.Fatal("wrong high-water mark accepted", n, e)
				}
			}
			for _, bad := range []Scope{
				{scope.SessionID, uuid.New(), scope.OwnerID, scope.TeamID, scope.Fence},
				{scope.SessionID, scope.ExecutionID, uuid.New(), scope.TeamID, scope.Fence},
				{scope.SessionID, scope.ExecutionID, scope.OwnerID, uuid.New(), scope.Fence},
				{scope.SessionID, scope.ExecutionID, scope.OwnerID, scope.TeamID, scope.Fence + 1},
			} {
				if got, e = k.reconstructCheckpointPrompts(db, bad, 3, readAt); !errors.Is(e, ErrUnavailable) || len(got.Prompts) != 0 {
					t.Fatal("foreign history accepted", e)
				}
			}
			if got, e = k.reconstructCheckpointPrompts(db, scope, 3, now); !errors.Is(e, ErrUnavailable) || len(got.Prompts) != 0 {
				t.Fatal("future acknowledgements accepted")
			}
			if got, e = k.reconstructCheckpointPrompts(db, scope, 3, now.Add(7*24*time.Hour)); !errors.Is(e, ErrUnavailable) || len(got.Prompts) != 0 {
				t.Fatal("expired retention accepted")
			}
			rollback := errors.New("fixture rollback")
			denies := func(change func(*gorm.DB) error) {
				t.Helper()
				if e := db.Transaction(func(tx *gorm.DB) error {
					if e := change(tx); e != nil {
						return e
					}
					if got, e := k.reconstructCheckpointPrompts(tx, scope, 3, readAt); !errors.Is(e, ErrUnavailable) || len(got.Prompts) != 0 {
						t.Fatal("inconsistent history accepted", e)
					}
					return rollback
				}); !errors.Is(e, rollback) {
					t.Fatal("fixture mutation failed", e)
				}
			}
			denies(func(tx *gorm.DB) error { return tx.Delete(&last).Error })
			denies(func(tx *gorm.DB) error { return tx.Model(&last).Update("sequence", 4).Error })
			denies(func(tx *gorm.DB) error {
				return tx.Model(&last).Updates(map[string]any{"state": "queued", "claimed_millis": 0, "acknowledged_millis": 0}).Error
			})
			denies(func(tx *gorm.DB) error {
				return tx.Model(&last).Updates(map[string]any{"state": "claimed", "acknowledged_millis": 0}).Error
			})
			denies(func(tx *gorm.DB) error { return tx.Model(&last).Update("execution_id", uuid.New()).Error })
			denies(func(tx *gorm.DB) error { return tx.Model(&last).Update("fence", scope.Fence+1).Error })
			denies(func(tx *gorm.DB) error { return tx.Model(&p).Update("decision_id", nil).Error })
			denies(func(tx *gorm.DB) error { return tx.Delete(&p).Error })
			denies(func(tx *gorm.DB) error { return tx.Model(&p).Update("content_tag", fmt.Sprintf("%064d", 1)).Error })
			badPermission := bytes.Clone(p.Ciphertext)
			badPermission[len(badPermission)-1] ^= 1
			denies(func(tx *gorm.DB) error { return tx.Model(&p).Update("ciphertext", badPermission).Error })
			badCipher := bytes.Clone(last.Ciphertext)
			badCipher[len(badCipher)-1] ^= 1
			denies(func(tx *gorm.DB) error { return tx.Model(&last).Update("ciphertext", badCipher).Error })
			// An acknowledged first command must be the initial immutable
			// task identity, not just any valid encrypted user message.
			forged, e := k.sealMessage(scope, uuid.New(), 1, now, now.Add(messageLife), "Other task")
			if e != nil {
				t.Fatal(e)
			}
			forged = acknowledged(forged)
			denies(func(tx *gorm.DB) error {
				if e := tx.Delete(&first).Error; e != nil {
					return e
				}
				return tx.Create(&forged).Error
			})
			if got, e = k.reconstructCheckpointPrompts(db, scope, 3, readAt); e != nil || !reflect.DeepEqual(got.Prompts, expected) || got.RetainUntilMillis != first.RetainUntilMillis {
				t.Fatal("rollback lost original history", e)
			}
			var n int64
			if e = db.Model(&model.InteractiveCommand{}).Count(&n).Error; e != nil || n != 3 {
				t.Fatal("history changed by read")
			}
		})
	}
}

func TestNativeCheckpointAdmittedPromptBounds(t *testing.T) {
	db := checkpointStoreFixture(t, false)
	k, _, scope, now := fixture(t)
	put := func(n int64, text string) {
		t.Helper()
		id := uuid.New()
		if n == 1 {
			id = InitialMessageID(scope)
		}
		row, e := k.sealMessage(scope, id, n, now, now.Add(messageLife), text)
		if e != nil {
			t.Fatal(e)
		}
		row = acknowledged(row)
		if e = db.Create(&row).Error; e != nil {
			t.Fatal(e)
		}
	}
	for i := int64(1); i <= maxCheckpointPrompts; i++ {
		put(i, "synthetic")
	}
	if p, e := k.reconstructCheckpointPrompts(db, scope, maxCheckpointPrompts, now.Add(time.Minute)); e != nil || len(p.Prompts) != maxCheckpointPrompts {
		t.Fatal("valid prompt boundary denied", e)
	}
	put(maxCheckpointPrompts+1, "synthetic")
	if p, e := k.reconstructCheckpointPrompts(db, scope, maxCheckpointPrompts+1, now.Add(time.Minute)); !errors.Is(e, ErrUnavailable) || len(p.Prompts) != 0 {
		t.Fatal("prompt count exceeded checkpoint bound")
	}
	if e := db.Where("session_id = ?", scope.SessionID).Delete(&model.InteractiveCommand{}).Error; e != nil {
		t.Fatal(e)
	}
	for i := int64(1); i <= NativeCheckpointLimit/TextLimit; i++ {
		put(i, strings.Repeat("x", TextLimit))
	}
	if p, e := k.reconstructCheckpointPrompts(db, scope, NativeCheckpointLimit/TextLimit, now.Add(time.Minute)); e != nil || len(p.Prompts) != NativeCheckpointLimit/TextLimit {
		t.Fatal("valid byte boundary denied", e)
	}
	put(NativeCheckpointLimit/TextLimit+1, "y")
	if p, e := k.reconstructCheckpointPrompts(db, scope, NativeCheckpointLimit/TextLimit+1, now.Add(time.Minute)); !errors.Is(e, ErrUnavailable) || len(p.Prompts) != 0 {
		t.Fatal("prompt bytes exceeded checkpoint bound")
	}
}
