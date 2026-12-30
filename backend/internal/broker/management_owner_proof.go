package broker

import (
	"time"

	"github.com/nlstn/delegrove/backend/internal/managementwire"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"gorm.io/gorm"
)

// This bridge is not a runtime proof. The verified source is the dedicated
// management mTLS attestation. Every locked owner operation rechecks the
// login, current database clock and exact installation of the pinned grant.
func managementOwnerProof(v managementwire.Verified, expectedPath string) interactiveOwnerProof {
	s := v.Scope()
	scope := runtimegrant.Scope{SessionID: s.SessionID, ExecutionID: s.ExecutionID, OwnerID: s.OwnerID, TeamID: s.TeamID, Fence: s.Fence}
	return interactiveOwnerProof{scope: scope, check: func(tx *gorm.DB) error {
		if tx == nil || !managementwire.ValidPath(expectedPath) || v.Path() != expectedPath || !v.CurrentAt(time.Now()) {
			return ErrDenied
		}
		var now time.Time
		if tx.Raw("SELECT clock_timestamp()").Scan(&now).Error != nil || !v.CurrentAt(now) {
			return ErrDenied
		}
		if model.CheckManagementLoginLocked(tx, v.LoginID(), model.Scope{Owner: s.OwnerID, Team: s.TeamID}, v.SessionVersion()) != nil {
			return ErrDenied
		}
		var count int64
		if tx.Model(&model.InteractiveRuntimeGrant{}).Where("execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ? AND fence = ? AND installation = ?", s.ExecutionID, s.SessionID, s.OwnerID, s.TeamID, s.Fence, v.Installation()).Count(&count).Error != nil || count != 1 {
			return ErrDenied
		}
		return nil
	}}
}
