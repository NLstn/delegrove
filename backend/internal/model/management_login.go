package model

import (
	"errors"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
)

// ManagementLogin is the narrow private login projection. The identifier
// is not a bearer credential; only a verified management-service attestation
// may authorize its use. Never put this value in browser responses.
type ManagementLogin struct {
	ID             uuid.UUID `json:"-"`
	UserID         uuid.UUID `json:"-"`
	SessionVersion uint64    `json:"-"`
	ExpiresAt      time.Time `json:"-"`
}

var ErrManagementLogin = errors.New("current management login required")

// Managed migration only. The view owner can read the cookie digest table,
// but the control login receives SELECT only on this deliberately narrow
// view, never any privilege on browser_sessions. The filter excludes
// legacy sign-ins without manufacturing a new identity for them.
func migrateManagementLoginView(tx *gorm.DB) error {
	if err := tx.Exec(`CREATE OR REPLACE VIEW management_login_sessions WITH (security_barrier = true) AS
 SELECT management_id AS id, user_id, session_version, expires_at
 FROM browser_sessions WHERE management_id IS NOT NULL`).Error; err != nil {
		return err
	}
	return tx.Exec("REVOKE ALL ON management_login_sessions FROM PUBLIC").Error
}

// CheckManagementLoginLocked must run inside the same access-policy-locked
// transaction as privileged owner access (or inside a short standalone
// pre/post-check transaction with the same lock). The proof's authenticated
// owner and version must match the still-active login and account.
// A logout/replacement serializes on the same lock. DB time, not an
// attestation issuer's clock, determines absolute login expiration.
func CheckManagementLoginLocked(tx *gorm.DB, id uuid.UUID, scope Scope, version uint64) error {
	if tx == nil || tx.Dialector.Name() != "postgres" || id == uuid.Nil || scope.Local() || !scope.Valid() {
		return ErrManagementLogin
	}
	var count int64
	err := tx.Raw(`SELECT count(*) FROM management_login_sessions l JOIN users u ON u.id = l.user_id
 WHERE l.id = ? AND l.user_id = ? AND l.session_version = ? AND l.expires_at > clock_timestamp()
 AND u.session_version = l.session_version AND NOT u.suspended`, id, scope.Owner, version).Scan(&count).Error
	if err != nil || count != 1 || scope.CheckMembership(tx, false) != nil {
		return ErrManagementLogin
	}
	return nil
}
