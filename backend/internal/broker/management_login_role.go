package broker

import (
	"errors"

	"gorm.io/gorm"
)

// CheckManagementLoginRole is an additional startup guard only for the
// dedicated private management listener. Ordinary one-shot control needs
// no login view access. A broad grant on the digest table, or a writable
// projection, is never accepted.
func CheckManagementLoginRole(db *gorm.DB, expectedRole string) error {
	denied := errors.New("dedicated read-only management login projection required")
	if CheckWorkspaceControlRole(db, expectedRole) != nil {
		return denied
	}
	var allowed bool
	if e := db.Raw(`SELECT has_table_privilege(current_user, 'management_login_sessions', 'SELECT')
 AND NOT has_any_column_privilege(current_user, 'management_login_sessions', 'INSERT,UPDATE,REFERENCES')
 AND NOT has_table_privilege(current_user, 'management_login_sessions', 'DELETE,TRUNCATE,TRIGGER')`).Scan(&allowed).Error; e != nil || !allowed {
		return denied
	}
	return nil
}
