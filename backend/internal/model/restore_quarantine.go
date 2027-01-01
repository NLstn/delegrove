package model

import (
	"errors"
	"strings"

	"gorm.io/gorm"
)

// The negative revision cannot be accepted by managed startup or migration.
// It is intentionally not an automatic unquarantine or recovery process.
const restoreQuarantineRevision = -1

var ErrRestoreQuarantined = errors.New("restored database quarantined; keep all runtime services stopped")

// Also gate legacy/unmanaged PostgreSQL startup if a managed-schema marker is
// present. An inaccessible or malformed existing marker fails closed.
func RequireNotQuarantined(db *gorm.DB) error {
	if db == nil {
		return ErrManagedSchema
	}
	if db.Dialector.Name() != "postgres" {
		return nil
	}
	var present bool
	if e := db.Raw(`SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=current_schema() AND c.relname='schema_revisions')`).Scan(&present).Error; e != nil {
		return ErrManagedSchema
	}
	if !present {
		return nil
	}
	var marker schemaRevision
	if e := db.Take(&marker, 1).Error; e != nil {
		return ErrManagedSchema
	}
	if marker.Revision <= 0 {
		return ErrRestoreQuarantined
	}
	return nil
}

type RestoreQuarantineResult struct {
	BrowserSessionsRetired  int64 `json:"browserSessionsRetired"`
	LoginAttemptsRetired    int64 `json:"loginAttemptsRetired"`
	DesktopPairingsRetired  int64 `json:"desktopPairingsRetired"`
	OwnerStreamsRetired     int64 `json:"ownerStreamsRetired"`
	AccountVersionsAdvanced int64 `json:"accountVersionsAdvanced"`
}

// QuarantineRestoredClone is a one-way offline recovery fence. It may target
// only an explicitly named newly provisioned restore database, not the live
// installation. It never asserts positive cleanup, deletes journal/usage,
// releases reservations, or proves that stale external grants were revoked.
func QuarantineRestoredClone(db *gorm.DB, database, schema string) (RestoreQuarantineResult, error) {
	var out RestoreQuarantineResult
	denied := errors.New("quarantine requires an isolated, exact restored clone and its managed schema owner")
	if db == nil || db.Dialector.Name() != "postgres" || !strings.HasPrefix(database, "delegrove_restore_clone_") || len(database) <= len("delegrove_restore_clone_") || schema == "" {
		return out, denied
	}
	err := db.Transaction(func(tx *gorm.DB) error {
		if e := tx.Exec("SELECT pg_advisory_xact_lock(hashtext('delegrove-managed-schema'), hashtext(current_schema()))").Error; e != nil {
			return denied
		}
		var valid bool
		e := tx.Raw(`SELECT current_database()=? AND current_schema()=? AND current_user=session_user AND NOT pg_is_in_recovery()
          AND EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n WHERE n.nspname=current_schema() AND pg_get_userbyid(n.nspowner)=current_user)
          AND NOT EXISTS (SELECT 1 FROM pg_stat_activity a WHERE a.datname=current_database() AND a.pid<>pg_backend_pid() AND a.backend_type='client backend')`, database, schema).Scan(&valid).Error
		if e != nil || !valid || RequireManagedSchema(tx) != nil {
			return denied
		}
		// Revocation is not a stop receipt. Maintain all durable credentials'
		// issuance/cleanup evidence and the exact uncertain publication journal.
		if e := AdvanceGlobalAccessEpoch(tx); e != nil {
			return denied
		}
		users := tx.Exec("UPDATE users SET session_version=session_version+1, access_reset_at=CURRENT_TIMESTAMP")
		if users.Error != nil {
			return denied
		}
		out.AccountVersionsAdvanced = users.RowsAffected
		browsers := tx.Exec("DELETE FROM browser_sessions")
		if browsers.Error != nil {
			return denied
		}
		out.BrowserSessionsRetired = browsers.RowsAffected
		attempts := tx.Exec("DELETE FROM login_attempts")
		if attempts.Error != nil {
			return denied
		}
		out.LoginAttemptsRetired = attempts.RowsAffected
		// Ephemeral connection-only state is not provider/worker evidence.
		// A restored clone must not retain old native pairing authorization.
		pairings := tx.Exec("DELETE FROM desktop_pairing_attempts")
		if pairings.Error != nil {
			return denied
		}
		out.DesktopPairingsRetired = pairings.RowsAffected
		streams := tx.Exec("DELETE FROM owner_stream_leases")
		if streams.Error != nil {
			return denied
		}
		out.OwnerStreamsRetired = streams.RowsAffected
		if e := tx.Create(&AccessEvent{Actor: "operator:restore-quarantine", Kind: "restore_quarantined", Revocation: true}).Error; e != nil {
			return denied
		}
		marker := tx.Model(&schemaRevision{}).Where("id=1 AND revision=?", ManagedSchemaRevision).Update("revision", restoreQuarantineRevision)
		if marker.Error != nil || marker.RowsAffected != 1 {
			return denied
		}
		return nil
	})
	if err != nil {
		return RestoreQuarantineResult{}, denied
	}
	return out, nil
}
