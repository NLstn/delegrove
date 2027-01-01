package model

import (
	"errors"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// ManagedSchemaRevision is the deployment schema contract. Bump it with every
// incompatible or additive PostgreSQL model change after the pilot baseline.
// A migration job owns DDL; the API only reads the committed revision.
const ManagedSchemaRevision = 35

type schemaRevision struct {
	ID       int `gorm:"primaryKey;autoIncrement:false"`
	Revision int `gorm:"not null"`
}

var ErrManagedSchema = errors.New("managed PostgreSQL schema missing, incompatible, or unavailable; run the matching migration job")

// MigrateManaged is explicit and PostgreSQL-only. DDL and revision update
// share one transaction and a database/schema-scoped advisory lock. Never
// downgrade a database whose committed schema is newer than this binary.
func MigrateManaged(db *gorm.DB) error {
	if db == nil || db.Dialector.Name() != "postgres" {
		return ErrManagedSchema
	}
	return db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec("SELECT pg_advisory_xact_lock(hashtext('delegrove-managed-schema'), hashtext(current_schema()))").Error; err != nil {
			return ErrManagedSchema
		}
		previousRevision := 0
		if tx.Migrator().HasTable(&schemaRevision{}) {
			var current schemaRevision
			err := tx.Take(&current, 1).Error
			if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrManagedSchema
			}
			if err == nil && (current.Revision < 1 || current.Revision > ManagedSchemaRevision) {
				return ErrManagedSchema
			}
			if err == nil {
				previousRevision = current.Revision
			}
		}
		if err := migrate(tx); err != nil {
			return ErrManagedSchema
		}
		// Native pairing and shared stream capacity are managed PostgreSQL-only;
		// neither is exposed by OData.
		if err := tx.AutoMigrate(&DesktopPairingAttempt{}, &OwnerStreamLease{}); err != nil {
			return ErrManagedSchema
		}
		if err := tx.Exec("REVOKE ALL ON desktop_pairing_attempts, owner_stream_leases FROM PUBLIC").Error; err != nil {
			return ErrManagedSchema
		}
		// The private checkpoint tables remain unavailable to PUBLIC. The control
		// role has only the explicit independently checked grants.
		if err := tx.Exec("REVOKE ALL ON interactive_cursors, interactive_segment_cursors, interactive_native_checkpoints, interactive_suspend_intents, interactive_resume_intents, interactive_resume_deliveries, interactive_resume_delivery_sents, interactive_resume_import_proofs, interactive_resume_activation_proofs, interactive_workspace_checkpoints, interactive_suspend_stop_proofs, interactive_workspace_checkpoint_proofs, workspace_resume_plan_pins, workspace_resume_admissions, publication_approvals, publication_operations, publication_plan_pins, publication_step_intents, publication_step_receipts FROM PUBLIC").Error; err != nil {
			return ErrManagedSchema
		}
		// Perform the legacy binding exactly once; a later retention
		// pass must not make previously ambiguous data look unambiguous.
		if previousRevision < 12 {
			if err := bindLegacyInteractiveCursors(tx); err != nil {
				return ErrManagedSchema
			}
		}
		if previousRevision < 19 {
			if err := migrateInteractiveSegments(tx); err != nil {
				return ErrManagedSchema
			}
		}
		if err := migrateResumePreparation(tx); err != nil {
			return ErrManagedSchema
		}
		if err := migrateResumeAdmission(tx); err != nil {
			return ErrManagedSchema
		}
		if err := migrateManagementLoginView(tx); err != nil {
			return ErrManagedSchema
		}
		if err := migrateOperationsView(tx); err != nil {
			return ErrManagedSchema
		}
		if err := migrateOperatorAuditView(tx); err != nil {
			return ErrManagedSchema
		}
		if err := tx.AutoMigrate(&schemaRevision{}); err != nil {
			return ErrManagedSchema
		}
		if err := tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "id"}}, DoUpdates: clause.AssignmentColumns([]string{"revision"})}).Create(&schemaRevision{ID: 1, Revision: ManagedSchemaRevision}).Error; err != nil {
			return ErrManagedSchema
		}
		return nil
	})
}

func RequireManagedSchema(db *gorm.DB) error {
	if db == nil || db.Dialector.Name() != "postgres" {
		return ErrManagedSchema
	}
	var current schemaRevision
	if err := db.Take(&current, 1).Error; err != nil || current.Revision != ManagedSchemaRevision {
		return ErrManagedSchema
	}
	return nil
}

// CheckManagedRuntimeRole catches accidental reuse of migration/admin logins.
// This is an effective-privilege guard, not a substitute for provisioning a
// dedicated database/schema and separate direct grants as an operator.
func CheckManagedRuntimeRole(db *gorm.DB) error {
	if err := checkManagedNonDDLRole(db); err != nil {
		return err
	}
	if err := CheckPublicationTablesDenied(db); err != nil {
		return err
	}
	return CheckAuditViewDenied(db)
}

// The distinct publication roles use this same non-DDL identity check,
// followed by their own exact effective read/insert grant checks.
func checkManagedNonDDLRole(db *gorm.DB) error {
	if err := RequireManagedSchema(db); err != nil {
		return err
	}
	var acceptable bool
	err := db.Raw(`SELECT current_user = session_user AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
   AND NOT EXISTS (SELECT 1 FROM pg_auth_members WHERE member=pg_roles.oid)
   AND NOT has_database_privilege(current_user,current_database(),'CREATE')
   AND NOT has_schema_privilege(current_user,current_schema(),'CREATE')
   AND NOT has_any_column_privilege(current_user,'schema_revisions','INSERT,UPDATE,REFERENCES')
   AND NOT has_table_privilege(current_user,'schema_revisions','DELETE,TRUNCATE,TRIGGER')
   FROM pg_roles WHERE rolname=current_user`).Scan(&acceptable).Error
	if err != nil || !acceptable {
		return errors.New("managed runtime requires a dedicated non-DDL PostgreSQL role")
	}
	return nil
}

// CheckManagedManagementRole keeps the private interactive journal outside
// the browser-facing API role, even if a broad schema grant was applied.
// A future authorized replay path must use a distinct trusted service.
func CheckManagedManagementRole(db *gorm.DB) error {
	if err := CheckManagedRuntimeRole(db); err != nil {
		return err
	}
	var resumeAllowed bool
	if err := db.Raw("SELECT has_function_privilege(current_user, 'prepare_interactive_resume_execution(uuid,uuid,text)', 'EXECUTE') OR has_function_privilege(current_user, 'admit_interactive_resume_execution(uuid,uuid,text)', 'EXECUTE')").Scan(&resumeAllowed).Error; err != nil || resumeAllowed {
		return errors.New("managed management API must not prepare private resume executions")
	}
	for _, table := range []string{"interactive_cursors", "interactive_segment_cursors", "interactive_events", "interactive_commands", "interactive_permissions", "interactive_runtime_grants", "interactive_native_sessions", "interactive_finishes", "interactive_finish_proofs", "interactive_native_checkpoints", "interactive_suspend_intents", "interactive_resume_intents", "interactive_resume_deliveries", "interactive_resume_delivery_sents", "interactive_resume_import_proofs", "interactive_resume_activation_proofs", "workspace_resume_plan_pins", "workspace_resume_admissions", "interactive_suspend_stop_proofs", "interactive_workspace_checkpoints", "interactive_workspace_checkpoint_proofs", "management_login_sessions"} {
		var allowed bool
		if err := db.Raw(`SELECT has_any_column_privilege(current_user, ?, 'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user, ?, 'DELETE,TRUNCATE,TRIGGER')`, table, table).Scan(&allowed).Error; err != nil || allowed {
			return errors.New("managed management API must not have private interactive journal access")
		}
	}
	return nil
}
