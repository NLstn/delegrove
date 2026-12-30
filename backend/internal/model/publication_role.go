package model

import (
	"errors"
	"gorm.io/gorm"
)

type PublicationRole string

const (
	PublicationApprover  PublicationRole = "approver"
	PublicationPublisher PublicationRole = "publisher"
)

// CheckPublicationRole verifies the exact effective database boundary for a
// trusted private publication actor. Both can read only qualified artifact
// evidence and active credential REFERENCES. The approver can insert only
// approvals; the publisher can insert only one-use claims. Neither can
// mutate or remove authorization evidence or read prompts, browser cookies,
// unrelated private journals, raw credentials or unrelated profiles.
// This is an accidental misconfiguration guard, not a proof against a
// malicious database owner. Provision a dedicated DB/schema and role.
func CheckPublicationRole(db *gorm.DB, role PublicationRole, expectedLogin string) error {
	denied := errors.New("dedicated exact publication PostgreSQL role required")
	if expectedLogin == "" || (role != PublicationApprover && role != PublicationPublisher) || checkManagedNonDDLRole(db) != nil {
		return denied
	}
	var same bool
	if e := db.Raw("SELECT current_user=?", expectedLogin).Scan(&same).Error; e != nil || !same {
		return denied
	}
	// Every column in the current dedicated schema is checked, including
	// unexpected new tables and effective column-level grants. No broad
	// schema SELECT or inherited role is accepted.
	var cols []struct {
		TableName, ColumnName                                                        string
		ReadAllowed, InsertAllowed, UpdateAllowed, ReferenceAllowed, MutationAllowed bool
	}
	e := db.Raw(`SELECT c.relname AS table_name,a.attname AS column_name,
 pg_catalog.has_column_privilege(current_user,c.oid,a.attnum,'SELECT') AS read_allowed,
 pg_catalog.has_column_privilege(current_user,c.oid,a.attnum,'INSERT') AS insert_allowed,
 pg_catalog.has_column_privilege(current_user,c.oid,a.attnum,'UPDATE') AS update_allowed,
 pg_catalog.has_column_privilege(current_user,c.oid,a.attnum,'REFERENCES') AS reference_allowed,
 pg_catalog.has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER,MAINTAIN') AS mutation_allowed
 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 JOIN pg_catalog.pg_attribute a ON a.attrelid=c.oid
 WHERE n.nspname=current_schema() AND c.relkind IN ('r','p','v','m','f') AND a.attnum>0 AND NOT a.attisdropped`).Scan(&cols).Error
	if e != nil || len(cols) == 0 {
		return denied
	}
	fullRead := map[string]bool{"schema_revisions": true, "access_epochs": true, "memberships": true, "connections": true, "vault_generations": true, "executions": true, "worker_leases": true, "external_workloads": true, "execution_workspaces": true, "workspace_phases": true, "source_stage_receipts": true, "execution_artifacts": true, "publication_approvals": true, "publication_operations": true, "management_login_sessions": true}
	privateSteps := map[string]bool{"publication_plan_pins": true, "publication_step_intents": true, "publication_step_receipts": true}
	if role == PublicationPublisher {
		for table := range privateSteps {
			fullRead[table] = true
		}
	}
	partialRead := map[string]map[string]bool{
		"access_policies": {"id": true, "revision": true},
		"users":           {"id": true, "suspended": true, "session_version": true},
		"sessions":        {"id": true, "owner_id": true, "team_id": true, "runner_mode": true, "repository_commit": true, "execution_binding": true, "repository": true, "status": true, "execution_adapter": true},
	}
	seen := map[string]bool{}
	for _, c := range cols {
		seen[c.TableName] = true
		wantRead := fullRead[c.TableName] || partialRead[c.TableName][c.ColumnName]
		wantInsert := (role == PublicationApprover && c.TableName == "publication_approvals") || (role == PublicationPublisher && (c.TableName == "publication_operations" || privateSteps[c.TableName]))
		wantUpdate := c.TableName == "access_policies" && c.ColumnName == "revision"
		if c.ReadAllowed != wantRead || c.InsertAllowed != wantInsert || c.UpdateAllowed != wantUpdate || c.ReferenceAllowed || c.MutationAllowed {
			return denied
		}
	}
	for table := range fullRead {
		if !seen[table] {
			return denied
		}
	}
	for table := range partialRead {
		if !seen[table] {
			return denied
		}
	}
	// None of the private schema's functions or sequences is required. In
	// particular the publication actors cannot invoke resume admission.
	var extra bool
	e = db.Raw(`SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname=current_schema() AND pg_catalog.has_function_privilege(current_user,p.oid,'EXECUTE'))
 OR EXISTS (SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=current_schema() AND c.relkind='S' AND pg_catalog.has_sequence_privilege(current_user,c.oid,'USAGE,SELECT,UPDATE'))`).Scan(&extra).Error
	if e != nil || extra {
		return denied
	}
	return nil
}
