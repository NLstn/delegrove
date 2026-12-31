package main

import (
	"bytes"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestAuditRequiresExplicitTarget(t *testing.T) {
	var out bytes.Buffer
	if e := run(nil, func(string) string { return "" }, &out); e == nil || out.Len() != 0 {
		t.Fatal("unconfirmed audit export accepted")
	}
}
func TestAuditExportActualRestrictedPostgres(t *testing.T) {
	dsn := os.Getenv("DELEGROVE_TEST_POSTGRES")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	config := &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)}
	base, e := gorm.Open(postgres.Open(dsn), config)
	if e != nil {
		t.Fatal(e)
	}
	pool, e := base.DB()
	if e != nil {
		t.Fatal(e)
	}
	defer pool.Close()
	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")
	schema, role := "audit_"+suffix, "audit_reader_"+suffix
	password := uuid.NewString()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	must(base.Exec("CREATE SCHEMA " + schema).Error)
	must(base.Exec("CREATE ROLE " + role + " LOGIN PASSWORD '" + password + "' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS").Error)
	defer func() {
		must(base.Exec("DROP SCHEMA " + schema + " CASCADE").Error)
		must(base.Exec("DROP ROLE " + role).Error)
	}()
	target, e := url.Parse(dsn)
	must(e)
	q := target.Query()
	q.Set("search_path", schema)
	target.RawQuery = q.Encode()
	db, e := gorm.Open(postgres.Open(target.String()), config)
	must(e)
	p, e := db.DB()
	must(e)
	defer p.Close()
	must(model.MigrateManaged(db))
	var database string
	must(db.Raw("SELECT current_database()").Scan(&database).Error)
	actor, owner, team, execution, session, request, command, permission := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	now := time.Now().UTC().Truncate(time.Millisecond)
	old := now.Add(-3 * time.Minute)
	recent := now.Add(-2 * time.Minute)
	millis := recent.UnixMilli()
	rawCanary := "private-audit-canary"
	add := func(v any) { t.Helper(); must(db.Create(v).Error) }
	add(&model.AccessEvent{Actor: actor.String(), UserID: &owner, TeamID: &team, Kind: "manual_role", Before: "member", After: "team_admin", CreatedAt: recent})
	add(&model.AccessEvent{Actor: "operator:" + rawCanary, UserID: &owner, Kind: "platform_role", Before: "platform_admin", After: "", Revocation: true, CreatedAt: recent})
	add(&model.AccessEvent{Actor: actor.String(), TeamID: &team, Kind: "team_quota", Before: "{}", After: "{\"safe_policy_label\":\"" + rawCanary + "\"}", CreatedAt: recent})
	add(&model.AccessEvent{Actor: rawCanary, Kind: rawCanary, Before: rawCanary, After: rawCanary, CreatedAt: recent})
	add(&model.AccessEvent{Actor: actor.String(), Kind: "manual_role", Before: "", After: "member", CreatedAt: now.Add(-31 * 24 * time.Hour)})
	add(&model.ExecutionWorkspace{ExecutionID: execution, SessionID: session, OwnerID: owner, TeamID: team, LaunchHolderID: uuid.New(), LaunchFence: 1, NamespaceUID: uuid.NewString(), ClaimName: rawCanary, PlanJSON: rawCanary})
	add(&model.WorkspaceCapabilityGrant{Digest: strings.Repeat("a", 64), ExecutionID: execution, HolderID: uuid.New(), Fence: 1, Generation: 1, Actor: "agent", Mode: "launch", PlanJSON: rawCanary, ProgressJSON: rawCanary, TokenRequestedAt: &old, TokenIssuedAt: &recent, RevokeRequestedAt: &recent, RevokedAt: &recent})
	add(&model.InteractiveCommand{SessionID: session, ID: command, Sequence: 1, ExecutionID: execution, OwnerID: owner, TeamID: team, Fence: 1, Kind: "PermissionOnce", KeyID: rawCanary, PayloadTag: strings.Repeat("b", 64), CreatedMillis: millis, ExpiresMillis: millis + 300000, RetainUntilMillis: millis + 300000, CipherBytes: int64(len(rawCanary)), Ciphertext: []byte(rawCanary), State: "acknowledged", ClaimedMillis: millis + 1, AcknowledgedMillis: millis + 2})
	add(&model.InteractivePermission{SessionID: session, ID: permission, ExecutionID: execution, OwnerID: owner, TeamID: team, Fence: 1, KeyID: rawCanary, SourceTag: strings.Repeat("c", 64), ContentTag: strings.Repeat("d", 64), CreatedMillis: millis, ExpiresMillis: millis + 300000, RetainUntilMillis: millis + 300000, CipherBytes: int64(len(rawCanary)), Ciphertext: []byte(rawCanary), DecisionID: &command})
	digest, plan, sha := strings.Repeat("e", 64), strings.Repeat("f", 64), strings.Repeat("a", 40)
	add(&model.PublicationApproval{RequestID: request, ExecutionID: execution, SessionID: session, OwnerID: owner, TeamID: team, IntentDigest: digest, IntentJSON: []byte(rawCanary), CreatedMillis: millis, ExpiresMillis: millis + 300000})
	add(&model.PublicationOperation{ExecutionID: execution, RequestID: request, SessionID: session, OwnerID: owner, TeamID: team, IntentDigest: digest, ClaimedMillis: millis + 1})
	for i, kind := range []string{"branch", "pull"} {
		ordinal := i + 1
		add(&model.PublicationStepIntent{ExecutionID: execution, Ordinal: ordinal, RequestID: request, OwnerID: owner, TeamID: team, PlanDigest: plan, Kind: kind, ExpectedSHA: sha, RequestDigest: digest, ReservedMillis: millis + 2})
		n := int64(0)
		if kind == "pull" {
			n = 7
		}
		add(&model.PublicationStepReceipt{ExecutionID: execution, Ordinal: ordinal, RequestID: request, OwnerID: owner, TeamID: team, PlanDigest: plan, Kind: kind, ExpectedSHA: sha, RequestDigest: digest, ObservedMillis: millis + 3, PullNumber: n})
	}
	// Deliberately unmatched receipt must never become an observed outcome.
	add(&model.PublicationStepReceipt{ExecutionID: execution, Ordinal: 3, RequestID: request, OwnerID: owner, TeamID: team, PlanDigest: plan, Kind: "pull", ExpectedSHA: sha, RequestDigest: digest, ObservedMillis: millis + 3, PullNumber: 9})
	must(db.Exec("GRANT USAGE ON SCHEMA " + schema + " TO " + role).Error)
	must(db.Exec("GRANT SELECT ON schema_revisions, operator_audit_events TO " + role).Error)
	target.User = url.UserPassword(role, password)
	auditDB, e := gorm.Open(postgres.Open(target.String()), config)
	must(e)
	auditPool, e := auditDB.DB()
	must(e)
	defer auditPool.Close()
	must(model.CheckAuditExportRole(auditDB, role))
	if model.CheckAuditViewDenied(auditDB) == nil || model.CheckManagedRuntimeRole(auditDB) == nil {
		t.Fatal("normal runtime accepted audit view privileges")
	}
	get := func(key string) string {
		if key == "OPERATOR_AUDIT_DATABASE_URL" {
			return target.String()
		}
		return ""
	}
	args := []string{"--confirm-export", "--database", database, "--schema", schema, "--login", role, "--from", old.Add(-time.Second).Format(time.RFC3339Nano), "--through", now.Add(-time.Minute).Format(time.RFC3339Nano)}
	var output bytes.Buffer
	must(run(args, get, &output))
	if strings.Contains(output.String(), rawCanary) || strings.Contains(output.String(), sha) || strings.Contains(output.String(), digest) {
		t.Fatal("private raw data in audit export")
	}
	var result auditExport
	must(json.Unmarshal(output.Bytes(), &result))
	if result.SchemaVersion != 1 || len(result.Events) != 16 {
		t.Fatalf("expected 16 exact durable records, got %d", len(result.Events))
	}
	kinds := map[string]int{}
	for _, r := range result.Events {
		kinds[r.EventKind]++
		if r.EventKind == "manual_role" && (r.ActorID == nil || *r.ActorID != actor || r.NewState == nil || *r.NewState != "team_admin") {
			t.Fatal("missing account role correlation")
		}
		if r.EventKind == "platform_role" && (r.ActorType != "operator" || r.ActorID != nil || r.Revocation == nil || !*r.Revocation) {
			t.Fatal("operator identity not minimized")
		}
		if r.EventKind == "team_quota" && (r.BeforeDigest == nil || r.AfterDigest == nil || *r.BeforeDigest == *r.AfterDigest) {
			t.Fatal("policy change digest missing")
		}
		if r.EventKind == "draft_observed" && (r.DraftNumber == nil || *r.DraftNumber != 7) {
			t.Fatal("unmatched draft was reported")
		}
	}
	for _, kind := range []string{"manual_role", "platform_role", "team_quota", "other_access_change", "grant_requested", "grant_issued", "grant_revoke_requested", "grant_revoked", "decision_recorded", "decision_acknowledged", "approval_recorded", "approval_claimed", "branch_intended", "draft_intended", "branch_observed", "draft_observed"} {
		if kinds[kind] != 1 {
			t.Fatal("missing or duplicate", kind, kinds[kind])
		}
	}
	output.Reset()
	if e := run(append(append([]string{}, args...), "--max-records", "1"), get, &output); e == nil || output.Len() != 0 {
		t.Fatal("oversized export was partially returned")
	}
	bad := append([]string{}, args...)
	bad[4] = "wrong-schema"
	if e := run(bad, get, &output); e == nil || output.Len() != 0 {
		t.Fatal("wrong target accepted")
	}
	// Broad privilege is denied even when not needed by this query.
	must(db.Exec("GRANT SELECT (prompt) ON sessions TO " + role).Error)
	if e := run(args, get, &output); e == nil || output.Len() != 0 {
		t.Fatal("broad reader admitted")
	}
	must(db.Exec("REVOKE SELECT (prompt) ON sessions FROM " + role).Error)
	if binary := os.Getenv("DELEGROVE_TEST_AUDIT_BINARY"); binary != "" {
		cmd := exec.CommandContext(t.Context(), binary, args...)
		cmd.Env = append(os.Environ(), "OPERATOR_AUDIT_DATABASE_URL="+target.String())
		raw, e := cmd.Output()
		must(e)
		var exact auditExport
		must(json.Unmarshal(raw, &exact))
		if len(exact.Events) != len(result.Events) || strings.Contains(string(raw), rawCanary) {
			t.Fatal("compiled export differs")
		}
	}
}
