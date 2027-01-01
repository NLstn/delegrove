package model

import (
	"bytes"
	"net/url"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestManagedSchemaPostgreSQL(t *testing.T) {
	dsn := os.Getenv("DELEGROVE_TEST_POSTGRES")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	base, err := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal("database open failed")
	}
	pool, _ := base.DB()
	defer pool.Close()
	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")
	schema := "managed_" + suffix
	reader := "managed_reader_" + suffix
	if e := base.Exec("CREATE SCHEMA " + schema).Error; e != nil {
		t.Fatal(e)
	}
	defer base.Exec("DROP SCHEMA " + schema + " CASCADE")
	if e := base.Exec("CREATE ROLE " + reader + " NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS").Error; e != nil {
		t.Fatal(e)
	}
	defer base.Exec("DROP ROLE " + reader)
	u, e := url.Parse(dsn)
	if e != nil {
		t.Fatal(e)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	db, e := gorm.Open(postgres.Open(u.String()), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if e != nil {
		t.Fatal("scoped DB open failed")
	}
	p, _ := db.DB()
	defer p.Close()
	if RequireManagedSchema(db) == nil {
		t.Fatal("unmigrated schema admitted")
	}
	// Two migration invocations serialize on the same scoped advisory lock.
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for range 2 {
		wg.Add(1)
		go func() { defer wg.Done(); errs <- MigrateManaged(db) }()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if e := RequireManagedSchema(db); e != nil {
		t.Fatal(e)
	}
	// A revision-33 upgrade creates only the private, empty pairing table.
	// No worker/control login is granted it, and older runtime binaries
	// reject the new revision. The migration is also repeatable.
	if e := db.Exec("DROP TABLE desktop_pairing_attempts").Error; e != nil {
		t.Fatal(e)
	}
	if e := db.Exec("UPDATE schema_revisions SET revision=33 WHERE id=1").Error; e != nil {
		t.Fatal(e)
	}
	if RequireManagedSchema(db) == nil {
		t.Fatal("revision 33 admitted")
	}
	if e := MigrateManaged(db); e != nil {
		t.Fatal(e)
	}
	if e := MigrateManaged(db); e != nil {
		t.Fatal(e)
	}
	var pairingCount int64
	if e := db.Model(&DesktopPairingAttempt{}).Count(&pairingCount).Error; e != nil || pairingCount != 0 {
		t.Fatal("invalid pairing migration", e)
	}
	var pairingRead bool
	if e := db.Raw("SELECT has_any_column_privilege(?, 'desktop_pairing_attempts', 'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(?, 'desktop_pairing_attempts', 'DELETE,TRUNCATE,TRIGGER')", reader, reader).Scan(&pairingRead).Error; e != nil || pairingRead {
		t.Fatal("pairing state exposed to reader", e)
	}
	// Revision 34 did not have the private shared owner-stream capacity table.
	if e := db.Exec("DROP TABLE owner_stream_leases").Error; e != nil {
		t.Fatal(e)
	}
	if e := db.Exec("UPDATE schema_revisions SET revision=34 WHERE id=1").Error; e != nil {
		t.Fatal(e)
	}
	if RequireManagedSchema(db) == nil {
		t.Fatal("revision 34 admitted")
	}
	if e := MigrateManaged(db); e != nil {
		t.Fatal(e)
	}
	if e := MigrateManaged(db); e != nil {
		t.Fatal(e)
	}
	var streams int64
	if e := db.Model(&OwnerStreamLease{}).Count(&streams).Error; e != nil || streams != 0 {
		t.Fatal("invalid stream lease migration", e)
	}
	var streamRead bool
	if e := db.Raw("SELECT has_any_column_privilege(?, 'owner_stream_leases', 'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(?, 'owner_stream_leases', 'DELETE,TRUNCATE,TRIGGER,MAINTAIN')", reader, reader).Scan(&streamRead).Error; e != nil || streamRead {
		t.Fatal("stream state exposed to reader", e)
	}
	// Reconstruct the revision-32 operational view and missing optional
	// timing columns. Upgrade must append fields to the view, preserve its
	// explicit SELECT grant and leave older measurements unknown.
	oldView := strings.Replace(operationsViewSQL, "      CASE WHEN u.adapter='kubernetes-workspace' AND u.reserved_at IS NOT NULL AND u.preclaim_check_micros BETWEEN 0 AND 3600000000 THEN (u.preclaim_check_micros/1000000.0)::double precision END AS preclaim_seconds,\n", "", 1)
	oldView = strings.Replace(oldView, "), preclaim_summary AS (\n    SELECT count(preclaim_seconds) AS preclaim_check_known,\n      percentile_cont(0.95) WITHIN GROUP (ORDER BY preclaim_seconds) AS preclaim_check_p95_seconds\n    FROM receipts\n)", ")", 1)
	oldView = strings.Replace(oldView, ",preclaim_summary.*", "", 1)
	oldView = strings.Replace(oldView, " CROSS JOIN preclaim_summary", "", 1)
	if strings.Contains(oldView, "preclaim") {
		t.Fatal("old view fixture still includes new timing")
	}
	for _, stmt := range []string{"DROP VIEW operator_operations", "ALTER TABLE worker_leases DROP COLUMN preclaim_check_micros", "ALTER TABLE execution_usage DROP COLUMN preclaim_check_micros", oldView, "REVOKE ALL ON operator_operations FROM PUBLIC", "GRANT SELECT ON operator_operations TO " + reader, "UPDATE schema_revisions SET revision=32 WHERE id=1"} {
		if e := db.Exec(stmt).Error; e != nil {
			t.Fatal(e)
		}
	}
	receipt := uuid.New()
	if e := db.Exec("INSERT INTO execution_usage (execution_id,session_id,owner_id,team_id,adapter,released_at,outcome,end_reason) VALUES (?,?,?,?,?,CURRENT_TIMESTAMP,?,?)", receipt, uuid.New(), uuid.New(), uuid.New(), WorkspaceAdapter, Succeeded, UsageCompleted).Error; e != nil {
		t.Fatal(e)
	}
	if e := MigrateManaged(db); e != nil {
		t.Fatal(e)
	}
	var retained ExecutionUsage
	if e := db.Take(&retained, "execution_id = ?", receipt).Error; e != nil || retained.PreclaimCheckMicros != nil {
		t.Fatal("old timing invented", e)
	}
	var snapshot OperationsSnapshot
	if e := db.Raw("SELECT * FROM operator_operations").Scan(&snapshot).Error; e != nil || snapshot.PreclaimCheckKnown != 0 || snapshot.PreclaimCheckP95Seconds != nil {
		t.Fatal("old view timing invented", e)
	}
	var viewGrant bool
	if e := db.Raw("SELECT has_table_privilege(?, 'operator_operations', 'SELECT')", reader).Scan(&viewGrant).Error; e != nil || !viewGrant {
		t.Fatal("view grant lost on upgrade", e)
	}
	if e := db.Exec("REVOKE SELECT ON operator_operations FROM " + reader).Error; e != nil {
		t.Fatal(e)
	}
	if e := db.Delete(&retained).Error; e != nil {
		t.Fatal(e)
	}
	// Recreate the prior schema's authorization state in this disposable
	// namespace, then upgrade it. A second migration cannot change its floor.
	if e := db.Migrator().DropTable(&AccessEpoch{}); e != nil {
		t.Fatal(e)
	}
	if e := db.Create(&AccessPolicy{ID: 1, Revision: 51}).Error; e != nil {
		t.Fatal(e)
	}
	if e := db.Exec("UPDATE schema_revisions SET revision=1 WHERE id=1").Error; e != nil {
		t.Fatal(e)
	}
	if RequireManagedSchema(db) == nil {
		t.Fatal("prior managed schema admitted")
	}
	if e := MigrateManaged(db); e != nil {
		t.Fatal(e)
	}
	if e := MigrateManaged(db); e != nil {
		t.Fatal(e)
	}
	scope := Scope{Owner: uuid.New(), Team: uuid.New()}
	if got, e := scope.AccessEpoch(db); e != nil || got != 52 {
		t.Fatalf("managed upgrade failed to fence old authorization: %d %v", got, e)
	}
	if e := RequireManagedSchema(db); e != nil {
		t.Fatal(e)
	}
	// Upgrade the previously qualified revision 2 without changing its
	// durable authorization epoch or manufacturing journal rows.
	if err := db.Migrator().DropTable(&InteractivePermission{}, &InteractiveCommand{}, &InteractiveEvent{}, &LegacyInteractiveCursor{}, &InteractiveCursor{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("UPDATE schema_revisions SET revision=2 WHERE id=1").Error; err != nil {
		t.Fatal(err)
	}
	if RequireManagedSchema(db) == nil {
		t.Fatal("revision 2 accepted before migration")
	}
	if err := MigrateManaged(db); err != nil {
		t.Fatal(err)
	}
	if got, err := scope.AccessEpoch(db); err != nil || got != 52 {
		t.Fatalf("journal migration moved existing fence: %d %v", got, err)
	}
	for _, table := range []any{&LegacyInteractiveCursor{}, &InteractiveCursor{}, &InteractiveEvent{}, &InteractiveCommand{}, &InteractivePermission{}} {
		if !db.Migrator().HasTable(table) {
			t.Fatal("private interactive journal table missing")
		}
		var count int64
		if err := db.Model(table).Count(&count).Error; err != nil || count != 0 {
			t.Fatal("migration manufactured private journal rows", err)
		}
	}
	// Emulate revision 3 with a retained encrypted event and nonzero
	// replay floor, then migrate to revision 4 without resetting either.
	if err := db.Migrator().DropTable(&InteractiveCommand{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("ALTER TABLE interactive_cursors DROP COLUMN last_command_sequence").Error; err != nil {
		t.Fatal(err)
	}
	sid := uuid.New()
	if err := db.Exec("INSERT INTO interactive_cursors (session_id,owner_id,team_id,last_sequence,replay_floor) VALUES (?,?,?,?,?)", sid, scope.Owner, scope.Team, 7, 3).Error; err != nil {
		t.Fatal(err)
	}
	event := InteractiveEvent{SessionID: sid, Sequence: 7, ExecutionID: uuid.New(), OwnerID: scope.Owner, TeamID: scope.Team, Fence: 1, KeyID: "fixture", SourceTag: strings.Repeat("a", 64), ContentTag: strings.Repeat("b", 64), CreatedMillis: 1, ExpiresMillis: 2, CipherBytes: 3, Ciphertext: []byte{1, 2, 3}}
	if err := db.Create(&event).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("UPDATE schema_revisions SET revision=3 WHERE id=1").Error; err != nil {
		t.Fatal(err)
	}
	if RequireManagedSchema(db) == nil {
		t.Fatal("revision 3 accepted before migration")
	}
	if err := MigrateManaged(db); err != nil {
		t.Fatal(err)
	}
	var c LegacyInteractiveCursor
	if err := db.Take(&c, "session_id = ?", sid).Error; err != nil || c.LastSequence != 7 || c.ReplayFloor != 3 || c.LastCommandSequence != 0 || c.OwnerID != scope.Owner || c.TeamID != scope.Team {
		t.Fatal("command migration changed event cursor", err)
	}
	var kept InteractiveEvent
	if err := db.Take(&kept, "session_id = ? AND sequence = ?", sid, 7).Error; err != nil || !reflect.DeepEqual(kept, event) {
		t.Fatal("command migration altered existing event", err)
	}
	if got, err := scope.AccessEpoch(db); err != nil || got != 52 {
		t.Fatalf("command migration moved existing fence: %d %v", got, err)
	}
	var commandCount int64
	if err := db.Model(&InteractiveCommand{}).Count(&commandCount).Error; err != nil || commandCount != 0 {
		t.Fatal("command migration fabricated rows", err)
	}
	// Revision 4 admitted commands must survive the additive pending
	// permission table migration with their encrypted input unchanged.
	if err := db.Migrator().DropTable(&InteractivePermission{}); err != nil {
		t.Fatal(err)
	}
	command := InteractiveCommand{SessionID: sid, ID: uuid.New(), Sequence: 1, ExecutionID: event.ExecutionID, OwnerID: scope.Owner, TeamID: scope.Team, Fence: 1, Kind: "SendMessage", KeyID: "fixture", PayloadTag: strings.Repeat("c", 64), CreatedMillis: 1, ExpiresMillis: 2, RetainUntilMillis: 3, CipherBytes: 3, Ciphertext: []byte{4, 5, 6}, State: "queued"}
	if err := db.Create(&command).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Model(&LegacyInteractiveCursor{}).Where("session_id = ?", sid).UpdateColumn("last_command_sequence", 1).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("UPDATE schema_revisions SET revision=4 WHERE id=1").Error; err != nil {
		t.Fatal(err)
	}
	if RequireManagedSchema(db) == nil {
		t.Fatal("revision 4 accepted before migration")
	}
	if err := MigrateManaged(db); err != nil {
		t.Fatal(err)
	}
	var keptCommand InteractiveCommand
	if err := db.Take(&keptCommand, "session_id = ? AND id = ?", sid, command.ID).Error; err != nil || !reflect.DeepEqual(command, keptCommand) {
		t.Fatal("permission migration altered existing command", err)
	}
	if err := db.Take(&c, "session_id = ?", sid).Error; err != nil || c.LastCommandSequence != 1 || c.LastSequence != 7 || c.ReplayFloor != 3 {
		t.Fatal("permission migration altered cursor", err)
	}
	if got, err := scope.AccessEpoch(db); err != nil || got != 52 {
		t.Fatal("permission migration moved access epoch", err)
	}
	var permissionCount int64
	if err := db.Model(&InteractivePermission{}).Count(&permissionCount).Error; err != nil || permissionCount != 0 {
		t.Fatal("permission migration fabricated rows", err)
	}
	// Emulate revision 5, with a legacy work allocation that has no
	// run-mode column and a retained private permission row. The mode
	// migration must not authorize interactive execution or mint grants.
	legacyWorkspace := ExecutionWorkspace{ExecutionID: uuid.New(), SessionID: sid, OwnerID: scope.Owner, TeamID: scope.Team, LaunchHolderID: uuid.New(), LaunchFence: 1, Binding: "sha256:" + strings.Repeat("a", 64), AccessRevision: 52, RepositoryCommit: strings.Repeat("b", 40), EnvironmentDigest: "sha256:" + strings.Repeat("c", 64), ResolutionDigest: "sha256:" + strings.Repeat("d", 64), AgentInputDigest: strings.Repeat("e", 64), AgentImage: "registry.example.test/runner@sha256:" + strings.Repeat("f", 64), AgentModelAlias: "fixture", PlanJSON: "{}", PlanDigest: strings.Repeat("a", 64), NamespaceUID: uuid.NewString(), ClaimName: "fixture"}
	if err := db.Create(&legacyWorkspace).Error; err != nil {
		t.Fatal(err)
	}
	permission := InteractivePermission{SessionID: sid, ID: uuid.New(), ExecutionID: event.ExecutionID, OwnerID: scope.Owner, TeamID: scope.Team, Fence: 1, KeyID: "fixture", SourceTag: strings.Repeat("e", 64), ContentTag: strings.Repeat("f", 64), CreatedMillis: 1, ExpiresMillis: 2, RetainUntilMillis: 3, CipherBytes: 3, Ciphertext: []byte{7, 8, 9}}
	if err := db.Create(&permission).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Migrator().DropTable(&InteractiveRuntimeGrant{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("ALTER TABLE execution_workspaces DROP COLUMN agent_run_mode").Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("UPDATE schema_revisions SET revision=5 WHERE id=1").Error; err != nil {
		t.Fatal(err)
	}
	if RequireManagedSchema(db) == nil {
		t.Fatal("revision 5 accepted before migration")
	}
	if err := MigrateManaged(db); err != nil {
		t.Fatal(err)
	}
	var keptWorkspace ExecutionWorkspace
	if err := db.Take(&keptWorkspace, "execution_id = ?", legacyWorkspace.ExecutionID).Error; err != nil || keptWorkspace.AgentRunMode != "" || keptWorkspace.AgentInputDigest != legacyWorkspace.AgentInputDigest || keptWorkspace.AgentImage != legacyWorkspace.AgentImage || keptWorkspace.LaunchFence != legacyWorkspace.LaunchFence {
		t.Fatal("legacy workspace mode or input changed", err)
	}
	var keptPermission InteractivePermission
	if err := db.Take(&keptPermission, "session_id = ? AND id = ?", sid, permission.ID).Error; err != nil || !reflect.DeepEqual(permission, keptPermission) {
		t.Fatal("mode migration altered permission ciphertext", err)
	}
	var grantCount int64
	if err := db.Model(&InteractiveRuntimeGrant{}).Count(&grantCount).Error; err != nil || grantCount != 0 {
		t.Fatal("mode migration fabricated runtime grants", err)
	}
	if got, err := scope.AccessEpoch(db); err != nil || got != 52 {
		t.Fatal("mode migration moved access epoch", err)
	}
	// Revision 6 runtime-grant evidence must survive the additive native
	// session checkpoint table without inventing a creation intent.
	grant := InteractiveRuntimeGrant{ExecutionID: legacyWorkspace.ExecutionID, SessionID: sid, OwnerID: scope.Owner, TeamID: scope.Team, Fence: 1, HolderID: legacyWorkspace.LaunchHolderID, PodID: uuid.New(), Installation: legacyWorkspace.Binding, InputDigest: legacyWorkspace.AgentInputDigest, PhasePlanDigest: legacyWorkspace.PlanDigest, CertificateDigest: strings.Repeat("a", 64), AccessEpoch: 52, Mode: "interactive-v1", Generation: uuid.New(), KeyID: "fixture", IssuedMillis: 1, ExpiresMillis: 2}
	if err := db.Create(&grant).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Migrator().DropTable(&InteractiveNativeSession{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("UPDATE schema_revisions SET revision=6 WHERE id=1").Error; err != nil {
		t.Fatal(err)
	}
	if RequireManagedSchema(db) == nil {
		t.Fatal("revision 6 accepted before migration")
	}
	if err := MigrateManaged(db); err != nil {
		t.Fatal(err)
	}
	var keptGrant InteractiveRuntimeGrant
	if err := db.Take(&keptGrant, "execution_id = ?", grant.ExecutionID).Error; err != nil || !reflect.DeepEqual(grant, keptGrant) {
		t.Fatal("native migration altered grant", err)
	}
	var nativeCount int64
	if err := db.Model(&InteractiveNativeSession{}).Count(&nativeCount).Error; err != nil || nativeCount != 0 {
		t.Fatal("migration fabricated native creation", err)
	}
	if err := db.Take(&c, "session_id = ?", sid).Error; err != nil || c.LastSequence != 7 || c.ReplayFloor != 3 || c.LastCommandSequence != 1 {
		t.Fatal("native migration reset cursor", err)
	}
	if got, err := scope.AccessEpoch(db); err != nil || got != 52 {
		t.Fatal("native migration changed epoch", err)
	}
	// Revision 7 grants had no model binding. Remove only additive
	// columns to exercise the exact revision-8 upgrade.
	for _, column := range []string{"ModelConnectionID", "ModelConnectionRevision", "ModelGenerationID", "ModelPolicyDigest", "ModelAlias"} {
		if err := db.Migrator().DropColumn(&InteractiveRuntimeGrant{}, column); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Exec("UPDATE schema_revisions SET revision=7 WHERE id=1").Error; err != nil {
		t.Fatal(err)
	}
	if RequireManagedSchema(db) == nil {
		t.Fatal("revision 7 accepted before migration")
	}
	if err := MigrateManaged(db); err != nil {
		t.Fatal(err)
	}
	if err := db.Take(&keptGrant, "execution_id = ?", grant.ExecutionID).Error; err != nil || !reflect.DeepEqual(grant, keptGrant) || keptGrant.ModelPin().Valid() {
		t.Fatal("migration fabricated inference authority", err)
	}
	// Revision 8 to 9 adds explicit private finish evidence and a
	// nonsecret worker-visible proof. No past task becomes finished.
	if err := db.Migrator().DropTable(&InteractiveFinish{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Migrator().DropTable(&InteractiveFinishProof{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("UPDATE schema_revisions SET revision=8 WHERE id=1").Error; err != nil {
		t.Fatal(err)
	}
	if RequireManagedSchema(db) == nil {
		t.Fatal("revision 8 accepted before migration")
	}
	if err := MigrateManaged(db); err != nil {
		t.Fatal(err)
	}
	var finishCount int64
	if err := db.Model(&InteractiveFinish{}).Count(&finishCount).Error; err != nil || finishCount != 0 {
		t.Fatal("migration fabricated owner finish", err)
	}
	var proofCount int64
	if err := db.Model(&InteractiveFinishProof{}).Count(&proofCount).Error; err != nil || proofCount != 0 {
		t.Fatal("legacy execution got positive finish proof", err)
	}
	// Revision 9 browsers remain signed in for ordinary operations.
	// Migration creates no management login for an old opaque cookie.
	if err := db.Exec("DROP VIEW management_login_sessions").Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("ALTER TABLE browser_sessions DROP COLUMN management_id").Error; err != nil {
		t.Fatal(err)
	}
	oldLogin := "fixture-opaque-cookie-digest"
	oldUser := uuid.New()
	if err := db.Exec("INSERT INTO browser_sessions (token_digest,user_id,session_version,expires_at) VALUES (?,?,?,?)", oldLogin, oldUser, 7, time.Now().Add(time.Hour)).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("UPDATE schema_revisions SET revision=9 WHERE id=1").Error; err != nil || RequireManagedSchema(db) == nil {
		t.Fatal("revision 9 accepted before migration", err)
	}
	for range 2 {
		if err := MigrateManaged(db); err != nil {
			t.Fatal(err)
		}
	}
	var legacy BrowserSession
	if err := db.Take(&legacy, "token_digest = ?", oldLogin).Error; err != nil || legacy.ManagementID != nil || legacy.UserID != oldUser || legacy.SessionVersion != 7 {
		t.Fatal("legacy login changed", err)
	}
	var fields []string
	if err := db.Raw("SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='management_login_sessions' ORDER BY ordinal_position").Scan(&fields).Error; err != nil || !reflect.DeepEqual(fields, []string{"id", "user_id", "session_version", "expires_at"}) {
		t.Fatal("management view fields differ", fields, err)
	}
	var loginCount int64
	if err := db.Raw("SELECT count(*) FROM management_login_sessions").Scan(&loginCount).Error; err != nil || loginCount != 0 {
		t.Fatal("legacy browser received attestation authority", err)
	}
	// Revision 10 has no suspended native checkpoint candidates.
	if e := db.Migrator().DropTable(&InteractiveNativeCheckpoint{}); e != nil {
		t.Fatal(e)
	}
	if e := db.Exec("UPDATE schema_revisions SET revision=10 WHERE id=1").Error; e != nil || RequireManagedSchema(db) == nil {
		t.Fatal("revision 10 accepted before migration", e)
	}
	for range 2 {
		if e := MigrateManaged(db); e != nil {
			t.Fatal(e)
		}
	}
	var checkpointCount int64
	if e := db.Model(&InteractiveNativeCheckpoint{}).Count(&checkpointCount).Error; e != nil || checkpointCount != 0 {
		t.Fatal("migration fabricated native checkpoint", e)
	}
	if e := db.Take(&keptGrant, "execution_id = ?", grant.ExecutionID).Error; e != nil || !reflect.DeepEqual(grant, keptGrant) {
		t.Fatal("checkpoint migration altered previous runtime grant", e)
	}
	if e := db.Take(&c, "session_id = ?", sid).Error; e != nil || c.LastSequence != 7 || c.ReplayFloor != 3 || c.LastCommandSequence != 1 {
		t.Fatal("checkpoint migration altered original journal cursor", e)
	}
	if got, e := scope.AccessEpoch(db); e != nil || got != 52 {
		t.Fatal("checkpoint migration changed authorization state", e)
	}
	// Revision 11's session-wide cursors must acquire an exact binding
	// from durable evidence only, without resetting their counters.
	legacyCursor := func() LegacyInteractiveCursor {
		return LegacyInteractiveCursor{SessionID: uuid.New(), OwnerID: scope.Owner, TeamID: scope.Team, LastSequence: 2, ReplayFloor: 1, LastCommandSequence: 3}
	}
	single, mixed, empty, foreign, stable, grantOnly := legacyCursor(), legacyCursor(), legacyCursor(), legacyCursor(), legacyCursor(), legacyCursor()
	stableID := uuid.New()
	stable.ExecutionID = &stableID
	stable.Fence = 7
	for _, v := range []*LegacyInteractiveCursor{&single, &mixed, &empty, &foreign, &stable, &grantOnly} {
		if e := db.Create(v).Error; e != nil {
			t.Fatal("cursor fixture", e)
		}
	}
	seed := func(c LegacyInteractiveCursor, seq int64, execution, owner uuid.UUID, fence int64) {
		tag := strings.ReplaceAll(uuid.NewString(), "-", "")
		row := InteractiveEvent{SessionID: c.SessionID, Sequence: seq, ExecutionID: execution, OwnerID: owner, TeamID: c.TeamID, Fence: fence, KeyID: "fixture", SourceTag: tag + tag, ContentTag: strings.Repeat("b", 64), CreatedMillis: 1, ExpiresMillis: 2, CipherBytes: 3, Ciphertext: []byte{1, 2, 3}}
		if e := db.Create(&row).Error; e != nil {
			t.Fatal("event fixture", e)
		}
	}
	singleID, mixedID, mixedOther := uuid.New(), uuid.New(), uuid.New()
	seed(single, 2, singleID, scope.Owner, 4)
	seed(mixed, 1, mixedID, scope.Owner, 4)
	seed(mixed, 2, mixedOther, scope.Owner, 5)
	seed(foreign, 2, uuid.New(), uuid.New(), 4)
	seed(stable, 2, uuid.New(), scope.Owner, 8)
	only := InteractiveRuntimeGrant{ExecutionID: uuid.New(), SessionID: grantOnly.SessionID, OwnerID: grantOnly.OwnerID, TeamID: grantOnly.TeamID, HolderID: uuid.New(), PodID: uuid.New(), Fence: 5, Installation: grant.Installation, InputDigest: grant.InputDigest, PhasePlanDigest: grant.PhasePlanDigest, CertificateDigest: grant.CertificateDigest, AccessEpoch: grant.AccessEpoch, Mode: "interactive-v1", Generation: uuid.New(), KeyID: grant.KeyID, IssuedMillis: 1, ExpiresMillis: 2}
	if e := db.Create(&only).Error; e != nil {
		t.Fatal("grant-only fixture", e)
	}

	if e := db.Exec("UPDATE schema_revisions SET revision=11 WHERE id=1").Error; e != nil || RequireManagedSchema(db) == nil {
		t.Fatal("revision 11 accepted before cursor binding migration", e)
	}
	if e := MigrateManaged(db); e != nil {
		t.Fatal("cursor binding migration failed", e)
	}
	checkCursor := func(before LegacyInteractiveCursor, id *uuid.UUID, fence int64) {
		t.Helper()
		var after LegacyInteractiveCursor
		if e := db.Take(&after, "session_id = ?", before.SessionID).Error; e != nil {
			t.Fatal(e)
		}
		before.ExecutionID = id
		before.Fence = fence
		if !reflect.DeepEqual(before, after) {
			t.Fatal("cursor bind moved scope or counters")
		}
	}
	checkCursor(single, &singleID, 4)
	checkCursor(stable, &stableID, 7)
	for _, v := range []LegacyInteractiveCursor{mixed, empty, foreign, grantOnly} {
		checkCursor(v, nil, 0)
	}
	// A later retention pass removing one mixed row cannot make a
	// previously quarantined cursor appear as an authorized segment.
	if e := db.Where("session_id = ? AND execution_id = ?", mixed.SessionID, mixedOther).Delete(&InteractiveEvent{}).Error; e != nil {
		t.Fatal(e)
	}
	if e := MigrateManaged(db); e != nil {
		t.Fatal(e)
	}
	checkCursor(mixed, nil, 0)
	checkCursor(single, &singleID, 4)
	// Revision 12 had bound cursors but no quiet suspend reservations.
	if e := db.Migrator().DropTable(&InteractiveSuspendIntent{}); e != nil {
		t.Fatal(e)
	}
	if e := db.Exec("UPDATE schema_revisions SET revision=12 WHERE id=1").Error; e != nil || RequireManagedSchema(db) == nil {
		t.Fatal("revision 12 accepted before suspend-intent migration", e)
	}
	for range 2 {
		if e := MigrateManaged(db); e != nil {
			t.Fatal(e)
		}
	}
	var suspendCount int64
	if e := db.Model(&InteractiveSuspendIntent{}).Count(&suspendCount).Error; e != nil || suspendCount != 0 {
		t.Fatal("migration fabricated suspend authority", e)
	}
	checkCursor(single, &singleID, 4)
	checkCursor(mixed, nil, 0)
	checkCursor(grantOnly, nil, 0)
	if e := db.Migrator().DropTable(&InteractiveWorkspaceCheckpoint{}); e != nil {
		t.Fatal(e)
	}
	if e := db.Exec("UPDATE schema_revisions SET revision=13 WHERE id=1").Error; e != nil || RequireManagedSchema(db) == nil {
		t.Fatal("revision 13 accepted before workspace checkpoint migration", e)
	}
	for range 2 {
		if e := MigrateManaged(db); e != nil {
			t.Fatal(e)
		}
	}
	var workspaceCheckpoints int64
	if e := db.Model(&InteractiveWorkspaceCheckpoint{}).Count(&workspaceCheckpoints).Error; e != nil || workspaceCheckpoints != 0 {
		t.Fatal("migration fabricated workspace checkpoint", e)
	}
	checkCursor(single, &singleID, 4)
	checkCursor(mixed, nil, 0)
	if e := db.Migrator().DropTable(&InteractiveSuspendStopProof{}); e != nil {
		t.Fatal(e)
	}
	if e := db.Exec("UPDATE schema_revisions SET revision=14 WHERE id=1").Error; e != nil || RequireManagedSchema(db) == nil {
		t.Fatal("revision 14 accepted before stop proof migration", e)
	}
	for range 2 {
		if e := MigrateManaged(db); e != nil {
			t.Fatal(e)
		}
	}
	var stopProofs int64
	if e := db.Model(&InteractiveSuspendStopProof{}).Count(&stopProofs).Error; e != nil || stopProofs != 0 {
		t.Fatal("migration fabricated stop authority", e)
	}
	checkCursor(single, &singleID, 4)
	checkCursor(mixed, nil, 0)
	if e := db.Migrator().DropTable(&InteractiveWorkspaceCheckpointProof{}); e != nil {
		t.Fatal(e)
	}
	if e := db.Exec("UPDATE schema_revisions SET revision=15 WHERE id=1").Error; e != nil || RequireManagedSchema(db) == nil {
		t.Fatal("revision 15 accepted before collection proof migration", e)
	}
	for range 2 {
		if e := MigrateManaged(db); e != nil {
			t.Fatal(e)
		}
	}
	var collectionProofs int64
	if e := db.Model(&InteractiveWorkspaceCheckpointProof{}).Count(&collectionProofs).Error; e != nil || collectionProofs != 0 {
		t.Fatal("migration fabricated collection proof", e)
	}
	checkCursor(single, &singleID, 4)
	checkCursor(mixed, nil, 0)
	// An older encrypted checkpoint has no recoverable manifest. A
	// migration adds empty fields but must not fabricate a new proof.
	legacyTree := InteractiveWorkspaceCheckpoint{ExecutionID: ID(), SessionID: ID(), OwnerID: ID(), TeamID: ID(), Fence: 1, GrantGeneration: ID(), CheckpointID: ID(), KeyID: "fixture", CreatedMillis: 1, ExpiresMillis: 2, CipherBytes: 1, Ciphertext: []byte{1}}
	if e := db.Create(&legacyTree).Error; e != nil {
		t.Fatal(e)
	}
	if e := db.Exec("UPDATE schema_revisions SET revision=16 WHERE id=1").Error; e != nil || RequireManagedSchema(db) == nil {
		t.Fatal("revision 16 accepted without manifest migration", e)
	}
	for range 2 {
		if e := MigrateManaged(db); e != nil {
			t.Fatal(e)
		}
	}
	var legacyReload InteractiveWorkspaceCheckpoint
	if e := db.Take(&legacyReload, "execution_id = ?", legacyTree.ExecutionID).Error; e != nil || legacyReload.ManifestBytes != 0 || len(legacyReload.ManifestCiphertext) != 0 {
		t.Fatal("migration fabricated manifest", e)
	}
	if e := db.Exec("UPDATE schema_revisions SET revision=17 WHERE id=1").Error; e != nil || RequireManagedSchema(db) == nil {
		t.Fatal("revision 17 accepted without verified suspension marker", e)
	}
	for range 2 {
		if e := MigrateManaged(db); e != nil {
			t.Fatal(e)
		}
	}
	var fabricated int64
	if e := db.Model(&ExecutionWorkspace{}).Where("suspend_verified_at IS NOT NULL OR suspend_receipt_tag <> ''").Count(&fabricated).Error; e != nil || fabricated != 0 {
		t.Fatal("migration fabricated pre-reclaim verification", e)
	}
	// Revision 18 -> 19: migration preserves a fully pruned, bound
	// cursor as well as an exact retained one. It must not synthesize
	// a segment for conflicting evidence or duplicate execution IDs.
	pruned := legacyCursor()
	prunedID := uuid.New()
	pruned.ExecutionID, pruned.Fence, pruned.ReplayFloor = &prunedID, 6, pruned.LastSequence
	conflict := legacyCursor()
	conflictID := uuid.New()
	conflict.ExecutionID, conflict.Fence = &conflictID, 3
	duplicateA, duplicateB := legacyCursor(), legacyCursor()
	duplicateID := uuid.New()
	duplicateA.ExecutionID, duplicateA.Fence = &duplicateID, 1
	duplicateB.ExecutionID, duplicateB.Fence = &duplicateID, 1
	for _, v := range []*LegacyInteractiveCursor{&pruned, &conflict, &duplicateA, &duplicateB} {
		if e := db.Create(v).Error; e != nil {
			t.Fatal(e)
		}
	}
	seed(conflict, 2, uuid.New(), scope.Owner, conflict.Fence)
	if e := db.Exec("UPDATE schema_revisions SET revision=18 WHERE id=1").Error; e != nil || RequireManagedSchema(db) == nil {
		t.Fatal("revision 18 accepted before segment migration", e)
	}
	if e := MigrateManaged(db); e != nil {
		t.Fatal(e)
	}
	checkSegment := func(v LegacyInteractiveCursor, execution uuid.UUID, fence int64) {
		t.Helper()
		var seg InteractiveCursor
		if e := db.Take(&seg, "session_id = ?", v.SessionID).Error; e != nil || seg.ExecutionID == nil || *seg.ExecutionID != execution || seg.Fence != fence || seg.OwnerID != v.OwnerID || seg.TeamID != v.TeamID || seg.Ordinal != 1 || seg.OriginSequence != 0 || seg.OriginCommandSequence != 0 || seg.PredecessorExecutionID != nil || seg.CheckpointID != nil || seg.LastSequence != v.LastSequence || seg.ReplayFloor != v.ReplayFloor || seg.LastCommandSequence != v.LastCommandSequence {
			t.Fatal("segment scope or watermarks changed", e)
		}
	}
	checkSegment(pruned, prunedID, 6)
	checkSegment(single, singleID, 4)
	for _, v := range []LegacyInteractiveCursor{mixed, empty, foreign, stable, grantOnly, conflict, duplicateA, duplicateB} {
		var count int64
		if e := db.Model(&InteractiveCursor{}).Where("session_id = ?", v.SessionID).Count(&count).Error; e != nil || count != 0 {
			t.Fatal("migration manufactured segment for ambiguous history", e)
		}
	}
	// Later removal of conflicting data does not cause a second migration
	// to reconsider quarantined histories; the committed revision is final.
	if e := db.Where("session_id = ?", conflict.SessionID).Delete(&InteractiveEvent{}).Error; e != nil {
		t.Fatal(e)
	}
	if e := MigrateManaged(db); e != nil {
		t.Fatal(e)
	}
	var count int64
	if e := db.Model(&InteractiveCursor{}).Where("session_id = ?", conflict.SessionID).Count(&count).Error; e != nil || count != 0 {
		t.Fatal("quarantined history rebound", e)
	}
	checkSegment(pruned, prunedID, 6)
	checkSegment(single, singleID, 4)
	if e := db.Model(&InteractiveCursor{}).Where("execution_id = ?", prunedID).Update("origin_sequence", 1).Error; e == nil {
		t.Fatal("root segment accepted a nonzero origin")
	}
	// Revision 19 -> 20 only adds private intent storage. No existing
	// checkpoint can be turned into resume authorization by migration.
	if e := db.Migrator().DropTable(&InteractiveResumeIntent{}); e != nil {
		t.Fatal(e)
	}
	if e := db.Exec("UPDATE schema_revisions SET revision=19 WHERE id=1").Error; e != nil || RequireManagedSchema(db) == nil {
		t.Fatal("revision 19 accepted before resume-intent migration", e)
	}
	for range 2 {
		if e := MigrateManaged(db); e != nil {
			t.Fatal(e)
		}
	}
	var resumeCount int64
	if e := db.Model(&InteractiveResumeIntent{}).Count(&resumeCount).Error; e != nil || resumeCount != 0 {
		t.Fatal("migration fabricated resume intent", e)
	}
	// Revision 20 -> 21 installs the non-claimable narrow preparation
	// function and revokes its default PUBLIC execute privilege in the
	// same migration transaction. Neither old state nor intent creates
	// a successor during migration.
	if e := db.Exec("DROP FUNCTION prepare_interactive_resume_execution(uuid,uuid,text)").Error; e != nil {
		t.Fatal(e)
	}
	if e := db.Exec("UPDATE schema_revisions SET revision=20 WHERE id=1").Error; e != nil || RequireManagedSchema(db) == nil {
		t.Fatal("revision 20 accepted before preparation function migration", e)
	}
	for range 2 {
		if e := MigrateManaged(db); e != nil {
			t.Fatal(e)
		}
	}
	var publicAllowed bool
	if e := db.Raw("SELECT has_function_privilege(?, 'prepare_interactive_resume_execution(uuid,uuid,text)', 'EXECUTE')", reader).Scan(&publicAllowed).Error; e != nil || publicAllowed {
		t.Fatal("function inherited PUBLIC execute", e)
	}
	var pendingCount int64
	if e := db.Model(&Execution{}).Where("status = ?", ResumePending).Count(&pendingCount).Error; e != nil || pendingCount != 0 {
		t.Fatal("migration prepared execution", e)
	}
	// Revision 21 -> 22 keeps the original source handoff proof intact,
	// and does not invent a restored frame/lineage for an ordinary stage.
	now := time.Now().UTC().Truncate(time.Microsecond)
	oldStage := SourceStageReceipt{ExecutionID: ID(), SessionID: ID(), OwnerID: scope.Owner, TeamID: scope.Team, HolderID: ID(), Fence: 1, Binding: "sha256:" + strings.Repeat("a", 64), StageID: ID(), ConnectionID: ID(), GenerationID: ID(), ConnectionRevision: 1, State: "handed_off", Attempts: 1, ReservedUntil: now, GitTree: strings.Repeat("b", 40), WireSHA256: strings.Repeat("c", 64), Files: 2, ContentBytes: 10, HandedOffAt: &now}
	if e := db.Create(&oldStage).Error; e != nil {
		t.Fatal(e)
	}
	if e := db.Exec("ALTER TABLE source_stage_receipts DROP COLUMN resume_predecessor_execution_id, DROP COLUMN resume_checkpoint_id, DROP COLUMN resume_intent_tag, DROP COLUMN restored_git_tree, DROP COLUMN restored_wire_sha256, DROP COLUMN restored_files, DROP COLUMN restored_content_bytes").Error; e != nil {
		t.Fatal(e)
	}
	if e := db.Exec("UPDATE schema_revisions SET revision=21 WHERE id=1").Error; e != nil || RequireManagedSchema(db) == nil {
		t.Fatal("revision 21 accepted before proof split", e)
	}
	for range 2 {
		if e := MigrateManaged(db); e != nil {
			t.Fatal(e)
		}
	}
	var stage SourceStageReceipt
	if e := db.Take(&stage, "execution_id = ?", oldStage.ExecutionID).Error; e != nil || stage.GitTree != oldStage.GitTree || stage.WireSHA256 != oldStage.WireSHA256 || stage.Files != oldStage.Files || stage.ContentBytes != oldStage.ContentBytes || stage.StageID != oldStage.StageID || stage.ResumePredecessorExecutionID != nil || stage.ResumeCheckpointID != nil || stage.ResumeIntentTag != "" || stage.RestoredGitTree != "" || stage.RestoredWireSHA256 != "" || stage.RestoredFiles != 0 || stage.RestoredContentBytes != 0 {
		t.Fatal("migration changed original source proof or manufactured restore lineage", e)
	}
	// Revision 22 -> 23 adds only the immutable delivery reservation
	// table: no historical execution gains a spent or positive receipt.
	if e := db.Exec("DROP TABLE interactive_resume_deliveries").Error; e != nil {
		t.Fatal(e)
	}
	if e := db.Exec("UPDATE schema_revisions SET revision=22 WHERE id=1").Error; e != nil || RequireManagedSchema(db) == nil {
		t.Fatal("old schema accepted without delivery reservation table", e)
	}
	for range 2 {
		if e := MigrateManaged(db); e != nil {
			t.Fatal(e)
		}
	}
	var deliveries int64
	if e := db.Model(&InteractiveResumeDelivery{}).Count(&deliveries).Error; e != nil || deliveries != 0 {
		t.Fatal("migration manufactured native delivery", e)
	}
	var publicDelivery bool
	if e := db.Raw("SELECT has_any_column_privilege(?, 'interactive_resume_deliveries', 'SELECT,INSERT,UPDATE,REFERENCES')", reader).Scan(&publicDelivery).Error; e != nil || publicDelivery {
		t.Fatal("native delivery exposed through PUBLIC", e)
	}
	// Revision 23 -> 24 adds the positive sender witness, not a
	// fabricated receipt. An already-spent reservation is preserved.
	spent := InteractiveResumeDelivery{ExecutionID: ID(), SessionID: ID(), OwnerID: scope.Owner, TeamID: scope.Team, Fence: 1, PredecessorExecutionID: ID(), CheckpointID: ID(), GrantGeneration: ID(), DeliveryID: ID(), IntentTag: strings.Repeat("a", 64), NativeContentTag: strings.Repeat("b", 64), InputDigest: strings.Repeat("c", 64), StageDigest: strings.Repeat("d", 64), WireSHA256: strings.Repeat("e", 64), WireBytes: 42, KeyID: "fixture", ReservedMillis: now.UnixMilli(), ExpiresMillis: now.Add(time.Second).UnixMilli(), DeliveryTag: strings.Repeat("f", 64)}
	if e := db.Create(&spent).Error; e != nil {
		t.Fatal(e)
	}
	if e := db.Exec("DROP TABLE interactive_resume_delivery_sents").Error; e != nil {
		t.Fatal(e)
	}
	if e := db.Exec("UPDATE schema_revisions SET revision=23 WHERE id=1").Error; e != nil || RequireManagedSchema(db) == nil {
		t.Fatal("old schema accepted without sent proof", e)
	}
	for range 2 {
		if e := MigrateManaged(db); e != nil {
			t.Fatal(e)
		}
	}
	var preserved InteractiveResumeDelivery
	if e := db.Take(&preserved, "execution_id = ?", spent.ExecutionID).Error; e != nil || preserved != spent {
		t.Fatal("spent reservation changed during migration", e)
	}
	var senders int64
	if e := db.Model(&InteractiveResumeDeliverySent{}).Count(&senders).Error; e != nil || senders != 0 {
		t.Fatal("migration manufactured sender evidence", e)
	}
	var publicSent bool
	if e := db.Raw("SELECT has_any_column_privilege(?, 'interactive_resume_delivery_sents', 'SELECT,INSERT,UPDATE,REFERENCES')", reader).Scan(&publicSent).Error; e != nil || publicSent {
		t.Fatal("sender evidence exposed through PUBLIC", e)
	}
	// Revision 24 -> 25 leaves spent and sent evidence unchanged and
	// cannot invent a native import proof for any earlier execution.
	witness := InteractiveResumeDeliverySent{ExecutionID: spent.ExecutionID, SessionID: spent.SessionID, OwnerID: spent.OwnerID, TeamID: spent.TeamID, Fence: spent.Fence, GrantGeneration: spent.GrantGeneration, CheckpointID: spent.CheckpointID, DeliveryID: spent.DeliveryID, DeliveryTag: spent.DeliveryTag, HeaderSHA256: strings.Repeat("1", 64), KeyID: "fixture", SentMillis: spent.ReservedMillis, ConfirmByMillis: spent.ReservedMillis + 1000, SentTag: strings.Repeat("2", 64)}
	if e := db.Create(&witness).Error; e != nil {
		t.Fatal(e)
	}
	if e := db.Exec("DROP TABLE interactive_resume_import_proofs").Error; e != nil {
		t.Fatal(e)
	}
	if e := db.Exec("UPDATE schema_revisions SET revision=24 WHERE id=1").Error; e != nil || RequireManagedSchema(db) == nil {
		t.Fatal("old schema accepted without import proof", e)
	}
	for range 2 {
		if e := MigrateManaged(db); e != nil {
			t.Fatal(e)
		}
	}
	var sentWitness InteractiveResumeDeliverySent
	if e := db.Take(&sentWitness, "execution_id = ?", spent.ExecutionID).Error; e != nil || sentWitness != witness {
		t.Fatal("sender evidence changed during migration", e)
	}
	var imports int64
	if e := db.Model(&InteractiveResumeImportProof{}).Count(&imports).Error; e != nil || imports != 0 {
		t.Fatal("migration manufactured native import proof", e)
	}
	var publicImport bool
	if e := db.Raw("SELECT has_any_column_privilege(?, 'interactive_resume_import_proofs', 'SELECT,INSERT,UPDATE,REFERENCES')", reader).Scan(&publicImport).Error; e != nil || publicImport {
		t.Fatal("import proof exposed through PUBLIC", e)
	}
	// Revision 25 -> 26 preserves the verified import proof, but cannot
	// manufacture positive initialized activation evidence.
	importProof := InteractiveResumeImportProof{ExecutionID: spent.ExecutionID, SessionID: spent.SessionID, OwnerID: spent.OwnerID, TeamID: spent.TeamID, Fence: spent.Fence, GrantGeneration: spent.GrantGeneration, CheckpointID: spent.CheckpointID, DeliveryID: spent.DeliveryID, DeliveryTag: spent.DeliveryTag, SentTag: witness.SentTag, HeaderSHA256: witness.HeaderSHA256, NativeContentTag: spent.NativeContentTag, ReExportSHA256: strings.Repeat("3", 64), ReExportBytes: 42, ImportedMillis: witness.SentMillis, KeyID: "fixture", ImportTag: strings.Repeat("4", 64)}
	if e := db.Create(&importProof).Error; e != nil {
		t.Fatal(e)
	}
	if e := db.Exec("DROP TABLE interactive_resume_activation_proofs").Error; e != nil {
		t.Fatal(e)
	}
	if e := db.Exec("UPDATE schema_revisions SET revision=25 WHERE id=1").Error; e != nil || RequireManagedSchema(db) == nil {
		t.Fatal("old schema accepted without activation proof", e)
	}
	for range 2 {
		if e := MigrateManaged(db); e != nil {
			t.Fatal(e)
		}
	}
	var preservedImport InteractiveResumeImportProof
	if e := db.Take(&preservedImport, "execution_id = ?", spent.ExecutionID).Error; e != nil || preservedImport != importProof {
		t.Fatal("import proof changed during migration", e)
	}
	var activations int64
	if e := db.Model(&InteractiveResumeActivationProof{}).Count(&activations).Error; e != nil || activations != 0 {
		t.Fatal("migration manufactured activation proof", e)
	}
	var publicActivation bool
	if e := db.Raw("SELECT has_any_column_privilege(?, 'interactive_resume_activation_proofs', 'SELECT,INSERT,UPDATE,REFERENCES')", reader).Scan(&publicActivation).Error; e != nil || publicActivation {
		t.Fatal("activation proof exposed through PUBLIC", e)
	}
	if e := db.Migrator().DropTable(&WorkspaceResumePlanPin{}); e != nil {
		t.Fatal(e)
	}
	if e := db.Exec("UPDATE schema_revisions SET revision=26 WHERE id=1").Error; e != nil || RequireManagedSchema(db) == nil {
		t.Fatal("old schema accepted without resume plan pin", e)
	}
	for range 2 {
		if e := MigrateManaged(db); e != nil {
			t.Fatal(e)
		}
	}
	var plans int64
	if e := db.Model(&WorkspaceResumePlanPin{}).Count(&plans).Error; e != nil || plans != 0 {
		t.Fatal("migration manufactured restored plan binding", e)
	}
	var publicPlan bool
	if e := db.Raw("SELECT has_any_column_privilege(?, 'workspace_resume_plan_pins', 'SELECT,INSERT,UPDATE,REFERENCES')", reader).Scan(&publicPlan).Error; e != nil || publicPlan {
		t.Fatal("plan binding exposed through PUBLIC", e)
	}

	if e := db.Exec("DROP FUNCTION admit_interactive_resume_execution(uuid,uuid,text)").Error; e != nil {
		t.Fatal(e)
	}
	if e := db.Migrator().DropTable(&WorkspaceResumeAdmission{}); e != nil {
		t.Fatal(e)
	}
	if e := db.Exec("UPDATE schema_revisions SET revision=27 WHERE id=1").Error; e != nil || RequireManagedSchema(db) == nil {
		t.Fatal("old schema accepted without admission", e)
	}
	for range 2 {
		if e := MigrateManaged(db); e != nil {
			t.Fatal(e)
		}
	}
	var admissions int64
	if e := db.Model(&WorkspaceResumeAdmission{}).Count(&admissions).Error; e != nil || admissions != 0 {
		t.Fatal("migration manufactured resume admission", e)
	}
	var publicAdmission bool
	if e := db.Raw("SELECT has_any_column_privilege(?, 'workspace_resume_admissions', 'SELECT,INSERT,UPDATE,REFERENCES') OR has_function_privilege(?, 'admit_interactive_resume_execution(uuid,uuid,text)', 'EXECUTE')", reader, reader).Scan(&publicAdmission).Error; e != nil || publicAdmission {
		t.Fatal("resume admission exposed to PUBLIC", e)
	}

	// Upgrade revision 28 to the dormant, private publication tables. No
	// old execution becomes a publication approval merely because it exists.
	if e := db.Migrator().DropTable(&PublicationOperation{}, &PublicationApproval{}); e != nil {
		t.Fatal(e)
	}
	if e := db.Exec("UPDATE schema_revisions SET revision=28 WHERE id=1").Error; e != nil || RequireManagedSchema(db) == nil {
		t.Fatal("revision 28 accepted without publication tables", e)
	}
	for range 2 {
		if e := MigrateManaged(db); e != nil {
			t.Fatal(e)
		}
	}
	for _, table := range []string{"publication_approvals", "publication_operations"} {
		var count int64
		if e := db.Table(table).Count(&count).Error; e != nil || count != 0 {
			t.Fatal("migration manufactured publication authority", e)
		}
		var public bool
		if e := db.Raw("SELECT has_any_column_privilege(?, ?, 'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(?, ?, 'DELETE,TRUNCATE,TRIGGER')", reader, table, reader, table).Scan(&public).Error; e != nil || public {
			t.Fatal("publication table exposed to PUBLIC", e)
		}
	}

	// The next migration adds only an empty private write journal. Retained
	// approvals and claims keep their exact identity, not a fabricated receipt.
	marker := PublicationApproval{RequestID: uuid.New(), ExecutionID: uuid.New(), SessionID: uuid.New(), OwnerID: scope.Owner, TeamID: scope.Team, IntentDigest: strings.Repeat("d", 64), IntentJSON: []byte(`{"synthetic":"migration witness"}`), CreatedMillis: 100, ExpiresMillis: 200}
	operationMarker := PublicationOperation{ExecutionID: marker.ExecutionID, RequestID: marker.RequestID, SessionID: marker.SessionID, OwnerID: marker.OwnerID, TeamID: marker.TeamID, IntentDigest: marker.IntentDigest, ClaimedMillis: 150}
	if e := db.Create(&marker).Error; e != nil {
		t.Fatal(e)
	}
	if e := db.Create(&operationMarker).Error; e != nil {
		t.Fatal(e)
	}
	if e := db.Migrator().DropTable(&PublicationStepReceipt{}, &PublicationStepIntent{}, &PublicationPlanPin{}); e != nil {
		t.Fatal(e)
	}
	if e := db.Exec("UPDATE schema_revisions SET revision=29 WHERE id=1").Error; e != nil || RequireManagedSchema(db) == nil {
		t.Fatal("revision 29 accepted without publication journal", e)
	}
	for range 2 {
		if e := MigrateManaged(db); e != nil {
			t.Fatal(e)
		}
	}
	for _, table := range []string{"publication_plan_pins", "publication_step_intents", "publication_step_receipts"} {
		var count int64
		if e := db.Table(table).Count(&count).Error; e != nil || count != 0 {
			t.Fatal("migration manufactured provider evidence", e)
		}
		var access bool
		if e := db.Raw("SELECT has_any_column_privilege(?, ?, 'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(?, ?, 'DELETE,TRUNCATE,TRIGGER')", reader, table, reader, table).Scan(&access).Error; e != nil || access {
			t.Fatal("publication journal exposed to PUBLIC", e)
		}
	}
	var preservedApproval PublicationApproval
	var preservedOperation PublicationOperation
	if e := db.Take(&preservedApproval, "request_id=?", marker.RequestID).Error; e != nil || preservedApproval.IntentDigest != marker.IntentDigest || !bytes.Equal(preservedApproval.IntentJSON, marker.IntentJSON) || preservedApproval.ExpiresMillis != marker.ExpiresMillis {
		t.Fatal("migration changed approval", e)
	}
	if e := db.Take(&preservedOperation, "execution_id=?", marker.ExecutionID).Error; e != nil || preservedOperation != operationMarker {
		t.Fatal("migration changed claim", e)
	}
	if CheckManagedRuntimeRole(db) == nil {
		t.Fatal("migration owner accepted as runtime")
	}
	if e := db.Exec("GRANT USAGE ON SCHEMA " + schema + " TO " + reader).Error; e != nil {
		t.Fatal(e)
	}
	if e := db.Exec("GRANT SELECT ON schema_revisions TO " + reader).Error; e != nil {
		t.Fatal(e)
	}
	defer db.Exec("REVOKE USAGE ON SCHEMA " + schema + " FROM " + reader)
	defer db.Exec("REVOKE SELECT ON schema_revisions FROM " + reader)
	if e := db.Transaction(func(tx *gorm.DB) error {
		if e := tx.Exec("SET LOCAL ROLE " + reader).Error; e != nil {
			return e
		}
		return RequireManagedSchema(tx)
	}); e != nil {
		t.Fatal("read-only API role cannot verify revision", e)
	}
	if e := db.Transaction(func(tx *gorm.DB) error {
		if e := tx.Exec("SET LOCAL ROLE " + reader).Error; e != nil {
			return e
		}
		return tx.Exec("UPDATE schema_revisions SET revision=999 WHERE id=1").Error
	}); e == nil {
		t.Fatal("reader changed marker")
	}
	if e := db.Exec("UPDATE schema_revisions SET revision=? WHERE id=1", ManagedSchemaRevision+1).Error; e != nil {
		t.Fatal(e)
	}
	if RequireManagedSchema(db) == nil || MigrateManaged(db) == nil {
		t.Fatal("future schema accepted or downgraded")
	}
	var revision schemaRevision
	if e := db.Take(&revision, 1).Error; e != nil || revision.Revision != ManagedSchemaRevision+1 {
		t.Fatal("future revision changed", e)
	}
}

func TestManagedSchemaRejectsSQLite(t *testing.T) {
	db, e := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if e != nil {
		t.Fatal(e)
	}
	if MigrateManaged(db) == nil || RequireManagedSchema(db) == nil {
		t.Fatal("managed migration accepted SQLite")
	}
}
