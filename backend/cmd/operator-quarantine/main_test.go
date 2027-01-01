package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestQuarantineRequiresConfirmation(t *testing.T) {
	var out bytes.Buffer
	if e := run(nil, func(string) string { return "" }, &out); e == nil || out.Len() != 0 {
		t.Fatal("unconfirmed fence attempted")
	}
}

func TestDisposableBackupRestoreQuarantine(t *testing.T) {
	dsn := os.Getenv("DELEGROVE_TEST_POSTGRES")
	dump, restore := os.Getenv("DELEGROVE_TEST_PG_DUMP"), os.Getenv("DELEGROVE_TEST_PG_RESTORE")
	if dsn == "" || dump == "" || restore == "" {
		t.Skip("requires disposable PostgreSQL and matching pg_dump/pg_restore")
	}
	cfg := &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)}
	base, e := gorm.Open(postgres.Open(dsn), cfg)
	if e != nil {
		t.Fatal(e)
	}
	p, e := base.DB()
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")
	source, clone := "delegrove_restore_source_"+suffix, "delegrove_restore_clone_"+suffix
	for _, name := range []string{source, clone} {
		must(base.Exec("CREATE DATABASE " + name).Error)
		defer func(name string) { must(base.Exec("DROP DATABASE " + name + " WITH (FORCE)").Error) }(name)
	}
	target, e := url.Parse(dsn)
	must(e)
	sourceURL, cloneURL := *target, *target
	sourceURL.Path = "/" + source
	cloneURL.Path = "/" + clone
	open := func(u url.URL) (*gorm.DB, func()) {
		db, e := gorm.Open(postgres.Open(u.String()), cfg)
		must(e)
		p, e := db.DB()
		must(e)
		p.SetMaxOpenConns(1)
		return db, func() { must(p.Close()) }
	}
	src, closeSrc := open(sourceURL)
	defer closeSrc()
	must(src.Exec("CREATE SCHEMA restored").Error)
	q := sourceURL.Query()
	q.Set("search_path", "restored")
	sourceURL.RawQuery = q.Encode()
	q = cloneURL.Query()
	q.Set("search_path", "restored")
	cloneURL.RawQuery = q.Encode()
	src2, closeSrc2 := open(sourceURL)
	defer closeSrc2()
	must(model.MigrateManaged(src2))
	u, team, execution, session := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	now := time.Now().UTC()
	must(src2.Create(&model.AccessPolicy{ID: 1}).Error)
	must(src2.Transaction(func(tx *gorm.DB) error { return model.AdvanceGlobalAccessEpoch(tx) }))
	must(src2.Create(&model.User{ID: u, Issuer: "https://fixture.example.test", Subject: "synthetic", Email: "fixture@example.test", SessionVersion: 3}).Error)
	must(src2.Create(&model.BrowserSession{TokenDigest: "synthetic-cookie", UserID: u, SessionVersion: 3, ExpiresAt: now.Add(time.Hour)}).Error)
	must(src2.Create(&model.LoginAttempt{TokenDigest: "synthetic-login", State: "synthetic", Nonce: "synthetic", Verifier: "synthetic", ExpiresAt: now.Add(time.Hour)}).Error)
	must(src2.Create(&model.InferenceTicket{Digest: strings.Repeat("a", 64), OwnerID: u, TeamID: team, ExecutionID: execution, SessionID: session, ExpiresAt: now.Add(time.Hour)}).Error)
	must(src2.Create(&model.WorkerLease{ExecutionID: execution, SessionID: session, HolderID: uuid.New(), Fence: 1, Phase: "executing", ExpiresAt: now.Add(time.Hour), Deadline: now.Add(time.Hour)}).Error)
	must(src2.Create(&model.PublicationApproval{RequestID: uuid.New(), ExecutionID: execution, SessionID: session, OwnerID: u, TeamID: team, IntentDigest: strings.Repeat("b", 64), IntentJSON: []byte("synthetic intent"), CreatedMillis: now.UnixMilli(), ExpiresMillis: now.Add(time.Minute).UnixMilli()}).Error)
	// Disposable opaque payloads simulate a historical database copy. These
	// are not authenticated envelopes and never enter a result/restore API.
	// This fixture verifies the storage/backup boundary, not a production
	// deletion predicate.
	retainedKey := "synthetic-retired-key"
	expiredAt := now.Add(-time.Hour).UnixMilli()
	payload := []byte{1, 2, 3, 4}
	must(src2.Create(&model.ExecutionArtifact{ExecutionID: execution, SessionID: session, OwnerID: u, TeamID: team, KeyID: retainedKey, CreatedMillis: expiredAt - 1000, ExpiresMillis: expiredAt, Ciphertext: payload}).Error)
	native := model.InteractiveNativeCheckpoint{ExecutionID: execution, SessionID: session, OwnerID: u, TeamID: team, Fence: 1, GrantGeneration: uuid.New(), CheckpointID: uuid.New(), KeyID: retainedKey, ContentTag: strings.Repeat("c", 64), CreatedMillis: expiredAt - 1000, ExpiresMillis: expiredAt, CipherBytes: int64(len(payload)), Ciphertext: payload}
	must(src2.Create(&native).Error)
	must(src2.Create(&model.InteractiveWorkspaceCheckpoint{ExecutionID: execution, SessionID: session, OwnerID: u, TeamID: team, Fence: 1, GrantGeneration: native.GrantGeneration, CheckpointID: native.CheckpointID, KeyID: retainedKey, CreatedMillis: native.CreatedMillis, ExpiresMillis: native.ExpiresMillis, CipherBytes: int64(len(payload)), Ciphertext: payload}).Error)
	assertPayloadCopies := func(db *gorm.DB, want int64) {
		t.Helper()
		for _, v := range []any{&model.ExecutionArtifact{}, &model.InteractiveNativeCheckpoint{}, &model.InteractiveWorkspaceCheckpoint{}} {
			var n int64
			must(db.Model(v).Where("execution_id=? AND key_id=?", execution, retainedKey).Count(&n).Error)
			if n != want {
				t.Fatal("unexpected retained payload copies", n, want)
			}
		}
	}
	assertPayloadCopies(src2, 1)
	pairing := model.DesktopPairingAttempt{ID: uuid.New(), SessionID: session, SocketDigest: strings.Repeat("d", 64), CodeDigest: strings.Repeat("e", 64), ExpiresAt: now.Add(time.Minute)}
	must(src2.Create(&pairing).Error)
	must(src2.Create(&model.OwnerStreamLease{OwnerID: u, HolderID: uuid.New(), ExpiresAt: now.Add(time.Minute)}).Error)

	scope := model.Scope{Owner: u, Team: team}
	oldEpoch, e := scope.AccessEpoch(src2)
	must(e)
	// PostgreSQL tool DB names are generated by this fixture; never a supplied
	// production database. Pass the DSN in process environment, not argv.
	archive := filepath.Join(t.TempDir(), "synthetic.dump")
	cmd := func(binary string, u url.URL, args ...string) {
		c := exec.CommandContext(t.Context(), binary, args...)
		password, _ := u.User.Password()
		c.Env = append(os.Environ(), "PGHOST="+u.Hostname(), "PGPORT="+u.Port(), "PGUSER="+u.User.Username(), "PGPASSWORD="+password, "PGDATABASE="+strings.TrimPrefix(u.Path, "/"), "PGSSLMODE=disable")
		if e := c.Run(); e != nil {
			t.Fatal("disposable PostgreSQL backup/restore failed", e)
		}
	}
	start := time.Now()
	cmd(dump, sourceURL, "--format=custom", "--schema=restored", "--no-owner", "--no-acl", "--file="+archive)
	dumpTime := time.Since(start)
	// Delete only the three exact opaque fixture rows in the generated
	// disposable source database. This is intentionally NOT an operator
	// workflow or a claim that active/unknown lineage may be purged.
	must(src2.Transaction(func(tx *gorm.DB) error {
		for _, v := range []any{&model.ExecutionArtifact{}, &model.InteractiveNativeCheckpoint{}, &model.InteractiveWorkspaceCheckpoint{}} {
			r := tx.Where("execution_id=? AND key_id=?", execution, retainedKey).Delete(v)
			if r.Error != nil {
				return r.Error
			}
			if r.RowsAffected != 1 {
				return fmt.Errorf("unexpected disposable payload deletion count")
			}
		}
		return nil
	}))
	assertPayloadCopies(src2, 0)

	start = time.Now()
	cmd(restore, cloneURL, "--dbname="+clone, "--no-owner", "--no-acl", archive)
	t.Logf("synthetic backup took %s; restore took %s", dumpTime, time.Since(start))
	// The restore still contains live-looking evidence. Do not start it.
	restored, closeRestored := open(cloneURL)
	must(model.RequireManagedSchema(restored))
	// A pre-deletion backup restores the expired bytes even though the
	// live synthetic source no longer has them. Quarantine must not claim
	// that these historical payloads were physically erased.
	assertPayloadCopies(restored, 1)
	old, e := scope.AccessEpoch(restored)
	must(e)
	if old != oldEpoch {
		t.Fatal("backup epoch not restored")
	}
	args := []string{"--confirm-quarantine", "--database", clone, "--schema", "restored"}
	get := func(k string) string {
		if k == "RESTORE_QUARANTINE_DATABASE_URL" {
			return cloneURL.String()
		}
		return ""
	}
	var out bytes.Buffer
	if e := run(args, get, &out); e == nil || out.Len() != 0 {
		t.Fatal("restore fence accepted another connected client")
	}
	closeRestored()
	wrong := append([]string{}, args...)
	wrong[2] = source
	if e := run(wrong, get, &out); e == nil || out.Len() != 0 {
		t.Fatal("wrong clone accepted")
	}
	start = time.Now()
	if binary := os.Getenv("DELEGROVE_TEST_QUARANTINE_BINARY"); binary != "" {
		cmd := exec.CommandContext(t.Context(), binary, args...)
		cmd.Env = append(os.Environ(), "RESTORE_QUARANTINE_DATABASE_URL="+cloneURL.String())
		raw, e := cmd.Output()
		must(e)
		out.Write(raw)
	} else {
		must(run(args, get, &out))
	}
	t.Logf("offline restore fence took %s", time.Since(start))
	var counts model.RestoreQuarantineResult
	must(json.Unmarshal(out.Bytes(), &counts))
	if counts.AccountVersionsAdvanced != 1 || counts.BrowserSessionsRetired != 1 || counts.LoginAttemptsRetired != 1 || counts.DesktopPairingsRetired != 1 || counts.OwnerStreamsRetired != 1 {
		t.Fatal("login retirement incomplete", counts)
	}
	restored, closeRestored = open(cloneURL)
	defer closeRestored()
	if model.RequireManagedSchema(restored) == nil || model.RequireNotQuarantined(restored) == nil || model.MigrateManaged(restored) == nil || model.Migrate(restored) == nil {
		t.Fatal("quarantined backup admitted startup or migration")
	}
	got, e := scope.AccessEpoch(restored)
	must(e)
	if got <= oldEpoch {
		t.Fatal("old authorization epoch survived")
	}
	var user model.User
	must(restored.Take(&user, "id=?", u).Error)
	if user.SessionVersion != 4 {
		t.Fatal("old browser cookie generation survived")
	}
	for _, v := range []any{&model.BrowserSession{}, &model.LoginAttempt{}, &model.DesktopPairingAttempt{}, &model.OwnerStreamLease{}} {
		var n int64
		must(restored.Model(v).Count(&n).Error)
		if n != 0 {
			t.Fatal("old browser login survived")
		}
	}
	for _, v := range []any{&model.WorkerLease{}, &model.InferenceTicket{}, &model.PublicationApproval{}} {
		var n int64
		must(restored.Model(v).Count(&n).Error)
		if n != 1 {
			t.Fatal("quarantine deleted recovery or publication evidence")
		}
	}
	var l model.WorkerLease
	must(restored.Take(&l, "execution_id=?", execution).Error)
	if l.Phase != "executing" {
		t.Fatal("quarantine invented workload stop")
	}
	assertPayloadCopies(restored, 1)
	assertPayloadCopies(src2, 0)
	must(model.RequireManagedSchema(src2))
	var sourcePairings int64
	must(src2.Model(&model.DesktopPairingAttempt{}).Count(&sourcePairings).Error)
	if sourcePairings != 1 {
		t.Fatal("source pairing state touched")
	}
	var sourceStreams int64
	must(src2.Model(&model.OwnerStreamLease{}).Count(&sourceStreams).Error)
	if sourceStreams != 1 {
		t.Fatal("source stream state touched")
	}
	var sourceUser model.User
	must(src2.Take(&sourceUser, "id=?", u).Error)
	if sourceUser.SessionVersion != 3 {
		t.Fatal("source touched")
	}
}
