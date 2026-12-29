package broker

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	"github.com/nlstn/delegrove/backend/internal/model"
)

func TestBrokerInteractivePermissionDecision(t *testing.T) {
	f := makeBrokerFixture(t)
	db := f.db
	if os.Getenv("DELEGROVE_TEST_POSTGRES") != "" {
		db, _ = processControlDB(t, f.db)
	}
	keys, root := interactiveKeys(t)
	j := interactiveJournal(t, db, keys)
	ctx := t.Context()
	scope := interactiveFixture(t, f, f.alice, uuid.Nil, 1)
	foreign := interactiveFixture(t, f, f.bob, uuid.Nil, 1)
	canaries := [][]byte{[]byte("synthetic-control-canary-1234567")}
	p := interactive.ReadPermission{RuntimeID: "per_fixture", Resources: []string{"marker.txt", "docs/Übersicht.md"}}
	metadata := f.request(t, f.alice, "GET", "/odata/$metadata", "", 200)
	if bytes.Contains(metadata, []byte("InteractivePermission")) {
		t.Fatal("private permissions exposed in OData")
	}
	// Invalid source or guard never creates a record.
	if _, e := j.RegisterReadPermission(ctx, nil, p, canaries); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("unguarded registration", e)
	}
	if _, e := j.RegisterReadPermission(ctx, fixtureLive(scope), p, nil); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("missing canaries", e)
	}
	if _, e := j.RegisterReadPermission(ctx, fixtureLive(scope), interactive.ReadPermission{RuntimeID: p.RuntimeID, Resources: []string{"../secret"}}, canaries); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("unsafe resource", e)
	}
	type registration struct {
		v interactive.PermissionView
		e error
	}
	ch := make(chan registration, 8)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, e := j.RegisterReadPermission(ctx, fixtureLive(scope), p, canaries)
			ch <- registration{v, e}
		}()
	}
	wg.Wait()
	close(ch)
	var v interactive.PermissionView
	for r := range ch {
		if r.e != nil || r.v.ID == uuid.Nil || r.v.State != "pending" || r.v.Action != "read" || !reflect.DeepEqual(r.v.Resources, p.Resources) {
			t.Fatal("bad registration", r.e)
		}
		if v.ID != uuid.Nil && (v.ID != r.v.ID || v.ExpiresMillis != r.v.ExpiresMillis) {
			t.Fatal("duplicate request changed identity/deadline")
		}
		v = r.v
	}
	root.Active = "next"
	root.Keys["next"] = bytes.Repeat([]byte{77}, 32)
	rotated, e := interactive.NewKeyring(root)
	combinedMust(t, e)
	rotatedJournal := interactiveJournal(t, db, rotated)
	repeated, e := rotatedJournal.RegisterReadPermission(ctx, fixtureLive(scope), p, canaries)
	if e != nil || repeated.ID != v.ID || repeated.ExpiresMillis != v.ExpiresMillis {
		t.Fatal("key rotation duplicated request", e)
	}
	j = rotatedJournal
	var row model.InteractivePermission
	combinedMust(t, f.db.Take(&row, "session_id = ? AND id = ?", scope.SessionID, v.ID).Error)
	if bytes.Contains(row.Ciphertext, []byte(p.RuntimeID)) || bytes.Contains(row.Ciphertext, []byte(p.Resources[0])) || row.DecisionID != nil {
		t.Fatal("raw request persisted or unexpected decision")
	}
	if _, e := j.GetReadPermission(ctx, fixtureMessageOwner(foreign), v.ID, canaries); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("foreign owner read", e)
	}
	if _, e := j.RegisterReadPermission(ctx, fixtureLive(scope), interactive.ReadPermission{RuntimeID: p.RuntimeID, Resources: []string{"other.txt"}}, canaries); !errors.Is(e, interactive.ErrConflict) {
		t.Fatal("conflicting source", e)
	}
	messageID := uuid.New()
	msg, e := j.AdmitMessage(ctx, fixtureMessageOwner(scope), messageID, "hello")
	combinedMust(t, e)
	if msg.Sequence != 1 {
		t.Fatal("missing first sequence")
	}
	// Competing decisions (different command IDs) yield one binding.
	type choice struct {
		s        interactive.MessageStatus
		e        error
		decision string
	}
	choices := make(chan choice, 8)
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d := "once"
			if i%2 != 0 {
				d = "reject"
			}
			s, e := j.AdmitPermissionDecision(ctx, fixtureMessageOwner(scope), v.ID, uuid.New(), d, canaries)
			choices <- choice{s, e, d}
		}()
	}
	wg.Wait()
	close(choices)
	var winner choice
	for r := range choices {
		if r.e == nil {
			if winner.s.ID != uuid.Nil || r.s.Sequence != 2 {
				t.Fatal("more than one decision or wrong order")
			}
			winner = r
		} else if !errors.Is(r.e, interactive.ErrConflict) {
			t.Fatal(r.e)
		}
	}
	if winner.s.ID == uuid.Nil {
		t.Fatal("no decision admitted")
	}
	exact, e := j.AdmitPermissionDecision(ctx, fixtureMessageOwner(scope), v.ID, winner.s.ID, winner.decision, canaries)
	if e != nil || exact != winner.s {
		t.Fatal("duplicate decision changed", e)
	}
	opposite := "reject"
	if winner.decision == "reject" {
		opposite = "once"
	}
	if _, e = j.AdmitPermissionDecision(ctx, fixtureMessageOwner(scope), v.ID, winner.s.ID, opposite, canaries); !errors.Is(e, interactive.ErrConflict) {
		t.Fatal("conflicting decision", e)
	}
	if _, e = j.AdmitPermissionDecision(ctx, fixtureMessageOwner(scope), v.ID, uuid.New(), "always", canaries); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("persistent grant", e)
	}
	if _, e = j.GetMessageStatus(ctx, f.alice, scope.SessionID, winner.s.ID, fixtureOwner); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("permission treated as message", e)
	}
	view, e := j.GetReadPermission(ctx, fixtureMessageOwner(scope), v.ID, canaries)
	if e != nil || view.DecisionID == nil || *view.DecisionID != winner.s.ID || view.State != "queued" || len(view.Resources) != 0 {
		t.Fatal("owner decision metadata mismatch", e)
	}
	if _, e = j.ObservePermissionAdmission(ctx, fixtureLive(scope), winner.s.ID, v.ID, p, winner.decision); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("unclaimed decision acknowledged", e)
	}
	d, e := j.ClaimCommand(ctx, fixtureLive(scope), canaries)
	if e != nil || d.Message == nil || d.Message.ID != messageID || d.Permission != nil {
		t.Fatal("message order", e)
	}
	if _, e = j.ClaimCommand(ctx, fixtureLive(scope), canaries); !errors.Is(e, interactive.ErrAmbiguous) {
		t.Fatal("pending message did not block permission", e)
	}
	_, e = j.ObserveMessageAdmission(ctx, fixtureLive(scope), messageID, fixtureRuntimeID(messageID), "hello")
	combinedMust(t, e)
	if _, e = j.ClaimMessage(ctx, fixtureLive(scope)); !errors.Is(e, interactive.ErrUnavailable) {
		t.Fatal("legacy claim bypassed permission", e)
	}
	d, e = j.ClaimCommand(ctx, fixtureLive(scope), canaries)
	if e != nil || d.Permission == nil || d.Message != nil || d.Permission.ID != winner.s.ID || d.Permission.PermissionID != v.ID || d.Permission.Decision != winner.decision || !reflect.DeepEqual(d.Permission.Request, p) {
		t.Fatal("wrong exact decision claimed", e)
	}
	if _, e = j.ClaimCommand(ctx, fixtureLive(scope), canaries); !errors.Is(e, interactive.ErrAmbiguous) {
		t.Fatal("permission redispatched", e)
	}
	if _, e = j.ClaimedMessage(ctx, fixtureLive(scope)); !errors.Is(e, interactive.ErrAmbiguous) {
		t.Fatal("claimed permission interpreted as message", e)
	}
	after, e := j.AdmitMessage(ctx, fixtureMessageOwner(scope), uuid.New(), "after")
	if e != nil || after.Sequence != 3 {
		t.Fatal("global sequence", e)
	}
	if _, e = j.ClaimMessage(ctx, fixtureLive(scope)); !errors.Is(e, interactive.ErrAmbiguous) {
		t.Fatal("ambiguous permission did not block later message", e)
	}
	if _, e = j.ObservePermissionAdmission(ctx, fixtureLive(scope), winner.s.ID, v.ID, p, opposite); !errors.Is(e, interactive.ErrConflict) {
		t.Fatal("wrong decision acknowledged", e)
	}
	wrong := interactive.ReadPermission{RuntimeID: p.RuntimeID, Resources: []string{"other.txt"}}
	if _, e = j.ObservePermissionAdmission(ctx, fixtureLive(scope), winner.s.ID, v.ID, wrong, winner.decision); !errors.Is(e, interactive.ErrConflict) {
		t.Fatal("wrong source acknowledged", e)
	}
	if _, e = j.ObservePermissionAdmission(ctx, fixtureLive(foreign), winner.s.ID, v.ID, p, winner.decision); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("foreign decision acknowledged", e)
	}
	s, e := j.ObservePermissionAdmission(ctx, fixtureLive(scope), winner.s.ID, v.ID, p, winner.decision)
	if e != nil || s.State != "acknowledged" {
		t.Fatal("exact receipt failed", e)
	}
	d, e = j.ClaimCommand(ctx, fixtureLive(scope), canaries)
	if e != nil || d.Message == nil || d.Message.ID != after.ID {
		t.Fatal("next command not delivered", e)
	}
	if _, e = j.PrunePermissions(ctx, f.alice, scope.SessionID); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("live permission pruned", e)
	}
	// Deadline expiry must not turn a pending request into a new request.
	p2 := interactive.ReadPermission{RuntimeID: "per_expired", Resources: []string{"marker.txt"}}
	// A disposable fixture first chooses a short lease deadline and then
	// extends it. The original permission expiry must never be renewed.
	combinedMust(t, f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", scope.ExecutionID).Update("deadline", time.Now().Add(2*time.Second)).Error)
	v2, e := j.RegisterReadPermission(ctx, fixtureLive(scope), p2, canaries)
	combinedMust(t, e)
	combinedMust(t, f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", scope.ExecutionID).Update("deadline", time.Now().Add(time.Hour)).Error)
	time.Sleep(time.Until(time.UnixMilli(v2.ExpiresMillis)) + 100*time.Millisecond)
	expired, e := j.RegisterReadPermission(ctx, fixtureLive(scope), p2, canaries)
	if e != nil || expired.ID != v2.ID || expired.ExpiresMillis != v2.ExpiresMillis || expired.State != "expired" || len(expired.Resources) != 0 {
		t.Fatal("expired source renewed", e)
	}
	if _, e = j.AdmitPermissionDecision(ctx, fixtureMessageOwner(scope), v2.ID, uuid.New(), "once", canaries); e == nil {
		t.Fatal("expired request admitted")
	}
	combinedMust(t, f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", scope.ExecutionID).Update("fence", 2).Error)
	if _, e = j.GetReadPermission(ctx, fixtureMessageOwner(scope), v.ID, canaries); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("stale fence exposed permission", e)
	}
	if _, e = j.ObservePermissionAdmission(ctx, fixtureLive(scope), winner.s.ID, v.ID, p, winner.decision); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("stale fence acknowledged", e)
	}
	if _, e = j.RegisterReadPermission(ctx, fixtureLive(scope), p, canaries); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("stale fence registered request", e)
	}
}

func TestBrokerInteractivePermissionRetentionAndCapacity(t *testing.T) {
	f := makeBrokerFixture(t)
	db := f.db
	if os.Getenv("DELEGROVE_TEST_POSTGRES") != "" {
		db, _ = processControlDB(t, f.db)
	}
	keys, _ := interactiveKeys(t)
	j := interactiveJournal(t, db, keys)
	ctx := t.Context()
	scope := interactiveFixture(t, f, f.alice, uuid.Nil, 1)
	canaries := [][]byte{[]byte("synthetic-control-canary-1234567")}
	for i := range 64 {
		p := interactive.ReadPermission{RuntimeID: fmt.Sprintf("per_capacity_%d", i), Resources: []string{"marker.txt"}}
		if _, e := j.RegisterReadPermission(ctx, fixtureLive(scope), p, canaries); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := j.RegisterReadPermission(ctx, fixtureLive(scope), interactive.ReadPermission{RuntimeID: "per_overflow", Resources: []string{"marker.txt"}}, canaries); !errors.Is(e, interactive.ErrCapacity) {
		t.Fatal("pending row capacity bypassed", e)
	}
	// Simulate retained opaque records for maintenance only. Never decrypt
	// them; prune the pending binding before its related command.
	other := interactiveFixture(t, f, f.alice, uuid.Nil, 1)
	p, e := j.RegisterReadPermission(ctx, fixtureLive(other), interactive.ReadPermission{RuntimeID: "per_current", Resources: []string{"marker.txt"}}, canaries)
	combinedMust(t, e)
	old := time.Now().Add(-8 * 24 * time.Hour).UnixMilli()
	id, commandID := uuid.New(), uuid.New()
	opaque := bytes.Repeat([]byte{55}, 40)
	oldPermission := model.InteractivePermission{SessionID: other.SessionID, ID: id, ExecutionID: other.ExecutionID, OwnerID: other.OwnerID, TeamID: other.TeamID, Fence: other.Fence, KeyID: "fixture-old", SourceTag: strings.Repeat("a", 64), ContentTag: strings.Repeat("b", 64), CreatedMillis: old, ExpiresMillis: old + 60000, RetainUntilMillis: old + 7*24*60*60*1000, CipherBytes: int64(len(opaque)), Ciphertext: opaque, DecisionID: &commandID}
	oldCommand := model.InteractiveCommand{SessionID: other.SessionID, ID: commandID, Sequence: 1, ExecutionID: other.ExecutionID, OwnerID: other.OwnerID, TeamID: other.TeamID, Fence: other.Fence, Kind: "PermissionReject", KeyID: "fixture-old", PayloadTag: strings.Repeat("c", 64), CreatedMillis: old, ExpiresMillis: old + 60000, RetainUntilMillis: old + 7*24*60*60*1000, CipherBytes: int64(len(opaque)), Ciphertext: opaque, State: "queued"}
	combinedMust(t, f.db.Create(&oldPermission).Error)
	combinedMust(t, f.db.Create(&oldCommand).Error)
	combinedMust(t, f.db.Model(&model.InteractiveCursor{}).Where("session_id = ?", other.SessionID).Update("last_command_sequence", 1).Error)
	if _, e = j.RegisterReadPermission(ctx, fixtureLive(other), interactive.ReadPermission{RuntimeID: "per_new", Resources: []string{"marker.txt"}}, canaries); !errors.Is(e, interactive.ErrUnavailable) {
		t.Fatal("retired key bypassed dedupe", e)
	}
	combinedMust(t, f.db.Model(&model.Session{}).Where("id = ?", other.SessionID).Update("status", model.Cancelled).Error)
	if _, e = j.PrunePermissions(ctx, f.alice, other.SessionID); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("active lease prune", e)
	}
	combinedMust(t, f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", other.ExecutionID).Update("phase", "terminal").Error)
	if n, e := j.PruneCommands(ctx, f.alice, other.SessionID); e != nil || n != 0 {
		t.Fatal("linked command pruned first", n, e)
	}
	if n, e := j.PrunePermissions(ctx, f.alice, other.SessionID); e != nil || n != 1 {
		t.Fatal("expired permission prune", n, e)
	}
	if n, e := j.PruneCommands(ctx, f.alice, other.SessionID); e != nil || n != 1 {
		t.Fatal("linked command retained after permission pruned", n, e)
	}
	var kept model.InteractivePermission
	combinedMust(t, f.db.Take(&kept, "session_id = ? AND id = ?", other.SessionID, p.ID).Error)
	var cursor model.InteractiveCursor
	combinedMust(t, f.db.Take(&cursor, "session_id = ?", other.SessionID).Error)
	if cursor.LastCommandSequence != 1 {
		t.Fatal("pruning reset sequence")
	}
}
