package broker

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	goruntime "runtime"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	wire "github.com/nlstn/delegrove/backend/internal/interactivewire"
	mw "github.com/nlstn/delegrove/backend/internal/managementwire"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"gorm.io/gorm"
)

// The actual private composed restored listener, typed bridge client,
// separate management mTLS and restricted PostgreSQL control are used.
// The source observation and provider lifecycle remain disposable
// fixtures; this is not an installed resumed workload.
func testRestoredTypedProtocol(t *testing.T, b *Broker, admin *gorm.DB, keys *resumeStageKeys, client *wire.Client, server *httptest.Server, leaf, foreignLeaf tls.Certificate, secret runtimegrant.RuntimeGrantSecrets, receipt wire.NativeResumeAckReceipt, expected completedResumeQualification, pin runtimegrant.RuntimeGrantPin, controller, legacy, runtime workloadCA, f *githubBrokerFixture, x *inferenceFixture) {
	t.Helper()
	ctx := t.Context()
	must := func(e error) {
		t.Helper()
		if e != nil {
			_, _, line, _ := goruntime.Caller(1)
			t.Fatalf("resume_typed_protocol_test.go fixture operation at line %d failed: %v", line, e)
		}
	}

	direct := inferenceClient(t, server, leaf)
	modelCall := func(token, body string, want int) string {
		t.Helper()
		res, e := proxyRequest(t, direct, server.URL, token, "POST", "/v1/chat/completions", body)
		return readProxy(t, res, e, want)
	}
	discover := func(want int) {
		t.Helper()
		beforeKey, beforeModels := x.keyInfoCalls.Load(), x.modelListCalls.Load()
		res, e := proxyRequest(t, direct, server.URL, secret.InteractiveBearer, "GET", "/v1/models", "")
		raw := readProxy(t, res, e, want)
		if want == 200 && (!strings.Contains(raw, `"small"`) || strings.Contains(raw, "gateway-small") || strings.Contains(raw, "forbidden")) {
			t.Fatal("wrong restored alias")
		}
		if x.keyInfoCalls.Load() != beforeKey || x.modelListCalls.Load() != beforeModels {
			t.Fatal("restored discovery touched model gateway")
		}
	}
	beforeChat := x.chatCalls.Load()
	discover(200)
	modelCall(secret.InteractiveBearer, chatBody, 403)

	if view, e := client.ReadNative(ctx); !errors.Is(e, interactive.ErrDenied) || view != nil {
		t.Fatal("preactivation binding exposed", e)
	}
	forged := receipt
	forged.ImportTag = strings.Repeat("0", 64)
	if _, e := client.ActivateNativeResume(ctx, forged); !errors.Is(e, wire.ErrInvalid) {
		t.Fatal("client accepted different import receipt", e)
	}
	rawActivate := func(cert tls.Certificate, bearer string, p wire.NativeResumeAckReceipt, want int) {
		t.Helper()
		raw, e := json.Marshal(p)
		must(e)
		defer clear(raw)
		req, e := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+wire.NativeResumeActivatePath, bytes.NewReader(raw))
		must(e)
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("Content-Type", "application/json")
		res, e := inferenceClient(t, server, cert).Do(req)
		must(e)
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("restore activation status %d want %d", res.StatusCode, want)
		}
	}
	rawActivate(leaf, secret.LocalCapability, receipt, 403)
	rawActivate(foreignLeaf, secret.InteractiveBearer, receipt, 403)
	rawActivate(leaf, secret.InteractiveBearer, forged, 403)
	activated, e := client.ActivateNativeResume(ctx, receipt)
	must(e)
	if activated.Native.CreationID != receipt.DeliveryID || activated.Native.LastEventSequence != expected.intent.EventSequence || activated.OriginCommandSequence != expected.intent.CommandSequence {
		t.Fatal("activation changed imported history")
	}
	discover(200)
	modelCall(secret.InteractiveBearer, chatBody, 403)
	if _, e := client.ActivateNativeResume(ctx, receipt); !errors.Is(e, wire.ErrInvalid) {
		t.Fatal("client retried activation", e)
	}
	rawActivate(leaf, secret.InteractiveBearer, receipt, 403)
	if _, e := client.BeginNative(ctx); e == nil {
		t.Fatal("restored listener enabled native creation")
	}
	view, e := client.ReadNative(ctx)
	must(e)
	if view == nil || *view != activated.Native {
		t.Fatal("restored binding differs")
	}
	bound, e := client.ForNativeSession(view.SessionID)
	must(e)
	wrong, e := client.ForNativeSession("ses_wrong")
	must(e)
	if _, e := wrong.EnsureAnchor(ctx); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("wrong native bound read", e)
	}
	if _, e := bound.AdmitInitialMessage(ctx); e == nil {
		t.Fatal("restored listener replays initial")
	}
	if _, e := bound.ProbeSuspend(ctx); e == nil {
		t.Fatal("second suspension accidentally enabled")
	}

	// Authenticated private management counterpart with independent
	// disposable signed current login; no workload bearer used to
	// admit the owner message or permission decision.
	var role string
	must(b.db.Raw("SELECT current_user").Scan(&role).Error)
	if !strings.HasPrefix(role, "workspace_control_fixture_") {
		t.Fatal("non-disposable control role")
	}
	must(admin.Exec("GRANT SELECT ON management_login_sessions TO " + role).Error)
	mgmt, phase := makeWorkloadCA(t), makeWorkloadCA(t)
	verifier, e := mw.NewVerifier(pin.Binding.Installation, mgmt.cert, controller.cert, legacy.cert, phase.cert, runtime.cert)
	must(e)
	handler, e := b.newActivatedResumeOwnerHandler(role, verifier, keys)
	must(e)
	ownerServer := httptest.NewUnstartedServer(handler)
	ownerServer.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: mgmt.pool}
	ownerServer.StartTLS()
	defer ownerServer.Close()
	roots := x509.NewCertPool()
	roots.AddCert(ownerServer.Certificate())
	ownerClient, e := mw.NewClient(ownerServer.URL, pin.Binding.Installation, roots, managementTestIdentity(t, mgmt, pin.Binding.Installation))
	must(e)
	defer ownerClient.Close()
	scope := pin.Binding.Scope
	var u model.User
	must(admin.Take(&u, "id = ?", scope.OwnerID).Error)
	loginID, exp := uuid.New(), time.Now().Add(time.Hour)
	must(admin.Create(&model.BrowserSession{TokenDigest: "typed-resume-fixture-" + uuid.NewString(), ManagementID: &loginID, UserID: scope.OwnerID, SessionVersion: u.SessionVersion, ExpiresAt: exp}).Error)
	login := model.ManagementLogin{ID: loginID, UserID: scope.OwnerID, SessionVersion: u.SessionVersion, ExpiresAt: exp}
	ownerScope := mw.Scope{SessionID: scope.SessionID, ExecutionID: scope.ExecutionID, OwnerID: scope.OwnerID, TeamID: scope.TeamID, Fence: scope.Fence}
	// A management owner may see replay as soon as activation commits,
	// but must not occupy the imported origin before the real bridge
	// supplies its fresh current idle witness.
	if _, e := ownerClient.Message(ctx, login, ownerScope, uuid.New(), "premature resumed follow-up"); e == nil {
		t.Fatal("owner admission raced origin witness")
	}
	if _, e := bound.Claim(ctx); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("early restored claim authorized", e)
	}
	if _, e := bound.Append(ctx, wire.Completed{MessageID: "msg_early_restore", Parts: []string{"premature"}}); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("early restored output authorized", e)
	}
	if _, e := bound.ProbeFinish(ctx); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("early restored Finish authorized", e)
	}
	origin := wire.OriginIdle{Revision: 2, EventSequence: activated.Native.LastEventSequence, CommandSequence: activated.OriginCommandSequence, Anchor: activated.Native.Anchor}
	promoted, e := bound.ConfirmResumeOriginIdle(ctx, origin)
	must(e)
	again, e := bound.ConfirmResumeOriginIdle(ctx, origin)
	must(e)
	if promoted != again || promoted.Anchor != activated.Native.Anchor || promoted.LastEventSequence != activated.Native.LastEventSequence {
		t.Fatal("origin receipt fabricated native history")
	}
	probe, e := bound.ProbeFinish(ctx)
	must(e)
	if probe == nil || probe.Challenge.NativeRevision != 3 {
		t.Fatal("origin checkout not ready")
	}

	// Prove the real expired lease gate independently of wall-clock test
	// duration. Only this disposable admin fixture changes its own lease;
	// restoring the exact synthetic lease is not a production renewal.
	var lease model.WorkerLease
	must(admin.Take(&lease, "execution_id = ?", scope.ExecutionID).Error)
	must(admin.Model(&model.WorkerLease{}).Where("execution_id = ?", scope.ExecutionID).UpdateColumn("expires_at", time.Now().Add(-time.Second)).Error)
	if _, e = bound.ReadNative(ctx); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("expired restored lease admitted native read", e)
	}
	modelCall(secret.InteractiveBearer, chatBody, 403)
	must(admin.Model(&model.WorkerLease{}).Where("execution_id = ?", scope.ExecutionID).UpdateColumn("expires_at", lease.ExpiresAt).Error)
	page, e := ownerClient.Replay(ctx, login, ownerScope, 0)
	must(e)
	if page.Gap || len(page.Items) != int(expected.intent.EventSequence) {
		t.Fatal("root replay not retained")
	}
	text := "typed restored follow-up"
	id := uuid.New()
	status, e := ownerClient.Message(ctx, login, ownerScope, id, text)
	must(e)
	if status.Sequence != expected.intent.CommandSequence+1 {
		t.Fatal("message sequence reset")
	}
	modelCall(secret.InteractiveBearer, chatBody, 403)
	if x.chatCalls.Load() != beforeChat {
		t.Fatal("unclaimed owner message reached gateway")
	}
	command, e := bound.Claim(ctx)
	must(e)
	if command == nil || command.Message == nil || command.Message.ID != id || command.Message.Text != text {
		t.Fatal("wrong restored typed message")
	}
	if _, e = bound.Claim(ctx); !errors.Is(e, interactive.ErrAmbiguous) {
		t.Fatal("claim redelivered", e)
	}
	must(bound.CheckClaim(ctx, wire.ClaimCheck{ID: id, Kind: "message"}))

	// A valid state transition alone does not authenticate the immutable
	// owner command. Corrupt only disposable ciphertext, and restore it
	// before continuing the positive fixture.
	var stored model.InteractiveCommand
	must(admin.Take(&stored, "session_id = ? AND id = ?", scope.SessionID, id).Error)
	corrupt := append([]byte(nil), stored.Ciphertext...)
	corrupt[len(corrupt)-1] ^= 1
	must(admin.Model(&model.InteractiveCommand{}).Where("session_id = ? AND id = ?", scope.SessionID, id).Update("ciphertext", corrupt).Error)
	modelCall(secret.InteractiveBearer, chatBody, 403)
	must(admin.Model(&model.InteractiveCommand{}).Where("session_id = ? AND id = ?", scope.SessionID, id).Update("ciphertext", stored.Ciphertext).Error)
	clear(corrupt)
	clear(stored.Ciphertext)
	modelCall(secret.LocalCapability, chatBody, 403)
	modelCall(secret.InteractiveBearer, strings.Replace(chatBody, `"small"`, `"large"`, 1), 403)
	started := time.Now()
	raw := modelCall(secret.InteractiveBearer, chatBody, 200)
	if !strings.Contains(raw, "Synthetic ") || !strings.Contains(raw, "data: [DONE]") || strings.Contains(raw, aliceKey) || strings.Contains(raw, secret.InteractiveBearer) || strings.Contains(raw, githubAliceToken) {
		var attempt model.InferenceAttempt
		e := admin.Take(&attempt, "execution_id = ?", scope.ExecutionID).Error
		t.Fatalf("restored synthetic inference response invalid: elapsed=%s positive=%t done=%t credential-canary=%t attempt-state=%s attempt-read-ok=%t remaining-grant=%s", time.Since(started).Round(time.Millisecond), strings.Contains(raw, "Synthetic "), strings.Contains(raw, "data: [DONE]"), strings.Contains(raw, aliceKey) || strings.Contains(raw, secret.InteractiveBearer) || strings.Contains(raw, githubAliceToken), attempt.State, e == nil, time.Until(time.UnixMilli(pin.ExpiresMillis)).Round(time.Millisecond))
	}
	t.Logf("restored synthetic streamed follow-up elapsed=%s", time.Since(started).Round(time.Millisecond))
	var usage model.InferenceAttempt
	must(admin.Take(&usage, "execution_id = ? AND state = ?", scope.ExecutionID, "completed").Error)
	if usage.OwnerID != scope.OwnerID || usage.TeamID != scope.TeamID || usage.SessionID != scope.SessionID || usage.ConnectionID == nil || *usage.ConnectionID != expected.predecessor.source.modelPin.ConnectionID || usage.GenerationID == nil || *usage.GenerationID != expected.predecessor.source.modelPin.GenerationID || usage.GatewayUser != "alice-upstream" || usage.GatewayTeam != "alpha" || usage.GatewayCallID == nil {
		t.Fatal("restored call attribution wrong")
	}
	_, e = bound.ObserveMessage(ctx, wire.MessageReceipt{ID: id, RuntimeMessageID: command.Message.RuntimeMessageID, Text: text})
	must(e)
	if _, e = bound.RegisterPermission(ctx, wire.ReadRequest{RuntimeID: "per_fixture", Action: "read", Resources: []string{"marker.txt"}}); e == nil {
		t.Fatal("old permission reissued")
	}
	request := wire.ReadRequest{RuntimeID: "per_typed_restore", Action: "read", Resources: []string{"typed.txt"}}
	pending, e := bound.RegisterPermission(ctx, request)
	must(e)
	decision, e := ownerClient.DecidePermission(ctx, login, ownerScope, pending.ID, uuid.New(), "once")
	must(e)
	command, e = bound.Claim(ctx)
	must(e)
	if command == nil || command.Permission == nil || command.Permission.ID != decision.ID || command.Permission.PermissionID != pending.ID {
		t.Fatal("wrong typed permission claim")
	}
	must(bound.CheckClaim(ctx, wire.ClaimCheck{ID: decision.ID, Kind: "permission"}))
	_, e = bound.ObservePermission(ctx, wire.PermissionReceipt{ID: decision.ID, PermissionID: pending.ID, Request: request, Decision: "once"})
	must(e)

	held := newHeldInferenceFixture(scope.ExecutionID)
	x.hold.Store(held)
	defer x.hold.Store(nil)
	res, e := proxyRequest(t, direct, server.URL, secret.InteractiveBearer, "POST", "/v1/chat/completions", chatBody)
	must(e)
	if res.StatusCode != 200 {
		res.Body.Close()
		t.Fatalf("restored held stream status %d", res.StatusCode)
	}
	reader := bufio.NewReader(res.Body)
	line, e := reader.ReadString('\n')
	if e != nil || !strings.Contains(line, "Synthetic ") {
		res.Body.Close()
		t.Fatal("restored held stream missing positive first chunk", e)
	}
	f.mode.Store("revoked")
	rest, _ := io.ReadAll(reader)
	res.Body.Close()
	if strings.Contains(string(rest), "data: [DONE]") {
		t.Fatal("revoked successor reported successful inference")
	}
	select {
	case <-held.done:
	case <-time.After(5 * time.Second):
		t.Fatal("revoked source did not cancel actual gateway")
	}
	x.hold.Store(nil)
	if held.calls.Load() != 1 || held.ended.Load() != 1 {
		t.Fatal("restored gateway cancellation not exact")
	}
	modelCall(secret.InteractiveBearer, chatBody, 403)
	discover(403)
	f.mode.Store("")
	part := wire.Completed{MessageID: "msg_typed_restore_output", Parts: []string{"typed restored result"}}
	appended, e := bound.Append(ctx, part)
	must(e)
	if appended.Sequence != expected.intent.EventSequence+1 {
		t.Fatal("typed output sequence reset")
	}
	_, e = bound.AdvanceAnchor(ctx, wire.Advance{Revision: promoted.Revision, OldAnchor: promoted.Anchor, NewAnchor: "msg_typed_restore_idle", Receipts: []wire.EventReceipt{{MessageID: part.MessageID, Sequence: appended.Sequence}}})
	must(e)
	page, e = ownerClient.Replay(ctx, login, ownerScope, expected.intent.EventSequence)
	must(e)
	if page.Gap || len(page.Items) != 1 || page.Items[0].Text != part.Parts[0] {
		t.Fatal("typed successor last-ID replay wrong")
	}
	f.mode.Store("revoked")
	if _, e = bound.ReadNative(ctx); !errors.Is(e, interactive.ErrDenied) {
		t.Fatal("revoked source native read", e)
	}
	f.mode.Store("")
	probe, e = bound.ProbeFinish(ctx)
	must(e)
	if probe == nil {
		t.Fatal("typed finish not settled")
	}
	ready, e := bound.ObserveIdle(ctx, probe.Challenge)
	must(e)
	modelCall(secret.InteractiveBearer, chatBody, 403)
	finishID := uuid.New()
	_, e = ownerClient.Finish(ctx, login, ownerScope, ready.ReadyID, finishID)
	must(e)
	accepted, e := bound.AcceptFinish(ctx, wire.FinishAcceptance{ReadyID: ready.ReadyID, RequestID: finishID, Challenge: probe.Challenge})
	must(e)
	modelCall(secret.InteractiveBearer, chatBody, 403)
	var attempts int64
	must(admin.Model(&model.InferenceAttempt{}).Where("execution_id = ?", scope.ExecutionID).Count(&attempts).Error)
	if attempts != 2 || x.chatCalls.Load() != beforeChat+2 {
		t.Fatal("denied restored requests created model attempts")
	}
	if accepted.State != "accepted" {
		t.Fatal("typed finish not accepted")
	}
}
