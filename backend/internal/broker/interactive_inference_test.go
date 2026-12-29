package broker

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runner"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"gorm.io/gorm"
)

func testPrivateInteractiveInference(t *testing.T, b *Broker, admin *gorm.DB, x *inferenceFixture, verifier *interactiveWorkloadVerifier, keys *runtimegrant.RuntimeCapabilityKeyring, ca workloadCA, cred tls.Certificate, secrets runtimegrant.RuntimeGrantSecrets, grant model.InteractiveRuntimeGrant, prebound bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	h, e := b.newInteractiveInferenceHandler(verifier, keys)
	if e != nil {
		t.Fatal(e)
	}
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca.pool}
	srv.StartTLS()
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	tr, e := runner.InteractiveInferenceTransport(roots, cred)
	if e != nil {
		t.Fatal(e)
	}
	defer tr.CloseIdleConnections()
	local, e := runner.InteractiveInferenceBridge(srv.URL, tr, secrets.LocalCapability, secrets.InteractiveBearer)
	if e != nil {
		t.Fatal(e)
	}
	loop := httptest.NewServer(local)
	defer loop.Close()
	req := func(method, path, token, body string, want int) *http.Response {
		t.Helper()
		r, e := http.NewRequestWithContext(ctx, method, loop.URL+path, strings.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		res, e := loop.Client().Do(r)
		if e != nil {
			t.Fatal(e)
		}
		if res.StatusCode != want {
			raw, _ := io.ReadAll(io.LimitReader(res.Body, 512))
			res.Body.Close()
			reason := "broker response"
			if strings.Contains(string(raw), "Inference broker unavailable.") {
				reason = "sidecar transport"
			}
			t.Fatalf("private inference %s %s status %d want %d (%s)", method, path, res.StatusCode, want, reason)
		}
		return res
	}
	before := x.chatCalls.Load()
	if !prebound {
		// Discovery is permitted for native startup, but model chat before
		// a positive durable native bind must not reach LiteLLM.
		res := req("GET", "/v1/models", secrets.LocalCapability, "", 200)
		res.Body.Close()
		res = req("POST", "/v1/chat/completions", secrets.LocalCapability, chatBody, 403)
		res.Body.Close()
		if x.chatCalls.Load() != before {
			t.Fatal("unbound model request forwarded")
		}
		return
	}
	for _, tc := range []struct {
		path, token, body string
		want              int
	}{
		{"/v1/chat/completions", secrets.InteractiveBearer, chatBody, 401},
		{"/v1/chat/completions", secrets.LocalCapability, strings.Replace(chatBody, `"small"`, `"large"`, 1), 403},
		{"/mcp", secrets.LocalCapability, `{}`, 404},
	} {
		res := req("POST", tc.path, tc.token, tc.body, tc.want)
		res.Body.Close()
	}
	if x.chatCalls.Load() != before {
		t.Fatal("denied model request reached upstream")
	}
	// A direct use of the local or Basic capability at the dedicated
	// mTLS listener is not an interactive runtime authorization.
	direct := inferenceClient(t, srv, cred)
	for _, token := range []string{secrets.LocalCapability, secrets.ServerPassword} {
		res, e := proxyRequest(t, direct, srv.URL, token, "GET", "/v1/models", "")
		if e != nil {
			t.Fatal(e)
		}
		res.Body.Close()
		if res.StatusCode != 403 {
			t.Fatal("wrong purpose reached inference")
		}
	}
	res := req("GET", "/v1/models", secrets.LocalCapability, "", 200)
	raw, e := io.ReadAll(res.Body)
	res.Body.Close()
	if e != nil || !strings.Contains(string(raw), `"small"`) || strings.Contains(string(raw), "gateway-small") || strings.Contains(string(raw), "forbidden") {
		t.Fatal("unapproved models revealed")
	}
	res = req("POST", "/v1/chat/completions", secrets.LocalCapability, chatBody, 200)
	raw, e = io.ReadAll(res.Body)
	res.Body.Close()
	if e != nil || !strings.Contains(string(raw), "Synthetic ") || !strings.Contains(string(raw), "data: [DONE]") || strings.Contains(string(raw), aliceKey) || strings.Contains(string(raw), secrets.InteractiveBearer) {
		t.Fatal("bounded inference response failed")
	}
	var usage model.InferenceAttempt
	if e = admin.Take(&usage, "execution_id = ? AND state = ?", grant.ExecutionID, "completed").Error; e != nil || usage.OwnerID != grant.OwnerID || usage.TeamID != grant.TeamID || usage.SessionID != grant.SessionID || usage.ConnectionID == nil || *usage.ConnectionID != *grant.ModelConnectionID || usage.GenerationID == nil || *usage.GenerationID != *grant.ModelGenerationID || usage.GatewayUser != "alice-upstream" || usage.GatewayTeam != "alpha" || usage.GatewayCallID == nil {
		t.Fatal("exact private model attribution not stored", e)
	}
	var tickets int64
	if admin.Model(&model.InferenceTicket{}).Where("execution_id = ?", grant.ExecutionID).Count(&tickets).Error != nil || tickets != 0 {
		t.Fatal("one-shot ticket fabricated")
	}
	// Rotation during an actual streaming request cancels that attempt.
	// The old runtime never silently picks up a different generation.
	held := newHeldInferenceFixture(grant.ExecutionID)
	x.hold.Store(held)
	defer x.hold.Store(nil)
	res = req("POST", "/v1/chat/completions", secrets.LocalCapability, chatBody, 200)
	r := bufio.NewReader(res.Body)
	line, e := r.ReadString('\n')
	if e != nil || !strings.Contains(line, "Synthetic ") {
		res.Body.Close()
		t.Fatal("held stream missing positive first chunk", e)
	}
	if _, e = x.broker.Put(ctx, model.Scope{Owner: grant.OwnerID, Team: grant.TeamID}, "litellm-personal", grant.ModelConnectionRevision, rotatedKey); e != nil {
		res.Body.Close()
		t.Fatal("synthetic connection rotation", e)
	}
	rest, _ := io.ReadAll(r)
	res.Body.Close()
	if strings.Contains(string(rest), "data: [DONE]") {
		t.Fatal("rotated model stream reported success")
	}
	select {
	case <-held.done:
	case <-ctx.Done():
		t.Fatal("gateway not cancelled")
	}
	x.hold.Store(nil)
	if held.calls.Load() != 1 || held.ended.Load() != 1 {
		t.Fatal("held stream not cancelled exactly once")
	}
	before = x.chatCalls.Load()
	res = req("POST", "/v1/chat/completions", secrets.LocalCapability, chatBody, 403)
	res.Body.Close()
	if x.chatCalls.Load() != before {
		t.Fatal("new model generation silently reused")
	}
	t.Log("Actual dedicated mTLS inference + loopback capability, exact model generation and call attribution; rotation cancelled stream; zero ordinary tickets.")
}
