package broker

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nlstn/delegrove/backend/internal/model"
)

const jiraAliceFixturePAT = "SYNTHETIC_NATIVE_JIRA_ALICE_NOT_REAL"
const jiraBobFixturePAT = "SYNTHETIC_NATIVE_JIRA_BOB_NOT_REAL"

type mcpFixture struct {
	*inferenceFixture
	jira                          *httptest.Server
	jiraTrust                     *x509.Certificate
	calls, identities, unexpected atomic.Int64
	aliceCalls, bobCalls          atomic.Int64
	onIssue                       atomic.Pointer[func()]
	issueStatus                   atomic.Int32
}

func makeMCPFixture(t *testing.T) *mcpFixture {
	return makeMCPFixtureOn(t, makeInferenceFixture(t), localhostProviderFixture)
}

func makeMCPFixtureOn(t *testing.T, inference *inferenceFixture, serve providerTLSFixture) *mcpFixture {
	t.Helper()
	x := &mcpFixture{inferenceFixture: inference}
	x.jira, x.jiraTrust = serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != "GET" {
			x.unexpected.Add(1)
			w.WriteHeader(405)
			return
		}
		var key, project, id string
		switch r.Header.Get("Authorization") {
		case "Bearer " + jiraAliceFixturePAT:
			key, project, id = "jira-alice", "ALPHA", "10001"
		case "Bearer " + jiraBobFixturePAT:
			key, project, id = "jira-bob", "BETA", "10002"
		default:
			x.unexpected.Add(1)
			w.WriteHeader(401)
			return
		}
		switch {
		case r.URL.Path == "/rest/api/2/myself" && r.URL.RawQuery == "":
			x.identities.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"key": key, "active": true})
		case strings.HasPrefix(r.URL.Path, "/rest/api/2/issue/"+project+"-") && len(r.URL.Query()) == 1 && r.URL.Query().Get("fields") == "project,summary,status,issuetype,description":
			x.calls.Add(1)
			if project == "ALPHA" {
				x.aliceCalls.Add(1)
			} else {
				x.bobCalls.Add(1)
			}
			if status := x.issueStatus.Load(); status != 0 {
				w.WriteHeader(int(status))
				_, _ = w.Write([]byte(jiraAliceFixturePAT))
				return
			}
			if hook := x.onIssue.Load(); hook != nil {
				(*hook)()
			}
			issue := strings.TrimPrefix(r.URL.Path, "/rest/api/2/issue/")
			fields := map[string]any{"project": map[string]string{"key": project, "id": id}, "summary": "DELEGROVE_JIRA_SYNTHETIC", "description": "Synthetic fixture issue, not a user ticket.", "status": map[string]string{"name": "Open"}, "issuetype": map[string]string{"name": "Bug"}}
			_ = json.NewEncoder(w).Encode(map[string]any{"key": issue, "fields": fields, "self": "https://unexpected.example.test"})
		default:
			x.unexpected.Add(1)
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(x.jira.Close)
	roots := x509.NewCertPool()
	roots.AddCert(x.gatewayTrust)
	roots.AddCert(x.jiraTrust)
	policy := x.broker.policy
	policy.Bindings = append(policy.Bindings, Binding{Provider: "jira-dc", Name: "jira-personal", Label: "Synthetic Jira", MCPBinding: "jira-broker", Audience: x.jira.URL, Mappings: []Mapping{
		{OwnerID: x.f.alice.Owner, TeamID: x.f.alice.Team, Subject: "jira-alice", JiraProjects: map[string]string{"ALPHA": "10001"}},
		{OwnerID: x.f.bob.Owner, TeamID: x.f.bob.Team, Subject: "jira-bob", JiraProjects: map[string]string{"BETA": "10002"}},
	}})
	var e error
	x.broker, e = NewWithRoots(x.f.db, x.f.secretStore(), policy, roots)
	if e != nil {
		t.Fatal(e)
	}
	mustPut(t, x.broker, x.f.alice, 0, jiraAliceFixturePAT)
	mustPut(t, x.broker, x.f.bob, 0, jiraBobFixturePAT)
	return x
}
func mcpRPC(t *testing.T, c *http.Client, base, ticket, body string, want int) string {
	t.Helper()
	r, e := http.NewRequestWithContext(t.Context(), "POST", base+"/mcp", strings.NewReader(body))
	if e != nil {
		t.Fatal(e)
	}
	r.Header.Set("Authorization", "Bearer "+ticket)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	r.Header.Set("MCP-Protocol-Version", mcpProtocol)
	res, e := c.Do(r)
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	data, e := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	if e != nil || res.StatusCode != want {
		t.Fatalf("MCP response %d (wanted %d)", res.StatusCode, want)
	}
	text := string(data)
	for _, secret := range []string{jiraAliceFixturePAT, jiraBobFixturePAT, aliceKey, bobKey, ticket, "unexpected.example.test"} {
		if strings.Contains(text, secret) {
			t.Fatal("secret or unauthorized metadata returned")
		}
	}
	return text
}
func rpcBody(id int, method, params string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":%q,"params":%s}`, id, method, params)
}
func issueBody(key string) string {
	return rpcBody(10, "tools/call", fmt.Sprintf(`{"name":"jira.get_issue","arguments":{"key":%q}}`, key))
}
func TestMCPWorkloadAuthorizationAndProtocol(t *testing.T) {
	x := makeMCPFixture(t)
	alice := x.f.executionAdapter(t, x.f.alice, model.KubernetesOpenCodeAdapter)
	bob := x.f.executionAdapter(t, x.f.bob, model.KubernetesOpenCodeAdapter)
	ca := makeWorkloadCA(t)
	server := inferenceServer(t, x.broker, ca)
	client := inferenceClient(t, server, ca.credential(t, alice))
	other := inferenceClient(t, server, ca.credential(t, bob))
	ticket, e := x.broker.IssueJiraFixtureTicket(t.Context(), alice, "litellm-personal")
	if e != nil {
		t.Fatal(e)
	}
	bobTicket, e := x.broker.IssueJiraFixtureTicket(t.Context(), bob, "litellm-personal")
	if e != nil {
		t.Fatal(e)
	}
	legacy, e := x.broker.IssueInferenceTicket(t.Context(), alice, "litellm-personal")
	if e != nil {
		t.Fatal(e)
	}
	reads := x.f.v.readCount()
	mcpRPC(t, client, server.URL, legacy, rpcBody(1, "tools/list", "{}"), 403)
	mcpRPC(t, other, server.URL, ticket, rpcBody(1, "tools/list", "{}"), 403)
	mcpRPC(t, client, server.URL, bobTicket, rpcBody(1, "tools/list", "{}"), 403)
	init := mcpRPC(t, client, server.URL, ticket, rpcBody(1, "initialize", `{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}`), 200)
	if !strings.Contains(init, mcpProtocol) || !strings.Contains(init, `"listChanged":false`) {
		t.Fatal("incorrect initialization")
	}
	mcpRPC(t, client, server.URL, ticket, `{"jsonrpc":"2.0","method":"notifications/initialized"}`, 202)
	list := mcpRPC(t, client, server.URL, ticket, rpcBody(2, "tools/list", "{}"), 200)
	if !strings.Contains(list, JiraGetIssueTool) || !strings.Contains(list, "ALPHA") || strings.Contains(list, "BETA") {
		t.Fatal("wrong catalog")
	}
	list = mcpRPC(t, other, server.URL, bobTicket, rpcBody(2, "tools/list", "{}"), 200)
	if !strings.Contains(list, "BETA") || strings.Contains(list, "ALPHA") {
		t.Fatal("wrong other catalog")
	}
	for _, p := range []string{
		rpcBody(3, "resources/list", "{}"), rpcBody(4, "tools/call", `{"name":"jira.write_issue","arguments":{"key":"ALPHA-1"}}`),
		rpcBody(5, "tools/call", `{"name":"jira.get_issue","arguments":{"key":"ALPHA-1","url":"https://unapproved.example.test"}}`),
		issueBody("BETA-1"), `{"jsonrpc":"2.0","id":3,"method":"tools/call","Method":"tools/list","params":{}}`,
		`[{"jsonrpc":"2.0","id":3,"method":"tools/list"}]`, `{"jsonrpc":"2.0","id":null,"method":"tools/list"}`,
	} {
		out := mcpRPC(t, client, server.URL, ticket, p, 200)
		if !strings.Contains(out, `"error"`) && !strings.Contains(out, `"isError":true`) {
			t.Fatal("invalid RPC accepted")
		}
	}
	mcpRPC(t, client, server.URL, ticket, `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"jira.get_issue","arguments":{"key":"ALPHA-1"}}}`, 400)
	if x.calls.Load() != 0 || x.f.v.readCount() != reads {
		t.Fatal("catalog/invalid calls read vault or Jira")
	}
	out := mcpRPC(t, client, server.URL, ticket, issueBody("ALPHA-42"), 200)
	if !strings.Contains(out, "DELEGROVE_JIRA_SYNTHETIC") || !strings.Contains(out, `"isError":false`) {
		t.Fatal("own issue unavailable")
	}
	if out = mcpRPC(t, other, server.URL, bobTicket, issueBody("BETA-2"), 200); !strings.Contains(out, "DELEGROVE_JIRA_SYNTHETIC") {
		t.Fatal("other own issue unavailable")
	}
	if x.calls.Load() != 2 || x.unexpected.Load() != 0 {
		t.Fatal("unexpected Jira calls")
	}
	var audit []model.MCPInvocation
	if e := x.f.db.Find(&audit).Error; e != nil || len(audit) != 2 {
		t.Fatal("wrong audit count", e)
	}
	for _, a := range audit {
		if a.Outcome != "succeeded" || a.Tool != JiraGetIssueTool || a.FinishedAt == nil || a.FinishedAt.Before(a.StartedAt) {
			t.Fatal("missing completed sanitized audit")
		}
		switch a.ExecutionID {
		case alice.ExecutionID:
			if a.OwnerID != x.f.alice.Owner || a.TeamID != x.f.alice.Team || a.SessionID != alice.SessionID {
				t.Fatal("Alice audit scope mismatch")
			}
		case bob.ExecutionID:
			if a.OwnerID != x.f.bob.Owner || a.TeamID != x.f.bob.Team || a.SessionID != bob.SessionID {
				t.Fatal("Bob audit scope mismatch")
			}
		default:
			t.Fatal("unexpected audit scope")
		}
	}
	raw, _ := json.Marshal(audit)
	for _, secret := range []string{jiraAliceFixturePAT, jiraBobFixturePAT, "ALPHA-42", "BETA-2", "DELEGROVE_JIRA_SYNTHETIC", ticket, bobTicket} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("sensitive data in audit")
		}
	}

	// An explicit Jira ticket cannot survive changed generation, even if the
	// same upstream identity remains approved. Old inference still works.
	if _, e = x.broker.Put(t.Context(), x.f.alice, "jira-personal", 1, jiraAliceFixturePAT); e != nil {
		t.Fatal(e)
	}
	mcpRPC(t, client, server.URL, ticket, rpcBody(6, "tools/list", "{}"), 403)
	renewed, e := x.broker.IssueJiraFixtureTicket(t.Context(), alice, "litellm-personal")
	if e != nil {
		t.Fatal(e)
	}
	var budget model.MCPBudget
	if e = x.f.db.Take(&budget, "execution_id = ?", alice.ExecutionID).Error; e != nil || budget.Calls != 1 || budget.ActiveID != nil {
		t.Fatal("MCP budget mismatch", e)
	}
	if e = x.f.db.Model(&budget).Update("calls", maximumMCPCalls).Error; e != nil {
		t.Fatal(e)
	}
	reads = x.f.v.readCount()
	out = mcpRPC(t, client, server.URL, renewed, issueBody("ALPHA-43"), 200)
	if !strings.Contains(out, `"isError":true`) || x.f.v.readCount() != reads || x.calls.Load() != 2 {
		t.Fatal("renewal bypassed call budget")
	}
}
func TestMCPRevocationDuringProviderAndHTTPBoundaries(t *testing.T) {
	x := makeMCPFixture(t)
	ref := x.f.executionAdapter(t, x.f.alice, model.KubernetesOpenCodeAdapter)
	ca := makeWorkloadCA(t)
	server := inferenceServer(t, x.broker, ca)
	client := inferenceClient(t, server, ca.credential(t, ref))
	ticket, e := x.broker.IssueJiraFixtureTicket(t.Context(), ref, "litellm-personal")
	if e != nil {
		t.Fatal(e)
	}
	req := func(method, path, body string, headers map[string]string, want int) {
		t.Helper()
		r, e := http.NewRequestWithContext(t.Context(), method, server.URL+path, strings.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("Authorization", "Bearer "+ticket)
		r.Header.Set("Content-Type", "application/json")
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		res, e := client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("%s %s => %d (want %d)", method, path, res.StatusCode, want)
		}
	}
	req("GET", "/mcp", "", nil, 405)
	req("DELETE", "/mcp", "", nil, 405)
	req("POST", "/mcp?x=1", issueBody("ALPHA-42"), nil, 400)
	req("POST", "/mcp", issueBody("ALPHA-42"), map[string]string{"Origin": "https://other.example.test"}, 400)
	req("POST", "/mcp", issueBody("ALPHA-42"), map[string]string{"Mcp-Session-Id": "foreign"}, 400)
	req("POST", "/mcp", issueBody("ALPHA-42"), map[string]string{"MCP-Protocol-Version": "2026-07-28"}, 400)
	req("POST", "/mcp", strings.Repeat("x", mcpBodyLimit+1), nil, 400)
	if x.calls.Load() != 0 {
		t.Fatal("invalid HTTP reached provider")
	}
	// Revoke the ticket itself, not just local team policy, while the actual
	// Jira issue request is in flight. Its guard prevents the next identity
	// read and result delivery even though the reusable user connection lives.
	digest, _ := grantDigest(ticket)
	hook := func() {
		x.onIssue.Store(nil)
		_ = x.f.db.Model(&model.InferenceTicket{}).Where("digest = ?", digest).Update("expires_at", time.Now().UTC().Add(-time.Second)).Error
	}
	x.onIssue.Store(&hook)
	identities := x.identities.Load()
	out := mcpRPC(t, client, server.URL, ticket, issueBody("ALPHA-42"), 200)
	if !strings.Contains(out, `"isError":true`) || strings.Contains(out, "DELEGROVE_JIRA_SYNTHETIC") || x.identities.Load() != identities+1 {
		t.Fatal("ticket revocation bypass")
	}
	mcpRPC(t, client, server.URL, ticket, rpcBody(7, "tools/list", "{}"), 403)
	var budget model.MCPBudget
	if e = x.f.db.Take(&budget, "execution_id = ?", ref.ExecutionID).Error; e != nil || budget.ActiveID != nil {
		t.Fatal("reservation not released", e)
	}
	var denied model.MCPInvocation
	if e = x.f.db.Take(&denied, "execution_id = ?", ref.ExecutionID).Error; e != nil || denied.Outcome != "denied" || denied.FinishedAt == nil {
		t.Fatal("revoked invocation not audited", e)
	}

	// Direct invocation with the validated proof, concurrent reservation denial.
	renewed, e := x.broker.IssueJiraFixtureTicket(t.Context(), ref, "litellm-personal")
	if e != nil {
		t.Fatal(e)
	}
	digest, _ = grantDigest(renewed)
	proof := WorkloadProof{ExecutionID: ref.ExecutionID, PodUID: ref.PodUID, Binding: ref.Binding, CertificateExpiresAt: time.Now().Add(time.Minute)}
	_, claim, e := x.broker.reserveMCP(t.Context(), digest, proof, "ALPHA-42")
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = x.broker.reserveMCP(t.Context(), digest, proof, "ALPHA-42"); e != ErrConflict {
		t.Fatal("concurrent MCP reservation accepted", e)
	}
	// Expire a synthetic crashed reservation, then claim a successor. Old
	// completion must never overwrite interrupted evidence or clear successor.
	expired := time.Now().UTC().Add(-time.Second)
	if e = x.f.db.Model(&model.MCPBudget{}).Where("execution_id = ?", ref.ExecutionID).Update("active_until", expired).Error; e != nil {
		t.Fatal(e)
	}
	if e = x.f.db.Model(&model.MCPInvocation{}).Where("id = ?", claim).Updates(map[string]any{"started_at": expired.Add(-time.Second), "expires_at": expired}).Error; e != nil {
		t.Fatal(e)
	}
	_, next, e := x.broker.reserveMCP(t.Context(), digest, proof, "ALPHA-42")
	if e != nil || next == claim {
		t.Fatal("successor reservation failed", e)
	}
	if e = x.broker.finishMCP(t.Context(), ref, claim, "interrupted", nil); e == nil {
		t.Fatal("late old completion accepted")
	}
	var prior model.MCPInvocation
	if e = x.f.db.Take(&prior, "id = ?", claim).Error; e != nil || prior.Outcome != "interrupted" || prior.FinishedAt == nil {
		t.Fatal("crashed invocation not retired", e)
	}
	if e = x.f.db.Take(&budget, "execution_id = ?", ref.ExecutionID).Error; e != nil || budget.ActiveID == nil || *budget.ActiveID != next {
		t.Fatal("late old completion disturbed successor", e)
	}
	if e = x.broker.finishMCP(t.Context(), ref, next, "interrupted", nil); e != nil {
		t.Fatal(e)
	}
}
func TestMCPAuditProviderFailureAndWriteFailure(t *testing.T) {
	x := makeMCPFixture(t)
	ref := x.f.executionAdapter(t, x.f.alice, model.KubernetesOpenCodeAdapter)
	ca := makeWorkloadCA(t)
	server := inferenceServer(t, x.broker, ca)
	client := inferenceClient(t, server, ca.credential(t, ref))
	ticket, e := x.broker.IssueJiraFixtureTicket(t.Context(), ref, "litellm-personal")
	if e != nil {
		t.Fatal(e)
	}
	for _, test := range []struct {
		status  int32
		outcome string
	}{{429, "rate_limited"}, {500, "unavailable"}} {
		x.issueStatus.Store(test.status)
		out := mcpRPC(t, client, server.URL, ticket, issueBody("ALPHA-42"), 200)
		if !strings.Contains(out, `"isError":true`) {
			t.Fatal("failed tool succeeded")
		}
		var count int64
		if e = x.f.db.Model(&model.MCPInvocation{}).Where("execution_id = ? AND outcome = ? AND finished_at IS NOT NULL", ref.ExecutionID, test.outcome).Count(&count).Error; e != nil || count != 1 {
			t.Fatalf("missing %s audit: %v", test.outcome, e)
		}
	}
	x.issueStatus.Store(0)
	reads := x.f.v.readCount()
	calls := x.calls.Load()
	// Simulate unavailable durable audit storage in this disposable database.
	if e = x.f.db.Migrator().DropTable(&model.MCPInvocation{}); e != nil {
		t.Fatal(e)
	}
	out := mcpRPC(t, client, server.URL, ticket, issueBody("ALPHA-42"), 200)
	if !strings.Contains(out, `"isError":true`) || x.calls.Load() != calls || x.f.v.readCount() != reads {
		t.Fatal("missing audit storage did not fail before upstream")
	}
	var budget model.MCPBudget
	if e = x.f.db.Take(&budget, "execution_id = ?", ref.ExecutionID).Error; e != nil || budget.Calls != 2 || budget.ActiveID != nil {
		t.Fatal("failed reservation not rolled back", e)
	}
}
func TestOpenCodeJiraFixtureCLI(t *testing.T) {
	binary := os.Getenv("DELEGROVE_TEST_OPENCODE_BINARY")
	if binary == "" {
		t.Skip("requires checked pinned OpenCode 2.2 CLI")
	}
	x := makeMCPFixture(t)
	work := t.TempDir()
	t.Setenv("DELEGROVE_TEST_OPENCODE_WORK", work)
	x.fixturePath.Store(work + "/marker.txt")
	x.mode.Store(6)
	ref := x.f.executionAdapter(t, x.f.alice, model.KubernetesOpenCodeAdapter)
	ca := makeWorkloadCA(t)
	server := inferenceServer(t, x.broker, ca)
	client := inferenceClient(t, server, ca.credential(t, ref))
	ticket, e := x.broker.IssueJiraFixtureTicket(t.Context(), ref, "litellm-personal")
	if e != nil {
		t.Fatal(e)
	}
	runPinnedCLIWithJira(t, binary, client, server.URL, ticket, liveKeys{Alice: aliceKey, Bob: bobKey, Throttled: "unused-fixture-throttle", Budget: "unused-fixture-budget"}, true)
	if x.calls.Load() != 1 || x.unexpected.Load() != 0 {
		t.Fatal("actual pinned CLI did not perform exactly one approved Jira tool call", x.calls.Load())
	}
	t.Log("Pinned OpenCode streamed real read and scoped Jira MCP tool calls through the separate mTLS workload bridge.")
}

func TestMCPMigrationPreservesInferenceOnlyTickets(t *testing.T) {
	x := makeMCPFixture(t)
	ref := x.f.executionAdapter(t, x.f.alice, model.KubernetesOpenCodeAdapter)
	ticket, e := x.broker.IssueInferenceTicket(t.Context(), ref, "litellm-personal")
	if e != nil {
		t.Fatal(e)
	}
	// Reproduce the pre-MCP ticket schema in an isolated test database.
	for _, column := range []string{"jira_connection_id", "jira_generation_id", "jira_connection_revision", "jira_policy_digest"} {
		if e = x.f.db.Exec("ALTER TABLE inference_tickets DROP COLUMN " + column).Error; e != nil {
			t.Fatal(e)
		}
	}
	if e = model.Migrate(x.f.db); e != nil {
		t.Fatal(e)
	}
	digest, _ := grantDigest(ticket)
	var saved model.InferenceTicket
	if e = x.f.db.Take(&saved, "digest = ?", digest).Error; e != nil || saved.JiraConnectionID != nil || saved.JiraGenerationID != nil || saved.JiraPolicyDigest != "" {
		t.Fatal("old ticket fabricated MCP permission", e)
	}
	ca := makeWorkloadCA(t)
	server := inferenceServer(t, x.broker, ca)
	client := inferenceClient(t, server, ca.credential(t, ref))
	res, e := proxyRequest(t, client, server.URL, ticket, "GET", "/v1/models", "")
	if got := readProxy(t, res, e, 200); !strings.Contains(got, `"id":"small"`) {
		t.Fatal("legacy inference ticket broken")
	}
	mcpRPC(t, client, server.URL, ticket, rpcBody(1, "tools/list", "{}"), 403)
}

func TestMCPControllerProvisioningAndRenewal(t *testing.T) {
	x := makeMCPFixture(t)
	ref := x.f.executionAdapter(t, x.f.alice, model.KubernetesOpenCodeAdapter)
	workloadCA, controllerCA := makeWorkloadCA(t), makeWorkloadCA(t)
	provision, e := NewJiraFixtureProvisioner(x.broker, workloadCA.cert, workloadCA.key, "litellm-personal")
	if e != nil {
		t.Fatal(e)
	}
	controller := httptest.NewUnstartedServer(provision.Handler())
	controller.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: controllerCA.pool}
	controller.StartTLS()
	t.Cleanup(controller.Close)
	roots := x509.NewCertPool()
	roots.AddCert(controller.Certificate())
	client, e := NewControllerClient(controller.URL, roots, workloadCA.pool, controllerCredential(t, controllerCA, ref.Binding, ref.HolderID))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(client.Close)
	issued, e := client.Provision(t.Context(), ref)
	if e != nil {
		t.Fatal(e)
	}
	cert, e := tls.X509KeyPair(issued.CertificatePEM, issued.PrivateKeyPEM)
	if e != nil {
		t.Fatal(e)
	}
	server := inferenceServer(t, x.broker, workloadCA)
	workload := inferenceClient(t, server, cert)
	if out := mcpRPC(t, workload, server.URL, issued.Ticket, rpcBody(1, "tools/list", "{}"), 200); !strings.Contains(out, "ALPHA") {
		t.Fatal("provisioned Jira ticket missing scoped catalog")
	}
	renewed, e := client.Renew(t.Context(), ref)
	if e != nil || renewed == issued.Ticket {
		t.Fatal("renewal refused", e)
	}
	if out := mcpRPC(t, workload, server.URL, renewed, issueBody("ALPHA-42"), 200); !strings.Contains(out, "DELEGROVE_JIRA_SYNTHETIC") {
		t.Fatal("renewed Jira capability failed")
	}
	if x.calls.Load() != 1 || x.unexpected.Load() != 0 {
		t.Fatal("unexpected Jira operations")
	}
}
