package broker

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runner"
)

type liveKeys struct {
	Alice     string `json:"alice"`
	Bob       string `json:"bob"`
	Throttled string `json:"throttled"`
	Budget    string `json:"budget"`
}

func TestLiteLLMLiveGateway(t *testing.T) {
	addr := os.Getenv("DELEGROVE_TEST_LITELLM_ADDR")
	if addr == "" {
		t.Skip("provide disposable TLS LiteLLM fixture")
	}
	if os.Getenv("LITELLM_MASTER_KEY") != "" || os.Getenv("DATABASE_URL") != "" {
		t.Fatal("the inference fixture must not receive gateway admin or database credentials")
	}
	u, e := url.Parse(addr)
	if e != nil || u.Scheme != "https" || net.ParseIP(u.Hostname()) == nil || !net.ParseIP(u.Hostname()).IsLoopback() {
		t.Fatal("the test only accepts a disposable loopback TLS gateway")
	}
	pem, e := os.ReadFile(os.Getenv("DELEGROVE_TEST_LITELLM_CA"))
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("invalid fixture CA")
	}
	keysFile := os.Getenv("DELEGROVE_TEST_LITELLM_KEYS")
	st, e := os.Stat(keysFile)
	if e != nil || st.Mode().Perm()&0077 != 0 {
		t.Fatal("fixture virtual-key file must be protected")
	}
	raw, e := os.ReadFile(keysFile)
	if e != nil {
		t.Fatal(e)
	}
	var keys liveKeys
	if json.Unmarshal(raw, &keys) != nil || keys.Alice == "" || keys.Bob == "" || keys.Throttled == "" || keys.Budget == "" {
		t.Fatal("invalid synthetic gateway keys")
	}
	f := makeBrokerFixture(t)
	policy := Policy{Bindings: []Binding{{Provider: "litellm", Name: "litellm-personal", Label: "LiteLLM", Audience: addr, ModelAliases: map[string]string{"small": "gateway-small", "large": "gateway-forbidden"}, Mappings: []Mapping{{OwnerID: f.alice.Owner, TeamID: f.alice.Team, Subject: "alice-upstream", Team: "alpha"}, {OwnerID: f.bob.Owner, TeamID: f.bob.Team, Subject: "bob-upstream", Team: "beta"}}}}}
	engine, e := NewWithRoots(f.db, f.v, policy, roots)
	if e != nil {
		t.Fatal(e)
	}
	connection := func(scope model.Scope, rev int64, key string) {
		t.Helper()
		v, e := engine.Put(t.Context(), scope, "litellm-personal", rev, key)
		if e != nil || v.State != "connected" {
			t.Fatalf("real virtual key verification failed: %v", e)
		}
	}
	// Keep real gateway fixture administration entirely outside Delegrove.
	if _, e = engine.Put(t.Context(), f.alice, "litellm-personal", 0, keys.Bob); e == nil {
		t.Fatal("cross-user key accepted")
	}
	connection(f.alice, 0, keys.Alice)
	connection(f.bob, 0, keys.Bob)
	aRef := f.execution(t, f.alice)
	bRef := f.execution(t, f.bob)
	ca := makeWorkloadCA(t)
	server := inferenceServer(t, engine, ca)
	aliceClient := inferenceClient(t, server, ca.credential(t, aRef))
	bobClient := inferenceClient(t, server, ca.credential(t, bRef))
	issue := func(ref ExecutionRef) string {
		t.Helper()
		token, e := engine.IssueInferenceTicket(t.Context(), ref, "litellm-personal")
		if e != nil {
			t.Fatal(e)
		}
		return token
	}
	aTicket, bTicket := issue(aRef), issue(bRef)
	check := func(c *http.Client, token, method, path, body string, want int) string {
		t.Helper()
		r, e := proxyRequest(t, c, server.URL, token, method, path, body)
		if e != nil {
			t.Fatal(e)
		}
		data := readProxy(t, r, nil, want)
		for _, secret := range []string{keys.Alice, keys.Bob, keys.Throttled, keys.Budget, aTicket, bTicket} {
			if strings.Contains(data, secret) {
				t.Fatal("real gateway credential or ticket leaked to response")
			}
		}
		return data
	}
	models := check(aliceClient, aTicket, "GET", "/v1/models", "", 200)
	if !strings.Contains(models, `"id":"small"`) || strings.Contains(models, "gateway-forbidden") {
		t.Fatal("model discovery not scoped")
	}
	check(aliceClient, aTicket, "POST", "/v1/chat/completions", strings.Replace(chatBody, `"small"`, `"large"`, 1), 403)
	if got := check(aliceClient, aTicket, "POST", "/v1/chat/completions", chatBody, 200); !strings.Contains(got, "[DONE]") {
		t.Fatal("alice actual stream failed")
	}
	if got := check(bobClient, bTicket, "POST", "/v1/chat/completions", chatBody, 200); !strings.Contains(got, "[DONE]") {
		t.Fatal("bob actual stream failed")
	}
	if binary := os.Getenv("DELEGROVE_TEST_OPENCODE_BINARY"); binary != "" {
		runPinnedCLI(t, binary, aliceClient, server.URL, aTicket, keys)
	}
	// Probe the actual pinned gateway's own-key spend-log API before rotating
	// the disposable user keys. No master credential or gateway DB is available
	// here. Each lookup must match the specific broker receipt, not a global
	// spend view or the provider's unrelated response ID.
	var actualUsage []usageExpectation
	for _, item := range []struct {
		ref    ExecutionRef
		scope  model.Scope
		secret string
	}{{aRef, f.alice, keys.Alice}, {bRef, f.bob, keys.Bob}} {
		var receipt model.InferenceAttempt
		if e = f.db.Where("execution_id = ? AND state = ?", item.ref.ExecutionID, "completed").Order("started_at").First(&receipt).Error; e != nil || receipt.GatewayCallID == nil || receipt.FinishedAt == nil {
			t.Fatal("missing precise fixture receipt for usage", e)
		}
		approval, e := engine.policy.approval(item.scope, "litellm-personal")
		if e != nil {
			t.Fatal(e)
		}
		x := usageExpectation{CallID: *receipt.GatewayCallID, ExecutionID: receipt.ExecutionID, SessionID: receipt.SessionID, TeamID: receipt.TeamID, KeyDigest: digestKey(item.secret), GatewayUser: approval.identity.Subject, GatewayTeam: approval.identity.Team, ModelAlias: receipt.ModelAlias, Target: approval.binding.ModelAliases[receipt.ModelAlias], StartedAt: receipt.StartedAt, FinishedAt: *receipt.FinishedAt}
		actualUsage = append(actualUsage, x)
		deadline := time.Now().Add(60 * time.Second)
		for {
			observed, e := readLiteLLMUsage(t.Context(), engine.http, approval, item.secret, x)
			if e != nil {
				t.Fatalf("actual own-key spend-log lookup failed: %v", e)
			}
			if observed.Known {
				if observed.ModelAlias != receipt.ModelAlias || observed.ObservedAt.IsZero() || observed.SpendUSD == "" {
					t.Fatal("actual usage observation incomplete")
				}
				if receipt.GatewayKeyDigest != x.KeyDigest || receipt.ConnectionID == nil || receipt.GenerationID == nil {
					t.Fatal("dispatch receipt missing private attribution")
				}
				stored, e := engine.ReconcileInferenceUsage(t.Context(), item.scope, receipt.ID)
				if e != nil || stored.CheckStatus != model.ModelUsageObserved || stored.SpendUSD == nil || *stored.SpendUSD != observed.SpendUSD || stored.PromptTokens == nil || *stored.PromptTokens != observed.PromptTokens || stored.ObservedAt == nil {
					t.Fatalf("actual gateway reconciliation did not persist exact typed usage: %v", e)
				}
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("actual own-key spend log did not become visible")
			}
			time.Sleep(time.Second)
		}
	}
	// Independently assert the real pinned gateway, not merely our local
	// reader, rejects querying Bob's hashed key and call ID with Alice's key.
	foreignReq, e := http.NewRequestWithContext(t.Context(), "GET", addr+usagePath(actualUsage[1]), nil)
	if e != nil {
		t.Fatal(e)
	}
	foreignReq.Header.Set("Authorization", "Bearer "+keys.Alice)
	foreignRes, e := engine.http.Do(foreignReq)
	if e != nil {
		t.Fatal("foreign usage denial request failed", e)
	}
	foreignRes.Body.Close()
	if foreignRes.StatusCode != http.StatusForbidden {
		t.Fatalf("gateway did not explicitly deny foreign spend read: HTTP %d", foreignRes.StatusCode)
	}
	t.Log("Actual LiteLLM v1.115.1 own virtual keys returned and durably reconciled exact typed usage for two separate teams; foreign key query denied. No admin credential.")
	// Cancel a live model stream via native OData. The broker must stop
	// delivering output and refuse the same ticket after cancellation.
	cancelRef := f.execution(t, f.bob)
	cancelClient := inferenceClient(t, server, ca.credential(t, cancelRef))
	cancelTicket := issue(cancelRef)
	r, e := proxyRequest(t, cancelClient, server.URL, cancelTicket, "POST", "/v1/chat/completions", strings.Replace(chatBody, "Synthetic test", "Synthetic cancellation", 1))
	if e != nil || r.StatusCode != 200 {
		t.Fatal("actual cancellation stream did not start", e)
	}
	f.request(t, f.bob, "POST", "/odata/Sessions("+cancelRef.SessionID.String()+")/Delegrove.Cancel", `{}`, 204)
	data, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if strings.Contains(string(data), "[DONE]") {
		t.Fatal("cancelled real gateway stream reported completion")
	}
	check(cancelClient, cancelTicket, "GET", "/v1/models", "", 403)
	// New actual virtual key for one-request/minute verifies throttling
	// without any gateway admin credentials inside the broker.
	connection(f.alice, 1, keys.Throttled)
	aTicket = issue(aRef)
	check(aliceClient, aTicket, "POST", "/v1/chat/completions", chatBody, 200)
	check(aliceClient, aTicket, "POST", "/v1/chat/completions", chatBody, 429)
	connection(f.alice, 2, keys.Budget)
	aTicket = issue(aRef)
	check(aliceClient, aTicket, "POST", "/v1/chat/completions", chatBody, 402)
	var receipts []model.InferenceAttempt
	if e = f.db.Order("started_at").Find(&receipts).Error; e != nil {
		t.Fatal(e)
	}
	var observed []map[string]string
	for _, a := range receipts {
		if a.State != "completed" {
			continue
		}
		if a.GatewayCallID == nil {
			t.Fatal("actual successful LiteLLM completion missing call ID")
		}
		user, team := "alice-upstream", "alpha"
		if a.OwnerID == f.bob.Owner {
			user, team = "bob-upstream", "beta"
		}
		observed = append(observed, map[string]string{"callId": a.GatewayCallID.String(), "user": user, "team": team, "execution": a.ExecutionID.String()})
	}
	if len(observed) < 3 {
		t.Fatal("missing real attributed calls")
	}
	if path := os.Getenv("DELEGROVE_TEST_LITELLM_RECEIPTS"); path != "" {
		out, _ := json.Marshal(observed)
		if e = os.WriteFile(path, out, 0600); e != nil {
			t.Fatal(e)
		}
	}
	t.Log("Real TLS LiteLLM: owned virtual keys, two user/team streams, forbidden model, throttling, budget denial, call IDs verified.")
}

// The current production runner is synthetic-only. This disposable local
// bridge presents a real verified client certificate to the trusted proxy,
// allowing us to test the pinned CLI protocol without introducing a public
// mint route, actual worker provisioning or a reusable gateway key.
func runPinnedCLI(t *testing.T, binary string, client *http.Client, base, ticket string, keys liveKeys) {
	t.Helper()
	runPinnedCLIWithJira(t, binary, client, base, ticket, keys, false)
}
func runPinnedCLIWithJira(t *testing.T, binary string, client *http.Client, base, ticket string, keys liveKeys, jira bool) {
	t.Helper()
	var localRaw [32]byte
	if _, e := rand.Read(localRaw[:]); e != nil {
		t.Fatal(e)
	}
	local := base64.RawURLEncoding.EncodeToString(localRaw[:])
	h, e := runner.InferenceBridge(base, client.Transport, runner.BridgeCredentials{LocalCapability: local, JiraFixture: jira, Ticket: func(context.Context) (string, error) { return ticket, nil }})
	if e != nil {
		t.Fatal(e)
	}
	bridge := httptest.NewServer(h)
	defer bridge.Close()

	work := os.Getenv("DELEGROVE_TEST_OPENCODE_WORK")
	if work == "" {
		t.Fatal("fixture work directory required")
	}
	if e = os.MkdirAll(work, 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(work, "marker.txt"), []byte("DELEGROVE_SYNTHETIC_MARKER\n"), 0600); e != nil {
		t.Fatal(e)
	}
	home := filepath.Join(work, "home")
	if e = os.MkdirAll(home, 0700); e != nil {
		t.Fatal(e)
	}
	raw, e := runner.RenderOpenCodeInferenceConfig("small", bridge.URL)
	if jira {
		raw, e = runner.RenderOpenCodeJiraFixtureConfig("small", bridge.URL)
	}
	if e != nil {
		t.Fatal(e)
	}

	path := filepath.Join(work, "opencode.json")
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	env := []string{"HOME=" + home, "PATH=" + os.Getenv("PATH"), "XDG_CONFIG_HOME=" + filepath.Join(home, "config"), "XDG_DATA_HOME=" + filepath.Join(home, "data"), "XDG_CACHE_HOME=" + filepath.Join(home, "cache"), "OPENCODE_CONFIG=" + path, "OPENCODE_DISABLE_AUTOUPDATE=true", "OPENCODE_DISABLE_MODELS_FETCH=true", "OPENCODE_DISABLE_DEFAULT_PLUGINS=true", "DELEGROVE_INFERENCE_TOKEN=" + local, "CI=true"}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	version := exec.CommandContext(ctx, binary, "--version")
	version.Env = env
	version.Dir = work
	versionOut, e := version.Output()
	if e != nil || !strings.Contains(string(versionOut), "2.2.0") {
		t.Fatal("unexpected OpenCode version")
	}
	denied := exec.CommandContext(ctx, binary, "run", "--standalone", "--model", "openai/gpt-4o-mini", "--format", "json", "Synthetic denied-provider check")
	denied.Env = env
	denied.Dir = work
	deniedOut, _ := denied.CombinedOutput()
	if !strings.Contains(string(deniedOut), "provider.no-route") || strings.Contains(string(deniedOut), `"type":"text"`) {
		t.Fatal("pinned CLI did not reject a direct provider model")
	}
	cmd := exec.CommandContext(ctx, binary, "run", "--standalone", "--auto", "--model", "delegrove/small", "--format", "json", "Read synthetic marker.txt using the read tool, then report it.")
	cmd.Env = env
	cmd.Dir = work
	out, e := cmd.CombinedOutput()
	if e != nil || !strings.Contains(string(out), "DELEGROVE_SYNTHETIC_MARKER") || !strings.Contains(string(out), "Synthetic tool result verified.") {
		t.Fatalf("pinned OpenCode failed synthetic tool call (error %v)", e)
	}
	for _, secret := range []string{keys.Alice, keys.Bob, keys.Throttled, keys.Budget, ticket, local} {
		if strings.Contains(string(out), secret) {
			t.Fatal("credential or scoped ticket leaked in CLI output")
		}
	}
	if jira {
		address, serverEnv, stop, e := runner.StartReadyJiraFixture(ctx, binary, work, env)
		if e != nil {
			t.Fatal("pinned OpenCode MCP readiness failed", e)
		}
		defer stop()
		cmd := exec.CommandContext(ctx, binary, "run", "--server", address, "--auto", "--model", "delegrove/small", "--format", "json", "Read synthetic Jira issue ALPHA-42 using the approved tool, then report it.")
		cmd.Env = serverEnv
		cmd.Dir = work
		out, e := cmd.CombinedOutput()
		if e != nil || !strings.Contains(string(out), "DELEGROVE_JIRA_SYNTHETIC") || !strings.Contains(string(out), "Synthetic Jira tool result verified.") {
			t.Fatalf("pinned OpenCode Jira round trip failed (error %v, marker %t, verification %t)", e, strings.Contains(string(out), "DELEGROVE_JIRA_SYNTHETIC"), strings.Contains(string(out), "Synthetic Jira tool result verified."))
		}
		for _, secret := range []string{keys.Alice, keys.Bob, keys.Throttled, keys.Budget, ticket, local, jiraAliceFixturePAT, jiraBobFixturePAT} {
			if strings.Contains(string(out), secret) {
				t.Fatal("credential or scoped ticket leaked in CLI Jira output")
			}
		}
	}
	// No reusable gateway key in the generated config or isolated CLI files.
	_ = filepath.WalkDir(work, func(path string, d os.DirEntry, e error) error {
		if e != nil || d.IsDir() {
			return nil
		}
		file, e := os.Open(path)
		if e != nil {
			return nil
		}
		defer file.Close()
		st, statErr := file.Stat()
		if statErr != nil || st.Size() > 128*1024*1024 {
			t.Error("could not inspect isolated CLI file")
			return nil
		}
		data, readErr := io.ReadAll(file)
		if readErr != nil {
			t.Error("could not inspect isolated CLI file")
			return nil
		}
		for _, secret := range []string{keys.Alice, keys.Bob, keys.Throttled, keys.Budget, ticket, jiraAliceFixturePAT, jiraBobFixturePAT} {
			if strings.Contains(string(data), secret) {
				t.Error("gateway key leaked into OpenCode isolated workspace")
			}
		}
		return nil
	})
	t.Log("Pinned OpenCode v2.2.0 streamed a real synthetic read-tool call through the certificate-authenticated inference broker.")
}
