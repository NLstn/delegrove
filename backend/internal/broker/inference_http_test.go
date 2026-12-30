package broker

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/access"
	"github.com/nlstn/delegrove/backend/internal/model"
)

type workloadCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func makeWorkloadCA(t *testing.T) workloadCA {
	t.Helper()
	return makeWorkloadCAWithLifetime(t, time.Hour)
}
func makeWorkloadCAWithLifetime(t *testing.T, lifetime time.Duration) workloadCA {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Disposable workload CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(lifetime), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	ca, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return workloadCA{cert: ca, key: key, pool: pool}
}
func (ca workloadCA) credential(t *testing.T, ref ExecutionRef) tls.Certificate {
	t.Helper()
	uri, e := url.Parse("spiffe://delegrove/installation/" + strings.TrimPrefix(ref.Binding, "sha256:") + "/pod/" + ref.PodUID + "/execution/" + ref.ExecutionID.String())
	if e != nil {
		t.Fatal(e)
	}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if e != nil {
		t.Fatal(e)
	}
	tmpl := &x509.Certificate{SerialNumber: serial, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), URIs: []*url.URL{uri}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if e != nil {
		t.Fatal(e)
	}
	return tls.Certificate{Certificate: [][]byte{der, ca.cert.Raw}, PrivateKey: key}
}
func inferenceServer(t *testing.T, b *Broker, ca workloadCA) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(b.InferenceHandler())
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca.pool}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}
func inferenceClient(t *testing.T, server *httptest.Server, cert tls.Certificate) *http.Client {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, Certificates: []tls.Certificate{cert}}}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 15 * time.Second}
}

type inferenceFixture struct {
	f               *brokerFixture
	broker          *Broker
	gateway         *httptest.Server
	gatewayTrust    *x509.Certificate
	mode            atomic.Int64
	chatCalls       atomic.Int64
	keyInfoCalls    atomic.Int64
	modelListCalls  atomic.Int64
	lastUser        atomic.Value
	callID          uuid.UUID
	cancelObserved  chan struct{}
	fixturePath     atomic.Value
	usageHandler    atomic.Value
	workspaceWrite  atomic.Bool
	workspaceEdited atomic.Bool
	twoTeamPilot    atomic.Bool
	textAssetPilot  atomic.Bool
	alphaTextSeen   atomic.Bool
	betaTextSeen    atomic.Bool
	hold            atomic.Pointer[heldInferenceFixture]
	interactiveChat atomic.Pointer[func(http.ResponseWriter, map[string]json.RawMessage, string)]
}

// Hold an exact synthetic execution's gateway stream until the proxy closes
// the request. A distinct execution can still use the same test gateway.
type heldInferenceFixture struct {
	execution           uuid.UUID
	started, done       chan struct{}
	startOnce, doneOnce sync.Once
	calls               atomic.Int64
	ended               atomic.Int64
}

func newHeldInferenceFixture(id uuid.UUID) *heldInferenceFixture {
	return &heldInferenceFixture{execution: id, started: make(chan struct{}), done: make(chan struct{})}
}

type providerTLSFixture func(*testing.T, http.Handler) (*httptest.Server, *x509.Certificate)

func localhostProviderFixture(t *testing.T, h http.Handler) (*httptest.Server, *x509.Certificate) {
	t.Helper()
	s := httptest.NewTLSServer(h)
	return s, s.Certificate()
}

func makeInferenceFixture(t *testing.T) *inferenceFixture {
	return makeInferenceFixtureOn(t, makeBrokerFixture(t), localhostProviderFixture)
}

func makeInferenceFixtureOn(t *testing.T, f *brokerFixture, serve providerTLSFixture) *inferenceFixture {
	t.Helper()
	x := &inferenceFixture{f: f, callID: uuid.New(), cancelObserved: make(chan struct{}, 1)}
	x.gateway, x.gatewayTrust = serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		user, team := "", ""
		switch key {
		case aliceKey, rotatedKey:
			user, team = "alice-upstream", "alpha"
		case bobKey:
			user, team = "bob-upstream", "beta"
		default:
			w.WriteHeader(401)
			return
		}
		target := "gateway-small"
		sourceMarker := "private synthetic source alice"
		issueKey := "ALPHA-42"
		editedSource := "DELEGROVE_WORKSPACE_UPDATED\n"
		if x.twoTeamPilot.Load() && user == "bob-upstream" {
			target = "gateway-large"
			sourceMarker = "private synthetic source bob"
			issueKey = "BETA-42"
			editedSource = "DELEGROVE_WORKSPACE_UPDATED_BOB\n"
		}
		switch r.URL.Path {
		case "/spend/logs/v2":
			if handler := x.usageHandler.Load(); handler != nil {
				handler.(func(http.ResponseWriter, *http.Request, string))(w, r, key)
				return
			}
			w.WriteHeader(404)
		case "/key/info":
			x.keyInfoCalls.Add(1)
			sum := sha256.Sum256([]byte(key))
			_ = json.NewEncoder(w).Encode(map[string]any{"key": hex.EncodeToString(sum[:]), "info": map[string]any{"user_id": user, "team_id": team, "status": "active", "blocked": false}})
		case "/v1/models":
			x.modelListCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]string{{"id": target}, {"id": "forbidden"}}})
		case "/v1/chat/completions":
			x.chatCalls.Add(1)
			x.lastUser.Store(user)
			var doc map[string]json.RawMessage
			if json.NewDecoder(r.Body).Decode(&doc) != nil || string(doc["model"]) != fmt.Sprintf("%q", target) || string(doc["user"]) != fmt.Sprintf("%q", user) || r.Header.Get("X-LiteLLM-Team-ID") != "" || r.Header.Get("X-Untrusted") != "" {
				w.WriteHeader(400)
				return
			}
			var meta map[string]string
			if json.Unmarshal([]byte(r.Header.Get("x-litellm-spend-logs-metadata")), &meta) != nil || meta["delegrove_execution"] == "" || meta["delegrove_team"] == "" || meta["delegrove_session"] == "" || meta["forged"] != "" {
				w.WriteHeader(400)
				return
			}
			if hook := x.interactiveChat.Load(); hook != nil {
				w.Header().Set("x-litellm-call-id", uuid.NewString())
				(*hook)(w, doc, target)
				return
			}
			if hold := x.hold.Load(); hold != nil && meta["delegrove_execution"] == hold.execution.String() {
				hold.calls.Add(1)
				w.Header().Set("x-litellm-call-id", uuid.NewString())
				w.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprintf(w, `data: {"id":"held","object":"chat.completion.chunk","created":1,"model":%q,"choices":[{"index":0,"delta":{"role":"assistant","content":"Synthetic held "},"finish_reason":null}]}`+"\n\n", target)
				w.(http.Flusher).Flush()
				hold.startOnce.Do(func() { close(hold.started) })
				<-r.Context().Done()
				hold.ended.Add(1)
				hold.doneOnce.Do(func() { close(hold.done) })
				return
			}
			w.Header().Set("x-litellm-call-id", x.callID.String())
			switch x.mode.Load() {
			case 1:
				w.Header().Set("Retry-After", "3")
				w.WriteHeader(429)
				_, _ = w.Write([]byte(key))
				return
			case 2:
				w.WriteHeader(422)
				_, _ = w.Write([]byte(`{"error":{"type":"budget_exceeded","message":"` + key + `"}}`))
				return
			}
			if mode := x.mode.Load(); mode == 5 || mode == 6 || mode == 7 || mode == 8 {
				w.Header().Set("x-litellm-call-id", uuid.NewString())
				w.Header().Set("Content-Type", "text/event-stream")
				var msgs []struct {
					Role    string          `json:"role"`
					Content json.RawMessage `json:"content"`
				}
				var tools []struct {
					Function struct {
						Name       string `json:"name"`
						Parameters struct {
							Properties map[string]json.RawMessage `json:"properties"`
						} `json:"parameters"`
					} `json:"function"`
				}
				if json.Unmarshal(doc["messages"], &msgs) != nil {
					w.WriteHeader(400)
					return
				}
				_ = json.Unmarshal(doc["tools"], &tools)
				toolResult, marker, wantJira := false, false, false
				jiraMarker := false
				skillMarker := false
				textPilot := mode == 8 && x.textAssetPilot.Load()
				textTeam, otherTextTeam := "ALPHA", "BETA"
				if user == "bob-upstream" {
					textTeam, otherTextTeam = "BETA", "ALPHA"
				}
				ownInstruction, ownDescription, ownBody := "DG_"+textTeam+"_APPROVED_INSTRUCTION", "DG_"+textTeam+"_APPROVED_SKILL_DESCRIPTION", "DG_"+textTeam+"_APPROVED_SKILL_BODY"
				toolCount := 0
				for _, msg := range msgs {
					if msg.Role == "user" && strings.Contains(string(msg.Content), "synthetic Jira issue "+issueKey) {
						wantJira = true
					}
				}
				expectedMarker := "DELEGROVE_SYNTHETIC_MARKER"
				if wantJira {
					expectedMarker = "DELEGROVE_JIRA_SYNTHETIC"
				}
				if mode == 7 || mode == 8 {
					expectedMarker = sourceMarker
				}
				for _, msg := range msgs {
					if msg.Role == "tool" {
						toolResult = true
						toolCount++
						marker = marker || strings.Contains(string(msg.Content), expectedMarker)
						jiraMarker = jiraMarker || (strings.Contains(string(msg.Content), "DELEGROVE_JIRA_SYNTHETIC") && (!x.twoTeamPilot.Load() || strings.Contains(string(msg.Content), issueKey)))
					}
				}
				if textPilot {
					// Require the active team's exact managed instruction and skill
					// description on the actual task requests (title calls have no tools).
					rawMessages := string(doc["messages"])
					if strings.Contains(rawMessages, "DG_"+otherTextTeam+"_APPROVED_") {
						w.WriteHeader(403)
						return
					}
					if wantJira && len(tools) > 0 && (!strings.Contains(rawMessages, ownInstruction) || !strings.Contains(rawMessages, ownDescription)) {
						w.WriteHeader(403)
						return
					}
					for _, msg := range msgs {
						if msg.Role == "tool" && strings.Contains(string(msg.Content), ownBody) {
							skillMarker = true
						}
					}
					if skillMarker && strings.Contains(rawMessages, ownInstruction) {
						if user == "bob-upstream" {
							x.betaTextSeen.Store(true)
						} else {
							x.alphaTextSeen.Store(true)
						}
					}
				}
				if toolResult && !marker && !(mode == 8 && jiraMarker) && !(textPilot && skillMarker) {
					w.WriteHeader(400)
					return
				}
				finish := "stop"
				content := "Synthetic title"
				delta := chunkDelta{Role: "assistant", Content: &content}
				finished := toolResult && (mode != 7 || toolCount >= 2) && (mode != 8 || toolCount >= 3 && jiraMarker && marker) && (!textPilot || skillMarker && toolCount >= 4)
				if finished {
					if mode == 7 || mode == 8 {
						x.workspaceEdited.Store(true)
					}
					content = "Synthetic tool result verified."
					if wantJira {
						content = "Synthetic Jira tool result verified."
						if mode == 8 {
							content += " Synthetic tool result verified."
						}
					}
				} else {
					for _, tool := range tools {
						if textPilot && wantJira && !skillMarker {
							if tool.Function.Name == "skill" {
								arg := fmt.Sprintf(`{"id":%q}`, strings.ToLower(textTeam)+"-review")
								delta = chunkDelta{Role: "assistant", ToolCalls: []chunkTool{{Index: 0, ID: "call_skill_fixture", Type: "function", Function: &chunkFunction{Name: "skill", Arguments: &arg}}}}
								finish = "tool_calls"
								break
							}
							continue
						}
						if wantJira && (mode != 8 || !jiraMarker) {
							if _, ok := tool.Function.Parameters.Properties["key"]; ok && strings.Contains(tool.Function.Name, "jira") {
								arg := fmt.Sprintf(`{"key":%q}`, issueKey)
								delta = chunkDelta{Role: "assistant", ToolCalls: []chunkTool{{Index: 0, ID: "call_jira_fixture", Type: "function", Function: &chunkFunction{Name: tool.Function.Name, Arguments: &arg}}}}
								finish = "tool_calls"
								break
							}
							continue
						}
						name := "read"
						if (mode == 7 || mode == 8) && marker {
							name = "write"
						}
						if tool.Function.Name == name {
							field := "path"
							if _, ok := tool.Function.Parameters.Properties["filePath"]; ok {
								field = "filePath"
							}
							path := "/workspace/marker.txt"
							if v := x.fixturePath.Load(); v != nil {
								path = v.(string)
							}
							argMap := map[string]string{field: path}
							if (mode == 7 || mode == 8) && marker {
								argMap["content"] = editedSource
								x.workspaceWrite.Store(true)
							}
							args, _ := json.Marshal(argMap)
							arg := string(args)
							delta = chunkDelta{Role: "assistant", ToolCalls: []chunkTool{{Index: 0, ID: "call_fixture_" + name, Type: "function", Function: &chunkFunction{Name: name, Arguments: &arg}}}}
							finish = "tool_calls"
							break
						}
					}
				}
				for _, choice := range []chunkChoice{{Delta: delta}, {FinishReason: &finish}} {
					encoded, _ := json.Marshal(chatChunk{ID: "synthetic", Object: "chat.completion.chunk", Created: 1, Model: target, Choices: []chunkChoice{choice}})
					fmt.Fprintf(w, "data: %s\n\n", encoded)
					w.(http.Flusher).Flush()
				}
				fmt.Fprint(w, "data: [DONE]\n\n")
				w.(http.Flusher).Flush()
				return
			}
			w.Header().Set("X-Unsafe-Upstream", key)
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprintf(w, `data: {"id":"upstream","object":"chat.completion.chunk","created":1,"model":%q,"choices":[{"index":0,"delta":{"role":"assistant","content":"Synthetic "},"finish_reason":null}]}`+"\n\n", target)
			w.(http.Flusher).Flush()
			if x.mode.Load() == 3 {
				<-r.Context().Done()
				select {
				case x.cancelObserved <- struct{}{}:
				default:
				}
				return
			}
			if x.mode.Load() == 4 {
				for _, part := range []string{key[:len(key)/2], key[len(key)/2:]} {
					obj, _ := json.Marshal(chatChunk{Object: "chat.completion.chunk", Choices: []chunkChoice{{Delta: chunkDelta{Content: &part}}}})
					fmt.Fprintf(w, "data: %s\n\n", obj)
					w.(http.Flusher).Flush()
				}
				return
			}
			fmt.Fprintf(w, `data: {"id":"upstream","object":"chat.completion.chunk","created":1,"model":%q,"choices":[{"index":0,"delta":{"content":"response"},"finish_reason":"stop"}]}`+"\n\n", target)
			fmt.Fprint(w, "data: [DONE]\n\n")
			w.(http.Flusher).Flush()
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(x.gateway.Close)
	roots := x509.NewCertPool()
	roots.AddCert(x.gatewayTrust)
	p := Policy{Bindings: []Binding{{Provider: "litellm", Name: "litellm-personal", Label: "LiteLLM", Audience: x.gateway.URL, ModelAliases: map[string]string{"small": "gateway-small", "large": "gateway-large"}, Mappings: []Mapping{{OwnerID: f.alice.Owner, TeamID: f.alice.Team, Subject: "alice-upstream", Team: "alpha"}, {OwnerID: f.bob.Owner, TeamID: f.bob.Team, Subject: "bob-upstream", Team: "beta"}}}}}
	var e error
	x.broker, e = NewWithRoots(f.db, f.secretStore(), p, roots)
	if e != nil {
		t.Fatal(e)
	}
	for _, item := range []struct {
		scope model.Scope
		key   string
	}{{f.alice, aliceKey}, {f.bob, bobKey}} {
		if v, e := x.broker.Put(t.Context(), item.scope, "litellm-personal", 0, item.key); e != nil || v.State != "connected" {
			t.Fatal("actual connection verification failed", e)
		}
	}
	return x
}

const chatBody = `{"model":"small","messages":[{"role":"user","content":"Synthetic test"}],"stream":true}`

func proxyRequest(t *testing.T, c *http.Client, server, token, method, path, body string) (*http.Response, error) {
	t.Helper()
	req, e := http.NewRequestWithContext(t.Context(), method, server+path, strings.NewReader(body))
	if e != nil {
		t.Fatal(e)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-LiteLLM-Team-ID", "FORGED")
	req.Header.Set("X-Untrusted", "FORGED")
	req.Header.Set("x-litellm-spend-logs-metadata", `{"forged":"yes"}`)
	return c.Do(req)
}
func readProxy(t *testing.T, r *http.Response, e error, want int) string {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
	defer r.Body.Close()
	data, e := io.ReadAll(r.Body)
	if e != nil {
		t.Fatal("proxy read failed", e)
	}
	if r.StatusCode != want {
		t.Fatalf("status %d expected %d; body %s", r.StatusCode, want, data)
	}
	for _, key := range []string{aliceKey, bobKey, rotatedKey} {
		if strings.Contains(string(data), key) || strings.Contains(fmt.Sprint(r.Header), key) {
			t.Fatal("credential canary leaked")
		}
	}
	return string(data)
}
func TestInferenceMTLSBoundStreaming(t *testing.T) {
	x := makeInferenceFixture(t)
	b := x.broker
	f := x.f
	aRef := f.execution(t, f.alice)
	bRef := f.execution(t, f.bob)
	ca := makeWorkloadCA(t)
	server := inferenceServer(t, b, ca)
	aliceClient := inferenceClient(t, server, ca.credential(t, aRef))
	bobClient := inferenceClient(t, server, ca.credential(t, bRef))
	aToken, e := b.IssueInferenceTicket(t.Context(), aRef, "litellm-personal")
	if e != nil {
		t.Fatal(e)
	}
	bToken, e := b.IssueInferenceTicket(t.Context(), bRef, "litellm-personal")
	if e != nil {
		t.Fatal(e)
	}
	before := f.v.readCount()
	r, e := proxyRequest(t, bobClient, server.URL, aToken, "GET", "/v1/models", "")
	readProxy(t, r, e, 403)
	r, e = proxyRequest(t, aliceClient, server.URL, aToken, "POST", "/v1/chat/completions", strings.Replace(chatBody, `"small"`, `"forbidden"`, 1))
	readProxy(t, r, e, 403)
	r, e = proxyRequest(t, aliceClient, server.URL, aToken, "GET", "/key/info", "")
	readProxy(t, r, e, 404)
	if f.v.readCount() != before || x.chatCalls.Load() != 0 {
		t.Fatal("denied proxy accessed vault or provider")
	}
	r, e = proxyRequest(t, aliceClient, server.URL, aToken, "GET", "/v1/models", "")
	models := readProxy(t, r, e, 200)
	if !strings.Contains(models, `"id":"small"`) || strings.Contains(models, "gateway-small") || strings.Contains(models, "forbidden") {
		t.Fatal("wrong model inventory", models)
	}
	for _, v := range []struct {
		client      *http.Client
		token, user string
	}{{aliceClient, aToken, "alice-upstream"}, {bobClient, bToken, "bob-upstream"}} {
		r, e = proxyRequest(t, v.client, server.URL, v.token, "POST", "/v1/chat/completions", chatBody)
		got := readProxy(t, r, e, 200)
		if !strings.Contains(got, "Synthetic ") || !strings.Contains(got, "response") || !strings.Contains(got, "[DONE]") || strings.Contains(got, "gateway-small") || x.lastUser.Load() != v.user {
			t.Fatal("stream or attribution incorrect")
		}
	}
	x.mode.Store(1)
	r, e = proxyRequest(t, aliceClient, server.URL, aToken, "POST", "/v1/chat/completions", chatBody)
	if r == nil || r.Header.Get("Retry-After") != "3" {
		t.Fatal("retry guidance lost", e)
	}
	readProxy(t, r, e, 429)
	x.mode.Store(2)
	r, e = proxyRequest(t, bobClient, server.URL, bToken, "POST", "/v1/chat/completions", chatBody)
	if got := readProxy(t, r, e, 402); !strings.Contains(got, "budget_exceeded") {
		t.Fatal("budget not distinguished")
	}
	x.mode.Store(4)
	r, e = proxyRequest(t, aliceClient, server.URL, aToken, "POST", "/v1/chat/completions", chatBody)
	got := readProxy(t, r, e, 200)
	if strings.Contains(got, "[DONE]") || strings.Contains(got, aliceKey[:len(aliceKey)/2]) || strings.Contains(got, aliceKey[len(aliceKey)/2:]) {
		t.Fatal("split credential escaped or invalid stream completed")
	}
	x.mode.Store(3)
	r, e = proxyRequest(t, aliceClient, server.URL, aToken, "POST", "/v1/chat/completions", chatBody)
	if e != nil || r.StatusCode != 200 {
		t.Fatal("could not start cancellation stream", e)
	}
	f.request(t, f.alice, "POST", "/odata/Sessions("+aRef.SessionID.String()+")/Delegrove.Cancel", `{}`, 204)
	cancelData, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if strings.Contains(string(cancelData), "[DONE]") {
		t.Fatal("cancelled stream completed")
	}
	select {
	case <-x.cancelObserved:
	case <-time.After(4 * time.Second):
		t.Fatal("upstream request not cancelled")
	}
	r, e = proxyRequest(t, aliceClient, server.URL, aToken, "GET", "/v1/models", "")
	readProxy(t, r, e, 403)
	var receipts []model.InferenceAttempt
	if e = f.db.Order("started_at").Find(&receipts).Error; e != nil || len(receipts) != 6 {
		t.Fatalf("unexpected receipt count %d %v", len(receipts), e)
	}
	states := []string{"completed", "completed", "throttled", "budget_exceeded", "invalid_response", "cancelled"}
	for i, a := range receipts {
		if a.State != states[i] || a.GatewayCallID == nil || *a.GatewayCallID != x.callID || a.FinishedAt == nil {
			t.Fatalf("incorrect receipt at %d: %+v", i, a)
		}
	}
	raw, _ := json.Marshal(receipts)
	for _, secret := range []string{aliceKey, bobKey, aToken, bToken, "Synthetic test", "Synthetic response"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatal("receipt persisted private material")
		}
	}
}

// Use the trusted membership administration path, not a direct fixture DB
// mutation, to revoke an actual in-flight mTLS-protected gateway request.
func TestInferenceActiveMembershipRevocation(t *testing.T) {
	x := makeInferenceFixture(t)
	f, b := x.f, x.broker
	a, other := f.execution(t, f.alice), f.execution(t, f.bob)
	hold := newHeldInferenceFixture(a.ExecutionID)
	x.hold.Store(hold)
	ca := makeWorkloadCA(t)
	server := inferenceServer(t, b, ca)
	alice, bob := inferenceClient(t, server, ca.credential(t, a)), inferenceClient(t, server, ca.credential(t, other))
	aToken, e := b.IssueInferenceTicket(t.Context(), a, "litellm-personal")
	combinedMust(t, e)
	bToken, e := b.IssueInferenceTicket(t.Context(), other, "litellm-personal")
	combinedMust(t, e)
	resp, e := proxyRequest(t, alice, server.URL, aToken, "POST", "/v1/chat/completions", chatBody)
	combinedMust(t, e)
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("held stream returned %d", resp.StatusCode)
	}
	select {
	case <-hold.started:
	case <-time.After(5 * time.Second):
		t.Fatal("gateway never observed held request")
	}
	admin := model.User{ID: uuid.New(), Issuer: "https://identity.example.test", Subject: "fixture-admin", Email: "fixture-admin@example.test", PlatformAdmin: true}
	combinedMust(t, f.db.Create(&admin).Error)
	store := access.New(f.db)
	combinedMust(t, store.SetManualRole(t.Context(), admin.ID, f.bob.Team, f.bob.Owner, model.TeamAdmin))
	// The stream's periodic authorization recheck must survive unrelated
	// changes; hold it across multiple rechecks before revoking Alice.
	select {
	case <-hold.done:
		t.Fatal("unrelated membership change cancelled Alice's active stream")
	case <-time.After(2500 * time.Millisecond):
	}
	// Bob's own prior ticket should be fenced by his actual role change.
	respBob, err := proxyRequest(t, bob, server.URL, bToken, "POST", "/v1/chat/completions", chatBody)
	readProxy(t, respBob, err, 403)
	bToken, e = b.IssueInferenceTicket(t.Context(), other, "litellm-personal")
	combinedMust(t, e)
	combinedMust(t, store.SetManualRole(t.Context(), admin.ID, f.bob.Team, f.bob.Owner, model.TeamAdmin))
	combinedMust(t, store.SetManualRole(t.Context(), admin.ID, f.alice.Team, f.alice.Owner, ""))
	raw, e := io.ReadAll(resp.Body)
	if e != nil {
		t.Fatal("held stream read failed", e)
	}
	if !bytes.Contains(raw, []byte("Synthetic held")) || bytes.Contains(raw, []byte("[DONE]")) {
		t.Fatal("revoked stream did not end without completion")
	}
	select {
	case <-hold.done:
	case <-time.After(5 * time.Second):
		t.Fatal("provider request did not end after access revocation")
	}
	resp, e = proxyRequest(t, alice, server.URL, aToken, "POST", "/v1/chat/completions", chatBody)
	readProxy(t, resp, e, 403)
	if hold.calls.Load() != 1 {
		t.Fatal("revoked execution reached provider again")
	}
	// Bob's preexisting ticket remains authorized; Alice's old ticket
	// remains permanently invalid even if the scope is later restored.
	combinedMust(t, access.New(f.db).SetManualRole(t.Context(), admin.ID, f.alice.Team, f.alice.Owner, model.TeamMember))
	resp, e = proxyRequest(t, alice, server.URL, aToken, "POST", "/v1/chat/completions", chatBody)
	readProxy(t, resp, e, 403)
	resp, e = proxyRequest(t, bob, server.URL, bToken, "POST", "/v1/chat/completions", chatBody)
	if stream := readProxy(t, resp, e, 200); !strings.Contains(stream, "[DONE]") {
		t.Fatal("unaffected team did not complete")
	}
	var attempt model.InferenceAttempt
	combinedMust(t, f.db.Take(&attempt, "execution_id = ?", a.ExecutionID).Error)
	if attempt.State != "cancelled" || attempt.FinishedAt == nil || attempt.OwnerID != f.alice.Owner || attempt.TeamID != f.alice.Team || attempt.GatewayCallID == nil {
		t.Fatal("revoked stream lacked exact cancelled receipt")
	}
}

func TestInferenceLegacyEpochCannotReauthorize(t *testing.T) {
	x := makeInferenceFixture(t)
	ref := x.f.execution(t, x.f.alice)
	token, e := x.broker.IssueInferenceTicket(t.Context(), ref, "litellm-personal")
	combinedMust(t, e)
	// Recreate the legacy epoch-less schema in the disposable fixture.
	// Its persisted ticket's revision was the old global policy counter.
	var legacy model.AccessPolicy
	combinedMust(t, x.f.db.Take(&legacy, "id = ?", 1).Error)
	var before model.InferenceTicket
	combinedMust(t, x.f.db.Take(&before, "execution_id = ?", ref.ExecutionID).Error)
	if before.AccessRevision != legacy.Revision {
		t.Fatal("fixture ticket is not a legacy-equivalent revision")
	}
	combinedMust(t, x.f.db.Migrator().DropTable(&model.AccessEpoch{}))
	combinedMust(t, model.Migrate(x.f.db))
	ca := makeWorkloadCA(t)
	server := inferenceServer(t, x.broker, ca)
	client := inferenceClient(t, server, ca.credential(t, ref))
	reads := x.f.v.readCount()
	resp, e := proxyRequest(t, client, server.URL, token, "POST", "/v1/chat/completions", chatBody)
	readProxy(t, resp, e, 403)
	if x.f.v.readCount() != reads || x.chatCalls.Load() != 0 {
		t.Fatal("legacy ticket reached a provider after migration")
	}
	fresh, e := x.broker.IssueInferenceTicket(t.Context(), ref, "litellm-personal")
	combinedMust(t, e)
	resp, e = proxyRequest(t, client, server.URL, fresh, "POST", "/v1/chat/completions", chatBody)
	if stream := readProxy(t, resp, e, 200); !strings.Contains(stream, "[DONE]") {
		t.Fatal("fresh reauthorized ticket did not complete")
	}
}

func TestInferenceProofRequired(t *testing.T) {
	x := makeInferenceFixture(t)
	ref := x.f.execution(t, x.f.alice)
	token, e := x.broker.IssueInferenceTicket(t.Context(), ref, "litellm-personal")
	if e != nil {
		t.Fatal(e)
	}
	req := httptest.NewRequest("GET", "/v1/models", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-Delegrove-Pod-UID", ref.PodUID)
	w := httptest.NewRecorder()
	x.broker.InferenceHandler().ServeHTTP(w, req)
	if w.Code != 401 {
		t.Fatal("bearer and forged workload header accepted")
	}
	ca := makeWorkloadCA(t)
	server := inferenceServer(t, x.broker, ca)
	forged := ref
	forged.PodUID = uuid.NewString()
	c := inferenceClient(t, server, ca.credential(t, forged))
	r, e := proxyRequest(t, c, server.URL, token, "GET", "/v1/models", "")
	readProxy(t, r, e, 403)
}

func TestInferenceTicketRevoked(t *testing.T) {
	x := makeInferenceFixture(t)
	b := x.broker
	f := x.f
	ref := f.execution(t, f.alice)
	ca := makeWorkloadCA(t)
	server := inferenceServer(t, b, ca)
	client := inferenceClient(t, server, ca.credential(t, ref))
	issue := func() string {
		t.Helper()
		token, e := b.IssueInferenceTicket(t.Context(), ref, "litellm-personal")
		if e != nil {
			t.Fatal(e)
		}
		return token
	}
	expectDenied := func(token string) {
		t.Helper()
		before := f.v.readCount()
		r, e := proxyRequest(t, client, server.URL, token, "GET", "/v1/models", "")
		readProxy(t, r, e, 403)
		if before != f.v.readCount() {
			t.Fatal("revoked ticket reached vault")
		}
	}
	expired := issue()
	digest, _ := grantDigest(expired)
	if e := f.db.Model(&model.InferenceTicket{}).Where("digest = ?", digest).Update("expires_at", time.Now().UTC().Add(-time.Second)).Error; e != nil {
		t.Fatal(e)
	}
	expectDenied(expired)
	rotated := issue()
	if _, e := b.Put(t.Context(), f.alice, "litellm-personal", 1, rotatedKey); e != nil {
		t.Fatal(e)
	}
	expectDenied(rotated)
	stale := issue()
	if e := f.db.Model(&model.WorkerLease{}).Where("execution_id = ?", ref.ExecutionID).Update("fence", 2).Error; e != nil {
		t.Fatal(e)
	}
	expectDenied(stale)
	if _, e := b.IssueInferenceTicket(t.Context(), ref, "litellm-personal"); e == nil {
		t.Fatal("stale worker could issue new ticket")
	}
	// A new execution with a valid lease still must lose the ticket on
	// suspension and access-policy changes.
	ref = f.execution(t, f.alice)
	client = inferenceClient(t, server, ca.credential(t, ref))
	suspended := issue()
	if e := f.db.Model(&model.User{}).Where("id = ?", f.alice.Owner).Update("suspended", true).Error; e != nil {
		t.Fatal(e)
	}
	expectDenied(suspended)
}
