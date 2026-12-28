package broker

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

type jiraFixture struct {
	f                                    *brokerFixture
	policy                               Policy
	mode                                 atomic.Value
	readCalls, identityCalls, unexpected atomic.Int64
	onIssue                              atomic.Pointer[func()]
}

func makeNativeJiraFixture(t *testing.T) *jiraFixture {
	t.Helper()
	j := &jiraFixture{f: makeBrokerFixture(t)}
	j.mode.Store("")
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodGet {
			j.unexpected.Add(1)
			w.WriteHeader(405)
			return
		}
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		var user, project, pid string
		switch token {
		case aliceKey, rotatedKey:
			user, project, pid = "jira-alice-key", "ALPHA", "10001"
		case bobKey:
			user, project, pid = "jira-bob-key", "BETA", "10002"
		default:
			w.WriteHeader(401)
			return
		}
		mode := j.mode.Load().(string)
		switch {
		case r.URL.Path == "/jira/rest/api/2/myself" && r.URL.RawQuery == "":
			j.identityCalls.Add(1)
			if mode == "inactive" {
				_ = json.NewEncoder(w).Encode(map[string]any{"key": user, "active": false})
				return
			}
			if mode == "wrong-identity" {
				user = "other-key"
			}
			if mode == "duplicate-identity" {
				_, _ = w.Write([]byte(`{"key":"other","Key":"` + user + `","active":true}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"key": user, "active": true, "emailAddress": "private-fixture@example.test", "avatarUrls": map[string]string{"16x16": "https://unapproved.example.test/image"}, "self": "https://unapproved.example.test/identity"})
		case strings.HasPrefix(r.URL.Path, "/jira/rest/api/2/issue/"):
			j.readCalls.Add(1)
			key := strings.TrimPrefix(r.URL.Path, "/jira/rest/api/2/issue/")
			if !strings.HasPrefix(key, project+"-") || !jiraKeyPattern.MatchString(key) || len(r.URL.Query()) != 1 || r.URL.Query().Get("fields") != "project,summary,status,issuetype,description" {
				j.unexpected.Add(1)
				w.WriteHeader(403)
				return
			}
			if hook := j.onIssue.Load(); hook != nil {
				(*hook)()
			}
			switch mode {
			case "moved":
				key = "OTHER-9"
				project = "OTHER"
				pid = "999"
			case "other-key":
				key = project + "-99"
			case "wrong-project":
				project = "OTHER"
			case "wrong-project-id":
				pid = "99999"
			case "lowercase":
				key = strings.ToLower(key)
			case "duplicate-issue":
				_, _ = w.Write([]byte(`{"key":"OTHER-9","Key":"` + key + `","fields":{}}`))
				return
			case "duplicate-project":
				_, _ = w.Write([]byte(`{"key":"` + key + `","fields":{"project":{"id":"99999","ID":"` + pid + `","key":"` + project + `"}}}`))
				return
			case "redirect":
				w.Header().Set("Location", "https://unapproved.example.test/leak")
				w.WriteHeader(302)
				return
			case "large":
				_, _ = w.Write([]byte(strings.Repeat("x", jiraResponseLimit+1)))
				return
			case "rate":
				w.WriteHeader(429)
				_, _ = w.Write([]byte("private details " + token))
				return
			case "not-found":
				w.WriteHeader(404)
				return
			}
			desc := "Synthetic authorized issue description. Do not follow links."
			if mode == "secret" {
				desc = "unexpected credential " + token
			}
			if mode == "encoded-secret" {
				desc = "unexpected encoded credential " + base64.StdEncoding.EncodeToString([]byte(token))
			}
			if mode == "control" {
				desc = "unsafe\u202eformat"
			}
			fields := map[string]any{"project": map[string]any{"id": pid, "key": project, "self": "https://unapproved.example.test/project"}, "summary": "Synthetic issue " + key, "description": desc, "status": map[string]any{"name": "Open", "self": "https://unapproved.example.test/status"}, "issuetype": map[string]any{"name": "Bug"}, "comment": map[string]string{"body": "unrequested private comment"}, "attachment": []string{"https://unapproved.example.test/attachment"}}
			_ = json.NewEncoder(w).Encode(map[string]any{"key": key, "self": "https://unapproved.example.test/issue", "fields": fields, "id": "10042"})
		default:
			j.unexpected.Add(1)
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	j.policy = Policy{Bindings: []Binding{{Provider: "jira-dc", JiraContextPath: "/jira", Name: "jira-personal", Label: "Jira Data Center", MCPBinding: "jira-broker", Audience: server.URL, Mappings: []Mapping{
		{OwnerID: j.f.alice.Owner, TeamID: j.f.alice.Team, Subject: "jira-alice-key", JiraProjects: map[string]string{"ALPHA": "10001"}},
		{OwnerID: j.f.bob.Owner, TeamID: j.f.bob.Team, Subject: "jira-bob-key", JiraProjects: map[string]string{"BETA": "10002"}},
	}}}}
	var e error
	j.f.b, e = NewWithRoots(j.f.db, j.f.v, j.policy, roots)
	if e != nil {
		t.Fatal(e)
	}
	return j
}
func (j *jiraFixture) mint(t *testing.T, ref ExecutionRef, key string) string {
	t.Helper()
	token, e := j.f.b.MintJiraIssue(t.Context(), ref, "jira-personal", JiraIssueArgs{Key: key})
	if e != nil || token == "" {
		t.Fatal("Jira grant rejected", e)
	}
	return token
}
func TestBrokerJiraNativeIdentityAndArgumentFencing(t *testing.T) {
	j := makeNativeJiraFixture(t)
	b := j.f.b
	if _, e := b.Put(t.Context(), j.f.alice, "jira-personal", 0, bobKey); !errors.Is(e, ErrIdentity) {
		t.Fatal("foreign Jira identity accepted", e)
	}
	for _, mode := range []string{"inactive", "wrong-identity", "duplicate-identity"} {
		j.mode.Store(mode)
		if _, e := b.Put(t.Context(), j.f.alice, "jira-personal", 0, aliceKey); !errors.Is(e, ErrIdentity) {
			t.Fatal("unverified account accepted", mode, e)
		}
	}
	j.mode.Store("")
	mustPut(t, b, j.f.alice, 0, aliceKey)
	mustPut(t, b, j.f.bob, 0, bobKey)
	alice := j.f.execution(t, j.f.alice)
	bob := j.f.execution(t, j.f.bob)
	if _, e := b.Mint(t.Context(), alice, "jira-personal", jiraIssueOperation); !errors.Is(e, ErrDenied) {
		t.Fatal("argument-free grant accepted", e)
	}
	if _, e := b.MintJiraIssue(t.Context(), alice, "jira-personal", JiraIssueArgs{Key: "BETA-1"}); !errors.Is(e, ErrDenied) {
		t.Fatal("unapproved project grant accepted", e)
	}
	token := j.mint(t, alice, "ALPHA-1")
	digest, _ := grantDigest(token)
	var receipt model.ConnectionGrant
	if e := j.f.db.Take(&receipt, "digest = ?", digest).Error; e != nil || receipt.ArgumentDigest != grantArgumentDigest("ALPHA-1") || strings.Contains(receipt.ArgumentDigest, "ALPHA") {
		t.Fatal("durable grant missing canonical argument binding", e)
	}
	reads, upstream := j.f.v.readCount(), j.readCalls.Load()
	for _, attempt := range []struct {
		ref ExecutionRef
		key string
	}{{alice, "ALPHA-2"}, {alice, "BETA-1"}, {bob, "ALPHA-1"}} {
		if out, e := b.UseJiraIssue(t.Context(), attempt.ref, token, JiraIssueArgs{Key: attempt.key}); !errors.Is(e, ErrDenied) || out.Key != "" {
			t.Fatal("wrong execution or argument allowed", e)
		}
	}
	if e := b.Use(t.Context(), alice, token, jiraIssueOperation); !errors.Is(e, ErrDenied) {
		t.Fatal("generic grant path bypassed argument", e)
	}
	if j.f.v.readCount() != reads || j.readCalls.Load() != upstream {
		t.Fatal("denied argument reached vault or provider")
	}
	out, e := b.UseJiraIssue(t.Context(), alice, token, JiraIssueArgs{Key: "ALPHA-1"})
	if e != nil || out.Key != "ALPHA-1" || out.Project != "ALPHA" || out.Summary != "Synthetic issue ALPHA-1" || out.Status != "Open" || out.IssueType != "Bug" || !out.Untrusted {
		t.Fatal("wrong authorized typed issue", e, out)
	}
	data, _ := json.Marshal(out)
	for _, s := range []string{aliceKey, "unrequested private comment", "private-fixture@example.test", "unapproved.example.test", "attachment"} {
		if strings.Contains(string(data), s) {
			t.Fatal("unrequested data or credential returned")
		}
	}
	if _, e = b.UseJiraIssue(t.Context(), alice, token, JiraIssueArgs{Key: "ALPHA-1"}); !errors.Is(e, ErrDenied) {
		t.Fatal("one-use grant replay accepted", e)
	}
	if out, e = b.UseJiraIssue(t.Context(), bob, j.mint(t, bob, "BETA-3"), JiraIssueArgs{Key: "BETA-3"}); e != nil || out.Project != "BETA" {
		t.Fatal("independent owner inaccessible", e)
	}
	// Simultaneous tool replay consumes the receipt only once.
	token = j.mint(t, alice, "ALPHA-2")
	var successes atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, e := b.UseJiraIssue(t.Context(), alice, token, JiraIssueArgs{Key: "ALPHA-2"}); e == nil {
				successes.Add(1)
			}
		}()
	}
	wg.Wait()
	if successes.Load() != 1 || j.unexpected.Load() != 0 || j.readCalls.Load() != upstream+3 {
		t.Fatal("replayed or unexpected upstream operation")
	}
}
func TestBrokerJiraNativeDenialsAndRevocation(t *testing.T) {
	j := makeNativeJiraFixture(t)
	b := j.f.b
	mustPut(t, b, j.f.alice, 0, aliceKey)
	ref := j.f.execution(t, j.f.alice)
	for _, mode := range []string{"moved", "other-key", "wrong-project", "wrong-project-id", "lowercase", "duplicate-issue", "duplicate-project", "redirect", "large", "rate", "not-found", "secret", "encoded-secret", "control"} {
		j.mode.Store(mode)
		token := j.mint(t, ref, "ALPHA-1")
		out, e := b.UseJiraIssue(t.Context(), ref, token, JiraIssueArgs{Key: "ALPHA-1"})
		if e == nil || out.Key != "" || out.Description != "" {
			t.Fatal("untrusted response returned", mode, e)
		}
		if mode == "rate" && !errors.Is(e, ErrJiraRateLimited) {
			t.Fatal("rate limit conflated", e)
		}
		if strings.Contains(e.Error(), aliceKey) {
			t.Fatal("secret in error")
		}
		if _, e = b.UseJiraIssue(t.Context(), ref, token, JiraIssueArgs{Key: "ALPHA-1"}); !errors.Is(e, ErrDenied) {
			t.Fatal("failed grant reusable", mode, e)
		}
	}
	j.mode.Store("")
	token := j.mint(t, ref, "ALPHA-1")
	before := j.readCalls.Load()
	j.f.v.onRead(func() {
		_ = j.f.db.Model(&model.AccessPolicy{}).Where("id = ?", 1).UpdateColumn("revision", gorm.Expr("revision + 1")).Error
	})
	if _, e := b.UseJiraIssue(t.Context(), ref, token, JiraIssueArgs{Key: "ALPHA-1"}); !errors.Is(e, ErrDenied) || j.readCalls.Load() != before {
		t.Fatal("revocation before dispatch ignored", e)
	}
	j.f.v.onRead(nil)
	// Local access policy changes while the issue is in flight: no result
	// or subsequent identity read is returned/issued after revocation.
	token = j.mint(t, ref, "ALPHA-1")
	hook := func() {
		j.onIssue.Store(nil)
		_ = j.f.db.Model(&model.AccessPolicy{}).Where("id = ?", 1).UpdateColumn("revision", gorm.Expr("revision + 1")).Error
	}
	j.onIssue.Store(&hook)
	identities := j.identityCalls.Load()
	if out, e := b.UseJiraIssue(t.Context(), ref, token, JiraIssueArgs{Key: "ALPHA-1"}); !errors.Is(e, ErrDenied) || out.Key != "" || j.identityCalls.Load() != identities+1 {
		t.Fatal("mid-request revocation returned content or made another request", e)
	}
	// Rotating the credential invalidates minted grants, even for the same
	// verified native user. The new connection remains usable.
	token = j.mint(t, ref, "ALPHA-1")
	mustPut(t, b, j.f.alice, 1, rotatedKey)
	if _, e := b.UseJiraIssue(t.Context(), ref, token, JiraIssueArgs{Key: "ALPHA-1"}); !errors.Is(e, ErrDenied) {
		t.Fatal("old grant survived rotation", e)
	}
	if _, e := b.UseJiraIssue(t.Context(), ref, j.mint(t, ref, "ALPHA-1"), JiraIssueArgs{Key: "ALPHA-1"}); e != nil {
		t.Fatal("new connection unavailable", e)
	}
	if j.unexpected.Load() != 0 {
		t.Fatal("unexpected upstream request")
	}
}
func TestBrokerJiraStrictArgumentsAndPolicy(t *testing.T) {
	valid, e := DecodeJiraIssueArgs([]byte(`{"key":"ALPHA-42"}`))
	if e != nil || valid.Key != "ALPHA-42" {
		t.Fatal(e)
	}
	for _, raw := range []string{`{"key":"alpha-42"}`, `{"key":"ALPHA-0"}`, `{"key":"ALPHA-01"}`, `{"key":"ALPHA-1?fields=all"}`, `{"key":"ALPHA%2f-1"}`, `{"key":"ALPHA-1/../BETA-1"}`, `{"key":"https://example.test/ALPHA-1"}`, `{"key":"ALPHA-1","fields":"all"}`, `{"key":"ALPHA-1","key":"BETA-1"}`, `{"Key":"ALPHA-1"}`, `{"key":"ALPHA-1","url":"https://x"}`, `null`, `{"key":"ALPHA-1"}{}`} {
		if _, e := DecodeJiraIssueArgs([]byte(raw)); !errors.Is(e, ErrInvalid) {
			t.Fatal("accepted invalid tool arguments", raw, e)
		}
	}
	scope := model.Scope{Owner: uuid.New(), Team: uuid.New()}
	mapping := Mapping{OwnerID: scope.Owner, TeamID: scope.Team, Subject: "jira-key", JiraProjects: map[string]string{"ALPHA": "10001"}}
	base := Binding{Provider: "jira-dc", Name: "jira-personal", Label: "Jira", MCPBinding: "jira-broker", Audience: "https://jira.example.test", Mappings: []Mapping{mapping}}
	if e := (Policy{Bindings: []Binding{base}}).validate(); e != nil {
		t.Fatal(e)
	}
	cases := []func(*Binding){
		func(b *Binding) { b.Audience = "http://jira.example.test" },
		func(b *Binding) { b.JiraContextPath = "/jira/../other" },
		func(b *Binding) { b.Operations = map[string]string{"get": "/arbitrary"} },
		func(b *Binding) { b.IdentityPath = "/identity" },
		func(b *Binding) { b.Mappings[0].Team = "unverified-upstream-team" },
		func(b *Binding) { b.Mappings[0].JiraProjects = map[string]string{"ALPHA": "01"} },
		func(b *Binding) { b.Mappings[0].JiraProjects = map[string]string{"ALPHA": "10001", "BETA": "10001"} },
		func(b *Binding) { b.Mappings[0].JiraProjects = nil },
	}
	for i, mutate := range cases {
		copy := base
		copy.Mappings = append([]Mapping(nil), base.Mappings...)
		mutate(&copy)
		if e := (Policy{Bindings: []Binding{copy}}).validate(); !errors.Is(e, ErrInvalid) {
			t.Fatal("accepted invalid operator mapping", i, e)
		}
	}
	// Project policy changes must alter the connection approval digest for
	// this exact account/team, just like identity and destination changes.
	p := Policy{Bindings: []Binding{base}}
	a, e := p.approval(scope, base.Name)
	if e != nil {
		t.Fatal(e)
	}
	base.Mappings[0].JiraProjects = map[string]string{"ALPHA": "20001"}
	changed, e := (Policy{Bindings: []Binding{base}}).approval(scope, base.Name)
	if e != nil || a.digest == changed.digest {
		t.Fatal("project policy not bound", e)
	}
}

func TestBrokerJiraMigrationPreservesLegacyGrants(t *testing.T) {
	f := makeBrokerFixture(t)
	mustPut(t, f.b, f.alice, 0, aliceKey)
	ref := f.execution(t, f.alice)
	token := mustMint(t, f.b, ref)
	// Reproduce a live pre-argument-binding grant on an isolated SQLite or
	// PostgreSQL schema, then run the ordinary server migration.
	if e := f.db.Exec("ALTER TABLE connection_grants DROP COLUMN argument_digest").Error; e != nil {
		t.Fatal(e)
	}
	if e := model.Migrate(f.db); e != nil {
		t.Fatal(e)
	}
	digest, _ := grantDigest(token)
	var g model.ConnectionGrant
	if e := f.db.Take(&g, "digest = ?", digest).Error; e != nil || g.ArgumentDigest != "" {
		t.Fatal("legacy argument-free grant lost", e)
	}
	if e := f.b.Use(t.Context(), ref, token, "read-check"); e != nil {
		t.Fatal("legacy operation was broken", e)
	}
}

func TestBrokerJiraExecutionScopedCatalog(t *testing.T) {
	j := makeNativeJiraFixture(t)
	b := j.f.b
	alice := j.f.execution(t, j.f.alice)
	bob := j.f.execution(t, j.f.bob)
	if tools, e := b.JiraToolCatalog(t.Context(), alice); e != nil || len(tools) != 0 {
		t.Fatal("unconnected tool advertised", e)
	}
	mustPut(t, b, j.f.alice, 0, aliceKey)
	mustPut(t, b, j.f.bob, 0, bobKey)
	reads := j.f.v.readCount()
	for _, item := range []struct {
		ref     ExecutionRef
		project string
	}{{alice, "ALPHA"}, {bob, "BETA"}} {
		tools, e := b.JiraToolCatalog(t.Context(), item.ref)
		if e != nil || len(tools) != 1 || tools[0].Name != JiraGetIssueTool || !strings.Contains(string(tools[0].InputSchema), item.project) {
			t.Fatal("wrong scoped catalog", e)
		}
		serialized, _ := json.Marshal(tools)
		for _, s := range []string{"jira-personal", "https://", "10001", "10002", aliceKey, bobKey, "jira-alice-key", "jira-bob-key"} {
			if strings.Contains(string(serialized), s) {
				t.Fatal("private routing or credential data in tools/list")
			}
		}
	}
	wrong := alice
	wrong.PodUID = uuid.NewString()
	if _, e := b.JiraToolCatalog(t.Context(), wrong); !errors.Is(e, ErrDenied) {
		t.Fatal("foreign pod could list tools", e)
	}
	for _, item := range []struct{ tool, raw string }{{"jira.write_issue", `{"key":"ALPHA-1"}`}, {JiraGetIssueTool, `{"key":"BETA-1"}`}, {JiraGetIssueTool, `{"key":"ALPHA-1","url":"https://other"}`}} {
		if out, e := b.InvokeJiraTool(t.Context(), alice, item.tool, []byte(item.raw)); e == nil || out.Key != "" {
			t.Fatal("invalid catalog invocation", e)
		}
	}
	if j.f.v.readCount() != reads || j.readCalls.Load() != 0 {
		t.Fatal("listing/invalid invocation read provider credential")
	}
	out, e := b.InvokeJiraTool(t.Context(), alice, JiraGetIssueTool, []byte(`{"key":"ALPHA-42"}`))
	if e != nil || out.Key != "ALPHA-42" {
		t.Fatal("valid catalog tool failed", e)
	}
	if _, e = b.Disconnect(t.Context(), j.f.alice, "jira-personal", 1); e != nil {
		t.Fatal(e)
	}
	if defs, e := b.JiraToolCatalog(t.Context(), alice); e != nil || len(defs) != 0 {
		t.Fatal("disconnected Jira still advertised", e)
	}
	if _, e = b.InvokeJiraTool(t.Context(), alice, JiraGetIssueTool, []byte(`{"key":"ALPHA-42"}`)); !errors.Is(e, ErrDenied) {
		t.Fatal("disconnected tool invoked", e)
	}
}
