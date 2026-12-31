package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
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

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// Run the actual compiled API with explicit disposable PostgreSQL roles and
// a synthetic TLS discovery endpoint. Never uses the operator's real issuer.
func TestManagedPreviewServerProcess(t *testing.T) {
	binary, dsn := os.Getenv("DELEGROVE_PREVIEW_SERVER_BINARY"), os.Getenv("DELEGROVE_TEST_POSTGRES")
	if binary == "" || dsn == "" {
		t.Skip("requires disposable PostgreSQL and locally built server binary")
	}
	admin, e := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if e != nil {
		t.Fatal("database open failed")
	}
	pool, _ := admin.DB()
	defer pool.Close()
	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")
	schema := "preview_" + suffix
	owner := "preview_owner_" + suffix
	runtime := "preview_runtime_" + suffix
	pw := "synthetic-test-only-" + suffix
	must := func(statement string) {
		t.Helper()
		if e := admin.Exec(statement).Error; e != nil {
			t.Fatal("fixture SQL failed", e)
		}
	}
	must("CREATE ROLE " + owner + " LOGIN PASSWORD '" + pw + "'")
	defer admin.Exec("DROP ROLE " + owner)
	must("CREATE ROLE " + runtime + " LOGIN PASSWORD '" + pw + "'")
	defer admin.Exec("DROP ROLE " + runtime)
	must("CREATE SCHEMA " + schema + " AUTHORIZATION " + owner)
	defer admin.Exec("DROP SCHEMA " + schema + " CASCADE")
	roleURL := func(role string) string {
		u, e := url.Parse(dsn)
		if e != nil {
			t.Fatal(e)
		}
		u.User = url.UserPassword(role, pw)
		q := u.Query()
		q.Set("search_path", schema)
		u.RawQuery = q.Encode()
		return u.String()
	}
	home := t.TempDir()
	baseEnv := []string{"HOME=" + home, "PATH=/usr/bin:/bin", "ALLOW_LOCAL_DEV=0"}
	command := func(extra []string, args ...string) *exec.Cmd {
		c := exec.Command(binary, args...)
		c.Env = append(append([]string{}, baseEnv...), extra...)
		return c
	}
	for range 2 {
		if e := command([]string{"DATABASE_URL=" + roleURL(owner)}, "migrate").Run(); e != nil {
			t.Fatal("explicit migration command failed", e)
		}
	}
	must("GRANT USAGE ON SCHEMA " + schema + " TO " + runtime)
	must("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA " + schema + " TO " + runtime)
	must("REVOKE INSERT,UPDATE,DELETE ON " + schema + ".schema_revisions FROM " + runtime)
	must("REVOKE ALL ON " + schema + ".operator_audit_events, " + schema + ".publication_approvals, " + schema + ".publication_operations, " + schema + ".publication_plan_pins, " + schema + ".publication_step_intents, " + schema + ".publication_step_receipts, " + schema + ".management_login_sessions, " + schema + ".interactive_cursors, " + schema + ".interactive_segment_cursors, " + schema + ".interactive_events, " + schema + ".interactive_commands, " + schema + ".interactive_permissions, " + schema + ".interactive_runtime_grants, " + schema + ".interactive_native_sessions, " + schema + ".interactive_native_checkpoints, " + schema + ".interactive_suspend_intents, " + schema + ".interactive_resume_intents, " + schema + ".interactive_resume_deliveries, " + schema + ".interactive_resume_delivery_sents, " + schema + ".interactive_resume_import_proofs, " + schema + ".interactive_resume_activation_proofs, " + schema + ".workspace_resume_plan_pins, " + schema + ".workspace_resume_admissions, " + schema + ".interactive_workspace_checkpoints, " + schema + ".interactive_workspace_checkpoint_proofs, " + schema + ".interactive_suspend_stop_proofs, " + schema + ".interactive_finishes, " + schema + ".interactive_finish_proofs FROM " + runtime)
	if command([]string{"DATABASE_URL=" + roleURL(runtime)}, "migrate").Run() == nil {
		t.Fatal("API role could migrate")
	}
	var issuer *httptest.Server
	issuer = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": issuer.URL, "authorization_endpoint": issuer.URL + "/authorize", "token_endpoint": issuer.URL + "/token", "jwks_uri": issuer.URL + "/jwks", "response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"RS256"}})
	}))
	defer issuer.Close()
	ca := filepath.Join(home, "ca.pem")
	if e := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.Certificate().Raw}), 0644); e != nil {
		t.Fatal(e)
	}
	frontend := os.Getenv("DELEGROVE_PREVIEW_FRONTEND")
	if frontend == "" {
		frontend = t.TempDir()
		if e := os.WriteFile(filepath.Join(frontend, "index.html"), []byte("<html>synthetic preview</html>"), 0644); e != nil {
			t.Fatal(e)
		}
	}
	addr, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	listen := addr.Addr().String()
	addr.Close()
	params := []string{"DATABASE_URL=" + roleURL(runtime), "SCHEMA_MANAGED_EXTERNALLY=1", "RUNNER_MODE=demo", "LISTEN_ADDR=" + listen, "OIDC_ISSUER_URL=" + issuer.URL, "OIDC_CLIENT_ID=synthetic-preview", "OIDC_CLIENT_SECRET=synthetic-client-only", "PUBLIC_ORIGIN=https://delegrove.example.test", "OIDC_ALLOWED_EMAILS=alice@example.test", "SSL_CERT_FILE=" + ca, "FRONTEND_DIR=" + frontend}
	// An accidental broad API grant on either new private table is refused
	// before the browser-facing listener can start.
	for _, table := range []string{"interactive_cursors", "interactive_segment_cursors", "interactive_events", "interactive_commands", "interactive_permissions", "interactive_runtime_grants", "interactive_native_sessions", "interactive_native_checkpoints", "interactive_suspend_intents", "interactive_resume_intents", "interactive_resume_deliveries", "interactive_resume_delivery_sents", "interactive_resume_import_proofs", "interactive_resume_activation_proofs", "workspace_resume_plan_pins", "workspace_resume_admissions", "interactive_workspace_checkpoints", "interactive_workspace_checkpoint_proofs", "interactive_suspend_stop_proofs", "interactive_finishes", "interactive_finish_proofs"} {
		must("GRANT SELECT ON " + schema + "." + table + " TO " + runtime)
		rejectCtx, rejectCancel := context.WithTimeout(t.Context(), 5*time.Second)
		broad := exec.CommandContext(rejectCtx, binary)
		broad.Env = append(append([]string{}, baseEnv...), params...)
		log, rejection := broad.CombinedOutput()
		rejectCancel()
		must("REVOKE SELECT ON " + schema + "." + table + " FROM " + runtime)
		if rejection == nil || !strings.Contains(string(log), "database schema setup failed") {
			t.Fatalf("broad API journal grant on %s not refused: %v %s", table, rejection, log)
		}
	}
	// The new narrow security-definer preparation function is private
	// control-only, even though its effect is deliberately unclaimable.
	fn := schema + ".prepare_interactive_resume_execution(uuid,uuid,text)"
	must("GRANT EXECUTE ON FUNCTION " + fn + " TO " + runtime)
	resumeCtx, resumeCancel := context.WithTimeout(t.Context(), 5*time.Second)
	resumeBroad := exec.CommandContext(resumeCtx, binary)
	resumeBroad.Env = append(append([]string{}, baseEnv...), params...)
	log, rejection := resumeBroad.CombinedOutput()
	resumeCancel()
	must("REVOKE EXECUTE ON FUNCTION " + fn + " FROM " + runtime)
	if rejection == nil || !strings.Contains(string(log), "database schema setup failed") {
		t.Fatalf("broad API resume grant not refused: %v %s", rejection, log)
	}
	// A protected result keyring alone must never expose an unauthenticated
	// fallback or allow a reader without the trusted credential resolver.
	badCtx, badCancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer badCancel()
	invalidArtifact := exec.CommandContext(badCtx, binary)
	invalidArtifact.Env = append(append(append([]string{}, baseEnv...), params...), resultKeyringEnv+"="+filepath.Join(home, "missing-result-keyring.json"))
	if log, e := invalidArtifact.CombinedOutput(); e == nil || !strings.Contains(string(log), "retained artifact access requires") {
		t.Fatalf("incomplete artifact reader startup not refused: %v %s", e, log)
	}
	// Exercise the actual positive protected-reader startup with an empty
	// approved connection catalog and disposable TLS endpoint. No real
	// credentials, vault access, or provider call is possible.
	writeProtected := func(name string, data []byte) string {
		t.Helper()
		p := filepath.Join(home, name)
		if e := os.WriteFile(p, data, 0600); e != nil {
			t.Fatal(e)
		}
		return p
	}
	policy := writeProtected("policy.json", []byte(`{"bindings":[]}`))
	token := writeProtected("vault-fixture.token", []byte("synthetic-vault-token-not-real"))
	key := make([]byte, 32)
	if _, e = rand.Read(key); e != nil {
		t.Fatal(e)
	}
	defer clear(key)
	raw, e := json.Marshal(artifact.ResultKeyring{Active: "fixture", Keys: map[string][]byte{"fixture": key}})
	if e != nil {
		t.Fatal(e)
	}
	defer clear(raw)
	keyring := writeProtected("keyring.json", raw)
	params = append(params, "BROKER_POLICY_FILE="+policy, "BROKER_VAULT_ADDR="+issuer.URL, "BROKER_VAULT_MOUNT=secret", "BROKER_VAULT_TOKEN_FILE="+token, resultKeyringEnv+"="+keyring)
	c := command(params)
	logFile, e := os.CreateTemp(home, "server-log-")
	if e != nil {
		t.Fatal(e)
	}
	defer logFile.Close()
	c.Stdout, c.Stderr = logFile, logFile
	if e := c.Start(); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	defer func() {
		if c.Process != nil {
			if e := c.Process.Signal(os.Interrupt); e == nil {
				select {
				case <-done:
				case <-time.After(5 * time.Second):
					_ = c.Process.Kill()
					<-done
				}
			}
		}
	}()
	client := &http.Client{Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	base := "http://" + listen
	ready := false
	for until := time.Now().Add(20 * time.Second); time.Now().Before(until); {
		r, e := client.Get(base + "/readyz")
		if e == nil {
			r.Body.Close()
			if r.StatusCode == 204 {
				ready = true
				break
			}
		}
		select {
		case e := <-done:
			t.Fatalf("managed API exited before readiness: %v", e)
		default:
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		t.Fatal("managed API did not become ready")
	}
	check := func(path string, want int) string {
		t.Helper()
		r, e := client.Get(base + path)
		if e != nil {
			t.Fatal(e)
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if r.StatusCode != want {
			t.Fatalf("%s status %d want %d", path, r.StatusCode, want)
		}
		return string(b)
	}
	check("/healthz", 204)
	check("/odata/Sessions", 401)
	check("/artifacts/"+uuid.NewString(), 401)
	check("/artifacts/"+uuid.NewString()+"/patch", 401)
	if len(check("/", 200)) == 0 {
		t.Fatal("frontend missing")
	}
	req, _ := http.NewRequest("POST", base+"/auth/login", nil)
	req.Header.Set("Origin", "https://delegrove.example.test")
	r, e := client.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	r.Body.Close()
	if r.StatusCode != 303 || !strings.HasPrefix(r.Header.Get("Location"), issuer.URL+"/authorize?") {
		t.Fatal("login did not use configured issuer")
	}
	// Ordinary plaintext preview remains entirely dormant for Desktop.
	check("/desktop/conversation", 404)
	qualifyDesktopPreviewProcess(t, admin, schema, command, params)
}
