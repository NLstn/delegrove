package artifact

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
)

type installedPublicationAPI struct {
	process        installedPublicationProcess
	origin, cookie string
	team           uuid.UUID
	cancel         context.CancelFunc
}

func (a *installedPublicationAPI) close() { a.cancel() }
func (a *installedPublicationAPI) rawRequest(method string, execution uuid.UUID, suffix, body string, origin bool) ([]byte, int, error) {
	if a == nil {
		return nil, 0, errors.New("fixture API unavailable")
	}
	req, e := http.NewRequest(method, a.origin+"/artifacts/"+execution.String()+"/publication"+suffix, bytes.NewBufferString(body))
	if e != nil {
		return nil, 0, e
	}
	req.Header.Set("X-Delegrove-Team", a.team.String())
	req.AddCookie(&http.Cookie{Name: "__Host-delegrove-session", Value: a.cookie})
	if method == "POST" {
		req.Header.Set("Content-Type", "application/json")
		if origin {
			req.Header.Set("Origin", "https://delegrove.example.test")
		}
	}
	client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, e := client.Do(req)
	if e != nil {
		return nil, 0, e
	}
	defer res.Body.Close()
	raw, e := io.ReadAll(io.LimitReader(res.Body, 8193))
	if e != nil || len(raw) > 8192 {
		return nil, res.StatusCode, errors.New("fixture response invalid")
	}
	return raw, res.StatusCode, nil
}
func (a *installedPublicationAPI) request(method string, execution uuid.UUID, suffix, body string, origin bool) ([]byte, error) {
	raw, status, e := a.rawRequest(method, execution, suffix, body, origin)
	if e != nil {
		return nil, e
	}
	if status != 200 {
		return nil, errors.New("fixture API status " + strconv.Itoa(status))
	}
	return raw, nil
}
func (a *installedPublicationAPI) call(t *testing.T, method string, execution uuid.UUID, suffix, body string, want int, withOrigin ...bool) []byte {
	t.Helper()
	origin := true
	if len(withOrigin) > 0 {
		origin = withOrigin[0]
	}
	raw, status, e := a.rawRequest(method, execution, suffix, body, origin)
	if e != nil || status != want {
		t.Fatalf("actual API %s expected %d got %d: %s (%v)", suffix, want, status, raw, e)
	}
	return raw
}
func startInstalledPublicationAPI(t *testing.T, p *publicationProviderFixture, dir, binary, roleDSN string, browserLogin *model.BrowserSession, publicationEnv []string, policyPath, keyringPath, vaultOrigin, vaultTokenPath, vaultCAPath string, issuerCA publicationTestCA) *installedPublicationAPI {
	t.Helper()
	if !filepath.IsAbs(binary) {
		t.Fatal("compiled API path must be absolute")
	}
	f := p.f
	var schema string
	if e := f.db.Raw("SELECT current_schema()").Scan(&schema).Error; e != nil || !strings.HasPrefix(schema, "result_") {
		t.Fatal("not disposable schema", e)
	}
	role := "publication_api_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	pw := strings.ReplaceAll(uuid.NewString(), "-", "")
	must := func(statement string) {
		t.Helper()
		if e := f.db.Exec(statement).Error; e != nil {
			t.Fatal("fixture API grants failed", e)
		}
	}
	must("CREATE ROLE " + role + " LOGIN PASSWORD '" + pw + "' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS")
	t.Cleanup(func() {
		if e := f.db.Exec("DROP OWNED BY " + role).Error; e != nil {
			t.Error(e)
		}
		if e := f.db.Exec("DROP ROLE " + role).Error; e != nil {
			t.Error(e)
		}
	})
	must("GRANT USAGE ON SCHEMA " + schema + " TO " + role)
	must("GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA " + schema + " TO " + role)
	must("REVOKE INSERT,UPDATE,DELETE ON schema_revisions FROM " + role)
	must("REVOKE ALL ON operator_audit_events, publication_approvals, publication_operations, publication_plan_pins, publication_step_intents, publication_step_receipts, management_login_sessions, interactive_cursors, interactive_segment_cursors, interactive_events, interactive_commands, interactive_permissions, interactive_runtime_grants, interactive_native_sessions, interactive_native_checkpoints, interactive_suspend_intents, interactive_resume_intents, interactive_resume_deliveries, interactive_resume_delivery_sents, interactive_resume_import_proofs, interactive_resume_activation_proofs, workspace_resume_plan_pins, workspace_resume_admissions, interactive_workspace_checkpoints, interactive_workspace_checkpoint_proofs, interactive_suspend_stop_proofs, interactive_finishes, interactive_finish_proofs FROM " + role)
	u, e := url.Parse(roleDSN)
	if e != nil {
		t.Fatal(e)
	}
	u.User = url.UserPassword(role, pw)
	var issuer *httptest.Server
	issuer = installedPublicationTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": issuer.URL, "authorization_endpoint": issuer.URL + "/authorize", "token_endpoint": issuer.URL + "/token", "jwks_uri": issuer.URL + "/jwks", "response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"RS256"}})
	}), issuerCA)
	if e = f.db.Model(&model.User{}).Where("id=?", f.alice.Owner).Update("issuer", issuer.URL).Error; e != nil {
		t.Fatal(e)
	}
	cookie := "synthetic-browser-" + uuid.NewString()
	sum := sha256.Sum256([]byte(cookie))
	digest := hex.EncodeToString(sum[:])
	if e = f.db.Model(&model.BrowserSession{}).Where("token_digest=?", browserLogin.TokenDigest).Update("token_digest", digest).Error; e != nil {
		t.Fatal(e)
	}
	browserLogin.TokenDigest = digest
	frontend := filepath.Join(dir, "preview-frontend")
	if e = os.Mkdir(frontend, 0700); e != nil {
		t.Fatal(e)
	}
	installedPublicationFile(t, frontend, "index.html", []byte("<html>disposable publication API</html>"), 0600)
	address := installedPublicationAddress(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	cmd := exec.CommandContext(ctx, binary)
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "TMPDIR=" + dir, "LANG=C.UTF-8", "ALLOW_LOCAL_DEV=0", "DATABASE_URL=" + u.String(), "SCHEMA_MANAGED_EXTERNALLY=1", "RUNNER_MODE=demo", "LISTEN_ADDR=" + address, "OIDC_ISSUER_URL=" + issuer.URL, "OIDC_CLIENT_ID=synthetic-preview", "OIDC_CLIENT_SECRET=synthetic-secret", "PUBLIC_ORIGIN=https://delegrove.example.test", "OIDC_ALLOWED_EMAILS=fixture@example.test", "SSL_CERT_FILE=" + vaultCAPath, "FRONTEND_DIR=" + frontend, "BROKER_POLICY_FILE=" + policyPath, "BROKER_VAULT_ADDR=" + vaultOrigin, "BROKER_VAULT_MOUNT=secret", "BROKER_VAULT_TOKEN_FILE=" + vaultTokenPath, "BROKER_CA_FILE=" + vaultCAPath, "ARTIFACT_RESULT_KEYRING_FILE=" + keyringPath}, publicationEnv...)
	logPath := filepath.Join(dir, "api.log")
	log, e := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if e != nil {
		cancel()
		t.Fatal(e)
	}
	cmd.Stdout = log
	cmd.Stderr = log
	if e = cmd.Start(); e != nil {
		cancel()
		log.Close()
		t.Fatal("actual disposable API could not start", e)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait(); close(done); _ = log.Close() }()
	process := installedPublicationProcess{cmd, done, logPath}
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	})
	a := &installedPublicationAPI{process: process, origin: "http://" + address, cookie: cookie, team: f.alice.Team, cancel: cancel}
	deadline := time.Now().Add(15 * time.Second)
	for {
		process.stillRunning(t)
		client := &http.Client{Timeout: time.Second}
		r, e := client.Get(a.origin + "/healthz")
		if e == nil {
			r.Body.Close()
			if r.StatusCode == 204 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("disposable API not ready", e)
		}
		time.Sleep(100 * time.Millisecond)
	}
	return a
}
