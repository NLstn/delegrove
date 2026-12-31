package artifact

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/publicationwire"
)

func installedPublicationFile(t *testing.T, dir, name string, data []byte, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if e := os.WriteFile(p, data, mode); e != nil {
		t.Fatal(e)
	}
	return p
}
func installedPublicationPEM(typ string, data []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: data})
}
func installedPublicationCA(t *testing.T, name string) publicationTestCA {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(4 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	raw, e := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if e != nil {
		t.Fatal(name, e)
	}
	c, e := x509.ParseCertificate(raw)
	if e != nil {
		t.Fatal(e)
	}
	return publicationTestCA{c, key}
}
func installedPublicationServerIdentity(t *testing.T, ca publicationTestCA) tls.Certificate {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(3 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	raw, e := x509.CreateCertificate(rand.Reader, leaf, ca.cert, &key.PublicKey, ca.key)
	if e != nil {
		t.Fatal(e)
	}
	return tls.Certificate{Certificate: [][]byte{raw, ca.cert.Raw}, PrivateKey: key}
}
func installedPublicationTLS(t *testing.T, h http.Handler, ca publicationTestCA) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(h)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{installedPublicationServerIdentity(t, ca)}}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}
func installedPublicationClientIdentity(t *testing.T, ca publicationTestCA, binding string, role model.PublicationRole) tls.Certificate {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	u, e := url.Parse("spiffe://delegrove/installation/" + strings.TrimPrefix(binding, "sha256:") + "/publication/v1/" + string(role))
	if e != nil {
		t.Fatal(e)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(3 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, URIs: []*url.URL{u}}
	raw, e := x509.CreateCertificate(rand.Reader, leaf, ca.cert, &key.PublicKey, ca.key)
	if e != nil {
		t.Fatal(e)
	}
	return tls.Certificate{Certificate: [][]byte{raw, ca.cert.Raw}, PrivateKey: key}
}
func installedPublicationAddress(t *testing.T) string {
	t.Helper()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	address := l.Addr().String()
	if e = l.Close(); e != nil {
		t.Fatal(e)
	}
	return address
}

type installedPublicationProcess struct {
	cmd  *exec.Cmd
	done chan error
	log  string
}

func startInstalledPublication(t *testing.T, binary, dir, config, dsn, origin, ca string) installedPublicationProcess {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	cmd := exec.CommandContext(ctx, binary, "--config", config, "--confirm-disposable")
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "TMPDIR=" + dir, "LANG=C.UTF-8", "WORKSPACE_PUBLICATION_DATABASE_URL=" + dsn, "DELEGROVE_PUBLICATION_FIXTURE_ORIGIN=" + origin, "DELEGROVE_PUBLICATION_FIXTURE_CA_FILE=" + ca}
	logPath := filepath.Join(dir, "actor-"+filepath.Base(config)+".log")
	log, e := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if e != nil {
		cancel()
		t.Fatal(e)
	}
	cmd.Stdout = log
	cmd.Stderr = log
	if e = cmd.Start(); e != nil {
		log.Close()
		cancel()
		t.Fatal("could not start disposable actor", e)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait(); close(done); _ = log.Close() }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	})
	return installedPublicationProcess{cmd, done, logPath}
}
func (p installedPublicationProcess) stillRunning(t *testing.T) {
	t.Helper()
	select {
	case e := <-p.done:
		raw, _ := os.ReadFile(p.log)
		t.Fatal("disposable actor exited", e, string(raw))
	default:
	}
}

// These local fixture structs exactly match the canonical broker policy
// encoding for the two native GitHub bindings. No generic provider grants
// or real credentials are supplied.
type installedPublicationMapping struct {
	OwnerID      uuid.UUID       `json:"ownerId"`
	TeamID       uuid.UUID       `json:"teamId"`
	Subject      string          `json:"subject"`
	Repositories []GitHubBinding `json:"githubRepositories"`
}
type installedPublicationBinding struct {
	Provider string                        `json:"provider,omitempty"`
	Name     string                        `json:"name"`
	Label    string                        `json:"label"`
	Audience string                        `json:"audience"`
	Mappings []installedPublicationMapping `json:"mappings"`
}

func qualifyCompiledPublication(t *testing.T, p *publicationProviderFixture, names, dsns []string, binary string) {
	t.Helper()
	if !filepath.IsAbs(binary) || len(names) != 2 || len(dsns) != 2 {
		t.Fatal("invalid compiled disposable fixture")
	}
	f := p.f
	ctx := t.Context()
	dir := t.TempDir()
	// A second independent completed artifact in the same disposable schema.
	// Existing role test results remain immutable and cannot be re-claimed.
	execution := f.createCompleted(t, f.alice, bindingAlice(), model.Succeeded, 0)
	f.save(t, f.alice, execution)
	review, e := f.store.ReviewPublication(ctx, f.alice, execution)
	if e != nil {
		t.Fatal(e)
	}
	p.review = review
	b := p.creds.binding
	sourceRef := f.resolver.entries[f.alice].ref
	writeRef := p.creds.ref
	cas := make([]publicationTestCA, 11)
	caPaths := make([]string, len(cas))
	for i := range cas {
		cas[i] = installedPublicationCA(t, "fixture-"+strconv.Itoa(i))
		caPaths[i] = installedPublicationFile(t, dir, "ca-"+strconv.Itoa(i)+".pem", installedPublicationPEM("CERTIFICATE", cas[i].cert.Raw), 0644)
	}
	// Real KV2 protocol over loopback TLS, read-only canary token. No write
	// or delete route exists. Both UUID generations are exact synthetic rows.
	var vaultReads, vaultUnexpected atomic.Int64
	const vaultToken = "synthetic-publication-vault-read-only"
	vault := installedPublicationTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.Header.Get("X-Vault-Token") != vaultToken || r.URL.Query().Get("version") != "1" {
			vaultUnexpected.Add(1)
			w.WriteHeader(403)
			return
		}
		secrets := map[string]string{"/v1/secret/data/delegrove/connections/" + sourceRef.GenerationID.String(): aliceGitHubToken, "/v1/secret/data/delegrove/connections/" + writeRef.GenerationID.String(): syntheticWriteUserToken}
		secret, ok := secrets[r.URL.Path]
		if !ok {
			vaultUnexpected.Add(1)
			w.WriteHeader(403)
			return
		}
		vaultReads.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": map[string]string{"credential": secret}, "metadata": map[string]any{"version": 1, "destroyed": false, "deletion_time": ""}}})
	}), cas[10])
	vaultBindingSum := sha256.Sum256([]byte("kv2|" + vault.URL + "|secret|delegrove/connections"))
	vaultBinding := hex.EncodeToString(vaultBindingSum[:])
	makeBinding := func(provider, name string, b GitHubBinding) installedPublicationBinding {
		return installedPublicationBinding{Provider: provider, Name: name, Label: name, Audience: githubOrigin, Mappings: []installedPublicationMapping{{OwnerID: f.alice.Owner, TeamID: f.alice.Team, Subject: strconv.FormatInt(b.UserID, 10), Repositories: []GitHubBinding{b}}}}
	}
	bindings := []installedPublicationBinding{makeBinding("github-app", "github-source", review.Source), makeBinding("github-publication-app", "github-publication", b)}
	for i, ref := range []RepositoryCredentialRef{sourceRef, writeRef} {
		raw, _ := json.Marshal(bindings[i])
		sum := sha256.Sum256(raw)
		digest := hex.EncodeToString(sum[:])
		if e = f.db.Model(&model.Connection{}).Where("id=?", ref.ConnectionID).Update("policy_digest", digest).Error; e != nil {
			t.Fatal(e)
		}
		var generation model.VaultGeneration
		e = f.db.Take(&generation, "id=?", ref.GenerationID).Error
		if i == 0 {
			generation = model.VaultGeneration{ID: ref.GenerationID, OwnerID: f.alice.Owner, TeamID: f.alice.Team, ConnectionName: bindings[i].Name, State: "active", StoreBinding: vaultBinding, PendingUntil: time.Now().Add(time.Hour), CreatedAt: time.Now().UTC()}
			if e = f.db.Create(&generation).Error; e != nil {
				t.Fatal(e)
			}
		} else {
			if e != nil {
				t.Fatal(e)
			}
			if e = f.db.Model(&generation).Update("store_binding", vaultBinding).Error; e != nil {
				t.Fatal(e)
			}
		}
		// The local result fixture is used only to compute independent expected
		// plan bytes. Update its synthetic reference to the exact seeded digest.
		if i == 0 {
			entry := f.resolver.entries[f.alice]
			entry.ref.PolicyDigest = digest
			f.resolver.entries[f.alice] = entry
		} else {
			p.creds.ref.PolicyDigest = digest
		}
	}
	policyJSON, _ := json.Marshal(struct {
		Bindings []installedPublicationBinding `json:"bindings"`
	}{bindings})
	policyPath := installedPublicationFile(t, dir, "policy.json", policyJSON, 0600)
	keysJSON, _ := json.Marshal(f.keys)
	keyringPath := installedPublicationFile(t, dir, "keyring.json", keysJSON, 0600)
	vaultTokenPath := installedPublicationFile(t, dir, "vault-token", []byte(vaultToken), 0600)
	appKey, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	appKeyPath := installedPublicationFile(t, dir, "publisher-app.pem", installedPublicationPEM("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(appKey)), 0600)
	var fixture atomic.Pointer[publicationWriteFixture]
	var minted, unexpected atomic.Int64
	slug := "fixture-publisher"
	botID := b.UserID + 500
	// One fixed loopback provider handles exact read and write user tokens,
	// actual generated JWT proof, least-privilege delegated installation,
	// and expected content-addressed Git writes.
	verifyJWT := func(jwt string) bool {
		parts := strings.Split(jwt, ".")
		if len(parts) != 3 {
			return false
		}
		body, e := base64.RawURLEncoding.DecodeString(parts[1])
		if e != nil {
			return false
		}
		var c struct {
			Iss      string
			Iat, Exp int64
		}
		if json.Unmarshal(body, &c) != nil || c.Iss != strconv.FormatInt(b.AppID, 10) || c.Exp <= time.Now().Unix() || c.Iat > time.Now().Unix() {
			return false
		}
		sig, e := base64.RawURLEncoding.DecodeString(parts[2])
		if e != nil {
			return false
		}
		sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		return rsa.VerifyPKCS1v15(&appKey.PublicKey, crypto.SHA256, sum[:], sig) == nil
	}
	gateway := installedPublicationTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		switch bearer {
		case aliceGitHubToken:
			f.gateway.ServeHTTP(w, r)
			return
		case syntheticWriteUserToken:
			p.serve(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		send := func(status int, value any) { w.WriteHeader(status); _ = json.NewEncoder(w).Encode(value) }
		bad := func() { unexpected.Add(1); w.WriteHeader(400) }
		planFixture := fixture.Load()
		if planFixture == nil {
			bad()
			return
		}
		if strings.HasPrefix(r.URL.Path, b.repositoryPath()) {
			planFixture.serve(w, r)
			return
		}
		appPath := strings.HasPrefix(r.URL.Path, "/app")
		if r.Header.Get("X-GitHub-Api-Version") != githubAPIVersion || (appPath && !verifyJWT(bearer)) || (!appPath && bearer != syntheticInstallationToken) {
			bad()
			return
		}
		perms := map[string]string{"metadata": "read", "contents": "write", "pull_requests": "write"}
		repos := []any{planFixture.repo()}
		switch r.URL.Path {
		case "/app":
			if r.Method != "GET" {
				bad()
				return
			}
			send(200, map[string]any{"id": b.AppID, "slug": slug})
		case "/app/installations/" + strconv.FormatInt(b.InstallationID, 10):
			if r.Method != "GET" {
				bad()
				return
			}
			send(200, map[string]any{"id": b.InstallationID, "app_id": b.AppID, "target_id": b.OwnerID, "account": map[string]any{"id": b.OwnerID}, "suspended_at": nil, "permissions": perms})
		case "/app/installations/" + strconv.FormatInt(b.InstallationID, 10) + "/access_tokens":
			var request installationAccessRequest
			if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&request) != nil || len(request.RepositoryIDs) != 1 || request.RepositoryIDs[0] != b.RepositoryID || len(request.Permissions) != 3 || !installationPermissions(request.Permissions, true) {
				bad()
				return
			}
			minted.Add(1)
			send(201, map[string]any{"token": syntheticInstallationToken, "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339), "permissions": perms, "repository_selection": "selected", "repositories": repos})
		case "/installation/repositories":
			if r.Method != "GET" {
				bad()
				return
			}
			send(200, map[string]any{"total_count": 1, "repositories": repos})
		case "/users/" + slug + "[bot]":
			if r.Method != "GET" {
				bad()
				return
			}
			send(200, map[string]any{"id": botID, "login": slug + "[bot]", "type": "Bot"})
		default:
			bad()
		}
	}), cas[9])
	binding := "sha256:" + strings.Repeat("a", 64)
	roles := []model.PublicationRole{model.PublicationApprover, model.PublicationPublisher}
	var configs []string
	var clients []*PublicationOwnerClient
	apiPublicationEnv := []string{"OWNER_PUBLICATION_CONFIRM_DISPOSABLE=1", "OWNER_PUBLICATION_BINDING=" + binding}
	for i, role := range roles {
		address := installedPublicationAddress(t)
		identity := installedPublicationServerIdentity(t, cas[7+i])
		der, e := x509.MarshalECPrivateKey(identity.PrivateKey.(*ecdsa.PrivateKey))
		if e != nil {
			t.Fatal(e)
		}
		certFile := installedPublicationFile(t, dir, string(role)+"-leaf.pem", installedPublicationPEM("CERTIFICATE", identity.Certificate[0]), 0644)
		keyFile := installedPublicationFile(t, dir, string(role)+"-key.pem", installedPublicationPEM("EC PRIVATE KEY", der), 0600)
		conf := map[string]any{"Role": role, "DatabaseRole": names[i], "Binding": binding, "Address": address, "ServerCertificateFile": certFile, "ServerKeyFile": keyFile, "ServerCAFile": caPaths[7+i], "ClientCAFile": caPaths[i], "OppositePublicationCAFile": caPaths[1-i], "ManagementCAFile": caPaths[2], "ControllerCAFile": caPaths[3], "OneShotCAFile": caPaths[4], "TransferCAFile": caPaths[5], "InteractiveCAFile": caPaths[6], "VaultOrigin": vault.URL, "VaultMount": "secret", "VaultCAFile": caPaths[10], "VaultTokenFile": vaultTokenPath, "PolicyFile": policyPath, "ResultKeyringFile": keyringPath}
		if role == model.PublicationPublisher {
			conf["AppKeys"] = map[string]string{strconv.FormatInt(b.AppID, 10): appKeyPath}
		}
		raw, e := json.Marshal(conf)
		if e != nil {
			t.Fatal(e)
		}
		configs = append(configs, installedPublicationFile(t, dir, string(role)+".json", raw, 0600))
		roots := x509.NewCertPool()
		roots.AddCert(cas[7+i].cert)
		clientIdentity := installedPublicationClientIdentity(t, cas[i], binding, role)
		client, e := NewPublicationOwnerClient("https://"+address, binding, role, roots, clientIdentity)
		chain := append(installedPublicationPEM("CERTIFICATE", clientIdentity.Certificate[0]), installedPublicationPEM("CERTIFICATE", clientIdentity.Certificate[1])...)
		clientCert := installedPublicationFile(t, dir, string(role)+"-api-client.pem", chain, 0644)
		clientKeyDER, e2 := x509.MarshalECPrivateKey(clientIdentity.PrivateKey.(*ecdsa.PrivateKey))
		if e2 != nil {
			t.Fatal(e2)
		}
		clientKey := installedPublicationFile(t, dir, string(role)+"-api-client.key", installedPublicationPEM("EC PRIVATE KEY", clientKeyDER), 0600)
		prefix := "OWNER_PUBLICATION_APPROVER_"
		if i == 1 {
			prefix = "OWNER_PUBLICATION_STATUS_"
		}
		apiPublicationEnv = append(apiPublicationEnv, prefix+"ORIGIN=https://"+address, prefix+"CLIENT_CERT_FILE="+clientCert, prefix+"CLIENT_KEY_FILE="+clientKey, prefix+"SERVER_CA_FILE="+caPaths[7+i])
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(client.Close)
		clients = append(clients, client)
	}
	_, browserLogin := newPublicationBrowserLogin(t, p)
	login := model.ManagementLogin{ID: *browserLogin.ManagementID, UserID: browserLogin.UserID, SessionVersion: browserLogin.SessionVersion, ExpiresAt: browserLogin.ExpiresAt}
	scope := publicationwire.Scope{OwnerID: f.alice.Owner, TeamID: f.alice.Team, ExecutionID: execution}
	approver := startInstalledPublication(t, binary, dir, configs[0], dsns[0], gateway.URL, caPaths[9])
	var view PublicationReviewView
	deadline := time.Now().Add(15 * time.Second)
	for {
		approver.stillRunning(t)
		view, e = clients[0].Review(ctx, login, scope)
		if e == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("compiled approver not ready", e)
		}
		time.Sleep(150 * time.Millisecond)
	}
	if view.ReviewDigest != review.Digest() || !view.Draft {
		t.Fatal("compiled approver returned wrong proposal")
	}
	// Optionally exercise the actual compiled OIDC API too, using a seeded
	// synthetic browser cookie in the same disposable schema. The API has
	// no publication-table grants and only the two private client keys.
	var api *installedPublicationAPI
	if apiBinary := os.Getenv("DELEGROVE_TEST_PUBLICATION_API_BINARY"); apiBinary != "" {
		api = startInstalledPublicationAPI(t, p, dir, apiBinary, dsns[0], &browserLogin, apiPublicationEnv, policyPath, keyringPath, vault.URL, vaultTokenPath, caPaths[10], cas[10])
		defer api.close()
		var viaAPI PublicationReviewView
		if e = json.Unmarshal(api.call(t, "GET", execution, "", "", 200), &viaAPI); e != nil || viaAPI != view {
			t.Fatal("compiled browser API did not return exact private proposal", e)
		}
	}
	req := uuid.New()
	var approved PublicationApprovalView
	if api != nil {
		body, _ := json.Marshal(map[string]string{"requestId": req.String(), "reviewDigest": view.ReviewDigest, "confirmation": "create-draft-pr"})
		api.call(t, "POST", execution, "/approve", string(body), 403, false)
		e = json.Unmarshal(api.call(t, "POST", execution, "/approve", string(body), 200), &approved)
	} else {
		approved, e = clients[0].Approve(ctx, login, scope, req, view.ReviewDigest)
	}
	if e != nil || approved.State != "approval_recorded" || approved.RequestID != req {
		t.Fatal("compiled approval failed", e)
	}
	if minted.Load() != 0 || unexpected.Load() != 0 {
		t.Fatal("approver reached installation issuer")
	}
	approval, e := readApproval(f.db, f.alice, execution, req)
	if e != nil {
		t.Fatal(e)
	}
	intent, e := decodeApproval(approval, time.Now())
	if e != nil || intent.LoginID != login.ID.String() {
		t.Fatal("compiled approval not login-bound", e)
	}
	// Inspect expected original Git bytes and approved patch independently
	// before starting the actor that will consume the actual approval.
	artifact, e := f.store.Get(ctx, f.alice, execution)
	if e != nil {
		t.Fatal(e)
	}
	base := Snapshot{files: map[string]file{}}
	for _, entry := range f.repo.entries {
		if entry.Type == "blob" {
			base.files[entry.Path] = file{entry.Mode, append([]byte(nil), f.repo.blobs[entry.SHA]...)}
		}
	}
	objects, e := preparePublicationPlan(ctx, review, artifact, base, f.store.config.Limits, nil)
	if e != nil {
		t.Fatal(e)
	}
	token := publicationInstallation{token: syntheticInstallationToken, binding: b, actor: publicationAppIdentity{b.AppID, botID, slug}, until: time.UnixMilli(intent.ExpiresMillis)}
	plan, e := buildPublicationExecutionPlan(claimedPublicationPlan{intent: intent, objects: objects, operation: model.PublicationOperation{ExecutionID: execution, RequestID: req, IntentDigest: intent.Digest()}}, token)
	if e != nil {
		t.Fatal(e)
	}
	writeFixture := &publicationWriteFixture{plan: plan, installation: token, stored: map[int]bool{}, posts: map[int]int{}, lost: map[publicationStepKind]bool{}, dropBefore: map[publicationStepKind]bool{}}
	writeFixture.lose(pubPull)
	fixture.Store(writeFixture)
	publisher := startInstalledPublication(t, binary, dir, configs[1], dsns[1], gateway.URL, caPaths[9])
	deadline = time.Now().Add(65 * time.Second)
	var status PublicationStatus
	for {
		publisher.stillRunning(t)
		if api != nil {
			var raw []byte
			raw, e = api.request("GET", execution, "/status", "", true)
			if e == nil {
				e = json.Unmarshal(raw, &status)
			}
		} else {
			status, e = clients[1].Status(ctx, login, scope)
		}
		if e == nil && status.State == "draft_created" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("compiled publisher did not complete", status, e)
		}
		time.Sleep(400 * time.Millisecond)
	}
	if status.PullNumber != 42 || status.CommitSHA != plan.commit.SHA || status.PullURL != "https://github.com/"+b.Owner+"/"+b.Repository+"/pull/42" || minted.Load() != 1 || unexpected.Load() != 0 || vaultUnexpected.Load() != 0 || vaultReads.Load() == 0 {
		t.Fatal("compiled publication outcome incorrect", status)
	}
	posts, bad := writeFixture.counts()
	if bad != 0 || len(posts) != len(plan.steps) {
		t.Fatal("compiled writer used wrong manifest", posts)
	}
	for _, n := range posts {
		if n != 1 {
			t.Fatal("compiled writer repeated provider POST", posts)
		}
	}
	var final model.PublicationStepReceipt
	if e = f.db.Take(&final, "execution_id=? AND kind='pull'", execution).Error; e != nil || final.PullNumber != 42 {
		t.Fatal("actual installed publisher missing immutable receipt", e)
	}
	foreign := scope
	foreign.ExecutionID = f.bobExec
	if _, e = clients[1].Status(ctx, login, foreign); e == nil {
		t.Fatal("foreign result status exposed")
	}
	if api != nil {
		api.call(t, "GET", f.bobExec, "/status", "", 404)
	}
	deletePublicationLogin(t, p, browserLogin)
	if api != nil {
		api.call(t, "GET", execution, "/status", "", 401)
		t.Log("Actual compiled OIDC API using independent runtime role and seeded synthetic browser login proxied exact review, rejected wrong origin and foreign access, recorded approval, observed draft receipt and denied logout; no publication table grants.")
	}
	if _, e = clients[1].Status(ctx, login, scope); e == nil {
		t.Fatal("logged-out browser status exposed")
	}
	if bytes.Contains([]byte(status.PullURL), []byte(syntheticInstallationToken)) {
		t.Fatal("token exposed")
	}
	t.Log("Actual independently provisioned compiled approver and publisher actors used real narrow PostgreSQL roles, private mTLS, read-only KV2 TLS and exact synthetic GitHub App issuance; lost draft reply reconciled, one positive immutable receipt, no real provider or credentials.")
}
