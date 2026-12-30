package broker

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	mw "github.com/nlstn/delegrove/backend/internal/managementwire"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

type compiledManagementFixture struct {
	binding string
	env     []string
	target  atomic.Pointer[mw.Scope]
	calls   atomic.Int64
}

func setupCompiledManagementFixture(t *testing.T, admin, control *gorm.DB, role string, owner model.Scope, dir string) *compiledManagementFixture {
	t.Helper()
	m := &compiledManagementFixture{binding: "sha256:" + strings.Repeat("a", 64)}
	combinedMust(t, admin.Exec("GRANT SELECT ON management_login_sessions TO "+role).Error)
	combinedMust(t, CheckManagementLoginRole(control, role))
	management, controller, legacy, phase, runtime, serverCA := makeWorkloadCA(t), makeWorkloadCA(t), makeWorkloadCA(t), makeWorkloadCA(t), makeWorkloadCA(t), makeWorkloadCA(t)
	v, e := mw.NewVerifier(m.binding, management.cert, controller.cert, legacy.cert, phase.cert, runtime.cert)
	combinedMust(t, e)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proof, body, e := v.Verify(r)
		target := m.target.Load()
		if e != nil || target == nil || proof.Scope() != *target || proof.Scope().OwnerID != owner.Owner || proof.Scope().TeamID != owner.Team || proof.Path() != mw.ReplayPath || body.(mw.ReplayRequest).After != 0 {
			w.WriteHeader(403)
			return
		}
		e = control.Transaction(func(tx *gorm.DB) error {
			if e := model.LockAccessPolicy(tx); e != nil {
				return e
			}
			return model.CheckManagementLoginLocked(tx, proof.LoginID(), owner, proof.SessionVersion())
		})
		if e != nil {
			w.WriteHeader(403)
			return
		}
		m.calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		raw, e := json.Marshal(mw.ReplayResponse{ReplayFloor: 0, LastSequence: 1, Items: []mw.ReplayItem{{Sequence: 1, Kind: "assistant.completed", Text: "compiled private management fixture"}}})
		if e != nil {
			w.WriteHeader(500)
			return
		}
		_, _ = w.Write(raw)
	})
	// The API has a separate pinned server CA and the management client
	// certificate chain. No private control or workload signing key goes
	// into the API configuration.
	serverKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	combinedMust(t, e)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(99), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, e := x509.CreateCertificate(rand.Reader, leaf, serverCA.cert, &serverKey.PublicKey, serverCA.key)
	combinedMust(t, e)
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der, serverCA.cert.Raw}, PrivateKey: serverKey}}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: management.pool}
	server.StartTLS()
	t.Cleanup(server.Close)
	cred := managementTestIdentity(t, management, m.binding)
	clientCert := filepath.Join(dir, "management-client.pem")
	clientKey := filepath.Join(dir, "management-client.key")
	serverRoot := filepath.Join(dir, "management-server-ca.pem")
	keyDER, e := x509.MarshalPKCS8PrivateKey(cred.PrivateKey)
	combinedMust(t, e)
	defer clear(keyDER)
	combinedMust(t, os.WriteFile(clientCert, append(installedPEMCert(cred.Certificate[0]), installedPEMCert(cred.Certificate[1])...), 0600))
	combinedMust(t, os.WriteFile(clientKey, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600))
	combinedMust(t, os.WriteFile(serverRoot, installedPEMCert(serverCA.cert.Raw), 0600))
	m.env = []string{"OWNER_MANAGEMENT_CONFIRM_DISPOSABLE=1", "OWNER_MANAGEMENT_ORIGIN=" + server.URL, "OWNER_MANAGEMENT_BINDING=" + m.binding, "OWNER_MANAGEMENT_CLIENT_CERT_FILE=" + clientCert, "OWNER_MANAGEMENT_CLIENT_KEY_FILE=" + clientKey, "OWNER_MANAGEMENT_SERVER_CA_FILE=" + serverRoot}
	return m
}
func (m *compiledManagementFixture) verify(t *testing.T, a *installedAPI, db *gorm.DB, alice, bob model.Scope, profile uuid.UUID) {
	t.Helper()
	raw, e := json.Marshal(map[string]string{"Title": "Synthetic management target", "Prompt": "Synthetic task only", "Repository": "https://github.com/synthetic/example", "RepositoryCommit": strings.Repeat("a", 40), "TeamID": alice.Team.String(), "ProfileID": profile.String()})
	combinedMust(t, e)
	res := a.admit(t, liveTeamCase{Scope: alice, ProfileID: profile, GatewayTeam: "alpha"}, raw)
	var s model.Session
	combinedMust(t, json.Unmarshal(res, &s))
	var x model.Execution
	combinedMust(t, db.Take(&x, "session_id = ?", s.ID).Error)
	path := "/interactive/sessions/" + s.ID.String() + "/executions/" + x.ID.String() + "/replay"
	a.request(t, "GET", path, a.alice, alice.Team, 403)
	// Only the synthetic fixture authority changes this existing demo task;
	// the actual API continues to accept demo admission exclusively.
	combinedMust(t, db.Model(&model.Session{}).Where("id = ?", s.ID).Updates(map[string]any{"execution_adapter": model.WorkspaceAdapter, "execution_binding": m.binding, "status": model.Running}).Error)
	combinedMust(t, db.Create(&model.ExecutionWorkspace{ExecutionID: x.ID, SessionID: s.ID, OwnerID: alice.Owner, TeamID: alice.Team, LaunchFence: 1, Binding: m.binding, AgentRunMode: env.WorkspaceInteractiveV1, ClaimName: "fixture-management", NamespaceUID: "fixture-management"}).Error)
	target := mw.Scope{OwnerID: alice.Owner, TeamID: alice.Team, SessionID: s.ID, ExecutionID: x.ID, Fence: 1}
	m.target.Store(&target)
	content, _ := a.request(t, "GET", path, a.alice, alice.Team, 200)
	var reply mw.ReplayResponse
	combinedMust(t, json.Unmarshal(content, &reply))
	if len(reply.Items) != 1 || reply.Items[0].Text != "compiled private management fixture" {
		t.Fatal("compiled API private reply missing")
	}
	before := m.calls.Load()
	a.request(t, "GET", path, a.bob, bob.Team, 403)
	a.request(t, "GET", path, nil, alice.Team, 401)
	a.request(t, "POST", "/auth/logout", a.alice, uuid.Nil, 303)
	a.request(t, "GET", path, a.alice, alice.Team, 401)
	if m.calls.Load() != before {
		t.Fatal("compiled API denied requests reached private control")
	}
	t.Log("Actual compiled API, OIDC login and purpose-bound mTLS management proxy qualified with synthetic private response")
}
