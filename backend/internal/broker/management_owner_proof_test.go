package broker

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/managementwire"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

func managementTestIdentity(t *testing.T, ca workloadCA, binding string) tls.Certificate {
	return managementTestIdentityWithLifetime(t, ca, binding, 5*time.Minute)
}
func managementTestIdentityWithLifetime(t *testing.T, ca workloadCA, binding string, lifetime time.Duration) tls.Certificate {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	combinedMust(t, e)
	u, e := url.Parse("spiffe://delegrove/installation/" + strings.TrimPrefix(binding, "sha256:") + "/management/v1")
	combinedMust(t, e)
	serial, e := rand.Int(rand.Reader, big.NewInt(1<<50))
	combinedMust(t, e)
	cert := &x509.Certificate{SerialNumber: serial, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(lifetime), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, URIs: []*url.URL{u}}
	der, e := x509.CreateCertificate(rand.Reader, cert, ca.cert, &key.PublicKey, ca.key)
	combinedMust(t, e)
	return tls.Certificate{Certificate: [][]byte{der, ca.cert.Raw}, PrivateKey: key}
}

func TestManagementProofRechecksCurrentLoginAndInstallation(t *testing.T) {
	if os.Getenv("DELEGROVE_TEST_POSTGRES") == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	admin := brokerDB(t)
	control, role := processControlDB(t, admin)
	combinedMust(t, admin.Exec("GRANT SELECT ON management_login_sessions TO "+role).Error)
	combinedMust(t, CheckManagementLoginRole(control, role))
	combinedMust(t, admin.Create(&model.AccessPolicy{ID: 1, Revision: 1, GroupPolicy: "{}"}).Error)
	owner, team := uuid.New(), uuid.New()
	combinedMust(t, admin.Create(&model.User{ID: owner, Issuer: "https://fixture.test", Subject: "fixture", Email: "fixture@example.test", SessionVersion: 2}).Error)
	combinedMust(t, admin.Create(&model.Team{ID: team, Slug: "fixture", Name: "Fixture"}).Error)
	combinedMust(t, admin.Create(&model.Membership{UserID: owner, TeamID: team, ManualRole: model.TeamMember}).Error)
	loginID := uuid.New()
	expires := time.Now().Add(time.Hour)
	combinedMust(t, admin.Create(&model.BrowserSession{TokenDigest: "fixture-opaque-digest", ManagementID: &loginID, UserID: owner, SessionVersion: 2, ExpiresAt: expires}).Error)
	login := model.ManagementLogin{ID: loginID, UserID: owner, SessionVersion: 2, ExpiresAt: expires}
	binding := "sha256:" + strings.Repeat("a", 64)
	digest := strings.Repeat("b", 64)
	scope := managementwire.Scope{OwnerID: owner, TeamID: team, SessionID: uuid.New(), ExecutionID: uuid.New(), Fence: 1}
	now := time.Now().UnixMilli()
	grant := model.InteractiveRuntimeGrant{ExecutionID: scope.ExecutionID, SessionID: scope.SessionID, OwnerID: owner, TeamID: team, HolderID: uuid.New(), PodID: uuid.New(), Fence: 1, Installation: binding, InputDigest: digest, PhasePlanDigest: digest, CertificateDigest: digest, Mode: "interactive-v1", Generation: uuid.New(), KeyID: "fixture", IssuedMillis: now, ExpiresMillis: now + 60000}
	combinedMust(t, admin.Create(&grant).Error)
	management, controller, legacy, phase, runtime := makeWorkloadCA(t), makeWorkloadCA(t), makeWorkloadCA(t), makeWorkloadCA(t), makeWorkloadCA(t)
	verifiedFor := func(target string, s managementwire.Scope) managementwire.Verified {
		t.Helper()
		v, e := managementwire.NewVerifier(target, management.cert, controller.cert, legacy.cert, phase.cert, runtime.cert)
		combinedMust(t, e)
		cred := managementTestIdentity(t, management, target)
		signer, e := managementwire.NewSigner(target, cred)
		combinedMust(t, e)
		signed, e := signer.Sign(login, s, managementwire.ReplayPath, managementwire.ReplayRequest{After: 0})
		combinedMust(t, e)
		ch := make(chan managementwire.Verified, 1)
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			proof, _, err := v.Verify(r)
			if err != nil {
				w.WriteHeader(403)
				return
			}
			ch <- proof
			w.WriteHeader(204)
		}))
		server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: management.pool}
		server.StartTLS()
		defer server.Close()
		client := inferenceClient(t, server, cred)
		req, e := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+managementwire.ReplayPath, bytes.NewReader(signed))
		combinedMust(t, e)
		req.Header.Set("Content-Type", "application/json")
		res, e := client.Do(req)
		combinedMust(t, e)
		res.Body.Close()
		if res.StatusCode != 204 {
			t.Fatal("valid synthetic mTLS request rejected", res.StatusCode)
		}
		return <-ch
	}
	verified := verifiedFor(binding, scope)
	check := func(v managementwire.Verified, path string, allow bool) {
		t.Helper()
		p := managementOwnerProof(v, path)
		e := control.Transaction(func(tx *gorm.DB) error {
			if e := model.LockAccessPolicy(tx); e != nil {
				return e
			}
			return p.check(tx)
		})
		if (e == nil) != allow {
			t.Fatalf("management proof policy returned %v, allow=%t", e, allow)
		}
	}
	check(verified, managementwire.ReplayPath, true)
	check(verified, managementwire.MessagePath, false)
	check(verifiedFor("sha256:"+strings.Repeat("c", 64), scope), managementwire.ReplayPath, false)
	changed := scope
	changed.Fence++
	check(verifiedFor(binding, changed), managementwire.ReplayPath, false)
	changed = scope
	changed.ExecutionID = uuid.New()
	check(verifiedFor(binding, changed), managementwire.ReplayPath, false)
	combinedMust(t, admin.Delete(&model.BrowserSession{TokenDigest: "fixture-opaque-digest"}).Error)
	check(verified, managementwire.ReplayPath, false)
}
