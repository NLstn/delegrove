package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/leaseworker"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	auth "k8s.io/api/authorization/v1"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// A TLS API fixture proves startup uses the exact storage token, typed
// permission reviews and pinned storage objects. Hosted Kubernetes tests
// must independently validate the actual installed storage RBAC.
func TestDisposableWorkspaceStorageIdentity(t *testing.T) {
	plan, sc, driver := storageFixture(t)
	ns := (kube.Policy{Namespace: plan.Namespace}).NamespaceObject()
	ns.UID, ns.Status.Phase = plan.NamespaceUID, core.NamespaceActive
	var checks, reads atomic.Int32
	var broad atomic.Bool
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer synthetic-storage-token" {
			t.Error("missing or wrong explicit storage identity")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost && r.URL.Path == "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews" {
			checks.Add(1)
			var rr auth.SelfSubjectAccessReview
			if e := json.NewDecoder(r.Body).Decode(&rr); e != nil || rr.Spec.ResourceAttributes == nil {
				t.Error("invalid permission review")
				w.WriteHeader(400)
				return
			}
			a := rr.Spec.ResourceAttributes
			allowed := (a.Resource == "namespaces" && a.Verb == "get" && a.Name == plan.Namespace) ||
				(a.Resource == "persistentvolumeclaims" && a.Namespace == plan.Namespace && (a.Verb == "create" || a.Verb == "get")) ||
				(a.Resource == "persistentvolumes" && a.Verb == "get") ||
				(a.Resource == "storageclasses" && a.Verb == "get" && a.Name == sc.Name) ||
				(a.Resource == "csidrivers" && a.Verb == "get" && a.Name == driver.Name)
			if broad.Load() && a.Resource == "secrets" && a.Verb == "get" {
				allowed = true
			}
			rr.TypeMeta = meta.TypeMeta{Kind: "SelfSubjectAccessReview", APIVersion: "authorization.k8s.io/v1"}
			rr.Status = auth.SubjectAccessReviewStatus{Allowed: allowed}
			_ = json.NewEncoder(w).Encode(rr)
			return
		}
		if r.Method != http.MethodGet {
			t.Error("unexpected startup mutation")
			w.WriteHeader(405)
			return
		}
		reads.Add(1)
		switch r.URL.Path {
		case "/api/v1/namespaces/" + plan.Namespace:
			_ = json.NewEncoder(w).Encode(ns)
		case "/apis/storage.k8s.io/v1/storageclasses/" + sc.Name:
			_ = json.NewEncoder(w).Encode(sc)
		case "/apis/storage.k8s.io/v1/csidrivers/" + driver.Name:
			_ = json.NewEncoder(w).Encode(driver)
		default:
			t.Errorf("unexpected startup API read %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	ca, key, caPEM := makeCA(t)
	leafKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, e)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, e := x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, key)
	must(t, e)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: leafKey}}}
	server.StartTLS()
	defer server.Close()
	budget, e := kube.NewWorkspaceAPIBudget(50, 100)
	must(t, e)
	o := leaseworker.DisposableWorkspaceOptions{StorageTemplate: plan, ControlNamespace: "delegrove-workspace-control-fixture", ControlNamespaceUID: types.UID(uuid.NewString()),
		RunnerAPIOrigin: server.URL, RunnerAPICA: caPEM, APIBudget: budget}
	if _, e = storageAPI(t.Context(), o, "synthetic-storage-token"); e != nil {
		t.Fatal(e)
	}
	if checks.Load() != 22 || reads.Load() != 3 {
		t.Fatalf("unexpected startup checks: %d / %d", checks.Load(), reads.Load())
	}
	broad.Store(true)
	if _, e = storageAPI(t.Context(), o, "synthetic-storage-token"); e == nil {
		t.Fatal("overprivileged storage login accepted")
	}
	if reads.Load() != 3 {
		t.Fatal("overprivileged login reached storage reads")
	}
}
