package broker

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	wire "github.com/nlstn/delegrove/backend/internal/interactivewire"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
)

func TestInteractiveIssuerClientChecksReturnedMaterial(t *testing.T) {
	controller, issuer, other := makeWorkloadCA(t), makeWorkloadCA(t), makeWorkloadCA(t)
	ref := ExecutionRef{ExecutionID: uuid.New(), SessionID: uuid.New(), HolderID: uuid.New(), Fence: 1, PodUID: uuid.NewString(), Binding: "sha256:" + strings.Repeat("b", 64)}
	deadline := time.Now().UTC().Add(2 * time.Minute).Truncate(time.Second)
	input := []byte("synthetic reserved input")
	ih, sh := sha256.Sum256(input), sha256.Sum256(issuer.cert.Raw)
	policy := kube.WorkspaceInteractivePolicy{WorkspaceAgentPolicy: kube.WorkspaceAgentPolicy{
		Sandbox:    kube.Policy{Namespace: "delegrove-sandbox-fixture", RuntimeClass: "runsc", Handler: "runsc", Pool: "fixture", ProbeImage: "registry.example.test/probe@sha256:" + strings.Repeat("a", 64), PIDLimit: 16, Routes: []kube.Route{{Name: "broker", Namespace: "delegrove-control", Port: 8443}}},
		AgentImage: "registry.example.test/agent@sha256:" + strings.Repeat("b", 64), BridgeImage: "registry.example.test/bridge@sha256:" + strings.Repeat("c", 64), BrokerOrigin: "https://10.42.0.4:8443", ModelAlias: "small", ManifestDigest: "sha256:" + strings.Repeat("d", 64), InputDigest: hex.EncodeToString(ih[:]), RunMode: env.WorkspaceInteractiveV1}, Installation: ref.Binding, InteractiveIssuerDigest: hex.EncodeToString(sh[:])}
	var variant atomic.Value
	variant.Store("ok")
	var redirected atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "" && r.URL.Path != privateInteractiveIssuePath {
			redirected.Add(1)
			w.WriteHeader(500)
			return
		}
		v := variant.Load().(string)
		if v == "redirect" {
			http.Redirect(w, r, "/other", 307)
			return
		}
		var request interactiveIssueRequest
		if e := wire.DecodeCanonical(r.Body, &request); e != nil {
			w.WriteHeader(400)
			return
		}
		csr, e := x509.ParseCertificateRequest(request.CSR)
		if e != nil || csr.CheckSignature() != nil {
			w.WriteHeader(400)
			return
		}
		uri, _ := url.Parse("spiffe://delegrove/installation/" + strings.TrimPrefix(ref.Binding, "sha256:") + "/pod/" + ref.PodUID + "/execution/" + ref.ExecutionID.String() + "/interactive/v1")
		leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: deadline, URIs: []*url.URL{uri}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true}
		ca := issuer
		pub := csr.PublicKey
		switch v {
		case "wrong-issuer":
			ca = other
		case "wrong-key":
			pub = &other.key.PublicKey
		case "other-purpose":
			leaf.URIs[0].Path = strings.TrimSuffix(leaf.URIs[0].Path, "/interactive/v1")
		case "other-pod":
			leaf.URIs[0].Path = strings.Replace(leaf.URIs[0].Path, ref.PodUID, uuid.NewString(), 1)
		case "too-long":
			leaf.NotAfter = deadline.Add(time.Second)
		case "expired":
			leaf.NotAfter = time.Now().Add(-time.Second)
		case "unexpected-san":
			leaf.DNSNames = []string{"fixture.test"}
		}
		der, e := x509.CreateCertificate(rand.Reader, leaf, ca.cert, pub, ca.key)
		if e != nil {
			w.WriteHeader(500)
			return
		}
		cap := func(n byte) string { return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{n}, 32)) }
		out := interactiveIssueResponse{Certificate: der, Issuer: ca.cert.Raw, Generation: uuid.New(), ExpiresMillis: leaf.NotAfter.Truncate(time.Second).UnixMilli(), LocalCapability: cap(1), NativePassword: cap(2), Bearer: cap(3)}
		switch v {
		case "wrong-expiry":
			out.ExpiresMillis++
		case "duplicate-token":
			out.Bearer = out.NativePassword
		case "malformed-token":
			out.LocalCapability = "invalid"
		case "zero-generation":
			out.Generation = uuid.Nil
		}
		privateInteractiveJSON(w, 200, out)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: controller.pool}
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client, e := NewInteractiveIssuerClient(server.URL, roots, controllerCredential(t, controller, ref.Binding, ref.HolderID), controller.cert, issuer.cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	combinedMust(t, e)
	defer client.Close()
	got, e := client.Provision(t.Context(), ref, policy, input, deadline)
	combinedMust(t, e)
	pair, e := tls.X509KeyPair(got.Material.Certificate, got.Material.PrivateKey)
	combinedMust(t, e)
	if _, ok := pair.PrivateKey.(*ecdsa.PrivateKey); !ok || got.Generation == uuid.Nil {
		t.Fatal("missing dedicated leaf")
	}
	for _, v := range []string{"wrong-issuer", "wrong-key", "other-purpose", "other-pod", "too-long", "expired", "unexpected-san", "wrong-expiry", "duplicate-token", "malformed-token", "zero-generation", "redirect"} {
		variant.Store(v)
		if result, e := client.Provision(t.Context(), ref, policy, input, deadline); e == nil || len(result.Material.PrivateKey) != 0 || result.Generation != uuid.Nil {
			t.Fatal("unqualified returned credentials", v)
		}
	}
	if redirected.Load() != 0 {
		t.Fatal("private controller followed redirect")
	}
}
