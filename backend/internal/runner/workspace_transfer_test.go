//go:build linux

package runner

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nlstn/delegrove/backend/internal/artifact"
)

func phaseTestCertificate(t *testing.T, name string) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	raw, e := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	leaf, e := x509.ParseCertificate(raw)
	if e != nil {
		t.Fatal(e)
	}
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key, Leaf: leaf}, leaf
}

func TestWorkspacePhaseTLSRoundTrip(t *testing.T) {
	limits := artifact.DefaultLimits()
	source := t.TempDir()
	if e := os.Mkdir(filepath.Join(source, "source"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(source, "source", "synthetic.txt"), []byte("before"), 0600); e != nil {
		t.Fatal(e)
	}
	root, e := os.OpenRoot(source)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	snapshot, proof, e := artifact.CaptureWorkspaceTransfer(t.Context(), root, limits, nil)
	if e != nil {
		t.Fatal(e)
	}
	var wire bytes.Buffer
	if got, e := artifact.EncodeSnapshotTransfer(t.Context(), &wire, snapshot, proof.GitTree, limits, nil); e != nil || got != proof {
		t.Fatal(e)
	}
	stage, stageLeaf := phaseTestCertificate(t, "stage-fixture")
	collector, collectorLeaf := phaseTestCertificate(t, "collector-fixture")
	pool := x509.NewCertPool()
	pool.AddCert(stageLeaf)
	pool.AddCert(collectorLeaf)
	var acked atomic.Int32
	var collected atomic.Int32
	var redirected atomic.Int32
	var mode atomic.Int32 // 1 corrupt stream, 2 redirect, 3 reject receipt
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.VerifiedChains) == 0 {
			w.WriteHeader(403)
			return
		}
		name := r.TLS.PeerCertificates[0].Subject.CommonName
		switch {
		case name == "stage-fixture" && r.URL.Path == WorkspaceStagePath && r.Method == "GET":
			if mode.Load() == 2 {
				http.Redirect(w, r, "/forbidden", 307)
				return
			}
			w.Header().Set("Content-Type", workspaceMediaType)
			w.Header().Set(WorkspaceProofHeader, EncodeWorkspaceProof(proof))
			data := wire.Bytes()
			if mode.Load() == 1 {
				data = data[:len(data)-1]
			}
			_, _ = w.Write(data)
		case name == "stage-fixture" && r.URL.Path == WorkspaceStageAckPath && r.Method == "POST":
			got, e := DecodeWorkspaceProof(r.Header.Values(WorkspaceProofHeader))
			if e != nil || got != proof || mode.Load() == 3 {
				w.WriteHeader(409)
				return
			}
			acked.Add(1)
			w.WriteHeader(204)
		case name == "collector-fixture" && r.URL.Path == WorkspaceCollectorPath && r.Method == "POST":
			got, e := DecodeWorkspaceProof(r.Header.Values(WorkspaceProofHeader))
			if e != nil || got == proof {
				w.WriteHeader(400)
				return
			}
			if _, output, err := artifact.DecodeWorkspaceCollectorTransfer(r.Context(), r.Body, got, limits, nil); err != nil || string(output) != "synthetic test output\n" {
				w.WriteHeader(400)
				return
			}
			collected.Add(1)
			w.WriteHeader(204)
		default:
			if r.URL.Path == "/forbidden" {
				redirected.Add(1)
			}
			w.WriteHeader(403)
		}
	}))
	s.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS12}
	s.StartTLS()
	defer s.Close()
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	client := func(cert tls.Certificate) *WorkspacePhaseClient {
		c, e := newWorkspacePhaseClient(s.URL, roots, cert, true)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(c.Close)
		return c
	}
	stager, reader := client(stage), client(collector)
	newMount := func() *os.Root {
		m, e := os.OpenRoot(t.TempDir())
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { m.Close() })
		return m
	}
	mount := newMount()
	if e := stager.Stage(t.Context(), mount, limits); e != nil {
		t.Fatal(e)
	}
	data, e := mount.ReadFile("source/synthetic.txt")
	if e != nil || string(data) != "before" || acked.Load() != 1 {
		t.Fatal("source not staged and acknowledged", e)
	}
	if e := mount.WriteFile("source/synthetic.txt", []byte("after"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := stager.Stage(t.Context(), mount, limits); e == nil {
		t.Fatal("restaged existing source")
	}
	if data, e = mount.ReadFile("source/synthetic.txt"); e != nil || string(data) != "after" {
		t.Fatal("overwrote workspace")
	}
	if e := reader.Collect(t.Context(), mount, limits); e == nil {
		t.Fatal("missing output accepted")
	}
	if e := mount.WriteFile(artifact.WorkspaceOutputName, []byte("synthetic test output\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := reader.Collect(t.Context(), mount, limits); e != nil || collected.Load() != 1 {
		t.Fatal("authenticated collector failed", e)
	}
	if e := stager.Collect(t.Context(), mount, limits); e == nil {
		t.Fatal("stage identity accepted for collection")
	}
	if e := reader.Stage(t.Context(), newMount(), limits); e == nil {
		t.Fatal("collector identity accepted for staging")
	}
	for _, m := range []int32{1, 2, 3} {
		mode.Store(m)
		fresh := newMount()
		if e := stager.Stage(t.Context(), fresh, limits); e == nil {
			t.Fatal("unsafe or uncertain stage accepted", m)
		}
		_, e := fresh.Lstat("source")
		if m != 3 && !os.IsNotExist(e) {
			t.Fatal("unverified source published", m, e)
		}
		if m == 3 && e != nil {
			t.Fatal("lost acknowledgment should retain staged source", e)
		}
	}
	if acked.Load() != 1 || collected.Load() != 1 || redirected.Load() != 0 {
		t.Fatal("unexpected proof side effect")
	}
	wrong, _ := phaseTestCertificate(t, "wrong-client")
	if e := client(wrong).Stage(t.Context(), newMount(), limits); e == nil {
		t.Fatal("untrusted client certificate accepted")
	}
	if _, e := NewWorkspacePhaseClient(s.URL, roots, stage); e == nil {
		t.Fatal("production constructor accepted loopback broker")
	}
}

func TestWorkspaceProofHeaderStrict(t *testing.T) {
	p := artifact.TransferProof{GitTree: "tree", WireSHA256: "wire", Files: 1, ContentBytes: 2}
	v := EncodeWorkspaceProof(p)
	if got, e := DecodeWorkspaceProof([]string{v}); e != nil || got != p {
		t.Fatal("proof mismatch")
	}
	for _, bad := range [][]string{nil, {v, v}, {v + "="}, {string(bytes.Repeat([]byte("A"), 1025))}} {
		if _, e := DecodeWorkspaceProof(bad); e == nil {
			t.Fatal("ambiguous proof accepted")
		}
	}
}
