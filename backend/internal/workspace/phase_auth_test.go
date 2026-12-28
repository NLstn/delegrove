package workspace

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

func testPhaseAuthority(t *testing.T, name string) (*PhaseAuthority, *x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ok(t, e)
	templ := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	raw, e := x509.CreateCertificate(rand.Reader, templ, templ, &key.PublicKey, key)
	ok(t, e)
	cert, e := x509.ParseCertificate(raw)
	ok(t, e)
	a, e := NewPhaseAuthority(cert, key)
	ok(t, e)
	return a, cert, key
}
func phaseCSR(t *testing.T, name string) ([]byte, *ecdsa.PrivateKey) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ok(t, e)
	template := &x509.CertificateRequest{}
	if name != "" {
		template.Subject = pkix.Name{CommonName: name}
	}
	csr, e := x509.CreateCertificateRequest(rand.Reader, template, key)
	ok(t, e)
	return csr, key
}
func gatedPhase(f *fixture, phase string) PhaseIdentity {
	t := f.t
	p, id := f.phase(phase)
	ok(t, f.j.PlanPhase(f.ctx, f.ref, p))
	ok(t, f.j.RequestPhaseCreate(f.ctx, f.ref, p))
	ok(t, f.j.ObservePod(f.ctx, f.ref, id))
	return id
}

func TestWorkspaceJournalPhaseMTLSAuthority(t *testing.T) {
	testDatabases(t, func(t *testing.T, db *gorm.DB) {
		f := makeFixture(t, db)
		a, ca, caKey := testPhaseAuthority(t, "phase-fixture")
		_, otherCA, otherKey := testPhaseAuthority(t, "different-client-ca")
		f.allocate()
		stage := gatedPhase(f, Stage)
		badCSR, _ := phaseCSR(t, "caller supplied identity")
		_, e := a.Issue(f.ctx, f.j, f.ref, stage, badCSR, time.Now().Add(time.Minute))
		denied(t, e)
		csr, key := phaseCSR(t, "")
		wrong := stage
		wrong.PodUID = uuid.NewString()
		_, e = a.Issue(f.ctx, f.j, f.ref, wrong, csr, time.Now().Add(time.Minute))
		denied(t, e)
		_, e = a.Issue(f.ctx, f.j, f.ref, stage, csr, time.Now().Add(-time.Minute))
		denied(t, e)
		// Concurrent one-time issuance must commit exactly one certificate.
		type issued struct {
			certificate PhaseCertificate
			err         error
		}
		ch := make(chan issued, 2)
		var wg sync.WaitGroup
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				c, e := a.Issue(f.ctx, f.j, f.ref, stage, csr, time.Now().Add(time.Minute))
				ch <- issued{c, e}
			}()
		}
		wg.Wait()
		close(ch)
		var cert PhaseCertificate
		count := 0
		for v := range ch {
			if v.err == nil {
				cert = v.certificate
				count++
			}
		}
		if count != 1 {
			t.Fatal("one-time issuance count", count)
		}
		leaf, e := x509.ParseCertificate(cert.DER)
		ok(t, e)
		if len(leaf.URIs) != 1 || cert.ExpiresAt.After(time.Now().Add(time.Minute)) || !leaf.NotAfter.Equal(cert.ExpiresAt) {
			t.Fatal("unexpected leaf or expiry")
		}
		stageTLS := tls.Certificate{Certificate: [][]byte{cert.DER}, PrivateKey: key, Leaf: leaf}
		// A second validly signed leaf even with the identical URI cannot
		// substitute for the one fingerprint committed in the journal.
		rogue := func(issuer *x509.Certificate, signer *ecdsa.PrivateKey, uri *url.URL) tls.Certificate {
			k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			ok(t, e)
			v := &x509.Certificate{SerialNumber: big.NewInt(900), NotBefore: time.Now().Add(-time.Minute), NotAfter: cert.ExpiresAt, URIs: []*url.URL{uri}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true}
			raw, e := x509.CreateCertificate(rand.Reader, v, issuer, &k.PublicKey, signer)
			ok(t, e)
			return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: k}
		}
		sameURI := rogue(ca, caKey, leaf.URIs[0])
		otherIssuer := rogue(otherCA, otherKey, leaf.URIs[0])
		inferenceURI, _ := url.Parse("spiffe://delegrove/installation/" + strings.TrimPrefix(f.ref.Binding, "sha256:") + "/pod/" + stage.PodUID + "/execution/" + stage.ExecutionID.String())
		inferenceCert := rogue(ca, caKey, inferenceURI)
		clientRoots := x509.NewCertPool()
		clientRoots.AddCert(ca)
		clientRoots.AddCert(otherCA)
		transfer := proof(stage)
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			credential, e := a.Verifier().Authenticate(r)
			if e != nil {
				w.WriteHeader(401)
				return
			}
			switch r.URL.Path {
			case "/check":
				ref, id, e := f.j.CheckPhaseCredential(r.Context(), credential, SenderProof)
				if e != nil || ref != f.ref || id != stage {
					w.WriteHeader(403)
					return
				}
			case "/ack":
				if e = f.j.RecordAuthenticatedTransfer(r.Context(), credential, ReceiverProof, transfer, f.verifyTransfer); e != nil {
					w.WriteHeader(403)
					return
				}
			case "/collect":
				if e = f.j.RecordAuthenticatedTransfer(r.Context(), credential, CollectorProof, transfer, f.verifyTransfer); e != nil {
					w.WriteHeader(403)
					return
				}
			default:
				w.WriteHeader(404)
				return
			}
			w.WriteHeader(204)
		}))
		server.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientRoots, MinVersion: tls.VersionTLS12}
		server.StartTLS()
		defer server.Close()
		serverRoots := x509.NewCertPool()
		serverRoots.AddCert(server.Certificate())
		request := func(c tls.Certificate, path string, want int) {
			t.Helper()
			transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: serverRoots, Certificates: []tls.Certificate{c}, MinVersion: tls.VersionTLS12}}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
			res, e := client.Get(server.URL + path)
			ok(t, e)
			res.Body.Close()
			if res.StatusCode != want {
				t.Fatalf("%s status %d want %d", path, res.StatusCode, want)
			}
		}
		request(stageTLS, "/check", 403)
		ok(t, f.j.RequestActivate(f.ctx, f.ref, stage))
		request(stageTLS, "/check", 403)
		ok(t, f.j.ConfirmActivation(f.ctx, f.ref, stage))
		f.secret(stage)
		request(stageTLS, "/check", 204)
		request(sameURI, "/check", 403)
		request(otherIssuer, "/check", 401)
		request(inferenceCert, "/check", 401)
		request(stageTLS, "/collect", 403)
		// Receiver ACK cannot enter the unauthenticated journal path after
		// issuance, and may commit before matching sender's durable receipt.
		denied(t, f.j.RecordTransfer(f.ctx, f.ref, ReceiverProof, transfer, f.verifyTransfer))
		request(stageTLS, "/ack", 204)
		request(stageTLS, "/ack", 204)
		ok(t, f.j.RecordTransfer(f.ctx, f.ref, SenderProof, transfer, f.verifyTransfer))
		f.stop(stage, true)
		request(stageTLS, "/check", 403)
		agent := f.start(Agent)
		_, e = a.Issue(f.ctx, f.j, f.ref, agent, csr, time.Now().Add(time.Minute))
		denied(t, e)
		f.stop(agent, true)
		collector := gatedPhase(f, Collector)
		ccsr, ckey := phaseCSR(t, "")
		colCert, e := a.Issue(f.ctx, f.j, f.ref, collector, ccsr, time.Now().Add(time.Minute))
		ok(t, e)
		ok(t, f.j.RequestActivate(f.ctx, f.ref, collector))
		ok(t, f.j.ConfirmActivation(f.ctx, f.ref, collector))
		f.secret(collector)
		collectorTLS := tls.Certificate{Certificate: [][]byte{colCert.DER}, PrivateKey: ckey}
		result := proof(collector)
		// Exercise the real certificate handshake for a collector, then
		// validate its journal transaction and the exact phase boundary.
		s2 := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c, e := a.Verifier().Authenticate(r)
			if e != nil {
				w.WriteHeader(401)
				return
			}
			if e = f.j.RecordAuthenticatedTransfer(r.Context(), c, CollectorProof, result, f.verifyTransfer); e != nil {
				w.WriteHeader(403)
				return
			}
			w.WriteHeader(204)
		}))
		s2.TLS = server.TLS.Clone()
		s2.StartTLS()
		defer s2.Close()
		roots2 := x509.NewCertPool()
		roots2.AddCert(s2.Certificate())
		req2 := func(c tls.Certificate, want int) {
			t.Helper()
			tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots2, Certificates: []tls.Certificate{c}, MinVersion: tls.VersionTLS12}}
			defer tr.CloseIdleConnections()
			res, e := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get(s2.URL)
			ok(t, e)
			res.Body.Close()
			if res.StatusCode != want {
				t.Fatalf("collector status %d want %d", res.StatusCode, want)
			}
		}
		denied(t, f.j.RecordTransfer(f.ctx, f.ref, CollectorProof, result, f.verifyTransfer))
		req2(stageTLS, 403)
		req2(collectorTLS, 204)
		// Current cancellation must invalidate even an unexpired, valid TLS leaf.
		ok(t, db.Model(&model.Session{}).Where("id = ?", f.ref.SessionID).Update("status", model.CancelRequested).Error)
		req2(collectorTLS, 403)
	})
}

func TestWorkspaceJournalPhaseCredentialVerifierAndExpiry(t *testing.T) {
	testDatabases(t, func(t *testing.T, db *gorm.DB) {
		f := makeFixture(t, db)
		f.allocate()
		a, ca, _ := testPhaseAuthority(t, "phase-expiry")
		stage := gatedPhase(f, Stage)
		csr, _ := phaseCSR(t, "")
		cert, e := a.Issue(f.ctx, f.j, f.ref, stage, csr, time.Now().Add(time.Minute))
		ok(t, e)
		leaf, e := x509.ParseCertificate(cert.DER)
		ok(t, e)
		r := httptest.NewRequest("GET", "https://fixture/workspace", nil)
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf, ca}}}
		c, e := a.Verifier().Authenticate(r)
		ok(t, e)
		ok(t, f.j.RequestActivate(f.ctx, f.ref, stage))
		ok(t, f.j.ConfirmActivation(f.ctx, f.ref, stage))
		f.secret(stage)
		p := proof(stage)
		denied(t, f.j.RecordAuthenticatedTransfer(f.ctx, c, ReceiverProof, p, nil))
		denied(t, f.j.RecordAuthenticatedTransfer(f.ctx, c, ReceiverProof, p, func(*gorm.DB, model.Scope, uuid.UUID, string, TransferEvidence) error { return ErrUncertain }))
		mutated := p
		mutated.Identity.NamespaceUID = uuid.NewString()
		denied(t, f.j.RecordAuthenticatedTransfer(f.ctx, c, ReceiverProof, mutated, f.verifyTransfer))
		ok(t, f.j.RecordAuthenticatedTransfer(f.ctx, c, ReceiverProof, p, f.verifyTransfer))
		bad := c
		bad.expiresAt = time.Now().Add(-time.Second)
		_, _, e = f.j.CheckPhaseCredential(f.ctx, bad, ReceiverProof)
		denied(t, e)
		// A stale holder must not continue a transfer after the DB lease expires.
		ok(t, db.Model(&model.WorkerLease{}).Where("execution_id = ?", f.ref.ExecutionID).Update("expires_at", time.Now().Add(-time.Second)).Error)
		_, _, e = f.j.CheckPhaseCredential(context.Background(), c, ReceiverProof)
		denied(t, e)
	})
}
