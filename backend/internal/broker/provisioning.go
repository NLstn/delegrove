package broker

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
)

// Provisioner is a trusted controller-only boundary. It is not mounted on
// the browser, workload or inference listener. The caller must use a leaf
// from a separate controller CA, bound to the installation and lease holder.
// This integration primitive does not itself permit real task execution.
type Provisioner struct {
	broker      *Broker
	issuer      *x509.Certificate
	key         *ecdsa.PrivateKey
	connection  string
	jiraFixture bool
}

func NewProvisioner(b *Broker, issuer *x509.Certificate, key *ecdsa.PrivateKey, connection string) (*Provisioner, error) {
	return newProvisioner(b, issuer, key, connection, false)
}

// NewJiraFixtureProvisioner is the disposable fixture's explicit opt-in.
// The ordinary configured server still issues inference-only tickets.
func NewJiraFixtureProvisioner(b *Broker, issuer *x509.Certificate, key *ecdsa.PrivateKey, connection string) (*Provisioner, error) {
	return newProvisioner(b, issuer, key, connection, true)
}
func newProvisioner(b *Broker, issuer *x509.Certificate, key *ecdsa.PrivateKey, connection string, jira bool) (*Provisioner, error) {
	if b == nil || issuer == nil || key == nil || !issuer.IsCA || issuer.KeyUsage&x509.KeyUsageCertSign == 0 || !key.PublicKey.Equal(issuer.PublicKey) || key.Curve != elliptic.P256() || !namePattern.MatchString(connection) {
		return nil, ErrInvalid
	}
	return &Provisioner{broker: b, issuer: issuer, key: key, connection: connection, jiraFixture: jira}, nil
}

type controllerProof struct {
	binding   string
	holder    uuid.UUID
	expiresAt time.Time
}

func verifiedController(r *http.Request) (controllerProof, error) {
	var proof controllerProof
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 {
		return proof, ErrDenied
	}
	leaf := r.TLS.PeerCertificates[0]
	if len(r.TLS.VerifiedChains[0]) < 2 || !bytes.Equal(leaf.Raw, r.TLS.VerifiedChains[0][0].Raw) || len(leaf.URIs) != 1 {
		return proof, ErrDenied
	}
	return controllerLeafIdentity(leaf)
}

func controllerLeafIdentity(leaf *x509.Certificate) (controllerProof, error) {
	var proof controllerProof
	if leaf == nil || len(leaf.URIs) != 1 || leaf.URIs[0] == nil {
		return proof, ErrDenied
	}
	u := leaf.URIs[0]
	if u.Scheme != "spiffe" || u.Host != "delegrove" || u.User != nil || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return proof, ErrDenied
	}
	parts := strings.Split(u.Path, "/")
	if len(parts) != 4 || parts[0] != "" || parts[1] != "controller" {
		return proof, ErrDenied
	}
	binding := "sha256:" + parts[2]
	holder, e := uuid.Parse(parts[3])
	if !model.ValidExecutionBinding(binding) || e != nil || holder == uuid.Nil || holder.String() != parts[3] {
		return proof, ErrDenied
	}
	return controllerProof{binding: binding, holder: holder, expiresAt: leaf.NotAfter.UTC()}, nil
}

// A controller cannot specify its own holder/binding, model alias, connection,
// signer, subject, or certificate SAN. Those come from authenticated state.
type ProvisionRequest struct {
	ExecutionID uuid.UUID `json:"execution_id"`
	SessionID   uuid.UUID `json:"session_id"`
	Fence       int64     `json:"fence"`
	PodUID      string    `json:"pod_uid"`
	CSR         []byte    `json:"csr,omitempty"`
}

type ProvisionResponse struct {
	Ticket      string `json:"ticket"`
	Certificate []byte `json:"certificate,omitempty"`
	Issuer      []byte `json:"issuer,omitempty"`
}

func (p *Provisioner) Handler() http.Handler {
	return p.handler(false)
}

// The dedicated workspace control listener may issue only for this
// adapter. It must not turn a trusted workspace controller certificate
// into an entry point for unrelated execution adapters.
func (p *Provisioner) workspaceHandler() http.Handler {
	return p.handler(true)
}

func (p *Provisioner) handler(workspaceOnly bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		proof, e := verifiedController(r)
		// Fail closed even if an operator accidentally configures the workload
		// signer as a controller client CA. A controller needs distinct trust.
		if e == nil {
			for _, chain := range r.TLS.VerifiedChains {
				for _, cert := range chain {
					if bytes.Equal(cert.Raw, p.issuer.Raw) {
						e = ErrDenied
					}
				}
			}
		}
		if e != nil {
			proxyError(w, 401, "unauthorized", 0)
			return
		}
		if r.URL.IsAbs() || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
			proxyError(w, 400, "invalid_request", 0)
			return
		}
		renew := r.URL.Path == "/internal/workloads/renew"
		if r.Method != "POST" || (!renew && r.URL.Path != "/internal/workloads/provision") || workspaceOnly && renew {
			proxyError(w, 404, "unsupported_route", 0)
			return
		}
		media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if e != nil || media != "application/json" || r.Header.Get("Content-Encoding") != "" {
			proxyError(w, 400, "invalid_request", 0)
			return
		}
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
		d.DisallowUnknownFields()
		var req ProvisionRequest
		if d.Decode(&req) != nil || d.Decode(new(any)) != io.EOF || (renew && len(req.CSR) != 0) || (!renew && len(req.CSR) == 0) {
			proxyError(w, 400, "invalid_request", 0)
			return
		}
		ref := ExecutionRef{ExecutionID: req.ExecutionID, SessionID: req.SessionID, HolderID: proof.holder, Fence: req.Fence, PodUID: req.PodUID, Binding: proof.binding}
		var pub *ecdsa.PublicKey
		if !renew {
			csr, err := x509.ParseCertificateRequest(req.CSR)
			if err != nil || csr.CheckSignature() != nil || len(csr.Extensions) != 0 || len(csr.Attributes) != 0 || len(csr.Subject.Names) != 0 {
				proxyError(w, 400, "invalid_request", 0)
				return
			}
			var ok bool
			pub, ok = csr.PublicKey.(*ecdsa.PublicKey)
			if !ok || pub.Curve != elliptic.P256() {
				proxyError(w, 400, "invalid_request", 0)
				return
			}
		}
		var res ProvisionResponse
		e = p.broker.trustedTx(r.Context(), func(tx *gorm.DB) error {
			live, e := p.broker.liveForInference(tx, ref)
			if e != nil {
				return e
			}
			if (live.lease.Adapter != model.KubernetesOpenCodeAdapter && !(live.lease.Adapter == model.WorkspaceAdapter && !p.jiraFixture)) || !live.now.Before(proof.expiresAt) || live.now.Before(p.issuer.NotBefore) || !live.now.Before(p.issuer.NotAfter) {
				return ErrDenied
			}
			if workspaceOnly && live.lease.Adapter != model.WorkspaceAdapter {
				return ErrDenied
			}
			if live.lease.Adapter == model.WorkspaceAdapter && renew {
				return ErrDenied
			}
			expiry := live.now.Add(time.Hour)
			for _, limit := range []time.Time{proof.expiresAt, p.issuer.NotAfter, live.lease.Deadline} {
				if limit.Before(expiry) {
					expiry = limit
				}
			}
			if !live.now.Before(expiry) {
				return ErrDenied
			}
			if !renew {
				serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
				if e != nil || serial.Sign() == 0 {
					return ErrUnavailable
				}
				uri, e := url.Parse("spiffe://delegrove/installation/" + strings.TrimPrefix(ref.Binding, "sha256:") + "/pod/" + ref.PodUID + "/execution/" + ref.ExecutionID.String())
				if e != nil {
					return ErrDenied
				}
				tmpl := &x509.Certificate{SerialNumber: serial, NotBefore: live.now.Add(-time.Minute), NotAfter: expiry, URIs: []*url.URL{uri}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true}
				res.Certificate, e = x509.CreateCertificate(rand.Reader, tmpl, p.issuer, pub, p.key)
				if e != nil {
					return ErrUnavailable
				}
				res.Issuer = p.issuer.Raw
				if live.lease.Adapter == model.WorkspaceAdapter {
					d := sha256.Sum256(res.Certificate)
					if e = workspace.New(tx).RecordAgentCredential(r.Context(), workspace.Ref{ExecutionID: ref.ExecutionID, SessionID: ref.SessionID, HolderID: ref.HolderID, Fence: ref.Fence, Binding: ref.Binding}, ref.PodUID, hex.EncodeToString(d[:]), expiry.UTC().Truncate(time.Second)); e != nil {
						return ErrDenied
					}
				}
			}
			res.Ticket, e = p.broker.issueInferenceTicket(tx, ref, live, p.connection, expiry, p.jiraFixture)
			return e
		})
		if e != nil {
			authError(w, e)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(res)
	})
}
