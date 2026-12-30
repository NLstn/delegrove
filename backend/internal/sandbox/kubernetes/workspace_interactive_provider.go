package kubernetes

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/google/uuid"
	node "k8s.io/api/node/v1"
)

// NewWorkspaceInteractiveProvider constructs only the reserved private
// plan. It is not called by the existing one-shot coordinator or any
// public scheduler. Guarded create/observe/reclaim mechanics remain shared.
func NewWorkspaceInteractiveProvider(pods PodAPI, secrets PhaseSecretAPI, storage WorkspaceAPI, policy WorkspaceInteractivePolicy, a Attempt, allocation WorkspacePlan, bound BoundWorkspace, rc *node.RuntimeClass) (*WorkspacePhaseProvider, error) {
	if pods == nil || secrets == nil {
		return nil, ErrUncertain
	}
	p, e := BuildWorkspaceInteractivePod(policy, a, allocation, bound)
	if e != nil {
		return nil, e
	}
	_, d, e := WorkspaceInteractivePlanIdentity(policy, a, allocation, bound, rc)
	if e != nil {
		return nil, e
	}
	return &WorkspacePhaseProvider{pods: pods, secrets: secrets, storage: storage, expected: p, rc: rc.DeepCopy(), allocation: allocation, bound: bound, phase: "agent", digest: d, interactivePolicy: &policy}, nil
}

type WorkspaceInteractiveCredentials struct {
	BrokerCA, Certificate, PrivateKey       []byte
	Bearer, LocalCapability, NativePassword string
	Input                                   []byte
}

func (WorkspaceInteractiveCredentials) String() string   { return "[private interactive credentials]" }
func (WorkspaceInteractiveCredentials) GoString() string { return "[private interactive credentials]" }

func interactiveCredentialData(c WorkspaceInteractiveCredentials, fingerprint string, p WorkspaceInteractivePolicy, execution uuid.UUID, h Handle) (map[string][]byte, error) {
	podID, e := uuid.Parse(string(h.UID))
	if p.Validate() != nil || e != nil || podID == uuid.Nil || podID.String() != string(h.UID) || execution == uuid.Nil ||
		!capability(c.Bearer) || !capability(c.LocalCapability) || !capability(c.NativePassword) ||
		c.Bearer == c.LocalCapability || c.Bearer == c.NativePassword || c.NativePassword == c.LocalCapability ||
		len(c.Input) == 0 || len(c.Input) > 1<<20 || !exactSHA256(fingerprint) ||
		len(c.BrokerCA) == 0 || len(c.BrokerCA) > 64<<10 || len(c.Certificate) == 0 || len(c.Certificate) > 16<<10 || len(c.PrivateKey) == 0 || len(c.PrivateKey) > 16<<10 {
		return nil, ErrUncertain
	}
	d := sha256.Sum256(c.Input)
	if hex.EncodeToString(d[:]) != p.InputDigest {
		return nil, ErrUncertain
	}
	serverRoots := x509.NewCertPool()
	if !serverRoots.AppendCertsFromPEM(c.BrokerCA) {
		return nil, ErrUncertain
	}
	pair, e := tls.X509KeyPair(c.Certificate, c.PrivateKey)
	if e != nil || len(pair.Certificate) != 2 {
		return nil, ErrUncertain
	}
	leaf, e := x509.ParseCertificate(pair.Certificate[0])
	if e != nil || leaf.IsCA || leaf.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(leaf.UnknownExtKeyUsage) != 0 ||
		len(leaf.URIs) != 1 || len(leaf.DNSNames) != 0 || len(leaf.IPAddresses) != 0 || len(leaf.EmailAddresses) != 0 {
		return nil, ErrUncertain
	}
	issuer, e := x509.ParseCertificate(pair.Certificate[1])
	if e != nil || !issuer.IsCA || !issuer.BasicConstraintsValid || issuer.KeyUsage&x509.KeyUsageCertSign == 0 || leaf.CheckSignatureFrom(issuer) != nil {
		return nil, ErrUncertain
	}
	d = sha256.Sum256(issuer.Raw)
	if hex.EncodeToString(d[:]) != p.InteractiveIssuerDigest {
		return nil, ErrUncertain
	}
	expected := "spiffe://delegrove/installation/" + strings.TrimPrefix(p.Installation, "sha256:") + "/pod/" + podID.String() + "/execution/" + execution.String() + "/interactive/v1"
	if leaf.URIs[0].String() != expected {
		return nil, ErrUncertain
	}
	d = sha256.Sum256(leaf.Raw)
	if hex.EncodeToString(d[:]) != fingerprint {
		return nil, ErrUncertain
	}
	// The receipt remains verifiable for cleanup after expiry. Only the
	// currently authorized create guard may issue the Secret; time validity
	// is checked by the signer/journal at that point, not at cleanup.
	return map[string][]byte{"broker-ca.pem": c.BrokerCA, "workload-cert.pem": c.Certificate, "workload-key.pem": c.PrivateKey,
		"interactive-bearer": []byte(c.Bearer), "local-capability": []byte(c.LocalCapability), "native-password": []byte(c.NativePassword), "input.json": c.Input}, nil
}
func (p *WorkspacePhaseProvider) InstallInteractiveCredential(ctx context.Context, h Handle, c WorkspaceInteractiveCredentials, fingerprint string, g PhaseGuard) (WorkspacePhaseSecretReceipt, error) {
	if p == nil || p.phase != "agent" || p.interactivePolicy == nil || p.restoredInteractivePolicy != nil || p.agentPolicy != nil {
		return WorkspacePhaseSecretReceipt{}, ErrUncertain
	}
	data, e := interactiveCredentialData(c, fingerprint, *p.interactivePolicy, p.allocation.ExecutionID, h)
	if e != nil {
		return WorkspacePhaseSecretReceipt{}, e
	}
	return p.installPhaseData(ctx, h, data, fingerprint, g)
}

// interactiveCredentialDigest authenticates the complete immutable Secret
// receipt, not a password. The independent random 256-bit local capability
// provides the MAC key; domain separation confines its use to this receipt.
// This avoids exposing an unkeyed digest of the native password or input.
func interactiveCredentialDigest(data map[string][]byte) (string, error) {
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(data["local-capability"]))
	if err != nil || len(key) != 32 || len(data) != 7 {
		return "", ErrUncertain
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return "", ErrUncertain
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("delegrove/interactive-credential-receipt/v1\x00"))
	mac.Write(raw)
	return hex.EncodeToString(mac.Sum(nil)), nil
}
