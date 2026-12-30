package kubernetes

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"

	node "k8s.io/api/node/v1"
)

// NewWorkspaceAgentProvider reuses the guarded one-shot Pod operations,
// with the exact native bridge and separate projected agent/bridge Secret
// keys. It is not yet attached to a production workspace worker.
func NewWorkspaceAgentProvider(pods PodAPI, secrets PhaseSecretAPI, storage WorkspaceAPI, policy WorkspaceAgentPolicy, a Attempt, allocation WorkspacePlan, bound BoundWorkspace, rc *node.RuntimeClass) (*WorkspacePhaseProvider, error) {
	if pods == nil || secrets == nil {
		return nil, ErrUncertain
	}
	p, e := BuildWorkspaceAgentPod(policy, a, allocation, bound)
	if e != nil {
		return nil, e
	}
	_, d, e := WorkspaceAgentPlanIdentity(policy, a, allocation, bound, rc)
	if e != nil {
		return nil, e
	}
	return &WorkspacePhaseProvider{pods: pods, secrets: secrets, storage: storage, expected: p, rc: rc.DeepCopy(), allocation: allocation, bound: bound, phase: "agent", digest: d, agentPolicy: &policy}, nil
}

type WorkspaceAgentCredentials struct {
	BrokerCA, Certificate, PrivateKey []byte
	Ticket, LocalCapability           string
	Input                             []byte
}

func agentCredentialData(c WorkspaceAgentCredentials, fingerprint, inputDigest string) (map[string][]byte, error) {
	if !capability(c.Ticket) || !capability(c.LocalCapability) || c.Ticket == c.LocalCapability || len(c.Input) == 0 || len(c.Input) > 1<<20 || !exactSHA256(inputDigest) || !exactSHA256(fingerprint) ||
		len(c.BrokerCA) == 0 || len(c.BrokerCA) > 64<<10 || len(c.Certificate) == 0 || len(c.Certificate) > 16<<10 || len(c.PrivateKey) == 0 || len(c.PrivateKey) > 16<<10 {
		return nil, ErrUncertain
	}
	d := sha256.Sum256(c.Input)
	if hex.EncodeToString(d[:]) != inputDigest {
		return nil, ErrUncertain
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(c.BrokerCA) {
		return nil, ErrUncertain
	}
	pair, e := tls.X509KeyPair(c.Certificate, c.PrivateKey)
	if e != nil || len(pair.Certificate) < 1 || len(pair.Certificate) > 2 {
		return nil, ErrUncertain
	}
	leaf, e := x509.ParseCertificate(pair.Certificate[0])
	if e != nil || leaf.IsCA || leaf.KeyUsage != x509.KeyUsageDigitalSignature || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(leaf.URIs) != 1 {
		return nil, ErrUncertain
	}
	d = sha256.Sum256(leaf.Raw)
	if hex.EncodeToString(d[:]) != fingerprint {
		return nil, ErrUncertain
	}
	return map[string][]byte{"broker-ca.pem": c.BrokerCA, "workload-cert.pem": c.Certificate, "workload-key.pem": c.PrivateKey, "broker-ticket": []byte(c.Ticket), "local-capability": []byte(c.LocalCapability), "input.json": c.Input}, nil
}
func (p *WorkspacePhaseProvider) InstallAgentCredential(ctx context.Context, h Handle, c WorkspaceAgentCredentials, fingerprint string, g PhaseGuard) (WorkspacePhaseSecretReceipt, error) {
	if p == nil || p.phase != "agent" || p.agentPolicy == nil || p.interactivePolicy != nil || p.restoredInteractivePolicy != nil {
		return WorkspacePhaseSecretReceipt{}, ErrUncertain
	}
	data, e := agentCredentialData(c, fingerprint, p.agentPolicy.InputDigest)
	if e != nil {
		return WorkspacePhaseSecretReceipt{}, e
	}
	return p.installPhaseData(ctx, h, data, fingerprint, g)
}
