// workspace-control is a private disposable-preview control service, not a
// public dispatcher or a production installation authority.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/artifact"
	"github.com/nlstn/delegrove/backend/internal/broker"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/sandbox/verification"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

var invalid = errors.New("invalid or incomplete private disposable control configuration")
var staticBearer = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

func validStaticBearer(s string) bool { return len(s) <= 16384 && staticBearer.MatchString(s) }

var roleName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
var connectionName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

type account struct{ Namespace, Name string }

func (a account) valid(control, sandbox string) bool {
	return len(validation.IsDNS1123Label(a.Namespace)) == 0 && len(validation.IsDNS1123Subdomain(a.Name)) == 0 && a.Namespace != control && a.Namespace != sandbox && a.Namespace != "default" && a.Namespace != "kube-system" && a.Namespace != "kube-public"
}
func (a account) username() string { return "system:serviceaccount:" + a.Namespace + ":" + a.Name }

type listenerConfig struct{ Address, Origin, CertificateFile, KeyFile, CAFile string }

type ownerManagementConfig struct {
	Listener     listenerConfig
	ClientCAFile string
}
type config struct {
	ExpectedBinding                                                              string
	Sandbox                                                                      kube.Policy
	RuntimeImages                                                                kube.WorkspaceRuntimeImages
	StorageTemplate                                                              kube.WorkspacePlan
	ControlNamespace                                                             string
	ControlNamespaceUID                                                          types.UID
	ManagementAccount, InspectionAccount, ProbeAccount                           account
	RunnerAPIOrigin, RunnerAPICAFile, ManagementTokenFile, InspectionTokenFile   string
	ProbeKubeconfig, ProbeContext, HostObservations                              string
	AllowCanaries, DenyCanaries                                                  []string
	APIAudience                                                                  string
	APIQPS                                                                       float32
	APIBurst, ManagementConcurrency                                              int
	ManagementAcquisitionSteps                                                   int
	DatabaseRole                                                                 string
	ControllerCAFile, WorkloadCAFile, WorkloadKeyFile, PhaseCAFile, PhaseKeyFile string
	Controller, Transfer, Inference                                              listenerConfig
	BrokerPolicyFile, VaultOrigin, VaultMount, VaultTokenFile, TrustedCAFile     string
	InferenceConnection                                                          string
	ResultKeyringFile, TransferParent                                            string
	WorkspaceTextCatalogDir                                                      string
	InteractiveCAFile, InteractiveKeyFile, InteractiveRuntimeKeyringFile         string
	OwnerManagement                                                              *ownerManagementConfig
	// RestoredInteractive requires an explicit disposable installation with
	// matching admission objects and dedicated owner management. Default off.
	RestoredInteractive bool `json:",omitempty"`
}

func boundedFile(path string, limit int64, secret bool) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, invalid
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, invalid
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > limit || secret && st.Mode().Perm()&0077 != 0 {
		return nil, invalid
	}
	raw, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || len(raw) == 0 || int64(len(raw)) > limit {
		return nil, invalid
	}
	return raw, nil
}
func readConfig(path string) (config, error) {
	raw, e := boundedFile(path, 64<<10, true)
	if e != nil {
		return config{}, e
	}
	defer clear(raw)
	c, e := env.DecodeStrict[config](bytes.NewReader(raw))
	if e != nil {
		return config{}, invalid
	}
	if e = c.validate(); e != nil {
		return config{}, e
	}
	return c, nil
}
func privateAddress(raw string) bool {
	host, port, e := net.SplitHostPort(raw)
	if e != nil {
		return false
	}
	ip := net.ParseIP(host)
	n, e := strconv.Atoi(port)
	return e == nil && n > 0 && n <= 65535 && ip != nil && (ip.IsPrivate() || ip.IsLoopback())
}
func privateOrigin(raw string, loopback bool) (*url.URL, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || !privateAddress(u.Host) {
		return nil, invalid
	}
	ip := net.ParseIP(u.Hostname())
	if !loopback && !ip.IsPrivate() {
		return nil, invalid
	}
	return u, nil
}
func exactUID(raw string) bool {
	id, e := uuid.Parse(raw)
	return e == nil && id != uuid.Nil && id.String() == raw
}
func (c config) validate() error {
	if !model.ValidExecutionBinding(c.ExpectedBinding) || c.Sandbox.Validate() != nil || c.RuntimeImages.Validate(c.Sandbox.ProbeImage) != nil || c.StorageTemplate.Namespace != c.Sandbox.Namespace || c.StorageTemplate.ExecutionID != uuid.Nil || c.StorageTemplate.LaunchFence != 0 || c.StorageTemplate.SizeMiB != 0 || !exactUID(string(c.StorageTemplate.NamespaceUID)) || !exactUID(string(c.ControlNamespaceUID)) || c.StorageTemplate.NamespaceUID == c.ControlNamespaceUID || c.ControlNamespace == c.Sandbox.Namespace || !strings.HasPrefix(c.ControlNamespace, "delegrove-workspace-control-") || len(validation.IsDNS1123Label(c.ControlNamespace)) != 0 {
		return invalid
	}
	template := c.StorageTemplate
	template.ExecutionID, template.LaunchFence, template.SizeMiB = uuid.New(), 1, 1
	if _, e := template.Digest(); e != nil {
		return invalid
	}
	if !c.ManagementAccount.valid(c.ControlNamespace, c.Sandbox.Namespace) || !c.InspectionAccount.valid(c.ControlNamespace, c.Sandbox.Namespace) || !c.ProbeAccount.valid(c.ControlNamespace, c.Sandbox.Namespace) || c.ManagementAccount == c.InspectionAccount || c.ManagementAccount == c.ProbeAccount || c.ProbeAccount == c.InspectionAccount {
		return invalid
	}
	if c.ProbeContext == "" || len(c.AllowCanaries) < len(c.Sandbox.Routes) || len(c.DenyCanaries) == 0 || len(c.APIAudience) == 0 || len(c.APIAudience) > 512 || strings.TrimSpace(c.APIAudience) != c.APIAudience || !roleName.MatchString(c.DatabaseRole) || !connectionName.MatchString(c.InferenceConnection) {
		return invalid
	}
	if _, e := kube.NewWorkspaceAPIBudget(c.APIQPS, c.APIBurst); e != nil || c.ManagementConcurrency < 1 || c.ManagementConcurrency > 4 || c.ManagementAcquisitionSteps < 0 || c.ManagementAcquisitionSteps > 2 {
		return invalid
	}
	if !privateAddress(c.Controller.Address) || !privateAddress(c.Transfer.Address) || !privateAddress(c.Inference.Address) || c.Controller.Address == c.Transfer.Address || c.Controller.Address == c.Inference.Address || c.Transfer.Address == c.Inference.Address {
		return invalid
	}
	controller, e := privateOrigin(c.Controller.Origin, true)
	if e != nil {
		return invalid
	}
	transfer, e := privateOrigin(c.Transfer.Origin, false)
	if e != nil {
		return invalid
	}
	inference, e := privateOrigin(c.Inference.Origin, false)
	if e != nil {
		return invalid
	}
	if controller.Host == transfer.Host || controller.Host == inference.Host || transfer.Host == inference.Host {
		return invalid
	}
	transferRoute, inferenceRoute := false, false
	for _, r := range c.Sandbox.Routes {
		if r.Name == "artifact" && transfer.Port() == strconv.Itoa(int(r.Port)) {
			transferRoute = true
		}
		if r.Name == "broker" && inference.Port() == strconv.Itoa(int(r.Port)) {
			inferenceRoute = true
		}
	}
	if !transferRoute || !inferenceRoute {
		return invalid
	}

	required := []string{c.RunnerAPICAFile, c.ManagementTokenFile, c.InspectionTokenFile, c.ProbeKubeconfig, c.HostObservations, c.ControllerCAFile, c.WorkloadCAFile, c.PhaseCAFile, c.PhaseKeyFile, c.Controller.CertificateFile, c.Controller.KeyFile, c.Controller.CAFile, c.Transfer.CertificateFile, c.Transfer.KeyFile, c.Transfer.CAFile, c.Inference.CertificateFile, c.Inference.KeyFile, c.Inference.CAFile, c.BrokerPolicyFile, c.VaultTokenFile, c.ResultKeyringFile, c.TransferParent}
	if c.RuntimeImages.RunMode == env.WorkspaceInteractiveV1 {
		if c.RuntimeImages.InteractiveInstallation != c.ExpectedBinding || c.WorkloadKeyFile != "" || c.WorkspaceTextCatalogDir != "" {
			return invalid
		}
		required = append(required, c.InteractiveCAFile, c.InteractiveKeyFile, c.InteractiveRuntimeKeyringFile)
	} else {
		if c.InteractiveCAFile != "" || c.InteractiveKeyFile != "" || c.InteractiveRuntimeKeyringFile != "" {
			return invalid
		}
		required = append(required, c.WorkloadKeyFile)
	}

	if c.RestoredInteractive && (c.RuntimeImages.RunMode != env.WorkspaceInteractiveV1 || c.OwnerManagement == nil) {
		return invalid
	}
	if m := c.OwnerManagement; m != nil {
		if c.RuntimeImages.RunMode != env.WorkspaceInteractiveV1 || !privateAddress(m.Listener.Address) {
			return invalid
		}
		origin, e := privateOrigin(m.Listener.Origin, true)
		if e != nil {
			return invalid
		}
		_, port, _ := net.SplitHostPort(m.Listener.Address)
		for _, l := range []listenerConfig{c.Controller, c.Transfer, c.Inference} {
			_, p, _ := net.SplitHostPort(l.Address)
			if p == port {
				return invalid
			}
			u, e := privateOrigin(l.Origin, true)
			if e != nil || u.Port() == origin.Port() {
				return invalid
			}
		}
		for _, r := range c.Sandbox.Routes {
			p := strconv.Itoa(int(r.Port))
			if p == port || p == origin.Port() {
				return invalid
			}
		}
		required = append(required, m.ClientCAFile, m.Listener.CertificateFile, m.Listener.KeyFile, m.Listener.CAFile)
	}

	seen := map[string]bool{}
	for _, p := range required {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || seen[p] {
			return invalid
		}
		seen[p] = true
	}
	if c.TrustedCAFile != "" && (!filepath.IsAbs(c.TrustedCAFile) || filepath.Clean(c.TrustedCAFile) != c.TrustedCAFile || seen[c.TrustedCAFile]) {
		return invalid
	}
	if c.WorkspaceTextCatalogDir != "" && (!filepath.IsAbs(c.WorkspaceTextCatalogDir) || filepath.Clean(c.WorkspaceTextCatalogDir) != c.WorkspaceTextCatalogDir || seen[c.WorkspaceTextCatalogDir]) {
		return invalid
	}
	// The broker itself will perform strict HTTPS origin and policy checks.
	u, e := url.Parse(c.VaultOrigin)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery || !connectionName.MatchString(c.VaultMount) {
		return invalid
	}
	return nil
}
func readIssuer(path string) (*x509.Certificate, error) {
	raw, e := boundedFile(path, 64<<10, false)
	if e != nil {
		return nil, e
	}
	p, rest := pem.Decode(raw)
	if p == nil || p.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, invalid
	}
	c, e := x509.ParseCertificate(p.Bytes)
	now := time.Now()
	if e != nil || !c.IsCA || c.KeyUsage&x509.KeyUsageCertSign == 0 || now.Before(c.NotBefore) || !now.Add(time.Hour).Before(c.NotAfter) {
		return nil, invalid
	}
	return c, nil
}
func readSigner(issuer *x509.Certificate, path string) (*ecdsa.PrivateKey, error) {
	raw, e := boundedFile(path, 64<<10, true)
	if e != nil {
		return nil, e
	}
	defer clear(raw)
	block, rest := pem.Decode(raw)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, invalid
	}
	var key any
	switch block.Type {
	case "PRIVATE KEY":
		key, e = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		key, e = x509.ParseECPrivateKey(block.Bytes)
	default:
		return nil, invalid
	}
	k, ok := key.(*ecdsa.PrivateKey)
	if e != nil || !ok || k.Curve != elliptic.P256() || !k.PublicKey.Equal(issuer.PublicKey) {
		return nil, invalid
	}
	return k, nil
}
func parseCAs(raw []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := bytes.TrimSpace(raw)
	for len(rest) > 0 {
		block, next := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(certs) >= 16 {
			return nil, invalid
		}
		cert, e := x509.ParseCertificate(block.Bytes)
		if e != nil || !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, invalid
		}
		certs = append(certs, cert)
		rest = bytes.TrimSpace(next)
	}
	if len(certs) == 0 {
		return nil, invalid
	}
	return certs, nil
}
func readServer(c listenerConfig) (tls.Certificate, *x509.Certificate, []*x509.Certificate, error) {
	cert, e := boundedFile(c.CertificateFile, 64<<10, false)
	if e != nil {
		return tls.Certificate{}, nil, nil, e
	}
	key, e := boundedFile(c.KeyFile, 64<<10, true)
	if e != nil {
		return tls.Certificate{}, nil, nil, e
	}
	defer clear(key)
	identity, e := tls.X509KeyPair(cert, key)
	if e != nil || len(identity.Certificate) == 0 {
		return tls.Certificate{}, nil, nil, invalid
	}
	leaf, e := x509.ParseCertificate(identity.Certificate[0])
	if e != nil {
		return tls.Certificate{}, nil, nil, invalid
	}
	origin, e := privateOrigin(c.Origin, true)
	if e != nil {
		return tls.Certificate{}, nil, nil, invalid
	}
	now := time.Now()
	if leaf.IsCA || now.Before(leaf.NotBefore) || !now.Add(time.Hour).Before(leaf.NotAfter) || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return tls.Certificate{}, nil, nil, invalid
	}
	rawCA, e := boundedFile(c.CAFile, 64<<10, false)
	if e != nil {
		return tls.Certificate{}, nil, nil, e
	}
	ca, e := parseCAs(rawCA)
	if e != nil {
		return tls.Certificate{}, nil, nil, e
	}
	roots := x509.NewCertPool()
	for _, r := range ca {
		roots.AddCert(r)
	}
	intermediates := x509.NewCertPool()
	for _, der := range identity.Certificate[1:] {
		i, e := x509.ParseCertificate(der)
		if e != nil {
			return tls.Certificate{}, nil, nil, invalid
		}
		intermediates.AddCert(i)
	}
	if _, e = leaf.Verify(x509.VerifyOptions{DNSName: origin.Hostname(), Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); e != nil {
		return tls.Certificate{}, nil, nil, invalid
	}
	return identity, leaf, ca, nil
}

func readToken(path string) (string, error) {
	raw, e := boundedFile(path, 16<<10+2, true)
	if e != nil {
		return "", e
	}
	defer clear(raw)
	token := strings.TrimSpace(string(raw))
	if !validStaticBearer(token) {
		return "", invalid
	}
	return token, nil
}

type startup struct {
	controllerCA, workloadCA, phaseCA        *x509.Certificate
	workloadKey, phaseKey                    *ecdsa.PrivateKey
	controllerTLS, transferTLS, inferenceTLS tls.Certificate
	roots                                    *x509.CertPool
	policy                                   broker.Policy
	keyring                                  artifact.ResultKeyring
	runnerCA                                 []byte
	management, inspection, probe            *rest.Config
	verifier                                 verification.Options
	interactiveCA                            *x509.Certificate
	interactiveKey                           *ecdsa.PrivateKey
	runtimeKeys                              *runtimegrant.RuntimeCapabilityKeyring
	ownerManagementCA                        *x509.Certificate
	ownerManagementTLS                       tls.Certificate
}

func (s *startup) clearKeys() {
	for _, k := range s.keyring.Keys {
		clear(k)
	}
	s.keyring.Keys = nil
}
func (c config) load() (out startup, err error) {
	ok := false
	defer func() {
		if !ok {
			out.clearKeys()
		}
	}()
	if e := c.validate(); e != nil {
		return out, e
	}
	if c.WorkspaceTextCatalogDir != "" {
		catalog, e := env.OpenWorkspaceTextCatalog(c.WorkspaceTextCatalogDir)
		if e != nil {
			return out, invalid
		}
		if e = catalog.Close(); e != nil {
			return out, invalid
		}
	}
	ca, e := boundedFile(c.RunnerAPICAFile, 64<<10, false)
	if e != nil || kube.ValidateWorkspaceCapabilityEndpoint(c.RunnerAPIOrigin, ca) != nil {
		return out, invalid
	}
	out.runnerCA = ca
	mt, e := readToken(c.ManagementTokenFile)
	if e != nil {
		return out, e
	}
	it, e := readToken(c.InspectionTokenFile)
	if e != nil || it == mt {
		return out, invalid
	}
	rawBytes, e := boundedFile(c.ProbeKubeconfig, 128<<10, true)
	if e != nil {
		return out, e
	}
	raw, e := clientcmd.Load(rawBytes)
	clear(rawBytes)
	if e != nil || raw.CurrentContext != c.ProbeContext || len(raw.Contexts) != 1 || len(raw.Clusters) != 1 || len(raw.AuthInfos) != 1 {
		return out, invalid
	}
	probe, e := clientcmd.NewNonInteractiveClientConfig(*raw, c.ProbeContext, &clientcmd.ConfigOverrides{}, nil).ClientConfig()
	if e != nil || probe.Host != c.RunnerAPIOrigin || !bytes.Equal(probe.CAData, ca) || probe.Insecure || probe.ServerName != "" || probe.ExecProvider != nil || probe.AuthProvider != nil || probe.Proxy != nil || probe.BearerTokenFile != "" || probe.Username != "" || probe.Password != "" || probe.CAFile != "" || probe.CertFile != "" || probe.KeyFile != "" || probe.Impersonate.UserName != "" || probe.Impersonate.UID != "" || len(probe.Impersonate.Groups) != 0 || len(probe.Impersonate.Extra) != 0 || !validStaticBearer(probe.BearerToken) || probe.BearerToken == mt || probe.BearerToken == it || len(probe.CertData) != 0 || len(probe.KeyData) != 0 {
		return out, invalid
	}
	budget, e := kube.NewWorkspaceAPIBudget(c.APIQPS, c.APIBurst)
	if e != nil {
		return out, invalid
	}
	makeREST := func(token string) (*rest.Config, error) {
		return budget.Apply(&rest.Config{Host: c.RunnerAPIOrigin, TLSClientConfig: rest.TLSClientConfig{CAData: ca}, ContentConfig: rest.ContentConfig{ContentType: "application/json", AcceptContentTypes: "application/json"}, BearerToken: token, Timeout: 10 * time.Second})
	}
	out.management, e = makeREST(mt)
	if e != nil {
		return out, invalid
	}
	out.inspection, e = makeREST(it)
	if e != nil {
		return out, invalid
	}
	out.probe, e = makeREST(probe.BearerToken)
	if e != nil {
		return out, invalid
	}
	out.verifier = verification.Options{Policy: c.Sandbox, Kubeconfig: c.ProbeKubeconfig, Context: c.ProbeContext, ConfirmDisposable: true, Allow: c.AllowCanaries, Deny: c.DenyCanaries, HostObservations: c.HostObservations, ExpectedBinding: c.ExpectedBinding}
	out.controllerCA, e = readIssuer(c.ControllerCAFile)
	if e != nil {
		return out, e
	}
	out.workloadCA, e = readIssuer(c.WorkloadCAFile)
	if e != nil {
		return out, e
	}
	out.phaseCA, e = readIssuer(c.PhaseCAFile)
	if e != nil {
		return out, e
	}
	if c.RuntimeImages.RunMode == env.WorkspaceInteractiveV1 {
		out.interactiveCA, e = readIssuer(c.InteractiveCAFile)
		if e != nil {
			return out, e
		}
		digest := sha256.Sum256(out.interactiveCA.Raw)
		if hex.EncodeToString(digest[:]) != c.RuntimeImages.InteractiveIssuerDigest {
			return out, invalid
		}
		out.interactiveKey, e = readSigner(out.interactiveCA, c.InteractiveKeyFile)
		if e != nil {
			return out, e
		}
	} else {
		out.workloadKey, e = readSigner(out.workloadCA, c.WorkloadKeyFile)
		if e != nil {
			return out, e
		}
	}
	out.phaseKey, e = readSigner(out.phaseCA, c.PhaseKeyFile)
	if e != nil {
		return out, e
	}
	var controllerLeaf, transferLeaf, inferenceLeaf, ownerManagementLeaf *x509.Certificate
	var controllerRoots, transferRoots, inferenceRoots, ownerManagementRoots []*x509.Certificate
	out.controllerTLS, controllerLeaf, controllerRoots, e = readServer(c.Controller)
	if e != nil {
		return out, e
	}
	out.transferTLS, transferLeaf, transferRoots, e = readServer(c.Transfer)
	if e != nil {
		return out, e
	}
	out.inferenceTLS, inferenceLeaf, inferenceRoots, e = readServer(c.Inference)
	if e != nil {
		return out, e
	}
	clientCAs := []*x509.Certificate{out.controllerCA, out.workloadCA, out.phaseCA}
	if out.interactiveCA != nil {
		clientCAs = append(clientCAs, out.interactiveCA)
	}
	serverLeaves := []*x509.Certificate{controllerLeaf, transferLeaf, inferenceLeaf}
	if c.OwnerManagement != nil {
		out.ownerManagementCA, e = readIssuer(c.OwnerManagement.ClientCAFile)
		if e != nil {
			return out, e
		}
		out.ownerManagementTLS, ownerManagementLeaf, ownerManagementRoots, e = readServer(c.OwnerManagement.Listener)
		if e != nil {
			return out, e
		}
		clientCAs = append(clientCAs, out.ownerManagementCA)
		serverLeaves = append(serverLeaves, ownerManagementLeaf)
	}

	// Comparing public keys also rejects differently issued certs with one reused
	// key. Separate client CAs and all server keys are mandatory.
	for _, leaf := range serverLeaves {
		for _, issuer := range clientCAs {
			if leaf.CheckSignatureFrom(issuer) == nil {
				return out, invalid
			}
		}
	}
	runnerRoots, e := parseCAs(ca)
	if e != nil {
		return out, e
	}
	for _, root := range append(append(append(append(controllerRoots, transferRoots...), inferenceRoots...), ownerManagementRoots...), runnerRoots...) {
		for _, issuer := range clientCAs {
			a, _ := x509.MarshalPKIXPublicKey(root.PublicKey)
			b, _ := x509.MarshalPKIXPublicKey(issuer.PublicKey)
			if bytes.Equal(a, b) {
				return out, invalid
			}
		}
	}

	pub := map[string]bool{}
	for _, leaf := range append(append([]*x509.Certificate(nil), clientCAs...), serverLeaves...) {
		der, e := x509.MarshalPKIXPublicKey(leaf.PublicKey)
		if e != nil || pub[string(der)] {
			return out, invalid
		}
		pub[string(der)] = true
	}
	if c.TrustedCAFile != "" {
		extra, e := boundedFile(c.TrustedCAFile, 1<<20, false)
		if e != nil {
			return out, e
		}
		out.roots, e = x509.SystemCertPool()
		if e != nil || out.roots == nil {
			out.roots = x509.NewCertPool()
		}
		additional, e := parseCAs(extra)
		if e != nil {
			return out, invalid
		}
		for _, cert := range additional {
			key, e := x509.MarshalPKIXPublicKey(cert.PublicKey)
			if e != nil || pub[string(key)] {
				return out, invalid
			}
			out.roots.AddCert(cert)
		}
	}
	rawPolicy, e := boundedFile(c.BrokerPolicyFile, 64<<10, false)
	if e != nil {
		return out, e
	}
	out.policy, e = env.DecodeStrict[broker.Policy](bytes.NewReader(rawPolicy))
	if e != nil {
		return out, invalid
	}
	// Check the mounted token's protection now; the KV2 client re-reads on use.
	vaultToken, e := boundedFile(c.VaultTokenFile, 4096, true)
	if e != nil {
		return out, e
	}
	vaultValue := strings.TrimSpace(string(vaultToken))
	clear(vaultToken)
	if !validStaticBearer(vaultValue) || vaultValue == mt || vaultValue == it || vaultValue == probe.BearerToken {
		return out, invalid
	}
	rawKeys, e := boundedFile(c.ResultKeyringFile, 16<<10, true)
	if e != nil {
		return out, e
	}
	out.keyring, e = env.DecodeStrict[artifact.ResultKeyring](bytes.NewReader(rawKeys))
	clear(rawKeys)
	if e != nil {
		return out, invalid
	}
	if c.RuntimeImages.RunMode == env.WorkspaceInteractiveV1 {
		rawRuntime, e := boundedFile(c.InteractiveRuntimeKeyringFile, 16<<10, true)
		if e != nil {
			return out, e
		}
		roots, e := env.DecodeStrict[artifact.ResultKeyring](bytes.NewReader(rawRuntime))
		clear(rawRuntime)
		defer func() {
			for _, v := range roots.Keys {
				clear(v)
			}
		}()
		if e != nil {
			return out, invalid
		}
		out.runtimeKeys, e = runtimegrant.NewRuntimeCapabilityKeyring(roots.Active, roots.Keys)
		if e != nil || out.runtimeKeys.CheckDistinctRoots(out.keyring.Keys) != nil {
			return out, invalid
		}
	}
	st, e := os.Lstat(c.TransferParent)
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
		return out, invalid
	}
	ok = true
	return out, nil
}
