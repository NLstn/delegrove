package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/broker"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/leaseworker"
	"github.com/nlstn/delegrove/backend/internal/model"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/sandbox/verification"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

var errConfig = errors.New("invalid or incomplete disposable workspace configuration")

// JSON includes pins and paths only. Never put a private key, bearer token
// or database password in this document. No implicit defaults or kubeconfig.
type config struct {
	ExpectedBinding                                                                 string
	ExpectedHolderID                                                                string `json:",omitempty"`
	Sandbox                                                                         kube.Policy
	ProbeKubeconfig, ProbeContext, HostObservations                                 string
	AllowCanaries, DenyCanaries                                                     []string
	StorageTemplate                                                                 kube.WorkspacePlan
	RunnerAPIOrigin, RunnerAPICAPath, StorageTokenPath                              string
	TransferImage, TransferOrigin, TransferCAPath                                   string
	BridgeImage, InferenceOrigin, InferenceCAPath                                   string
	ControllerOrigin, ControllerServerCAPath, ControllerCertPath, ControllerKeyPath string
	ControllerIssuerPath, WorkloadIssuerPath, PhaseIssuerPath                       string
	ControlNamespace                                                                string
	ControlNamespaceUID                                                             types.UID
	LeaseSeconds, RuntimeSeconds                                                    int
	APIQPS                                                                          float32
	APIBurst                                                                        int
	RunMode, InteractiveIssuerPath, InteractiveIssuerDigest                         string
	RestoredInteractive                                                             bool `json:",omitempty"`
}

func readBounded(path string, limit int64, secret bool) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, errConfig
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, errConfig
	}
	defer f.Close()
	fi, e := f.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Size() <= 0 || fi.Size() > limit || (secret && fi.Mode().Perm()&0077 != 0) {
		return nil, errConfig
	}
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || len(b) == 0 || int64(len(b)) > limit {
		return nil, errConfig
	}
	return b, nil
}
func readConfig(path string) (config, error) {
	b, e := readBounded(path, 64<<10, false)
	if e != nil {
		return config{}, e
	}
	c, e := env.DecodeStrict[config](bytes.NewReader(b))
	if e != nil {
		return config{}, errors.New("workspace configuration must be a strict JSON object")
	}
	if e = c.validate(); e != nil {
		return config{}, e
	}
	return c, nil
}
func (c config) transferPolicy() kube.WorkspaceTransferPolicy {
	return kube.WorkspaceTransferPolicy{Sandbox: c.Sandbox, HelperImage: c.TransferImage, BrokerOrigin: c.TransferOrigin}
}
func (c config) validate() error {
	if c.ExpectedHolderID != "" {
		id, e := uuid.Parse(c.ExpectedHolderID)
		if e != nil || id == uuid.Nil || id.String() != c.ExpectedHolderID {
			return errConfig
		}
	}
	if !model.ValidExecutionBinding(c.ExpectedBinding) || c.ProbeContext == "" {
		return errors.New("ExpectedBinding and explicit ProbeContext required")
	}
	if c.StorageTemplate.Namespace != c.Sandbox.Namespace || c.StorageTemplate.ExecutionID != uuid.Nil ||
		c.StorageTemplate.LaunchFence != 0 || c.StorageTemplate.SizeMiB != 0 ||
		c.StorageTemplate.NamespaceUID == "" || c.StorageTemplate.NamespaceUID == c.ControlNamespaceUID {
		return errors.New("StorageTemplate must pin the sandbox namespace without an attempt")
	}
	id, e := uuid.Parse(string(c.ControlNamespaceUID))
	if e != nil || id == uuid.Nil || id.String() != string(c.ControlNamespaceUID) ||
		!strings.HasPrefix(c.ControlNamespace, "delegrove-workspace-control-") || len(validation.IsDNS1123Label(c.ControlNamespace)) != 0 {
		return errors.New("distinct pinned ControlNamespace and ControlNamespaceUID required")
	}
	if c.LeaseSeconds < 60 || c.LeaseSeconds > 600 || c.RuntimeSeconds < 1 || c.RuntimeSeconds > 86400 {
		return errors.New("LeaseSeconds must be 60–600 and RuntimeSeconds 1–86400")
	}
	if len(c.AllowCanaries) < len(c.Sandbox.Routes) || len(c.DenyCanaries) == 0 {
		return errors.New("positive canary per route and negative canaries required")
	}
	if c.transferPolicy().Validate() != nil || kube.ValidateWorkspaceAgentInstallation(c.Sandbox, c.BridgeImage, c.InferenceOrigin) != nil ||
		c.BridgeImage == c.TransferImage {
		return errors.New("valid sandbox policy, distinct pinned images and private gateway origins required")
	}
	template := c.StorageTemplate
	template.ExecutionID, template.LaunchFence, template.SizeMiB = uuid.New(), 1, 1
	if _, e = template.Digest(); e != nil {
		return errors.New("reviewed storage class and CSI driver pins required")
	}
	if _, e = kube.NewWorkspaceAPIBudget(c.APIQPS, c.APIBurst); e != nil {
		return errors.New("APIQPS must be 1–50 and APIBurst 1–100")
	}
	for _, path := range []string{c.ProbeKubeconfig, c.HostObservations, c.RunnerAPICAPath, c.StorageTokenPath, c.TransferCAPath, c.InferenceCAPath,
		c.ControllerServerCAPath, c.ControllerCertPath, c.ControllerKeyPath, c.ControllerIssuerPath, c.WorkloadIssuerPath, c.PhaseIssuerPath} {
		if !filepath.IsAbs(path) {
			return errors.New("absolute explicit credential, CA and observation file paths required")
		}
	}
	if c.RunMode == env.WorkspaceInteractiveV1 {
		raw, e := hex.DecodeString(c.InteractiveIssuerDigest)
		if e != nil || len(raw) != 32 || hex.EncodeToString(raw) != c.InteractiveIssuerDigest || !filepath.IsAbs(c.InteractiveIssuerPath) || filepath.Clean(c.InteractiveIssuerPath) != c.InteractiveIssuerPath {
			return errConfig
		}
		for _, other := range []string{c.ControllerIssuerPath, c.WorkloadIssuerPath, c.PhaseIssuerPath, c.ControllerKeyPath, c.StorageTokenPath, c.ProbeKubeconfig, c.InferenceCAPath, c.ControllerServerCAPath, c.RunnerAPICAPath, c.TransferCAPath, c.ControllerCertPath} {
			if c.InteractiveIssuerPath == other {
				return errConfig
			}
		}
	} else if c.RunMode != "" || c.InteractiveIssuerPath != "" || c.InteractiveIssuerDigest != "" || c.RestoredInteractive {
		return errConfig
	}
	if c.ProbeKubeconfig == c.StorageTokenPath || c.StorageTokenPath == c.ControllerKeyPath || c.ProbeKubeconfig == c.ControllerKeyPath {
		return errors.New("separate verifier, storage and controller credentials required")
	}
	return nil
}
func readCA(path string) ([]byte, *x509.CertPool, error) {
	b, e := readBounded(path, 64<<10, false)
	if e != nil {
		return nil, nil, e
	}
	// Same strict PEM/CA checks used for the pinned runner API. This
	// helper validates the contents only; no connection is made.
	if e = kube.ValidateWorkspaceCapabilityEndpoint("https://127.0.0.1:443", b); e != nil {
		return nil, nil, errConfig
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(b) {
		return nil, nil, errConfig
	}
	return b, roots, nil
}
func readIssuer(path string) (*x509.Certificate, error) {
	b, _, e := readCA(path)
	if e != nil {
		return nil, e
	}
	block, rest := pem.Decode(b)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errConfig
	}
	c, e := x509.ParseCertificate(block.Bytes)
	if e != nil {
		return nil, errConfig
	}
	return c, nil
}

var staticToken = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

func validStaticToken(s string) bool { return len(s) <= 16384 && staticToken.MatchString(s) }

// loadStartup checks the operator's separate static identities and all
// pinned certificate material before the expensive disposable probes.
func (c config) loadStartup() (leaseworker.DisposableWorkspaceOptions, verification.Options, string, error) {
	var o leaseworker.DisposableWorkspaceOptions
	var v verification.Options
	if e := c.validate(); e != nil {
		return o, v, "", e
	}
	runnerCA, _, e := readCA(c.RunnerAPICAPath)
	if e != nil || kube.ValidateWorkspaceCapabilityEndpoint(c.RunnerAPIOrigin, runnerCA) != nil {
		return o, v, "", errors.New("invalid RunnerAPIOrigin or RunnerAPICAPath")
	}
	tokenBytes, e := readBounded(c.StorageTokenPath, (16<<10)+2, true)
	if e != nil {
		return o, v, "", e
	}
	token := strings.TrimSpace(string(tokenBytes))
	clear(tokenBytes)
	if !validStaticToken(token) {
		return o, v, "", errors.New("StorageTokenPath must contain a bounded static bearer token")
	}
	// The verification login is explicitly different from the storage
	// provisioner. Reject dynamic credential sources and alternate origin.
	rawBytes, e := readBounded(c.ProbeKubeconfig, 128<<10, true)
	if e != nil {
		return o, v, "", e
	}
	raw, e := clientcmd.Load(rawBytes)
	clear(rawBytes)
	if e != nil || raw.CurrentContext != c.ProbeContext || len(raw.Contexts) != 1 || len(raw.Clusters) != 1 || len(raw.AuthInfos) != 1 {
		return o, v, "", errConfig
	}
	probe, e := clientcmd.NewNonInteractiveClientConfig(*raw, c.ProbeContext, &clientcmd.ConfigOverrides{}, nil).ClientConfig()
	if e != nil || probe.Host != c.RunnerAPIOrigin || !bytes.Equal(probe.CAData, runnerCA) ||
		probe.Insecure || probe.ServerName != "" || probe.ExecProvider != nil || probe.AuthProvider != nil || probe.Proxy != nil || probe.BearerTokenFile != "" ||
		probe.Username != "" || probe.Password != "" || probe.CAFile != "" || probe.CertFile != "" || probe.KeyFile != "" ||
		probe.Impersonate.UserName != "" || probe.Impersonate.UID != "" || len(probe.Impersonate.Groups) != 0 || len(probe.Impersonate.Extra) != 0 ||
		!validStaticToken(probe.BearerToken) || probe.BearerToken == token || len(probe.CertData) != 0 || len(probe.KeyData) != 0 {
		return o, v, "", errors.New("ProbeKubeconfig must use the exact runner API CA and a distinct static token")
	}
	transferCA, _, e := readCA(c.TransferCAPath)
	if e != nil {
		return o, v, "", e
	}
	inferenceCA, _, e := readCA(c.InferenceCAPath)
	if e != nil {
		return o, v, "", e
	}
	_, controllerRoots, e := readCA(c.ControllerServerCAPath)
	if e != nil {
		return o, v, "", e
	}
	controllerIssuer, e := readIssuer(c.ControllerIssuerPath)
	if e != nil {
		return o, v, "", e
	}
	workloadIssuer, e := readIssuer(c.WorkloadIssuerPath)
	if e != nil {
		return o, v, "", e
	}
	phaseIssuer, e := readIssuer(c.PhaseIssuerPath)
	if e != nil {
		return o, v, "", e
	}
	cert, e := readBounded(c.ControllerCertPath, 64<<10, false)
	if e != nil {
		return o, v, "", e
	}
	key, e := readBounded(c.ControllerKeyPath, 64<<10, true)
	if e != nil {
		return o, v, "", e
	}
	identity, e := tls.X509KeyPair(cert, key)
	clear(key)
	if e != nil {
		return o, v, "", errConfig
	}
	proof, e := broker.VerifyWorkspaceControllerIdentity(identity, controllerIssuer)
	if e != nil || proof.Binding != c.ExpectedBinding || (c.ExpectedHolderID != "" && proof.HolderID.String() != c.ExpectedHolderID) || !proof.ExpiresAt.After(time.Now().Add(time.Duration(c.RuntimeSeconds)*time.Second+3*time.Minute)) {
		return o, v, "", errors.New("controller certificate must match the binding, issuer, key and runtime window")
	}
	if bytes.Equal(controllerIssuer.Raw, workloadIssuer.Raw) || bytes.Equal(controllerIssuer.Raw, phaseIssuer.Raw) || bytes.Equal(workloadIssuer.Raw, phaseIssuer.Raw) {
		return o, v, "", errConfig
	}
	var interactiveIssuer *x509.Certificate
	if c.RunMode == env.WorkspaceInteractiveV1 {
		interactiveIssuer, e = readIssuer(c.InteractiveIssuerPath)
		if e != nil {
			return o, v, "", errConfig
		}
		digest := sha256.Sum256(interactiveIssuer.Raw)
		if hex.EncodeToString(digest[:]) != c.InteractiveIssuerDigest {
			return o, v, "", errConfig
		}
		for _, issuer := range []*x509.Certificate{controllerIssuer, workloadIssuer, phaseIssuer} {
			if bytes.Equal(issuer.RawSubjectPublicKeyInfo, interactiveIssuer.RawSubjectPublicKeyInfo) {
				return o, v, "", errConfig
			}
		}
		// Only public issuer material is accepted in worker configuration.
		// Validate the same dedicated mTLS client construction before live checks.
		private, e := broker.NewInteractiveIssuerClient(c.ControllerOrigin, controllerRoots, identity, controllerIssuer, interactiveIssuer, inferenceCA)
		if e != nil {
			return o, v, "", errConfig
		}
		private.Close()
	}
	budget, e := kube.NewWorkspaceAPIBudget(c.APIQPS, c.APIBurst)
	if e != nil {
		return o, v, "", errConfig
	}
	o = leaseworker.DisposableWorkspaceOptions{StorageTemplate: c.StorageTemplate, TransferPolicy: c.transferPolicy(), BridgeImage: c.BridgeImage, InferenceOrigin: c.InferenceOrigin,
		TransferBrokerCA: transferCA, InferenceBrokerCA: inferenceCA, ControllerOrigin: c.ControllerOrigin, ControllerServerRoots: controllerRoots, ControllerCertificate: identity,
		ControllerIssuer: controllerIssuer, WorkloadIssuer: workloadIssuer, PhaseIssuer: phaseIssuer, InteractiveIssuer: interactiveIssuer, RestoredInteractive: c.RestoredInteractive, RunnerAPIOrigin: c.RunnerAPIOrigin, RunnerAPICA: runnerCA,
		ControlNamespace: c.ControlNamespace, ControlNamespaceUID: c.ControlNamespaceUID, APIBudget: budget, LeaseTTL: time.Duration(c.LeaseSeconds) * time.Second, RuntimeTimeout: time.Duration(c.RuntimeSeconds) * time.Second}
	// Validate the private endpoint shape via the real mTLS transport
	// constructor, without requesting an execution or doing any I/O.
	workloadRoots := x509.NewCertPool()
	workloadRoots.AddCert(workloadIssuer)
	client, e := broker.NewControllerClient(c.ControllerOrigin, controllerRoots, workloadRoots, identity)
	if e != nil {
		return leaseworker.DisposableWorkspaceOptions{}, v, "", errConfig
	}
	client.Close()
	v = verification.Options{Policy: c.Sandbox, Kubeconfig: c.ProbeKubeconfig, Context: c.ProbeContext, ConfirmDisposable: true, Allow: c.AllowCanaries, Deny: c.DenyCanaries,
		HostObservations: c.HostObservations, ExpectedBinding: c.ExpectedBinding, APIBudget: budget}
	return o, v, token, nil
}

// Reject ambient service credentials; only the static reviewed token and
// exact CA/origin are used by the storage provisioner.
func storageREST(o leaseworker.DisposableWorkspaceOptions, token string) (*rest.Config, error) {
	if !validStaticToken(token) || kube.ValidateWorkspaceCapabilityEndpoint(o.RunnerAPIOrigin, o.RunnerAPICA) != nil {
		return nil, errConfig
	}
	return o.APIBudget.Apply(&rest.Config{Host: o.RunnerAPIOrigin, TLSClientConfig: rest.TLSClientConfig{CAData: o.RunnerAPICA}, ContentConfig: rest.ContentConfig{ContentType: "application/json", AcceptContentTypes: "application/json"}, BearerToken: token, Timeout: 10 * time.Second})
}
