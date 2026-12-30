package leaseworker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"github.com/google/uuid"
	"k8s.io/apimachinery/pkg/util/validation"
	"strings"
	"sync"
	"time"

	"github.com/nlstn/delegrove/backend/internal/broker"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/sandbox/verification"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
	node "k8s.io/api/node/v1"
	"k8s.io/apimachinery/pkg/types"
)

// DisposableWorkspaceOptions are explicit operator-supplied startup
// inputs. This assembler requires the opaque result of live disposable
// installation verification. It is not a production attestation format
// and does not enable public workspace assignment.
type DisposableWorkspaceOptions struct {
	Verification                                  *verification.Verified
	StorageTemplate                               kube.WorkspacePlan
	StorageAPI                                    kube.WorkspaceAPI
	RuntimeClass                                  *node.RuntimeClass
	TransferPolicy                                kube.WorkspaceTransferPolicy
	BridgeImage, InferenceOrigin                  string
	TransferBrokerCA, InferenceBrokerCA           []byte
	ControllerOrigin                              string
	ControllerServerRoots                         *x509.CertPool
	ControllerCertificate                         tls.Certificate
	ControllerIssuer, WorkloadIssuer, PhaseIssuer *x509.Certificate
	RunnerAPIOrigin                               string
	RunnerAPICA                                   []byte
	ControlNamespace                              string
	ControlNamespaceUID                           types.UID
	APIBudget                                     *kube.WorkspaceAPIBudget
	LeaseTTL, RuntimeTimeout                      time.Duration
	// Optional distinct public issuer selects only the disposable reserved mode.
	InteractiveIssuer *x509.Certificate
	// RestoredInteractive is an explicit disposable installation capability.
	// Scheduler admission requires an immutable qualified resume record.
	RestoredInteractive bool
}

type DisposableWorkspaceWorker struct {
	worker          *workspaceWorker
	controller      *broker.ControllerClient
	interactive     *broker.InteractiveIssuerClient
	capability      *broker.WorkspaceCapabilityControllerClient
	mu              sync.Mutex
	running, closed bool
}

func workspaceCABundleValid(pem []byte) bool {
	return len(pem) > 0 && len(pem) <= 64<<10 && x509.NewCertPool().AppendCertsFromPEM(pem)
}

// NewDisposableWorkspaceWorker composes only the already verified runner
// installation, independently pinned storage reader/provisioner and one
// dedicated controller mTLS identity. The holder is derived from its
// certificate, never generated independently. Per-session input, model
// and source are still resolved by the trusted broker and journal.
func NewDisposableWorkspaceWorker(ctx context.Context, db *gorm.DB, o DisposableWorkspaceOptions) (*DisposableWorkspaceWorker, error) {
	if db == nil || o.Verification == nil || o.Verification.Binding() == "" || o.RuntimeClass == nil || o.ControllerServerRoots == nil || o.APIBudget == nil ||
		o.ControllerIssuer == nil || o.PhaseIssuer == nil || o.WorkloadIssuer == nil || !o.PhaseIssuer.IsCA || !o.WorkloadIssuer.IsCA ||
		bytes.Equal(o.ControllerIssuer.Raw, o.PhaseIssuer.Raw) || bytes.Equal(o.ControllerIssuer.Raw, o.WorkloadIssuer.Raw) || bytes.Equal(o.PhaseIssuer.Raw, o.WorkloadIssuer.Raw) ||
		!workspaceCABundleValid(o.TransferBrokerCA) || !workspaceCABundleValid(o.InferenceBrokerCA) || kube.ValidateWorkspaceCapabilityEndpoint(o.RunnerAPIOrigin, o.RunnerAPICA) != nil ||
		!strings.HasPrefix(o.ControlNamespace, "delegrove-workspace-control-") || len(validation.IsDNS1123Label(o.ControlNamespace)) != 0 || o.ControlNamespaceUID == o.StorageTemplate.NamespaceUID ||
		o.LeaseTTL < minimumScopedWorkspaceLease || o.RuntimeTimeout <= 0 || o.RuntimeTimeout > workspaceMaxRuntime {
		return nil, workspace.ErrUncertain
	}
	if o.RestoredInteractive && o.InteractiveIssuer == nil {
		return nil, workspace.ErrUncertain
	}
	if o.InteractiveIssuer != nil {
		if len(o.InteractiveIssuer.Raw) == 0 || !o.InteractiveIssuer.IsCA || o.InteractiveIssuer.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, workspace.ErrUncertain
		}
		for _, other := range []*x509.Certificate{o.ControllerIssuer, o.WorkloadIssuer, o.PhaseIssuer} {
			if bytes.Equal(o.InteractiveIssuer.RawSubjectPublicKeyInfo, other.RawSubjectPublicKeyInfo) {
				return nil, workspace.ErrUncertain
			}
		}
	}
	id, e := uuid.Parse(string(o.ControlNamespaceUID))
	if e != nil || id == uuid.Nil || id.String() != string(o.ControlNamespaceUID) {
		return nil, workspace.ErrUncertain
	}
	identity, e := broker.VerifyWorkspaceControllerIdentity(o.ControllerCertificate, o.ControllerIssuer)
	if e != nil || identity.Binding != o.Verification.Binding() || !identity.ExpiresAt.After(time.Now().Add(o.RuntimeTimeout+workspaceCleanupWindow)) {
		return nil, workspace.ErrUncertain
	}
	if e = o.TransferPolicy.Validate(); e != nil {
		return nil, e
	}
	if e = o.TransferPolicy.Sandbox.ValidateRuntimeClass(o.RuntimeClass); e != nil {
		return nil, e
	}
	if e = kube.ValidateWorkspaceAgentInstallation(o.TransferPolicy.Sandbox, o.BridgeImage, o.InferenceOrigin); e != nil {
		return nil, e
	}
	if o.TransferPolicy.Sandbox.Namespace != o.StorageTemplate.Namespace {
		return nil, workspace.ErrUncertain
	}
	if e = CheckWorkspaceWorkerRole(ctx, db); e != nil {
		return nil, e
	}
	if e = o.StorageAPI.CheckWorkspaceInstallation(ctx, o.StorageTemplate); e != nil {
		return nil, e
	}
	store, e := newWorkspaceStore(db, identity.HolderID, o.LeaseTTL, o.RuntimeTimeout, identity.Binding, o.StorageTemplate)
	if e != nil {
		return nil, e
	}
	workloadRoots := x509.NewCertPool()
	workloadRoots.AddCert(o.WorkloadIssuer)
	controller, e := broker.NewControllerClient(o.ControllerOrigin, o.ControllerServerRoots, workloadRoots, o.ControllerCertificate)
	if e != nil {
		return nil, e
	}
	phase, e := broker.NewWorkspacePhaseClient(controller, o.PhaseIssuer)
	if e != nil {
		controller.Close()
		return nil, e
	}
	capability, e := broker.NewWorkspaceCapabilityControllerClientWithBudget(controller, o.RunnerAPIOrigin, o.RunnerAPICA, o.ControlNamespace, o.ControlNamespaceUID, o.APIBudget)
	if e != nil {
		controller.Close()
		return nil, e
	}
	policy := o.TransferPolicy
	policy.Sandbox.Routes = append([]kube.Route(nil), policy.Sandbox.Routes...)
	runtime := o.RuntimeClass.DeepCopy()
	transfer := phaseProviderConfig{Policy: policy, Runtime: runtime}
	agent := agentProviderConfig{Sandbox: policy.Sandbox, Runtime: runtime.DeepCopy(), BridgeImage: o.BridgeImage, BrokerOrigin: o.InferenceOrigin, BrokerCA: bytes.Clone(o.InferenceBrokerCA), Provisioner: controller, InputSource: controller}
	var interactiveClient *broker.InteractiveIssuerClient
	if o.InteractiveIssuer != nil {
		interactiveClient, e = broker.NewInteractiveIssuerClient(o.ControllerOrigin, o.ControllerServerRoots, o.ControllerCertificate, o.ControllerIssuer, o.InteractiveIssuer, o.InferenceBrokerCA)
		if e != nil {
			capability.Close()
			controller.Close()
			return nil, e
		}
		issuerHash := sha256.Sum256(o.InteractiveIssuer.Raw)
		agent.Interactive = &interactiveAgentConfig{IssuerDigest: hex.EncodeToString(issuerHash[:]), Provisioner: interactiveClient}
		if o.RestoredInteractive {
			agent.Interactive.RestoredProvisioner = interactiveClient
			store.restoredWorkspace = true
		}
		agent.InputSource, agent.Provisioner, agent.BrokerCA = nil, nil, nil
	}
	base := workspaceDriver{store: store, storage: o.StorageAPI, stage: transfer, collector: transfer, agent: agent, issuer: phase, transferCA: bytes.Clone(o.TransferBrokerCA), result: controller}
	worker, e := newWorkspaceWorker(ctx, base, capability, o.Verification)
	if e != nil {
		capability.Close()
		controller.Close()
		if interactiveClient != nil {
			interactiveClient.Close()
		}
		return nil, e
	}
	return &DisposableWorkspaceWorker{worker: worker, controller: controller, capability: capability, interactive: interactiveClient}, nil
}

// Run executes at most one loop for this holder. Context cancellation
// leaves uncertain durable reservations for another fence; Close only
// releases local transport resources after the loop returns.
func (w *DisposableWorkspaceWorker) Run(ctx context.Context) error {
	if w == nil || w.worker == nil {
		return workspace.ErrUncertain
	}
	w.mu.Lock()
	if w.running || w.closed {
		w.mu.Unlock()
		return workspace.ErrUncertain
	}
	w.running = true
	w.mu.Unlock()
	defer func() { w.mu.Lock(); w.running = false; w.mu.Unlock() }()
	w.worker.Run(ctx)
	return nil
}
func (w *DisposableWorkspaceWorker) Close() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.running {
		return workspace.ErrUncertain
	}
	if w.closed {
		return nil
	}
	w.closed = true
	if w.capability != nil {
		w.capability.Close()
	}
	if w.interactive != nil {
		w.interactive.Close()
	}
	if w.controller != nil {
		w.controller.Close()
	}
	return nil
}
