package kubernetes

import (
	"context"
	"slices"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	node "k8s.io/api/node/v1"
)

// NewWorkspaceRestoredInteractiveProvider is a reserved exact Pod
// provider. The ordinary interactive credential entrypoint is not
// available on this provider, and no existing dispatcher selects it.
func NewWorkspaceRestoredInteractiveProvider(pods PodAPI, secrets PhaseSecretAPI, storage WorkspaceAPI, policy WorkspaceRestoredInteractivePolicy, a Attempt, allocation WorkspacePlan, bound BoundWorkspace, rc *node.RuntimeClass) (*WorkspacePhaseProvider, error) {
	if pods == nil || secrets == nil {
		return nil, ErrUncertain
	}
	p, e := BuildWorkspaceRestoredInteractivePod(policy, a, allocation, bound)
	if e != nil {
		return nil, e
	}
	_, d, e := WorkspaceRestoredInteractivePlanIdentity(policy, a, allocation, bound, rc)
	if e != nil {
		return nil, e
	}
	return &WorkspacePhaseProvider{pods: pods, secrets: secrets, storage: storage, expected: p, rc: rc.DeepCopy(), allocation: allocation, bound: bound, phase: "agent", digest: d, restoredInteractivePolicy: &policy}, nil
}

// NewWorkspaceRestoredInteractiveRecoveryProvider reconstructs ONLY a
// previously journaled plan from the trusted immutable nonsecret
// provenance. It cannot prepare or activate a Pod or install a credential.
// The worker must compare to the exact durable original plan, not a
// newly derived digest supplied by a task. Provider reads and cleanup
// retain all existing operation-specific journal and storage guards.
func NewWorkspaceRestoredInteractiveRecoveryProvider(pods PodAPI, secrets PhaseSecretAPI, storage WorkspaceAPI, policy WorkspaceInteractivePolicy, provenance env.WorkspaceResumeBinding, a Attempt, allocation WorkspacePlan, bound BoundWorkspace, rc *node.RuntimeClass, expectedName, expectedDigest string) (*WorkspacePhaseProvider, error) {
	if policy.Validate() != nil || !provenance.Valid() || !exactSHA256(expectedDigest) {
		return nil, ErrUncertain
	}
	policy.Sandbox.Routes = slices.Clone(policy.Sandbox.Routes)
	p, e := NewWorkspaceRestoredInteractiveProvider(pods, secrets, storage, WorkspaceRestoredInteractivePolicy{interactive: policy, resume: provenance}, a, allocation, bound, rc)
	if e != nil {
		return nil, e
	}
	name, digest := p.PlanIdentity()
	if name != expectedName || digest != expectedDigest {
		return nil, ErrUncertain
	}
	p.cleanupOnly = true
	return p, nil
}

// Validate the same exact input kind and restored binding on both the
// guarded Secret installation and read-only recovery/cleanup. The
// underlying interactive credential proof still requires the exact
// dedicated issuer, execution, Pod UID and independent capabilities.
func restoredInteractiveCredentialData(c WorkspaceInteractiveCredentials, fingerprint string, p WorkspaceRestoredInteractivePolicy, execution uuid.UUID, h Handle) (map[string][]byte, error) {
	if execution != p.resume.ExecutionID || !p.resume.Valid() {
		return nil, ErrUncertain
	}
	in, e := env.DecodeWorkspaceResumeInput(c.Input, p.interactive.InputDigest)
	if e != nil || in.Binding != p.resume || in.Resolution.ManifestDigest != p.interactive.ManifestDigest ||
		in.Resolution.Manifest.ModelAlias != p.interactive.ModelAlias || in.Resolution.Manifest.Image != p.interactive.AgentImage {
		return nil, ErrUncertain
	}
	return interactiveCredentialData(c, fingerprint, p.interactive, execution, h)
}

func (p *WorkspacePhaseProvider) InstallRestoredInteractiveCredential(ctx context.Context, h Handle, c WorkspaceInteractiveCredentials, fingerprint string, g PhaseGuard) (WorkspacePhaseSecretReceipt, error) {
	if p == nil || p.cleanupOnly || p.phase != "agent" || p.restoredInteractivePolicy == nil || p.interactivePolicy != nil || p.agentPolicy != nil {
		return WorkspacePhaseSecretReceipt{}, ErrUncertain
	}
	data, e := restoredInteractiveCredentialData(c, fingerprint, *p.restoredInteractivePolicy, p.allocation.ExecutionID, h)
	if e != nil {
		return WorkspacePhaseSecretReceipt{}, e
	}
	return p.installPhaseData(ctx, h, data, fingerprint, g)
}
