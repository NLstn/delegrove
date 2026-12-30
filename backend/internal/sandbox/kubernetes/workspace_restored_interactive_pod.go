package kubernetes

import (
	"fmt"
	"slices"

	env "github.com/nlstn/delegrove/backend/internal/environment"
	core "k8s.io/api/core/v1"
	node "k8s.io/api/node/v1"
	"k8s.io/apimachinery/pkg/types"
)

// WorkspaceRestoredInteractivePolicy is a reserved plan pin, not a way
// for a caller to change the normal interactive run mode. Only a trusted
// coordinator with the exact canonical restored input can construct it.
// It does not confer source, workload or credential authorization.
type WorkspaceRestoredInteractivePolicy struct {
	interactive WorkspaceInteractivePolicy
	resume      env.WorkspaceResumeBinding
}

func NewWorkspaceRestoredInteractivePolicy(p WorkspaceInteractivePolicy, canonicalInput []byte) (WorkspaceRestoredInteractivePolicy, error) {
	if p.Validate() != nil {
		return WorkspaceRestoredInteractivePolicy{}, ErrUncertain
	}
	in, e := env.DecodeWorkspaceResumeInput(canonicalInput, p.InputDigest)
	if e != nil || in.Resolution.ManifestDigest != p.ManifestDigest ||
		in.Resolution.Manifest.ModelAlias != p.ModelAlias || in.Resolution.Manifest.Image != p.AgentImage {
		return WorkspaceRestoredInteractivePolicy{}, ErrUncertain
	}
	// The operator policy carries a slice of routes. Freeze it as well,
	// so a later caller cannot change the approved network shape.
	p.Sandbox.Routes = slices.Clone(p.Sandbox.Routes)
	return WorkspaceRestoredInteractivePolicy{interactive: p, resume: in.Binding}, nil
}

// BuildWorkspaceRestoredInteractivePod preserves the five-volume
// interactive isolation and the budget. The restored bridge additionally
// reads the original *nonsecret canonical resume input* projection; it
// receives neither a workspace nor scratch mount. Fixed separate commands
// and input-kind annotation deliberately do not match ordinary admission.
// This plan is not currently installed or dispatchable.
func BuildWorkspaceRestoredInteractivePod(p WorkspaceRestoredInteractivePolicy, a Attempt, allocation WorkspacePlan, bound BoundWorkspace) (*core.Pod, error) {
	if p.interactive.Validate() != nil || !p.resume.Valid() ||
		p.resume.ExecutionID != a.ExecutionID || p.resume.Fence != a.Fence ||
		p.resume.ExecutionID != allocation.ExecutionID || p.resume.Fence != allocation.LaunchFence {
		return nil, ErrUncertain
	}
	pod, e := BuildWorkspaceInteractivePod(p.interactive, a, allocation, bound)
	if e != nil {
		return nil, e
	}
	pod.Annotations["delegrove.io/agent-input-kind"] = env.WorkspaceResumeInputKind
	agent := &pod.Spec.Containers[0]
	bridge := &pod.Spec.InitContainers[0]
	agent.Command = []string{"/restored-interactive-agent"}
	bridge.Command = []string{"/restored-interactive-bridge"}
	bridge.VolumeMounts = append(bridge.VolumeMounts, core.VolumeMount{Name: "agent-input", MountPath: "/run/agent", ReadOnly: true})
	// The restored bridge derives its model independently from the exact
	// same hash-pinned manifest rather than a second environment setting.
	bridge.Env = slices.DeleteFunc(bridge.Env, func(v core.EnvVar) bool { return v.Name == "INTERACTIVE_MODEL_ALIAS" })
	return pod, nil
}

func WorkspaceRestoredInteractivePlanIdentity(p WorkspaceRestoredInteractivePolicy, a Attempt, allocation WorkspacePlan, bound BoundWorkspace, rc *node.RuntimeClass) (string, string, error) {
	pod, e := BuildWorkspaceRestoredInteractivePod(p, a, allocation, bound)
	if e != nil || rc == nil || p.interactive.Sandbox.ValidateRuntimeClass(rc) != nil || rc.UID == "" {
		return "", "", ErrUncertain
	}
	d, e := workspaceHash(struct {
		Pod        *core.Pod
		Allocation WorkspacePlan
		Bound      BoundWorkspace
		RuntimeUID types.UID
		Handler    string
		Scheduling *node.Scheduling
		Overhead   *node.Overhead
		Policy     WorkspaceInteractivePolicy
		Resume     env.WorkspaceResumeBinding
		InputKind  string
	}{pod, allocation, bound, rc.UID, rc.Handler, rc.Scheduling, rc.Overhead, p.interactive, p.resume, env.WorkspaceResumeInputKind})
	if e != nil {
		return "", "", fmt.Errorf("private restored interactive plan: %w", ErrUncertain)
	}
	return pod.Name, d, nil
}
