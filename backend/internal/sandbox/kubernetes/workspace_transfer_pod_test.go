package kubernetes

import (
	"strings"
	"testing"

	core "k8s.io/api/core/v1"
)

func TestWorkspaceTransferPodPlanAndAdmission(t *testing.T) {
	allocation, _, _, _, claim, pv := workspaceFixture(t)
	r, e := validateWorkspaceClaim(allocation, claim)
	if e != nil {
		t.Fatal(e)
	}
	b, e := validateBoundWorkspace(allocation, r, claim, pv)
	if e != nil {
		t.Fatal(e)
	}
	policy := testPolicy()
	policy.Namespace = allocation.Namespace
	p := WorkspaceTransferPolicy{Sandbox: policy, HelperImage: "registry.example.test/delegrove/transfer@sha256:" + strings.Repeat("b", 64), BrokerOrigin: "https://10.42.0.4:9443"}
	a := testAttempt()
	a.ExecutionID, a.Fence, a.ScratchMiB, a.MemoryMiB = allocation.ExecutionID, allocation.LaunchFence, 2048, 512
	rc := testClass(policy)
	rc.UID = "runtime-uid"
	seen := map[string]bool{}
	for _, phase := range []string{"stage", "collector"} {
		pod, e := BuildWorkspaceTransferPod(p, a, allocation, b, phase)
		if e != nil {
			t.Fatal(e)
		}
		name, digest, e := WorkspaceTransferPlanIdentity(p, a, allocation, b, phase, rc)
		if e != nil || name != pod.Name || seen[digest] || !exactSHA256(digest) {
			t.Fatal("bad phase identity", e)
		}
		seen[digest] = true
		if len(pod.Spec.Containers) != 1 || len(pod.Spec.InitContainers) != 0 || len(pod.Spec.Volumes) != 3 || len(pod.Spec.SchedulingGates) != 1 || *pod.Spec.AutomountServiceAccountToken {
			t.Fatal("unexpected additional authority")
		}
		c := pod.Spec.Containers[0]
		ro := phase == "collector"
		if c.Args[0] != phase || c.Command[0] != "/workspace-transfer" || c.VolumeMounts[0].ReadOnly != ro || pod.Spec.Volumes[1].PersistentVolumeClaim.ReadOnly != ro ||
			c.VolumeMounts[0].MountPath != "/workspace" || c.VolumeMounts[1].MountPath != "/tmp" || !c.VolumeMounts[2].ReadOnly ||
			c.Resources.Limits.StorageEphemeral().Value() != 1024<<20 || c.Env[1].Value != "67108864" || pod.Spec.Volumes[2].Secret.SecretName != pod.Name+"-transfer" {
			t.Fatal("invalid mount, phase or split quota")
		}
		got := pod.DeepCopy()
		got.UID = "pod-uid"
		got.ResourceVersion = "1"
		got.Spec.Priority = ptr(sandboxPriority)
		got.Spec.PreemptionPolicy = ptr(core.PreemptNever)
		if e = ValidateAdmission(pod, got, rc); e != nil {
			t.Fatal(e)
		}
		for _, mutate := range []func(*core.Pod){
			func(v *core.Pod) { v.Spec.Volumes[1].PersistentVolumeClaim.ClaimName = "foreign" },
			func(v *core.Pod) { v.Spec.Containers[0].VolumeMounts[0].ReadOnly = !ro },
			func(v *core.Pod) { v.Spec.Volumes[2].Secret.SecretName = "foreign" },
			func(v *core.Pod) { v.Spec.Containers[0].Env[0].Value = "https://evil.example" },
			func(v *core.Pod) { v.Spec.Containers[0].VolumeMounts[0].SubPath = "source" },
		} {
			changed := got.DeepCopy()
			mutate(changed)
			if ValidateAdmission(pod, changed, rc) == nil {
				t.Fatal("mutated admitted helper accepted")
			}
		}
		// Incidental API metadata changes do not change the durable plan.
		next := rc.DeepCopy()
		next.ResourceVersion = "2"
		_, same, e := WorkspaceTransferPlanIdentity(p, a, allocation, b, phase, next)
		if e != nil || same != digest {
			t.Fatal("unstable plan identity")
		}
		next.UID = "replacement"
		_, changed, e := WorkspaceTransferPlanIdentity(p, a, allocation, b, phase, next)
		if e != nil || changed == digest {
			t.Fatal("replacement runtime not bound")
		}
	}
	for _, mutate := range []func(*WorkspaceTransferPolicy, *Attempt, *WorkspacePlan){
		func(_ *WorkspaceTransferPolicy, a *Attempt, _ *WorkspacePlan) { a.Fence++ },
		func(_ *WorkspaceTransferPolicy, a *Attempt, _ *WorkspacePlan) { a.ScratchMiB = 1024 },
		func(p *WorkspaceTransferPolicy, _ *Attempt, _ *WorkspacePlan) {
			p.BrokerOrigin = "https://10.42.0.4:8443"
		},
		func(p *WorkspaceTransferPolicy, _ *Attempt, _ *WorkspacePlan) {
			p.BrokerOrigin = "https://127.0.0.1:9443"
		},
		func(p *WorkspaceTransferPolicy, _ *Attempt, _ *WorkspacePlan) { p.HelperImage = p.Sandbox.ProbeImage },
	} {
		pp, aa, ww := p, a, allocation
		mutate(&pp, &aa, &ww)
		if _, e := BuildWorkspaceTransferPod(pp, aa, ww, b, "stage"); e == nil {
			t.Fatal("unsafe helper plan accepted")
		}
	}
	if _, e := BuildWorkspaceTransferPod(p, a, allocation, b, "agent"); e == nil {
		t.Fatal("helper cannot launch agent")
	}
}
