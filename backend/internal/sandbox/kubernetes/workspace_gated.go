package kubernetes

import (
	core "k8s.io/api/core/v1"
	node "k8s.io/api/node/v1"
)

// GatedNeverScheduled is a positive provider observation, prior to deletion:
// the exact admitted Pod still has the original gate and no evidence it was
// assigned to a node or started a container. It is not proof by itself. The
// durable coordinator must also prove no activation intent was issued and
// no other authority can activate the Pod, then persist the digest before
// initiating an exact-UID deletion and finalizer removal. A disappearing Pod
// without this or positive termination evidence must retain its reservation.
func GatedNeverScheduled(expected, actual *core.Pod, rc *node.RuntimeClass) (string, error) {
	if expected == nil || actual == nil || len(expected.Spec.SchedulingGates) != 1 || expected.Spec.SchedulingGates[0].Name != ScheduleGate ||
		ValidateAdmission(expected, actual, rc) != nil {
		return "", ErrUncertain
	}
	s := actual.Status
	if (s.Phase != "" && s.Phase != core.PodPending) || s.StartTime != nil || s.NominatedNodeName != "" || s.HostIP != "" || s.PodIP != "" ||
		len(s.HostIPs) != 0 || len(s.PodIPs) != 0 || len(s.ContainerStatuses) != 0 || len(s.InitContainerStatuses) != 0 || len(s.EphemeralContainerStatuses) != 0 {
		return "", ErrUncertain
	}
	for _, c := range s.Conditions {
		if c.Status == core.ConditionTrue && (c.Type == core.PodScheduled || c.Type == core.PodReady || c.Type == core.ContainersReady || c.Type == core.PodInitialized) {
			return "", ErrUncertain
		}
	}
	// The digest includes the exact API UID/resourceVersion and observed
	// spec/status; it is not raw container data or credentials.
	return workspaceHash(actual)
}
