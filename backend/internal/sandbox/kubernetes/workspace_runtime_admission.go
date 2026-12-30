package kubernetes

import (
	"fmt"
	"strings"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	admission "k8s.io/api/admissionregistration/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
)

const WorkspaceRuntimeUIDLabel = "delegrove.io/workspace-runtime-uid"

// WorkspaceRuntimeImages pins each executable to its reviewed immutable image.
type WorkspaceRuntimeImages struct {
	Transfer, Agent, Bridge string
	RunMode                 string `json:",omitempty"`
	InteractiveInstallation string `json:",omitempty"`
	InteractiveIssuerDigest string `json:",omitempty"`
}

func (i WorkspaceRuntimeImages) Validate(probe string) error {
	if i.RunMode == env.WorkspaceInteractiveV1 {
		if !strings.HasPrefix(i.InteractiveInstallation, "sha256:") || !exactSHA256(strings.TrimPrefix(i.InteractiveInstallation, "sha256:")) || !exactSHA256(i.InteractiveIssuerDigest) {
			return ErrUncertain
		}
	} else if i.RunMode != "" || i.InteractiveInstallation != "" || i.InteractiveIssuerDigest != "" {
		return ErrUncertain
	}
	seen := map[string]bool{probe: true}
	for _, image := range []string{i.Transfer, i.Agent, i.Bridge} {
		if !validFixtureImage(image) || seen[image] {
			return ErrUncertain
		}
		seen[image] = true
	}
	return nil
}

// WorkspaceRuntimeAdmissionObjects closes the top-level create gap in
// Kubernetes resourceNames RBAC. Scoped tokens can create only objects they
// also have an exact named GET grant for. The API server independently checks
// the request principal (not a caller-supplied label or controller claim).
// Structural isolation is a second boundary; quantity fields are not exposed
// by Kubernetes CEL schema checking. Resource sizing, exact admitted spec
// and gated activation remain mandatory journal/controller checks.
// The trusted operator still owns the dedicated cluster and its admission.
func WorkspaceRuntimeAdmissionObjects(sandbox Policy, images WorkspaceRuntimeImages, template WorkspacePlan, controlNamespace string, controlUID types.UID, probeNamespace, probeAccount string) ([]runtime.Object, error) {
	return workspaceRuntimeAdmissionObjects(sandbox, images, template, controlNamespace, controlUID, probeNamespace, probeAccount, false)
}

// WorkspaceRestoredRuntimeAdmissionObjects describes the explicitly reserved
// private restored-capable installation. Ordinary and restored interactive
// plans have distinct exact shape branches. The disposable installer calls
// this only in restore-capable mode; it provides no dispatch authority.
func WorkspaceRestoredRuntimeAdmissionObjects(sandbox Policy, images WorkspaceRuntimeImages, template WorkspacePlan, controlNamespace string, controlUID types.UID, probeNamespace, probeAccount string) ([]runtime.Object, error) {
	if images.RunMode != env.WorkspaceInteractiveV1 {
		return nil, ErrUncertain
	}
	return workspaceRuntimeAdmissionObjects(sandbox, images, template, controlNamespace, controlUID, probeNamespace, probeAccount, true)
}

func workspaceRuntimeAdmissionObjects(sandbox Policy, images WorkspaceRuntimeImages, template WorkspacePlan, controlNamespace string, controlUID types.UID, probeNamespace, probeAccount string, restored bool) ([]runtime.Object, error) {
	if sandbox.Validate() != nil || images.Validate(sandbox.ProbeImage) != nil || sandbox.Namespace != template.Namespace ||
		template.ExecutionID != uuid.Nil || template.LaunchFence != 0 || template.SizeMiB != 0 ||
		!nameOK(controlNamespace) || !strings.HasPrefix(controlNamespace, "delegrove-workspace-control-") ||
		controlNamespace == sandbox.Namespace || !nameOK(probeNamespace) || !nameOK(probeAccount) || probeNamespace == sandbox.Namespace {
		return nil, ErrUncertain
	}
	for _, uid := range []types.UID{template.NamespaceUID, controlUID} {
		id, e := uuid.Parse(string(uid))
		if e != nil || id == uuid.Nil || id.String() != string(uid) {
			return nil, ErrUncertain
		}
	}
	podCreate, podUpdate, secretCreate := workspaceRuntimeAdmissionNames(template.Namespace)
	for _, name := range []string{podCreate, podUpdate, secretCreate} {
		if len(name) > 63 {
			return nil, ErrUncertain
		}
	}
	probeUser := fmt.Sprintf("request.userInfo.username == 'system:serviceaccount:%s:%s'", probeNamespace, probeAccount)
	transferUser := fmt.Sprintf("request.userInfo.username.matches('^system:serviceaccount:%s:dg-cap-transfer-[a-f0-9]{40}$')", controlNamespace)
	agentUser := fmt.Sprintf("request.userInfo.username.matches('^system:serviceaccount:%s:dg-cap-agent-[a-f0-9]{40}$')", controlNamespace)
	phase := "object.metadata.labels['delegrove.io/workspace-phase']"
	execution := "object.metadata.labels['" + ExecutionLabel + "']"
	fence := "object.metadata.labels['" + FenceLabel + "']"
	base := "('dg-' + " + execution + ".replace('-', '') + '-' + " + fence + ")"
	get := func(resource, name string) string {
		return fmt.Sprintf("authorizer.group('').resource('%s').namespace(request.namespace).name(%s).check('get').allowed()", resource, name)
	}
	// CEL exposes namespace name and labels, not metadata.uid. The trusted
	// installer sets this marker to the actual API-observed namespace UID;
	// the control plane independently rechecks both UID and marker.
	scope := fmt.Sprintf("namespaceObject != null && has(namespaceObject.metadata.labels) && '%s' in namespaceObject.metadata.labels && namespaceObject.metadata.labels['%s'] == '%s'", WorkspaceRuntimeUIDLabel, WorkspaceRuntimeUIDLabel, template.NamespaceUID)
	validations := func(e, msg string) admission.Validation { return admission.Validation{Expression: e, Message: msg} }
	noList := func(field string) string { return fmt.Sprintf("(!has(%s) || size(%s) == 0)", field, field) }
	isFalse := func(field string) string { return fmt.Sprintf("(!has(%s) || !%s)", field, field) }
	hasTrue := func(field string) string { return fmt.Sprintf("(has(%s) && %s)", field, field) }
	join := func(parts ...string) string { return strings.Join(parts, " && ") }
	// Names use immutable label components, not user-supplied arbitrary
	// generated names. Exact named GET permission binds the requested
	// object to the capability's actual RBAC role.
	identity := join(
		"has(object.metadata.labels)",
		"'"+WorkloadLabel+"' in object.metadata.labels && object.metadata.labels['"+WorkloadLabel+"'] == 'sandbox'",
		"'"+ExecutionLabel+"' in object.metadata.labels && "+execution+".matches('^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$')",
		"'"+FenceLabel+"' in object.metadata.labels && "+fence+".matches('^[1-9][0-9]{0,18}$')",
		"(!has(object.metadata.generateName) || object.metadata.generateName == '')",
		"size(object.metadata.finalizers) == 1 && object.metadata.finalizers[0] == '"+Finalizer+"'",
		noList("object.metadata.ownerReferences"),
		fmt.Sprintf("(%s ? (size(object.metadata.labels) == 3 && object.metadata.name == %s) : (size(object.metadata.labels) == 4 && 'delegrove.io/workspace-phase' in object.metadata.labels && ((%s && %s == 'agent' && object.metadata.name == %s) || (%s && %s == 'stage' && object.metadata.name == %s + '-s') || (%s && %s == 'collector' && object.metadata.name == %s + '-c'))))", probeUser, base, agentUser, phase, base, transferUser, phase, base, transferUser, phase, base),
		get("pods", "object.metadata.name"),
	)
	spec := join(
		fmt.Sprintf("object.spec.runtimeClassName == '%s'", sandbox.RuntimeClass),
		fmt.Sprintf("object.spec.priorityClassName == '%s'", sandbox.PriorityClass().Name),
		fmt.Sprintf("object.spec.serviceAccountName == '%s'", ServiceAccount),
		fmt.Sprintf("'%s' in object.spec.nodeSelector && object.spec.nodeSelector['%s'] == '%s'", PoolLabel, PoolLabel, sandbox.Pool),
		"'kubernetes.io/os' in object.spec.nodeSelector && object.spec.nodeSelector['kubernetes.io/os'] == 'linux'",
		"(!has(object.spec.nodeName) || object.spec.nodeName == '')",
		"has(object.spec.schedulingGates) && size(object.spec.schedulingGates) == 1 && object.spec.schedulingGates[0].name == '"+ScheduleGate+"'",
		"has(object.spec.automountServiceAccountToken) && !object.spec.automountServiceAccountToken",
		"has(object.spec.enableServiceLinks) && !object.spec.enableServiceLinks",
		"object.spec.restartPolicy == 'Never' && object.spec.schedulerName == 'default-scheduler'",
		"object.spec.dnsPolicy == 'None' && has(object.spec.dnsConfig) && object.spec.dnsConfig.nameservers == ['127.0.0.1']",
		isFalse("object.spec.hostNetwork"), isFalse("object.spec.hostPID"), isFalse("object.spec.hostIPC"), isFalse("object.spec.shareProcessNamespace"),
		noList("object.spec.imagePullSecrets"), noList("object.spec.ephemeralContainers"), noList("object.spec.resourceClaims"),
		"has(object.spec.activeDeadlineSeconds) && object.spec.activeDeadlineSeconds > 0 && object.spec.activeDeadlineSeconds <= 3600",
		"has(object.spec.securityContext) && has(object.spec.securityContext.runAsNonRoot) && object.spec.securityContext.runAsNonRoot",
	)
	// Every container, including the native sidecar, must use the hardened
	// sandbox contract and literal environment except the exact local agent
	// capability. No secretKeyRef to another object, envFrom or device volume.
	containerSafe := func(container, envValue string) string {
		return fmt.Sprintf("%s.all(c, c.image.matches('^[a-z0-9][a-z0-9.:-]*(/[a-z0-9][a-z0-9._-]*)+@sha256:[0-9a-f]{64}$') && has(c.securityContext) && has(c.securityContext.runAsNonRoot) && c.securityContext.runAsNonRoot && has(c.securityContext.runAsUser) && c.securityContext.runAsUser > 0 && has(c.securityContext.allowPrivilegeEscalation) && !c.securityContext.allowPrivilegeEscalation && has(c.securityContext.readOnlyRootFilesystem) && c.securityContext.readOnlyRootFilesystem && %s && has(c.securityContext.capabilities) && c.securityContext.capabilities.drop == ['ALL'] && %s && %s && %s && %s && (!has(c.env) || c.env.all(e, !has(e.valueFrom) || (%s))) && (!has(c.volumeMounts) || c.volumeMounts.all(m, (!has(m.subPath) || m.subPath == '') && (!has(m.subPathExpr) || m.subPathExpr == '') && (!has(m.mountPropagation) || m.mountPropagation == 'None'))))",
			container, isFalse("c.securityContext.privileged"), noList("c.securityContext.capabilities.add"), noList("c.envFrom"), noList("c.volumeDevices"), noList("c.ports"), envValue)
	}
	agentLocalEnv := "c.name == 'opencode' && e.name == 'DELEGROVE_INFERENCE_TOKEN' && has(e.valueFrom.secretKeyRef) && e.valueFrom.secretKeyRef.name == object.metadata.name + '-agent' && e.valueFrom.secretKeyRef.key == 'local-capability' && " + isFalse("e.valueFrom.secretKeyRef.optional")
	if images.RunMode == env.WorkspaceInteractiveV1 {
		agentLocalEnv = "false"
	}
	hardenedContainers := containerSafe("object.spec.containers", agentLocalEnv) + " && (!has(object.spec.initContainers) || " + containerSafe("object.spec.initContainers", "false") + ")"
	// The phase can mount only the PVC derived from its own exact Pod name
	// and the same phase's exact authorized Secret. Kubernetes additionally
	// validates that each volume has just one VolumeSource.
	allowedScratch := "v.name == 'scratch' && has(v.emptyDir)"
	allowedClaim := "v.name == '" + workspaceVolume + "' && has(v.persistentVolumeClaim) && v.persistentVolumeClaim.claimName == 'dg-workspace-' + " + execution + ".replace('-', '')"
	claimWritable := isFalse("v.persistentVolumeClaim.readOnly")
	claimReadOnly := hasTrue("v.persistentVolumeClaim.readOnly")
	secretVolume := func(name, suffix, keys string) string {
		return fmt.Sprintf("(v.name == '%s' && has(v.secret) && v.secret.secretName == object.metadata.name + '%s' && %s && v.secret.defaultMode == 288 && has(v.secret.items) && v.secret.items.map(i, i.key) == [%s] && v.secret.items.all(i, i.key == i.path))", name, suffix, isFalse("v.secret.optional"), keys)
	}
	transferVolume := secretVolume("phase-credentials", "-transfer", "'broker-ca.pem','workload-cert.pem','workload-key.pem'")
	bridgeVolume := secretVolume("bridge-credentials", "-agent", "'broker-ca.pem','workload-cert.pem','workload-key.pem','broker-ticket'")
	localVolume := secretVolume("local-capability", "-agent", "'local-capability'")
	inputVolume := secretVolume("agent-input", "-agent", "'input.json'")
	if images.RunMode == env.WorkspaceInteractiveV1 {
		bridgeVolume = secretVolume("bridge-credentials", "-agent", "'broker-ca.pem','workload-cert.pem','workload-key.pem','interactive-bearer'")
		localVolume = secretVolume("local-capability", "-agent", "'local-capability','native-password'")
	}
	// Name and path pairs are constrained so the agent cannot mount any
	// bridge credential volume, even by changing the mount path.
	mount := func(name, path string, ro bool) string {
		readOnly := isFalse("m.readOnly")
		if ro {
			readOnly = hasTrue("m.readOnly")
		}
		return fmt.Sprintf("(m.name == '%s' && m.mountPath == '%s' && %s)", name, path, readOnly)
	}
	scratchProbe := mount("scratch", "/workspace", false) + " || " + mount("scratch", "/tmp", false)
	probeShape := join(
		"size(object.spec.containers) == 1", noList("object.spec.initContainers"),
		fmt.Sprintf("object.spec.containers[0].name == 'probe' && object.spec.containers[0].image == '%s' && object.spec.containers[0].command == ['/sandbox-probe']", sandbox.ProbeImage),
		"size(object.spec.volumes) == 1 && object.spec.volumes.all(v, "+allowedScratch+")",
		"size(object.spec.containers[0].volumeMounts) == 2 && object.spec.containers[0].volumeMounts.all(m, "+scratchProbe+")",
		noList("object.metadata.annotations"),
	)
	transferShape := join(
		"size(object.spec.containers) == 1", noList("object.spec.initContainers"),
		"object.spec.containers[0].name == 'workspace-' + "+phase+" && object.spec.containers[0].image == '"+images.Transfer+"' && object.spec.containers[0].command == ['/workspace-transfer'] && object.spec.containers[0].args == ["+phase+"]",
		"size(object.spec.volumes) == 3 && object.spec.volumes.all(v, ("+allowedScratch+") || ("+allowedClaim+" && ("+phase+" == 'collector' ? "+claimReadOnly+" : "+claimWritable+")) || "+transferVolume+")",
		"size(object.spec.containers[0].volumeMounts) == 3 && object.spec.containers[0].volumeMounts.all(m, "+mount("scratch", "/tmp", false)+" || "+mount("phase-credentials", "/run/phase", true)+" || ("+phase+" == 'collector' ? "+mount(workspaceVolume, workspaceMount, true)+" : "+mount(workspaceVolume, workspaceMount, false)+"))",
		get("secrets", "object.metadata.name + '-transfer'"),
	)
	agentCommand, bridgeCommand := "/workspace-agent", "/inference-bridge"
	agentMountCount := 4
	agentMounts := mount(workspaceVolume, workspaceMount, false) + " || " + mount("scratch", "/scratch", false) + " || " + mount("scratch", "/tmp", false) + " || " + mount("agent-input", "/run/agent", true)
	if images.RunMode == env.WorkspaceInteractiveV1 {
		agentCommand, bridgeCommand = "/interactive-agent", "/interactive-bridge"
		agentMountCount = 5
		agentMounts += " || " + mount("local-capability", "/run/local", true)
	}
	agentCommandCheck := "object.spec.containers[0].command == ['" + agentCommand + "']"
	bridgeCommandCheck := "object.spec.initContainers[0].command == ['" + bridgeCommand + "']"
	bridgeMounts := mount("bridge-credentials", "/run/bridge", true) + " || " + mount("local-capability", "/run/local", true)
	bridgeMountCheck := "size(object.spec.initContainers[0].volumeMounts) == 2 && object.spec.initContainers[0].volumeMounts.all(m, " + bridgeMounts + ")"
	restoredMarker := "has(object.metadata.annotations) && 'delegrove.io/agent-input-kind' in object.metadata.annotations"
	if restored {
		// Its immutable input-kind selects both exact commands AND the
		// exact additional read-only input mount. An arbitrary marker or
		// mixed ordinary/restored command pair cannot authorize a Pod.
		agentCommandCheck = "(" + restoredMarker + " ? object.spec.containers[0].command == ['/restored-interactive-agent'] : " + agentCommandCheck + ")"
		bridgeCommandCheck = "(" + restoredMarker + " ? object.spec.initContainers[0].command == ['/restored-interactive-bridge'] : " + bridgeCommandCheck + ")"
		bridgeMountCheck = "(" + restoredMarker + " ? (size(object.spec.initContainers[0].volumeMounts) == 3 && object.spec.initContainers[0].volumeMounts.all(m, " + bridgeMounts + " || " + mount("agent-input", "/run/agent", true) + ")) : (" + bridgeMountCheck + "))"
	}
	agentShape := join(
		"size(object.spec.containers) == 1 && object.spec.containers[0].name == 'opencode' && object.spec.containers[0].image == '"+images.Agent+"' && "+agentCommandCheck,
		"has(object.spec.initContainers) && size(object.spec.initContainers) == 1 && object.spec.initContainers[0].name == 'inference-bridge' && object.spec.initContainers[0].image == '"+images.Bridge+"' && "+bridgeCommandCheck+" && object.spec.initContainers[0].restartPolicy == 'Always'",
		"object.spec.activeDeadlineSeconds <= 600",
		"size(object.spec.volumes) == 5 && object.spec.volumes.all(v, ("+allowedScratch+") || ("+allowedClaim+" && "+claimWritable+") || "+bridgeVolume+" || "+localVolume+" || "+inputVolume+")",
		fmt.Sprintf("size(object.spec.containers[0].volumeMounts) == %d && object.spec.containers[0].volumeMounts.all(m, %s)", agentMountCount, agentMounts),
		bridgeMountCheck,
		get("secrets", "object.metadata.name + '-agent'"),
	)
	annotations := "has(object.metadata.annotations) && 'delegrove.io/workspace-claim-uid' in object.metadata.annotations && 'delegrove.io/workspace-volume-digest' in object.metadata.annotations"
	transferShape = join(transferShape, annotations, "size(object.metadata.annotations) == 2")
	agentAnnotations := "size(object.metadata.annotations) == 4 && 'delegrove.io/manifest-digest' in object.metadata.annotations && 'delegrove.io/agent-input-digest' in object.metadata.annotations"
	if images.RunMode == env.WorkspaceInteractiveV1 {
		agentAnnotations = "size(object.metadata.annotations) == 7 && 'delegrove.io/manifest-digest' in object.metadata.annotations && 'delegrove.io/agent-input-digest' in object.metadata.annotations && 'delegrove.io/agent-run-mode' in object.metadata.annotations && object.metadata.annotations['delegrove.io/agent-run-mode'] == 'interactive-v1' && 'delegrove.io/interactive-installation' in object.metadata.annotations && object.metadata.annotations['delegrove.io/interactive-installation'] == '" + images.InteractiveInstallation + "' && 'delegrove.io/interactive-issuer-digest' in object.metadata.annotations && object.metadata.annotations['delegrove.io/interactive-issuer-digest'] == '" + images.InteractiveIssuerDigest + "'"
	}
	if restored {
		const ordinaryCount = "size(object.metadata.annotations) == 7"
		agentAnnotations = strings.Replace(agentAnnotations, ordinaryCount,
			"("+restoredMarker+" ? (size(object.metadata.annotations) == 8 && object.metadata.annotations['delegrove.io/agent-input-kind'] == '"+env.WorkspaceResumeInputKind+"') : "+ordinaryCount+")", 1)
	}
	agentShape = join(agentShape, annotations, agentAnnotations)
	shape := fmt.Sprintf("(%s ? (%s) : (%s ? (%s) : (%s)))", probeUser, probeShape, agentUser, agentShape, transferShape)
	// The authorized creator cannot subsequently swap images, volumes,
	// labels or security settings. K8s already enforces other immutable
	// Pod fields. The only expected client edits are gate/finalizer removal.
	sameOptional := func(field string) string {
		return fmt.Sprintf("((!has(oldObject.%s) && !has(object.%s)) || (has(oldObject.%s) && has(object.%s) && oldObject.%s == object.%s))", field, field, field, field, field, field)
	}
	updateShape := join(
		"object.metadata.labels == oldObject.metadata.labels",
		sameOptional("metadata.annotations"), sameOptional("metadata.ownerReferences"),
		"object.spec.containers == oldObject.spec.containers",
		sameOptional("spec.initContainers"), sameOptional("spec.ephemeralContainers"),
		"object.spec.volumes == oldObject.spec.volumes",
		sameOptional("spec.nodeSelector"), sameOptional("spec.nodeName"), sameOptional("spec.tolerations"),
		sameOptional("spec.runtimeClassName"), sameOptional("spec.serviceAccountName"), sameOptional("spec.automountServiceAccountToken"),
		sameOptional("spec.securityContext"), sameOptional("spec.activeDeadlineSeconds"),
		"(!has(object.spec.schedulingGates) || size(object.spec.schedulingGates) == 0 || object.spec.schedulingGates == oldObject.spec.schedulingGates)",
		"(!has(object.metadata.finalizers) || size(object.metadata.finalizers) == 0 || object.metadata.finalizers == oldObject.metadata.finalizers)",
	)
	// Exact Secret GET and exact owner Pod GET are independently evaluated
	// by authorization, using the request's original credentials. Never
	// allow service-account-token Secrets (or foreign data refs).
	owner := "object.metadata.ownerReferences[0]"
	agentKeys := "size(object.data) == 6 && ['broker-ca.pem','workload-cert.pem','workload-key.pem','broker-ticket','local-capability','input.json'].all(k, k in object.data)"
	if images.RunMode == env.WorkspaceInteractiveV1 {
		agentKeys = "size(object.data) == 7 && ['broker-ca.pem','workload-cert.pem','workload-key.pem','interactive-bearer','local-capability','native-password','input.json'].all(k, k in object.data)"
	}
	secretIdentity := join(
		"object.type == 'Opaque' && has(object.immutable) && object.immutable",
		noList("object.metadata.annotations"), noList("object.metadata.labels"), noList("object.metadata.finalizers"),
		"has(object.metadata.ownerReferences) && size(object.metadata.ownerReferences) == 1",
		owner+".apiVersion == 'v1' && "+owner+".kind == 'Pod' && "+owner+".uid != ''",
		isFalse(owner+".controller"), isFalse(owner+".blockOwnerDeletion"),
		fmt.Sprintf("((%s && object.metadata.name == %s.name + '-agent') || (%s && object.metadata.name == %s.name + '-transfer'))", agentUser, owner, transferUser, owner),
		get("pods", owner+".name"), get("secrets", "object.metadata.name"),
		"has(object.data)",
		fmt.Sprintf("(%s ? (%s) : (size(object.data) == 3 && ['broker-ca.pem','workload-cert.pem','workload-key.pem'].all(k, k in object.data)))", agentUser, agentKeys),
	)
	makePolicy := func(name, resource string, op admission.OperationType, match string, checks []admission.Validation) []runtime.Object {
		p := &admission.ValidatingAdmissionPolicy{TypeMeta: meta.TypeMeta{APIVersion: "admissionregistration.k8s.io/v1", Kind: "ValidatingAdmissionPolicy"}, ObjectMeta: meta.ObjectMeta{Name: name}, Spec: admission.ValidatingAdmissionPolicySpec{
			FailurePolicy:    ptr(admission.Fail),
			MatchConstraints: &admission.MatchResources{MatchPolicy: ptr(admission.Exact), NamespaceSelector: &meta.LabelSelector{}, ObjectSelector: &meta.LabelSelector{}, ResourceRules: []admission.NamedRuleWithOperations{{RuleWithOperations: admission.RuleWithOperations{Operations: []admission.OperationType{op}, Rule: admission.Rule{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{resource}, Scope: ptr(admission.NamespacedScope)}}}}},
			MatchConditions:  []admission.MatchCondition{{Name: "pinned-sandbox-namespace", Expression: fmt.Sprintf("request.namespace == '%s' && (%s)", sandbox.Namespace, match)}},
			Validations:      append([]admission.Validation{validations(scope, "workspace namespace incarnation differs from installed guard")}, checks...),
		}}
		b := &admission.ValidatingAdmissionPolicyBinding{TypeMeta: meta.TypeMeta{APIVersion: "admissionregistration.k8s.io/v1", Kind: "ValidatingAdmissionPolicyBinding"}, ObjectMeta: meta.ObjectMeta{Name: name}, Spec: admission.ValidatingAdmissionPolicyBindingSpec{PolicyName: name, ValidationActions: []admission.ValidationAction{admission.Deny}}}
		return []runtime.Object{p, b}
	}
	// The entire dedicated namespace rejects unreviewed Pod/Secret creates,
	// including the broad trusted manager, which provisions RBAC only.
	// System controllers may add normal binding/CNI metadata on UPDATE;
	// protect all updates performed by the installation's workload actors.
	objects := makePolicy(podCreate, "pods", admission.Create, "true", []admission.Validation{
		validations("("+probeUser+" || "+transferUser+" || "+agentUser+")", "only reviewed probe or workspace capability identities may create sandbox Pods"),
		validations(identity, "workspace Pod creation requires exact named authorization and phase identity"),
		validations(spec, "workspace Pod must use the pinned isolated runtime and gate"),
		validations(hardenedContainers, "workspace Pod container requests violate isolation constraints"),
		validations(shape, "workspace Pod storage, credential projection or phase shape is not allowed"),
	})
	objects = append(objects, makePolicy(podUpdate, "pods", admission.Update, probeUser+" || "+transferUser+" || "+agentUser, []admission.Validation{
		validations(get("pods", "object.metadata.name"), "workspace Pod update requires exact named authorization"),
		validations(updateShape, "workspace Pod updates may only remove scheduling gates and cleanup finalizers"),
	})...)
	objects = append(objects, makePolicy(secretCreate, "secrets", admission.Create, "true", []admission.Validation{
		validations("("+transferUser+" || "+agentUser+")", "only workspace phase capabilities may create sandbox Secrets"),
		validations(secretIdentity, "workspace Secret requires exact named authorization and immutable phase data"),
	})...)
	return objects, nil
}

func workspaceRuntimeAdmissionNames(namespace string) (string, string, string) {
	return namespace + "-workload-create", namespace + "-workload-update", namespace + "-phase-secret"
}
