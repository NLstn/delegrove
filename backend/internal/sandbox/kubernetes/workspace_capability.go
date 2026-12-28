package kubernetes

import (
	"fmt"
	"reflect"
	"strconv"
	"strings"

	"github.com/google/uuid"
	core "k8s.io/api/core/v1"
	rbac "k8s.io/api/rbac/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
)

const (
	WorkspaceTransferActor     = "transfer"
	WorkspaceAgentActor        = "agent"
	WorkspaceReclaimActor      = "reclaim"
	WorkspaceLaunchCapability  = "launch"
	WorkspaceCleanupCapability = "cleanup"
	workspaceCapabilityVersion = 1
	workspaceCapabilityDigest  = "delegrove.io/capability-plan-digest"
	workspaceControlLabel      = "delegrove.io/workspace-control"
)

// WorkspaceCapabilityPlan is the exact non-secret desired authorization for
// one trusted controller actor in a dedicated control identity namespace.
// It is NOT authority to create RBAC, issue a token, or run user work.
// The trusted factory must derive it from a current fenced journal and
// persist one-shot intent and exact API receipts before issuing credentials.
// A successor receives cleanup-only privileges under its own distinct name.
type WorkspaceCapabilityPlan struct {
	Workspace           WorkspacePlan
	Bound               BoundWorkspace
	ControlNamespace    string
	ControlNamespaceUID types.UID
	HolderID            uuid.UUID
	Fence               int64
	Actor, Mode         string
}

func (p WorkspaceCapabilityPlan) Valid() bool {
	if !p.Workspace.matchesBound(p.Bound) || !nameOK(p.ControlNamespace) || !strings.HasPrefix(p.ControlNamespace, "delegrove-workspace-control-") ||
		p.ControlNamespace == p.Workspace.Namespace || p.ControlNamespaceUID == "" || p.ControlNamespaceUID == p.Workspace.NamespaceUID || p.HolderID == uuid.Nil || p.Fence < p.Workspace.LaunchFence {
		return false
	}
	switch p.Actor {
	case WorkspaceTransferActor, WorkspaceAgentActor:
		return p.Mode == WorkspaceCleanupCapability || p.Mode == WorkspaceLaunchCapability && p.Fence == p.Workspace.LaunchFence
	case WorkspaceReclaimActor:
		return p.Mode == WorkspaceCleanupCapability
	default:
		return false
	}
}
func (p WorkspaceCapabilityPlan) Digest() (string, error) {
	if !p.Valid() {
		return "", ErrUncertain
	}
	return workspaceHash(struct {
		Version int
		Plan    WorkspaceCapabilityPlan
	}{workspaceCapabilityVersion, p})
}
func (p WorkspaceCapabilityPlan) Name() (string, error) {
	d, e := p.Digest()
	if e != nil {
		return "", e
	}
	// Unique across control namespaces/installation incarnations, holders,
	// launch/recovery fences and actors. Names are well below DNS limits.
	return "dg-cap-" + p.Actor + "-" + d[:40], nil
}
func (p WorkspaceCapabilityPlan) ValidateControlNamespace(ns *core.Namespace) error {
	if !p.Valid() || ns == nil || ns.Name != p.ControlNamespace || ns.UID != p.ControlNamespaceUID || ns.DeletionTimestamp != nil || ns.Status.Phase != core.NamespaceActive || ns.Labels[workspaceControlLabel] != "true" {
		return ErrUncertain
	}
	return nil
}

// Objects renders ONLY the reviewed provider role variants, renames
// them for the current holder/fence and binds them to a new dedicated
// ServiceAccount. Cleanup variants deliberately omit top-level create.
// Kubernetes RBAC cannot restrict top-level launch create by resourceNames;
// the trusted launch actor still needs admission and journal guards.
// The service account is never mounted into a runner Pod.
func (p WorkspaceCapabilityPlan) Objects() ([]runtime.Object, error) {
	name, e := p.Name()
	if e != nil {
		return nil, e
	}
	d, _ := p.Digest()
	metadata := func(n, ns string) meta.ObjectMeta {
		return meta.ObjectMeta{Name: n, Namespace: ns, Labels: map[string]string{
			ExecutionLabel: p.Workspace.ExecutionID.String(), FenceLabel: strconv.FormatInt(p.Fence, 10),
			"delegrove.io/capability-actor": p.Actor, "delegrove.io/capability-mode": p.Mode, "delegrove.io/capability-holder": p.HolderID.String(),
		}, Annotations: map[string]string{workspaceCapabilityDigest: d}}
	}
	account := &core.ServiceAccount{ObjectMeta: metadata(name, p.ControlNamespace), AutomountServiceAccountToken: ptr(false)}
	var raw []runtime.Object
	switch p.Actor {
	case WorkspaceTransferActor:
		raw, e = WorkspacePhaseAccessObjects(p.Workspace, p.ControlNamespace, name)
	case WorkspaceAgentActor:
		raw, e = WorkspaceAgentAccessObjects(p.Workspace, p.ControlNamespace, name)
	case WorkspaceReclaimActor:
		raw, e = WorkspaceReclaimAccessObjects(p.Workspace, p.Bound, p.ControlNamespace, name)
	}
	if e != nil {
		return nil, e
	}
	// Create account and roles before bindings. A durable factory must
	// independently fence and record each object. This order does not grant
	// the controller a credential nor imply external create happened.
	objs := []runtime.Object{account}
	var bindings []runtime.Object
	for _, o := range raw {
		switch v := o.(type) {
		case *rbac.Role:
			v.ObjectMeta = metadata(name, p.Workspace.Namespace)
			if p.Mode == WorkspaceCleanupCapability {
				var rules []rbac.PolicyRule
				for _, rule := range v.Rules {
					// The reviewed roles use standalone create rules;
					// explicitly strip create even if a future role groups verbs.
					var verbs []string
					for _, verb := range rule.Verbs {
						if verb != "create" {
							verbs = append(verbs, verb)
						}
					}
					if len(verbs) > 0 {
						rule.Verbs = verbs
						rules = append(rules, rule)
					}
				}
				v.Rules = rules
			}
			objs = append(objs, v)
		case *rbac.RoleBinding:
			v.ObjectMeta = metadata(name, p.Workspace.Namespace)
			v.RoleRef.Name = name
			bindings = append(bindings, v)
		case *rbac.ClusterRole:
			if p.Actor != WorkspaceReclaimActor {
				return nil, ErrUncertain
			}
			v.ObjectMeta = metadata(name+"-reader", "")
			objs = append(objs, v)
		case *rbac.ClusterRoleBinding:
			if p.Actor != WorkspaceReclaimActor {
				return nil, ErrUncertain
			}
			v.ObjectMeta = metadata(name+"-reader", "")
			v.RoleRef.Name = name + "-reader"
			bindings = append(bindings, v)
		default:
			return nil, ErrUncertain
		}
	}
	return append(objs, bindings...), nil
}

// WorkspaceCapabilityObjectReceipt pins the actual API identity of each
// object. Resource versions are required during observation but are not part of
// durable identity because Kubernetes may advance them; cleanup must read
// the current version and use exact UID/resource-version preconditions. No bearer token or private credential is stored here.
type WorkspaceCapabilityObjectReceipt struct {
	Kind, Namespace, Name string
	UID                   types.UID
}
type WorkspaceCapabilityReceipt struct {
	PlanDigest string
	Objects    []WorkspaceCapabilityObjectReceipt
}

func capabilityKind(o runtime.Object) string {
	switch o.(type) {
	case *core.ServiceAccount:
		return "ServiceAccount"
	case *rbac.Role:
		return "Role"
	case *rbac.RoleBinding:
		return "RoleBinding"
	case *rbac.ClusterRole:
		return "ClusterRole"
	case *rbac.ClusterRoleBinding:
		return "ClusterRoleBinding"
	default:
		return ""
	}
}
func capabilitySpecEqual(want, got runtime.Object) bool {
	switch w := want.(type) {
	case *core.ServiceAccount:
		g, ok := got.(*core.ServiceAccount)
		return ok && g.AutomountServiceAccountToken != nil && !*g.AutomountServiceAccountToken && len(g.Secrets) == 0 && len(g.ImagePullSecrets) == 0
	case *rbac.Role:
		g, ok := got.(*rbac.Role)
		return ok && apiequality.Semantic.DeepEqual(w.Rules, g.Rules)
	case *rbac.RoleBinding:
		g, ok := got.(*rbac.RoleBinding)
		return ok && g.RoleRef == w.RoleRef && apiequality.Semantic.DeepEqual(w.Subjects, g.Subjects)
	case *rbac.ClusterRole:
		g, ok := got.(*rbac.ClusterRole)
		return ok && g.AggregationRule == nil && apiequality.Semantic.DeepEqual(w.Rules, g.Rules)
	case *rbac.ClusterRoleBinding:
		g, ok := got.(*rbac.ClusterRoleBinding)
		return ok && g.RoleRef == w.RoleRef && apiequality.Semantic.DeepEqual(w.Subjects, g.Subjects)
	default:
		return false
	}
}
func capabilityMeta(o runtime.Object) (meta.Object, bool) {
	m, ok := o.(meta.Object)
	return m, ok
}

// ObserveCapability verifies exact concrete objects independently fetched
// from Kubernetes. No arbitrary extra subjects, rules, legacy token Secret,
// owner reference, finalizer, controller annotation or name substitution is
// accepted. RBAC is additive; the trusted factory must additionally verify
// the dedicated namespace and absence of unrelated grants before issuing
// any token. This receipt is not itself proof of effective authorization.
func (p WorkspaceCapabilityPlan) ObserveCapability(actual []runtime.Object) (WorkspaceCapabilityReceipt, error) {
	var zero WorkspaceCapabilityReceipt
	d, e := p.Digest()
	if e != nil {
		return zero, e
	}
	expected, e := p.Objects()
	if e != nil || len(actual) != len(expected) {
		return zero, ErrUncertain
	}
	out := WorkspaceCapabilityReceipt{PlanDigest: d}
	seen := map[types.UID]bool{}
	for i, w := range expected {
		g := actual[i]
		wm, wok := capabilityMeta(w)
		gm, gok := capabilityMeta(g)
		kind := capabilityKind(w)
		if !wok || !gok || kind == "" || capabilityKind(g) != kind || reflect.ValueOf(g).IsNil() || gm.GetName() != wm.GetName() || gm.GetNamespace() != wm.GetNamespace() ||
			gm.GetUID() == "" || gm.GetResourceVersion() == "" || seen[gm.GetUID()] || gm.GetDeletionTimestamp() != nil || len(gm.GetFinalizers()) != 0 || len(gm.GetOwnerReferences()) != 0 ||
			!reflect.DeepEqual(gm.GetLabels(), wm.GetLabels()) || !reflect.DeepEqual(gm.GetAnnotations(), wm.GetAnnotations()) || !capabilitySpecEqual(w, g) {
			return zero, fmt.Errorf("%w: capability object %s identity or spec", ErrUncertain, kind)
		}
		seen[gm.GetUID()] = true
		out.Objects = append(out.Objects, WorkspaceCapabilityObjectReceipt{Kind: kind, Namespace: gm.GetNamespace(), Name: gm.GetName(), UID: gm.GetUID()})
	}
	return out, nil
}

// MatchesCapability refuses any replacement object even if the new
// object has identical desired rules. The receipt is supplied by the
// trusted durable journal; it is not user input or token proof.
func (p WorkspaceCapabilityPlan) MatchesCapability(receipt WorkspaceCapabilityReceipt, actual []runtime.Object) error {
	got, e := p.ObserveCapability(actual)
	if e != nil {
		return e
	}
	if !reflect.DeepEqual(got, receipt) {
		return ErrUncertain
	}
	return nil
}
