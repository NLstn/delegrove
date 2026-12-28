package kubernetes

import (
	"context"
	"fmt"
	"time"

	authentication "k8s.io/api/authentication/v1"
	authorization "k8s.io/api/authorization/v1"
	core "k8s.io/api/core/v1"
	rbac "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	authclient "k8s.io/client-go/kubernetes/typed/authorization/v1"
	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"
	rbacclient "k8s.io/client-go/kubernetes/typed/rbac/v1"
)

// WorkspaceCapabilityProvider is a TRUSTED authorization-object controller.
// These management clients are never passed to a runner or queue worker.
// The caller supplies an independent journal/advisory guard for every
// operation. A capability plan alone is not permission to contact Kubernetes.
// There is no production token issuer or deployment wiring in this provider.
type WorkspaceCapabilityProvider struct {
	Core          coreclient.CoreV1Interface
	RBAC          rbacclient.RbacV1Interface
	Authorization authclient.AuthorizationV1Interface
}

func (a WorkspaceCapabilityProvider) checkCapability(ctx context.Context, p WorkspaceCapabilityPlan, guard PhaseGuard) error {
	if a.Core == nil || a.RBAC == nil || guard == nil || !p.Valid() {
		return ErrUncertain
	}
	if e := guard(ctx); e != nil {
		return e
	}
	control, e := a.Core.Namespaces().Get(ctx, p.ControlNamespace, meta.GetOptions{})
	if e != nil || p.ValidateControlNamespace(control) != nil {
		return ErrUncertain
	}
	sandbox, e := a.Core.Namespaces().Get(ctx, p.Workspace.Namespace, meta.GetOptions{})
	if e != nil || sandbox == nil || sandbox.UID != p.Workspace.NamespaceUID || sandbox.Name != p.Workspace.Namespace || sandbox.DeletionTimestamp != nil || sandbox.Status.Phase != core.NamespaceActive {
		return ErrUncertain
	}
	return guard(ctx)
}

func (a WorkspaceCapabilityProvider) getCapabilityObject(ctx context.Context, want WorkspaceCapabilityObjectReceipt) (runtime.Object, error) {
	switch want.Kind {
	case "ServiceAccount":
		return a.Core.ServiceAccounts(want.Namespace).Get(ctx, want.Name, meta.GetOptions{})
	case "Role":
		return a.RBAC.Roles(want.Namespace).Get(ctx, want.Name, meta.GetOptions{})
	case "RoleBinding":
		return a.RBAC.RoleBindings(want.Namespace).Get(ctx, want.Name, meta.GetOptions{})
	case "ClusterRole":
		return a.RBAC.ClusterRoles().Get(ctx, want.Name, meta.GetOptions{})
	case "ClusterRoleBinding":
		return a.RBAC.ClusterRoleBindings().Get(ctx, want.Name, meta.GetOptions{})
	default:
		return nil, ErrUncertain
	}
}
func (a WorkspaceCapabilityProvider) createCapabilityObject(ctx context.Context, want runtime.Object) (runtime.Object, error) {
	switch v := want.(type) {
	case *core.ServiceAccount:
		return a.Core.ServiceAccounts(v.Namespace).Create(ctx, v, meta.CreateOptions{})
	case *rbac.Role:
		return a.RBAC.Roles(v.Namespace).Create(ctx, v, meta.CreateOptions{})
	case *rbac.RoleBinding:
		return a.RBAC.RoleBindings(v.Namespace).Create(ctx, v, meta.CreateOptions{})
	case *rbac.ClusterRole:
		return a.RBAC.ClusterRoles().Create(ctx, v, meta.CreateOptions{})
	case *rbac.ClusterRoleBinding:
		return a.RBAC.ClusterRoleBindings().Create(ctx, v, meta.CreateOptions{})
	default:
		return nil, ErrUncertain
	}
}

func (a WorkspaceCapabilityProvider) deleteCapabilityObject(ctx context.Context, want WorkspaceCapabilityObjectReceipt, opts meta.DeleteOptions) error {
	switch want.Kind {
	case "ServiceAccount":
		return a.Core.ServiceAccounts(want.Namespace).Delete(ctx, want.Name, opts)
	case "Role":
		return a.RBAC.Roles(want.Namespace).Delete(ctx, want.Name, opts)
	case "RoleBinding":
		return a.RBAC.RoleBindings(want.Namespace).Delete(ctx, want.Name, opts)
	case "ClusterRole":
		return a.RBAC.ClusterRoles().Delete(ctx, want.Name, opts)
	case "ClusterRoleBinding":
		return a.RBAC.ClusterRoleBindings().Delete(ctx, want.Name, opts)
	default:
		return ErrUncertain
	}
}

// CreateCapabilityObject must be invoked once following durable create
// intent. AlreadyExists or a lost response remains uncertain; the caller
// can only read the original exact name and validate its admission.
func (a WorkspaceCapabilityProvider) CreateCapabilityObject(ctx context.Context, p WorkspaceCapabilityPlan, index int, guard PhaseGuard) (WorkspaceCapabilityObjectReceipt, error) {
	var zero WorkspaceCapabilityObjectReceipt
	expected, e := p.Objects()
	if e != nil || index < 0 || index >= len(expected) {
		return zero, ErrUncertain
	}
	if e = a.checkCapability(ctx, p, guard); e != nil {
		return zero, e
	}
	actual, e := a.createCapabilityObject(ctx, expected[index])
	if e != nil {
		return zero, ErrUncertain
	}
	got, e := p.ObserveCapabilityObject(index, actual)
	if e != nil {
		return zero, e
	}
	return got, a.checkCapability(ctx, p, guard)
}

// RecoverCapabilityObject reads only a durable prior create intent. A
// missing or replaced object is not proof that its create never happened.
func (a WorkspaceCapabilityProvider) RecoverCapabilityObject(ctx context.Context, p WorkspaceCapabilityPlan, index int, guard PhaseGuard) (WorkspaceCapabilityObjectReceipt, error) {
	var zero WorkspaceCapabilityObjectReceipt
	expected, e := p.ExpectedCapabilityObjects()
	if e != nil || index < 0 || index >= len(expected) {
		return zero, ErrUncertain
	}
	if e = a.checkCapability(ctx, p, guard); e != nil {
		return zero, e
	}
	actual, e := a.getCapabilityObject(ctx, expected[index])
	if e != nil {
		return zero, ErrUncertain
	}
	got, e := p.ObserveCapabilityObject(index, actual)
	if e != nil {
		return zero, e
	}
	return got, a.checkCapability(ctx, p, guard)
}

func (a WorkspaceCapabilityProvider) verifyCapabilityReceipt(ctx context.Context, p WorkspaceCapabilityPlan, receipt WorkspaceCapabilityReceipt, guard PhaseGuard) error {
	if e := a.checkCapability(ctx, p, guard); e != nil {
		return e
	}
	expected, e := p.ExpectedCapabilityObjects()
	if e != nil || len(expected) != len(receipt.Objects) {
		return ErrUncertain
	}
	actual := make([]runtime.Object, 0, len(expected))
	for _, want := range expected {
		o, e := a.getCapabilityObject(ctx, want)
		if e != nil {
			return ErrUncertain
		}
		actual = append(actual, o)
	}
	if e = p.MatchesCapability(receipt, actual); e != nil {
		return e
	}
	return a.checkCapability(ctx, p, guard)
}

// WorkspaceCapabilityToken is transient and intentionally refuses JSON
// serialization of the bearer value. Never log or store it; only its
// expiry is recorded by the trusted factory's journal.
type WorkspaceCapabilityToken struct {
	bearer     string
	planDigest string
	ExpiresAt  time.Time
}

// BearerToken is only for constructing the trusted, scoped API client.
func (t WorkspaceCapabilityToken) BearerToken() string { return t.bearer }
func (t WorkspaceCapabilityToken) String() string      { return "[redacted capability token]" }
func (t WorkspaceCapabilityToken) GoString() string    { return t.String() }

// IssueCapabilityToken is one-shot after persisted token intent and exact
// object observation. The operator must pin the Kubernetes API audience.
// Never reissue this generation after an ambiguous response; revoke it.
func (a WorkspaceCapabilityProvider) IssueCapabilityToken(ctx context.Context, p WorkspaceCapabilityPlan, receipt WorkspaceCapabilityReceipt, audience string, guard PhaseGuard) (WorkspaceCapabilityToken, error) {
	var zero WorkspaceCapabilityToken
	if audience == "" || len(audience) > 512 {
		return zero, ErrUncertain
	}
	if e := a.verifyCapabilityReceipt(ctx, p, receipt, guard); e != nil {
		return zero, e
	}
	name, e := p.Name()
	if e != nil {
		return zero, e
	}
	token, e := a.Core.ServiceAccounts(p.ControlNamespace).CreateToken(ctx, name, &authentication.TokenRequest{Spec: authentication.TokenRequestSpec{Audiences: []string{audience}, ExpirationSeconds: ptr(int64(600))}}, meta.CreateOptions{})
	if e != nil || token == nil || !validCapabilityBearer(token.Status.Token) || !token.Status.ExpirationTimestamp.After(time.Now()) || token.Status.ExpirationTimestamp.After(time.Now().Add(11*time.Minute)) {
		return zero, ErrUncertain
	}
	if e = a.verifyCapabilityReceipt(ctx, p, receipt, guard); e != nil {
		return zero, e
	}
	d, e := p.Digest()
	if e != nil {
		return zero, e
	}
	return WorkspaceCapabilityToken{bearer: token.Status.Token, planDigest: d, ExpiresAt: token.Status.ExpirationTimestamp.Time.UTC()}, nil
}

// ReconcileCapabilityRemoval is called after durable exact-UID delete
// intent. Only the original observed object is deletable. Positive
// absence is re-read; ambiguous transport errors hold the reservation.
func (a WorkspaceCapabilityProvider) ReconcileCapabilityRemoval(ctx context.Context, p WorkspaceCapabilityPlan, index int, receipt WorkspaceCapabilityObjectReceipt, guard PhaseGuard) (bool, error) {
	expected, e := p.ExpectedCapabilityObjects()
	if e != nil || index < 0 || index >= len(expected) || receipt.UID == "" {
		return false, ErrUncertain
	}
	identity := receipt
	identity.UID = ""
	if identity != expected[index] {
		return false, ErrUncertain
	}
	if e = a.checkCapability(ctx, p, guard); e != nil {
		return false, e
	}
	o, e := a.getCapabilityObject(ctx, identity)
	if apierrors.IsNotFound(e) {
		return true, a.checkCapability(ctx, p, guard)
	}
	if e != nil {
		return false, ErrUncertain
	}
	got, e := p.ObserveCapabilityObject(index, o)
	if e != nil || got != receipt {
		return false, ErrUncertain
	}
	m, ok := o.(meta.Object)
	if !ok {
		return false, ErrUncertain
	}
	uid, rv := m.GetUID(), m.GetResourceVersion()
	if e = a.checkCapability(ctx, p, guard); e != nil {
		return false, e
	}
	e = a.deleteCapabilityObject(ctx, identity, meta.DeleteOptions{Preconditions: &meta.Preconditions{UID: &uid, ResourceVersion: &rv}})
	if apierrors.IsConflict(e) {
		return false, nil
	}
	if e != nil && !apierrors.IsNotFound(e) {
		return false, ErrUncertain
	}
	if e = a.checkCapability(ctx, p, guard); e != nil {
		return false, e
	}
	o, e = a.getCapabilityObject(ctx, identity)
	if apierrors.IsNotFound(e) {
		return true, a.checkCapability(ctx, p, guard)
	}
	if e != nil {
		return false, ErrUncertain
	}
	got, e = p.ObserveCapabilityObject(index, o)
	if e != nil || got != receipt {
		return false, ErrUncertain
	}
	return false, nil
}

// CapabilityRevocationDigest binds the verifier's fixed negative-access
// witness to the exact durable capability object identities. The trusted
// broker must only persist this digest after actual VerifyRevocation.
func CapabilityRevocationDigest(p WorkspaceCapabilityPlan, ids []WorkspaceCapabilityObjectReceipt) (string, error) {
	expected, e := p.ExpectedCapabilityObjects()
	if e != nil || len(expected) != len(ids) {
		return "", ErrUncertain
	}
	for i, id := range ids {
		id.UID = ""
		if id != expected[i] {
			return "", ErrUncertain
		}
	}
	d, _ := p.Digest()
	return workspaceHash(struct {
		Version    int
		PlanDigest string
		Identities []WorkspaceCapabilityObjectReceipt
	}{1, d, ids})
}

// VerifyCapabilityRevocation independently observes absence and checks
// authorization for ALL previously granted rules against the retired
// ServiceAccount's exact identity. RBAC caches may converge later; return
// pending rather than presuming a delete made permissions disappear.
// The dedicated account namespace must have no unrelated users/grants.
func (a WorkspaceCapabilityProvider) VerifyCapabilityRevocation(ctx context.Context, p WorkspaceCapabilityPlan, ids []WorkspaceCapabilityObjectReceipt, guard PhaseGuard) (string, error) {
	d, e := CapabilityRevocationDigest(p, ids)
	if e != nil || a.Authorization == nil {
		return "", ErrUncertain
	}
	if e = a.checkCapability(ctx, p, guard); e != nil {
		return "", e
	}
	expected, e := p.ExpectedCapabilityObjects()
	if e != nil {
		return "", e
	}
	for _, want := range expected {
		_, e = a.getCapabilityObject(ctx, want)
		if !apierrors.IsNotFound(e) {
			return "", ErrUncertain
		}
	}
	objects, e := p.Objects()
	if e != nil {
		return "", e
	}
	name, _ := p.Name()
	user := "system:serviceaccount:" + p.ControlNamespace + ":" + name
	groups := []string{"system:serviceaccounts", "system:serviceaccounts:" + p.ControlNamespace, "system:authenticated"}
	for _, obj := range objects {
		var rules []rbac.PolicyRule
		var ns string
		switch v := obj.(type) {
		case *rbac.Role:
			rules, ns = v.Rules, v.Namespace
		case *rbac.ClusterRole:
			rules = v.Rules
		default:
			continue
		}
		for _, rule := range rules {
			names := rule.ResourceNames
			if len(names) == 0 {
				names = []string{""}
			}
			for _, group := range rule.APIGroups {
				for _, resource := range rule.Resources {
					for _, verb := range rule.Verbs {
						for _, n := range names {
							if e = a.checkCapability(ctx, p, guard); e != nil {
								return "", e
							}
							result, e := a.Authorization.SubjectAccessReviews().Create(ctx, &authorization.SubjectAccessReview{Spec: authorization.SubjectAccessReviewSpec{User: user, Groups: groups, ResourceAttributes: &authorization.ResourceAttributes{Verb: verb, Group: group, Resource: resource, Namespace: ns, Name: n}}}, meta.CreateOptions{})
							if e != nil || result == nil || result.Status.EvaluationError != "" {
								return "", ErrUncertain
							}
							if result.Status.Allowed {
								return "", fmt.Errorf("%w: retired capability still authorized", ErrUncertain)
							}
						}
					}
				}
			}
		}
	}
	if e = a.checkCapability(ctx, p, guard); e != nil {
		return "", e
	}
	for _, want := range expected {
		_, e = a.getCapabilityObject(ctx, want)
		if !apierrors.IsNotFound(e) {
			return "", ErrUncertain
		}
	}
	return d, a.checkCapability(ctx, p, guard)
}
