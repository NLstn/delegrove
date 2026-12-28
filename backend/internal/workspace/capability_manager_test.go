package workspace

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"gorm.io/gorm"
	authentication "k8s.io/api/authentication/v1"
	authorization "k8s.io/api/authorization/v1"
	core "k8s.io/api/core/v1"
	rbac "k8s.io/api/rbac/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	"k8s.io/apimachinery/pkg/types"
	authfake "k8s.io/client-go/kubernetes/typed/authorization/v1/fake"
	corefake "k8s.io/client-go/kubernetes/typed/core/v1/fake"
	rbacfake "k8s.io/client-go/kubernetes/typed/rbac/v1/fake"
	ktesting "k8s.io/client-go/testing"
)

type faultCapabilityProvider struct {
	kube.WorkspaceCapabilityProvider
	loseCreate, loseToken, loseDelete bool
	creates, tokens, deletes          int
}

func (p *faultCapabilityProvider) CreateCapabilityObject(ctx context.Context, plan kube.WorkspaceCapabilityPlan, i int, g kube.PhaseGuard) (kube.WorkspaceCapabilityObjectReceipt, error) {
	p.creates++
	id, e := p.WorkspaceCapabilityProvider.CreateCapabilityObject(ctx, plan, i, g)
	if e == nil && p.loseCreate {
		p.loseCreate = false
		return kube.WorkspaceCapabilityObjectReceipt{}, errors.New("lost create response")
	}
	return id, e
}
func (p *faultCapabilityProvider) IssueCapabilityToken(ctx context.Context, plan kube.WorkspaceCapabilityPlan, r kube.WorkspaceCapabilityReceipt, aud string, g kube.PhaseGuard) (kube.WorkspaceCapabilityToken, error) {
	p.tokens++
	token, e := p.WorkspaceCapabilityProvider.IssueCapabilityToken(ctx, plan, r, aud, g)
	if e == nil && p.loseToken {
		return kube.WorkspaceCapabilityToken{}, errors.New("lost token response")
	}
	return token, e
}
func (p *faultCapabilityProvider) ReconcileCapabilityRemoval(ctx context.Context, plan kube.WorkspaceCapabilityPlan, i int, id kube.WorkspaceCapabilityObjectReceipt, g kube.PhaseGuard) (bool, error) {
	done, e := p.WorkspaceCapabilityProvider.ReconcileCapabilityRemoval(ctx, plan, i, id, g)
	if done {
		p.deletes++
	}
	if e == nil && done && p.loseDelete {
		p.loseDelete = false
		return false, errors.New("lost deletion response")
	}
	return done, e
}
func managerProvider(t *testing.T, p kube.WorkspaceCapabilityPlan) (*faultCapabilityProvider, *corefake.FakeCoreV1) {
	t.Helper()
	control := &core.Namespace{ObjectMeta: meta.ObjectMeta{Name: p.ControlNamespace, UID: p.ControlNamespaceUID, Labels: map[string]string{"delegrove.io/workspace-control": "true"}}, Status: core.NamespaceStatus{Phase: core.NamespaceActive}}
	sandbox := &core.Namespace{ObjectMeta: meta.ObjectMeta{Name: p.Workspace.Namespace, UID: p.Workspace.NamespaceUID}, Status: core.NamespaceStatus{Phase: core.NamespaceActive}}
	scheme := runtime.NewScheme()
	ok(t, core.AddToScheme(scheme))
	ok(t, rbac.AddToScheme(scheme))
	ok(t, authentication.AddToScheme(scheme))
	ok(t, authorization.AddToScheme(scheme))
	tracker := ktesting.NewObjectTracker(scheme, serializer.NewCodecFactory(scheme).UniversalDecoder())
	ok(t, tracker.Add(control))
	ok(t, tracker.Add(sandbox))
	client := &ktesting.Fake{}
	client.AddReactor("*", "*", ktesting.ObjectReaction(tracker))
	coreAPI := &corefake.FakeCoreV1{Fake: client}
	rbacAPI := &rbacfake.FakeRbacV1{Fake: client}
	authAPI := &authfake.FakeAuthorizationV1{Fake: client}
	client.PrependReactor("create", "*", func(a ktesting.Action) (bool, runtime.Object, error) {
		c, ok := a.(ktesting.CreateAction)
		if !ok {
			return false, nil, nil
		}
		switch request := c.GetObject().(type) {
		case *authentication.TokenRequest:
			if a.GetSubresource() != "token" || len(request.Spec.Audiences) != 1 || request.Spec.Audiences[0] != "fixture-api" || request.Spec.ExpirationSeconds == nil || *request.Spec.ExpirationSeconds != 600 {
				return true, nil, errors.New("unsafe token request")
			}
			return true, &authentication.TokenRequest{Status: authentication.TokenRequestStatus{Token: "synthetic-private-token", ExpirationTimestamp: meta.NewTime(time.Now().Add(10 * time.Minute))}}, nil
		case *authorization.SubjectAccessReview:
			bindings, e := tracker.List(rbac.SchemeGroupVersion.WithResource("rolebindings"), rbac.SchemeGroupVersion.WithKind("RoleBinding"), p.Workspace.Namespace)
			if e != nil {
				return true, nil, e
			}
			// A still-existing binding means negative-access witness is
			// deliberately withheld by this synthetic authorizer.
			return true, &authorization.SubjectAccessReview{Status: authorization.SubjectAccessReviewStatus{Allowed: len(bindings.(*rbac.RoleBindingList).Items) != 0}}, nil
		default:
			m, ok := c.GetObject().(meta.Object)
			if ok {
				m.SetUID(types.UID(uuid.NewString()))
				m.SetResourceVersion("1")
			}
			return false, nil, nil
		}
	})
	return &faultCapabilityProvider{WorkspaceCapabilityProvider: kube.WorkspaceCapabilityProvider{Core: coreAPI, RBAC: rbacAPI, Authorization: authAPI}, loseCreate: true, loseDelete: true}, coreAPI
}
func TestWorkspaceCapabilityManagerLostResponses(t *testing.T) {
	for _, lostToken := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "lost-token"}[lostToken], func(t *testing.T) {
			testDatabases(t, func(t *testing.T, db *gorm.DB) {
				f := makeFixture(t, db)
				f.allocate()
				p := capabilityPlan(f, kube.WorkspaceTransferActor, kube.WorkspaceLaunchCapability)
				d := grantDigestForTest(t, p)
				provider, client := managerProvider(t, p)
				provider.loseToken = lostToken
				m := CapabilityManager{Journal: f.j, Provider: provider, Audience: "fixture-api"}
				guard := func(context.Context) error { return nil }
				if got, e := m.ProvisionStep(f.ctx, f.ref, p, guard); e == nil || got.Ready || provider.creates != 1 {
					t.Fatal("lost create not held", e)
				}
				// Exact recovery, then role and binding creation. No re-create.
				for i := 0; i < 3; i++ {
					if got, e := m.ProvisionStep(f.ctx, f.ref, p, guard); e != nil || got.Ready {
						t.Fatal("object recovery", i, e)
					}
				}
				if provider.creates != 3 {
					t.Fatal("duplicate account or role created")
				}
				got, e := m.ProvisionStep(f.ctx, f.ref, p, guard)
				if lostToken {
					if e == nil || got.Ready {
						t.Fatal("lost token accepted")
					}
				} else {
					if e != nil || !got.Ready || got.Token.BearerToken() != "synthetic-private-token" {
						t.Fatal("missing handoff", e)
					}
					b, e := json.Marshal(got)
					if e != nil || strings.Contains(string(b), "synthetic-private-token") {
						t.Fatal("token serialized")
					}
				}
				if _, e = m.ProvisionStep(f.ctx, f.ref, p, guard); e == nil || provider.tokens != 1 {
					t.Fatal("token reissued", e)
				}
				var row model.WorkspaceCapabilityGrant
				ok(t, db.Take(&row, "digest = ?", d).Error)
				raw, e := json.Marshal(row)
				if e != nil || strings.Contains(string(raw), "synthetic-private-token") {
					t.Fatal("token persisted")
				}
				// Revoke works with no token or audience configuration;
				// recovering the original exact UID is sufficient.
				m.Audience = ""
				if done, e := m.RevokeStep(f.ctx, f.ref, d, guard); done || e == nil {
					t.Fatal("lost delete not held", e)
				}
				for i := 0; i < 3; i++ {
					if done, e := m.RevokeStep(f.ctx, f.ref, d, guard); done || e != nil {
						t.Fatal("delete recovery", i, e)
					}
				}
				if done, e := m.RevokeStep(f.ctx, f.ref, d, guard); !done || e != nil {
					t.Fatal("negative witness", e)
				}
				if done, e := m.RevokeStep(f.ctx, f.ref, d, guard); !done || e != nil {
					t.Fatal("revocation not idempotent", e)
				}
				if sas, e := client.ServiceAccounts(p.ControlNamespace).List(f.ctx, meta.ListOptions{}); e != nil || len(sas.Items) != 0 {
					t.Fatal("account leaked", e)
				}
			})
		})
	}
}
