package broker

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

type capabilityAuthorityFixture struct {
	ref   workspace.Ref
	plan  kube.WorkspaceCapabilityPlan
	calls atomic.Int32
}

func (a *capabilityAuthorityFixture) AcquireStep(ctx context.Context, r workspace.Ref, actor, mode string) (workspace.CapabilityControllerResult, error) {
	if r != a.ref || actor != a.plan.Actor || mode != a.plan.Mode {
		return workspace.CapabilityControllerResult{}, workspace.ErrStale
	}
	calls := a.calls.Add(1)
	d, e := a.plan.Digest()
	if e != nil {
		return workspace.CapabilityControllerResult{}, e
	}
	switch calls {
	case 1:
		return workspace.CapabilityControllerResult{Plan: a.plan}, nil
	case 2:
		// Regression: a guarded provider step can exceed the old
		// generic 10-second budget, without requiring a second token.
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) <= 11*time.Second || time.Until(deadline) > workspaceCapabilityStepTimeout {
			return workspace.CapabilityControllerResult{}, workspace.ErrUncertain
		}
		timer := time.NewTimer(11 * time.Second)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return workspace.CapabilityControllerResult{}, ctx.Err()
		case <-timer.C:
		}
		t, e := kube.AcceptWorkspaceCapabilityHandoff(a.plan, d, "synthetic-capability", time.Now().Add(time.Minute))
		return workspace.CapabilityControllerResult{Plan: a.plan, Ready: true, Token: t}, e
	default:
		return workspace.CapabilityControllerResult{RetireDigest: d}, nil
	}
}
func (a *capabilityAuthorityFixture) Active(_ context.Context, r workspace.Ref) ([]workspace.ActiveCapability, error) {
	if r != a.ref {
		return nil, workspace.ErrStale
	}
	if a.calls.Load() == 0 {
		return []workspace.ActiveCapability{}, nil
	}
	d, e := a.plan.Digest()
	if e != nil {
		return nil, e
	}
	return []workspace.ActiveCapability{{Actor: a.plan.Actor, Digest: d, Mode: a.plan.Mode, HolderID: r.HolderID, Fence: r.Fence, Generation: a.plan.Generation}}, nil
}
func (a *capabilityAuthorityFixture) RetireStep(_ context.Context, r workspace.Ref, actor, digest string) (bool, error) {
	d, e := a.plan.Digest()
	if e != nil || r != a.ref || actor != a.plan.Actor || digest != d {
		return false, workspace.ErrStale
	}
	return true, nil
}

func TestWorkspaceCapabilityPrivateControllerTLS(t *testing.T) {
	ref := workspace.Ref{ExecutionID: uuid.New(), SessionID: uuid.New(), HolderID: uuid.New(), Fence: 1, Binding: "sha256:" + strings.Repeat("a", 64)}
	p := kube.WorkspacePlan{Namespace: "delegrove-sandbox-capability-fixture", NamespaceUID: types.UID(uuid.NewString()), ExecutionID: ref.ExecutionID, LaunchFence: ref.Fence, SizeMiB: 64, Storage: kube.WorkspaceStorage{ClassName: "fixture-csi", ClassUID: types.UID(uuid.NewString()), ClassDigest: strings.Repeat("a", 64), DriverName: "fixture.csi.example", DriverUID: types.UID(uuid.NewString()), DriverDigest: strings.Repeat("b", 64), Filesystem: "ext4", MaxMiB: 4096}}
	pd, e := p.Digest()
	combinedMust(t, e)
	b := kube.BoundWorkspace{Claim: kube.ClaimReceipt{Name: p.ClaimName(), UID: types.UID(uuid.NewString()), PlanDigest: pd}, PVName: "fixture-pv", PVUID: types.UID(uuid.NewString()), VolumeDigest: strings.Repeat("c", 64)}
	plan := kube.WorkspaceCapabilityPlan{Workspace: p, Bound: b, HolderID: ref.HolderID, Fence: ref.Fence, ControlNamespace: "delegrove-workspace-control-fixture", ControlNamespaceUID: types.UID(uuid.NewString()), Generation: 1, Actor: kube.WorkspaceTransferActor, Mode: kube.WorkspaceLaunchCapability}
	d, e := plan.Digest()
	combinedMust(t, e)
	authority := &capabilityAuthorityFixture{ref: ref, plan: plan}
	issuer, other := makeWorkloadCA(t), makeWorkloadCA(t)
	h, e := workspaceCapabilityHandler(issuer.cert, authority)
	combinedMust(t, e)
	server := httptest.NewUnstartedServer(h)
	clientCAs := issuer.pool.Clone()
	clientCAs.AddCert(other.cert)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCAs}
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer synthetic-capability" || r.URL.Path != "/api/v1/namespaces/"+p.Namespace+"/pods/expected" {
			t.Error("wrong Kubernetes token or target")
			w.WriteHeader(403)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(core.Pod{TypeMeta: meta.TypeMeta{APIVersion: "v1", Kind: "Pod"}, ObjectMeta: meta.ObjectMeta{Name: "expected", Namespace: p.Namespace}})
	}))
	defer api.Close()
	apiCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw})
	client := func(c workloadCA, holder uuid.UUID) *WorkspaceCapabilityControllerClient {
		cc, e := NewControllerClient(server.URL, roots, issuer.pool, controllerCredential(t, c, ref.Binding, holder))
		combinedMust(t, e)
		t.Cleanup(cc.Close)
		out, e := NewWorkspaceCapabilityControllerClient(cc, api.URL, apiCA, plan.ControlNamespace, plan.ControlNamespaceUID)
		combinedMust(t, e)
		t.Cleanup(out.Close)
		if out.http == cc.http || out.http.Timeout != workspaceCapabilityHTTPTimeout || cc.http.Timeout >= out.http.Timeout || out.http.Transport.(*http.Transport).ResponseHeaderTimeout != workspaceCapabilityHTTPTimeout {
			t.Fatal("capability-specific deadline not isolated from generic controller")
		}
		return out
	}
	good := client(issuer, ref.HolderID)
	wrongHolder := client(issuer, uuid.New())
	wrongIssuer := client(other, ref.HolderID)
	for _, c := range []*WorkspaceCapabilityControllerClient{wrongHolder, wrongIssuer} {
		if _, e = c.Acquire(t.Context(), ref, p, b, plan.Actor, plan.Mode); e == nil {
			t.Fatal("untrusted controller accepted")
		}
	}
	bad := ref
	bad.Fence++
	if _, e = good.Acquire(t.Context(), bad, p, b, plan.Actor, plan.Mode); e == nil {
		t.Fatal("wrong fence accepted")
	}
	req, e := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+workspaceAcquireCapabilityPath, bytes.NewBufferString(`{"execution_id":"`+ref.ExecutionID.String()+`","session_id":"`+ref.SessionID.String()+`","fence":1,"actor":"transfer","mode":"launch","holder_id":"other"}`))
	combinedMust(t, e)
	req.Header.Set("Content-Type", "application/json")
	response, e := good.controller.http.Do(req)
	combinedMust(t, e)
	response.Body.Close()
	if response.StatusCode != http.StatusBadRequest || authority.calls.Load() != 0 {
		t.Fatal("caller-supplied holder was not rejected")
	}
	active, e := good.Active(t.Context(), ref)
	combinedMust(t, e)
	if len(active) != 0 {
		t.Fatal("unexpected active grant")
	}
	if _, e = wrongHolder.Active(t.Context(), ref); e == nil {
		t.Fatal("foreign holder read active grant pointers")
	}
	pending, e := good.Acquire(t.Context(), ref, p, b, plan.Actor, plan.Mode)
	combinedMust(t, e)
	if pending.Plan != plan || pending.Client != nil || pending.RetireDigest != "" {
		t.Fatal("wrong pending result")
	}
	acquired, e := good.Acquire(t.Context(), ref, p, b, plan.Actor, plan.Mode)
	combinedMust(t, e)
	if acquired.Plan != plan || acquired.Client == nil || !acquired.ExpiresAt.After(time.Now()) {
		t.Fatal("missing verified client")
	}
	defer acquired.Client.Close()
	pods, _, e := acquired.Client.Phase(plan)
	combinedMust(t, e)
	got, e := pods.Get(t.Context(), "expected", meta.GetOptions{})
	combinedMust(t, e)
	if got.Name != "expected" {
		t.Fatal("wrong API response")
	}
	active, e = good.Active(t.Context(), ref)
	combinedMust(t, e)
	if len(active) != 1 || active[0].Digest != d || active[0].Actor != plan.Actor {
		t.Fatal("incorrect active grant pointer")
	}
	again, e := good.Acquire(t.Context(), ref, p, b, plan.Actor, plan.Mode)
	combinedMust(t, e)
	if again.RetireDigest != d || again.Client != nil {
		t.Fatal("token handoff replayed")
	}
	if done, e := good.Retire(t.Context(), ref, plan.Actor, d); !done || e != nil {
		t.Fatal("retirement acknowledgement", e)
	}
	// A matching TLS server response still has to match the worker's own
	// independently pinned bound volume and control namespace.
	authority.calls.Store(0)
	foreignBound := b
	foreignBound.PVUID = types.UID(uuid.NewString())
	if _, e = good.Acquire(t.Context(), ref, p, foreignBound, plan.Actor, plan.Mode); e == nil {
		t.Fatal("foreign bound plan accepted")
	}
}
