package leaseworker

import (
	"context"
	"errors"
	"net"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	sb "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	core "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	node "k8s.io/api/node/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"
	netclient "k8s.io/client-go/kubernetes/typed/networking/v1"
	nodeclient "k8s.io/client-go/kubernetes/typed/node/v1"
	schedulingclient "k8s.io/client-go/kubernetes/typed/scheduling/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

// This optional combined fixture targets a temporary PostgreSQL schema and a
// separate loopback-only TLS envtest API server with NO nodes. The terminal
// container status is injected by the synthetic admin fixture, not runtime
// evidence; this checks the real provider/API/DB identity and recovery path.
func TestExternalProviderAPIServer(t *testing.T) {
	path := os.Getenv("DELEGROVE_TEST_KUBECONFIG")
	if path == "" {
		t.Skip("no disposable envtest API server")
	}
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(&clientcmd.ClientConfigLoadingRules{ExplicitPath: path}, &clientcmd.ConfigOverrides{CurrentContext: "delegrove-local-envtest"}).ClientConfig()
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(cfg.Host)
	if err != nil || u.Scheme != "https" || net.ParseIP(u.Hostname()) == nil || !net.ParseIP(u.Hostname()).IsLoopback() || cfg.TLSClientConfig.Insecure {
		t.Fatal("only disposable TLS loopback API server allowed")
	}
	cfg.Timeout = 10 * time.Second
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	c, err := coreclient.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	n, err := netclient.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r, err := nodeclient.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	pcclient, err := schedulingclient.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := c.Nodes().List(ctx, meta.ListOptions{})
	if err != nil || len(nodes.Items) != 0 {
		t.Fatal("expected node-free fixture", err)
	}
	db, _ := pgDB(t)
	f := newFixture(t, db)
	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	p := sb.Policy{Namespace: "delegrove-sandbox-" + suffix, RuntimeClass: "delegrove-gvisor-" + suffix, Handler: "runsc", Pool: "fixture",
		ProbeImage: "registry.example.test/delegrove/probe@sha256:" + strings.Repeat("a", 64), PIDLimit: 64}
	ns, err := c.Namespaces().Create(ctx, p.NamespaceObject(), meta.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	sa, err := c.ServiceAccounts(p.Namespace).Create(ctx, p.WorkloadAccount(), meta.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, np := range p.NetworkPolicies() {
		if _, err = n.NetworkPolicies(p.Namespace).Create(ctx, np, meta.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	rc, err := r.RuntimeClasses().Create(ctx, &node.RuntimeClass{ObjectMeta: meta.ObjectMeta{Name: p.RuntimeClass}, Handler: p.Handler,
		Scheduling: &node.Scheduling{NodeSelector: map[string]string{sb.PoolLabel: p.Pool}}}, meta.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pc, err := pcclient.PriorityClasses().Create(ctx, p.PriorityClass(), meta.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ps, err := n.NetworkPolicies(p.Namespace).List(ctx, meta.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err = p.CheckStatic(ns, sa, ps.Items, rc, pc); err != nil {
		t.Fatal(err)
	}
	controller, err := sb.NewController(c.Pods(p.Namespace), p, rc)
	if err != nil {
		t.Fatal(err)
	}
	if err = rest.LoadTLSFiles(cfg); err != nil {
		t.Fatal(err)
	}
	binding, err := sb.InstallationBinding(p, string(ns.UID), cfg.CAData)
	if err != nil {
		t.Fatal(err)
	}
	session, execution := f.queueBoundProbe(t, "actual API and ledger fixture", binding)
	provider := kubernetesProbeProvider{binding: binding, controller: controller, installation: sb.InstallationReader{Namespaces: c.Namespaces(), ServiceAccounts: c.ServiceAccounts(p.Namespace), NetworkPolicies: n.NetworkPolicies(p.Namespace), RuntimeClasses: r.RuntimeClasses(), PriorityClasses: pcclient.PriorityClasses()}}
	a, b := externalStoreBound(t, db, binding), externalStoreBound(t, db, binding)
	cl, g := claimExternal(t, a)
	defer g.Close()
	plan, err := provider.plan(ctx, cl)
	if err != nil {
		t.Fatal(err)
	}
	if err = a.planExternal(ctx, cl, plan); err != nil {
		t.Fatal(err)
	}
	if err = a.createExternalIntent(ctx, cl); err != nil {
		t.Fatal(err)
	}
	row, err := a.inspectExternal(ctx, cl)
	if err != nil {
		t.Fatal(err)
	}
	extra, err := n.NetworkPolicies(p.Namespace).Create(ctx, &netv1.NetworkPolicy{ObjectMeta: meta.ObjectMeta{Name: "unexpected", Namespace: p.Namespace}, Spec: netv1.NetworkPolicySpec{PodSelector: meta.LabelSelector{}, PolicyTypes: []netv1.PolicyType{netv1.PolicyTypeEgress}, Egress: []netv1.NetworkPolicyEgressRule{{}}}}, meta.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = provider.verifyPlan(ctx, cl, row); !errors.Is(err, ErrExternalUncertain) {
		t.Fatal("policy drift accepted before launch")
	}
	if err = n.NetworkPolicies(p.Namespace).Delete(ctx, extra.Name, meta.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	id, err := provider.prepare(ctx, cl, row)
	if err != nil {
		t.Fatal(err)
	}
	// Verify read-only gated adoption against the real API without a second create.
	adopted, err := provider.adopt(ctx, cl, row)
	if err != nil || adopted != id {
		t.Fatal("exact adoption", err)
	}
	if err = a.bindExternalUID(ctx, cl, id); err != nil {
		t.Fatal(err)
	}
	if err = a.activateExternalIntent(ctx, cl, id); err != nil {
		t.Fatal(err)
	}
	row, err = a.inspectExternal(ctx, cl)
	if err != nil {
		t.Fatal(err)
	}
	if err = provider.activate(ctx, cl, row); err != nil {
		t.Fatal(err)
	}
	if err = a.recordExternalActivation(ctx, cl, id); err != nil {
		t.Fatal(err)
	}
	// Namespace UID is part of every provider operation.
	wrong := *row
	wrong.NamespaceUID = uuid.NewString()
	if _, err = provider.observe(ctx, &wrong); !errors.Is(err, ErrExternalUncertain) {
		t.Fatal("namespace incarnation mismatch accepted")
	}
	if _, err = provider.cleanup(ctx, row); !errors.Is(err, ErrExternalUncertain) {
		t.Fatal("cleanup without durable observation")
	}
	// Inject explicit synthetic terminal status; there is no scheduler or
	// node, so this cannot be mistaken for live Kubernetes isolation proof.
	pod, err := c.Pods(p.Namespace).Get(ctx, id.Name, meta.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	now := meta.Now()
	pod.Status.Phase = core.PodSucceeded
	pod.Status.ContainerStatuses = []core.ContainerStatus{{Name: "probe", ContainerID: "synthetic://fixture",
		State: core.ContainerState{Terminated: &core.ContainerStateTerminated{ContainerID: "synthetic://fixture", StartedAt: meta.NewTime(now.Add(-time.Second)), FinishedAt: now, Reason: "Completed", ExitCode: 0}}}}
	if _, err = c.Pods(p.Namespace).UpdateStatus(ctx, pod, meta.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	e, err := provider.observe(ctx, row)
	if err != nil || e == nil {
		t.Fatal("positive synthetic status observation", err)
	}
	digest, err := a.recordExternalTermination(ctx, cl, *e)
	if err != nil {
		t.Fatal(err)
	}
	row, err = a.inspectExternal(ctx, cl)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = n.NetworkPolicies(p.Namespace).Create(ctx, &netv1.NetworkPolicy{ObjectMeta: meta.ObjectMeta{Name: "cleanup-drift", Namespace: p.Namespace}, Spec: netv1.NetworkPolicySpec{PodSelector: meta.LabelSelector{}, PolicyTypes: []netv1.PolicyType{netv1.PolicyTypeEgress}, Egress: []netv1.NetworkPolicyEgressRule{{}}}}, meta.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	proof, err := provider.cleanup(ctx, row)
	if err != nil || proof.TerminalDigest != digest {
		t.Fatal("actual finalizer/absence", err)
	}
	// Lose the cleanup acknowledgment after the actual Pod disappears. A
	// later fenced worker must use the persisted terminal receipt, not create.
	expireExternal(t, db, cl)
	g.Close()
	cur, guard := recoverExternal(t, b)
	defer guard.Close()
	row, err = b.inspectExternal(ctx, cur)
	if err != nil || row.TerminalDigest != digest {
		t.Fatal("receipt lost", err)
	}
	proof, err = provider.cleanup(ctx, row)
	if err != nil || proof.Identity != id {
		t.Fatal("durable absence reconciliation", err)
	}
	if err = b.confirmExternalCleanup(ctx, cur, proof); err != nil {
		t.Fatal(err)
	}
	if err = b.finishExternal(ctx, cur); err != nil {
		t.Fatal(err)
	}
	var s model.Session
	if err = db.Take(&s, "id = ?", session.ID).Error; err != nil || s.Status != model.Succeeded {
		t.Fatal(s.Status, err)
	}
	leasePhase(t, db, execution.ID, Terminal)
	pods, err := c.Pods(p.Namespace).List(ctx, meta.ListOptions{})
	if err != nil || len(pods.Items) != 0 {
		t.Fatal("fixture Pod remains", err)
	}
}
