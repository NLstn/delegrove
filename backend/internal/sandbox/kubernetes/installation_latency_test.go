package kubernetes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	nodev1 "k8s.io/api/node/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// Real loopback HTTP server standing in for five read-only Kubernetes API
// objects. It never creates or activates a workload.
type installationLatencyFixture struct {
	p            Policy
	rc           *nodev1.RuntimeClass
	reader       InstallationReader
	controller   *Controller
	ns           *core.Namespace
	requests     atomic.Int64
	inFlight     atomic.Int64
	peak         atomic.Int64
	mode         atomic.Value
	delay        time.Duration
	mu           sync.Mutex
	calls        []string
	barrier      chan struct{}
	barrierCount atomic.Int64
}

func latencyInstallationFixture(t testing.TB, delay time.Duration) *installationLatencyFixture {
	t.Helper()
	p := testPolicy()
	ns := p.NamespaceObject()
	ns.UID = types.UID("exact-namespace")
	ns.Status.Phase = core.NamespaceActive
	ns.TypeMeta = meta.TypeMeta{APIVersion: "v1", Kind: "Namespace"}
	sa := p.WorkloadAccount()
	sa.TypeMeta = meta.TypeMeta{APIVersion: "v1", Kind: "ServiceAccount"}
	rc := testClass(p)
	rc.UID = types.UID("exact-runtime")
	rc.TypeMeta = meta.TypeMeta{APIVersion: "node.k8s.io/v1", Kind: "RuntimeClass"}
	pc := p.PriorityClass()
	pc.TypeMeta = meta.TypeMeta{APIVersion: "scheduling.k8s.io/v1", Kind: "PriorityClass"}
	policies := p.NetworkPolicies()
	f := &installationLatencyFixture{p: p, rc: rc, ns: ns, delay: delay}
	f.mode.Store("valid")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.requests.Add(1)
		n := f.inFlight.Add(1)
		defer f.inFlight.Add(-1)
		for old := f.peak.Load(); n > old; old = f.peak.Load() {
			if f.peak.CompareAndSwap(old, n) {
				break
			}
		}
		f.mu.Lock()
		f.calls = append(f.calls, r.URL.Path)
		f.mu.Unlock()
		if f.barrier != nil && r.URL.Path != "/api/v1/namespaces/"+p.Namespace {
			if f.barrierCount.Add(1) == 4 {
				close(f.barrier)
			}
			select {
			case <-f.barrier:
			case <-r.Context().Done():
				return
			}
		}
		if r.Method != "GET" || r.URL.Query().Get("resourceVersion") != "" {
			http.Error(w, "unexpected request", 400)
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-time.After(f.delay):
		}
		mode := f.mode.Load().(string)
		w.Header().Set("Content-Type", "application/json")
		var value any
		switch r.URL.Path {
		case "/api/v1/namespaces/" + p.Namespace:
			v := ns.DeepCopy()
			if mode == "namespace-replaced" {
				v.UID = "replaced-namespace"
			}
			if mode == "namespace-invalid" {
				v.Labels["pod-security.kubernetes.io/enforce"] = "privileged"
			}
			value = v
		case "/api/v1/namespaces/" + p.Namespace + "/serviceaccounts/" + ServiceAccount:
			v := sa.DeepCopy()
			if mode == "service-account-invalid" {
				yes := true
				v.AutomountServiceAccountToken = &yes
			}
			value = v
		case "/apis/networking.k8s.io/v1/namespaces/" + p.Namespace + "/networkpolicies":
			items := []netv1.NetworkPolicy{*policies[0].DeepCopy(), *policies[1].DeepCopy()}
			if mode == "extra-policy" {
				items = append(items, netv1.NetworkPolicy{})
			}
			if mode == "network-error" {
				w.WriteHeader(http.StatusForbidden)
				value = &meta.Status{TypeMeta: meta.TypeMeta{APIVersion: "v1", Kind: "Status"}, Status: "Failure", Reason: meta.StatusReasonForbidden, Code: 403}
				break
			}
			value = &netv1.NetworkPolicyList{TypeMeta: meta.TypeMeta{APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicyList"}, Items: items}
		case "/apis/node.k8s.io/v1/runtimeclasses/" + p.RuntimeClass:
			v := rc.DeepCopy()
			if mode == "runtime-replaced" {
				v.UID = "replaced-runtime"
			}
			value = v
		case "/apis/scheduling.k8s.io/v1/priorityclasses/" + p.PriorityClass().Name:
			v := pc.DeepCopy()
			if mode == "priority-invalid" {
				v.Value++
			}
			value = v
		default:
			http.Error(w, "unexpected API object", 404)
			return
		}
		_ = json.NewEncoder(w).Encode(value)
	}))
	t.Cleanup(srv.Close)
	client, e := kubernetes.NewForConfig(&rest.Config{Host: srv.URL, QPS: 1000, Burst: 1000})
	if e != nil {
		t.Fatal(e)
	}
	f.reader = InstallationReader{Namespaces: client.CoreV1().Namespaces(), ServiceAccounts: client.CoreV1().ServiceAccounts(p.Namespace), NetworkPolicies: client.NetworkingV1().NetworkPolicies(p.Namespace), RuntimeClasses: client.NodeV1().RuntimeClasses(), PriorityClasses: client.SchedulingV1().PriorityClasses()}
	// The test only invokes RecheckInstallation. No Pod API is used.
	f.controller = &Controller{policy: p, runtime: rc.DeepCopy()}
	return f
}
func (f *installationLatencyFixture) serial(ctx context.Context) (string, error) {
	r, p := f.reader, f.p
	ns, e := r.Namespaces.Get(ctx, p.Namespace, meta.GetOptions{})
	if e != nil {
		return "", e
	}
	sa, e := r.ServiceAccounts.Get(ctx, ServiceAccount, meta.GetOptions{})
	if e != nil {
		return "", e
	}
	policies, e := r.NetworkPolicies.List(ctx, meta.ListOptions{})
	if e != nil {
		return "", e
	}
	rc, e := r.RuntimeClasses.Get(ctx, p.RuntimeClass, meta.GetOptions{})
	if e != nil {
		return "", e
	}
	pc, e := r.PriorityClasses.Get(ctx, p.PriorityClass().Name, meta.GetOptions{})
	if e != nil {
		return "", e
	}
	if e = p.CheckStatic(ns, sa, policies.Items, rc, pc); e != nil {
		return "", e
	}
	if rc.UID != f.rc.UID {
		return "", ErrUncertain
	}
	return string(ns.UID), nil
}
func TestInstallationParallelReadsRemainFreshAndFailClosed(t *testing.T) {
	f := latencyInstallationFixture(t, 40*time.Millisecond)
	f.barrier = make(chan struct{})
	initial, cancelInitial := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancelInitial()
	clock := time.Now()
	uid, e := f.controller.RecheckInstallation(initial, f.reader)
	elapsed := time.Since(clock)
	if e != nil || uid != string(f.ns.UID) {
		t.Fatal(e, uid)
	}
	if f.requests.Load() != 5 || f.peak.Load() < 2 || f.peak.Load() > 4 {
		t.Fatalf("expected one namespace-first read then bounded overlap: count=%d peak=%d", f.requests.Load(), f.peak.Load())
	}
	f.mu.Lock()
	first := f.calls[0]
	f.mu.Unlock()
	if first != "/api/v1/namespaces/"+f.p.Namespace {
		t.Fatal("namespace was not read first")
	}
	t.Logf("parallel fresh recheck synthetic loopback delay: %s (%d calls; peak %d)", elapsed, f.requests.Load(), f.peak.Load())
	for _, mode := range []string{"namespace-invalid", "service-account-invalid", "extra-policy", "runtime-replaced", "priority-invalid", "network-error"} {
		f.mode.Store(mode)
		if uid, e = f.controller.RecheckInstallation(t.Context(), f.reader); e == nil || uid != "" {
			t.Fatalf("drift %s accepted", mode)
		}
	}
	f.mode.Store("namespace-replaced")
	uid, e = f.controller.RecheckInstallation(t.Context(), f.reader)
	// The returned fresh UID is verified against the pinned namespace by
	// Verified.Recheck; do not silently return the original cached identity.
	if e != nil || uid != "replaced-namespace" {
		t.Fatal("namespace UID was cached", uid, e)
	}
	f.mode.Store("valid")
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Millisecond)
	defer cancel()
	uid, e = f.controller.RecheckInstallation(ctx, f.reader)
	if e == nil || uid != "" {
		t.Fatal("cancelled recheck launched")
	}
	if !errors.Is(e, context.DeadlineExceeded) && !strings.Contains(e.Error(), "deadline") {
		t.Log("cancelled read returned bounded transport error")
	}
	if f.inFlight.Load() != 0 {
		// HTTP handler cancellation and client return can race; never wait
		// indefinitely for the fixture server's bounded handler.
		deadline := time.Now().Add(time.Second)
		for f.inFlight.Load() != 0 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if f.inFlight.Load() != 0 {
			t.Fatal("cancelled requests did not exit")
		}
	}
}
func BenchmarkInstallationRecheck(b *testing.B) {
	for _, mode := range []string{"serial", "parallel"} {
		b.Run(mode, func(b *testing.B) {
			f := latencyInstallationFixture(b, 20*time.Millisecond)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				var uid string
				var e error
				if mode == "serial" {
					uid, e = f.serial(b.Context())
				} else {
					uid, e = f.controller.RecheckInstallation(b.Context(), f.reader)
				}
				if e != nil || uid != string(f.ns.UID) {
					b.Fatal(fmt.Errorf("unexpected result: %v", e))
				}
			}
			b.StopTimer()
			b.ReportMetric(float64(f.requests.Load())/float64(b.N), "requests/op")
		})
	}
}
