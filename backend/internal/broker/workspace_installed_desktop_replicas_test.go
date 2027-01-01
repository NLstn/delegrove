package broker

import (
	"context"
	"crypto/x509"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
)

const installedDesktopAPIDeployment = "installed-api-delegrove-api"
const installedDesktopAPISelector = "app.kubernetes.io/instance=installed-api,app.kubernetes.io/component=api"

func installedDesktopAPIContainer(p *core.Pod, ns, image string) string {
	if p == nil || p.Namespace != ns || !strings.HasPrefix(p.Name, installedDesktopAPIDeployment+"-") || p.UID == "" || p.DeletionTimestamp != nil || p.Status.Phase != core.PodRunning || p.Spec.ServiceAccountName != installedDesktopAPIDeployment || p.Spec.AutomountServiceAccountToken == nil || *p.Spec.AutomountServiceAccountToken || len(p.Spec.Containers) != 1 || p.Spec.Containers[0].Name != "api" || p.Spec.Containers[0].Image != image || len(p.Status.ContainerStatuses) != 1 {
		return ""
	}
	st := p.Status.ContainerStatuses[0]
	if st.Name != "api" || !st.Ready || st.State.Running == nil || st.RestartCount != 0 || !regexp.MustCompile(`^containerd://[a-f0-9]{64}$`).MatchString(st.ContainerID) {
		return ""
	}
	for _, condition := range p.Status.Conditions {
		if condition.Type == core.PodReady && condition.Status == core.ConditionTrue {
			return st.ContainerID
		}
	}
	return ""
}

// Scale only the exact existing disposable chart API, and route each client
// directly to a different verified pod. No chart defaults, ingress, runtime
// credentials or production dispatch are changed. This is late in the fixture
// after the earlier workspace timings, so it is not a performance benchmark.
func installedDesktopAPIPair(t *testing.T, ctx context.Context, admin *kubernetes.Clientset, ns string, namespaceUID, deploymentUID types.UID, kubeconfig, kubeContext, kubectl, image string, roots *x509.CertPool, original *installedAPI) (*installedAPI, *installedAPI) {
	t.Helper()
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || !strings.HasPrefix(ns, "delegrove-api-installed-") || !filepath.IsAbs(kubectl) || namespaceUID == "" || deploymentUID == "" || roots == nil || original == nil || !original.directTLS || original.alice == nil || original.bob == nil {
		t.Fatal("not a disposable installed API replica qualification")
	}
	checkNamespace := func(c context.Context) {
		current, e := admin.CoreV1().Namespaces().Get(c, ns, meta.GetOptions{})
		combinedMust(t, e)
		if current.UID != namespaceUID || current.Labels["pod-security.kubernetes.io/enforce"] != "restricted" {
			t.Fatal("installed API namespace replaced or no longer restricted")
		}
	}
	checkNamespace(ctx)
	deployments := admin.AppsV1().Deployments(ns)
	d, e := deployments.Get(ctx, installedDesktopAPIDeployment, meta.GetOptions{})
	combinedMust(t, e)
	if d.UID != deploymentUID || d.Namespace != ns || d.Labels["app.kubernetes.io/instance"] != "installed-api" || d.Spec.Replicas == nil || *d.Spec.Replicas != 1 || d.Spec.Template.Spec.ServiceAccountName != installedDesktopAPIDeployment || len(d.Spec.Template.Spec.Containers) != 1 || d.Spec.Template.Spec.Containers[0].Name != "api" || d.Spec.Template.Spec.Containers[0].Image != image {
		t.Fatal("wrong installed chart deployment")
	}
	d.Spec.Replicas = combinedPtr(int32(2))
	d, e = deployments.Update(ctx, d, meta.UpdateOptions{})
	combinedMust(t, e)
	if d.UID != deploymentUID {
		t.Fatal("installed deployment identity changed")
	}
	var selected []core.Pod
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		d, e = deployments.Get(ctx, installedDesktopAPIDeployment, meta.GetOptions{})
		combinedMust(t, e)
		if d.UID != deploymentUID || d.Spec.Replicas == nil || *d.Spec.Replicas != 2 {
			t.Fatal("installed deployment changed while scaling fixture")
		}
		pods, e := admin.CoreV1().Pods(ns).List(ctx, meta.ListOptions{LabelSelector: installedDesktopAPISelector})
		combinedMust(t, e)
		if d.Status.ObservedGeneration >= d.Generation && d.Status.ReadyReplicas == 2 && len(pods.Items) == 2 {
			ready := true
			for i := range pods.Items {
				p := &pods.Items[i]
				if installedDesktopAPIContainer(p, ns, image) == "" {
					ready = false
					break
				}
				ref := meta.GetControllerOf(p)
				if ref == nil || ref.Kind != "ReplicaSet" || ref.UID == "" {
					t.Fatal("installed API pod lacks exact replica-set owner")
				}
				rs, e := admin.AppsV1().ReplicaSets(ns).Get(ctx, ref.Name, meta.GetOptions{})
				combinedMust(t, e)
				parent := meta.GetControllerOf(rs)
				if rs.UID != ref.UID || parent == nil || parent.Kind != "Deployment" || parent.Name != installedDesktopAPIDeployment || parent.UID != deploymentUID {
					t.Fatal("installed API pod not owned by exact chart deployment")
				}
			}
			if ready {
				selected = pods.Items
				break
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	if len(selected) != 2 || selected[0].UID == selected[1].UID || installedDesktopAPIContainer(&selected[0], ns, image) == installedDesktopAPIContainer(&selected[1], ns, image) {
		t.Fatal("two distinct ready installed API processes were not observed")
	}
	sort.Slice(selected, func(i, j int) bool { return selected[i].Name < selected[j].Name })
	forward := func(p core.Pod) *installedAPI {
		t.Helper()
		id := installedDesktopAPIContainer(&p, ns, image)
		check := func(checkCtx context.Context) {
			checkNamespace(checkCtx)
			current, e := admin.CoreV1().Pods(ns).Get(checkCtx, p.Name, meta.GetOptions{})
			combinedMust(t, e)
			if current.UID != p.UID || installedDesktopAPIContainer(current, ns, image) != id {
				t.Fatal("exact installed API replica replaced")
			}
		}
		check(ctx)
		local := installedAPILoopbackForward(t, ctx, kubectl, kubeconfig, kubeContext, ns, "pod/"+p.Name)
		a := &installedAPI{base: installedPublicOrigin, directTLS: true, alice: original.alice, bob: original.bob, desktopIdentity: check, client: &http.Client{Timeout: 100 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: installedDesktopTransport(t, local, roots)}}
		t.Cleanup(a.client.CloseIdleConnections)
		a.request(t, "GET", "/readyz", nil, uuid.Nil, 204)
		check(ctx)
		return a
	}
	first, second := forward(selected[0]), forward(selected[1])
	t.Log("Two distinct chart-installed direct TLS API replica processes verified; exact pod port-forwards, same fixture origin")
	return first, second
}

func TestInstalledDesktopReplicaIdentity(t *testing.T) {
	ns, image := "delegrove-api-installed-fixture", "registry.example.test/delegrove@sha256:"+strings.Repeat("a", 64)
	p := &core.Pod{ObjectMeta: meta.ObjectMeta{Name: installedDesktopAPIDeployment + "-fixture", Namespace: ns, UID: "fixture-uid"}, Spec: core.PodSpec{ServiceAccountName: installedDesktopAPIDeployment, AutomountServiceAccountToken: combinedPtr(false), Containers: []core.Container{{Name: "api", Image: image}}}, Status: core.PodStatus{Phase: core.PodRunning, Conditions: []core.PodCondition{{Type: core.PodReady, Status: core.ConditionTrue}}, ContainerStatuses: []core.ContainerStatus{{Name: "api", Ready: true, ContainerID: "containerd://" + strings.Repeat("b", 64), State: core.ContainerState{Running: &core.ContainerStateRunning{}}}}}}
	if installedDesktopAPIContainer(p, ns, image) == "" {
		t.Fatal("ready exact synthetic API rejected")
	}
	for _, change := range []func(*core.Pod){func(p *core.Pod) { p.UID = "" }, func(p *core.Pod) { p.Namespace = "other" }, func(p *core.Pod) { p.Spec.Containers[0].Image = "other" }, func(p *core.Pod) { p.Spec.AutomountServiceAccountToken = combinedPtr(true) }, func(p *core.Pod) { p.Status.ContainerStatuses[0].RestartCount = 1 }, func(p *core.Pod) { p.Status.Conditions[0].Status = core.ConditionFalse }} {
		bad := p.DeepCopy()
		change(bad)
		if installedDesktopAPIContainer(bad, ns, image) != "" {
			t.Fatal("unexpected API replica accepted")
		}
	}
}
