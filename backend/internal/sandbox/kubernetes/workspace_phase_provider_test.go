package kubernetes

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
)

func syntheticPhaseCredential(t *testing.T) (WorkspacePhaseCredentials, string) {
	t.Helper()
	caKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic fixture only"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	caDER, e := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if e != nil {
		t.Fatal(e)
	}
	certKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	uri, _ := url.Parse("spiffe://delegrove/workspace/synthetic")
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Minute), URIs: []*url.URL{uri}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true}
	der, e := x509.CreateCertificate(rand.Reader, leaf, ca, &certKey.PublicKey, caKey)
	if e != nil {
		t.Fatal(e)
	}
	key, e := x509.MarshalPKCS8PrivateKey(certKey)
	if e != nil {
		t.Fatal(e)
	}
	d := sha256.Sum256(der)
	return WorkspacePhaseCredentials{BrokerCA: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), Certificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), PrivateKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})}, hex.EncodeToString(d[:])
}

type strictPhasePods struct {
	*fakePods
	loseCreate, losePatch, loseDelete bool
	conflictDelete, conflictPatch     bool
	conflictSameRV                    bool
	failGatedDuringDelete             bool
}

func (p *strictPhasePods) Create(ctx context.Context, o *core.Pod, opt meta.CreateOptions) (*core.Pod, error) {
	got, e := p.fakePods.Create(ctx, o, opt)
	if e == nil && p.loseCreate {
		return nil, errors.New("lost create reply")
	}
	return got, e
}
func (p *strictPhasePods) Patch(ctx context.Context, n string, pt types.PatchType, raw []byte, o meta.PatchOptions, sub ...string) (*core.Pod, error) {
	if p.conflictPatch {
		p.conflictPatch = false
		if !p.conflictSameRV {
			p.p.ResourceVersion = "101"
		}
		return nil, apierrors.NewConflict(schema.GroupResource{Resource: "pods"}, n, errors.New("resourceVersion advanced"))
	}
	got, e := p.fakePods.Patch(ctx, n, pt, raw, o, sub...)
	if e == nil && p.losePatch {
		return nil, errors.New("lost patch reply")
	}
	return got, e
}
func (p *strictPhasePods) Delete(ctx context.Context, n string, o meta.DeleteOptions) error {
	if p.p == nil || o.Preconditions == nil || o.Preconditions.ResourceVersion == nil || *o.Preconditions.ResourceVersion != p.p.ResourceVersion {
		return ErrUncertain
	}
	if p.conflictDelete {
		p.conflictDelete = false
		if !p.conflictSameRV {
			p.p.ResourceVersion = "100"
			p.p.Status.Conditions = append(p.p.Status.Conditions, core.PodCondition{Type: core.PodScheduled, Status: core.ConditionFalse, Reason: "SchedulingGated"})
		}
		return apierrors.NewConflict(schema.GroupResource{Resource: "pods"}, n, errors.New("resourceVersion advanced"))
	}
	e := p.fakePods.Delete(ctx, n, o)
	if e == nil && p.p != nil && p.failGatedDuringDelete && p.p.DeletionTimestamp != nil && p.p.Spec.NodeName == "" {
		p.p.Status.Phase = core.PodFailed
	}
	if e == nil && p.loseDelete {
		return errors.New("lost delete reply")
	}
	return e
}

type strictPhaseSecrets struct {
	*fakeSecrets
	loseCreate, loseDelete bool
}

func (s *strictPhaseSecrets) Create(ctx context.Context, o *core.Secret, opt meta.CreateOptions) (*core.Secret, error) {
	got, e := s.fakeSecrets.Create(ctx, o, opt)
	if e == nil && s.loseCreate {
		return nil, errors.New("lost credential reply")
	}
	return got, e
}
func (s *strictPhaseSecrets) Delete(ctx context.Context, n string, opt meta.DeleteOptions) error {
	e := s.fakeSecrets.Delete(ctx, n, opt)
	if e == nil && s.loseDelete {
		return errors.New("lost credential delete reply")
	}
	return e
}

func phaseProviderFixture(t *testing.T, phase string) (*WorkspacePhaseProvider, *strictPhasePods, *strictPhaseSecrets, **core.PersistentVolume) {
	t.Helper()
	allocation, b, _, v, _, storage := reclaimFixture(t)
	policy := testPolicy()
	policy.Namespace = allocation.Namespace
	p := WorkspaceTransferPolicy{Sandbox: policy, HelperImage: "registry.example.test/delegrove/transfer@sha256:" + strings.Repeat("b", 64), BrokerOrigin: "https://10.42.0.4:9443"}
	a := testAttempt()
	a.ExecutionID = allocation.ExecutionID
	a.Fence = allocation.LaunchFence
	a.ScratchMiB = 2048
	a.MemoryMiB = 512
	rc := testClass(policy)
	rc.UID = types.UID("runtime-fixture")
	pods := &strictPhasePods{fakePods: &fakePods{rc: rc}}
	secrets := &strictPhaseSecrets{fakeSecrets: &fakeSecrets{items: map[string]*core.Secret{}}}
	c, e := NewWorkspacePhaseProvider(pods, secrets, storage.Reader, p, a, allocation, b, phase, rc)
	if e != nil {
		t.Fatal(e)
	}
	return c, pods, secrets, v
}
func helperTerminal(p *core.Pod, phase string) {
	p.Spec.NodeName = "fixture-node"
	p.Status.Phase = core.PodSucceeded
	p.Status.ContainerStatuses = []core.ContainerStatus{{Name: "workspace-" + phase, ContainerID: "synthetic://phase", State: core.ContainerState{Terminated: &core.ContainerStateTerminated{ContainerID: "synthetic://phase", StartedAt: meta.NewTime(time.Now().Add(-time.Second)), FinishedAt: meta.Now(), ExitCode: 0, Reason: "Completed"}}}}
}

func TestWorkspacePhaseProviderExactLifecycle(t *testing.T) {
	for _, phase := range []string{"stage", "collector"} {
		t.Run(phase, func(t *testing.T) {
			c, pods, secrets, pv := phaseProviderFixture(t, phase)
			ctx := t.Context()
			guard := func(context.Context) error { return nil }
			denied := func(context.Context) error { return ErrUncertain }
			if _, e := c.Prepare(ctx, denied); e == nil || pods.creates != 0 {
				t.Fatal("unguarded create")
			}
			secrets.items[c.secretName()] = &core.Secret{}
			if _, e := c.Prepare(ctx, guard); e == nil || pods.creates != 0 {
				t.Fatal("preexisting Secret accepted")
			}
			delete(secrets.items, c.secretName())
			h, e := c.Prepare(ctx, guard)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = c.Prepare(ctx, guard); e == nil {
				t.Fatal("duplicate create adopted")
			}
			if recovered, e := c.RecoverPrepared(ctx, guard); e != nil || recovered != h {
				t.Fatal("recovery mismatch", e)
			}
			creds, fingerprint := syntheticPhaseCredential(t)
			if _, e = c.InstallCredential(ctx, h, creds, fingerprint, guard); e == nil {
				t.Fatal("gated phase received Secret")
			}
			secrets.items[c.secretName()] = &core.Secret{}
			if e = c.Activate(ctx, h, guard); e == nil || pods.patches != 0 {
				t.Fatal("preexisting Secret accepted")
			}
			delete(secrets.items, c.secretName())
			real := (*pv).DeepCopy()
			(*pv).UID = "replacement"
			if e = c.Activate(ctx, h, guard); e == nil || pods.patches != 0 {
				t.Fatal("replacement PV accepted")
			}
			*pv = real
			if e = c.Activate(ctx, h, guard); e != nil {
				t.Fatal(e)
			}
			if e = c.ObserveActivated(ctx, h, guard); e != nil {
				t.Fatal("activation not confirmed", e)
			}
			if _, e = c.InstallCredential(ctx, h, creds, strings.Repeat("0", 64), guard); e == nil || len(secrets.created) != 0 {
				t.Fatal("wrong cert fingerprint accepted")
			}
			secrets.loseCreate = true
			if _, e = c.InstallCredential(ctx, h, creds, fingerprint, guard); e == nil || len(secrets.created) != 1 {
				t.Fatal("lost Secret create not held")
			}
			r, e := c.RecoverCredential(ctx, h, fingerprint, guard)
			if e != nil || len(secrets.created) != 1 {
				t.Fatal("credential recovery", e)
			}
			if _, e = c.InstallCredential(ctx, h, creds, fingerprint, guard); e == nil {
				t.Fatal("duplicate Secret installation")
			}
			bad := r
			bad.UID = "replacement"
			if _, e = c.ObserveStop(ctx, h, WorkspacePhaseNeverActivated, guard); e == nil {
				t.Fatal("activated phase considered never activated")
			}
			if _, e = c.ObserveStop(ctx, h, WorkspacePhaseTerminated, guard); e == nil {
				t.Fatal("nonterminal Pod accepted")
			}
			if e = c.Cancel(ctx, h, guard); e != nil {
				t.Fatal(e)
			}
			helperTerminal(pods.p, phase)
			stop, e := c.ObserveStop(ctx, h, WorkspacePhaseTerminated, guard)
			if e != nil {
				t.Fatal(e)
			}
			if done, e := c.ReleasePod(ctx, stop, guard); done || e == nil {
				t.Fatal("released pod before Secret cleanup")
			}
			if done, e := c.ReleaseCredential(ctx, stop, bad, guard); done || e == nil || len(secrets.deleted) != 0 {
				t.Fatal("deleted replacement credential")
			}
			if done, e := c.ReleaseCredential(ctx, stop, r, guard); !done || e != nil {
				t.Fatal("credential not released", e)
			}
			if done, e := c.ReleasePod(ctx, stop, guard); !done || e != nil {
				t.Fatal("Pod not released", e)
			}
			if pods.p != nil || len(secrets.items) != 0 {
				t.Fatal("resources remain")
			}
			// A persisted positive stop receipt permits read-only absence,
			// but a replacement Pod or a guard error never does.
			if done, e := c.ReleasePod(ctx, stop, guard); !done || e != nil {
				t.Fatal("idempotent absence failed", e)
			}
			if done, e := c.ReleasePod(ctx, stop, func(context.Context) error { return notFound("unrelated") }); done || e == nil {
				t.Fatal("guard NotFound misinterpreted as Pod absence")
			}
		})
	}
}

func TestWorkspacePhaseProviderLostRepliesAndGatedCleanup(t *testing.T) {
	c, pods, secrets, _ := phaseProviderFixture(t, "stage")
	ctx := t.Context()
	guard := func(context.Context) error { return nil }
	pods.loseCreate = true
	if _, e := c.Prepare(ctx, guard); e == nil || pods.creates != 1 {
		t.Fatal("lost create did not hold")
	}
	h, e := c.RecoverPrepared(ctx, guard)
	if e != nil || pods.creates != 1 {
		t.Fatal("read-only recovery failed", e)
	}
	stop, e := c.ObserveStop(ctx, h, WorkspacePhaseNeverActivated, guard)
	if e != nil {
		t.Fatal(e)
	}
	if len(secrets.items) != 0 {
		t.Fatal("gated phase had credentials")
	}
	pods.loseDelete = true
	if done, e := c.ReleasePod(ctx, stop, guard); done || e == nil {
		t.Fatal("lost Pod delete not held")
	}
	pods.losePatch = true
	if done, e := c.ReleasePod(ctx, stop, guard); done || e == nil {
		t.Fatal("lost finalizer reply not held")
	}
	if done, e := c.ReleasePod(ctx, stop, guard); !done || e != nil || pods.deletes != 1 || pods.patches != 1 {
		t.Fatal("exact absence not recovered", e)
	}
}
func TestWorkspacePhaseProviderLostActivationAndReplacement(t *testing.T) {
	c, pods, secrets, _ := phaseProviderFixture(t, "stage")
	ctx := t.Context()
	guard := func(context.Context) error { return nil }
	h, e := c.Prepare(ctx, guard)
	if e != nil {
		t.Fatal(e)
	}
	creds, fp := syntheticPhaseCredential(t)
	pods.losePatch = true
	if e = c.Activate(ctx, h, guard); e == nil {
		t.Fatal("lost activation not held")
	}
	if e = c.ObserveActivated(ctx, h, guard); e != nil {
		t.Fatal("positive activation unavailable", e)
	}
	r, e := c.InstallCredential(ctx, h, creds, fp, guard)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = c.RecoverPrepared(ctx, guard); e == nil {
		t.Fatal("active adopted as gated")
	}
	if _, e = c.ObserveStop(ctx, h, WorkspacePhaseNeverActivated, guard); e == nil {
		t.Fatal("active treated as no launch")
	}
	helperTerminal(pods.p, "stage")
	stop, e := c.ObserveStop(ctx, h, WorkspacePhaseTerminated, guard)
	if e != nil {
		t.Fatal(e)
	}
	real := secrets.items[r.Name].DeepCopy()
	secrets.items[r.Name].UID = "foreign"
	if done, e := c.ReleaseCredential(ctx, stop, r, guard); done || e == nil || len(secrets.deleted) != 0 {
		t.Fatal("foreign Secret removed")
	}
	secrets.items[r.Name] = real
	secrets.loseDelete = true
	if done, e := c.ReleaseCredential(ctx, stop, r, guard); done || e == nil {
		t.Fatal("lost secret delete not held")
	}
	if done, e := c.ReleaseCredential(ctx, stop, r, guard); !done || e != nil {
		t.Fatal(e)
	}
	pods.p.UID = "foreign"
	if done, e := c.ReleasePod(ctx, stop, guard); done || e == nil || pods.deletes != 0 {
		t.Fatal("foreign Pod removed")
	}
}

func TestWorkspacePhaseCleanupRechecksRejectedResourceVersion(t *testing.T) {
	for _, same := range []bool{false, true} {
		t.Run(fmt.Sprintf("sameRV=%t", same), func(t *testing.T) {
			testWorkspacePhaseCleanupRechecksRejectedResourceVersion(t, same)
		})
	}
}

func testWorkspacePhaseCleanupRechecksRejectedResourceVersion(t *testing.T, same bool) {
	c, pods, secrets, _ := phaseProviderFixture(t, "stage")
	ctx := t.Context()
	guard := func(context.Context) error { return nil }
	h, e := c.Prepare(ctx, guard)
	if e != nil {
		t.Fatal(e)
	}
	stop, e := c.ObserveStop(ctx, h, WorkspacePhaseNeverActivated, guard)
	if e != nil {
		t.Fatal(e)
	}
	pods.conflictSameRV = same
	pods.failGatedDuringDelete = true
	pods.conflictDelete = true
	if done, e := c.ReleasePod(ctx, stop, guard); done || e != nil || pods.deletes != 0 || pods.patches != 0 || pods.p.DeletionTimestamp != nil {
		t.Fatal("RV rejection did not hold exact Pod", e)
	}
	pods.conflictPatch = true
	if done, e := c.ReleasePod(ctx, stop, guard); done || e != nil || pods.deletes != 1 || pods.patches != 0 || pods.p.DeletionTimestamp == nil {
		t.Fatal("finalizer RV rejection did not hold cleanup", e)
	}
	if _, e = c.ObserveStop(ctx, h, WorkspacePhaseNeverActivated, guard); e == nil {
		t.Fatal("fresh Failed observation accepted as never activated")
	}
	exact := pods.p.DeepCopy()
	pods.p.DeletionTimestamp = nil
	if done, e := c.ReleasePod(ctx, stop, guard); done || e == nil || pods.patches != 0 {
		t.Fatal("non-deleting Failed Pod accepted", e)
	}
	pods.p = exact.DeepCopy()
	pods.p.Spec.NodeName = "assigned-node"
	if done, e := c.ReleasePod(ctx, stop, guard); done || e == nil || pods.patches != 0 {
		t.Fatal("assigned Failed Pod accepted", e)
	}
	pods.p = exact.DeepCopy()
	now := meta.Now()
	pods.p.Status.StartTime = &now
	if done, e := c.ReleasePod(ctx, stop, guard); done || e == nil || pods.patches != 0 {
		t.Fatal("Failed Pod with start evidence accepted", e)
	}
	pods.p = exact.DeepCopy()
	pods.p.Status.ContainerStatuses = []core.ContainerStatus{{Name: "workspace-stage"}}
	if done, e := c.ReleasePod(ctx, stop, guard); done || e == nil || pods.patches != 0 {
		t.Fatal("Failed Pod with container evidence accepted", e)
	}
	pods.p = exact.DeepCopy()
	pods.p.Status.Reason = "NodeLost"
	if done, e := c.ReleasePod(ctx, stop, guard); done || e == nil || pods.patches != 0 {
		t.Fatal("NodeLost accepted", e)
	}
	pods.p = exact.DeepCopy()
	replacement := pods.p.DeepCopy()
	pods.p.UID = "replacement"
	if done, e := c.ReleasePod(ctx, stop, guard); done || e == nil || pods.patches != 0 {
		t.Fatal("replacement Pod accepted", e)
	}
	pods.p = replacement
	if done, e := c.ReleasePod(ctx, stop, guard); !done || e != nil || pods.deletes != 1 || pods.patches != 1 || len(secrets.items) != 0 {
		t.Fatal("exact revalidated finalizer release failed", e)
	}
}

func TestWorkspacePhaseActiveCalicoMetadataIsNarrow(t *testing.T) {
	c, pods, _, _ := phaseProviderFixture(t, "stage")
	ctx := t.Context()
	guard := func(context.Context) error { return nil }
	h, e := c.Prepare(ctx, guard)
	if e != nil {
		t.Fatal(e)
	}
	pods.p.Annotations["cni.projectcalico.org/podIP"] = "192.168.10.2/32"
	if _, e = c.RecoverPrepared(ctx, guard); e == nil {
		t.Fatal("CNI annotation accepted on unassigned Pod")
	}
	delete(pods.p.Annotations, "cni.projectcalico.org/podIP")
	if e = c.Activate(ctx, h, guard); e != nil {
		t.Fatal(e)
	}
	helperTerminal(pods.p, "stage")
	pods.p.Status.PodIP = "192.168.10.2"
	pods.p.Status.PodIPs = []core.PodIP{{IP: "192.168.10.2"}}
	pods.p.Annotations["cni.projectcalico.org/containerID"] = strings.Repeat("a", 64)
	pods.p.Annotations["cni.projectcalico.org/podIP"] = "192.168.10.2/32"
	pods.p.Annotations["cni.projectcalico.org/podIPs"] = "192.168.10.2/32"
	if _, e = c.ObserveStop(ctx, h, WorkspacePhaseTerminated, guard); e != nil {
		t.Fatal("legitimate CNI metadata rejected", e)
	}
	// CNI DEL and kubelet status are separate writes. A cleared known
	// annotation on an assigned Running Pod is not terminal evidence.
	pods.p.Status.Phase = core.PodRunning
	pods.p.Annotations["cni.projectcalico.org/containerID"] = ""
	pods.p.Annotations["cni.projectcalico.org/podIP"] = ""
	pods.p.Annotations["cni.projectcalico.org/podIPs"] = ""
	if _, e = c.ObserveStop(ctx, h, WorkspacePhaseTerminated, guard); !errors.Is(e, ErrNotTerminated) {
		t.Fatal("CNI teardown incorrectly proved terminal or identity changed", e)
	}
	pods.p.Status.Phase = core.PodSucceeded
	if _, e = c.ObserveStop(ctx, h, WorkspacePhaseTerminated, guard); e != nil {
		t.Fatal("cleared known metadata after actual terminal status rejected", e)
	}
	pods.p.Annotations["cni.projectcalico.org/podIP"] = "192.168.10.3/32"
	if _, e = c.ObserveStop(ctx, h, WorkspacePhaseTerminated, guard); e == nil {
		t.Fatal("mismatched IP accepted")
	}
	pods.p.Annotations["cni.projectcalico.org/podIP"] = "192.168.10.2/32"
	pods.p.Annotations["cni.projectcalico.org/ipAddrs"] = "unexpected"
	if _, e = c.ObserveStop(ctx, h, WorkspacePhaseTerminated, guard); e == nil {
		t.Fatal("arbitrary CNI annotation accepted")
	}
	delete(pods.p.Annotations, "cni.projectcalico.org/ipAddrs")
	pods.p.Annotations["unapproved.example/route"] = "unexpected"
	if _, e = c.ObserveStop(ctx, h, WorkspacePhaseTerminated, guard); e == nil {
		t.Fatal("unknown annotation accepted")
	}
}
