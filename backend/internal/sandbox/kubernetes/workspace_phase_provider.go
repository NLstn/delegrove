package kubernetes

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"time"

	core "k8s.io/api/core/v1"
	node "k8s.io/api/node/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// PhaseSecretAPI deliberately excludes update, list and watch. Each phase has
// one immutable Secret, never an ambient credential or a reusable provider key.
type PhaseSecretAPI interface {
	Create(context.Context, *core.Secret, meta.CreateOptions) (*core.Secret, error)
	Get(context.Context, string, meta.GetOptions) (*core.Secret, error)
	Delete(context.Context, string, meta.DeleteOptions) error
}

// WorkspacePhaseProvider owns one immutable stage/collector plan. The
// coordinator supplies a current, operation-specific durable journal/lease
// guard; the provider checks it and the exact CSI binding around operations.
// This is not a public dispatch adapter or an authorization implementation.
type WorkspacePhaseProvider struct {
	pods                      PodAPI
	secrets                   PhaseSecretAPI
	storage                   WorkspaceAPI
	expected                  *core.Pod
	rc                        *node.RuntimeClass
	allocation                WorkspacePlan
	bound                     BoundWorkspace
	phase                     string
	digest                    string
	agentPolicy               *WorkspaceAgentPolicy
	interactivePolicy         *WorkspaceInteractivePolicy
	restoredInteractivePolicy *WorkspaceRestoredInteractivePolicy
	cleanupOnly               bool
}

type PhaseGuard func(context.Context) error

func NewWorkspacePhaseProvider(pods PodAPI, secrets PhaseSecretAPI, storage WorkspaceAPI, policy WorkspaceTransferPolicy, a Attempt, allocation WorkspacePlan, bound BoundWorkspace, phase string, rc *node.RuntimeClass) (*WorkspacePhaseProvider, error) {
	if pods == nil || secrets == nil {
		return nil, ErrUncertain
	}
	p, e := BuildWorkspaceTransferPod(policy, a, allocation, bound, phase)
	if e != nil {
		return nil, e
	}
	_, d, e := WorkspaceTransferPlanIdentity(policy, a, allocation, bound, phase, rc)
	if e != nil {
		return nil, e
	}
	return &WorkspacePhaseProvider{pods: pods, secrets: secrets, storage: storage, expected: p, rc: rc.DeepCopy(), allocation: allocation, bound: bound, phase: phase, digest: d}, nil
}

func (p *WorkspacePhaseProvider) PlanIdentity() (string, string) { return p.expected.Name, p.digest }
func (p *WorkspacePhaseProvider) secretName() string {
	if p.phase == "agent" {
		return workspaceAgentSecretName(p.expected.Name)
	}
	return p.expected.Name + "-transfer"
}

func (p *WorkspacePhaseProvider) check(ctx context.Context, g PhaseGuard) error {
	if p == nil || g == nil {
		return ErrUncertain
	}
	if e := g(ctx); e != nil {
		return fmt.Errorf("%w: phase guard before storage", ErrUncertain)
	}
	if e := p.storage.RecheckBound(ctx, p.allocation, p.bound); e != nil {
		return fmt.Errorf("phase storage recheck: %w", e)
	}
	if e := g(ctx); e != nil {
		return fmt.Errorf("%w: phase guard after storage", ErrUncertain)
	}
	return nil
}
func (p *WorkspacePhaseProvider) readPod(ctx context.Context, h Handle, g PhaseGuard) (*core.Pod, error) {
	if h.Name != p.expected.Name || h.UID == "" {
		return nil, ErrUncertain
	}
	if e := p.check(ctx, g); e != nil {
		return nil, e
	}
	o, e := p.pods.Get(ctx, h.Name, meta.GetOptions{})
	if e != nil {
		return nil, e
	}
	if o == nil || o.UID != h.UID || o.Name != h.Name || o.Namespace != p.expected.Namespace || o.ResourceVersion == "" {
		return nil, ErrUncertain
	}
	if e = p.check(ctx, g); e != nil {
		return nil, e
	}
	return o, nil
}
func (p *WorkspacePhaseProvider) assertSecretAbsent(ctx context.Context, g PhaseGuard) error {
	if e := p.check(ctx, g); e != nil {
		return e
	}
	_, e := p.secrets.Get(ctx, p.secretName(), meta.GetOptions{})
	if !apierrors.IsNotFound(e) {
		return ErrUncertain
	}
	return p.check(ctx, g)
}

// Prepare is one create, only after the caller has committed create intent.
// AlreadyExists and lost responses are uncertain. A successor may read, but
// never repeat a create, through RecoverPrepared.
func (p *WorkspacePhaseProvider) Prepare(ctx context.Context, g PhaseGuard) (Handle, error) {
	if p == nil || p.cleanupOnly {
		return Handle{}, ErrUncertain
	}
	h := Handle{Name: p.expected.Name}
	if e := p.assertSecretAbsent(ctx, g); e != nil {
		return h, e
	}
	if e := p.check(ctx, g); e != nil {
		return h, e
	}
	got, e := p.pods.Create(ctx, p.expected.DeepCopy(), meta.CreateOptions{})
	if e != nil || got == nil {
		return h, ErrUncertain
	}
	h.UID = got.UID
	if e = ValidateAdmission(p.expected, got, p.rc); e != nil {
		return h, ErrUncertain
	}
	if e = p.check(ctx, g); e != nil {
		return h, e
	}
	return h, nil
}
func (p *WorkspacePhaseProvider) RecoverPrepared(ctx context.Context, g PhaseGuard) (Handle, error) {
	h := Handle{Name: p.expected.Name}
	if e := p.check(ctx, g); e != nil {
		return h, e
	}
	got, e := p.pods.Get(ctx, h.Name, meta.GetOptions{})
	if e != nil || got == nil {
		return h, ErrUncertain
	}
	h.UID = got.UID
	if ValidateAdmission(p.expected, got, p.rc) != nil {
		return h, ErrUncertain
	}
	if e = p.check(ctx, g); e != nil {
		return h, e
	}
	return h, nil
}

type WorkspacePhaseCredentials struct{ BrokerCA, Certificate, PrivateKey []byte }

// WorkspacePhaseSecretReceipt contains no secret material. The coordinator
// persists it after successful creation, and activation requires the exact
// immutable Secret UID, digest and previously journaled cert fingerprint.
type WorkspacePhaseSecretReceipt struct {
	Name              string
	UID               types.UID
	CertificateDigest string
	DataDigest        string
}

func phaseSecretData(c WorkspacePhaseCredentials, fingerprint string) (map[string][]byte, error) {
	if len(c.BrokerCA) == 0 || len(c.BrokerCA) > 64<<10 || len(c.Certificate) == 0 || len(c.Certificate) > 16<<10 || len(c.PrivateKey) == 0 || len(c.PrivateKey) > 16<<10 || !exactSHA256(fingerprint) {
		return nil, ErrUncertain
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(c.BrokerCA) {
		return nil, ErrUncertain
	}
	pair, e := tls.X509KeyPair(c.Certificate, c.PrivateKey)
	if e != nil || len(pair.Certificate) != 1 {
		return nil, ErrUncertain
	}
	cert, e := x509.ParseCertificate(pair.Certificate[0])
	if e != nil || cert.IsCA || cert.KeyUsage != x509.KeyUsageDigitalSignature || len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(cert.URIs) != 1 {
		return nil, ErrUncertain
	}
	d := sha256.Sum256(cert.Raw)
	if hex.EncodeToString(d[:]) != fingerprint {
		return nil, ErrUncertain
	}
	return map[string][]byte{"broker-ca.pem": c.BrokerCA, "workload-cert.pem": c.Certificate, "workload-key.pem": c.PrivateKey}, nil
}
func (p *WorkspacePhaseProvider) secretOwner(h Handle) *core.Pod {
	return &core.Pod{ObjectMeta: meta.ObjectMeta{Name: h.Name, Namespace: p.expected.Namespace, UID: h.UID}}
}
func (p *WorkspacePhaseProvider) secretReceipt(s *core.Secret, h Handle, fingerprint string) (WorkspacePhaseSecretReceipt, error) {
	var out WorkspacePhaseSecretReceipt
	if !matchSecretIdentity(s, p.secretOwner(h), p.secretName(), true) {
		return out, ErrUncertain
	}
	var data map[string][]byte
	var e error
	if p.phase == "agent" && (p.interactivePolicy != nil || p.restoredInteractivePolicy != nil) {
		if len(s.Data) != 7 || p.agentPolicy != nil || (p.interactivePolicy != nil && p.restoredInteractivePolicy != nil) {
			return out, ErrUncertain
		}
		credentials := WorkspaceInteractiveCredentials{BrokerCA: s.Data["broker-ca.pem"], Certificate: s.Data["workload-cert.pem"], PrivateKey: s.Data["workload-key.pem"], Bearer: string(s.Data["interactive-bearer"]), LocalCapability: string(s.Data["local-capability"]), NativePassword: string(s.Data["native-password"]), Input: s.Data["input.json"]}
		var interactiveData map[string][]byte
		if p.restoredInteractivePolicy != nil {
			interactiveData, e = restoredInteractiveCredentialData(credentials, fingerprint, *p.restoredInteractivePolicy, p.allocation.ExecutionID, h)
		} else {
			interactiveData, e = interactiveCredentialData(credentials, fingerprint, *p.interactivePolicy, p.allocation.ExecutionID, h)
		}
		if e != nil || !reflect.DeepEqual(interactiveData, s.Data) {
			return out, ErrUncertain
		}
		d, e := interactiveCredentialDigest(interactiveData)
		if e != nil {
			return out, e
		}
		return WorkspacePhaseSecretReceipt{Name: s.Name, UID: s.UID, CertificateDigest: fingerprint, DataDigest: d}, nil
	} else if p.phase == "agent" {
		if len(s.Data) != 6 || p.agentPolicy == nil {
			return out, ErrUncertain
		}
		data, e = agentCredentialData(WorkspaceAgentCredentials{BrokerCA: s.Data["broker-ca.pem"], Certificate: s.Data["workload-cert.pem"], PrivateKey: s.Data["workload-key.pem"], Ticket: string(s.Data["broker-ticket"]), LocalCapability: string(s.Data["local-capability"]), Input: s.Data["input.json"]}, fingerprint, p.agentPolicy.InputDigest)
	} else {
		if len(s.Data) != 3 {
			return out, ErrUncertain
		}
		data, e = phaseSecretData(WorkspacePhaseCredentials{s.Data["broker-ca.pem"], s.Data["workload-cert.pem"], s.Data["workload-key.pem"]}, fingerprint)
	}
	if e != nil || !reflect.DeepEqual(data, s.Data) {
		return out, ErrUncertain
	}
	d, e := workspaceHash(data)
	if e != nil {
		return out, e
	}
	return WorkspacePhaseSecretReceipt{Name: s.Name, UID: s.UID, CertificateDigest: fingerprint, DataDigest: d}, nil
}
func (p *WorkspacePhaseProvider) InstallCredential(ctx context.Context, h Handle, c WorkspacePhaseCredentials, fingerprint string, g PhaseGuard) (WorkspacePhaseSecretReceipt, error) {
	var zero WorkspacePhaseSecretReceipt
	if p.phase == "agent" {
		return zero, ErrUncertain
	}
	data, e := phaseSecretData(c, fingerprint)
	if e != nil {
		return zero, e
	}
	return p.installPhaseData(ctx, h, data, fingerprint, g)
}
func (p *WorkspacePhaseProvider) installPhaseData(ctx context.Context, h Handle, data map[string][]byte, fingerprint string, g PhaseGuard) (WorkspacePhaseSecretReceipt, error) {
	if p == nil || p.cleanupOnly {
		return WorkspacePhaseSecretReceipt{}, ErrUncertain
	}
	var zero WorkspacePhaseSecretReceipt
	pod, e := p.readPod(ctx, h, g)
	if e != nil || p.validateActive(pod, h, false) != nil || pod.Status.Phase == core.PodSucceeded || pod.Status.Phase == core.PodFailed || pod.Status.Phase == core.PodUnknown {
		return zero, ErrUncertain
	}
	if e = p.assertSecretAbsent(ctx, g); e != nil {
		return zero, e
	}
	want := fixtureSecret(pod, p.secretName(), true, data)
	if e = p.check(ctx, g); e != nil {
		return zero, e
	}
	s, e := p.secrets.Create(ctx, want.DeepCopy(), meta.CreateOptions{})
	if e != nil || s == nil {
		return zero, ErrUncertain
	}
	got, e := p.secretReceipt(s, h, fingerprint)
	if e != nil || !reflect.DeepEqual(s.Data, want.Data) {
		return zero, ErrUncertain
	}
	if e = p.check(ctx, g); e != nil {
		return zero, e
	}
	return got, nil
}

// RecoverCredential is read-only recovery of a possibly created Secret. It
// does not issue another certificate or create over a lost reply.
func (p *WorkspacePhaseProvider) RecoverCredential(ctx context.Context, h Handle, fingerprint string, g PhaseGuard) (WorkspacePhaseSecretReceipt, error) {
	var zero WorkspacePhaseSecretReceipt
	if h.Name != p.expected.Name || h.UID == "" {
		return zero, ErrUncertain
	}
	if e := p.check(ctx, g); e != nil {
		return zero, e
	}
	s, e := p.secrets.Get(ctx, p.secretName(), meta.GetOptions{})
	if e != nil {
		return zero, ErrUncertain
	}
	got, e := p.secretReceipt(s, h, fingerprint)
	if e != nil {
		return zero, e
	}
	if e = p.check(ctx, g); e != nil {
		return zero, e
	}
	return got, nil
}

// Activate removes the gate while the required credential Secret is
// ABSENT. The coordinator must commit positive activation receipt before
// installing that Secret. Thus a fast scheduler cannot run the helper
// against a broker whose durable phase is still inactive.
func (p *WorkspacePhaseProvider) Activate(ctx context.Context, h Handle, g PhaseGuard) error {
	if p == nil || p.cleanupOnly {
		return ErrUncertain
	}
	pod, e := p.readPod(ctx, h, g)
	if e != nil || ValidateAdmission(p.expected, pod, p.rc) != nil {
		return ErrUncertain
	}
	if e = p.assertSecretAbsent(ctx, g); e != nil {
		return e
	}
	pod, e = p.readPod(ctx, h, g)
	if e != nil || ValidateAdmission(p.expected, pod, p.rc) != nil {
		return ErrUncertain
	}
	if e = p.assertSecretAbsent(ctx, g); e != nil {
		return e
	}
	raw := guardedPatch(pod, patchOperation{Op: "test", Path: "/spec/schedulingGates/0/name", Value: ScheduleGate}, patchOperation{Op: "remove", Path: "/spec/schedulingGates/0"})
	out, e := p.pods.Patch(ctx, h.Name, types.JSONPatchType, raw, meta.PatchOptions{})
	if e != nil || out == nil || out.UID != h.UID {
		return ErrUncertain
	}
	if e = p.validateActive(out, h, false); e != nil {
		return e
	}
	return p.check(ctx, g)
}
func (p *WorkspacePhaseProvider) ObserveActivated(ctx context.Context, h Handle, g PhaseGuard) error {
	if p == nil || p.cleanupOnly {
		return ErrUncertain
	}
	o, e := p.readPod(ctx, h, g)
	if e != nil || p.validateActive(o, h, false) != nil || o.Status.Phase == core.PodSucceeded || o.Status.Phase == core.PodFailed || o.Status.Phase == core.PodUnknown {
		return ErrUncertain
	}
	return p.assertSecretAbsent(ctx, g)
}

// Calico writes three informational CNI annotations after a Pod is assigned.
// These are not trusted inputs to routing or authorization. Accept only the
// exact known metadata shape on an assigned Pod, checking any reported IPs
// against the kubelet status. CNI DEL can clear these informational
// values before the kubelet updates the Pod phase; an empty known value
// therefore conveys no routing or stop proof, even while status is Running.
// No arbitrary annotation or spec mutation is permitted; creation/gated
// admission still compares all annotations exactly.
func normalizeWorkspaceCNI(o *core.Pod) error {
	const prefix = "cni.projectcalico.org/"
	for k, v := range o.Annotations {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		if o.Spec.NodeName == "" {
			return ErrUncertain
		}
		switch k {
		case prefix + "containerID":
			if v == "" {
				break
			}
			if !exactSHA256(v) {
				return ErrUncertain
			}
		case prefix + "podIP", prefix + "podIPs":
			if v == "" {
				break
			}
			parts := strings.Split(v, ",")
			if len(parts) > 2 || (k == prefix+"podIP" && len(parts) != 1) {
				return ErrUncertain
			}
			seen := map[netip.Addr]bool{}
			for i, part := range parts {
				ip, e := netip.ParsePrefix(part)
				if e != nil || ip.Bits() != ip.Addr().BitLen() || ip.Addr().IsUnspecified() || ip.Addr().IsLoopback() || seen[ip.Addr()] {
					return ErrUncertain
				}
				seen[ip.Addr()] = true
				if k == prefix+"podIP" && o.Status.PodIP != "" && ip.Addr().String() != o.Status.PodIP {
					return ErrUncertain
				}
				if k == prefix+"podIPs" && len(o.Status.PodIPs) > 0 && (i >= len(o.Status.PodIPs) || ip.Addr().String() != o.Status.PodIPs[i].IP) {
					return ErrUncertain
				}
			}
			if k == prefix+"podIPs" && len(o.Status.PodIPs) > 0 && len(parts) != len(o.Status.PodIPs) {
				return ErrUncertain
			}
		default:
			return ErrUncertain
		}
		delete(o.Annotations, k)
	}
	return nil
}

// validateActive permits scheduler assignment and normal graceful deletion,
// not arbitrary changes to spec/credentials or unknown finalizers. A missing
// finalizer is accepted only during independently proven stopped cleanup.
func (p *WorkspacePhaseProvider) validateActive(o *core.Pod, h Handle, cleanup bool) error {
	if o == nil || o.UID != h.UID || o.Name != h.Name || len(o.Spec.SchedulingGates) != 0 {
		return ErrUncertain
	}
	expected := p.expected.DeepCopy()
	expected.Spec.SchedulingGates = nil
	got := o.DeepCopy()
	if e := normalizeWorkspaceCNI(got); e != nil {
		return fmt.Errorf("%w: assigned CNI metadata", e)
	}
	got.Spec.NodeName = ""
	if cleanup {
		got.DeletionTimestamp = nil
		if o.DeletionTimestamp != nil && len(o.Finalizers) == 0 {
			got.Finalizers = append([]string(nil), expected.Finalizers...)
		}
	}
	if e := ValidateAdmission(expected, got, p.rc); e != nil {
		return fmt.Errorf("%w: active admission: %s", ErrUncertain, e.Error())
	}
	return nil
}

// Cancel requests normal deletion only, retaining the finalizer and any
// Secret until positive termination or gated-no-activation proof is recorded.
func (p *WorkspacePhaseProvider) Cancel(ctx context.Context, h Handle, g PhaseGuard) error {
	o, e := p.readPod(ctx, h, g)
	if e != nil {
		return e
	}
	if len(o.Spec.SchedulingGates) == 1 {
		copy := o.DeepCopy()
		copy.DeletionTimestamp = nil
		if ValidateAdmission(p.expected, copy, p.rc) != nil {
			return ErrUncertain
		}
	} else if e = p.validateActive(o, h, true); e != nil {
		return e
	}
	if o.DeletionTimestamp != nil {
		return nil
	}
	if e = p.check(ctx, g); e != nil {
		return e
	}
	uid, rv := o.UID, o.ResourceVersion
	if e = p.pods.Delete(ctx, h.Name, meta.DeleteOptions{Preconditions: &meta.Preconditions{UID: &uid, ResourceVersion: &rv}, GracePeriodSeconds: ptr(int64(10))}); e != nil {
		return ErrUncertain
	}
	return p.check(ctx, g)
}

const (
	WorkspacePhaseTerminated     = "terminated"
	WorkspacePhaseNeverActivated = "never-activated"
)

type WorkspacePhaseStopReceipt struct {
	Handle        Handle
	PlanDigest    string
	Kind          string
	Digest        string
	NodeName      string
	ContainerID   string
	StartedAt     time.Time
	FinishedAt    time.Time
	Phase         string
	Reason        string
	ExitCode      int32
	SidecarDigest string `json:",omitempty"`
}

func (r WorkspacePhaseStopReceipt) hash() (string, error) { r.Digest = ""; return workspaceHash(r) }

// ValidFor checks a receipt's complete immutable identity and digest.
// It is not proof of provider observation; the coordinator must persist
// only receipts from ObserveStop under its current guard.
func (r WorkspacePhaseStopReceipt) ValidFor(name string, uid types.UID, plan string) bool {
	d, e := r.hash()
	if e != nil || d != r.Digest || r.Handle.Name != name || r.Handle.UID != uid || uid == "" || r.PlanDigest != plan || !exactSHA256(plan) {
		return false
	}
	switch r.Kind {
	case WorkspacePhaseNeverActivated:
		return r.NodeName == "" && r.ContainerID == "" && r.StartedAt.IsZero() && r.FinishedAt.IsZero() && r.Phase == "" && r.Reason == "" && r.ExitCode == 0 && r.SidecarDigest == ""
	case WorkspacePhaseTerminated:
		return r.NodeName != "" && r.ContainerID != "" && !r.StartedAt.IsZero() && !r.FinishedAt.IsZero() && !r.FinishedAt.Before(r.StartedAt) &&
			(r.Phase == string(core.PodFailed) || r.Phase == string(core.PodSucceeded) && r.ExitCode == 0) && r.ExitCode >= 0 && r.ExitCode <= 255 && r.Reason != "" && r.Reason != "ContainerStatusUnknown" && r.Reason != "Unknown" && (r.SidecarDigest == "" || exactSHA256(r.SidecarDigest))
	}
	return false
}
func (p *WorkspacePhaseProvider) matchStop(r WorkspacePhaseStopReceipt) bool {
	return r.ValidFor(p.expected.Name, r.Handle.UID, p.digest) && (r.Kind != WorkspacePhaseTerminated || (p.phase == "agent") == (r.SidecarDigest != ""))
}
func (p *WorkspacePhaseProvider) stopFromPod(o *core.Pod, h Handle, kind string, cleanup, rechecking bool) (WorkspacePhaseStopReceipt, error) {
	var zero WorkspacePhaseStopReceipt
	if o == nil || o.UID != h.UID || o.Name != h.Name {
		return zero, ErrUncertain
	}
	r := WorkspacePhaseStopReceipt{Handle: h, PlanDigest: p.digest, Kind: kind}
	switch kind {
	case WorkspacePhaseNeverActivated:
		copy := o.DeepCopy()
		if cleanup {
			// Kubernetes may mark an unassigned gated Pod Failed during
			// deletion. This does not constitute a new stop proof. Only
			// revalidation of a previously captured never-activated receipt
			// may ignore this phase transition, and only while deleting.
			// Every gate, UID, spec, node and container/start condition is
			// still checked below; a fresh Failed Pod is never evidence.
			if rechecking && o.DeletionTimestamp != nil && o.Status.Phase == core.PodFailed && o.Status.Reason != "NodeLost" {
				copy.Status.Phase = core.PodPending
			}
			copy.DeletionTimestamp = nil
			if o.DeletionTimestamp != nil && len(o.Finalizers) == 0 {
				copy.Finalizers = append([]string(nil), p.expected.Finalizers...)
			}
		}
		if _, e := GatedNeverScheduled(p.expected, copy, p.rc); e != nil {
			return zero, e
		}
	case WorkspacePhaseTerminated:
		if e := p.validateActive(o, h, cleanup); e != nil {
			return zero, e
		}
		if o.Spec.NodeName == "" {
			return zero, ErrNotTerminated
		}
		if p.phase == "agent" {
			if !OpenCodeFixtureTerminated(o) {
				return zero, ErrNotTerminated
			}
			bridge := o.Status.InitContainerStatuses[0]
			d, e := workspaceHash(bridge.State.Terminated)
			if e != nil {
				return zero, e
			}
			r.SidecarDigest = d
		} else if (o.Status.Phase != core.PodSucceeded && o.Status.Phase != core.PodFailed) || o.Status.Reason == "NodeLost" ||
			len(o.Status.ContainerStatuses) != 1 || len(o.Status.InitContainerStatuses) != 0 || len(o.Status.EphemeralContainerStatuses) != 0 ||
			!positivelyTerminated(o.Status.ContainerStatuses[0], "workspace-"+p.phase) {
			return zero, ErrNotTerminated
		}
		t := o.Status.ContainerStatuses[0].State.Terminated
		if t.ExitCode < 0 || t.ExitCode > 255 || (o.Status.Phase == core.PodSucceeded && t.ExitCode != 0) {
			return zero, ErrUncertain
		}
		r.NodeName = o.Spec.NodeName
		r.ContainerID = t.ContainerID
		r.StartedAt = t.StartedAt.Time.UTC()
		r.FinishedAt = t.FinishedAt.Time.UTC()
		r.Phase = string(o.Status.Phase)
		r.Reason = t.Reason
		r.ExitCode = t.ExitCode
	default:
		return zero, ErrUncertain
	}
	d, e := r.hash()
	if e != nil {
		return zero, e
	}
	r.Digest = d
	return r, nil
}

// ObserveStop must be called before any finalizer removal. For the gated
// path the guard MUST additionally prove no activation intent ever issued.
func (p *WorkspacePhaseProvider) ObserveStop(ctx context.Context, h Handle, kind string, g PhaseGuard) (WorkspacePhaseStopReceipt, error) {
	o, e := p.readPod(ctx, h, g)
	if e != nil {
		return WorkspacePhaseStopReceipt{}, e
	}
	if len(o.Finalizers) != 1 || o.Finalizers[0] != Finalizer {
		return WorkspacePhaseStopReceipt{}, ErrUncertain
	}
	return p.stopFromPod(o, h, kind, true, false)
}
func (p *WorkspacePhaseProvider) confirmStop(ctx context.Context, r WorkspacePhaseStopReceipt, g PhaseGuard) (*core.Pod, error) {
	if !p.matchStop(r) {
		return nil, ErrUncertain
	}
	o, e := p.readPod(ctx, r.Handle, g)
	if apierrors.IsNotFound(e) {
		// Only the coordinator's durable stop receipt permits considering
		// absence AFTER positive evidence; bare NotFound is never a proof.
		if e = p.check(ctx, g); e != nil {
			return nil, e
		}
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	got, e := p.stopFromPod(o, r.Handle, r.Kind, true, true)
	if e != nil || got != r {
		return nil, ErrUncertain
	}
	return o, nil
}

// ReleaseCredential requires persisted stop proof and exact Secret receipt.
// Absence is useful only after a persisted create/cleanup intent; the caller
// must hold ambiguous creation attempts rather than treating NotFound as
// proof they never occurred.
func (p *WorkspacePhaseProvider) ReleaseCredential(ctx context.Context, r WorkspacePhaseStopReceipt, expected WorkspacePhaseSecretReceipt, g PhaseGuard) (bool, error) {
	if _, e := p.confirmStop(ctx, r, g); e != nil {
		return false, e
	}
	if expected.Name != p.secretName() || expected.UID == "" || !exactSHA256(expected.DataDigest) || !exactSHA256(expected.CertificateDigest) {
		return false, ErrUncertain
	}
	if e := p.check(ctx, g); e != nil {
		return false, e
	}
	s, e := p.secrets.Get(ctx, expected.Name, meta.GetOptions{})
	if apierrors.IsNotFound(e) {
		return true, p.check(ctx, g)
	}
	if e != nil {
		return false, e
	}
	actual, e := p.secretReceipt(s, r.Handle, expected.CertificateDigest)
	if e != nil || actual != expected {
		return false, ErrUncertain
	}
	if e = p.check(ctx, g); e != nil {
		return false, e
	}
	uid, rv := s.UID, s.ResourceVersion
	if e = p.secrets.Delete(ctx, s.Name, meta.DeleteOptions{Preconditions: &meta.Preconditions{UID: &uid, ResourceVersion: &rv}}); e != nil && !apierrors.IsNotFound(e) {
		return false, ErrUncertain
	}
	if e = p.check(ctx, g); e != nil {
		return false, e
	}
	remaining, e := p.secrets.Get(ctx, expected.Name, meta.GetOptions{})
	if apierrors.IsNotFound(e) {
		return true, p.check(ctx, g)
	}
	if e != nil || remaining == nil || remaining.UID != expected.UID {
		return false, ErrUncertain
	}
	return false, nil
}

// A scheduler/status controller can advance resourceVersion between a
// positive stop read and an exact preconditioned cleanup operation. Only
// a rejected concurrency precondition is safely retryable, and only after
// independent revalidation of the original stopped Pod and Secret absence.
// Ambiguous transport errors and replacements remain uncertain.
func (p *WorkspacePhaseProvider) retryCleanupConflict(ctx context.Context, r WorkspacePhaseStopReceipt, before *core.Pod, explicitConflict bool, g PhaseGuard) (bool, error) {
	current, e := p.confirmStop(ctx, r, g)
	if e != nil {
		return false, fmt.Errorf("recheck stopped Pod after cleanup precondition rejection: %w", e)
	}
	if e = p.assertSecretAbsent(ctx, g); e != nil {
		return false, fmt.Errorf("recheck Secret absence after cleanup precondition rejection: %w", e)
	}
	// An explicit conflict is a rejected operation, not an ambiguous
	// transport result. Even if the fresh read still shows the same RV,
	// a later guarded attempt may safely retry; the caller bounds retries.
	// Invalid JSON Patch needs positive evidence the RV advanced.
	if explicitConflict || current == nil || current.ResourceVersion != before.ResourceVersion {
		return false, nil
	}
	return false, fmt.Errorf("%w: finalizer patch rejected without resource-version advance", ErrUncertain)
}

// ReleasePod is only called after durable positive stop and credential
// cleanup/no-create evidence. Removes only our finalizer, after a normal
// exact-UID/RV delete, and observes API absence. No force deletion.
func (p *WorkspacePhaseProvider) ReleasePod(ctx context.Context, r WorkspacePhaseStopReceipt, g PhaseGuard) (bool, error) {
	o, e := p.confirmStop(ctx, r, g)
	if e != nil {
		return false, fmt.Errorf("confirm stopped Pod before release: %w", e)
	}
	if e = p.assertSecretAbsent(ctx, g); e != nil {
		return false, fmt.Errorf("verify Secret absence before release: %w", e)
	}
	if o == nil {
		return true, nil
	}
	if o.DeletionTimestamp == nil {
		if e = p.check(ctx, g); e != nil {
			return false, fmt.Errorf("verify storage and guard before Pod deletion: %w", e)
		}
		uid, rv := o.UID, o.ResourceVersion
		if e = p.pods.Delete(ctx, o.Name, meta.DeleteOptions{Preconditions: &meta.Preconditions{UID: &uid, ResourceVersion: &rv}, GracePeriodSeconds: ptr(int64(10))}); e != nil {
			if apierrors.IsConflict(e) {
				return p.retryCleanupConflict(ctx, r, o, true, g)
			}
			return false, fmt.Errorf("%w: preconditioned Pod deletion", ErrUncertain)
		}
		o, e = p.confirmStop(ctx, r, g)
		if e != nil {
			return false, fmt.Errorf("confirm stopped Pod after normal delete: %w", e)
		}
		if o == nil {
			if e = p.assertSecretAbsent(ctx, g); e != nil {
				return false, fmt.Errorf("confirm Secret absence after Pod delete: %w", e)
			}
			return true, nil
		}
		if o.DeletionTimestamp == nil {
			return false, nil
		}
	}
	if len(o.Finalizers) == 1 && o.Finalizers[0] == Finalizer {
		if e = p.assertSecretAbsent(ctx, g); e != nil {
			return false, fmt.Errorf("confirm Secret absence before finalizer patch: %w", e)
		}
		raw := guardedPatch(o, patchOperation{Op: "test", Path: "/metadata/finalizers/0", Value: Finalizer}, patchOperation{Op: "remove", Path: "/metadata/finalizers/0"})
		_, e = p.pods.Patch(ctx, o.Name, types.JSONPatchType, raw, meta.PatchOptions{})
		if e != nil && !apierrors.IsNotFound(e) {
			// Kubernetes may encode a failed JSON Patch test as Invalid
			// rather than Conflict. A changed RV on the revalidated exact
			// object is the only permitted retry signal.
			if apierrors.IsConflict(e) || apierrors.IsInvalid(e) {
				return p.retryCleanupConflict(ctx, r, o, apierrors.IsConflict(e), g)
			}
			return false, fmt.Errorf("%w: exact Pod finalizer patch", ErrUncertain)
		}
	} else if len(o.Finalizers) != 0 {
		return false, fmt.Errorf("%w: unexpected Pod finalizer", ErrUncertain)
	}
	o, e = p.confirmStop(ctx, r, g)
	if e != nil {
		return false, fmt.Errorf("confirm stopped Pod after finalizer patch: %w", e)
	}
	if o == nil {
		if e = p.assertSecretAbsent(ctx, g); e != nil {
			return false, fmt.Errorf("verify Secret absence after finalizer patch: %w", e)
		}
		return true, nil
	}
	return false, nil
}
