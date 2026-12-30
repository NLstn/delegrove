package leaseworker

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"time"

	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	node "k8s.io/api/node/v1"
	"k8s.io/apimachinery/pkg/types"
)

type phaseCredentialIssuer interface {
	IssueWorkspacePhase(context.Context, workspace.Ref, workspace.PhaseIdentity, []byte, time.Time) (workspace.PhaseCertificate, error)
}

// The caller has independently attested this exclusive installation and
// runtime. WorkspaceAdapter remains unavailable to public assignment.
type phaseProviderConfig struct {
	Pods        kube.PodAPI
	Secrets     kube.PhaseSecretAPI
	Storage     kube.WorkspaceAPI
	Policy      kube.WorkspaceTransferPolicy
	Runtime     *node.RuntimeClass
	LaunchGuard kube.PhaseGuard
}
type phaseState struct {
	provider          *kube.WorkspacePhaseProvider
	plan              workspace.PhasePlan
	id                workspace.PhaseIdentity
	row               *model.WorkspacePhase
	interactivePolicy *kube.WorkspaceInteractivePolicy
	resumeBinding     *env.WorkspaceResumeBinding
}

// A phase's immutable Pod timeout must fit the remaining admitted lease
// even after creating the gated Pod and committing activation. Leave bounded
// setup room rather than assigning the entire remainder at plan time. The
// journal still independently refuses late activation; no lease is extended.
func workspacePhaseSeconds(remaining time.Duration, capSeconds int64) int64 {
	if remaining < time.Second {
		return 0
	}
	setup := min(30*time.Second, remaining/2)
	return min(capSeconds, max(int64(1), int64((remaining-setup)/time.Second)))
}

func (s *Store) transferPhaseState(ctx context.Context, c *Claim, g *Guard, phase string, config phaseProviderConfig) (phaseState, error) {
	var out phaseState
	if phase != workspace.Stage && phase != workspace.Collector {
		return out, workspace.ErrUncertain
	}
	w, rows, p, e := s.workspaceRecord(ctx, c, g)
	if e != nil {
		return out, e
	}
	b, e := boundRecord(w, p)
	if e != nil {
		return out, e
	}
	for i := range rows {
		if rows[i].Phase == phase {
			out.row = &rows[i]
		}
	}
	seconds := int64(0)
	if out.row != nil {
		seconds = out.row.RunSeconds
	} else {
		now, e := dbNow(s.db.WithContext(ctx))
		if e != nil {
			return out, e
		}
		seconds = workspacePhaseSeconds(c.Lease.Deadline.Sub(now), 300)
	}
	a := kube.Attempt{ExecutionID: c.Execution.ID, Fence: w.LaunchFence, CPUMilli: c.Session.CPUMilli, MemoryMiB: c.Session.MemoryMiB, ScratchMiB: c.Session.ScratchMiB, Processes: c.Session.Processes, Seconds: seconds}
	provider, e := kube.NewWorkspacePhaseProvider(config.Pods, config.Secrets, config.Storage, config.Policy, a, p, b, phase, config.Runtime)
	if e != nil {
		return out, e
	}
	name, digest := provider.PlanIdentity()
	out.provider = provider
	out.plan = workspace.PhasePlan{Phase: phase, Name: name, Digest: digest, RunSeconds: seconds}
	out.id = workspace.PhaseIdentity{ExecutionID: w.ExecutionID, Binding: w.Binding, LaunchFence: w.LaunchFence, NamespaceUID: w.NamespaceUID, ClaimUID: w.ClaimUID, PVUID: w.PVUID, VolumeDigest: w.VolumeDigest, Phase: phase, Name: name, PlanDigest: digest}
	if out.row != nil {
		if out.row.PodName != name || out.row.PlanDigest != digest {
			return phaseState{}, workspace.ErrUncertain
		}
		out.id.PodUID = out.row.PodUID
	}
	return out, nil
}
func (s *Store) phaseGuard(c *Claim, g *Guard, check func(context.Context) error) kube.PhaseGuard {
	return func(ctx context.Context) error {
		if e := s.workspaceGuard(ctx, c, g); e != nil {
			return e
		}
		return check(ctx)
	}
}

// phaseLaunchGuard combines the current installation attestation with
// the advisory guard and current journal authorization. Recovery/cleanup
// deliberately uses phaseGuard alone; network drift must not strand an
// already-bound Pod. The installation check is mandatory for a launch.
func (s *Store) phaseLaunchGuard(c *Claim, g *Guard, installation kube.PhaseGuard, check func(context.Context) error) kube.PhaseGuard {
	return s.phaseGuard(c, g, func(ctx context.Context) error {
		if installation == nil {
			return workspace.ErrUncertain
		}
		if e := installation(ctx); e != nil {
			return e
		}
		if e := s.workspaceGuard(ctx, c, g); e != nil {
			return e
		}
		return check(ctx)
	})
}
func (s *Store) checkWorkspaceLaunch(ctx context.Context, c *Claim, g *Guard, installation kube.PhaseGuard) error {
	return s.phaseLaunchGuard(c, g, installation, func(context.Context) error { return nil })(ctx)
}
func phaseHandle(id workspace.PhaseIdentity) kube.Handle {
	return kube.Handle{Name: id.Name, UID: types.UID(id.PodUID)}
}
func phaseSecret(p model.WorkspacePhase) kube.WorkspacePhaseSecretReceipt {
	name := p.PodName + "-transfer"
	if p.Phase == workspace.Agent {
		name = p.PodName + "-agent"
	}
	return kube.WorkspacePhaseSecretReceipt{Name: name, UID: types.UID(p.SecretUID), CertificateDigest: p.CredentialDigest, DataDigest: p.SecretDataDigest}
}
func (s *Store) phaseRow(ctx context.Context, c *Claim, g *Guard, id workspace.PhaseIdentity) (model.WorkspacePhase, error) {
	_, rows, _, e := s.workspaceRecord(ctx, c, g)
	if e != nil {
		return model.WorkspacePhase{}, e
	}
	for _, p := range rows {
		if p.Phase == id.Phase && p.PodName == id.Name && p.PlanDigest == id.PlanDigest && p.PodUID == id.PodUID {
			return p, nil
		}
	}
	return model.WorkspacePhase{}, workspace.ErrUncertain
}

// startWorkspaceTransfer is the trusted one-shot phase startup path. It
// does NOT install the Secret until the actual scheduling-gate removal is
// durably confirmed. A lost certificate/key or ambiguous create holds the
// phase for cleanup; never mint a second credential, Pod or activation.
func (s *Store) startWorkspaceTransfer(ctx context.Context, c *Claim, g *Guard, phase string, config phaseProviderConfig, issuer phaseCredentialIssuer, brokerCA []byte) (workspace.PhaseIdentity, error) {
	st, e := s.transferPhaseState(ctx, c, g, phase, config)
	if e != nil {
		return workspace.PhaseIdentity{}, e
	}
	j := workspace.New(s.db)
	r := workspaceRef(c)
	read := s.phaseGuard(c, g, func(ctx context.Context) error { return j.CheckPhaseRead(ctx, r, st.plan) })
	create := s.phaseLaunchGuard(c, g, config.LaunchGuard, func(ctx context.Context) error { return j.CheckPhaseCreate(ctx, r, st.plan) })
	if st.row == nil {
		if e = j.PlanPhase(ctx, r, st.plan); e != nil {
			return st.id, e
		}
	}
	if st.row == nil || st.row.CreateRequestedAt == nil {
		if e = s.checkWorkspaceLaunch(ctx, c, g, config.LaunchGuard); e != nil {
			return st.id, e
		}
		if e = j.RequestPhaseCreate(ctx, r, st.plan); e != nil {
			return st.id, e
		}
		h, e := st.provider.Prepare(ctx, create)
		if e != nil {
			return st.id, e
		}
		st.id.PodUID = string(h.UID)
		if e = read(ctx); e != nil {
			return st.id, e
		}
		if e = j.ObservePod(ctx, r, st.id); e != nil {
			return st.id, e
		}
	} else if st.id.PodUID == "" {
		h, e := st.provider.RecoverPrepared(ctx, read)
		if e != nil {
			return st.id, e
		}
		st.id.PodUID = string(h.UID)
		if e = j.ObservePod(ctx, r, st.id); e != nil {
			return st.id, e
		}
	}
	p, e := s.phaseRow(ctx, c, g, st.id)
	if e != nil {
		return st.id, e
	}
	h := phaseHandle(st.id)
	// Recover only an already requested exact Secret. Even a current
	// holder may not create another after an indeterminate call.
	if p.SecretCreateRequestedAt != nil {
		receipt, e := st.provider.RecoverCredential(ctx, h, p.CredentialDigest, read)
		if e != nil {
			return st.id, e
		}
		if e = j.ObservePhaseSecret(ctx, r, st.id, receipt); e != nil {
			return st.id, e
		}
		return st.id, j.CheckPhaseRunning(ctx, r, st.id)
	}
	if issuer == nil || p.CredentialIssuedAt != nil || p.ActivationRequestedAt != nil {
		return st.id, workspace.ErrUncertain
	}
	recovered, e := st.provider.RecoverPrepared(ctx, read)
	if e != nil || recovered != h {
		return st.id, workspace.ErrUncertain
	}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return st.id, e
	}
	csr, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if e != nil {
		return st.id, e
	}
	keyDER, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		return st.id, e
	}
	defer clear(keyDER)
	if e = s.checkWorkspaceLaunch(ctx, c, g, config.LaunchGuard); e != nil {
		return st.id, e
	}
	certificate, e := issuer.IssueWorkspacePhase(ctx, r, st.id, csr, c.Lease.Deadline)
	if e != nil {
		return st.id, e
	}
	p, e = s.phaseRow(ctx, c, g, st.id)
	if e != nil {
		return st.id, e
	}
	if e = s.checkWorkspaceLaunch(ctx, c, g, config.LaunchGuard); e != nil {
		return st.id, e
	}
	if e = j.RequestActivate(ctx, r, st.id); e != nil {
		return st.id, e
	}
	activation := s.phaseLaunchGuard(c, g, config.LaunchGuard, func(ctx context.Context) error { return j.CheckPhaseActivation(ctx, r, st.id) })
	if e = st.provider.Activate(ctx, h, activation); e != nil {
		return st.id, e
	}
	if e = st.provider.ObserveActivated(ctx, h, activation); e != nil {
		return st.id, e
	}
	if e = j.ConfirmActivation(ctx, r, st.id); e != nil {
		return st.id, e
	}
	if e = s.checkWorkspaceLaunch(ctx, c, g, config.LaunchGuard); e != nil {
		return st.id, e
	}
	if e = j.RequestPhaseSecret(ctx, r, st.id); e != nil {
		return st.id, e
	}
	secretGuard := s.phaseLaunchGuard(c, g, config.LaunchGuard, func(ctx context.Context) error { return j.CheckPhaseSecretCreate(ctx, r, st.id) })
	creds := kube.WorkspacePhaseCredentials{BrokerCA: brokerCA, Certificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.DER}), PrivateKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})}
	defer clear(creds.PrivateKey)
	receipt, e := st.provider.InstallCredential(ctx, h, creds, p.CredentialDigest, secretGuard)
	if e != nil {
		return st.id, e
	}
	if e = j.ObservePhaseSecret(ctx, r, st.id, receipt); e != nil {
		return st.id, e
	}
	// The phase can already have finished successfully after the Secret
	// was observed; leave terminal evidence to the cleanup observer.
	return st.id, nil
}

// finishWorkspaceTransfer observes positive provider stop, persists it,
// releases the exact Secret and only then permits graceful Pod deletion
// and absence. After takeover all actions are read/cleanup-only.
func (s *Store) finishWorkspaceTransfer(ctx context.Context, c *Claim, g *Guard, phase string, config phaseProviderConfig) (bool, error) {
	st, e := s.transferPhaseState(ctx, c, g, phase, config)
	if e != nil {
		return false, e
	}
	return s.finishWorkspacePhase(ctx, c, g, st)
}
func (s *Store) finishWorkspacePhase(ctx context.Context, c *Claim, g *Guard, st phaseState) (bool, error) {
	if st.row == nil || st.row.CreateRequestedAt == nil {
		return false, workspace.ErrUncertain
	}
	if st.row.AbsentAt != nil {
		return true, nil
	}
	j := workspace.New(s.db)
	r := workspaceRef(c)
	read := s.phaseGuard(c, g, func(ctx context.Context) error { return j.CheckPhaseRead(ctx, r, st.plan) })
	if st.id.PodUID == "" {
		h, e := st.provider.RecoverPrepared(ctx, read)
		if e != nil {
			return false, e
		}
		st.id.PodUID = string(h.UID)
		if e = j.ObservePod(ctx, r, st.id); e != nil {
			return false, e
		}
	}
	p, e := s.phaseRow(ctx, c, g, st.id)
	if e != nil {
		return false, e
	}
	var stop kube.WorkspacePhaseStopReceipt
	if p.ProviderStopJSON == "" {
		never := p.ActivationRequestedAt == nil
		kind := kube.WorkspacePhaseTerminated
		if never {
			kind = kube.WorkspacePhaseNeverActivated
		}
		stopGuard := s.phaseGuard(c, g, func(ctx context.Context) error { return j.CheckPhaseStopRead(ctx, r, st.id, never) })
		stop, e = st.provider.ObserveStop(ctx, phaseHandle(st.id), kind, stopGuard)
		if e != nil && !never {
			cancel := s.phaseGuard(c, g, func(ctx context.Context) error { return j.CheckPhaseCancel(ctx, r, st.id) })
			// Only an actual aborted cleanup may request cancellation.
			if cancel(ctx) == nil {
				if cancelErr := st.provider.Cancel(ctx, phaseHandle(st.id), cancel); cancelErr != nil {
					return false, cancelErr
				}
			}
			if errors.Is(e, kube.ErrNotTerminated) {
				return false, nil
			}
			return false, e
		}
		if e != nil {
			return false, e
		}
		if _, e = j.ObserveProviderStop(ctx, r, st.id, stop); e != nil {
			return false, e
		}
	} else if json.Unmarshal([]byte(p.ProviderStopJSON), &stop) != nil {
		return false, workspace.ErrUncertain
	}
	p, e = s.phaseRow(ctx, c, g, st.id)
	if e != nil {
		return false, e
	}
	if p.SecretCreateRequestedAt != nil && p.SecretRemovedAt == nil {
		if p.SecretObservedAt == nil {
			got, e := st.provider.RecoverCredential(ctx, phaseHandle(st.id), p.CredentialDigest, read)
			if e != nil {
				return false, e
			}
			if e = j.ObservePhaseSecret(ctx, r, st.id, got); e != nil {
				return false, e
			}
			p, e = s.phaseRow(ctx, c, g, st.id)
			if e != nil {
				return false, e
			}
		}
		secret := phaseSecret(p)
		if e = j.RequestPhaseSecretRemoval(ctx, r, st.id, stop, secret); e != nil {
			return false, e
		}
		guard := s.phaseGuard(c, g, func(ctx context.Context) error { return j.CheckPhaseSecretRemoval(ctx, r, st.id, stop, secret) })
		done, e := st.provider.ReleaseCredential(ctx, stop, secret, guard)
		if e != nil || !done {
			return false, e
		}
		if e = j.ObservePhaseSecretRemoved(ctx, r, st.id, stop, secret); e != nil {
			return false, e
		}
	}
	guard := s.phaseGuard(c, g, func(ctx context.Context) error { return j.CheckPhaseRelease(ctx, r, st.id, stop) })
	done, e := st.provider.ReleasePod(ctx, stop, guard)
	if e != nil || !done {
		return false, e
	}
	if e = guard(ctx); e != nil {
		return false, e
	}
	d := p.TerminalDigest
	if d == "" {
		d = p.NeverActivatedDigest
	}
	if e = j.ObserveAbsent(ctx, r, st.id, d); e != nil {
		return false, e
	}
	return true, nil
}
