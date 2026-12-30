package leaseworker

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"time"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"

	"github.com/nlstn/delegrove/backend/internal/broker"
	"github.com/nlstn/delegrove/backend/internal/runner"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	node "k8s.io/api/node/v1"
)

type agentCredentialProvisioner interface {
	Provision(context.Context, broker.ExecutionRef) (broker.WorkloadCredentials, error)
}
type agentInputSource interface {
	WorkspaceAgentInput(context.Context, workspace.Ref) ([]byte, error)
}

// This capability is selected only at private installation assembly, never
// from task data or a mode parameter supplied by an ordinary caller.
type interactiveAgentProvisioner interface {
	WorkspaceInteractiveInput(context.Context, workspace.Ref) ([]byte, error)
	Provision(context.Context, broker.ExecutionRef, kube.WorkspaceInteractivePolicy, []byte, time.Time) (broker.InteractiveIssuedCredential, error)
}

// This separate private capability cannot be selected by a task. An
// ordinary interactive installation has no restored input/issuer methods.
type restoredInteractiveAgentProvisioner interface {
	WorkspaceRestoredInteractiveInput(context.Context, workspace.Ref) ([]byte, error)
	ProvisionRestored(context.Context, broker.ExecutionRef, kube.WorkspaceInteractivePolicy, []byte, time.Time) (broker.InteractiveIssuedCredential, error)
}

type interactiveAgentConfig struct {
	IssuerDigest        string
	Provisioner         interactiveAgentProvisioner
	RestoredProvisioner restoredInteractiveAgentProvisioner
}
type agentProviderConfig struct {
	Pods                      kube.PodAPI
	Secrets                   kube.PhaseSecretAPI
	Storage                   kube.WorkspaceAPI
	Sandbox                   kube.Policy
	Runtime                   *node.RuntimeClass
	BridgeImage, BrokerOrigin string
	BrokerCA                  []byte
	Provisioner               agentCredentialProvisioner
	InputSource               agentInputSource
	LaunchGuard               kube.PhaseGuard
	Interactive               *interactiveAgentConfig
}

func validAgentInstallation(cfg agentProviderConfig) bool {
	if cfg.Interactive != nil {
		return cfg.InputSource == nil && cfg.Provisioner == nil && cfg.Interactive.Provisioner != nil && workspaceCapabilityDigest(cfg.Interactive.IssuerDigest) && len(cfg.BrokerCA) == 0
	}
	return cfg.InputSource != nil && cfg.Provisioner != nil && len(cfg.BrokerCA) != 0
}

// Only the trusted input listener reads raw prompt/frozen environment. The
// non-secret durable pin reproduces the exact agent plan during stopped
// cleanup and recovery, including after user revocation.
func (s *Store) agentPhaseState(ctx context.Context, c *Claim, g *Guard, cfg agentProviderConfig, start bool) (phaseState, []byte, error) {
	var out phaseState
	var input []byte
	if cfg.Interactive != nil && (cfg.Interactive.Provisioner == nil || cfg.Provisioner != nil || cfg.InputSource != nil || !workspaceCapabilityDigest(cfg.Interactive.IssuerDigest)) {
		return out, nil, workspace.ErrUncertain
	}
	success := false
	defer func() {
		if !success {
			clear(input)
		}
	}()
	w, rows, p, e := s.workspaceRecord(ctx, c, g)
	if e != nil {
		return out, nil, e
	}
	j := workspace.New(s.db)
	restored := false
	if cfg.Interactive != nil {
		restored, e = j.RestoredExecutionRequired(ctx, workspaceRef(c))
		if e != nil {
			return out, nil, e
		}
		if restored && cfg.Interactive.RestoredProvisioner == nil {
			return out, nil, workspace.ErrUncertain
		}
	}
	findRow := func() {
		out.row = nil
		for i := range rows {
			if rows[i].Phase == workspace.Agent {
				out.row = &rows[i]
			}
		}
	}
	findRow()
	if !start && out.row == nil {
		return out, nil, workspace.ErrUncertain
	}
	needInput := start && (out.row == nil || out.row.ActivationRequestedAt == nil && out.row.SecretCreateRequestedAt == nil)
	if needInput {
		if restored {
			input, e = cfg.Interactive.RestoredProvisioner.WorkspaceRestoredInteractiveInput(ctx, workspaceRef(c))
		} else if cfg.Interactive != nil {
			input, e = cfg.Interactive.Provisioner.WorkspaceInteractiveInput(ctx, workspaceRef(c))
		} else if cfg.InputSource != nil {
			input, e = cfg.InputSource.WorkspaceAgentInput(ctx, workspaceRef(c))
		} else {
			return out, nil, workspace.ErrUncertain
		}
		if e != nil {
			return out, nil, e
		}
		w, rows, p, e = s.workspaceRecord(ctx, c, g)
		if e != nil {
			return out, nil, e
		}
		findRow()
	}
	pin, e := workspace.PinnedAgentInput(w)
	if e != nil {
		return out, nil, e
	}
	// The installation and exact preactivation pin must agree, including
	// for recovery. Never reinterpret an old one-shot Pod as interactive.
	expectedMode := ""
	if cfg.Interactive != nil {
		expectedMode = env.WorkspaceInteractiveV1
	}
	if pin.RunMode != expectedMode || expectedMode != "" && pin.JiraEnabled {
		return out, nil, workspace.ErrUncertain
	}
	if restored {
		provenance, e := j.RestoredPlanBinding(ctx, workspaceRef(c))
		if e != nil {
			return out, nil, e
		}
		out.resumeBinding = &provenance
		if needInput {
			parsed, e := env.DecodeWorkspaceResumeInput(input, pin.Digest)
			if e != nil || parsed.Binding != provenance || parsed.Resolution.ManifestDigest != w.EnvironmentDigest || parsed.Resolution.ResolutionDigest != w.ResolutionDigest || parsed.Resolution.Manifest.Image != pin.Image || parsed.Resolution.Manifest.ModelAlias != pin.ModelAlias {
				return out, nil, workspace.ErrUncertain
			}
		}
	} else if needInput {
		parsed, e := runner.DecodeWorkspaceAgentInput(input, pin.Digest)
		if e != nil || parsed.Resolution.ManifestDigest != w.EnvironmentDigest || parsed.Resolution.ResolutionDigest != w.ResolutionDigest ||
			parsed.Resolution.Manifest.Image != pin.Image || parsed.Resolution.Manifest.ModelAlias != pin.ModelAlias || parsed.JiraEnabled != pin.JiraEnabled || parsed.RunMode != pin.RunMode {
			return out, nil, workspace.ErrUncertain
		}
	}

	b, e := boundRecord(w, p)
	if e != nil {
		return out, nil, e
	}
	seconds := int64(0)
	if out.row != nil {
		seconds = out.row.RunSeconds
	} else {
		now, e := dbNow(s.db.WithContext(ctx))
		if e != nil {
			return out, nil, e
		}
		seconds = workspacePhaseSeconds(c.Lease.Deadline.Sub(now), 600)
	}
	a := kube.Attempt{ExecutionID: c.Execution.ID, Fence: w.LaunchFence, CPUMilli: c.Session.CPUMilli, MemoryMiB: c.Session.MemoryMiB, ScratchMiB: c.Session.ScratchMiB, Processes: c.Session.Processes, Seconds: seconds}
	policy := kube.WorkspaceAgentPolicy{Sandbox: cfg.Sandbox, AgentImage: pin.Image, BridgeImage: cfg.BridgeImage, BrokerOrigin: cfg.BrokerOrigin, ModelAlias: pin.ModelAlias, ManifestDigest: w.EnvironmentDigest, InputDigest: pin.Digest, JiraEnabled: pin.JiraEnabled}
	var provider *kube.WorkspacePhaseProvider
	if cfg.Interactive != nil {
		policy.RunMode = env.WorkspaceInteractiveV1
		private := kube.WorkspaceInteractivePolicy{WorkspaceAgentPolicy: policy, Installation: w.Binding, InteractiveIssuerDigest: cfg.Interactive.IssuerDigest}
		if restored {
			if needInput {
				plan, e := kube.NewWorkspaceRestoredInteractivePolicy(private, input)
				if e != nil {
					return out, nil, e
				}
				provider, e = kube.NewWorkspaceRestoredInteractiveProvider(cfg.Pods, cfg.Secrets, cfg.Storage, plan, a, p, b, cfg.Runtime)
				if e != nil {
					return out, nil, e
				}
			} else {
				if out.row == nil || out.resumeBinding == nil {
					return out, nil, workspace.ErrUncertain
				}
				provider, e = kube.NewWorkspaceRestoredInteractiveRecoveryProvider(cfg.Pods, cfg.Secrets, cfg.Storage, private, *out.resumeBinding, a, p, b, cfg.Runtime, out.row.PodName, out.row.PlanDigest)
			}
		} else {
			provider, e = kube.NewWorkspaceInteractiveProvider(cfg.Pods, cfg.Secrets, cfg.Storage, private, a, p, b, cfg.Runtime)
		}
		out.interactivePolicy = &private
	} else {
		provider, e = kube.NewWorkspaceAgentProvider(cfg.Pods, cfg.Secrets, cfg.Storage, policy, a, p, b, cfg.Runtime)
	}
	if e != nil {
		return out, nil, e
	}
	name, d := provider.PlanIdentity()
	out.provider = provider
	out.plan = workspace.PhasePlan{Phase: workspace.Agent, Name: name, Digest: d, RunSeconds: seconds}
	out.id = workspace.PhaseIdentity{ExecutionID: w.ExecutionID, Binding: w.Binding, LaunchFence: w.LaunchFence, NamespaceUID: w.NamespaceUID, ClaimUID: w.ClaimUID, PVUID: w.PVUID, VolumeDigest: w.VolumeDigest, Phase: workspace.Agent, Name: name, PlanDigest: d}
	if out.row != nil {
		if out.row.PodName != name || out.row.PlanDigest != d {
			return phaseState{}, nil, workspace.ErrUncertain
		}
		out.id.PodUID = out.row.PodUID
	}
	success = true
	return out, input, nil
}

// startWorkspaceAgent runs the fixed OpenCode agent only after the stage
// has matched sender/receiver proof and positive stopped/absent evidence.
// The agent gate is opened with no Secret, confirmation and both receipts
// commit, then the authenticated broker signs one exact credential and
// the controller installs the immutable projected Secret. No public
// assignment, real deployment or user credential use is enabled here.
func (s *Store) startWorkspaceAgent(ctx context.Context, c *Claim, g *Guard, cfg agentProviderConfig) (workspace.PhaseIdentity, error) {
	st, input, e := s.agentPhaseState(ctx, c, g, cfg, true)
	if e != nil {
		return workspace.PhaseIdentity{}, e
	}
	defer clear(input)
	j := workspace.New(s.db)
	r := workspaceRef(c)
	read := s.phaseGuard(c, g, func(ctx context.Context) error { return j.CheckPhaseRead(ctx, r, st.plan) })
	create := s.phaseLaunchGuard(c, g, cfg.LaunchGuard, func(ctx context.Context) error { return j.CheckPhaseCreate(ctx, r, st.plan) })
	if st.row == nil {
		if st.interactivePolicy != nil {
			plan := j.PlanInteractiveAgentPhase
			if st.resumeBinding != nil {
				plan = j.PlanRestoredInteractiveAgentPhase
			}
			qualified, err := plan(ctx, r, *st.interactivePolicy, cfg.Runtime, st.plan.RunSeconds)
			if err != nil || qualified.Phase != st.plan {
				return st.id, workspace.ErrUncertain
			}
		} else if e = j.PlanPhase(ctx, r, st.plan); e != nil {
			return st.id, e
		}
	}
	if st.row == nil || st.row.CreateRequestedAt == nil {
		if e = s.checkWorkspaceLaunch(ctx, c, g, cfg.LaunchGuard); e != nil {
			return st.id, e
		}
		if st.interactivePolicy != nil {
			create := j.RequestInteractiveAgentCreate
			if st.resumeBinding != nil {
				create = j.RequestRestoredInteractiveAgentCreate
			}
			qualified, err := create(ctx, r, *st.interactivePolicy, cfg.Runtime, st.plan.RunSeconds)
			if err != nil || qualified.Phase != st.plan {
				return st.id, workspace.ErrUncertain
			}
		} else if e = j.RequestPhaseCreate(ctx, r, st.plan); e != nil {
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
	row, e := s.phaseRow(ctx, c, g, st.id)
	if e != nil {
		return st.id, e
	}
	h := phaseHandle(st.id)
	if row.SecretCreateRequestedAt != nil {
		receipt, e := st.provider.RecoverCredential(ctx, h, row.CredentialDigest, read)
		if e != nil {
			return st.id, e
		}
		if e = j.ObservePhaseSecret(ctx, r, st.id, receipt); e != nil {
			return st.id, e
		}
		return st.id, j.CheckPhaseRunning(ctx, r, st.id)
	}
	if (cfg.Provisioner == nil && cfg.Interactive == nil) || len(input) == 0 || row.AgentCredentialRequestedAt != nil || row.CredentialIssuedAt != nil || row.ActivationRequestedAt != nil {
		return st.id, workspace.ErrUncertain
	}
	recovered, e := st.provider.RecoverPrepared(ctx, read)
	if e != nil || recovered != h {
		return st.id, workspace.ErrUncertain
	}
	if e = s.checkWorkspaceLaunch(ctx, c, g, cfg.LaunchGuard); e != nil {
		return st.id, e
	}
	if e = j.RequestActivate(ctx, r, st.id); e != nil {
		return st.id, e
	}
	activation := s.phaseLaunchGuard(c, g, cfg.LaunchGuard, func(ctx context.Context) error { return j.CheckPhaseActivation(ctx, r, st.id) })
	if e = st.provider.Activate(ctx, h, activation); e != nil {
		return st.id, e
	}
	if e = st.provider.ObserveActivated(ctx, h, activation); e != nil {
		return st.id, e
	}
	if e = j.ConfirmActivation(ctx, r, st.id); e != nil {
		return st.id, e
	}
	if e = s.checkWorkspaceLaunch(ctx, c, g, cfg.LaunchGuard); e != nil {
		return st.id, e
	}
	if st.interactivePolicy != nil {
		return st.id, s.installInteractiveAgentCredential(ctx, c, g, cfg, st, input)
	}
	if e = j.RequestAgentCredential(ctx, r, st.id.PodUID); e != nil {
		return st.id, e
	}
	if e = s.checkWorkspaceLaunch(ctx, c, g, cfg.LaunchGuard); e != nil {
		return st.id, e
	}
	creds, e := cfg.Provisioner.Provision(ctx, broker.ExecutionRef{ExecutionID: r.ExecutionID, SessionID: r.SessionID, HolderID: r.HolderID, Fence: r.Fence, PodUID: st.id.PodUID, Binding: r.Binding})
	if e != nil {
		return st.id, e
	}
	defer clear(creds.PrivateKeyPEM)
	row, e = s.phaseRow(ctx, c, g, st.id)
	if e != nil || row.CredentialIssuedAt == nil || row.CredentialExpiresAt == nil || !row.CredentialExpiresAt.Equal(creds.ExpiresAt) {
		return st.id, workspace.ErrUncertain
	}
	var local [32]byte
	if _, e = rand.Read(local[:]); e != nil {
		return st.id, e
	}
	defer clear(local[:])
	if e = s.checkWorkspaceLaunch(ctx, c, g, cfg.LaunchGuard); e != nil {
		return st.id, e
	}
	if e = j.RequestPhaseSecret(ctx, r, st.id); e != nil {
		return st.id, e
	}
	secretGuard := s.phaseLaunchGuard(c, g, cfg.LaunchGuard, func(ctx context.Context) error { return j.CheckPhaseSecretCreate(ctx, r, st.id) })
	receipt, e := st.provider.InstallAgentCredential(ctx, h, kube.WorkspaceAgentCredentials{BrokerCA: cfg.BrokerCA, Certificate: creds.CertificatePEM, PrivateKey: creds.PrivateKeyPEM, Ticket: creds.Ticket, LocalCapability: base64.RawURLEncoding.EncodeToString(local[:]), Input: input}, row.CredentialDigest, secretGuard)
	if e != nil {
		return st.id, e
	}
	if e = j.ObservePhaseSecret(ctx, r, st.id, receipt); e != nil {
		return st.id, e
	}
	return st.id, nil
}
func (s *Store) finishWorkspaceAgent(ctx context.Context, c *Claim, g *Guard, cfg agentProviderConfig) (bool, error) {
	st, input, e := s.agentPhaseState(ctx, c, g, cfg, false)
	if e != nil {
		return false, e
	}
	clear(input)
	return s.finishWorkspacePhase(ctx, c, g, st)
}

// The reserved mode uses the independent once-only issuer and immutable
// projection. Nothing can fall back to legacy credentials after a lost
// response. The worker verifies the positive phase credential receipt
// before adding the exact dedicated Secret and observing it.
func (s *Store) installInteractiveAgentCredential(ctx context.Context, c *Claim, g *Guard, cfg agentProviderConfig, st phaseState, input []byte) error {
	if cfg.Interactive == nil || st.interactivePolicy == nil || cfg.Interactive.Provisioner == nil || len(input) == 0 {
		return workspace.ErrUncertain
	}
	j := workspace.New(s.db)
	r := workspaceRef(c)
	var e error
	if st.resumeBinding != nil {
		if cfg.Interactive.RestoredProvisioner == nil {
			return workspace.ErrUncertain
		}
		e = j.RequestRestoredInteractiveCredential(ctx, r, st.id, *st.resumeBinding)
	} else {
		e = j.RequestInteractiveCredential(ctx, r, st.id)
	}
	if e != nil {
		return e
	}
	if e := s.checkWorkspaceLaunch(ctx, c, g, cfg.LaunchGuard); e != nil {
		return e
	}
	provision := cfg.Interactive.Provisioner.Provision
	if st.resumeBinding != nil {
		provision = cfg.Interactive.RestoredProvisioner.ProvisionRestored
	}
	creds, e := provision(ctx, broker.ExecutionRef{ExecutionID: r.ExecutionID, SessionID: r.SessionID, HolderID: r.HolderID, Fence: r.Fence, PodUID: st.id.PodUID, Binding: r.Binding}, *st.interactivePolicy, input, c.Lease.Deadline)
	if e != nil {
		return e
	}
	defer clear(creds.Material.PrivateKey)
	defer clear(creds.Material.Input)
	row, e := s.phaseRow(ctx, c, g, st.id)
	if e != nil || row.AgentCredentialRequestedAt == nil || row.CredentialIssuedAt == nil || row.CredentialExpiresAt == nil || !row.CredentialExpiresAt.Equal(creds.ExpiresAt) || row.CredentialDigest != creds.Fingerprint || creds.Generation == uuid.Nil {
		return workspace.ErrUncertain
	}
	if e = s.checkWorkspaceLaunch(ctx, c, g, cfg.LaunchGuard); e != nil {
		return e
	}
	if e = j.RequestPhaseSecret(ctx, r, st.id); e != nil {
		return e
	}
	secretGuard := s.phaseLaunchGuard(c, g, cfg.LaunchGuard, func(ctx context.Context) error { return j.CheckPhaseSecretCreate(ctx, r, st.id) })
	install := st.provider.InstallInteractiveCredential
	if st.resumeBinding != nil {
		install = st.provider.InstallRestoredInteractiveCredential
	}
	receipt, e := install(ctx, phaseHandle(st.id), creds.Material, row.CredentialDigest, secretGuard)
	if e != nil {
		return e
	}
	return j.ObservePhaseSecret(ctx, r, st.id, receipt)
}
