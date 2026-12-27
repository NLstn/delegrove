// The external probe ledger is a fail-closed persistence boundary. The public
// worker defaults to demo; the synthetic coordinator must record intent
// before contacting Kubernetes, bind the observed immutable UID, persist
// terminal evidence before removing the finalizer, and confirm absence before
// releasing scheduler capacity. No user request can write these records.
package leaseworker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/sandbox/hostlimits"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const KubernetesProbeAdapter = model.KubernetesProbeAdapter

var ErrExternalUncertain = errors.New("external workload creation or cleanup remains uncertain")
var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var namespacePattern = regexp.MustCompile(`^delegrove-sandbox-[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

// ExternalPlan identifies the immutable, non-secret desired Pod and its
// namespace incarnation. The digest is of the canonical trusted plan;
// reconciliation must reconstruct and verify that exact plan, not current
// configuration or arbitrary workload-provided labels.
type ExternalPlan struct {
	Binding      string
	Namespace    string
	NamespaceUID string
	Name         string
	Digest       string
	RunSeconds   int64
}

// ExternalIdentity is the trusted Kubernetes API namespace and Pod UID,
// coupled with the original launch fence and immutable plan digest.
type ExternalIdentity struct {
	Binding      string
	ExecutionID  uuid.UUID
	LaunchFence  int64
	Namespace    string
	NamespaceUID string
	Name         string
	PlanDigest   string
	PodUID       string
}

// TerminalEvidence comes only from positive provider control-plane status,
// never workload log output, an expired DB lease or a missing Pod. The caller
// must use the sandbox controller's exact UID/terminal-status validation before
// constructing it. The DB checks identity and monotonic transitions again.
type TerminalEvidence struct {
	Identity    ExternalIdentity
	ContainerID string
	NodeName    string                       `json:",omitempty"`
	Usage       *hostlimits.UsageObservation `json:"-"` // optional independently trusted final sample; not part of terminal status proof
	StartedAt   time.Time
	FinishedAt  time.Time
	Phase       string
	Reason      string
	ExitCode    int32
}

func (e TerminalEvidence) digest() (string, error) {
	if e.ContainerID == "" || len(e.ContainerID) > 512 || (e.NodeName != "" && !hostlimits.ValidNode(e.NodeName)) || e.StartedAt.IsZero() || e.FinishedAt.IsZero() || e.FinishedAt.Before(e.StartedAt) ||
		(e.Phase != "Succeeded" && e.Phase != "Failed") || e.Reason == "ContainerStatusUnknown" || e.Reason == "Unknown" || e.Reason == "NodeLost" || len(e.Reason) > 128 ||
		(e.Phase == "Succeeded" && e.ExitCode != 0) {
		return "", ErrExternalUncertain
	}
	// UTC normalization makes identical observations stable across DB/clients.
	e.StartedAt = e.StartedAt.UTC().Truncate(time.Microsecond)
	e.FinishedAt = e.FinishedAt.UTC().Truncate(time.Microsecond)
	raw, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:]), nil
}

// CleanupEvidence is produced only after revalidating the namespace
// incarnation and observing the exact Pod absent after its durable terminal
// observation. Its digest refers to the persisted terminal evidence.
type CleanupEvidence struct {
	Identity       ExternalIdentity
	TerminalDigest string
}

func expectedPodName(id uuid.UUID, fence int64) string {
	return "dg-" + strings.ReplaceAll(id.String(), "-", "") + "-" + strconv.FormatInt(fence, 10)
}
func validIdentity(s string) bool {
	v, e := uuid.Parse(s)
	return e == nil && v != uuid.Nil && v.String() == s
}
func validResult(s string) bool {
	return s == model.Succeeded || s == model.Failed || s == model.Cancelled
}

func externalRow(tx *gorm.DB, id uuid.UUID) (*model.ExternalWorkload, error) {
	var w model.ExternalWorkload
	err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&w, "execution_id = ?", id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &w, nil
}

func identity(w *model.ExternalWorkload) ExternalIdentity {
	return ExternalIdentity{Binding: w.Binding, ExecutionID: w.ExecutionID, LaunchFence: w.LaunchFence, Namespace: w.Namespace, NamespaceUID: w.NamespaceUID, Name: w.Name, PlanDigest: w.PlanDigest, PodUID: w.PodUID}
}
func samePlan(w *model.ExternalWorkload, l *model.WorkerLease, p ExternalPlan) bool {
	return w.Binding == l.Binding && p.Binding == l.Binding && w.SessionID == l.SessionID && w.ExecutionID == l.ExecutionID && w.LaunchFence == l.Fence && w.Namespace == p.Namespace && w.NamespaceUID == p.NamespaceUID && w.Name == p.Name && w.PlanDigest == p.Digest && w.RunSeconds == p.RunSeconds
}
func externalWith(tx *gorm.DB, l *model.WorkerLease) (*model.ExternalWorkload, error) {
	w, err := externalRow(tx, l.ExecutionID)
	if err != nil {
		return nil, err
	}
	if w == nil || w.Binding != l.Binding || w.SessionID != l.SessionID || w.LaunchFence < 1 || w.LaunchFence > l.Fence {
		return nil, ErrExternalUncertain
	}
	return w, nil
}
func canLaunch(tx *gorm.DB, session model.Session, l *model.WorkerLease, now time.Time) error {
	if l.Phase != Starting {
		return ErrStale
	}
	stop, err := stopReason(tx, session, l, now)
	if err != nil {
		return err
	}
	if stop != "" {
		return ErrStale
	}
	return nil
}

// claimKubernetesProbe reuses the atomic reservation scheduler for one
// exact installation binding, never the default demo queue.
func (s *Store) claimKubernetesProbe(ctx context.Context) (*Claim, *Guard, error) {
	return s.claimNextForAdapter(ctx, KubernetesProbeAdapter)
}

func (s *Store) planExternal(ctx context.Context, c *Claim, p ExternalPlan) error {
	if c == nil || c.Lease.Adapter != KubernetesProbeAdapter {
		return ErrStale
	}
	if !model.ValidExecutionBinding(p.Binding) || p.Binding != c.Lease.Binding || len(p.Namespace) > 63 || !namespacePattern.MatchString(p.Namespace) || !validIdentity(p.NamespaceUID) ||
		!digestPattern.MatchString(p.Digest) || p.RunSeconds < 1 || p.RunSeconds > 3600 || p.Name != expectedPodName(c.Execution.ID, c.Lease.Fence) {
		return ErrExternalUncertain
	}
	return s.withLeaseAdapter(ctx, c, KubernetesProbeAdapter, func(tx *gorm.DB, session model.Session, l *model.WorkerLease, now time.Time) error {
		if err := canLaunch(tx, session, l, now); err != nil {
			return err
		}
		if time.Duration(p.RunSeconds)*time.Second > l.Deadline.Sub(now)+time.Second {
			return ErrExternalUncertain
		}
		w, err := externalRow(tx, l.ExecutionID)
		if err != nil {
			return err
		}
		if w != nil {
			if samePlan(w, l, p) {
				return nil
			}
			return ErrExternalUncertain
		}
		return tx.Create(&model.ExternalWorkload{Binding: l.Binding, ExecutionID: l.ExecutionID, SessionID: l.SessionID, LaunchFence: l.Fence,
			Namespace: p.Namespace, NamespaceUID: p.NamespaceUID, Name: p.Name, PlanDigest: p.Digest, RunSeconds: p.RunSeconds, PlannedAt: now}).Error
	})
}

// createExternalIntent is one-shot. The caller may issue at most one create
// request after this transaction commits. On any uncertain response, GET and
// verify the original plan; do not make a new create request. Absence alone
// after intent cannot distinguish delayed creation from failed creation.
func (s *Store) createExternalIntent(ctx context.Context, c *Claim) error {
	return s.withLeaseAdapter(ctx, c, KubernetesProbeAdapter, func(tx *gorm.DB, session model.Session, l *model.WorkerLease, now time.Time) error {
		if err := canLaunch(tx, session, l, now); err != nil {
			return err
		}
		w, err := externalWith(tx, l)
		if err != nil {
			return err
		}
		if w.LaunchFence != l.Fence || w.CreateRequestedAt != nil || w.PodUID != "" {
			return ErrExternalUncertain
		}
		return tx.Model(w).Update("create_requested_at", now).Error
	})
}

// bindExternalUID accepts the exact admitted identity (validated by the
// trusted provider controller). Recovery can bind a still-gated Pod after
// losing the initial create response, but never changes a recorded UID.
func (s *Store) bindExternalUID(ctx context.Context, c *Claim, id ExternalIdentity) error {
	if !validIdentity(id.PodUID) {
		return ErrExternalUncertain
	}
	return s.withLeaseAdapter(ctx, c, KubernetesProbeAdapter, func(tx *gorm.DB, _ model.Session, l *model.WorkerLease, now time.Time) error {
		w, err := externalWith(tx, l)
		if err != nil {
			return err
		}
		if w.CreateRequestedAt == nil || w.TerminalObservedAt != nil {
			return ErrExternalUncertain
		}
		expected := identity(w)
		expected.PodUID = id.PodUID
		if expected != id || (w.PodUID != "" && w.PodUID != id.PodUID) {
			return ErrExternalUncertain
		}
		if w.PodUID == id.PodUID {
			return nil
		}
		return tx.Model(w).Updates(map[string]any{"pod_uid": id.PodUID, "bound_at": now}).Error
	})
}

// Only a live original launch fence can request activation. A takeover in
// cleaning state may inspect/cancel the original Pod but never activate it.
func (s *Store) activateExternalIntent(ctx context.Context, c *Claim, id ExternalIdentity) error {
	return s.withLeaseAdapter(ctx, c, KubernetesProbeAdapter, func(tx *gorm.DB, session model.Session, l *model.WorkerLease, now time.Time) error {
		if err := canLaunch(tx, session, l, now); err != nil {
			return err
		}
		w, err := externalWith(tx, l)
		if err != nil {
			return err
		}
		if w.LaunchFence != l.Fence || w.CreateRequestedAt == nil || w.BoundAt == nil || w.PodUID == "" ||
			identity(w) != id || w.ActivationRequestedAt != nil || w.TerminalObservedAt != nil {
			return ErrExternalUncertain
		}
		return tx.Model(w).Update("activation_requested_at", now).Error
	})
}

func (s *Store) recordExternalActivation(ctx context.Context, c *Claim, id ExternalIdentity) error {
	return s.withLeaseAdapter(ctx, c, KubernetesProbeAdapter, func(tx *gorm.DB, _ model.Session, l *model.WorkerLease, now time.Time) error {
		w, err := externalWith(tx, l)
		if err != nil {
			return err
		}
		if w.LaunchFence != l.Fence || w.ActivationRequestedAt == nil || w.PodUID == "" || identity(w) != id || w.TerminalObservedAt != nil {
			return ErrExternalUncertain
		}
		if w.ActivatedAt != nil && l.Phase == Executing {
			return nil
		}
		if l.Phase != Starting || w.ActivatedAt != nil {
			return ErrStale
		}
		if err = tx.Model(w).Update("activated_at", now).Error; err != nil {
			return err
		}
		return tx.Model(l).Updates(map[string]any{"phase": Executing, "expires_at": now.Add(s.ttl)}).Error
	})
}

func (s *Store) heartbeatExternal(ctx context.Context, c *Claim) (string, error) {
	var stop string
	err := s.withLeaseAdapter(ctx, c, KubernetesProbeAdapter, func(tx *gorm.DB, session model.Session, l *model.WorkerLease, now time.Time) error {
		var err error
		stop, err = stopReason(tx, session, l, now)
		if err != nil {
			return err
		}
		return tx.Model(l).Update("expires_at", now.Add(s.ttl)).Error
	})
	return stop, err
}

func (s *Store) beginExternalCleanup(ctx context.Context, c *Claim, result string) error {
	if result != model.Failed && result != model.Cancelled {
		return ErrExternalUncertain
	}
	return s.withLeaseAdapter(ctx, c, KubernetesProbeAdapter, func(tx *gorm.DB, session model.Session, l *model.WorkerLease, now time.Time) error {
		if l.Phase == Cleaning {
			return nil
		}
		if l.Phase != Starting && l.Phase != Executing {
			return ErrStale
		}
		stop, reason, err := stopDisposition(tx, session, l, now)
		if err != nil {
			return err
		} else if stop != "" {
			result = stop
		}
		if reason == "" {
			if l.Phase == Starting && result == model.Failed {
				reason = model.UsageFailedStart
			} else {
				reason = defaultUsageReason(result, true)
			}
		}
		return tx.Model(l).Updates(map[string]any{"phase": Cleaning, "result": result, "end_reason": reason, "expires_at": now.Add(s.ttl)}).Error
	})
}

// Record positive provider termination before ANY finalizer-removal call. A
// repeated observation is idempotent only when every evidence field matches.
func (s *Store) recordExternalTermination(ctx context.Context, c *Claim, e TerminalEvidence) (string, error) {
	digest, err := e.digest()
	if err != nil {
		return "", err
	}
	err = s.withLeaseAdapter(ctx, c, KubernetesProbeAdapter, func(tx *gorm.DB, session model.Session, l *model.WorkerLease, now time.Time) error {
		w, err := externalWith(tx, l)
		if err != nil {
			return err
		}
		if w.CreateRequestedAt == nil || w.BoundAt == nil || w.PodUID == "" || identity(w) != e.Identity {
			return ErrExternalUncertain
		}
		if w.TerminalObservedAt != nil {
			if w.TerminalDigest == digest {
				return nil
			}
			return ErrExternalUncertain
		}
		result := l.Result
		if result == "" {
			result = model.Failed
			if e.Phase == "Succeeded" && e.ExitCode == 0 && w.ActivationRequestedAt != nil {
				result = model.Succeeded
			}
		}
		if !validResult(result) {
			return ErrStale
		}
		stop, reason, err := stopDisposition(tx, session, l, now)
		if err != nil {
			return err
		} else if stop != "" {
			result = stop
		}
		if reason == "" {
			reason = l.EndReason
		}
		if reason == "" {
			if e.Reason == "OOMKilled" && result == model.Failed {
				reason = model.UsageResourceLimit
			} else {
				reason = defaultUsageReason(result, true)
			}
		}
		if reason == model.UsageFailedStart {
			reason = model.UsageInfrastructureFailure
		}
		updates := map[string]any{"terminal_observed_at": now, "terminal_digest": digest, "container_id": e.ContainerID, "container_node": e.NodeName,
			"container_started_at": e.StartedAt.UTC().Truncate(time.Microsecond), "container_finished_at": e.FinishedAt.UTC().Truncate(time.Microsecond), "container_phase": e.Phase, "container_reason": e.Reason, "container_exit_code": e.ExitCode}
		if sample := e.Usage; sample != nil && sample.PodUID == e.Identity.PodUID && sample.Node == e.NodeName && !sample.ObservedAt.Before(e.FinishedAt) && !sample.ObservedAt.After(now.Add(time.Second)) && (sample.CPUUsec == nil || *sample.CPUUsec >= 0) && (sample.MemoryPeakBytes == nil || *sample.MemoryPeakBytes >= 0) && (sample.CPUUsec != nil || sample.MemoryPeakBytes != nil) {
			updates["measured_cpu_usec"] = sample.CPUUsec
			updates["peak_memory_bytes"] = sample.MemoryPeakBytes
			updates["usage_observed_at"] = sample.ObservedAt.UTC().Truncate(time.Microsecond)
		}
		if err = tx.Model(w).Updates(updates).Error; err != nil {
			return err
		}
		return tx.Model(l).Updates(map[string]any{"phase": Cleaning, "result": result, "end_reason": reason, "expires_at": now.Add(s.ttl)}).Error
	})
	if err != nil {
		return "", err
	}
	return digest, nil
}

func (s *Store) confirmExternalCleanup(ctx context.Context, c *Claim, e CleanupEvidence) error {
	return s.withLeaseAdapter(ctx, c, KubernetesProbeAdapter, func(tx *gorm.DB, _ model.Session, l *model.WorkerLease, now time.Time) error {
		w, err := externalWith(tx, l)
		if err != nil {
			return err
		}
		if l.Phase != Cleaning || w.CreateRequestedAt == nil || w.PodUID == "" || w.TerminalObservedAt == nil || !digestPattern.MatchString(e.TerminalDigest) ||
			w.TerminalDigest != e.TerminalDigest || identity(w) != e.Identity {
			return ErrExternalUncertain
		}
		if _, err = persistedTerminal(w); err != nil {
			return err
		}
		if w.CleanupConfirmedAt != nil {
			return nil
		}
		return tx.Model(w).Update("cleanup_confirmed_at", now).Error
	})
}

// Finalize only after a DB-committed no-create path or exact durable cleanup.
// The session, execution, terminal event and capacity release are atomic.
func (s *Store) finishExternal(ctx context.Context, c *Claim) error {
	return s.withLeaseAdapter(ctx, c, KubernetesProbeAdapter, func(tx *gorm.DB, session model.Session, l *model.WorkerLease, now time.Time) error {
		if l.Phase != Cleaning || !validResult(l.Result) {
			return ErrStale
		}
		w, err := externalRow(tx, l.ExecutionID)
		if err != nil {
			return err
		}
		if w != nil {
			if w.Binding != l.Binding || w.SessionID != l.SessionID || w.LaunchFence < 1 || w.LaunchFence > l.Fence {
				return ErrExternalUncertain
			}
			if w.CreateRequestedAt != nil {
				if w.PodUID == "" || w.TerminalObservedAt == nil || !digestPattern.MatchString(w.TerminalDigest) || w.CleanupConfirmedAt == nil {
					return ErrExternalUncertain
				}
				if _, err = persistedTerminal(w); err != nil {
					return err
				}
			} else if w.PodUID != "" || w.ActivationRequestedAt != nil || w.TerminalObservedAt != nil || w.CleanupConfirmedAt != nil {
				return ErrExternalUncertain
			}
		}
		result := l.Result
		if result == model.Succeeded && (w == nil || w.CreateRequestedAt == nil) {
			return ErrExternalUncertain
		}
		stop, reason, err := stopDisposition(tx, session, l, now)
		if err != nil {
			return err
		} else if stop != "" {
			result = stop
		}
		var started *time.Time
		if w != nil {
			started = w.ContainerStartedAt
		}
		if reason == "" {
			reason = l.EndReason
		}
		if reason == "" {
			reason = defaultUsageReason(result, started != nil)
		}
		if reason == model.UsageFailedStart && started != nil {
			reason = model.UsageInfrastructureFailure
		}
		if err = tx.Model(l).Updates(map[string]any{"phase": Terminal, "result": result, "end_reason": reason}).Error; err != nil {
			return err
		}
		end := model.UsageEnd{Reserved: true, WorkStartedAt: started, Reason: reason}
		if w != nil && w.UsageObservedAt != nil && w.ContainerFinishedAt != nil && w.TerminalObservedAt != nil &&
			hostlimits.ValidNode(w.ContainerNode) && !w.UsageObservedAt.Before(*w.ContainerFinishedAt) && !w.UsageObservedAt.After(w.TerminalObservedAt.Add(time.Second)) {
			if w.MeasuredCPUUsec != nil && *w.MeasuredCPUUsec >= 0 {
				end.MeasuredCPUUsec = w.MeasuredCPUUsec
			}
			if w.PeakMemoryBytes != nil && *w.PeakMemoryBytes >= 0 {
				end.PeakMemoryBytes = w.PeakMemoryBytes
			}
		}
		return finishRows(tx, session, l.ExecutionID, result, "External probe "+result+"; cleanup confirmed or never requested", now, end)
	})
}

// Recovery obtains an advisory guard and new database fence, preserving any
// original launch identity and every durable receipt. It NEVER calls create
// or activates an external pod. The caller must reconcile through the trusted
// provider; a missing Pod after ambiguous create still holds capacity.
func (s *Store) recoverExternal(ctx context.Context) (*Claim, *Guard, error) {
	binding, err := s.bindingFor(KubernetesProbeAdapter)
	if err != nil {
		return nil, nil, err
	}
	var candidates []candidate
	err = s.db.WithContext(ctx).Table("worker_leases").Select("session_id,execution_id").
		Where("adapter = ? AND binding = ? AND phase <> ? AND expires_at <= clock_timestamp()", KubernetesProbeAdapter, binding, Terminal).
		Order("expires_at,execution_id").Limit(64).Scan(&candidates).Error
	if err != nil {
		return nil, nil, err
	}
	for _, v := range candidates {
		g, err := s.tryGuard(ctx, v.ExecutionID)
		if errors.Is(err, ErrIdle) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		var recovered *Claim
		err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			var session model.Session
			if err := sessionMetadata(tx).Clauses(clause.Locking{Strength: "UPDATE"}).Take(&session, "id = ?", v.SessionID).Error; err != nil {
				return err
			}
			var l model.WorkerLease
			if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&l, "execution_id = ? AND session_id = ?", v.ExecutionID, v.SessionID).Error; err != nil {
				return err
			}
			now, err := dbNow(tx)
			if err != nil {
				return err
			}
			if l.Adapter != KubernetesProbeAdapter || l.Binding != binding || l.Phase == Terminal || now.Before(l.ExpiresAt) || session.RunnerMode != "shared" || session.ExecutionAdapter != KubernetesProbeAdapter || session.ExecutionBinding != binding ||
				(session.Status != model.Running && session.Status != model.CancelRequested) {
				return ErrIdle
			}
			if l.Fence == int64(^uint64(0)>>1) {
				return fmt.Errorf("external fence exhausted")
			}
			result := model.Failed
			reason := model.UsageWorkerLost
			w, err := externalRow(tx, l.ExecutionID)
			if err != nil {
				return err
			}
			if w != nil && (w.Binding != l.Binding || w.SessionID != l.SessionID) {
				return ErrExternalUncertain
			}
			if w != nil && w.SessionID == l.SessionID && w.TerminalObservedAt != nil && validResult(l.Result) {
				result = l.Result
				reason = l.EndReason
				if reason == "" {
					reason = defaultUsageReason(result, w.ContainerStartedAt != nil)
				}
			}
			stop, cause, err := stopDisposition(tx, session, &l, now)
			if err != nil {
				return err
			} else if stop != "" {
				result = stop
				reason = cause
			}
			l.Fence++
			l.HolderID = s.holder
			l.Phase = Cleaning
			l.Result = result
			l.EndReason = reason
			l.ExpiresAt = now.Add(s.ttl)
			if err = tx.Model(&l).Updates(map[string]any{"fence": l.Fence, "holder_id": l.HolderID, "phase": l.Phase, "result": l.Result, "end_reason": reason, "expires_at": l.ExpiresAt}).Error; err != nil {
				return err
			}
			recovered = &Claim{Session: session, Execution: model.Execution{ID: v.ExecutionID, SessionID: v.SessionID}, Lease: l}
			return nil
		})
		if err == nil {
			return recovered, g, nil
		}
		g.Close()
		if errors.Is(err, ErrIdle) {
			continue
		}
		return nil, nil, err
	}
	return nil, nil, ErrIdle
}

func (s *Store) inspectExternal(ctx context.Context, c *Claim) (*model.ExternalWorkload, error) {
	var w *model.ExternalWorkload
	err := s.withLeaseAdapter(ctx, c, KubernetesProbeAdapter, func(tx *gorm.DB, _ model.Session, l *model.WorkerLease, _ time.Time) error {
		var err error
		w, err = externalRow(tx, l.ExecutionID)
		if err != nil {
			return err
		}
		if w != nil && (w.Binding != l.Binding || w.SessionID != l.SessionID || w.LaunchFence < 1 || w.LaunchFence > l.Fence) {
			return ErrExternalUncertain
		}
		return nil
	})
	return w, err
}
