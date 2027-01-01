package broker

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/sandbox/hostlimits"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
	"k8s.io/apimachinery/pkg/types"
)

// Only fixed synthetic case labels and durations are emitted. Never include
// owner/session IDs, provider/credential content, source, output or timestamps.
// NULL means unavailable; no estimated CPU or memory value is substituted.
type pilotCaseMeasurement struct {
	Case                                  string                 `json:"case"`
	Outcome                               string                 `json:"outcome"`
	Reason                                string                 `json:"reason"`
	QueueWaitMicros                       *int64                 `json:"queue_wait_us"`
	AllocatedMicros                       *int64                 `json:"allocated_us"`
	AgentRuntimeMicros                    *int64                 `json:"agent_runtime_us"`
	AgentStopObservedToReleaseMicros      *int64                 `json:"agent_stop_observed_to_release_us"`
	StorageReclaimedToReleaseMicros       *int64                 `json:"storage_reclaimed_to_release_us"`
	MeasuredCPUUsec                       *int64                 `json:"measured_cpu_us"`
	PeakMemoryBytes                       *int64                 `json:"peak_memory_bytes"`
	RunnerWeightMilli                     *int64                 `json:"runner_weight_milli"`
	LegacyWeight                          bool                   `json:"legacy_weight"`
	WeightedNanoseconds                   *int64                 `json:"weighted_ns"`
	AllocationOutsideAgentMicros          *int64                 `json:"allocation_outside_agent_us"`
	PreflightMicros                       *int64                 `json:"preflight_us"`
	ReservationToStorageRequestMicros     *int64                 `json:"reservation_to_storage_request_us"`
	StorageRequestToBoundMicros           *int64                 `json:"storage_request_to_bound_us"`
	StorageBoundToStageRequestMicros      *int64                 `json:"storage_bound_to_stage_request_us"`
	StageAbsentToAgentRequestMicros       *int64                 `json:"stage_absent_to_agent_request_us"`
	AgentAbsentToCollectorRequestMicros   *int64                 `json:"agent_absent_to_collector_request_us"`
	CollectorAbsentToReclaimRequestMicros *int64                 `json:"collector_absent_to_reclaim_request_us"`
	ReclaimRequestToReclaimedMicros       *int64                 `json:"reclaim_request_to_reclaimed_us"`
	Stage                                 *pilotPhaseMeasurement `json:"stage"`
	Agent                                 *pilotPhaseMeasurement `json:"agent"`
	Collector                             *pilotPhaseMeasurement `json:"collector"`
	GrantAcquisitionKnown                 int                    `json:"grant_acquisition_known"`
	GrantAcquisitionMicros                *int64                 `json:"grant_acquisition_us"`
	GrantAcquisitionInterstepMicros       *int64                 `json:"grant_acquisition_interstep_us"`
	GrantRetirementCount                  int                    `json:"grant_retirement_count"`
	GrantRetirementKnown                  int                    `json:"grant_retirement_known"`
	MaxGrantRetirementMicros              *int64                 `json:"max_grant_retirement_us"`
	TimingOrderAnomalies                  int                    `json:"timing_order_anomalies"`
	HostPhaseCount                        int                    `json:"host_phase_count"`
	HostCPUKnownPhases                    int                    `json:"host_cpu_known_phases"`
	HostPeakKnownPhases                   int                    `json:"host_peak_known_phases"`
	HostWorkspaceCPUUsec                  *int64                 `json:"host_workspace_cpu_us"`
	HostWorkspacePeakBytes                *int64                 `json:"host_workspace_peak_bytes"`
	HostObservationErrors                 int                    `json:"host_observation_errors"`
	HostSampledCPUKnownPhases             int                    `json:"host_sampled_cpu_known_phases"`
	HostSampledPeakKnownPhases            int                    `json:"host_sampled_peak_known_phases"`
	HostSampledCPUUsecLowerBound          *int64                 `json:"host_sampled_cpu_lower_bound_us"`
	HostSampledPeakBytesLowerBound        *int64                 `json:"host_sampled_peak_lower_bound_bytes"`
}

// A phase's journal timestamps use the database clock. Provider runtime
// is independently qualified and only compares the two provider timestamps.
type pilotPhaseMeasurement struct {
	RequestToBoundMicros                    *int64 `json:"request_to_bound_us"`
	BoundToActivationMicros                 *int64 `json:"bound_to_activation_us"`
	BoundToActivationRequestMicros          *int64 `json:"bound_to_activation_request_us"`
	ActivationRequestToConfirmedMicros      *int64 `json:"activation_request_to_confirmed_us"`
	BoundToCredentialIssuedMicros           *int64 `json:"bound_to_credential_issued_us"`
	AgentCredentialRequestToIssuedMicros    *int64 `json:"agent_credential_request_to_issued_us"`
	ActivationToSecretRequestMicros         *int64 `json:"activation_to_secret_request_us"`
	CredentialIssuedToSecretRequestMicros   *int64 `json:"credential_issued_to_secret_request_us"`
	SecretRequestToObservedMicros           *int64 `json:"secret_request_to_observed_us"`
	SecretObservedToStopObservedMicros      *int64 `json:"secret_observed_to_stop_observed_us"`
	StopObservedToSecretDeleteRequestMicros *int64 `json:"stop_observed_to_secret_delete_request_us"`
	SecretRemovedToAbsentMicros             *int64 `json:"secret_removed_to_absent_us"`
	ActivationToStopObservedMicros          *int64 `json:"activation_to_stop_observed_us"`
	StopObservedToAbsentMicros              *int64 `json:"stop_observed_to_absent_us"`
	RequestToAbsentMicros                   *int64 `json:"request_to_absent_us"`
	SecretRetirementMicros                  *int64 `json:"secret_retirement_us"`
	ProviderRuntimeMicros                   *int64 `json:"provider_runtime_us"`
	HostCPUUsec                             *int64 `json:"host_cpu_us"`
	HostMemoryPeakBytes                     *int64 `json:"host_memory_peak_bytes"`
	HostSampledCPUUsecLowerBound            *int64 `json:"host_sampled_cpu_lower_bound_us"`
	HostSampledPeakBytesLowerBound          *int64 `json:"host_sampled_peak_lower_bound_bytes"`
}

func pilotElapsed(start, end time.Time) (*int64, error) {
	if start.IsZero() || end.IsZero() {
		return nil, nil
	}
	if end.Before(start) {
		return nil, errors.New("pilot evidence timestamps out of order")
	}
	value := end.Sub(start).Microseconds()
	return &value, nil
}

func pilotMeasurement(label string, usage model.ExecutionUsage, row *model.ExecutionWorkspace, phase *model.WorkspacePhase) (pilotCaseMeasurement, error) {
	m := pilotCaseMeasurement{Case: label, Outcome: usage.Outcome, Reason: usage.EndReason, QueueWaitMicros: usage.QueueWaitMicros, AllocatedMicros: usage.AllocatedMicros, MeasuredCPUUsec: usage.MeasuredCPUUsec, PeakMemoryBytes: usage.PeakMemoryBytes}
	for _, value := range []*int64{m.QueueWaitMicros, m.AllocatedMicros, m.MeasuredCPUUsec, m.PeakMemoryBytes} {
		if value != nil && *value < 0 {
			return m, errors.New("negative pilot receipt measurement")
		}
	}
	if usage.WeightMilli > 0 {
		weight := usage.WeightMilli
		m.RunnerWeightMilli = &weight
		m.LegacyWeight = usage.LegacySize
	}
	m.WeightedNanoseconds = usage.WeightedNanoseconds
	if usage.ReservedAt != nil {
		m.PreflightMicros = model.BoundedPreclaimCheckMicros(usage.PreclaimCheckMicros)
	}
	if m.WeightedNanoseconds != nil && *m.WeightedNanoseconds < 0 {
		return m, errors.New("negative weighted pilot receipt")
	}
	if usage.ReleasedAt.IsZero() {
		return m, errors.New("missing pilot usage release")
	}
	// The unclaimed cancellation records exact zero allocation but has no
	// agent/cleanup measurements. Do not fabricate those durations.
	if usage.ReservedAt == nil {
		if row != nil || phase != nil || usage.AllocatedMicros == nil || *usage.AllocatedMicros != 0 || usage.EndReason != model.UsageCancelledBeforeClaim {
			return m, errors.New("invalid unclaimed pilot evidence")
		}
		return m, nil
	}
	if row == nil || phase == nil || row.ExecutionID != usage.ExecutionID || phase.ExecutionID != usage.ExecutionID || phase.Phase != workspace.Agent || row.ReclaimedAt == nil || row.FinalizedAt == nil || row.ReclaimProofDigest == "" || phase.TerminalObservedAt == nil || phase.AbsentAt == nil || phase.SecretRemovedAt == nil {
		return m, errors.New("missing exact claimed pilot cleanup evidence")
	}
	var stop kube.WorkspacePhaseStopReceipt
	if e := json.Unmarshal([]byte(phase.ProviderStopJSON), &stop); e != nil || stop.Kind != kube.WorkspacePhaseTerminated || !stop.ValidFor(phase.PodName, types.UID(phase.PodUID), phase.PlanDigest) || stop.SidecarDigest == "" {
		return m, errors.New("invalid pilot agent provider stop")
	}
	var e error
	m.AgentRuntimeMicros, e = pilotElapsed(stop.StartedAt, stop.FinishedAt)
	if e != nil {
		return m, e
	}
	if m.AgentRuntimeMicros != nil && m.AllocatedMicros != nil {
		if *m.AllocatedMicros >= *m.AgentRuntimeMicros {
			residual := *m.AllocatedMicros - *m.AgentRuntimeMicros
			m.AllocationOutsideAgentMicros = &residual
		} else {
			m.TimingOrderAnomalies++
		}
	}
	// Same DB clock observations only: don't compare provider-node timestamps
	// with DB release time. The agent stop -> release includes result collection,
	// revocation and reclaim, not just deleting the stopped Pod.
	m.AgentStopObservedToReleaseMicros, e = pilotElapsed(*phase.TerminalObservedAt, usage.ReleasedAt)
	if e != nil {
		return m, e
	}
	m.StorageReclaimedToReleaseMicros, e = pilotElapsed(*row.ReclaimedAt, usage.ReleasedAt)
	if e != nil {
		return m, e
	}
	return m, nil
}

// Optional measurement anomalies must not be clamped to zero or fail a
// successful isolation witness. Keep the missing interval explicit and
// surface the count so performance interpretation remains honest.
func pilotOptionalInterval(m *pilotCaseMeasurement, start, end *time.Time) *int64 {
	if start == nil || end == nil {
		return nil
	}
	v, e := pilotElapsed(*start, *end)
	if e != nil {
		m.TimingOrderAnomalies++
		return nil
	}
	return v
}
func pilotPhaseTimings(m *pilotCaseMeasurement, p *model.WorkspacePhase) *pilotPhaseMeasurement {
	if p == nil {
		return nil
	}
	result := &pilotPhaseMeasurement{
		RequestToBoundMicros:                    pilotOptionalInterval(m, p.CreateRequestedAt, p.BoundAt),
		BoundToActivationMicros:                 pilotOptionalInterval(m, p.BoundAt, p.ActivatedAt),
		BoundToActivationRequestMicros:          pilotOptionalInterval(m, p.BoundAt, p.ActivationRequestedAt),
		ActivationRequestToConfirmedMicros:      pilotOptionalInterval(m, p.ActivationRequestedAt, p.ActivatedAt),
		BoundToCredentialIssuedMicros:           pilotOptionalInterval(m, p.BoundAt, p.CredentialIssuedAt),
		ActivationToSecretRequestMicros:         pilotOptionalInterval(m, p.ActivatedAt, p.SecretCreateRequestedAt),
		CredentialIssuedToSecretRequestMicros:   pilotOptionalInterval(m, p.CredentialIssuedAt, p.SecretCreateRequestedAt),
		SecretRequestToObservedMicros:           pilotOptionalInterval(m, p.SecretCreateRequestedAt, p.SecretObservedAt),
		SecretObservedToStopObservedMicros:      pilotOptionalInterval(m, p.SecretObservedAt, p.TerminalObservedAt),
		StopObservedToSecretDeleteRequestMicros: pilotOptionalInterval(m, p.TerminalObservedAt, p.SecretDeleteRequestedAt),
		SecretRemovedToAbsentMicros:             pilotOptionalInterval(m, p.SecretRemovedAt, p.AbsentAt),
		ActivationToStopObservedMicros:          pilotOptionalInterval(m, p.ActivatedAt, p.TerminalObservedAt),
		StopObservedToAbsentMicros:              pilotOptionalInterval(m, p.TerminalObservedAt, p.AbsentAt),
		RequestToAbsentMicros:                   pilotOptionalInterval(m, p.CreateRequestedAt, p.AbsentAt),
		SecretRetirementMicros:                  pilotOptionalInterval(m, p.SecretDeleteRequestedAt, p.SecretRemovedAt),
	}
	// Transfer credentials are issued before activation; agent credentials
	// are requested after activation. Never infer one path's order from
	// another or use provider-clock timestamps for these DB intervals.
	if p.Phase == workspace.Agent {
		result.AgentCredentialRequestToIssuedMicros = pilotOptionalInterval(m, p.AgentCredentialRequestedAt, p.CredentialIssuedAt)
	}
	if p.ProviderStopJSON != "" && p.TerminalObservedAt != nil {
		var stop kube.WorkspacePhaseStopReceipt
		if json.Unmarshal([]byte(p.ProviderStopJSON), &stop) == nil && stop.Kind == kube.WorkspacePhaseTerminated && stop.ValidFor(p.PodName, types.UID(p.PodUID), p.PlanDigest) && ((p.Phase == workspace.Agent) == (stop.SidecarDigest != "")) {
			if v, e := pilotElapsed(stop.StartedAt, stop.FinishedAt); e == nil {
				result.ProviderRuntimeMicros = v
			} else {
				m.TimingOrderAnomalies++
			}
		}
	}
	return result
}

// Use only durable journal timestamps from the same DB clock. CreatedAt
// is an ORM timestamp; it is deliberately not the start of this interval.
// Interstep time is from each observed object to the next requested object
// (or token request), not the duration of a provider call or idle CPU.
func pilotGrantAcquisition(m *pilotCaseMeasurement, g model.WorkspaceCapabilityGrant) (elapsed, interstep *int64) {
	if g.TokenIssuedAt == nil || g.TokenRequestedAt == nil {
		return nil, nil
	}
	var rows []workspace.CapabilityObjectState
	if len(g.ProgressJSON) > 8192 || json.Unmarshal([]byte(g.ProgressJSON), &rows) != nil || len(rows) == 0 || len(rows) > 16 {
		return nil, nil
	}
	var gaps int64
	for i, row := range rows {
		if pilotOptionalInterval(m, row.CreateRequestedAt, row.ObservedAt) == nil {
			return nil, nil
		}
		next := g.TokenRequestedAt
		if i+1 < len(rows) {
			next = rows[i+1].CreateRequestedAt
		}
		gap := pilotOptionalInterval(m, row.ObservedAt, next)
		if gap == nil || *gap > math.MaxInt64-gaps {
			return nil, nil
		}
		gaps += *gap
	}
	if pilotOptionalInterval(m, g.TokenRequestedAt, g.TokenIssuedAt) == nil {
		return nil, nil
	}
	elapsed = pilotOptionalInterval(m, rows[0].CreateRequestedAt, g.TokenIssuedAt)
	if elapsed == nil || gaps > *elapsed {
		return nil, nil
	}
	return elapsed, &gaps
}

func augmentPilotMeasurement(m *pilotCaseMeasurement, u model.ExecutionUsage, w *model.ExecutionWorkspace, stage, agent, collector *model.WorkspacePhase, grants []model.WorkspaceCapabilityGrant) error {
	if u.ReservedAt == nil {
		if w != nil || stage != nil || agent != nil || collector != nil || len(grants) != 0 {
			return errors.New("unclaimed pilot had workspace phase evidence")
		}
		return nil
	}
	if w == nil || w.ExecutionID != u.ExecutionID {
		return errors.New("pilot phase workspace mismatch")
	}
	for _, pair := range []struct {
		p     *model.WorkspacePhase
		phase string
	}{{stage, workspace.Stage}, {agent, workspace.Agent}, {collector, workspace.Collector}} {
		if pair.p != nil && (pair.p.ExecutionID != u.ExecutionID || pair.p.Phase != pair.phase || pair.p.LaunchFence != w.LaunchFence) {
			return errors.New("pilot phase evidence mismatch")
		}
	}
	m.ReservationToStorageRequestMicros = pilotOptionalInterval(m, u.ReservedAt, w.ClaimCreateRequestedAt)
	m.StorageRequestToBoundMicros = pilotOptionalInterval(m, w.ClaimCreateRequestedAt, w.BoundAt)
	m.ReclaimRequestToReclaimedMicros = pilotOptionalInterval(m, w.ReclaimRequestedAt, w.ReclaimedAt)
	if stage != nil {
		m.StorageBoundToStageRequestMicros = pilotOptionalInterval(m, w.BoundAt, stage.CreateRequestedAt)
		if agent != nil {
			m.StageAbsentToAgentRequestMicros = pilotOptionalInterval(m, stage.AbsentAt, agent.CreateRequestedAt)
		}
	}
	if agent != nil && collector != nil {
		m.AgentAbsentToCollectorRequestMicros = pilotOptionalInterval(m, agent.AbsentAt, collector.CreateRequestedAt)
	}
	if collector != nil {
		m.CollectorAbsentToReclaimRequestMicros = pilotOptionalInterval(m, collector.AbsentAt, w.ReclaimRequestedAt)
	}
	m.Stage = pilotPhaseTimings(m, stage)
	m.Agent = pilotPhaseTimings(m, agent)
	m.Collector = pilotPhaseTimings(m, collector)
	var acquisition, gaps int64
	for _, g := range grants {
		if g.ExecutionID != u.ExecutionID {
			return errors.New("pilot grant retirement evidence mismatch")
		}
		if elapsed, interstep := pilotGrantAcquisition(m, g); elapsed != nil && interstep != nil && *elapsed <= math.MaxInt64-acquisition && *interstep <= math.MaxInt64-gaps {
			m.GrantAcquisitionKnown++
			acquisition += *elapsed
			gaps += *interstep
		}
		m.GrantRetirementCount++
		if g.RevocationDigest == "" {
			continue
		}
		if elapsed := pilotOptionalInterval(m, g.RevokeRequestedAt, g.RevokedAt); elapsed != nil {
			m.GrantRetirementKnown++
			if m.MaxGrantRetirementMicros == nil || *elapsed > *m.MaxGrantRetirementMicros {
				m.MaxGrantRetirementMicros = elapsed
			}
		}
	}
	if len(grants) > 0 && m.GrantAcquisitionKnown == len(grants) {
		m.GrantAcquisitionMicros = &acquisition
		m.GrantAcquisitionInterstepMicros = &gaps
	}
	return nil
}

// Host measurements are separate fixture evidence, not the execution
// ledger or a workload's own report. The optional journal is written on the
// trusted disposable node and read by the fixture only. Each sample must fall
// within the exact positively stopped Pod's terminal-to-absence interval
// to count as a final sample. A separate latest in-lifecycle sample is only
// an observed lower bound, even if the cgroup disappeared before the
// controller observed stop. It never fills the final measurements.
func augmentPilotHostUsage(m *pilotCaseMeasurement, path string, stage, agent, collector *model.WorkspacePhase) {
	if path == "" {
		return
	}
	// One Pod UID must not be counted for two separate phases, even if a
	// malformed fixture journal claims that it was launched twice.
	seen := map[string]bool{}
	for _, p := range []*model.WorkspacePhase{stage, agent, collector} {
		if p == nil {
			continue
		}
		m.HostPhaseCount++
		if p.PodUID != "" && seen[p.PodUID] {
			m.HostObservationErrors++
		}
		seen[p.PodUID] = true
	}
	if m.HostObservationErrors != 0 {
		return
	}
	var total, peak, sampledTotal, sampledPeak int64
	possibleTotal, possibleSampledTotal := true, true
	for _, pair := range []struct {
		p      *model.WorkspacePhase
		timing *pilotPhaseMeasurement
	}{{stage, m.Stage}, {agent, m.Agent}, {collector, m.Collector}} {
		p, v := pair.p, pair.timing
		if p == nil {
			continue
		}
		if v == nil || v.ProviderRuntimeMicros == nil || p.TerminalObservedAt == nil || p.AbsentAt == nil {
			continue
		}
		var stop kube.WorkspacePhaseStopReceipt
		if json.Unmarshal([]byte(p.ProviderStopJSON), &stop) != nil || stop.Kind != kube.WorkspacePhaseTerminated || !stop.ValidFor(p.PodName, types.UID(p.PodUID), p.PlanDigest) {
			continue
		}
		after := *p.TerminalObservedAt
		if stop.FinishedAt.After(after) {
			after = stop.FinishedAt
		}
		// Exact UID/node and positively recorded lifecycle bounds. The
		// observer is independent of the worker and retains cumulative
		// cgroup counters; an in-flight sample is NOT final consumption.
		if p.BoundAt != nil && !p.BoundAt.After(*p.AbsentAt) {
			observed, e := hostlimits.FindUsageWithin(path, p.PodUID, stop.NodeName, *p.BoundAt, *p.AbsentAt)
			if e == nil {
				v.HostSampledCPUUsecLowerBound = observed.CPUUsec
				v.HostSampledPeakBytesLowerBound = observed.MemoryPeakBytes
				if observed.CPUUsec != nil {
					m.HostSampledCPUKnownPhases++
					if *observed.CPUUsec > math.MaxInt64-sampledTotal {
						possibleSampledTotal = false
					} else {
						sampledTotal += *observed.CPUUsec
					}
				}
				if observed.MemoryPeakBytes != nil {
					m.HostSampledPeakKnownPhases++
					sampledPeak = max(sampledPeak, *observed.MemoryPeakBytes)
				}
			} else if !errors.Is(e, hostlimits.ErrNoEvidence) {
				m.HostObservationErrors++
			}
		}
		sample, e := hostlimits.FindUsageWithin(path, p.PodUID, stop.NodeName, after, *p.AbsentAt)
		if e != nil {
			if !errors.Is(e, hostlimits.ErrNoEvidence) {
				m.HostObservationErrors++
			}
			continue
		}
		v.HostCPUUsec = sample.CPUUsec
		v.HostMemoryPeakBytes = sample.MemoryPeakBytes
		if v.HostCPUUsec != nil {
			m.HostCPUKnownPhases++
			if *v.HostCPUUsec > math.MaxInt64-total {
				possibleTotal = false
			} else {
				total += *v.HostCPUUsec
			}
		}
		if v.HostMemoryPeakBytes != nil {
			m.HostPeakKnownPhases++
			peak = max(peak, *v.HostMemoryPeakBytes)
		}
	}
	// A partial sample cannot establish complete workspace consumption.
	if m.HostPhaseCount > 0 && m.HostCPUKnownPhases == m.HostPhaseCount && possibleTotal {
		m.HostWorkspaceCPUUsec = &total
	}
	if m.HostPhaseCount > 0 && m.HostPeakKnownPhases == m.HostPhaseCount {
		m.HostWorkspacePeakBytes = &peak
	}
	// The separate sampled lower bounds cover only measured phases;
	// counts make incomplete coverage explicit. No claim of total CPU or
	// peak even if every phase has an in-lifecycle observation.
	if m.HostSampledCPUKnownPhases > 0 && possibleSampledTotal {
		m.HostSampledCPUUsecLowerBound = &sampledTotal
	}
	if m.HostSampledPeakKnownPhases > 0 {
		m.HostSampledPeakBytesLowerBound = &sampledPeak
	}
}

func logLivePilotMeasurements(t *testing.T, db *gorm.DB, cases []struct {
	label     string
	execution uuid.UUID
}) {
	t.Helper()
	result := make([]pilotCaseMeasurement, 0, len(cases))
	for _, c := range cases {
		var usage model.ExecutionUsage
		combinedMust(t, db.Take(&usage, "execution_id = ?", c.execution).Error)
		var row model.ExecutionWorkspace
		var r *model.ExecutionWorkspace
		if e := db.Take(&row, "execution_id = ?", c.execution).Error; e == nil {
			r = &row
		} else if !errors.Is(e, gorm.ErrRecordNotFound) {
			combinedMust(t, e)
		}
		var phases []model.WorkspacePhase
		combinedMust(t, db.Where("execution_id = ?", c.execution).Find(&phases).Error)
		var stage, agent, collector *model.WorkspacePhase
		for i := range phases {
			switch phases[i].Phase {
			case workspace.Stage:
				stage = &phases[i]
			case workspace.Agent:
				agent = &phases[i]
			case workspace.Collector:
				collector = &phases[i]
			default:
				t.Fatal("unexpected private phase in pilot measurement")
			}
		}
		var grants []model.WorkspaceCapabilityGrant
		combinedMust(t, db.Where("execution_id = ?", c.execution).Find(&grants).Error)
		measured, e := pilotMeasurement(c.label, usage, r, agent)
		combinedMust(t, e)
		combinedMust(t, augmentPilotMeasurement(&measured, usage, r, stage, agent, collector, grants))
		augmentPilotHostUsage(&measured, os.Getenv("DELEGROVE_WORKSPACE_LIVE_USAGE_OBSERVATIONS"), stage, agent, collector)
		result = append(result, measured)
	}
	data, e := json.Marshal(struct {
		Schema int                    `json:"schema"`
		Cases  []pilotCaseMeasurement `json:"cases"`
	}{6, result})
	combinedMust(t, e)
	t.Logf("Synthetic workspace qualification measurements: %s", data)
}

func TestPilotQualificationMeasurementsDoNotInventValues(t *testing.T) {
	now := time.Now().UTC()
	zero := int64(0)
	usage := model.ExecutionUsage{ExecutionID: uuid.New(), ReleasedAt: now, Outcome: model.Cancelled, EndReason: model.UsageCancelledBeforeClaim, AllocatedMicros: &zero}
	m, e := pilotMeasurement("preclaim-cancel", usage, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := json.Marshal(m)
	if e != nil {
		t.Fatal(e)
	}
	var decoded map[string]any
	if e = json.Unmarshal(raw, &decoded); e != nil {
		t.Fatal(e)
	}
	for _, k := range []string{"queue_wait_us", "agent_runtime_us", "agent_stop_observed_to_release_us", "storage_reclaimed_to_release_us", "measured_cpu_us", "peak_memory_bytes", "preflight_us", "storage_request_to_bound_us", "stage", "agent", "collector", "max_grant_retirement_us", "grant_acquisition_us", "grant_acquisition_interstep_us", "host_sampled_cpu_lower_bound_us", "host_sampled_peak_lower_bound_bytes"} {
		if decoded[k] != nil {
			t.Fatal("invented missing metric", k)
		}
	}
	if decoded["allocated_us"] != float64(0) || decoded["case"] != "preclaim-cancel" {
		t.Fatal("missing precise preclaim result")
	}
	if _, e = pilotElapsed(now, now.Add(-time.Second)); e == nil {
		t.Fatal("negative elapsed evidence accepted")
	}
	n, e := pilotElapsed(now, now.Add(123*time.Microsecond))
	if e != nil || n == nil || *n != 123 {
		t.Fatal("microsecond precision lost")
	}
	usage.ReservedAt = &now
	if _, e = pilotMeasurement("broken", usage, nil, nil); e == nil {
		t.Fatal("claimed usage without proof accepted")
	}
}

func TestPilotQualificationPhaseEvidenceAndPrivacy(t *testing.T) {
	id := uuid.New()
	zero := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	at := func(s int) *time.Time { v := zero.Add(time.Duration(s) * time.Second); return &v }
	phase := func(kind string, request, bound, activated, terminal, absent, nodestart, nodefinish int) *model.WorkspacePhase {
		p := &model.WorkspacePhase{ExecutionID: id, Phase: kind, LaunchFence: 1, PodName: "private-pod-canary", PodUID: uuid.NewString(), PlanDigest: strings.Repeat("a", 64), CreateRequestedAt: at(request), BoundAt: at(bound), ActivatedAt: at(activated), TerminalObservedAt: at(terminal), AbsentAt: at(absent), SecretDeleteRequestedAt: at(terminal), SecretRemovedAt: at(absent), TerminalDigest: strings.Repeat("b", 64)}
		// Provider clock values deliberately differ from the DB clock. Only
		// their exact paired subtraction is used for provider runtime.
		receipt := kube.WorkspacePhaseStopReceipt{Handle: kube.Handle{Name: p.PodName, UID: types.UID(p.PodUID)}, PlanDigest: p.PlanDigest, Kind: kube.WorkspacePhaseTerminated, NodeName: "private-node-canary", ContainerID: "private-container-canary", StartedAt: *at(nodestart), FinishedAt: *at(nodefinish), Phase: "Succeeded", Reason: "Completed"}
		if kind == workspace.Agent {
			receipt.SidecarDigest = strings.Repeat("c", 64)
		}
		raw, e := json.Marshal(receipt)
		if e != nil {
			t.Fatal(e)
		}
		h := sha256.Sum256(raw)
		receipt.Digest = hex.EncodeToString(h[:])
		raw, e = json.Marshal(receipt)
		if e != nil {
			t.Fatal(e)
		}
		p.ProviderStopJSON = string(raw)
		return p
	}
	stage := phase(workspace.Stage, 12, 15, 20, 25, 30, 1020, 1023)
	agent := phase(workspace.Agent, 31, 34, 40, 55, 60, 1040, 1051)
	collector := phase(workspace.Collector, 61, 65, 68, 77, 80, 1068, 1075)
	w := &model.ExecutionWorkspace{ExecutionID: id, LaunchFence: 1, ClaimCreateRequestedAt: at(5), BoundAt: at(10), ReclaimRequestedAt: at(82), ReclaimedAt: at(90), FinalizedAt: at(100), ReclaimProofDigest: strings.Repeat("d", 64)}
	allocated, weighted, queue, preclaim := int64(100_000_000), int64(200_000_000_000), int64(10_000_000), int64(250_000)
	u := model.ExecutionUsage{ExecutionID: id, ReservedAt: at(0), ReleasedAt: *at(100), AllocatedMicros: &allocated, QueueWaitMicros: &queue, WeightedNanoseconds: &weighted, PreclaimCheckMicros: &preclaim, WeightMilli: 2000, Outcome: model.Succeeded, EndReason: model.UsageCompleted}
	m, e := pilotMeasurement("synthetic", u, w, agent)
	if e != nil {
		t.Fatal(e)
	}
	grants := []model.WorkspaceCapabilityGrant{
		{ExecutionID: id, RevokeRequestedAt: at(25), RevokedAt: at(29), RevocationDigest: strings.Repeat("e", 64), PlanJSON: "private-secret-canary"},
		{ExecutionID: id, RevokeRequestedAt: at(75), RevokedAt: at(81), RevocationDigest: strings.Repeat("e", 64)},
		{ExecutionID: id, RevokeRequestedAt: at(83)},
	}
	if e = augmentPilotMeasurement(&m, u, w, stage, agent, collector, grants); e != nil {
		t.Fatal(e)
	}
	match := func(name string, v *int64, want int64) {
		t.Helper()
		if v == nil || *v != want {
			t.Fatalf("%s not exact: %v", name, v)
		}
	}
	match("weight", m.RunnerWeightMilli, 2000)
	match("preclaim", m.PreflightMicros, 250_000)
	match("weighted", m.WeightedNanoseconds, weighted)
	match("agent runtime", m.AgentRuntimeMicros, 11_000_000)
	match("outside agent", m.AllocationOutsideAgentMicros, 89_000_000)
	match("reservation to storage", m.ReservationToStorageRequestMicros, 5_000_000)
	match("storage bind", m.StorageRequestToBoundMicros, 5_000_000)
	match("stage launch", m.StorageBoundToStageRequestMicros, 2_000_000)
	match("stage full", m.Stage.RequestToAbsentMicros, 18_000_000)
	match("stage provider", m.Stage.ProviderRuntimeMicros, 3_000_000)
	match("stage to agent", m.StageAbsentToAgentRequestMicros, 1_000_000)
	match("agent bound to activation", m.Agent.BoundToActivationMicros, 6_000_000)
	match("agent stop to absent", m.Agent.StopObservedToAbsentMicros, 5_000_000)
	match("agent to collector", m.AgentAbsentToCollectorRequestMicros, 1_000_000)
	match("collector provider", m.Collector.ProviderRuntimeMicros, 7_000_000)
	match("collector to reclaim", m.CollectorAbsentToReclaimRequestMicros, 2_000_000)
	match("reclaim", m.ReclaimRequestToReclaimedMicros, 8_000_000)
	match("max observed grant retirement", m.MaxGrantRetirementMicros, 6_000_000)
	if m.GrantRetirementCount != 3 || m.GrantRetirementKnown != 2 || m.MeasuredCPUUsec != nil || m.TimingOrderAnomalies != 0 {
		t.Fatal("incorrect measurement coverage")
	}
	raw, e := json.Marshal(m)
	if e != nil {
		t.Fatal(e)
	}
	for _, forbidden := range []string{"private-", "1040", id.String(), w.ReclaimProofDigest} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatal("raw private evidence emitted")
		}
	}
	// A malformed stop is never a measured provider runtime; a reversed
	// optional DB interval is unknown and recorded as an anomaly.
	stage.ProviderStopJSON = "malformed"
	stage.BoundAt = at(11)
	bad := pilotCaseMeasurement{}
	if e = augmentPilotMeasurement(&bad, u, w, stage, agent, collector, grants); e != nil {
		t.Fatal(e)
	}
	if bad.Stage.ProviderRuntimeMicros != nil || bad.Stage.RequestToBoundMicros != nil || bad.TimingOrderAnomalies != 1 {
		t.Fatal("invalid observation accepted")
	}
	foreign := *stage
	foreign.ExecutionID = uuid.New()
	if e = augmentPilotMeasurement(&bad, u, w, &foreign, agent, collector, grants); e == nil {
		t.Fatal("foreign phase timing accepted")
	}
	// Controlled same-clock fixture samples; later/wrong-node counters must
	// not be selected and a missing phase cannot produce a complete sum.
	// Use current wall-clock time, not the deliberately old timing fixture.
	base := time.Now().UTC().Add(-2 * time.Minute)
	zero = base
	stage = phase(workspace.Stage, 12, 15, 20, 25, 30, 20, 24)
	agent = phase(workspace.Agent, 31, 34, 40, 55, 60, 40, 54)
	collector = phase(workspace.Collector, 61, 65, 68, 77, 80, 68, 76)
	m2 := pilotCaseMeasurement{Stage: pilotPhaseTimings(&pilotCaseMeasurement{}, stage), Agent: pilotPhaseTimings(&pilotCaseMeasurement{}, agent), Collector: pilotPhaseTimings(&pilotCaseMeasurement{}, collector)}
	file := filepath.Join(t.TempDir(), "trusted-usage.jsonl")
	sample := func(p *model.WorkspacePhase, when int, cpu, peak int64) hostlimits.UsageObservation {
		return hostlimits.UsageObservation{PodUID: p.PodUID, Node: "private-node-canary", ObservedAt: *at(when), CPUUsec: &cpu, MemoryPeakBytes: &peak}
	}
	a, b, c := sample(stage, 27, 100, 1000), sample(agent, 58, 200, 2000), sample(collector, 79, 300, 1500)
	late := sample(agent, 61, 999, 9999)
	wrong := sample(collector, 79, 999, 9999)
	wrong.Node = "other-node"
	write := func(samples ...hostlimits.UsageObservation) {
		t.Helper()
		f, e := os.OpenFile(file, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
		if e != nil {
			t.Fatal(e)
		}
		enc := json.NewEncoder(f)
		for _, v := range samples {
			if e = enc.Encode(v); e != nil {
				t.Fatal(e)
			}
		}
		if e = f.Close(); e != nil {
			t.Fatal(e)
		}
	}
	early := sample(collector, 74, 250, 1400)
	beforeBound := sample(collector, 64, 900, 9000)
	write(a, b, early, beforeBound, late, wrong)
	augmentPilotHostUsage(&m2, file, stage, agent, collector)
	if m2.HostCPUKnownPhases != 2 || m2.HostWorkspaceCPUUsec != nil || m2.HostWorkspacePeakBytes != nil {
		t.Fatal("partial host observation fabricated a complete total")
	}
	match("agent final CPU", m2.Agent.HostCPUUsec, 200)
	match("collector lower bound CPU", m2.Collector.HostSampledCPUUsecLowerBound, 250)
	match("collector lower bound memory", m2.Collector.HostSampledPeakBytesLowerBound, 1400)
	match("sampled CPU lower bound", m2.HostSampledCPUUsecLowerBound, 550)
	match("sampled peak lower bound", m2.HostSampledPeakBytesLowerBound, 2000)
	if m2.HostSampledCPUKnownPhases != 3 || m2.HostSampledPeakKnownPhases != 3 ||
		m2.Collector.HostCPUUsec != nil || m2.Collector.HostMemoryPeakBytes != nil {
		t.Fatal("in-flight sample became final evidence")
	}
	write(a, b, c, late, wrong)
	complete := pilotCaseMeasurement{Stage: pilotPhaseTimings(&pilotCaseMeasurement{}, stage), Agent: pilotPhaseTimings(&pilotCaseMeasurement{}, agent), Collector: pilotPhaseTimings(&pilotCaseMeasurement{}, collector)}
	augmentPilotHostUsage(&complete, file, stage, agent, collector)
	match("complete host CPU", complete.HostWorkspaceCPUUsec, 600)
	match("complete host peak", complete.HostWorkspacePeakBytes, 2000)
	if complete.MeasuredCPUUsec != nil || complete.PeakMemoryBytes != nil {
		t.Fatal("fixture sample changed ledger measurement")
	}
	// Missing phase coverage must remain explicit; wrong/late/before-bound
	// samples cannot contribute even to the separate lower bounds.
	write(early, beforeBound, late, wrong)
	partialBounds := pilotCaseMeasurement{Stage: pilotPhaseTimings(&pilotCaseMeasurement{}, stage), Agent: pilotPhaseTimings(&pilotCaseMeasurement{}, agent), Collector: pilotPhaseTimings(&pilotCaseMeasurement{}, collector)}
	augmentPilotHostUsage(&partialBounds, file, stage, agent, collector)
	match("partial lower bound", partialBounds.HostSampledCPUUsecLowerBound, 250)
	if partialBounds.HostSampledCPUKnownPhases != 1 || partialBounds.HostSampledPeakKnownPhases != 1 || partialBounds.HostPhaseCount != 3 ||
		partialBounds.HostWorkspaceCPUUsec != nil || partialBounds.HostWorkspacePeakBytes != nil ||
		partialBounds.Stage.HostSampledCPUUsecLowerBound != nil || partialBounds.Agent.HostSampledCPUUsecLowerBound != nil {
		t.Fatal("partial sampled bounds were misrepresented")
	}
	write(beforeBound, late, wrong)
	noBounds := pilotCaseMeasurement{Stage: pilotPhaseTimings(&pilotCaseMeasurement{}, stage), Agent: pilotPhaseTimings(&pilotCaseMeasurement{}, agent), Collector: pilotPhaseTimings(&pilotCaseMeasurement{}, collector)}
	augmentPilotHostUsage(&noBounds, file, stage, agent, collector)
	if noBounds.HostSampledCPUUsecLowerBound != nil || noBounds.HostSampledPeakBytesLowerBound != nil || noBounds.HostSampledCPUKnownPhases != 0 || noBounds.HostSampledPeakKnownPhases != 0 {
		t.Fatal("out-of-scope samples returned a lower bound")
	}
	write(a, b, c)
	duplicate := *collector
	duplicate.PodUID = stage.PodUID
	badBounds := pilotCaseMeasurement{Stage: pilotPhaseTimings(&pilotCaseMeasurement{}, stage), Agent: pilotPhaseTimings(&pilotCaseMeasurement{}, agent), Collector: pilotPhaseTimings(&pilotCaseMeasurement{}, collector)}
	augmentPilotHostUsage(&badBounds, file, stage, agent, &duplicate)
	if badBounds.HostPhaseCount != 3 || badBounds.HostObservationErrors != 1 || badBounds.HostSampledCPUUsecLowerBound != nil || badBounds.HostWorkspaceCPUUsec != nil {
		t.Fatal("duplicate Pod identity counted across phases")
	}
	if err := os.WriteFile(file, []byte("not-a-sample\n"), 0600); err != nil {
		t.Fatal(err)
	}
	corrupt := pilotCaseMeasurement{Stage: pilotPhaseTimings(&pilotCaseMeasurement{}, stage), Agent: pilotPhaseTimings(&pilotCaseMeasurement{}, agent), Collector: pilotPhaseTimings(&pilotCaseMeasurement{}, collector)}
	augmentPilotHostUsage(&corrupt, file, stage, agent, collector)
	if corrupt.HostObservationErrors == 0 || corrupt.HostSampledCPUUsecLowerBound != nil || corrupt.HostWorkspaceCPUUsec != nil {
		t.Fatal("invalid protected journal fabricated consumption")
	}
}

func TestPilotQualificationPhaseStartupIntervals(t *testing.T) {
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	at := func(sec int) *time.Time { v := base.Add(time.Duration(sec) * time.Second); return &v }
	check := func(m *pilotCaseMeasurement, phase *model.WorkspacePhase, want map[string]any) {
		t.Helper()
		raw, e := json.Marshal(pilotPhaseTimings(m, phase))
		if e != nil {
			t.Fatal(e)
		}
		var decoded map[string]any
		if e = json.Unmarshal(raw, &decoded); e != nil {
			t.Fatal(e)
		}
		for k, expected := range want {
			actual, exists := decoded[k]
			if !exists || actual != expected {
				t.Fatalf("%s = %v, want %v", k, actual, expected)
			}
		}
		if strings.Contains(string(raw), "private-canary") || strings.Contains(string(raw), "2026-01-01") {
			t.Fatal("raw phase timestamps or identity emitted")
		}
	}
	sec := func(n int) any { return float64(n * 1_000_000) }
	transfer := &model.WorkspacePhase{Phase: workspace.Stage, PodName: "private-canary", BoundAt: at(1), CredentialIssuedAt: at(3), ActivationRequestedAt: at(5), ActivatedAt: at(10), SecretCreateRequestedAt: at(11), SecretObservedAt: at(14), TerminalObservedAt: at(20), SecretDeleteRequestedAt: at(21), SecretRemovedAt: at(23), AbsentAt: at(25)}
	m := &pilotCaseMeasurement{}
	check(m, transfer, map[string]any{
		"bound_to_activation_us": sec(9), "bound_to_activation_request_us": sec(4), "activation_request_to_confirmed_us": sec(5),
		"bound_to_credential_issued_us": sec(2), "agent_credential_request_to_issued_us": nil,
		"activation_to_secret_request_us": sec(1), "credential_issued_to_secret_request_us": sec(8),
		"secret_request_to_observed_us": sec(3), "secret_observed_to_stop_observed_us": sec(6),
		"stop_observed_to_secret_delete_request_us": sec(1), "secret_removed_to_absent_us": sec(2),
	})
	agent := *transfer
	agent.Phase = workspace.Agent
	agent.AgentCredentialRequestedAt, agent.CredentialIssuedAt, agent.SecretCreateRequestedAt = at(11), at(13), at(14)
	agent.SecretObservedAt = at(16)
	check(m, &agent, map[string]any{
		"bound_to_activation_request_us": sec(4), "activation_request_to_confirmed_us": sec(5),
		"bound_to_credential_issued_us": sec(12), "agent_credential_request_to_issued_us": sec(2),
		"activation_to_secret_request_us": sec(4), "credential_issued_to_secret_request_us": sec(1),
		"secret_request_to_observed_us": sec(2), "secret_observed_to_stop_observed_us": sec(4),
	})
	if m.TimingOrderAnomalies != 0 {
		t.Fatal("valid phase orders rejected")
	}
	partial := &model.WorkspacePhase{Phase: workspace.Agent, BoundAt: at(5), ActivationRequestedAt: at(4)}
	m = &pilotCaseMeasurement{}
	check(m, partial, map[string]any{"bound_to_activation_request_us": nil, "activation_request_to_confirmed_us": nil, "bound_to_credential_issued_us": nil, "agent_credential_request_to_issued_us": nil, "secret_request_to_observed_us": nil, "secret_removed_to_absent_us": nil})
	if m.TimingOrderAnomalies != 1 {
		t.Fatal("reversed observation not reported")
	}
}

func TestPilotQualificationGrantAcquisitionIntervals(t *testing.T) {
	start := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	at := func(seconds int) *time.Time { v := start.Add(time.Duration(seconds) * time.Second); return &v }
	rows := []workspace.CapabilityObjectState{
		{CreateRequestedAt: at(1), ObservedAt: at(3)},
		{CreateRequestedAt: at(5), ObservedAt: at(9)},
	}
	encode := func() string {
		raw, e := json.Marshal(rows)
		if e != nil {
			t.Fatal(e)
		}
		return string(raw)
	}
	g := model.WorkspaceCapabilityGrant{CreatedAt: *at(1000), ProgressJSON: encode(), TokenRequestedAt: at(10), TokenIssuedAt: at(12)}
	m := pilotCaseMeasurement{}
	elapsed, gaps := pilotGrantAcquisition(&m, g)
	if elapsed == nil || *elapsed != 11_000_000 || gaps == nil || *gaps != 3_000_000 || m.TimingOrderAnomalies != 0 {
		t.Fatal("grant interval improperly used ORM time or provider processing as wait")
	}
	id := uuid.New()
	g.ExecutionID = id
	u := model.ExecutionUsage{ExecutionID: id, ReservedAt: at(0)}
	w := &model.ExecutionWorkspace{ExecutionID: id}
	if e := augmentPilotMeasurement(&m, u, w, nil, nil, nil, []model.WorkspaceCapabilityGrant{g, g}); e != nil || m.GrantAcquisitionKnown != 2 || m.GrantAcquisitionMicros == nil || *m.GrantAcquisitionMicros != 22_000_000 || m.GrantAcquisitionInterstepMicros == nil || *m.GrantAcquisitionInterstepMicros != 6_000_000 {
		t.Fatal("complete acquisition totals not exact", e)
	}
	m = pilotCaseMeasurement{}
	missing := g
	missing.TokenIssuedAt = nil
	if e := augmentPilotMeasurement(&m, u, w, nil, nil, nil, []model.WorkspaceCapabilityGrant{g, missing}); e != nil || m.GrantAcquisitionKnown != 1 || m.GrantAcquisitionMicros != nil || m.GrantAcquisitionInterstepMicros != nil {
		t.Fatal("partial grant acquisition invented a complete total", e)
	}
	rows[1].CreateRequestedAt = at(2)
	g.ProgressJSON = encode()
	elapsed, gaps = pilotGrantAcquisition(&m, g)
	if elapsed != nil || gaps != nil || m.TimingOrderAnomalies != 1 {
		t.Fatal("out-of-order evidence was accepted")
	}
}
