package broker

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	kube "github.com/nlstn/delegrove/backend/internal/sandbox/kubernetes"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
	"k8s.io/apimachinery/pkg/types"
)

// Only fixed synthetic case labels and durations are emitted. Never include
// owner/session IDs, provider/credential content, source, output or timestamps.
// NULL means unavailable; no estimated CPU or memory value is substituted.
type pilotCaseMeasurement struct {
	Case                             string `json:"case"`
	Outcome                          string `json:"outcome"`
	Reason                           string `json:"reason"`
	QueueWaitMicros                  *int64 `json:"queue_wait_us"`
	AllocatedMicros                  *int64 `json:"allocated_us"`
	AgentRuntimeMicros               *int64 `json:"agent_runtime_us"`
	AgentStopObservedToReleaseMicros *int64 `json:"agent_stop_observed_to_release_us"`
	StorageReclaimedToReleaseMicros  *int64 `json:"storage_reclaimed_to_release_us"`
	MeasuredCPUUsec                  *int64 `json:"measured_cpu_us"`
	PeakMemoryBytes                  *int64 `json:"peak_memory_bytes"`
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
		var phase model.WorkspacePhase
		var r *model.ExecutionWorkspace
		var p *model.WorkspacePhase
		if e := db.Take(&row, "execution_id = ?", c.execution).Error; e == nil {
			r = &row
		} else if !errors.Is(e, gorm.ErrRecordNotFound) {
			combinedMust(t, e)
		}
		if e := db.Take(&phase, "execution_id = ? AND phase = ?", c.execution, workspace.Agent).Error; e == nil {
			p = &phase
		} else if !errors.Is(e, gorm.ErrRecordNotFound) {
			combinedMust(t, e)
		}
		measured, e := pilotMeasurement(c.label, usage, r, p)
		combinedMust(t, e)
		result = append(result, measured)
	}
	data, e := json.Marshal(struct {
		Schema int                    `json:"schema"`
		Cases  []pilotCaseMeasurement `json:"cases"`
	}{1, result})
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
	for _, k := range []string{"queue_wait_us", "agent_runtime_us", "agent_stop_observed_to_release_us", "storage_reclaimed_to_release_us", "measured_cpu_us", "peak_memory_bytes"} {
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
