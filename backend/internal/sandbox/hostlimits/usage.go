package hostlimits

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// UsageObservation is a cumulative Pod-level host cgroup sample, not a
// workload claim or guest-process measurement. The collector runs on the
// trusted node. A final receipt may use only a matching sample taken AFTER
// positive terminal status was observed. Missing counters remain unknown.
type UsageObservation struct {
	PodUID          string    `json:"podUID"`
	Node            string    `json:"node"`
	ObservedAt      time.Time `json:"observedAt"`
	CPUUsec         *int64    `json:"cpuUsec,omitempty"`
	MemoryPeakBytes *int64    `json:"memoryPeakBytes,omitempty"`
}

func (o UsageObservation) valid() bool {
	return validUID(o.PodUID) && ValidNode(o.Node) && !o.ObservedAt.IsZero() && (o.CPUUsec != nil || o.MemoryPeakBytes != nil) &&
		(o.CPUUsec == nil || *o.CPUUsec >= 0) && (o.MemoryPeakBytes == nil || *o.MemoryPeakBytes >= 0)
}
func readCPU(dir string) *int64 {
	raw, err := readBounded(filepath.Join(dir, "cpu.stat"))
	if err != nil {
		return nil
	}
	var result *int64
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 2 {
			return nil
		}
		if fields[0] == "usage_usec" {
			if result != nil {
				return nil
			}
			n, e := strconv.ParseInt(fields[1], 10, 64)
			if e != nil || n < 0 {
				return nil
			}
			result = &n
		}
	}
	return result
}
func readPeak(dir string) *int64 {
	raw, err := readBounded(filepath.Join(dir, "memory.peak"))
	if err != nil {
		return nil
	}
	n, e := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if e != nil || n < 0 {
		return nil
	}
	return &n
}

// ScanUsage samples only exact Pod-level cgroups. A missing/disappearing
// counter is not treated as zero and does not invalidate other metrics.
func ScanUsage(root, node string, now time.Time) ([]UsageObservation, error) {
	if !ValidNode(node) || now.IsZero() {
		return nil, fmt.Errorf("valid node identity and sample time required")
	}
	out := []UsageObservation{}
	visited := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) && path != root {
				return nil
			}
			return err
		}
		if !d.IsDir() {
			return nil
		}
		visited++
		if visited > 20000 {
			return fmt.Errorf("usage observation scope too large")
		}
		uid := podUID(d.Name())
		if uid == "" {
			return nil
		}
		sample := UsageObservation{PodUID: uid, Node: node, ObservedAt: now.UTC(), CPUUsec: readCPU(path), MemoryPeakBytes: readPeak(path)}
		if sample.valid() {
			out = append(out, sample)
		}
		return filepath.SkipDir
	})
	return out, err
}

// FindUsageAfter reads only the protected, bounded administrator-supplied
// journal. A sample from another Pod/node, or from before terminal status
// observation, cannot establish final CPU or peak memory. Ignore unfinished
// final JSONL line; a corrupt complete record fails closed.
func FindUsageAfter(path, uid, node string, after time.Time) (UsageObservation, error) {
	return FindUsageWithin(path, uid, node, after, time.Now().UTC().Add(time.Second))
}

// FindUsageWithin additionally requires the observation to precede an exact
// positive absence boundary. It is useful for independent post-run analysis
// of retained samples, never a substitute for provider stop/cleanup evidence.
func FindUsageWithin(path, uid, node string, after, through time.Time) (UsageObservation, error) {
	if !validUID(uid) || !ValidNode(node) || after.IsZero() || through.IsZero() || through.Before(after) {
		return UsageObservation{}, ErrNoEvidence
	}
	raw, err := readFile(path)
	if err != nil {
		return UsageObservation{}, err
	}
	var best UsageObservation
	// A concurrently appended incomplete final line is not a trusted record.
	if len(raw) > 0 && raw[len(raw)-1] != '\n' {
		idx := bytes.LastIndexByte(raw, '\n')
		if idx < 0 {
			return best, ErrNoEvidence
		}
		raw = raw[:idx+1]
	}
	for _, line := range bytes.Split(raw, []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var o UsageObservation
		d := json.NewDecoder(bytes.NewReader(line))
		d.DisallowUnknownFields()
		if err = d.Decode(&o); err != nil || !o.valid() {
			return UsageObservation{}, fmt.Errorf("invalid trusted usage observation")
		}
		var trailing any
		if err = d.Decode(&trailing); err != io.EOF {
			return UsageObservation{}, fmt.Errorf("invalid trusted usage observation")
		}
		if o.PodUID == uid && o.Node == node && !o.ObservedAt.Before(after) && !o.ObservedAt.After(through) && !o.ObservedAt.After(time.Now().UTC().Add(time.Second)) &&
			(best.ObservedAt.IsZero() || o.ObservedAt.After(best.ObservedAt)) {
			best = o
		}
	}
	if best.ObservedAt.IsZero() {
		return best, ErrNoEvidence
	}
	return best, nil
}
func WaitUsageAfter(ctx context.Context, path, uid, node string, after time.Time) (UsageObservation, error) {
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		o, err := FindUsageAfter(path, uid, node, after)
		if err == nil {
			return o, nil
		}
		if err != ErrNoEvidence {
			return UsageObservation{}, err
		}
		select {
		case <-ctx.Done():
			return UsageObservation{}, ErrNoEvidence
		case <-ticker.C:
		}
	}
}
