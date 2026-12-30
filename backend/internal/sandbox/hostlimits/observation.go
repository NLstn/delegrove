// Package hostlimits collects and checks independent, administrator-trusted
// host cgroup observations for synthetic Kubernetes sandbox probes. A
// workload's exit code alone is not evidence that a resource limit worked.
package hostlimits

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
)

const maxObservationFile = 8 * 1024 * 1024

var ErrNoEvidence = errors.New("no matching trusted host cgroup event")
var nodePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)

type Observation struct {
	PodUID     string    `json:"podUID"`
	Node       string    `json:"node"`
	Resource   string    `json:"resource"`
	Limit      uint64    `json:"limit"`
	Event      string    `json:"event"`
	Count      uint64    `json:"count"`
	ObservedAt time.Time `json:"observedAt"`
}

func validUID(id string) bool {
	u, err := uuid.Parse(id)
	return err == nil && u != uuid.Nil && u.String() == id
}
func ValidNode(node string) bool {
	return len(node) > 0 && len(node) <= 253 && nodePattern.MatchString(node)
}
func validEvent(resource, event string) bool {
	return (resource == "pids" && event == "max") ||
		(resource == "memory" && (event == "max" || event == "oom" || event == "oom_kill"))
}
func (o Observation) valid() bool {
	return validUID(o.PodUID) && ValidNode(o.Node) && validEvent(o.Resource, o.Event) && o.Limit > 0 && o.Count > 0 && !o.ObservedAt.IsZero()
}

// podUID recognizes the Pod-level cgroup, not a container's child cgroup.
// Both cgroupfs and systemd kubelet layouts use the immutable Pod UID.
func podUID(dir string) string {
	for _, prefix := range []string{"pod", "kubepods-pod", "kubepods-burstable-pod", "kubepods-besteffort-pod"} {
		if !strings.HasPrefix(dir, prefix) {
			continue
		}
		suffix := strings.TrimPrefix(dir, prefix)
		if prefix != "pod" {
			if !strings.HasSuffix(suffix, ".slice") {
				return ""
			}
			suffix = strings.TrimSuffix(suffix, ".slice")
		}
		id := strings.ReplaceAll(suffix, "_", "-")
		if validUID(id) {
			return id
		}
		return ""
	}
	return ""
}

func readBounded(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil {
		return "", err
	}
	if len(data) > 4096 {
		return "", fmt.Errorf("cgroup value too large")
	}
	return string(data), nil
}

func resourceEvents(dir, resource string) (uint64, map[string]uint64, error) {
	raw, err := readBounded(filepath.Join(dir, resource+".max"))
	if err != nil {
		return 0, nil, err
	}
	// Unlimited cannot be evidence of an enforced finite resource limit.
	if strings.TrimSpace(raw) == "max" {
		return 0, nil, nil
	}
	limit, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 64)
	if err != nil || limit == 0 {
		return 0, nil, fmt.Errorf("invalid %s cgroup limit", resource)
	}
	raw, err = readBounded(filepath.Join(dir, resource+".events"))
	if err != nil {
		return 0, nil, err
	}
	events := map[string]uint64{}
	scan := bufio.NewScanner(strings.NewReader(raw))
	for scan.Scan() {
		fields := strings.Fields(scan.Text())
		if len(fields) != 2 {
			return 0, nil, fmt.Errorf("invalid cgroup event line")
		}
		count, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return 0, nil, err
		}
		if validEvent(resource, fields[0]) && count > 0 {
			events[fields[0]] = count
		}
	}
	return limit, events, scan.Err()
}

// Scan is intended ONLY for an administrator-controlled dedicated sandbox
// node, outside the workloads. It reads kernel cgroup v2 counters and emits
// positive events for exact Pod-level cgroups. No commands or secrets are read.
func Scan(root, node string, now time.Time) ([]Observation, error) {
	return scan(root, node, now, resourceEvents)
}

func scan(root, node string, now time.Time, readEvents func(string, string) (uint64, map[string]uint64, error)) ([]Observation, error) {
	if !ValidNode(node) || now.IsZero() {
		return nil, fmt.Errorf("valid node identity and observation time required")
	}
	out := []Observation{}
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
			return fmt.Errorf("cgroup observation scope too large")
		}
		id := podUID(d.Name())
		if id == "" {
			return nil
		}
		for _, resource := range []string{"pids", "memory"} {
			limit, events, e := readEvents(path, resource)
			// A removed cgroup can disappear before open (ENOENT) or die
			// after open but before read (ENODEV). Neither supplies evidence.
			// Other errors, including access and I/O failures, remain fatal.
			if os.IsNotExist(e) || errors.Is(e, syscall.ENODEV) {
				continue
			}
			if e != nil {
				return e
			}
			for event, count := range events {
				out = append(out, Observation{PodUID: id, Node: node, Resource: resource, Limit: limit, Event: event, Count: count, ObservedAt: now.UTC()})
			}
		}
		// Container scopes beneath this directory are not independent Pods.
		return filepath.SkipDir
	})
	return out, err
}

type Expectation struct {
	PodUID    string
	Node      string
	Resource  string
	Limit     uint64
	Event     string
	StartedAt time.Time
}

// readFile opens only a protected regular file supplied by the administrator.
// It is not a cryptographic attestation: the collector and append-only
// observation path must be controlled by trusted node infrastructure, never
// writable by sandbox workloads.
func readFile(path string) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Size() > maxObservationFile {
		return nil, fmt.Errorf("host observation file must be a protected bounded regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !os.SameFile(st, current) || !current.Mode().IsRegular() || current.Mode().Perm()&0022 != 0 {
		return nil, fmt.Errorf("host observation file changed during open")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxObservationFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxObservationFile {
		return nil, fmt.Errorf("host observation file too large")
	}
	return data, nil
}

// Match checks exact Pod, node, resource, numeric limit, relevant positive
// kernel counter, and freshness. A memory.max event or ordinary failure is
// NOT a substitute for oom_kill evidence. Partial final lines can occur while
// the trusted collector appends; only complete JSON lines are considered.
func Match(path string, want Expectation, now time.Time) (Observation, error) {
	if !validUID(want.PodUID) || !ValidNode(want.Node) || want.Limit == 0 ||
		!((want.Resource == "pids" && want.Event == "max") || (want.Resource == "memory" && want.Event == "oom_kill")) ||
		want.StartedAt.IsZero() || now.IsZero() || want.StartedAt.After(now) {
		return Observation{}, fmt.Errorf("invalid host evidence expectation")
	}
	data, err := readFile(path)
	if err != nil {
		return Observation{}, err
	}
	lines := bytes.Split(data, []byte("\n"))
	var match Observation
	for _, line := range lines[:len(lines)-1] {
		if len(line) == 0 {
			continue
		}
		if len(line) > 1024 {
			return Observation{}, fmt.Errorf("host observation line too large")
		}
		var o Observation
		d := json.NewDecoder(bytes.NewReader(line))
		d.DisallowUnknownFields()
		if err = d.Decode(&o); err != nil || !o.valid() {
			return Observation{}, fmt.Errorf("invalid trusted host observation")
		}
		var extra any
		if d.Decode(&extra) != io.EOF {
			return Observation{}, fmt.Errorf("unexpected host observation content")
		}
		if o.PodUID == want.PodUID && o.Node == want.Node && o.Resource == want.Resource && o.Limit == want.Limit && o.Event == want.Event &&
			!o.ObservedAt.Before(want.StartedAt.Add(-5*time.Second)) && !o.ObservedAt.After(now.Add(5*time.Second)) {
			match = o
		}
	}
	if match.Count > 0 {
		return match, nil
	}
	return Observation{}, ErrNoEvidence
}

func Wait(ctx context.Context, path string, want Expectation) (Observation, error) {
	wait, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		o, err := Match(path, want, time.Now().UTC())
		if err == nil {
			return o, nil
		}
		if !errors.Is(err, ErrNoEvidence) {
			return Observation{}, err
		}
		select {
		case <-wait.Done():
			return Observation{}, ErrNoEvidence
		case <-ticker.C:
		}
	}
}

// ValidateFile checks the protected observation channel before launching
// probes. It is allowed to be empty while the trusted observer starts.
func ValidateFile(path string) error {
	_, err := readFile(path)
	return err
}
