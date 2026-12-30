package hostlimits

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const fixtureUID = "e815983b-101c-445e-acf9-6ebd9e5c7a22"
const otherUID = "0c55df95-92a7-4bcc-9a2b-5b8712dc9a34"

func file(t *testing.T, dir, name, value string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); err != nil {
		t.Fatal(err)
	}
}
func TestCollectPodCgroupCounters(t *testing.T) {
	root := t.TempDir()
	pod := filepath.Join(root, "kubelet", "kubepods", "pod"+fixtureUID)
	child := filepath.Join(pod, "cri-containerd-synthetic.scope")
	systemd := filepath.Join(root, "kubepods.slice", "kubepods-burstable.slice", "kubepods-burstable-pod"+strings.ReplaceAll(otherUID, "-", "_")+".slice")
	for _, dir := range []string{pod, child, systemd} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	file(t, pod, "pids.max", "128\n")
	file(t, pod, "pids.events", "max 2\n")
	file(t, pod, "memory.max", "67108864\n")
	file(t, pod, "memory.events", "low 0\nhigh 0\nmax 9\noom 1\noom_kill 1\n")
	file(t, child, "pids.max", "1\n")
	file(t, child, "pids.events", "max 99\n")
	file(t, systemd, "pids.max", "max\n")
	file(t, systemd, "pids.events", "max 4\n")
	file(t, systemd, "memory.max", "134217728\n")
	file(t, systemd, "memory.events", "oom_kill 0\nmax 0\n")
	now := time.Now().UTC()
	got, err := Scan(root, "fixture-worker", now)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 {
		t.Fatalf("expected exact pod positive events only, got %+v", got)
	}
	for _, o := range got {
		if o.PodUID != fixtureUID || o.Node != "fixture-worker" || !o.ObservedAt.Equal(now) {
			t.Fatal("wrong identity", o)
		}
		if o.Resource == "pids" && (o.Limit != 128 || o.Count != 2) {
			t.Fatal("child/unlimited PID counted", o)
		}
		if o.Resource == "memory" && o.Limit != 67108864 {
			t.Fatal("wrong memory limit", o)
		}
	}
	for _, bad := range []string{"pod", "pod" + fixtureUID + "/child", "notpod" + fixtureUID, "kubepods-pod" + fixtureUID + ".slice-child", "pod" + fixtureUID + ".scope"} {
		if podUID(bad) != "" {
			t.Fatalf("bad pod cgroup accepted: %s", bad)
		}
	}
}

func TestScanCgroupDisappearsDuringCounterRead(t *testing.T) {
	root := t.TempDir()
	for _, uid := range []string{fixtureUID, otherUID} {
		dir := filepath.Join(root, "pod"+uid)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		file(t, dir, "pids.max", "128\n")
		file(t, dir, "pids.events", "max 2\n")
		file(t, dir, "memory.max", "max\n")
	}
	for _, tc := range []struct {
		name    string
		err     error
		missing bool
	}{
		{"deleted before open", syscall.ENOENT, true},
		{"deleted after open", syscall.ENODEV, true},
		{"permission denied", syscall.EACCES, false},
		{"unexpected I/O", syscall.EIO, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := scan(root, "fixture-worker", time.Now().UTC(), func(dir, resource string) (uint64, map[string]uint64, error) {
				if podUID(filepath.Base(dir)) == fixtureUID && resource == "pids" {
					return 0, nil, &os.PathError{Op: "read", Path: filepath.Join(dir, "pids.events"), Err: tc.err}
				}
				return resourceEvents(dir, resource)
			})
			if !tc.missing {
				if !errors.Is(err, tc.err) {
					t.Fatalf("unexpected failure swallowed: %v", err)
				}
				return
			}
			if err != nil || len(got) != 1 || got[0].PodUID != otherUID || got[0].Resource != "pids" || got[0].Count != 2 || got[0].Limit != 128 {
				t.Fatalf("missing counter must not create evidence or suppress another Pod: %+v, %v", got, err)
			}
		})
	}
}

func makeLine(t *testing.T, o Observation) string {
	t.Helper()
	b, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	return string(b) + "\n"
}

func TestMatchRequiresExactFreshHostEvent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "observations.jsonl")
	now := time.Now().UTC()
	want := Expectation{PodUID: fixtureUID, Node: "fixture-worker", Resource: "pids", Limit: 128, Event: "max", StartedAt: now.Add(-time.Second)}
	good := Observation{PodUID: fixtureUID, Node: "fixture-worker", Resource: "pids", Limit: 128, Event: "max", Count: 2, ObservedAt: now}
	for name, mutate := range map[string]func(*Observation){
		"wrong pod":    func(o *Observation) { o.PodUID = otherUID },
		"wrong node":   func(o *Observation) { o.Node = "other-worker" },
		"wrong limit":  func(o *Observation) { o.Limit = 129 },
		"stale":        func(o *Observation) { o.ObservedAt = now.Add(-time.Minute) },
		"future":       func(o *Observation) { o.ObservedAt = now.Add(time.Minute) },
		"memory event": func(o *Observation) { o.Resource = "memory" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := good
			mutate(&bad)
			file(t, dir, "observations.jsonl", makeLine(t, bad))
			if _, err := Match(path, want, now); !errors.Is(err, ErrNoEvidence) {
				t.Fatal("invalid event accepted", err)
			}
		})
	}
	file(t, dir, "observations.jsonl", makeLine(t, good)+"{")
	got, err := Match(path, want, now)
	if err != nil || got.Count != 2 {
		t.Fatal("complete matching line before partial append", err)
	}
	file(t, dir, "observations.jsonl", strings.TrimSuffix(makeLine(t, good), "\n"))
	if _, err = Match(path, want, now); !errors.Is(err, ErrNoEvidence) {
		t.Fatal("incomplete line accepted", err)
	}
	file(t, dir, "observations.jsonl", makeLine(t, good))
	if err = os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	if _, err = Match(path, want, now); err == nil {
		t.Fatal("writable observation path accepted")
	}
	if err = os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "symlink")
	if err = os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err = Match(link, want, now); err == nil {
		t.Fatal("symlink accepted")
	}
}

func TestMemoryNeedsOOMKillEventNotMaxPressure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "observations.jsonl")
	now := time.Now().UTC()
	want := Expectation{PodUID: fixtureUID, Node: "fixture-worker", Resource: "memory", Limit: 67108864, Event: "oom_kill", StartedAt: now}
	event := Observation{PodUID: fixtureUID, Node: want.Node, Resource: "memory", Limit: want.Limit, Event: "max", Count: 10, ObservedAt: now}
	file(t, dir, "observations.jsonl", makeLine(t, event))
	if _, err := Match(path, want, now); !errors.Is(err, ErrNoEvidence) {
		t.Fatal("pressure mistaken for kill")
	}
	event.Event = "oom"
	file(t, dir, "observations.jsonl", makeLine(t, event))
	if _, err := Match(path, want, now); !errors.Is(err, ErrNoEvidence) {
		t.Fatal("ordinary OOM event mistaken for kill")
	}
	event.Event = "oom_kill"
	event.Count = 1
	file(t, dir, "observations.jsonl", makeLine(t, event))
	if _, err := Match(path, want, now); err != nil {
		t.Fatal(err)
	}
}
