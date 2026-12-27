package hostlimits

import (
	"encoding/json"
	"github.com/google/uuid"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestUsageSampleExactIdentityAndFreshness(t *testing.T) {
	dir := t.TempDir()
	uid := uuid.NewString()
	pod := filepath.Join(dir, "pod"+uid)
	if err := os.Mkdir(pod, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pod, "cpu.stat"), []byte("usage_usec 2500000\nuser_usec 100\nsystem_usec 200\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pod, "memory.peak"), []byte("67108864\n"), 0600); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	o, err := ScanUsage(dir, "fixture-node", now)
	if err != nil || len(o) != 1 || o[0].CPUUsec == nil || *o[0].CPUUsec != 2500000 || o[0].MemoryPeakBytes == nil || *o[0].MemoryPeakBytes != 67108864 {
		t.Fatal(o, err)
	}
	path := filepath.Join(dir, "usage.jsonl")
	write := func(rows ...UsageObservation) {
		t.Helper()
		f, e := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
		if e != nil {
			t.Fatal(e)
		}
		defer f.Close()
		enc := json.NewEncoder(f)
		for _, v := range rows {
			if e = enc.Encode(v); e != nil {
				t.Fatal(e)
			}
		}
	}
	stale := o[0]
	stale.ObservedAt = now.Add(-time.Second)
	wrong := o[0]
	wrong.PodUID = uuid.NewString()
	write(stale, wrong)
	if _, err = FindUsageAfter(path, uid, "fixture-node", now); err == nil {
		t.Fatal("stale/foreign measurement accepted")
	}
	write(stale, wrong, o[0])
	got, err := FindUsageAfter(path, uid, "fixture-node", now)
	if err != nil || got.CPUUsec == nil || *got.CPUUsec != 2500000 {
		t.Fatal(got, err)
	}
	if err = os.Remove(filepath.Join(pod, "memory.peak")); err != nil {
		t.Fatal(err)
	}
	o, err = ScanUsage(dir, "fixture-node", now)
	if err != nil || o[0].MemoryPeakBytes != nil || o[0].CPUUsec == nil {
		t.Fatal("missing peak fabricated", o, err)
	}
	if err = os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	if _, err = FindUsageAfter(path, uid, "fixture-node", now); err == nil {
		t.Fatal("writable journal accepted")
	}
}
