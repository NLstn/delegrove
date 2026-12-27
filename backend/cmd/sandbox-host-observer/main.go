// sandbox-host-observer runs on a trusted dedicated Kubernetes sandbox node
// (never inside a workload). It emits positive cgroup v2 counters as JSONL.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/nlstn/delegrove/backend/internal/sandbox/hostlimits"
)

func main() {
	node := flag.String("node", "", "exact Kubernetes node name")
	usage := flag.Bool("usage-samples", false, "emit optional cumulative CPU/peak memory samples to a separate protected journal")
	flag.Parse()
	if flag.NArg() != 0 || !hostlimits.ValidNode(*node) {
		fmt.Fprintln(os.Stderr, "a valid --node is required")
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	run := observe
	if *usage {
		run = observeUsage
	}
	if err := run(ctx, *node, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

type key struct {
	pod, resource, event string
	limit                uint64
}

func observe(ctx context.Context, node string, out io.Writer) error {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	enc := json.NewEncoder(out)
	previous := map[key]uint64{}
	for {
		events, err := hostlimits.Scan("/sys/fs/cgroup", node, time.Now().UTC())
		if err != nil {
			return err
		}
		current := map[key]uint64{}
		for _, event := range events {
			k := key{event.PodUID, event.Resource, event.Event, event.Limit}
			current[k] = event.Count
			if event.Count > previous[k] {
				if err = enc.Encode(event); err != nil {
					return err
				}
			}
		}
		previous = current
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func observeUsage(ctx context.Context, node string, out io.Writer) error {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	enc := json.NewEncoder(out)
	for {
		samples, err := hostlimits.ScanUsage("/sys/fs/cgroup", node, time.Now().UTC())
		if err != nil {
			return err
		}
		for _, sample := range samples {
			if err = enc.Encode(sample); err != nil {
				return err
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}
