package leaseworker

import (
	"errors"
	"strings"
	"testing"

	"github.com/nlstn/delegrove/backend/internal/model"
)

func TestAdapterPartition(t *testing.T) {
	db, _ := pgDB(t)
	f := newFixture(t, db)
	a, b := externalStore(t, db), externalStore(t, db)
	probe, pex := f.queueProbe(t, "probe only")
	if probe.ExecutionAdapter != model.KubernetesProbeAdapter {
		t.Fatal("missing server-selected adapter")
	}
	// The demo worker must not be able to consume the external queue.
	assertExternalIdle(t, a)
	demo, dex := f.queue(t, "demo only")
	if demo.ExecutionAdapter != model.DemoAdapter {
		t.Fatal("demo adapter not frozen")
	}
	f.request(t, "PATCH", "/odata/Sessions("+demo.ID.String()+")", `{"ExecutionAdapter":"kubernetes-probe"}`, 400)
	f.request(t, "POST", "/odata/Sessions", `{"Title":"forged","ExecutionAdapter":"kubernetes-probe"}`, 400)
	d, dg := claim(t, a)
	defer dg.Close()
	if d.Session.ID != demo.ID || d.Lease.Adapter != model.DemoAdapter {
		t.Fatal("demo worker crossed queue partition")
	}
	p, pg := claimExternal(t, b)
	defer pg.Close()
	if p.Session.ID != probe.ID || p.Lease.Adapter != model.KubernetesProbeAdapter {
		t.Fatal("probe worker crossed queue partition")
	}
	if _, err := a.Start(t.Context(), p); !errors.Is(err, ErrStale) {
		t.Fatal("demo start accepted external lease")
	}
	if err := b.planExternal(t.Context(), d, externalPlan(d)); !errors.Is(err, ErrStale) {
		t.Fatal("external plan accepted demo lease")
	}
	// Both partitions consume the same quota reservation ledger, but neither
	// can process a different queue or mutate its adapter.
	if _, err := a.Start(t.Context(), d); err != nil {
		t.Fatal(err)
	}
	if err := a.BeginCleanup(t.Context(), d, model.Succeeded); err != nil {
		t.Fatal(err)
	}
	if err := a.Finish(t.Context(), d); err != nil {
		t.Fatal(err)
	}
	if err := b.beginExternalCleanup(t.Context(), p, model.Failed); err != nil {
		t.Fatal(err)
	}
	if err := b.finishExternal(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	assertStatus(t, db, demo.ID, dex.ID, model.Succeeded)
	assertStatus(t, db, probe.ID, pex.ID, model.Failed)
	remaining, _ := f.queue(t, "remaining demo")
	c, g, err := b.claimKubernetesProbe(t.Context())
	if g != nil {
		g.Close()
	}
	if c != nil || !errors.Is(err, ErrIdle) {
		t.Fatal("external worker consumed demo queue")
	}
	view := f.request(t, "GET", "/odata/Sessions("+remaining.ID.String()+")", "", 200).Body.String()
	if !strings.Contains(view, `"ExecutionAdapter":"demo"`) {
		t.Fatal("adapter not observable")
	}
}
