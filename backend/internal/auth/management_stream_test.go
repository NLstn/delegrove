package auth

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestOwnerStreamGateLimitsAndCursor(t *testing.T) {
	gate := newOwnerStreamGate(time.Millisecond, time.Second)
	a, b, c := uuid.New(), uuid.New(), uuid.New()
	if gate.acquire(uuid.Nil) || !gate.acquire(a) || gate.acquire(a) || !gate.acquire(b) || gate.acquire(c) {
		t.Fatal("wrong per-owner or global stream capacity")
	}
	gate.release(a)
	if !gate.acquire(c) {
		t.Fatal("released slot unavailable")
	}
	gate.release(b)
	gate.release(c)
	for _, x := range []struct {
		path, header string
		want         int64
		valid        bool
	}{{"/stream", "", 0, true}, {"/stream?after=0", "", 0, true}, {"/stream", "12", 12, true}, {"/stream?after=12", "", 12, true}, {"/stream?after=1", "1", 0, false}, {"/stream?after=+1", "", 0, false}, {"/stream?after=01", "", 0, false}, {"/stream?after=%31", "", 0, false}, {"/stream?after=1&after=2", "", 0, false}, {"/stream", "9223372036854775808", 0, false}, {"/stream?", "", 0, false}} {
		r := httptest.NewRequest("GET", x.path, nil)
		if x.header != "" {
			r.Header.Set("Last-Event-ID", x.header)
		}
		got, e := ownerStreamCursor(r)
		if (e == nil) != x.valid || (x.valid && got != x.want) {
			t.Fatalf("invalid stream cursor decision for %q %q", x.path, x.header)
		}
	}
	if _, e := ownerStreamCursor(httptest.NewRequest("HEAD", "/stream", nil)); e == nil {
		t.Fatal("HEAD opened owner stream")
	}
	r := httptest.NewRequest("GET", "/stream", nil)
	r.Header.Add("Last-Event-ID", "1")
	r.Header.Add("Last-Event-ID", "2")
	if _, e := ownerStreamCursor(r); e == nil {
		t.Fatal("duplicate reconnect cursor accepted")
	}
}

func TestOwnerStreamReservationLeaseDeadline(t *testing.T) {
	until := time.Now().Add(time.Second)
	r := &ownerStreamReservation{lease: &ownerStreamLease{until: until}}
	ctx, cancel := r.readContext(t.Context())
	defer cancel()
	deadline, ok := ctx.Deadline()
	if !ok || !deadline.Equal(until) || !r.writeDeadline().Equal(until) {
		t.Fatal("lease did not bound read and write")
	}
	r.lease.until = time.Now().Add(-time.Second)
	stale, stop := r.readContext(t.Context())
	defer stop()
	if stale.Err() == nil || time.Now().Before(r.writeDeadline()) {
		t.Fatal("expired holder can start another network operation")
	}
}

func TestOwnerStreamReservationReleaseOnce(t *testing.T) {
	gate := newOwnerStreamGate(time.Millisecond, time.Second)
	owner := uuid.New()
	a, e := gate.reserve(t.Context(), owner)
	if e != nil {
		t.Fatal(e)
	}
	a.release()
	b, e := gate.reserve(t.Context(), owner)
	if e != nil {
		t.Fatal(e)
	}
	defer b.release()
	a.release()
	if c, e := gate.reserve(t.Context(), owner); e == nil {
		c.release()
		t.Fatal("stale local release freed replacement")
	}
}
