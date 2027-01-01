package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	mw "github.com/nlstn/delegrove/backend/internal/managementwire"
	"github.com/nlstn/delegrove/backend/internal/model"
)

const (
	ownerStreamPoll        = 8 * time.Second
	ownerStreamLifetime    = 60 * time.Second
	ownerStreamReadBudget  = 25 * time.Second
	ownerStreamWriteBudget = 5 * time.Second
	ownerStreamMaxPages    = 8
	// The private management client has four concurrent connections. Keep
	// two available for owner messages, permission decisions and status reads.
	ownerStreamLimit = 2
)

// A per-API-process pilot limit. Each owner may have one live SSE connection
// irrespective of team, and unrelated ordinary requests do not take a slot.
// A stream never holds a private HTTP connection or DB lock while waiting.
type ownerStreamGate struct {
	mu             sync.Mutex
	owners         map[uuid.UUID]struct{}
	poll, lifetime time.Duration
	store          *ownerStreamStore
}

func newOwnerStreamGate(poll, lifetime time.Duration) *ownerStreamGate {
	return &ownerStreamGate{owners: make(map[uuid.UUID]struct{}), poll: poll, lifetime: lifetime}
}
func (g *ownerStreamGate) acquire(id uuid.UUID) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if id == uuid.Nil || len(g.owners) >= ownerStreamLimit {
		return false
	}
	if _, present := g.owners[id]; present {
		return false
	}
	g.owners[id] = struct{}{}
	return true
}
func (g *ownerStreamGate) release(id uuid.UUID) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.owners, id)
}

// Enforce local capacity in addition to the durable reservation. The shared
// store is mandatory for the explicit Desktop qualification assembly; failure
// to reserve does not fall back to local-only capacity.
type ownerStreamReservation struct {
	gate        *ownerStreamGate
	owner       uuid.UUID
	lease       *ownerStreamLease
	releaseOnce sync.Once
}

func (g *ownerStreamGate) reserve(ctx context.Context, id uuid.UUID) (*ownerStreamReservation, error) {
	if !g.acquire(id) {
		return nil, interactive.ErrCapacity
	}
	r := &ownerStreamReservation{gate: g, owner: id}
	if g.store != nil {
		var e error
		r.lease, e = g.store.acquire(ctx, id)
		if e != nil {
			g.release(id)
			return nil, e
		}
	}
	return r, nil
}
func (r *ownerStreamReservation) release() {
	r.releaseOnce.Do(func() {
		defer r.gate.release(r.owner)
		r.lease.release()
	})
}
func (r *ownerStreamReservation) renew(ctx context.Context) error {
	if r.lease == nil {
		return ctx.Err()
	}
	return r.lease.renew(ctx)
}
func (r *ownerStreamReservation) readContext(ctx context.Context) (context.Context, context.CancelFunc) {
	deadline := time.Now().Add(ownerStreamReadBudget)
	if r.lease != nil {
		deadline = earlierOwnerDeadline(deadline, r.lease.until)
	}
	return context.WithDeadline(ctx, deadline)
}
func (r *ownerStreamReservation) writeDeadline() time.Time {
	deadline := time.Now().Add(ownerStreamWriteBudget)
	if r.lease != nil {
		return earlierOwnerDeadline(deadline, r.lease.until)
	}
	return deadline
}

// Last-Event-ID is the Delegrove journal sequence, never a runtime identifier.
// A caller may use an initial after query or the reconnect header, not both.
func ownerStreamCursor(r *http.Request) (int64, error) {
	if r.Method != http.MethodGet || r.URL.RawPath != "" || r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Header.Values("Content-Encoding")) != 0 {
		return 0, mw.ErrInvalid
	}
	values := r.Header.Values("Last-Event-ID")
	if len(values) > 1 || (len(values) != 0 && r.URL.RawQuery != "") {
		return 0, mw.ErrInvalid
	}
	if len(values) == 0 && r.URL.RawQuery == "" {
		return 0, nil
	}
	var raw string
	if len(values) == 1 {
		raw = values[0]
	} else {
		q := r.URL.Query()
		if len(q) != 1 || len(q["after"]) != 1 {
			return 0, mw.ErrInvalid
		}
		raw = q["after"][0]
		if r.URL.RawQuery != "after="+raw {
			return 0, mw.ErrInvalid
		}
	}
	n, e := strconv.ParseInt(raw, 10, 64)
	if e != nil || n < 0 || strconv.FormatInt(n, 10) != raw {
		return 0, mw.ErrInvalid
	}
	return n, nil
}

// Each frame is either an authorized, bounded, typed replay page or a
// non-sensitive heartbeat/end marker. JSON serialization prevents newline or
// SSE field injection even when assistant text contains newlines.
func ownerStreamFrame(w http.ResponseWriter, ctrl *http.ResponseController, event string, id *int64, payload any, reservation *ownerStreamReservation) error {
	raw, e := json.Marshal(payload)
	defer clear(raw)
	if e != nil || len(raw) > mw.MaxBody {
		return interactive.ErrUnavailable
	}
	deadline := reservation.writeDeadline()
	if !time.Now().Before(deadline) {
		return interactive.ErrUnavailable
	}
	if e = ctrl.SetWriteDeadline(deadline); e != nil {
		return e
	}
	if id != nil {
		if _, e = fmt.Fprintf(w, "id: %d\n", *id); e != nil {
			return e
		}
	}
	if _, e = fmt.Fprintf(w, "event: %s\ndata: ", event); e != nil {
		return e
	}
	if _, e = w.Write(raw); e != nil {
		return e
	}
	if _, e = io.WriteString(w, "\n\n"); e != nil {
		return e
	}
	return ctrl.Flush()
}

func (s *Service) managementStream(w http.ResponseWriter, r *http.Request, binding string, c *mw.Client, gate *ownerStreamGate) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	after, e := ownerStreamCursor(r)
	session, e1 := parseCanonicalID(r.PathValue("session"))
	execution, e2 := parseCanonicalID(r.PathValue("execution"))
	if e != nil || e1 != nil || e2 != nil {
		browserManagementFailure(w, mw.ErrInvalid)
		return
	}
	if origin := r.Header.Values("Origin"); len(origin) > 1 || (len(origin) == 1 && origin[0] != s.origin) {
		browserManagementFailure(w, interactive.ErrDenied)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), gate.lifetime)
	defer cancel()
	r = r.WithContext(ctx)
	login, e := s.CurrentManagementLogin(r)
	if e != nil {
		browserManagementFailure(w, model.ErrManagementLogin)
		return
	}
	scope, e := s.managementTarget(r.Context(), binding, session, execution)
	if e != nil {
		browserManagementFailure(w, e)
		return
	}
	reservation, e := gate.reserve(ctx, scope.OwnerID)
	if e != nil {
		browserManagementFailure(w, e)
		return
	}
	defer reservation.release()
	ctrl := http.NewResponseController(w)
	started := false
	// On revocation or uncertainty after headers, close without a final
	// success marker. The UI clears the transcript and requires recheck.
	fail := func(err error) {
		if !started && r.Context().Err() == nil {
			browserManagementFailure(w, err)
		}
	}
	for pages := 0; pages < ownerStreamMaxPages; pages++ {
		if err := reservation.renew(ctx); err != nil {
			fail(err)
			return
		}
		// Check the exact same current browser login and workspace before each
		// control call. A stale connection cannot switch to a new login/fence.
		current, err := s.CurrentManagementLogin(r.WithContext(ctx))
		if err != nil || current.ID != login.ID || current.UserID != login.UserID || current.SessionVersion != login.SessionVersion {
			fail(model.ErrManagementLogin)
			return
		}
		target, err := s.managementTarget(ctx, binding, session, execution)
		if err != nil || target != scope {
			fail(interactive.ErrDenied)
			return
		}
		// The ordinary API server has a 30s write timeout. Only this bounded
		// route extends it, before a private authorization call or flush.
		if err = ctrl.SetWriteDeadline(time.Now().Add(ownerStreamReadBudget + ownerStreamWriteBudget)); err != nil {
			fail(interactive.ErrUnavailable)
			return
		}
		batch, stop := reservation.readContext(ctx)
		if batch.Err() != nil {
			stop()
			fail(interactive.ErrUnavailable)
			return
		}
		page, err := c.Replay(batch, current, scope, after)
		stop()
		if err != nil {
			fail(err)
			return
		}
		if err = reservation.renew(ctx); err != nil {
			fail(err)
			return
		}
		// The private controller reauthorizes source and journal access. The
		// API also rechecks local membership, login and launch fence before
		// writing any bytes; no DB transaction spans a network write.
		current, err = s.CurrentManagementLogin(r.WithContext(ctx))
		if err != nil || current.ID != login.ID || current.UserID != login.UserID || current.SessionVersion != login.SessionVersion {
			fail(model.ErrManagementLogin)
			return
		}
		target, err = s.managementTarget(ctx, binding, session, execution)
		if err != nil || target != scope || ctx.Err() != nil || !page.Valid(after) {
			fail(interactive.ErrDenied)
			return
		}
		if !started {
			w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("X-Accel-Buffering", "no")
			started = true
		}
		if page.Gap {
			// Never silently advance the client's cursor. It must explicitly
			// acknowledge the gap, then request the new retained floor.
			_ = ownerStreamFrame(w, ctrl, "gap", nil, page, reservation)
			return
		}
		if len(page.Items) > 0 {
			after = page.Items[len(page.Items)-1].Sequence
			if ownerStreamFrame(w, ctrl, "replay", &after, page, reservation) != nil {
				return
			}
		} else if ownerStreamFrame(w, ctrl, "heartbeat", nil, struct{}{}, reservation) != nil {
			return
		}
		// A bounded connection ends normally only immediately after a valid
		// authorization check. The next connection must authorize again.
		deadline, _ := ctx.Deadline()
		if pages+1 == ownerStreamMaxPages || time.Until(deadline) <= gate.poll+ownerStreamReadBudget {
			_ = ownerStreamFrame(w, ctrl, "end", nil, struct{}{}, reservation)
			return
		}
		// Do not let the per-frame write deadline expire while waiting for the next authorized batch.
		if ctrl.SetWriteDeadline(time.Now().Add(gate.poll+ownerStreamReadBudget+ownerStreamWriteBudget)) != nil {
			return
		}
		if after < page.LastSequence {
			continue
		}
		timer := time.NewTimer(gate.poll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
