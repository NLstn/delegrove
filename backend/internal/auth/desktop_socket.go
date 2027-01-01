package auth

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/nlstn/delegrove/backend/internal/desktopwire"
	mw "github.com/nlstn/delegrove/backend/internal/managementwire"
	"github.com/nlstn/delegrove/backend/internal/model"
	"golang.org/x/time/rate"
)

const (
	desktopSubprotocol  = "delegrove.desktop.v1"
	desktopSocketLimit  = 8
	desktopHeaderLimit  = 8 * 1024
	desktopFirstFrame   = 5 * time.Second
	desktopApprovalPoll = time.Second
	desktopLiveMaxPages = 120
)

// desktopSocketGateway is the dormant trusted native read-only adapter.
// It is not mounted by any normal server. The deployment gate must also
// verify reverse proxy TLS, controlled ingress rate limits and proof of
// per-session isolation. It accepts no browser cookie, provider token,
// generic upstream URL, or user operation. The existing typed signed
// owner replay client is the only production dependency.
type desktopSocketGateway struct {
	lifecycle context.Context
	stop      context.CancelFunc
	mu        sync.Mutex
	closing   bool
	active    int
	drained   chan struct{}
	host      string
	binding   string
	store     *desktopPairingStore
	ownerGate *ownerStreamGate
	slots     chan struct{}
	limiter   *rate.Limiter
	replay    func(context.Context, model.ManagementLogin, mw.Scope, int64) (mw.ReplayResponse, error)
}

func newDesktopSocketGateway(lifecycle context.Context, origin, binding string, store *desktopPairingStore, client *mw.Client, ownerGate *ownerStreamGate) (*desktopSocketGateway, error) {
	u, e := url.Parse(origin)
	if lifecycle == nil || e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		!model.ValidExecutionBinding(binding) || store == nil || client == nil || ownerGate == nil {
		return nil, errDesktopPairing
	}
	live, stop := context.WithCancel(lifecycle)
	return &desktopSocketGateway{lifecycle: live, stop: stop, drained: make(chan struct{}), host: u.Host, binding: binding, store: store, ownerGate: ownerGate,
		slots: make(chan struct{}, desktopSocketLimit), limiter: rate.NewLimiter(2, desktopSocketLimit), replay: client.Replay}, nil
}

// A shutdown waits for the hijacked handlers rather than relying on
// http.Server.Shutdown, which explicitly does not close hijacked sockets.
// Admission and draining share one lock; no new socket can enter after close.
func (g *desktopSocketGateway) begin() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closing || g.lifecycle.Err() != nil {
		return false
	}
	g.active++
	return true
}
func (g *desktopSocketGateway) finish() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.active--
	if g.closing && g.active == 0 {
		close(g.drained)
	}
}
func (g *desktopSocketGateway) close(ctx context.Context) error {
	g.mu.Lock()
	if !g.closing {
		g.closing = true
		g.stop()
		if g.active == 0 {
			close(g.drained)
		}
	}
	g.mu.Unlock()
	select {
	case <-g.drained:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Refuse proxy header assertions rather than inferring TLS/origin from them.
// The first disposable native adapter needs direct trusted TLS and exact host;
// a TLS-terminating reverse proxy must be qualified separately with a trusted
// authenticated hop. An ordinary browser cannot remove its Origin header.
func (g *desktopSocketGateway) validHandshake(r *http.Request) bool {
	if r.Method != http.MethodGet || r.URL.Path != "/desktop/conversation" || r.URL.RawPath != "" || r.URL.RawQuery != "" ||
		r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 ||
		r.TLS == nil || r.TLS.Version < tls.VersionTLS12 || r.Host != g.host {
		return false
	}
	for _, name := range []string{"Origin", "Cookie", "Authorization", "Content-Encoding", "Sec-WebSocket-Extensions", "X-Delegrove-Team"} {
		if len(r.Header.Values(name)) != 0 {
			return false
		}
	}
	protocol := r.Header.Values("Sec-WebSocket-Protocol")
	if len(protocol) != 1 || protocol[0] != desktopSubprotocol {
		return false
	}
	total := 0
	for k, values := range r.Header {
		for _, v := range values {
			total += len(k) + len(v) + 4
			if total > desktopHeaderLimit {
				return false
			}
		}
	}
	return true
}

func (g *desktopSocketGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !g.validHandshake(r) || g.lifecycle.Err() != nil {
		http.Error(w, "desktop connection unavailable", http.StatusForbidden)
		return
	}
	// Deliberately a conservative global process rate/cap before upgrade.
	// Installation-wide pending-state cap is independently enforced in PG.
	if !g.limiter.Allow() {
		http.Error(w, "desktop connection unavailable", http.StatusTooManyRequests)
		return
	}
	select {
	case g.slots <- struct{}{}:
		defer func() { <-g.slots }()
	default:
		http.Error(w, "desktop connection unavailable", http.StatusTooManyRequests)
		return
	}
	if !g.begin() {
		http.Error(w, "desktop connection unavailable", http.StatusServiceUnavailable)
		return
	}
	defer g.finish()
	conn, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{desktopSubprotocol}, CompressionMode: websocket.CompressionDisabled})
	if e != nil {
		return
	}
	defer conn.CloseNow()
	if conn.Subprotocol() != desktopSubprotocol {
		return
	}
	conn.SetReadLimit(desktopwire.MaxPairFrame)
	ctx, stop := context.WithCancel(g.lifecycle)
	defer stop()
	first, cancel := context.WithTimeout(ctx, desktopFirstFrame)
	kind, raw, e := conn.Read(first)
	cancel()
	defer clear(raw)
	if e != nil || kind != websocket.MessageText {
		return
	}
	pair, e := desktopwire.DecodePairRequest(raw)
	if e != nil {
		return
	}
	// Native clients can submit exactly one application frame. A dedicated
	// reader continues to service control frames, but cancels the gateway
	// as soon as any second application frame starts or the peer disconnects.
	// Waiting on the peer's close handshake here can delay retiring the
	// pending row (observed by the actual loopback fixture). Close the
	// connection immediately on cancellation instead of waiting for that
	// handshake. The reader never processes a second application payload.
	readCtx, stopReading := context.WithCancel(ctx)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		defer stopReading()
		_, _, _ = conn.Reader(readCtx)
	}()
	defer func() { stopReading(); _ = conn.CloseNow(); <-readDone }()
	ctx = readCtx
	pending, stopPending := context.WithTimeout(ctx, desktopPairLifetime)
	defer stopPending()
	p, e := g.store.start(pending, pair.SessionID, pair.After)
	if e != nil {
		return
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = g.store.cancel(cleanup, p.id, p.proof)
		clear(p.proof[:])
	}()
	challenge, e := desktopwire.EncodeChallenge(p.id, p.code, int(desktopPairLifetime/time.Second))
	p.code = ""
	if e != nil || desktopWrite(pending, conn, challenge) != nil {
		return
	}
	for {
		approved, e := g.store.awaitingApproval(pending, p.id, p.proof)
		if e != nil {
			return
		}
		if approved {
			break
		}
		if !desktopWait(pending, desktopApprovalPoll) {
			return
		}
	}
	grant, e := g.store.claim(pending, p.id, p.proof)
	stopPending()
	if e != nil || grant.binding != g.binding {
		return
	}
	reservation, e := g.ownerGate.reserve(ctx, grant.scope.OwnerID)
	if e != nil {
		return
	}
	defer reservation.release()
	// Native uses the same scarce owner slot, but no longer the SSE
	// adapter's short cookie-based reconnect window. A separate bounded
	// active lifetime uses the DB clock and exact original login expiry.
	remaining := grant.expiresAt.Sub(grant.observedAt)
	if remaining < time.Second || remaining > desktopLiveLifetime {
		return
	}
	live, stopLive := context.WithTimeout(ctx, remaining)
	defer stopLive()
	if reservation.renew(live) != nil {
		return
	}
	current, e := g.store.check(live, p.id, p.proof)
	if e != nil || !sameDesktopGrant(current, grant) {
		return
	}
	seconds := int(current.expiresAt.Sub(current.observedAt) / time.Second)
	approval, e := desktopwire.EncodeApproval(grant.scope.SessionID, grant.scope.ExecutionID, seconds)
	if e != nil || desktopReservedWrite(live, conn, approval, reservation) != nil {
		return
	}
	after := grant.after
	for i := 0; i < desktopLiveMaxPages; i++ {
		if reservation.renew(live) != nil {
			return
		}
		current, e = g.store.check(live, p.id, p.proof)
		if e != nil || !sameDesktopGrant(current, grant) {
			return
		}
		batch, cancel := reservation.readContext(live)
		if batch.Err() != nil {
			cancel()
			return
		}
		page, e := g.replay(batch, current.login, current.scope, after)
		cancel()
		if e != nil || !page.Valid(after) {
			return
		}
		if reservation.renew(live) != nil {
			return
		}
		current, e = g.store.check(live, p.id, p.proof)
		if e != nil || !sameDesktopGrant(current, grant) || live.Err() != nil {
			return
		}
		var frame []byte
		if len(page.Items) > 0 || page.Gap {
			frame, e = desktopwire.EncodeReplay(grant.scope.SessionID, grant.scope.ExecutionID, after, page)
		} else {
			frame, e = desktopwire.EncodeControl("heartbeat")
		}
		if e != nil || desktopReservedWrite(live, conn, frame, reservation) != nil {
			return
		}
		if page.Gap {
			return
		}
		if len(page.Items) > 0 {
			after = page.Items[len(page.Items)-1].Sequence
		}
		if !desktopWait(live, g.ownerGate.poll) {
			return
		}
	}
}

func sameDesktopGrant(a, b desktopPairingGrant) bool {
	return a.login.ID == b.login.ID && a.login.UserID == b.login.UserID && a.login.SessionVersion == b.login.SessionVersion && a.scope == b.scope && a.binding == b.binding && a.after == b.after && a.expiresAt.Equal(b.expiresAt)
}

func desktopReservedWrite(ctx context.Context, conn *websocket.Conn, raw []byte, reservation *ownerStreamReservation) error {
	bounded, cancel := context.WithDeadline(ctx, reservation.writeDeadline())
	defer cancel()
	return desktopWrite(bounded, conn, raw)
}

func desktopWrite(ctx context.Context, conn *websocket.Conn, raw []byte) error {
	defer clear(raw)
	if len(raw) == 0 || len(raw) > desktopwire.MaxFrame || ctx.Err() != nil {
		return errDesktopPairing
	}
	write, cancel := context.WithTimeout(ctx, ownerStreamWriteBudget)
	defer cancel()
	return conn.Write(write, websocket.MessageText, raw)
}

func desktopWait(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
