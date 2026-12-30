package runner

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/google/uuid"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const (
	InteractiveNativeOrigin      = "http://127.0.0.1:8082"
	InteractiveInferenceOrigin   = "http://127.0.0.1:8081"
	InteractiveReadyOrigin       = "http://127.0.0.1:8083"
	interactiveReadyPath         = "/internal/native-ready/v1"
	interactiveFinishSignalPath  = "/internal/native-finish/v1"
	interactiveSuspendSignalPath = "/internal/native-suspend/v1"
)

var ErrInteractiveNotReady = errors.New("private native runtime not ready")

type nativeReadyResponse struct {
	Ready       bool   `json:"ready"`
	InputDigest string `json:"inputDigest"`
}

func validReadyDigest(d string) bool {
	raw, e := hex.DecodeString(d)
	return e == nil && len(raw) == 32 && hex.EncodeToString(raw) == d
}

// NativeReadyGate is an availability barrier owned by the trusted local
// launcher, not a workload authorization token. The launcher binds it
// before starting the CLI and marks ready only after the actual native
// server authenticated fresh empty-session witness has passed. A sidecar
// starts first in Kubernetes but must not consume creation intent early.
type NativeReadyGate struct {
	origin    string
	ready     atomic.Bool
	closed    atomic.Bool
	server    *http.Server
	done      chan struct{}
	once      sync.Once
	finishMu  sync.Mutex
	finishID  uuid.UUID
	finished  chan uuid.UUID
	suspendID uuid.UUID
	suspended chan nativeSuspendSignal
}

func (g *NativeReadyGate) Origin() string                            { return g.origin }
func (g *NativeReadyGate) FinishSignal() <-chan uuid.UUID            { return g.finished }
func (g *NativeReadyGate) SuspendSignal() <-chan nativeSuspendSignal { return g.suspended }
func (g *NativeReadyGate) MarkReady() {
	if g != nil && !g.closed.Load() {
		g.ready.Store(true)
	}
}
func (g *NativeReadyGate) Close() {
	if g == nil {
		return
	}
	g.once.Do(func() {
		g.closed.Store(true)
		g.ready.Store(false)
		_ = g.server.Close()
		<-g.done
	})
}
func (*NativeReadyGate) String() string { return "[private native readiness gate]" }

// Port zero is reserved for disposable same-host qualification; the
// installed agent must use exactly port 8083. No public/wildcard bind.
func StartNativeReadyGate(addr, digest, local string) (*NativeReadyGate, error) {
	return startNativeReadyGate(addr, digest, local, false)
}
func startNativeReadyGate(addr, digest, local string, restored bool) (*NativeReadyGate, error) {
	if (addr != "127.0.0.1:8083" && addr != "127.0.0.1:0") || !validReadyDigest(digest) || !validCapability(local) {
		return nil, ErrInteractiveNotReady
	}
	listener, e := net.Listen("tcp", addr)
	if e != nil {
		return nil, ErrInteractiveNotReady
	}
	g := &NativeReadyGate{origin: "http://" + listener.Addr().String(), done: make(chan struct{}), finished: make(chan uuid.UUID, 1), suspended: make(chan nativeSuspendSignal, 1)}
	g.server = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.IsAbs() || len(r.TransferEncoding) != 0 {
			w.WriteHeader(404)
			return
		}
		auth := r.Header.Values("Authorization")
		if len(auth) != 1 || subtle.ConstantTimeCompare([]byte(auth[0]), []byte("Bearer "+local)) != 1 {
			w.WriteHeader(401)
			return
		}
		if g.closed.Load() || !g.ready.Load() {
			w.WriteHeader(503)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == interactiveFinishSignalPath {
			if r.Header.Get("Content-Type") != "application/json" || r.ContentLength < 2 || r.ContentLength > 512 {
				w.WriteHeader(400)
				return
			}
			raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 512))
			var signal nativeFinishSignal
			if e != nil || json.Unmarshal(raw, &signal) != nil || signal.InputDigest != digest || signal.RequestID == uuid.Nil {
				w.WriteHeader(400)
				return
			}
			expected, _ := json.Marshal(signal)
			if !bytes.Equal(raw, expected) {
				w.WriteHeader(400)
				return
			}
			// This LOCAL stop affordance is not completion authority:
			// an agent can already kill its own process. Only the
			// control-insert-only durable proof can permit collection.
			g.finishMu.Lock()
			defer g.finishMu.Unlock()
			if g.suspendID != uuid.Nil || (g.finishID != uuid.Nil && g.finishID != signal.RequestID) {
				w.WriteHeader(409)
				return
			}
			if g.finishID == uuid.Nil {
				g.finishID = signal.RequestID
				g.finished <- signal.RequestID
			}
			w.WriteHeader(204)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == interactiveSuspendSignalPath {
			if restored {
				w.WriteHeader(404)
				return
			}
			if r.Header.Get("Content-Type") != "application/json" || r.ContentLength < 2 || r.ContentLength > 512 {
				w.WriteHeader(400)
				return
			}
			raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 512))
			var signal nativeSuspendSignal
			if e != nil || json.Unmarshal(raw, &signal) != nil || signal.InputDigest != digest || !signal.valid(time.Now()) {
				w.WriteHeader(400)
				return
			}
			canonical, _ := json.Marshal(signal)
			if !bytes.Equal(raw, canonical) {
				w.WriteHeader(400)
				return
			}
			g.finishMu.Lock()
			defer g.finishMu.Unlock()
			if g.finishID != uuid.Nil || (g.suspendID != uuid.Nil && g.suspendID != signal.CheckpointID) {
				w.WriteHeader(409)
				return
			}
			if g.suspendID == uuid.Nil {
				g.suspendID = signal.CheckpointID
				g.suspended <- signal
			}
			w.WriteHeader(204)
			return
		}
		if r.Method != http.MethodGet || r.URL.Path != interactiveReadyPath || r.ContentLength != 0 {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		raw, _ := json.Marshal(nativeReadyResponse{true, digest})
		_, _ = w.Write(raw)
	}), ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second, IdleTimeout: 3 * time.Second, MaxHeaderBytes: 4096}
	go func() { defer close(g.done); _ = g.server.Serve(listener); g.closed.Store(true); g.ready.Store(false) }()
	return g, nil
}

// WaitNativeReady uses a bounded authenticated fixed loopback probe. A
// not-yet-started process or 503 is retryable; wrong identity, digest,
// redirect or malformed positive response is never readiness evidence.
func WaitNativeReady(ctx context.Context, origin, digest, local string) error {
	u, e := url.Parse(origin)
	if e != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || !validReadyDigest(digest) || !validCapability(local) {
		return ErrInteractiveNotReady
	}
	port, e := strconv.Atoi(u.Port())
	if e != nil || port < 1 || port > 65535 || u.Host != net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) {
		return ErrInteractiveNotReady
	}
	tr := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: time.Second}).DialContext, ResponseHeaderTimeout: time.Second, MaxResponseHeaderBytes: 4096, DisableKeepAlives: true, DisableCompression: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for {
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, origin+interactiveReadyPath, nil)
		if e != nil {
			return ErrInteractiveNotReady
		}
		req.Header.Set("Authorization", "Bearer "+local)
		res, e := client.Do(req)
		if e == nil {
			raw, readErr := io.ReadAll(io.LimitReader(res.Body, 512))
			res.Body.Close()
			switch res.StatusCode {
			case 200:
				expected, _ := json.Marshal(nativeReadyResponse{true, digest})
				if readErr != nil || res.Header.Get("Content-Type") != "application/json" || !bytes.Equal(raw, expected) {
					return ErrInteractiveNotReady
				}
				return nil
			case 503:
			default:
				return ErrInteractiveNotReady
			}
		}
		select {
		case <-ctx.Done():
			return ErrInteractiveNotReady
		case <-time.After(150 * time.Millisecond):
		}
	}
}

// The local termination signal carries an opaque control-accepted request
// ID. It is idempotent and scoped to the exact input digest, but it does
// NOT independently authorize successful artifact collection.
type nativeFinishSignal struct {
	InputDigest string    `json:"inputDigest"`
	RequestID   uuid.UUID `json:"requestId"`
}

func SignalFinishedNative(ctx context.Context, origin, digest, local string, requestID uuid.UUID) error {
	if requestID == uuid.Nil {
		return ErrInteractiveNotReady
	}
	raw, _ := json.Marshal(nativeFinishSignal{digest, requestID})
	return signalNative(ctx, origin, digest, local, interactiveFinishSignalPath, raw)
}

// The local suspend signal is a mechanism, never durable stop authority.
// Both the bridge and launcher enforce the short exact control deadline.
type nativeSuspendSignal struct {
	InputDigest      string    `json:"inputDigest"`
	CheckpointID     uuid.UUID `json:"checkpointId"`
	AuthorizedMillis int64     `json:"authorizedMillis"`
	StopByMillis     int64     `json:"stopByMillis"`
}

func (s nativeSuspendSignal) valid(now time.Time) bool {
	return validReadyDigest(s.InputDigest) && s.CheckpointID != uuid.Nil && s.AuthorizedMillis > 0 && s.StopByMillis > s.AuthorizedMillis && s.StopByMillis-s.AuthorizedMillis <= 15000 && now.UnixMilli() >= s.AuthorizedMillis && now.UnixMilli() < s.StopByMillis
}
func SignalSuspendedNative(ctx context.Context, origin, digest, local string, checkpoint uuid.UUID, authorized, stopBy int64) error {
	signal := nativeSuspendSignal{digest, checkpoint, authorized, stopBy}
	if !signal.valid(time.Now()) {
		return ErrInteractiveNotReady
	}
	ctx, cancel := context.WithDeadline(ctx, time.UnixMilli(stopBy))
	defer cancel()
	raw, _ := json.Marshal(signal)
	return signalNative(ctx, origin, digest, local, interactiveSuspendSignalPath, raw)
}
func signalNative(ctx context.Context, origin, digest, local, path string, raw []byte) error {
	if path != interactiveFinishSignalPath && path != interactiveSuspendSignalPath {
		return ErrInteractiveNotReady
	}
	u, e := url.Parse(origin)
	if e != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || !validReadyDigest(digest) || !validCapability(local) {
		return ErrInteractiveNotReady
	}
	port, e := strconv.Atoi(u.Port())
	if e != nil || port < 1 || port > 65535 || u.Host != net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) {
		return ErrInteractiveNotReady
	}
	tr := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: time.Second}).DialContext, ResponseHeaderTimeout: 2 * time.Second, MaxResponseHeaderBytes: 4096, DisableKeepAlives: true, DisableCompression: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, origin+path, bytes.NewReader(raw))
	if e != nil {
		return ErrInteractiveNotReady
	}
	req.Header.Set("Authorization", "Bearer "+local)
	req.Header.Set("Content-Type", "application/json")
	res, e := client.Do(req)
	if e != nil {
		return ErrInteractiveNotReady
	}
	defer res.Body.Close()
	if res.StatusCode != 204 {
		return ErrInteractiveNotReady
	}
	return nil
}
