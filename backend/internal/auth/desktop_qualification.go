package auth

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/url"

	mw "github.com/nlstn/delegrove/backend/internal/managementwire"
)

// DesktopQualificationHandlers assembles the dormant native adapter for an
// explicitly disposable direct-TLS installation. The server must separately
// validate that restricted startup mode; this does not change public task
// admission. The browser SSE path and native socket use the SAME gate and
// existing signed private owner client, not a second connection budget.
func (s *Service) DesktopQualificationHandlers(ctx context.Context, binding string, client *mw.Client, restorable bool) (owner, desktop http.Handler, drain func(context.Context) error, err error) {
	if s == nil || ctx == nil || client == nil {
		return nil, nil, nil, errDesktopPairing
	}
	store, e := newDesktopPairingStore(s.db)
	if e != nil {
		return nil, nil, nil, e
	}
	leases, e := newOwnerStreamStore(s.db)
	if e != nil {
		return nil, nil, nil, e
	}
	gate := newOwnerStreamGate(ownerStreamPoll, ownerStreamLifetime)
	gate.store = leases
	owner, e = s.interactiveOwnerHandlerWithResume(binding, client, gate, restorable)
	if e != nil {
		return nil, nil, nil, e
	}
	browser, e := s.desktopPairingBrowserHandler(binding, store)
	if e != nil {
		return nil, nil, nil, e
	}
	gateway, e := newDesktopSocketGateway(ctx, s.origin, binding, store, client, gate)
	if e != nil {
		return nil, nil, nil, e
	}
	origin, e := url.Parse(s.origin)
	if e != nil {
		gateway.stop()
		return nil, nil, nil, errDesktopPairing
	}
	mux := http.NewServeMux()
	mux.Handle("POST /desktop/pairing/preview", browser)
	mux.Handle("POST /desktop/pairing/approve", browser)
	mux.Handle("GET /desktop/conversation", gateway)
	desktop = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		// Browser pairing must have the same direct transport boundary as
		// the socket. Do not infer this from any forwarded header.
		if gateway.lifecycle.Err() != nil || r.TLS == nil || r.TLS.Version < tls.VersionTLS12 || r.Host != origin.Host || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
			http.Error(w, "desktop connection unavailable", http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/desktop/pairing/preview", "/desktop/pairing/approve", "/desktop/conversation":
			mux.ServeHTTP(w, r)
		default:
			http.NotFound(w, r)
		}
	})
	return owner, desktop, gateway.close, nil
}
