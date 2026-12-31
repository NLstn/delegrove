package auth

import (
	"encoding/json"
	"net/http"

	"github.com/nlstn/delegrove/backend/internal/model"
)

// desktopPairingBrowserHandler is intentionally not registered by the API.
// It will be mounted only alongside a qualified private native socket
// gateway; tests exercise the real browser auth/CSRF path in isolation.
// The opaque challenge is posted in a bounded body, never a URL parameter.
func (s *Service) desktopPairingBrowserHandler(binding string, store *desktopPairingStore) (http.Handler, error) {
	if s == nil || store == nil || !model.ValidExecutionBinding(binding) {
		return nil, errDesktopPairing
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || (r.URL.Path != "/desktop/pairing/preview" && r.URL.Path != "/desktop/pairing/approve") {
			http.NotFound(w, r)
			return
		}
		s.desktopPairingBrowserRequest(w, r, binding, store, r.URL.Path == "/desktop/pairing/approve")
	})
	return s.Tasks(handler), nil
}

func (s *Service) desktopPairingBrowserRequest(w http.ResponseWriter, r *http.Request, binding string, store *desktopPairingStore, approve bool) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "application/json")
	fail := func(status int) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(struct {
			Code string `json:"code"`
		}{"pairing-unavailable"})
	}
	// Tasks already verifies browser session, team and origin. Require the
	// same exact origin and one canonical team header here, even for
	// preview. Do not tolerate duplicate headers or alternate URL paths.
	origin, team := r.Header.Values("Origin"), r.Header.Values("X-Delegrove-Team")
	scope, ok := model.RequestScope(r.Context())
	if !ok || scope.Local() || !scope.Valid() || len(origin) != 1 || origin[0] != s.origin ||
		len(team) != 1 || team[0] != scope.Team.String() || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
		fail(http.StatusForbidden)
		return
	}
	if r.Body == nil {
		fail(http.StatusBadRequest)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	allowed := []string{"challengeId"}
	if approve {
		allowed = append(allowed, "comparisonCode", "reviewDigest")
	}
	fields, e := browserObject(w, r, allowed...)
	if e != nil {
		fail(http.StatusBadRequest)
		return
	}
	challenge, e := stringField(fields, "challengeId")
	id, idErr := parseCanonicalID(challenge)
	if e != nil || idErr != nil {
		fail(http.StatusBadRequest)
		return
	}
	// Never form a ManagementLogin from a body/header or a socket claim.
	login, e := s.CurrentManagementLogin(r)
	if e != nil {
		fail(http.StatusForbidden)
		return
	}
	if !approve {
		preview, e := store.preview(r.Context(), id, scope, login, binding)
		if e != nil {
			fail(http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(preview)
		return
	}
	code, e1 := stringField(fields, "comparisonCode")
	review, e2 := stringField(fields, "reviewDigest")
	if e1 != nil || e2 != nil {
		fail(http.StatusBadRequest)
		return
	}
	if e := store.approve(r.Context(), id, code, review, scope, login, binding); e != nil {
		fail(http.StatusForbidden)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
