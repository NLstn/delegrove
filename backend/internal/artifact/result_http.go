package artifact

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
)

// Handler is mounted only behind the authenticated team-scoped browser
// middleware. Every metadata and patch download independently rechecks
// authorization, including live GitHub access. A user cannot submit an
// owner, repository endpoint, token, artifact key or encryption parameters.
func (s *ResultStore) Handler() http.Handler {
	mux := http.NewServeMux()
	serve := func(patch bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "private, no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			if r.Method != http.MethodGet {
				w.Header().Set("Allow", "GET")
				http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
				return
			}
			scope, ok := model.RequestScope(r.Context())
			if !ok || scope.Local() || !scope.Valid() {
				http.Error(w, "Artifact not available.", http.StatusNotFound)
				return
			}
			id, e := uuid.Parse(r.PathValue("execution"))
			if e != nil || id == uuid.Nil || s == nil {
				http.Error(w, "Artifact not available.", http.StatusNotFound)
				return
			}
			out, e := s.Get(r.Context(), scope, id)
			if e != nil {
				if errors.Is(e, ErrArtifactDenied) {
					http.Error(w, "Artifact not available.", http.StatusNotFound)
				} else {
					http.Error(w, "Artifact service unavailable.", http.StatusServiceUnavailable)
				}
				return
			}
			if patch {
				// Binary-safe exact Git patch, never HTML or runner-supplied filename.
				// Authentication and repository rechecks have already finished.
				// Bound the slow download independently of the general API deadline.
				_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(time.Minute))
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Header().Set("Content-Disposition", "attachment; filename=\"delegrove-"+id.String()+".patch\"")
				w.Header().Set("Content-Length", strconv.Itoa(len(out.Patch)))
				_, _ = w.Write(out.Patch)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(out)
		}
	}
	mux.HandleFunc("GET /artifacts/{execution}", serve(false))
	mux.HandleFunc("GET /artifacts/{execution}/patch", serve(true))
	return mux
}
