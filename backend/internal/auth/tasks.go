package auth

import (
	"net/http"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
)

// Tasks verifies the cookie on every request. X-Delegrove-Team selects an
// effective membership, never an identity or a grant. Cookie-authenticated
// mutations require the exact configured Origin just like access mutations.
func (s *Service) Tasks(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		user, err := s.currentUser(r)
		if err != nil {
			http.Error(w, "Sign in required.", 401)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions && r.Header.Get("Origin") != s.origin {
			http.Error(w, "This action must come from the Delegrove page.", 403)
			return
		}
		team, err := uuid.Parse(r.Header.Get("X-Delegrove-Team"))
		if err != nil || team == uuid.Nil {
			http.Error(w, "Select a team.", 403)
			return
		}
		scope := model.Scope{Owner: user.ID, Team: team}
		if scope.CheckMembership(s.db.WithContext(r.Context()), false) != nil {
			http.Error(w, "Team access denied.", 403)
			return
		}
		next.ServeHTTP(w, r.WithContext(model.WithScope(r.Context(), scope)))
	})
}
