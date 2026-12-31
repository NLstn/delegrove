package auth

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/access"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

func (s *Service) AccessHandler() http.Handler {
	mux := http.NewServeMux()
	s.registerQuotas(mux)
	mux.HandleFunc("GET /access/usage", s.accessRead(s.usage))
	mux.HandleFunc("GET /access/operations", s.accessRead(s.operations))
	mux.HandleFunc("GET /access/model-usage", s.accessRead(s.modelUsage))
	mux.HandleFunc("GET /access/teams", s.accessRead(s.listTeams))
	mux.HandleFunc("GET /access/users", s.accessRead(s.listUsers))
	mux.HandleFunc("GET /access/teams/{team}/members", s.accessRead(s.listMembers))
	mux.HandleFunc("PUT /access/users/{user}/suspension", s.accessMutation(s.setSuspended))
	mux.HandleFunc("POST /access/teams", s.accessMutation(s.createTeam))
	mux.HandleFunc("PUT /access/teams/{team}/members/{user}", s.accessMutation(s.setMembership))
	mux.HandleFunc("PUT /access/users/{user}/platform-admin", s.accessMutation(s.setPlatformAdmin))
	return mux
}

func (s *Service) accessMutation(next func(http.ResponseWriter, *http.Request, uuid.UUID)) http.HandlerFunc {
	return s.sameOrigin(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		user, err := s.currentUser(r)
		switch {
		case errors.Is(err, gorm.ErrRecordNotFound):
			accessError(w, http.StatusUnauthorized, "Sign in to manage access.")
		case err != nil:
			accessError(w, http.StatusServiceUnavailable, "Unable to check access.")
		default:
			next(w, r, user.ID)
		}
	})
}

func (s *Service) createTeam(w http.ResponseWriter, r *http.Request, actor uuid.UUID) {
	var input struct {
		Slug string `json:"slug"`
		Name string `json:"name"`
	}
	if !decodeAccess(w, r, &input) {
		return
	}
	team, err := s.access.CreateTeam(r.Context(), actor, input.Slug, input.Name)
	if err != nil {
		writeAccessError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(team)
}

func (s *Service) setMembership(w http.ResponseWriter, r *http.Request, actor uuid.UUID) {
	team, teamErr := uuid.Parse(r.PathValue("team"))
	user, userErr := uuid.Parse(r.PathValue("user"))
	if teamErr != nil || userErr != nil {
		writeAccessError(w, access.ErrInvalid)
		return
	}
	var input struct {
		Role *model.TeamRole `json:"role"`
	}
	if !decodeAccess(w, r, &input) {
		return
	}
	if input.Role == nil {
		writeAccessError(w, access.ErrInvalid)
		return
	}
	if err := s.access.SetManualRole(r.Context(), actor, team, user, *input.Role); err != nil {
		writeAccessError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) setPlatformAdmin(w http.ResponseWriter, r *http.Request, actor uuid.UUID) {
	user, err := uuid.Parse(r.PathValue("user"))
	if err != nil {
		writeAccessError(w, access.ErrInvalid)
		return
	}
	var input struct {
		Enabled *bool `json:"enabled"`
	}
	if !decodeAccess(w, r, &input) {
		return
	}
	if input.Enabled == nil {
		writeAccessError(w, access.ErrInvalid)
		return
	}
	if err := s.access.SetPlatformAdmin(r.Context(), actor, user, *input.Enabled); err != nil {
		writeAccessError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func decodeAccess(w http.ResponseWriter, r *http.Request, input any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	d.DisallowUnknownFields()
	if err := d.Decode(input); err != nil || d.Decode(new(json.RawMessage)) != io.EOF {
		accessError(w, http.StatusBadRequest, "Expected one JSON object with the supported fields.")
		return false
	}
	return true
}

func writeAccessError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, access.ErrDenied):
		accessError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, access.ErrNotFound):
		accessError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, access.ErrInvalid):
		accessError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, access.ErrConflict), errors.Is(err, access.ErrLastAdmin):
		accessError(w, http.StatusConflict, err.Error())
	default:
		accessError(w, http.StatusServiceUnavailable, "Unable to update access. Try again.")
	}
}

func accessError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"message": message}})
}

func (s *Service) accessRead(next func(http.ResponseWriter, *http.Request, uuid.UUID)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		u, err := s.currentUser(r)
		switch {
		case errors.Is(err, gorm.ErrRecordNotFound):
			accessError(w, 401, "Sign in to manage access.")
		case err != nil:
			accessError(w, 503, "Unable to check access.")
		default:
			next(w, r, u.ID)
		}
	}
}
func directoryParams(w http.ResponseWriter, r *http.Request) (string, int, bool) {
	offset := 0
	var err error
	if raw := r.URL.Query().Get("offset"); raw != "" {
		offset, err = strconv.Atoi(raw)
	}
	if err != nil {
		writeAccessError(w, access.ErrInvalid)
		return "", 0, false
	}
	return r.URL.Query().Get("q"), offset, true
}
func directoryResponse(w http.ResponseWriter, result any, err error) {
	if err != nil {
		writeAccessError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}
func (s *Service) listTeams(w http.ResponseWriter, r *http.Request, actor uuid.UUID) {
	q, o, ok := directoryParams(w, r)
	if !ok {
		return
	}
	p, err := s.access.AdminTeams(r.Context(), actor, q, o)
	directoryResponse(w, p, err)
}
func (s *Service) listUsers(w http.ResponseWriter, r *http.Request, actor uuid.UUID) {
	q, o, ok := directoryParams(w, r)
	if !ok {
		return
	}
	p, err := s.access.AdminUsers(r.Context(), actor, q, o)
	directoryResponse(w, p, err)
}
func (s *Service) listMembers(w http.ResponseWriter, r *http.Request, actor uuid.UUID) {
	team, err := uuid.Parse(r.PathValue("team"))
	if err != nil {
		writeAccessError(w, access.ErrInvalid)
		return
	}
	q, o, ok := directoryParams(w, r)
	if !ok {
		return
	}
	p, err := s.access.TeamMembers(r.Context(), actor, team, q, o)
	directoryResponse(w, p, err)
}
func (s *Service) setSuspended(w http.ResponseWriter, r *http.Request, actor uuid.UUID) {
	target, err := uuid.Parse(r.PathValue("user"))
	if err != nil {
		writeAccessError(w, access.ErrInvalid)
		return
	}
	var input struct {
		Suspended *bool `json:"suspended"`
	}
	if !decodeAccess(w, r, &input) {
		return
	}
	if input.Suspended == nil {
		writeAccessError(w, access.ErrInvalid)
		return
	}
	if err = s.access.SetAccountSuspended(r.Context(), actor, target, *input.Suspended); err != nil {
		writeAccessError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) usage(w http.ResponseWriter, r *http.Request, actor uuid.UUID) {
	team, ok := quotaID(w, r.URL.Query().Get("team"))
	if !ok {
		return
	}
	v, err := s.access.Usage(r.Context(), actor, team)
	directoryResponse(w, v, err)
}

func (s *Service) modelUsage(w http.ResponseWriter, r *http.Request, actor uuid.UUID) {
	team, ok := quotaID(w, r.URL.Query().Get("team"))
	if !ok {
		return
	}
	var session uuid.UUID
	if raw := r.URL.Query().Get("session"); raw != "" {
		var e error
		session, e = uuid.Parse(raw)
		if e != nil || session == uuid.Nil {
			writeAccessError(w, access.ErrInvalid)
			return
		}
	}
	v, e := s.access.ModelUsage(r.Context(), actor, team, session)
	directoryResponse(w, v, e)
}

func (s *Service) operations(w http.ResponseWriter, r *http.Request, actor uuid.UUID) {
	// No filters, lookup IDs, ranges or dimensions: only the fixed aggregate.
	if r.URL.RawQuery != "" {
		writeAccessError(w, access.ErrInvalid)
		return
	}
	snapshot, err := s.access.Operations(r.Context(), actor)
	if errors.Is(err, access.ErrOperationsUnavailable) {
		accessError(w, http.StatusServiceUnavailable, "Operations reporting is unavailable in this deployment.")
		return
	}
	if err == nil {
		// The authorization was checked before and after the aggregate;
		// also ensure the original browser login was not retired meanwhile.
		user, loginErr := s.currentUser(r)
		if loginErr != nil || user.ID != actor {
			accessError(w, http.StatusUnauthorized, "Sign in to manage access.")
			return
		}
	}
	directoryResponse(w, snapshot, err)
}
