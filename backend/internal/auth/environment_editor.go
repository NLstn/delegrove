package auth

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
)

func (s *Service) EnvironmentHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /environments/catalog", func(w http.ResponseWriter, r *http.Request) {
		scope, _ := model.RequestScope(r.Context())
		v, e := model.EditorCatalog(s.db.WithContext(r.Context()), scope)
		editorResponse(w, v, e, http.StatusOK)
	})
	mux.HandleFunc("POST /environments/preview", func(w http.ResponseWriter, r *http.Request) {
		scope, _ := model.RequestScope(r.Context())
		input, ok := editorDecode[model.ProfilePreviewInput](w, r)
		if !ok {
			return
		}
		v, e := model.PreviewPersonalProfile(s.db.WithContext(r.Context()), scope, input)
		editorResponse(w, v, e, http.StatusOK)
	})
	mux.HandleFunc("POST /environments/profiles", func(w http.ResponseWriter, r *http.Request) {
		scope, _ := model.RequestScope(r.Context())
		input, ok := editorDecode[model.ProfileDraft](w, r)
		if !ok {
			return
		}
		v, e := model.PublishPersonalProfile(s.db.WithContext(r.Context()), scope, uuid.Nil, input, 0)
		editorResponse(w, v, e, http.StatusCreated)
	})
	mux.HandleFunc("POST /environments/profiles/{profile}/revisions", func(w http.ResponseWriter, r *http.Request) {
		id, ok := editorID(w, r)
		if !ok {
			return
		}
		scope, _ := model.RequestScope(r.Context())
		input, ok := editorDecode[model.ProfileDraft](w, r)
		if !ok {
			return
		}
		v, e := model.PublishPersonalProfile(s.db.WithContext(r.Context()), scope, id, input, 0)
		editorResponse(w, v, e, http.StatusCreated)
	})
	mux.HandleFunc("GET /environments/profiles/{profile}/revisions", func(w http.ResponseWriter, r *http.Request) {
		id, ok := editorID(w, r)
		if !ok {
			return
		}
		scope, _ := model.RequestScope(r.Context())
		var before int64
		raw := r.URL.Query().Get("before")
		if raw != "" {
			var e error
			before, e = strconv.ParseInt(raw, 10, 64)
			if e != nil || before <= 0 {
				editorResponse(w, nil, model.ErrProfileInvalid, 0)
				return
			}
		}
		v, e := model.EditorHistory(s.db.WithContext(r.Context()), scope, id, before)
		editorResponse(w, v, e, http.StatusOK)
	})
	mux.HandleFunc("POST /environments/profiles/{profile}/rollback", func(w http.ResponseWriter, r *http.Request) {
		id, ok := editorID(w, r)
		if !ok {
			return
		}
		scope, _ := model.RequestScope(r.Context())
		input, ok := editorDecode[struct {
			ExpectedVersion int `json:"expectedVersion"`
			TargetVersion   int `json:"targetVersion"`
		}](w, r)
		if !ok {
			return
		}
		if input.TargetVersion <= 0 {
			editorResponse(w, nil, model.ErrProfileInvalid, 0)
			return
		}
		v, e := model.PublishPersonalProfile(s.db.WithContext(r.Context()), scope, id, model.ProfileDraft{ExpectedVersion: input.ExpectedVersion}, input.TargetVersion)
		editorResponse(w, v, e, http.StatusCreated)
	})
	return s.Tasks(mux)
}
func editorID(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	id, e := uuid.Parse(r.PathValue("profile"))
	if e != nil || id == uuid.Nil {
		editorResponse(w, nil, model.ErrProfileNotFound, 0)
		return uuid.Nil, false
	}
	return id, true
}
func editorDecode[T any](w http.ResponseWriter, r *http.Request) (T, bool) {
	v, e := env.DecodeStrict[T](http.MaxBytesReader(w, r.Body, 128*1024))
	if e != nil {
		editorResponse(w, nil, model.ErrProfileInvalid, 0)
		return v, false
	}
	return v, true
}
func editorResponse(w http.ResponseWriter, v any, e error, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if e != nil {
		message := "Unable to resolve environment."
		switch {
		case errors.Is(e, model.ErrProfileNotFound):
			status = 404
			message = "Personal profile not found."
		case errors.Is(e, model.ErrProfileConflict):
			status = 409
			message = "Profile revision changed; reload before publishing."
		case errors.Is(e, model.ErrProfileInvalid):
			status = 400
			message = "Invalid personal profile or revision."
		case errors.Is(e, model.ErrTeamAccessDenied):
			status = 403
			message = "Team access denied."
		case errors.Is(e, model.ErrEnvironmentUnavailable):
			status = 409
			message = "Environment policy does not permit this operation."
		default:
			status = 503
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"message": message}})
		return
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
