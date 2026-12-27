package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/nlstn/delegrove/backend/internal/model"
	odata "github.com/nlstn/go-odata"
	"gorm.io/gorm"
)

var sessionPath = regexp.MustCompile(`^/odata/Sessions\([0-9a-fA-F-]{36}\)$`)

func New(db *gorm.DB, mode string) (http.Handler, error) {
	service, err := odata.NewServiceWithConfig(db, odata.ServiceConfig{MaxPageSize: 100, RequestTimeout: 15 * time.Second, MaxExpandDepth: 2})
	if err != nil {
		return nil, err
	}
	if err = service.SetBasePath("/odata"); err != nil {
		return nil, err
	}
	if err = service.SetNamespace("Delegrove"); err != nil {
		return nil, err
	}
	for _, entity := range []any{&model.Profile{}, &model.Session{}, &model.Execution{}, &model.SessionEvent{}} {
		if err := service.RegisterEntity(entity); err != nil {
			return nil, err
		}
	}
	for _, set := range []string{"Profiles", "Executions", "SessionEvents"} {
		if err := service.DisableHTTPMethods(set, "POST", "PATCH", "PUT", "DELETE"); err != nil {
			return nil, err
		}
	}
	if err := service.DisableHTTPMethods("Sessions", "PUT", "DELETE"); err != nil {
		return nil, err
	}
	if err := service.RegisterAction(odata.ActionDefinition{
		Name: "Cancel", IsBound: true, EntitySet: "Sessions",
		TransactionalHandler: cancelSession,
	}); err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok", "runnerMode": mode})
	})
	mux.Handle("/odata/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Restrict mutations to the entity collection, single entity PATCH and the
		// bound action. No batch, deep writes, reference writes or other mutations.
		// This guard is not tenant authorization; the scaffold remains local-only.
		path := r.URL.Path
		create := r.Method == http.MethodPost && path == "/odata/Sessions"
		patch := r.Method == http.MethodPatch && sessionPath.MatchString(path)
		cancel := r.Method == http.MethodPost && (strings.HasSuffix(path, "/Cancel") && sessionPath.MatchString(strings.TrimSuffix(path, "/Cancel")) || strings.HasSuffix(path, "/Delegrove.Cancel") && sessionPath.MatchString(strings.TrimSuffix(path, "/Delegrove.Cancel")))
		if strings.Contains(path, "$batch") || !(r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions || create || patch || cancel) {
			problem(w, 405, "MethodNotAllowed", "This operation is not supported.")
			return
		}
		if create || patch {
			// Limit allowed payload fields to prevent deep insert/update and
			// @odata.bind from bypassing the entity's write invariants.
			if !validateMutation(w, r, create) {
				return
			}
		}
		if cancel {
			r.Body = http.MaxBytesReader(w, r.Body, 32*1024)
		}
		service.ServeHTTP(w, r.WithContext(model.WithRunnerMode(r.Context(), mode)))
	}))
	return mux, nil
}

func cancelSession(w http.ResponseWriter, r *http.Request, binding any, _ map[string]any, tx *gorm.DB) error {
	s, ok := binding.(*model.Session)
	if !ok || s == nil {
		return &odata.ODataError{StatusCode: 400, Code: odata.ErrorCodeBadRequest, Message: "A session entity is required."}
	}
	conflict := func() error {
		return &odata.ODataError{StatusCode: 409, Code: odata.ErrorCodeConflict, Message: "Session cannot be cancelled in its current state."}
	}
	if s.Status != model.Running && s.Status != model.Queued {
		return conflict()
	}
	next := model.CancelRequested
	if s.Status == model.Queued {
		next = model.Cancelled
	}
	result := tx.Model(&model.Session{}).Where("id = ? AND status = ?", s.ID, s.Status).Update("status", next)
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return conflict()
	}
	var e model.Execution
	if err := tx.Where("session_id = ?", s.ID).Order("created_at desc").First(&e).Error; err != nil {
		return err
	}
	if next == model.Cancelled {
		if err := tx.Model(&e).Updates(map[string]any{"status": next, "finished_at": time.Now()}).Error; err != nil {
			return err
		}
	}
	if err := model.Event(tx, s.ID, e.ID, "status", "Cancellation requested"); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func validateMutation(w http.ResponseWriter, r *http.Request, create bool) bool {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 32*1024))
	if err != nil {
		problem(w, 413, "PayloadTooLarge", "Request body exceeds limit.")
		return false
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil || fields == nil {
		problem(w, 400, "InvalidInput", "Expected a JSON object.")
		return false
	}
	for k := range fields {
		if k != "Title" && !(create && (k == "Repository" || k == "Prompt" || k == "ProfileID")) {
			problem(w, 400, "ReadOnlyProperty", "Property "+k+" cannot be set by this operation.")
			return false
		}
	}
	if !create {
		var title string
		if len(fields) != 1 || json.Unmarshal(fields["Title"], &title) != nil || strings.TrimSpace(title) == "" || len(title) > 200 {
			problem(w, 400, "InvalidInput", "Provide a non-empty title of at most 200 bytes.")
			return false
		}
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	return true
}

func problem(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": code, "message": message}})
}
