package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	odata "github.com/nlstn/go-odata"
	"gorm.io/gorm"
)

var sessionPath = regexp.MustCompile(`^/odata/Sessions\([0-9a-fA-F-]{36}\)$`)

func New(db *gorm.DB, mode string) (http.Handler, error) {
	return newAPI(db, mode, false, mode, "")
}

// NewShared must be mounted behind authenticated team scope middleware.
func NewShared(db *gorm.DB) (http.Handler, error) {
	return NewSharedWithAdapter(db, model.DemoAdapter, "")
}

// NewSharedWithAdapter binds every native submission to one trusted server-selected
// synthetic adapter. Client payloads cannot select or change it. The external
// worker mode is not exposed by the server command yet.
func NewSharedWithAdapter(db *gorm.DB, adapter, binding string) (http.Handler, error) {
	if !model.ValidSharedAssignment(adapter, binding) {
		return nil, errors.New("invalid shared adapter")
	}
	return newAPI(db, "shared", true, adapter, binding)
}

func newAPI(db *gorm.DB, mode string, shared bool, adapter, binding string) (http.Handler, error) {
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

	if err := service.SetPolicy(ownershipPolicy{}); err != nil {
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
		// Shared requests must possess a server-verified scope.
		scope := model.Scope{}
		if shared {
			var ok bool
			scope, ok = model.RequestScope(r.Context())
			if !ok || scope.Local() || !scope.Valid() {
				problem(w, 403, "Forbidden", "Team access required.")
				return
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		if strings.Contains(strings.ToLower(r.Header.Get("Prefer")), "respond-async") {
			problem(w, 405, "MethodNotAllowed", "Asynchronous requests are not supported.")
			return
		}
		path := r.URL.Path
		create := r.Method == http.MethodPost && path == "/odata/Sessions"
		patch := r.Method == http.MethodPatch && sessionPath.MatchString(path)
		cancel := r.Method == http.MethodPost && (strings.HasSuffix(path, "/Cancel") && sessionPath.MatchString(strings.TrimSuffix(path, "/Cancel")) || strings.HasSuffix(path, "/Delegrove.Cancel") && sessionPath.MatchString(strings.TrimSuffix(path, "/Delegrove.Cancel")))
		if strings.Contains(path, "$batch") || !(r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions || create || patch || cancel) {
			problem(w, 405, "MethodNotAllowed", "This operation is not supported.")
			return
		}
		if (r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions) && !allowRead(w, r, db, scope) {
			return
		}
		if patch || cancel {
			key := strings.SplitN(path, "(", 2)[1][:36]
			if !checkKey(w, r, db, scope, "Sessions", key) {
				return
			}
		}
		if create || patch {
			// Limit allowed payload fields to prevent deep insert/update and
			// @odata.bind from bypassing the entity's write invariants.
			if !validateMutation(w, r, db, scope, create, shared) {
				return
			}
		}
		if cancel {
			r.Body = http.MaxBytesReader(w, r.Body, 32*1024)
		}
		ctx := model.WithExecutionAdapter(model.WithRunnerMode(scopeContext(r.Context(), scope), mode), adapter, binding)
		if patch {
			ctx = model.WithTitlePatch(ctx)
		}
		if create && shared {
			var rejection *capacity.Rejection
			var environmentRejected bool
			ctx = model.WithEnvironmentRejection(ctx, func() { environmentRejected = true })
			ctx = model.WithAdmission(ctx, func(tx *gorm.DB, s *model.Session, scope model.Scope) error {
				err := capacity.Admit(tx, s, scope)
				if err != nil {
					errors.As(err, &rejection)
				}
				return err
			})
			// go-odata v1.2 maps GORM create-hook failures to 500. Translate only
			// the typed trusted rejection, after the native transaction rolls back.
			response := newBufferedResponse()
			service.ServeHTTP(response, r.WithContext(ctx))
			if environmentRejected {
				if v := response.header.Get("OData-Version"); v != "" {
					w.Header().Set("OData-Version", v)
				}
				problem(w, 409, "EnvironmentUnavailable", "The selected profile or its current team approvals do not permit this environment.")
				return
			}
			if rejection != nil {
				if rejection.RetryAfter > 0 {
					w.Header().Set("Retry-After", strconv.Itoa(rejection.RetryAfter))
				}
				if v := response.header.Get("OData-Version"); v != "" {
					w.Header().Set("OData-Version", v)
				}
				problem(w, rejection.Status, rejection.Code, rejection.Message)
				return
			}
			response.flush(w)
			return
		}
		service.ServeHTTP(w, r.WithContext(ctx))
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
	scope, verified := model.RequestScope(r.Context())
	if !verified || !scope.Owns(s) || scope.CheckMembership(tx.Session(&gorm.Session{NewDB: true}), true) != nil {
		return &odata.ODataError{StatusCode: 403, Code: "Forbidden", Message: "Access denied"}
	}
	// A shared cancellation may race the separate worker's claim. Read the
	// current row after taking the access-policy lock, then make repeated accepted
	// cancellation requests idempotent without duplicating events.
	if !scope.Local() {
		var current model.Session
		if err := scope.Rows(tx.Session(&gorm.Session{NewDB: true}).Model(&model.Session{})).Where("id = ?", s.ID).Take(&current).Error; err != nil {
			return err
		}
		s = &current
		if s.Status == model.CancelRequested || s.Status == model.Cancelled {
			w.WriteHeader(http.StatusNoContent)
			return nil
		}
	}
	if s.Status == model.Suspended {
		if err := cancelRetainedSession(tx, *s, scope, conflict); err != nil {
			return err
		}
		w.WriteHeader(http.StatusNoContent)
		return nil
	}
	if s.Status != model.Running && s.Status != model.Queued {
		return conflict()
	}
	next := model.CancelRequested
	if s.Status == model.Queued {
		next = model.Cancelled
	}
	result := tx.Model(&model.Session{}).Where("id = ? AND status = ?", s.ID, s.Status).Updates(map[string]any{"status": next, "queue_reason": ""})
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
		now, err := capacity.Now(tx)
		if err != nil {
			return err
		}
		if err := tx.Model(&e).Updates(map[string]any{"status": next, "finished_at": now}).Error; err != nil {
			return err
		}
		if err = model.RecordExecutionUsage(tx, *s, e, model.UsageEnd{At: now, Outcome: model.Cancelled, Reason: model.UsageCancelledBeforeClaim}); err != nil {
			return err
		}
	}
	if err := model.Event(tx, s.ID, e.ID, "status", "Cancellation requested"); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func validateMutation(w http.ResponseWriter, r *http.Request, db *gorm.DB, scope model.Scope, create, shared bool) bool {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 32*1024))
	if err != nil {
		problem(w, 413, "PayloadTooLarge", "Request body exceeds limit.")
		return false
	}
	fields, err := env.DecodeStrict[map[string]json.RawMessage](bytes.NewReader(body))
	if err != nil || fields == nil {
		problem(w, 400, "InvalidInput", "Expected a JSON object.")
		return false
	}
	for k := range fields {
		if k != "Title" && !(create && (k == "Repository" || k == "Prompt" || k == "ProfileID" || (shared && (k == "TeamID" || k == "RunnerSize" || k == "RepositoryCommit")))) {
			problem(w, 400, "ReadOnlyProperty", "Property "+k+" cannot be set by this operation.")
			return false
		}
	}
	if create && shared {
		if raw, ok := fields["RepositoryCommit"]; ok {
			var commit string
			if json.Unmarshal(raw, &commit) != nil || !env.ValidateCommit(commit) {
				problem(w, 400, "InvalidRepositoryCommit", "Specify an exact Git commit ID.")
				return false
			}
		}
		if raw, ok := fields["RunnerSize"]; ok {
			var name string
			if string(raw) == "null" || json.Unmarshal(raw, &name) != nil || len(name) > 32 || name == "" {
				problem(w, 400, "InvalidRunnerSize", "Provide a runner size name.")
				return false
			}
		}
		var id uuid.UUID
		if json.Unmarshal(fields["TeamID"], &id) != nil || id != scope.Team {
			problem(w, 400, "InvalidInput", "Select your current team.")
			return false
		}
	}
	if create {
		var id uuid.UUID
		if json.Unmarshal(fields["ProfileID"], &id) != nil || id == uuid.Nil {
			problem(w, 400, "InvalidInput", "Select an available profile.")
			return false
		}
		var count int64
		if err := scope.Profiles(db.WithContext(r.Context()).Model(&model.Profile{})).Where("id = ?", id).Count(&count).Error; err != nil {
			problem(w, 500, "Unavailable", "Unable to verify profile access.")
			return false
		}
		if count != 1 {
			problem(w, 400, "InvalidInput", "Select an available profile.")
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

// Buffer only the bounded single-session POST response, not GET/streaming or
// unrelated actions. Native go-odata response headers/body stay intact on success.
type bufferedResponse struct {
	header http.Header
	body   bytes.Buffer
	status int
}

func newBufferedResponse() *bufferedResponse    { return &bufferedResponse{header: make(http.Header)} }
func (b *bufferedResponse) Header() http.Header { return b.header }
func (b *bufferedResponse) WriteHeader(status int) {
	if b.status == 0 {
		b.status = status
	}
}
func (b *bufferedResponse) Write(p []byte) (int, error) {
	if b.status == 0 {
		b.status = 200
	}
	return b.body.Write(p)
}
func (b *bufferedResponse) flush(w http.ResponseWriter) {
	for key, values := range b.header {
		w.Header()[key] = append([]string(nil), values...)
	}
	if b.status == 0 {
		b.status = 200
	}
	w.WriteHeader(b.status)
	_, _ = w.Write(b.body.Bytes())
}
