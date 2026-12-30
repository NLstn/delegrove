package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	mw "github.com/nlstn/delegrove/backend/internal/managementwire"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

// InteractiveOwnerHandler is an explicit OIDC-authenticated adapter to the
// dedicated private management control client. It is not mounted by default,
// exposes no raw workload/native or broker operations, accepts no caller
// identity/fence/installation, and never reads the private journal tables.
func (s *Service) InteractiveOwnerHandler(binding string, client *mw.Client) (http.Handler, error) {
	return s.interactiveOwnerHandler(binding, client, newOwnerStreamGate(ownerStreamPoll, ownerStreamLifetime))
}

// RestorableInteractiveOwnerHandler is an explicit disposable installation
// adapter. The ordinary server never mounts these additional operations.
func (s *Service) RestorableInteractiveOwnerHandler(binding string, client *mw.Client) (http.Handler, error) {
	return s.interactiveOwnerHandlerWithResume(binding, client, newOwnerStreamGate(ownerStreamPoll, ownerStreamLifetime), true)
}
func (s *Service) interactiveOwnerHandler(binding string, client *mw.Client, stream *ownerStreamGate) (http.Handler, error) {
	return s.interactiveOwnerHandlerWithResume(binding, client, stream, false)
}
func (s *Service) interactiveOwnerHandlerWithResume(binding string, client *mw.Client, stream *ownerStreamGate, restorable bool) (http.Handler, error) {
	if s == nil || client == nil || stream == nil || !model.ValidExecutionBinding(binding) {
		return nil, mw.ErrInvalid
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /interactive/sessions/{session}/executions/{execution}/stream", func(w http.ResponseWriter, r *http.Request) { s.managementStream(w, r, binding, client, stream) })
	for _, rule := range []struct{ pattern, path string }{
		{"GET /interactive/sessions/{session}/executions/{execution}/replay", mw.ReplayPath},
		{"POST /interactive/sessions/{session}/executions/{execution}/messages", mw.MessagePath},
		{"GET /interactive/sessions/{session}/executions/{execution}/messages/{id}", mw.MessageStatusPath},
		{"GET /interactive/sessions/{session}/executions/{execution}/permissions", mw.PendingPermissionsPath},
		{"GET /interactive/sessions/{session}/executions/{execution}/permissions/{id}", mw.ReadPermissionPath},
		{"POST /interactive/sessions/{session}/executions/{execution}/permissions/{id}/decision", mw.DecidePermissionPath},
		{"GET /interactive/sessions/{session}/executions/{execution}/finish", mw.FinishStatusPath},
		{"POST /interactive/sessions/{session}/executions/{execution}/finish", mw.FinishPath},
	} {
		mux.HandleFunc(rule.pattern, func(w http.ResponseWriter, r *http.Request) {
			s.handleManagementOwner(w, r, binding, client, rule.path)
		})
	}
	if restorable {
		mux.HandleFunc("POST /interactive/sessions/{session}/executions/{execution}/suspend", func(w http.ResponseWriter, r *http.Request) {
			s.handleManagementOwner(w, r, binding, client, mw.SuspendPath)
		})
		mux.HandleFunc("POST /interactive/sessions/{session}/executions/{execution}/resume", func(w http.ResponseWriter, r *http.Request) {
			s.handleManagementOwner(w, r, binding, client, mw.ResumePath)
		})
	}
	mux.HandleFunc("GET /interactive/sessions/{session}/availability", func(w http.ResponseWriter, r *http.Request) { s.managementAvailability(w, r, binding, restorable) })

	return s.Tasks(mux), nil
}

// Availability is a local, inexpensive routing discovery only. It never
// reads a journal, calls a source provider, or grants access to output.
func (s *Service) managementAvailability(w http.ResponseWriter, r *http.Request, binding string, restorable bool) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		browserManagementFailure(w, mw.ErrInvalid)
		return
	}
	id, e := parseCanonicalID(r.PathValue("session"))
	o, ok := model.RequestScope(r.Context())
	if e != nil || !ok || !o.Valid() || o.Local() {
		browserManagementFailure(w, interactive.ErrDenied)
		return
	}
	type availability struct {
		Available   bool       `json:"available"`
		ExecutionID *uuid.UUID `json:"executionId,omitempty"`
		CanSuspend  bool       `json:"canSuspend,omitempty"`
		CanResume   bool       `json:"canResume,omitempty"`
	}
	var out availability
	e = s.db.WithContext(r.Context()).Transaction(func(tx *gorm.DB) error {
		if e := o.CheckMembership(tx, true); e != nil {
			return interactive.ErrDenied
		}
		var session model.Session
		if e := o.Rows(tx).Select("id", "owner_id", "team_id", "execution_adapter", "execution_binding", "runner_mode", "status").Take(&session, "id = ?", id).Error; e != nil {
			return interactive.ErrDenied
		}
		if session.ExecutionAdapter != model.WorkspaceAdapter || session.ExecutionBinding != binding || session.RunnerMode != "shared" {
			return nil
		}
		// Choose only the latest scoped execution. Never fall back to an
		// older retained workspace when a new execution exists.
		var ex model.Execution
		latest := o.Rows(tx.Model(&model.Execution{})).Select("id", "session_id", "owner_id", "team_id", "status").Where("session_id = ?", id)
		// An explicitly abandoned, never-admitted private pending row has no
		// runtime or history. After logical cancellation only, keep the old
		// positively suspended owner transcript discoverable. Never fall back
		// from an actually queued, run, cancelled or failed successor.
		if session.Status == model.Cancelled {
			latest = latest.Where("status <> ?", model.ResumeAbandoned)
		}
		e := latest.Order("created_at desc, id desc").Take(&ex).Error
		if errors.Is(e, gorm.ErrRecordNotFound) {
			return nil
		}
		if e != nil {
			return interactive.ErrUnavailable
		}
		var row model.ExecutionWorkspace
		e = o.Rows(tx).Select("execution_id", "session_id", "owner_id", "team_id", "binding", "launch_fence", "agent_run_mode").Take(&row, "execution_id = ? AND session_id = ?", ex.ID, id).Error
		if errors.Is(e, gorm.ErrRecordNotFound) {
			return nil
		}
		if e != nil {
			return interactive.ErrUnavailable
		}
		if row.Binding != binding || row.LaunchFence < 1 || row.AgentRunMode != env.WorkspaceInteractiveV1 {
			return nil
		}
		out = availability{Available: true, ExecutionID: &ex.ID}
		if restorable {
			// Only the first interactive segment can currently suspend/resume.
			// These are UI routing hints, not retained source/authorization proof.
			var count int64
			if e := o.Rows(tx.Model(&model.Execution{})).Where("session_id = ?", id).Count(&count).Error; e != nil {
				return interactive.ErrUnavailable
			}
			if count == 1 {
				out.CanSuspend = session.Status == model.Running && ex.Status == model.Running
				out.CanResume = session.Status == model.Suspended && ex.Status == model.Suspended
			}
		}
		return nil
	})
	if e != nil {
		browserManagementFailure(w, e)
		return
	}
	if out.Available {
		if _, e := s.CurrentManagementLogin(r); e != nil {
			browserManagementFailure(w, model.ErrManagementLogin)
			return
		}
	}
	_ = json.NewEncoder(w).Encode(out)
}

func parseCanonicalID(v string) (uuid.UUID, error) {
	id, e := uuid.Parse(v)
	if e != nil || id == uuid.Nil || id.String() != v {
		return uuid.Nil, mw.ErrInvalid
	}
	return id, nil
}

func (s *Service) managementTarget(ctx context.Context, binding string, sessionID, executionID uuid.UUID) (mw.Scope, error) {
	o, ok := model.RequestScope(ctx)
	if !ok || !o.Valid() || o.Local() || !model.ValidExecutionBinding(binding) || sessionID == uuid.Nil || executionID == uuid.Nil {
		return mw.Scope{}, interactive.ErrDenied
	}
	var out mw.Scope
	e := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if e := o.CheckMembership(tx, true); e != nil {
			return interactive.ErrDenied
		}
		var session model.Session
		if e := o.Rows(tx).Select("id", "owner_id", "team_id", "execution_adapter", "execution_binding", "runner_mode").Take(&session, "id = ?", sessionID).Error; e != nil ||
			session.ExecutionAdapter != model.WorkspaceAdapter || session.ExecutionBinding != binding || session.RunnerMode != "shared" {
			return interactive.ErrDenied
		}
		var x model.Execution
		if e := o.Rows(tx).Select("id", "session_id", "owner_id", "team_id").Take(&x, "id = ? AND session_id = ?", executionID, sessionID).Error; e != nil {
			return interactive.ErrDenied
		}
		var w model.ExecutionWorkspace
		if e := o.Rows(tx).Select("execution_id", "session_id", "owner_id", "team_id", "binding", "launch_fence", "agent_run_mode").Take(&w, "execution_id = ? AND session_id = ?", executionID, sessionID).Error; e != nil ||
			w.Binding != binding || w.AgentRunMode != env.WorkspaceInteractiveV1 || w.LaunchFence < 1 {
			return interactive.ErrDenied
		}
		out = mw.Scope{OwnerID: o.Owner, TeamID: o.Team, SessionID: session.ID, ExecutionID: x.ID, Fence: w.LaunchFence}
		return nil
	})
	if e != nil || !out.Valid() {
		return mw.Scope{}, interactive.ErrDenied
	}
	return out, nil
}

// Browser input may use normal JSON whitespace and order, but no duplicate
// keys, unknown fields, arbitrary nested data or alternate identity fields.
// The separate private wire always has its exact canonical encoding.
func browserObject(w http.ResponseWriter, r *http.Request, allowed ...string) (map[string]json.RawMessage, error) {
	if len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" || len(r.Header.Values("Content-Encoding")) != 0 || r.Body == nil {
		return nil, mw.ErrInvalid
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, mw.MaxBody))
	defer clear(raw)
	if e != nil || len(raw) == 0 {
		return nil, mw.ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	token, e := d.Token()
	if e != nil || token != json.Delim('{') {
		return nil, mw.ErrInvalid
	}
	seen := map[string]json.RawMessage{}
	for d.More() {
		t, e := d.Token()
		k, ok := t.(string)
		if e != nil || !ok {
			return nil, mw.ErrInvalid
		}
		valid := false
		for _, a := range allowed {
			if k == a {
				valid = true
				break
			}
		}
		if !valid || seen[k] != nil {
			return nil, mw.ErrInvalid
		}
		var raw json.RawMessage
		if d.Decode(&raw) != nil || len(raw) == 0 || raw[0] != '"' {
			return nil, mw.ErrInvalid
		}
		seen[k] = raw
	}
	token, e = d.Token()
	if e != nil || token != json.Delim('}') || d.Decode(new(any)) != io.EOF || len(seen) != len(allowed) {
		return nil, mw.ErrInvalid
	}
	return seen, nil
}
func stringField(fields map[string]json.RawMessage, k string) (string, error) {
	var out string
	if e := json.Unmarshal(fields[k], &out); e != nil {
		return "", mw.ErrInvalid
	}
	return out, nil
}

func (s *Service) handleManagementOwner(w http.ResponseWriter, r *http.Request, binding string, c *mw.Client, path string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.URL.RawPath != "" || r.URL.ForceQuery || ((r.Method == http.MethodGet) && (r.ContentLength != 0 || len(r.TransferEncoding) != 0)) || len(r.Header.Values("Content-Encoding")) != 0 {
		browserManagementFailure(w, mw.ErrInvalid)
		return
	}
	session, e1 := parseCanonicalID(r.PathValue("session"))
	execution, e2 := parseCanonicalID(r.PathValue("execution"))
	if e1 != nil || e2 != nil {
		browserManagementFailure(w, mw.ErrInvalid)
		return
	}
	// Bounded request parsing precedes upstream or private control access.
	var payload any
	var e error
	switch path {
	case mw.ReplayPath:
		after := int64(0)
		if r.URL.RawQuery != "" {
			q, err := r.URL.Query()["after"]
			if !err || len(q) != 1 || len(r.URL.Query()) != 1 {
				browserManagementFailure(w, mw.ErrInvalid)
				return
			}
			after, e = strconv.ParseInt(q[0], 10, 64)
			if e != nil || after < 0 || strconv.FormatInt(after, 10) != q[0] || r.URL.RawQuery != "after="+q[0] {
				browserManagementFailure(w, mw.ErrInvalid)
				return
			}
		}
		payload = mw.ReplayRequest{After: after}
	case mw.MessagePath:
		var fields map[string]json.RawMessage
		fields, e = browserObject(w, r, "id", "text")
		if e == nil {
			var id, text string
			id, e = stringField(fields, "id")
			if e == nil {
				text, e = stringField(fields, "text")
			}
			if e == nil {
				var u uuid.UUID
				u, e = parseCanonicalID(id)
				payload = mw.MessageRequest{ID: u, Text: text}
			}
		}
	case mw.ResumePath:
		var fields map[string]json.RawMessage
		fields, e = browserObject(w, r, "id")
		if e == nil {
			var raw string
			raw, e = stringField(fields, "id")
			if e == nil {
				var id uuid.UUID
				id, e = parseCanonicalID(raw)
				payload = mw.IDRequest{ID: id}
			}
		}
	case mw.MessageStatusPath, mw.ReadPermissionPath:
		var id uuid.UUID
		id, e = parseCanonicalID(r.PathValue("id"))
		payload = mw.IDRequest{ID: id}
	case mw.PendingPermissionsPath, mw.FinishStatusPath:
		payload = mw.Empty{}
	case mw.DecidePermissionPath:
		var fields map[string]json.RawMessage
		fields, e = browserObject(w, r, "id", "decision")
		if e == nil {
			var id, decision string
			id, e = stringField(fields, "id")
			if e == nil {
				decision, e = stringField(fields, "decision")
			}
			if e == nil {
				var command, permission uuid.UUID
				command, e = parseCanonicalID(id)
				if e == nil {
					permission, e = parseCanonicalID(r.PathValue("id"))
				}
				payload = mw.DecisionRequest{ID: command, PermissionID: permission, Decision: decision}
			}
		}
	case mw.FinishPath, mw.SuspendPath:
		var fields map[string]json.RawMessage
		fields, e = browserObject(w, r, "id", "readyId")
		if e == nil {
			var id, ready string
			id, e = stringField(fields, "id")
			if e == nil {
				ready, e = stringField(fields, "readyId")
			}
			if e == nil {
				var command, checkpoint uuid.UUID
				command, e = parseCanonicalID(id)
				if e == nil {
					checkpoint, e = parseCanonicalID(ready)
				}
				payload = mw.FinishRequest{ReadyID: checkpoint, ID: command}
			}
		}
	default:
		e = mw.ErrInvalid
	}
	if e != nil || (path != mw.ReplayPath && r.URL.RawQuery != "") || payload == nil {
		browserManagementFailure(w, mw.ErrInvalid)
		return
	}
	raw, e := json.Marshal(payload)
	if e != nil {
		browserManagementFailure(w, mw.ErrInvalid)
		return
	}
	_, e = mw.DecodeOperation(path, raw)
	clear(raw)
	if e != nil {
		browserManagementFailure(w, mw.ErrInvalid)
		return
	}
	login, e := s.CurrentManagementLogin(r)
	if e != nil {
		browserManagementFailure(w, model.ErrManagementLogin)
		return
	}
	scope, e := s.managementTarget(r.Context(), binding, session, execution)
	if e != nil {
		browserManagementFailure(w, e)
		return
	}
	// Limit the API side, independently of the signed claim lifetime. On
	// a slow or lost reply the command ID remains the idempotency key.
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(95 * time.Second))
	var out any
	switch p := payload.(type) {
	case mw.ReplayRequest:
		out, e = c.Replay(ctx, login, scope, p.After)
	case mw.MessageRequest:
		out, e = c.Message(ctx, login, scope, p.ID, p.Text)
	case mw.IDRequest:
		if path == mw.ResumePath {
			out, e = c.Resume(ctx, login, scope, p.ID)
		} else if path == mw.MessageStatusPath {
			out, e = c.MessageStatus(ctx, login, scope, p.ID)
		} else {
			out, e = c.Permission(ctx, login, scope, p.ID)
		}
	case mw.Empty:
		if path == mw.PendingPermissionsPath {
			out, e = c.PendingPermissions(ctx, login, scope)
		} else {
			out, e = c.FinishStatus(ctx, login, scope)
		}
	case mw.DecisionRequest:
		out, e = c.DecidePermission(ctx, login, scope, p.PermissionID, p.ID, p.Decision)
	case mw.FinishRequest:
		if path == mw.SuspendPath {
			out, e = c.Suspend(ctx, login, scope, p.ReadyID, p.ID)
		} else {
			out, e = c.Finish(ctx, login, scope, p.ReadyID, p.ID)
		}
	default:
		e = mw.ErrInvalid
	}
	if e != nil {
		// Even the bounded authenticated quota explanation is owner-only.
		// A concurrent logout or membership/target change withholds it.
		var block *mw.ResumeBlock
		if path == mw.ResumePath && errors.As(e, &block) {
			current, err := s.CurrentManagementLogin(r.WithContext(ctx))
			if err != nil || current.ID != login.ID || current.UserID != login.UserID || current.SessionVersion != login.SessionVersion {
				browserManagementFailure(w, model.ErrManagementLogin)
				return
			}
			currentScope, err := s.managementTarget(ctx, binding, session, execution)
			if err != nil || currentScope != scope || ctx.Err() != nil {
				browserManagementFailure(w, interactive.ErrDenied)
				return
			}
		}
		browserManagementFailure(w, e)
		return
	}
	// Never deliver control content after this browser login or target
	// changed. No database lock is held across HTTP or output delivery.
	current, e := s.CurrentManagementLogin(r.WithContext(ctx))
	if e != nil || current.ID != login.ID || current.UserID != login.UserID || current.SessionVersion != login.SessionVersion {
		browserManagementFailure(w, model.ErrManagementLogin)
		return
	}
	currentScope, e := s.managementTarget(ctx, binding, session, execution)
	if e != nil || currentScope != scope || ctx.Err() != nil {
		browserManagementFailure(w, interactive.ErrDenied)
		return
	}
	outRaw, e := json.Marshal(out)
	defer clear(outRaw)
	if e != nil || len(outRaw) > mw.MaxBody {
		browserManagementFailure(w, interactive.ErrUnavailable)
		return
	}
	w.WriteHeader(200)
	_, _ = w.Write(outRaw)
}

func browserManagementFailure(w http.ResponseWriter, e error) {
	status, code := 503, "unavailable"
	var block *mw.ResumeBlock
	switch {
	case errors.As(e, &block) && mw.NewResumeBlock(block.Status(), block.Code()) != nil:
		status, code = block.Status(), block.Code()
	case errors.Is(e, model.ErrManagementLogin):
		status, code = 401, "sign-in-required"
	case errors.Is(e, mw.ErrInvalid):
		status, code = 400, "invalid"
	case errors.Is(e, mw.ErrDenied) || errors.Is(e, interactive.ErrDenied):
		status, code = 403, "denied"
	case errors.Is(e, interactive.ErrConflict):
		status, code = 409, "conflict"
	case errors.Is(e, interactive.ErrAmbiguous):
		status, code = 409, "ambiguous"
	case errors.Is(e, interactive.ErrCapacity):
		status, code = 429, "capacity"
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(mw.Failure{Code: code})
}
