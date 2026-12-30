package broker

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	wire "github.com/nlstn/delegrove/backend/internal/interactivewire"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runner"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
)

const privateInteractiveInputPath = "/internal/workspaces/interactive-input-v1"

func (b *Broker) interactiveModelAuthorizer(connection string) workspace.InteractiveModelAuthorizer {
	return func(tx *gorm.DB, scope model.Scope, alias string) (model.InteractiveModelPin, error) {
		c, g, a, e := b.loadActive(tx, scope, connection)
		if e != nil || a.binding.Provider != "litellm" {
			return model.InteractiveModelPin{}, ErrDenied
		}
		if _, ok := a.binding.ModelAliases[alias]; !ok {
			return model.InteractiveModelPin{}, ErrDenied
		}
		pin := model.InteractiveModelPin{ConnectionID: c.ID, GenerationID: g.ID, ConnectionRevision: c.Revision, PolicyDigest: a.digest, Alias: alias}
		if !pin.Valid() {
			return model.InteractiveModelPin{}, ErrDenied
		}
		return pin, nil
	}
}

// This private handler is explicitly assembled by the interactive
// installation only. No ordinary controller route accepts a mode parameter.
// It derives the initial input from the frozen authorized session and
// refuses assets not yet qualified in this runtime.
func (b *Broker) privateInteractiveInputHandler(controller *x509.Certificate, binding, connection string) (http.Handler, error) {
	if b == nil || controller == nil || !model.ValidExecutionBinding(binding) || !namePattern.MatchString(connection) {
		return nil, ErrInvalid
	}
	pin, e := x509.ParseCertificate(bytes.Clone(controller.Raw))
	if e != nil || !pin.BasicConstraintsValid || !pin.IsCA || pin.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, ErrInvalid
	}
	authorizeModel := b.interactiveModelAuthorizer(connection)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		proof, e := verifiedPinnedWorkspaceController(r, pin)
		if e != nil || proof.binding != binding {
			privateInteractiveFailure(w, 401, "unauthorized")
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != privateInteractiveInputPath {
			privateInteractiveFailure(w, 404, "unsupported")
			return
		}
		if r.URL.IsAbs() || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values("Content-Encoding")) != 0 || len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Cookie")) != 0 || len(r.Header.Values("Proxy-Authorization")) != 0 || len(r.TransferEncoding) != 0 || r.ContentLength < 2 || r.ContentLength > 1024 || len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" {
			privateInteractiveFailure(w, 400, "invalid")
			return
		}
		var request workspaceResultRequest
		if wire.DecodeCanonical(http.MaxBytesReader(w, r.Body, 1024), &request) != nil || request.ExecutionID == uuid.Nil || request.SessionID == uuid.Nil || request.Fence < 1 {
			privateInteractiveFailure(w, 400, "invalid")
			return
		}
		ctx, cancel := context.WithDeadline(r.Context(), minTime(time.Now().Add(10*time.Second), proof.expiresAt))
		defer cancel()
		ref := workspace.Ref{ExecutionID: request.ExecutionID, SessionID: request.SessionID, HolderID: proof.holder, Fence: request.Fence, Binding: proof.binding}
		input, e := workspace.New(b.db).PrepareInteractiveAgentInput(ctx, ref, func(frozen env.Resolution, prompt string) ([]byte, string, error) {
			return runner.EncodeWorkspaceAgentInput(runner.WorkspaceAgentInput{Resolution: frozen, Prompt: prompt, RunMode: env.WorkspaceInteractiveV1})
		}, func(tx *gorm.DB, scope model.Scope, frozen env.Resolution) error {
			if len(frozen.Manifest.MCP)+len(frozen.Manifest.Instructions)+len(frozen.Manifest.Skills)+len(frozen.Manifest.Plugins) != 0 {
				return ErrDenied
			}
			_, e := authorizeModel(tx, scope, frozen.Manifest.ModelAlias)
			return e
		})
		if e != nil || ctx.Err() != nil {
			clear(input.Data)
			privateInteractiveFailure(w, 403, "denied")
			return
		}
		defer clear(input.Data)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(workspaceInputDigestHeader, input.Pin.Digest)
		w.WriteHeader(200)
		_, _ = w.Write(input.Data)
	}), nil
}

// WorkspaceInteractiveInput permits only the reserved canonical input at
// the same pinned controller origin as issuance. It cannot retrieve
// ordinary input or arbitrary private session details.
func (c *InteractiveIssuerClient) WorkspaceInteractiveInput(ctx context.Context, ref workspace.Ref) ([]byte, error) {
	return c.workspaceInteractiveInput(ctx, ref, privateInteractiveInputPath, func(raw []byte, digest string) bool {
		parsed, e := runner.DecodeWorkspaceAgentInput(raw, digest)
		return e == nil && parsed.RunMode == env.WorkspaceInteractiveV1 && !parsed.JiraEnabled
	})
}

// WorkspaceRestoredInteractiveInput is the separate fixed controller
// route for the exact canonical prompt-free successor input. The client
// verifies its requested execution/session/fence, not simply the hash of
// an arbitrary response, before returning private bytes to the worker.
func (c *InteractiveIssuerClient) WorkspaceRestoredInteractiveInput(ctx context.Context, ref workspace.Ref) ([]byte, error) {
	return c.workspaceInteractiveInput(ctx, ref, privateResumeInputPath, func(raw []byte, digest string) bool {
		in, e := env.DecodeWorkspaceResumeInput(raw, digest)
		return e == nil && in.Binding.ExecutionID == ref.ExecutionID && in.Binding.SessionID == ref.SessionID && in.Binding.Fence == ref.Fence
	})
}

func (c *InteractiveIssuerClient) workspaceInteractiveInput(ctx context.Context, ref workspace.Ref, path string, validate func([]byte, string) bool) ([]byte, error) {
	if validate == nil || c == nil || c.transport == nil || ref.ExecutionID == uuid.Nil || ref.SessionID == uuid.Nil || ref.Fence < 1 || ref.HolderID != c.controller.HolderID || ref.Binding != c.controller.Binding || !time.Now().Before(c.controller.ExpiresAt) {
		return nil, ErrDenied
	}
	body, e := json.Marshal(workspaceResultRequest{ExecutionID: ref.ExecutionID, SessionID: ref.SessionID, Fence: ref.Fence})
	if e != nil {
		return nil, ErrInvalid
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, c.transport.origin+path, bytes.NewReader(body))
	if e != nil {
		return nil, ErrInvalid
	}
	req.Header.Set("Content-Type", "application/json")
	res, e := c.transport.http.Do(req)
	if e != nil {
		return nil, ErrUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode == 401 || res.StatusCode == 403 {
		return nil, ErrDenied
	}
	if res.StatusCode != 200 || len(res.Header.Values("Content-Type")) != 1 || res.Header.Get("Content-Type") != "application/json" || len(res.Header.Values(workspaceInputDigestHeader)) != 1 || len(res.Header.Values("Content-Encoding")) != 0 {
		return nil, ErrUnavailable
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, workspace.AgentInputLimit+1))
	if e != nil || len(raw) > workspace.AgentInputLimit {
		clear(raw)
		return nil, ErrUnavailable
	}
	if !validate(raw, res.Header.Get(workspaceInputDigestHeader)) || ctx.Err() != nil {
		clear(raw)
		return nil, ErrDenied
	}
	return raw, nil
}
