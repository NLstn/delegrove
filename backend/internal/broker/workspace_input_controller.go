package broker

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runner"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
)

const workspaceAgentInputPath = "/internal/workspaces/agent-input"
const workspaceInputDigestHeader = "X-Delegrove-Agent-Input-Digest"

// WorkspaceAgentInputControllerHandler is private to the dedicated,
// pinned controller issuer (never the stage/agent/browser listener).
// It returns one authorized original holder's preactivation input, not a
// generic prompt/session reader. The trusted database journal pins only
// non-secret plan metadata; cleanup never needs the prompt again.
func (b *Broker) WorkspaceAgentInputControllerHandler(issuer *x509.Certificate) (http.Handler, error) {
	return b.workspaceAgentInputControllerHandler(issuer, nil)
}

// WorkspaceAgentInputControllerHandlerWithText explicitly opts in to the
// trusted local, digest-checked catalog. No caller path or content is accepted.
func (b *Broker) WorkspaceAgentInputControllerHandlerWithText(issuer *x509.Certificate, catalog *env.WorkspaceTextCatalog) (http.Handler, error) {
	if catalog == nil {
		return nil, ErrInvalid
	}
	return b.workspaceAgentInputControllerHandler(issuer, catalog)
}
func (b *Broker) workspaceAgentInputControllerHandler(issuer *x509.Certificate, catalog *env.WorkspaceTextCatalog) (http.Handler, error) {

	if b == nil || issuer == nil || !issuer.IsCA || issuer.KeyUsage&x509.KeyUsageCertSign == 0 || len(issuer.Raw) == 0 {
		return nil, ErrInvalid
	}
	pin, e := x509.ParseCertificate(bytes.Clone(issuer.Raw))
	if e != nil {
		return nil, ErrInvalid
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		proof, e := verifiedPinnedWorkspaceController(r, pin)
		if e != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.IsAbs() || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values("Content-Encoding")) != 0 || len(r.Header.Values("Authorization")) != 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != workspaceAgentInputPath {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if e != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
		dec.DisallowUnknownFields()
		var request workspaceResultRequest
		if dec.Decode(&request) != nil || dec.Decode(new(any)) != io.EOF || request.ExecutionID == uuid.Nil || request.SessionID == uuid.Nil || request.Fence < 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithDeadline(r.Context(), minTime(time.Now().Add(10*time.Second), proof.expiresAt))
		defer cancel()
		ref := workspace.Ref{ExecutionID: request.ExecutionID, SessionID: request.SessionID, HolderID: proof.holder, Fence: request.Fence, Binding: proof.binding}
		journal := workspace.New(b.db)
		prepare := journal.PrepareAgentInputWithJira
		if catalog != nil {
			prepare = journal.PrepareAgentInputWithTextAndJira
		}
		input, e := prepare(ctx, ref, func(frozen env.Resolution, prompt string) ([]byte, string, error) {
			texts, e := catalog.Load(frozen.Manifest)
			if e != nil {
				return nil, "", ErrDenied
			}
			return runner.EncodeWorkspaceAgentInput(runner.WorkspaceAgentInput{Resolution: frozen, Prompt: prompt, JiraEnabled: len(frozen.Manifest.MCP) == 1, TextAssets: texts})
		}, func(tx *gorm.DB, scope model.Scope, frozen env.Resolution) error {
			if len(frozen.Manifest.MCP) != 1 {
				return ErrDenied
			}
			selected, e := b.jiraSelectionForSnapshotLocked(tx, scope, frozen)
			if e != nil || selected == nil {
				return ErrDenied
			}
			return nil
		})
		if e != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		defer clear(input.Data)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(workspaceInputDigestHeader, input.Pin.Digest)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(input.Data)
	}), nil
}

// The client's pinned HTTPS transport does not follow redirects. Independently
// validate canonical input bytes and exact digest before the worker compares
// them with the durable pin and supplies them to the agent Secret.
func (c *ControllerClient) WorkspaceAgentInput(ctx context.Context, ref workspace.Ref) ([]byte, error) {
	if c == nil || ref.ExecutionID == uuid.Nil || ref.SessionID == uuid.Nil || ref.Fence < 1 {
		return nil, ErrInvalid
	}
	body, e := json.Marshal(workspaceResultRequest{ExecutionID: ref.ExecutionID, SessionID: ref.SessionID, Fence: ref.Fence})
	if e != nil {
		return nil, ErrInvalid
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, c.origin+workspaceAgentInputPath, bytes.NewReader(body))
	if e != nil {
		return nil, ErrInvalid
	}
	req.Header.Set("Content-Type", "application/json")
	res, e := c.http.Do(req)
	if e != nil {
		return nil, ErrUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden {
		return nil, ErrDenied
	}
	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "application/json" || len(res.Header.Values(workspaceInputDigestHeader)) != 1 || res.Header.Get("Content-Encoding") != "" {
		return nil, ErrUnavailable
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, workspace.AgentInputLimit+1))
	if e != nil || len(raw) > workspace.AgentInputLimit {
		clear(raw)
		return nil, ErrUnavailable
	}
	if _, e = runner.DecodeWorkspaceAgentInput(raw, res.Header.Get(workspaceInputDigestHeader)); e != nil {
		clear(raw)
		return nil, ErrUnavailable
	}
	return raw, nil
}
