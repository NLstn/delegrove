package broker

import (
	"bytes"
	"context"
	"crypto/x509"
	"net/http"
	"time"

	"github.com/google/uuid"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	wire "github.com/nlstn/delegrove/backend/internal/interactivewire"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/workspace"
	"gorm.io/gorm"
)

// prepareResumeAgentInput is intentionally unmounted. A caller must first
// independently authenticate the current controller ref. Source and
// retained history are verified before pinning and again before returning
// bytes. A revoked or failed delivery leaves at most the immutable pin,
// never authority to start an agent, issue a grant or replay a prompt.
func (b *Broker) prepareResumeAgentInput(ctx context.Context, ref workspace.Ref, keys *resumeStageKeys) (workspace.PreparedAgentInput, error) {
	var out workspace.PreparedAgentInput
	expected, e := b.withCompletedResumeStage(ctx, ref, keys, func(expected completedResumeQualification, token string) error {
		var err error
		out, err = workspace.New(b.db).PrepareResumeAgentInput(ctx, ref, func(tx *gorm.DB) (env.WorkspaceResumeBinding, error) {
			current, e := b.completedResumeStageLocked(tx, ref, keys, token)
			if e != nil || current != expected {
				return env.WorkspaceResumeBinding{}, ErrDenied
			}
			return current.binding, nil
		})
		return err
	})
	if e == nil {
		e = b.trustedTx(ctx, func(tx *gorm.DB) error {
			current, err := b.completedResumeStageLocked(tx, ref, keys, "")
			if err != nil || current != expected {
				return ErrDenied
			}
			var w model.ExecutionWorkspace
			if tx.Take(&w, "execution_id = ?", ref.ExecutionID).Error != nil {
				return ErrDenied
			}
			pin, err := workspace.PinnedAgentInput(w)
			if err != nil || pin != out.Pin {
				return ErrDenied
			}
			return nil
		})
	}
	if e != nil || ctx.Err() != nil {
		clear(out.Data)
		return workspace.PreparedAgentInput{}, ErrDenied
	}
	return out, nil
}

const privateResumeInputPath = "/internal/workspaces/resume-input-v1"

// privateResumeInputHandler is a separate internal controller route.
// The installed ordinary input listener does not mount it. Only a
// positively authenticated controller can request the exact current ref;
// request fields never specify the prior scope, intent or source proof.
func (b *Broker) privateResumeInputHandler(controller *x509.Certificate, binding string, keys *resumeStageKeys) (http.Handler, error) {
	if b == nil || controller == nil || !model.ValidExecutionBinding(binding) || keys == nil || keys.runtime == nil || keys.native == nil || keys.workspace == nil {
		return nil, ErrInvalid
	}
	pin, e := x509.ParseCertificate(bytes.Clone(controller.Raw))
	if e != nil || !pin.BasicConstraintsValid || !pin.IsCA || pin.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, ErrInvalid
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		proof, e := verifiedPinnedWorkspaceController(r, pin)
		if e != nil || proof.binding != binding {
			privateInteractiveFailure(w, 401, "unauthorized")
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != privateResumeInputPath {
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
		input, e := b.prepareResumeAgentInput(ctx, ref, keys)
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
