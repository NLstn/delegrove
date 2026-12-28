package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
)

const maximumInferenceTime = 2 * time.Minute

// InferenceHandler belongs on a separate, operator-provisioned listener with
// TLS RequireAndVerifyClientCert and a dedicated workload CA. The public
// OData/browser server never mounts it. Only explicitly provisioned
// synthetic workload tickets can opt into MCP; production execution
// remains disabled. No caller-supplied identity headers.
func (b *Broker) InferenceHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		proof, e := verifiedWorkload(r)
		if e != nil {
			proxyError(w, 401, "unauthorized", 0)
			return
		}
		if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" || r.URL.IsAbs() {
			proxyError(w, 400, "invalid_request", 0)
			return
		}
		auth := r.Header.Values("Authorization")
		if len(auth) != 1 || !strings.HasPrefix(auth[0], "Bearer ") {
			proxyError(w, 401, "unauthorized", 0)
			return
		}
		token := strings.TrimPrefix(auth[0], "Bearer ")
		digest, e := grantDigest(token)
		if e != nil {
			proxyError(w, 401, "unauthorized", 0)
			return
		}
		switch {
		case r.URL.Path == "/mcp":
			b.serveMCP(w, r, digest, proof)
		case r.Method == "GET" && r.URL.Path == "/v1/models":
			b.serveModels(w, r, digest, proof)
		case r.Method == "POST" && r.URL.Path == "/v1/chat/completions":
			media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if e != nil || media != "application/json" || r.Header.Get("Content-Encoding") != "" && r.Header.Get("Content-Encoding") != "identity" {
				proxyError(w, 400, "invalid_request", 0)
				return
			}
			data, e := io.ReadAll(http.MaxBytesReader(w, r.Body, chatBodyLimit))
			if e != nil {
				proxyError(w, 400, "invalid_request", 0)
				return
			}
			p, e := decodeChat(data)
			if e != nil {
				proxyError(w, 400, "invalid_request", 0)
				return
			}
			if _, ok := w.(http.Flusher); !ok {
				proxyError(w, 503, "unavailable", 0)
				return
			}
			b.serveChat(w, r, digest, proof, token, p)
		default:
			proxyError(w, 404, "unsupported_route", 0)
		}
	})
}
func proxyError(w http.ResponseWriter, status int, code string, retry int) {
	message := map[string]string{"unauthorized": "Invalid execution authentication.", "denied": "Current execution or model is not authorized.", "invalid_request": "Unsupported inference request.", "unsupported_route": "Unsupported inference route.", "throttled": "Gateway rate limit reached.", "budget_exceeded": "Gateway budget exhausted.", "unavailable": "Inference gateway unavailable."}[code]
	if message == "" {
		message = "Inference request failed."
	}
	if retry > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"message": message, "type": code, "code": code}})
}
func authError(w http.ResponseWriter, e error) {
	if errors.Is(e, ErrDenied) || errors.Is(e, ErrIdentity) {
		proxyError(w, 403, "denied", 0)
	} else {
		proxyError(w, 503, "unavailable", 0)
	}
}

func (b *Broker) authorizedSecret(ctx context.Context, digest string, proof WorkloadProof, auth ticketAuthorization) (string, error) {
	secret, e := b.vault.Read(ctx, auth.ticket.GenerationID)
	if e != nil {
		return "", ErrUnavailable
	}
	if _, e = b.inferenceCheck(ctx, digest, proof, auth.ticket.ModelAlias); e != nil {
		return "", e
	}
	if e = verifyLiteLLMKey(ctx, b.http, auth.approved, secret); e != nil {
		return "", e
	}
	if _, e = b.inferenceCheck(ctx, digest, proof, auth.ticket.ModelAlias); e != nil {
		return "", e
	}
	models, e := liteLLMModels(ctx, b.http, auth.approved, secret)
	if e != nil {
		return "", e
	}
	if models[auth.ticket.ModelAlias] != auth.target {
		return "", ErrDenied
	}
	if _, e = b.inferenceCheck(ctx, digest, proof, auth.ticket.ModelAlias); e != nil {
		return "", e
	}
	return secret, nil
}
func (b *Broker) serveModels(w http.ResponseWriter, r *http.Request, digest string, proof WorkloadProof) {
	auth, e := b.inferenceCheck(r.Context(), digest, proof, "")
	if e != nil {
		authError(w, e)
		return
	}
	work, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if _, e = b.authorizedSecret(work, digest, proof, auth); e != nil {
		authError(w, e)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": []map[string]any{{"id": auth.ticket.ModelAlias, "object": "model", "created": 0, "owned_by": "delegrove"}}})
}

type gatewayFailure struct {
	status int
	code   string
	retry  int
}

func classifyGatewayFailure(r *http.Response) gatewayFailure {
	data, _ := io.ReadAll(io.LimitReader(r.Body, 8192))
	var info struct {
		Error struct {
			Type string          `json:"type"`
			Code json.RawMessage `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(data, &info)
	var errCode string
	_ = json.Unmarshal(info.Error.Code, &errCode)
	kind := strings.ToLower(info.Error.Type + " " + errCode)
	if strings.Contains(kind, "budget") || r.StatusCode == 402 {
		return gatewayFailure{status: 402, code: "budget_exceeded"}
	}
	if r.StatusCode == 429 {
		retry, _ := strconv.Atoi(r.Header.Get("Retry-After"))
		if retry < 0 || retry > 300 {
			retry = 0
		}
		return gatewayFailure{status: 429, code: "throttled", retry: retry}
	}
	if r.StatusCode == 401 || r.StatusCode == 403 || r.StatusCode == 404 {
		return gatewayFailure{status: 403, code: "denied"}
	}
	return gatewayFailure{status: 503, code: "unavailable"}
}
func (b *Broker) gatewayChat(ctx context.Context, a ticketAuthorization, secret string, p chatRequest) (*http.Response, error) {
	data, e := upstreamChat(p, a.target, a.approved.identity.Subject)
	if e != nil {
		return nil, e
	}
	req, e := http.NewRequestWithContext(ctx, "POST", a.approved.binding.Audience+"/v1/chat/completions", bytes.NewReader(data))
	if e != nil {
		return nil, ErrUnavailable
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Cache-Control", "no-store")
	// Attribution is derived from the verified virtual key and controlled
	// receipt identities, never a request header/body supplied by OpenCode.
	meta, _ := json.Marshal(map[string]string{"delegrove_execution": a.ticket.ExecutionID.String(), "delegrove_session": a.ticket.SessionID.String(), "delegrove_team": a.ticket.TeamID.String()})
	req.Header.Set("x-litellm-spend-logs-metadata", string(meta))
	h := &http.Client{Transport: b.http.Transport, Timeout: maximumInferenceTime, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, e := h.Do(req)
	if e != nil {
		return nil, ErrUnavailable
	}
	return res, nil
}
func (b *Broker) serveChat(w http.ResponseWriter, r *http.Request, digest string, proof WorkloadProof, token string, p chatRequest) {
	auth, attempt, e := b.beginAttempt(r.Context(), digest, proof, p.Model)
	if e != nil {
		authError(w, e)
		return
	}
	state := "unavailable"
	defer func() { b.finishAttempt(attempt.ID, state) }()
	end := auth.now.Add(maximumInferenceTime)
	if auth.ticket.ExpiresAt.Before(end) {
		end = auth.ticket.ExpiresAt
	}
	if proof.CertificateExpiresAt.Before(end) {
		end = proof.CertificateExpiresAt
	}
	work, cancel := context.WithDeadline(r.Context(), end)
	defer cancel()
	secret, e := b.authorizedSecret(work, digest, proof, auth)
	if e != nil {
		if errors.Is(e, ErrDenied) || errors.Is(e, ErrIdentity) {
			state = "denied"
		}
		authError(w, e)
		return
	}
	// Revalidate continuously while waiting for headers or streaming. Bound
	// the polling DB operation and cancel the gateway request on any failure.
	var revoked atomic.Bool
	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		defer close(done)
		for {
			select {
			case <-work.Done():
				return
			case <-ticker.C:
				check, stop := context.WithTimeout(work, 2*time.Second)
				_, err := b.inferenceCheck(check, digest, proof, p.Model)
				stop()
				if err != nil {
					revoked.Store(true)
					cancel()
					return
				}
			}
		}
	}()
	defer func() { cancel(); <-done }()
	res, e := b.gatewayChat(work, auth, secret, p)
	if e != nil {
		if revoked.Load() || work.Err() != nil {
			state = "cancelled"
		}
		if revoked.Load() {
			proxyError(w, 403, "denied", 0)
		} else {
			proxyError(w, 503, "unavailable", 0)
		}
		return
	}
	defer res.Body.Close()
	if call, e := uuid.Parse(res.Header.Get("x-litellm-call-id")); e == nil && call != uuid.Nil {
		// No raw provider-supplied header values in receipts.
		if e = b.recordGatewayCall(work, attempt.ID, call, digestKey(secret)); e != nil {
			proxyError(w, 503, "unavailable", 0)
			return
		}
	}
	if res.StatusCode != 200 {
		f := classifyGatewayFailure(res)
		state = f.code
		proxyError(w, f.status, f.code, f.retry)
		return
	}
	kind, _, e := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if e != nil || kind != "text/event-stream" {
		state = "invalid_response"
		proxyError(w, 503, "unavailable", 0)
		return
	}
	if _, e = b.inferenceCheck(work, digest, proof, p.Model); e != nil {
		state = "cancelled"
		authError(w, e)
		return
	}
	controller := http.NewResponseController(w)
	// The handler is explicitly bounded, with per-write deadline. Do not send
	// a successful [DONE] marker after revocation or transport interruption.
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(200)
	e = streamChat(work, res.Body, func(data []byte) error {
		if work.Err() != nil {
			return work.Err()
		}
		if bytes.Equal(data, []byte("data: [DONE]\n\n")) {
			if _, e := b.inferenceCheck(work, digest, proof, p.Model); e != nil {
				return e
			}
		}
		_ = controller.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, e := w.Write(data); e != nil {
			return e
		}
		return controller.Flush()
	}, "chatcmpl-"+attempt.ID.String(), p.Model, attempt.StartedAt.Unix(), secret, token)
	if e == nil {
		state = "completed"
	} else if revoked.Load() || work.Err() != nil || errors.Is(e, ErrDenied) {
		state = "cancelled"
	} else {
		state = "invalid_response"
	}
	_ = controller.SetWriteDeadline(time.Time{})
}
