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
	"github.com/nlstn/delegrove/backend/internal/model"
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

// A transport plan contains only independently authorized nonsecret
// upstream attribution. The legacy ticket and interactive grant have
// separate authorization paths; neither verifier accepts the other.
type inferencePlan struct {
	owner, team, session, execution uuid.UUID
	connection, generation          uuid.UUID
	resumeCommand                   uuid.UUID
	revision                        int64
	policyDigest, alias, target     string
	expires, now                    time.Time
	approved                        approved
	canaries                        []string
}

func (p inferencePlan) same(q inferencePlan) bool {
	return p.owner == q.owner && p.team == q.team && p.session == q.session && p.execution == q.execution &&
		p.connection == q.connection && p.generation == q.generation && p.revision == q.revision && p.resumeCommand == q.resumeCommand &&
		p.policyDigest == q.policyDigest && p.alias == q.alias && p.target == q.target && p.expires.Equal(q.expires) &&
		p.approved.identity == q.approved.identity && p.approved.binding.Audience == q.approved.binding.Audience
}
func ticketPlan(a ticketAuthorization) inferencePlan {
	t := a.ticket
	return inferencePlan{owner: t.OwnerID, team: t.TeamID, session: t.SessionID, execution: t.ExecutionID, connection: t.ConnectionID, generation: t.GenerationID,
		revision: t.ConnectionRevision, policyDigest: t.PolicyDigest, alias: t.ModelAlias, target: a.target, expires: t.ExpiresAt, now: a.now, approved: a.approved}
}

type inferenceAccess struct {
	check             func(context.Context, string) (inferencePlan, error)
	checkLocal        func(context.Context, string) (inferencePlan, error)
	begin             func(context.Context, string) (inferencePlan, model.InferenceAttempt, error)
	certificateExpiry time.Time
	pollTimeout       time.Duration
	discoveryTimeout  time.Duration
	canaries          []string
}

func (b *Broker) ticketAccess(digest string, proof WorkloadProof, token string) inferenceAccess {
	return inferenceAccess{
		check: func(ctx context.Context, alias string) (inferencePlan, error) {
			a, e := b.inferenceCheck(ctx, digest, proof, alias)
			return ticketPlan(a), e
		},
		begin: func(ctx context.Context, alias string) (inferencePlan, model.InferenceAttempt, error) {
			a, r, e := b.beginAttempt(ctx, digest, proof, alias)
			return ticketPlan(a), r, e
		},
		certificateExpiry: proof.CertificateExpiresAt, pollTimeout: 2 * time.Second, canaries: []string{token},
	}
}
func (b *Broker) authorizedPlanSecret(ctx context.Context, access inferenceAccess, auth inferencePlan) (string, error) {
	secret, e := b.vault.Read(ctx, auth.generation)
	if e != nil {
		return "", ErrUnavailable
	}
	check := func(fresh bool) error {
		recheck := access.check
		if !fresh && access.checkLocal != nil {
			recheck = access.checkLocal
		}
		current, e := recheck(ctx, auth.alias)
		if e != nil {
			return e
		}
		if !auth.same(current) {
			return ErrDenied
		}
		return nil
	}
	if e = check(false); e != nil {
		return "", e
	}
	if e = verifyLiteLLMKey(ctx, b.http, auth.approved, secret); e != nil {
		return "", e
	}
	if e = check(false); e != nil {
		return "", e
	}
	models, e := liteLLMModels(ctx, b.http, auth.approved, secret)
	if e != nil {
		return "", e
	}
	if models[auth.alias] != auth.target {
		return "", ErrDenied
	}
	if e = check(true); e != nil {
		return "", e
	}
	return secret, nil
}
func (b *Broker) serveModels(w http.ResponseWriter, r *http.Request, digest string, proof WorkloadProof) {
	b.servePlanModels(w, r, b.ticketAccess(digest, proof, ""))
}
func (b *Broker) servePlanModels(w http.ResponseWriter, r *http.Request, access inferenceAccess) {
	limit := access.discoveryTimeout
	if limit == 0 {
		limit = 10 * time.Second
	}
	work, cancel := context.WithTimeout(r.Context(), limit)
	defer cancel()
	auth, e := access.check(work, "")
	if e != nil {
		authError(w, e)
		return
	}
	if _, e = b.authorizedPlanSecret(work, access, auth); e != nil {
		authError(w, e)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": []map[string]any{{"id": auth.alias, "object": "model", "created": 0, "owned_by": "delegrove"}}})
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
func (b *Broker) gatewayChat(ctx context.Context, a inferencePlan, secret string, p chatRequest) (*http.Response, error) {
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
	meta, _ := json.Marshal(map[string]string{"delegrove_execution": a.execution.String(), "delegrove_session": a.session.String(), "delegrove_team": a.team.String()})
	req.Header.Set("x-litellm-spend-logs-metadata", string(meta))
	h := &http.Client{Transport: b.http.Transport, Timeout: maximumInferenceTime, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, e := h.Do(req)
	if e != nil {
		return nil, ErrUnavailable
	}
	return res, nil
}
func (b *Broker) serveChat(w http.ResponseWriter, r *http.Request, digest string, proof WorkloadProof, token string, p chatRequest) {
	b.servePlanChat(w, r, b.ticketAccess(digest, proof, token), p)
}
func (b *Broker) servePlanChat(w http.ResponseWriter, r *http.Request, access inferenceAccess, p chatRequest) {
	auth, attempt, e := access.begin(r.Context(), p.Model)
	if e != nil {
		authError(w, e)
		return
	}
	state := "unavailable"
	defer func() { b.finishAttempt(attempt.ID, state) }()
	end := auth.now.Add(maximumInferenceTime)
	if auth.expires.Before(end) {
		end = auth.expires
	}
	if access.certificateExpiry.Before(end) {
		end = access.certificateExpiry
	}
	work, cancel := context.WithDeadline(r.Context(), end)
	defer cancel()
	secret, e := b.authorizedPlanSecret(work, access, auth)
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
				check, stop := context.WithTimeout(work, access.pollTimeout)
				current, err := access.check(check, p.Model)
				if err == nil && !auth.same(current) {
					err = ErrDenied
				}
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
	if current, checkErr := access.check(work, p.Model); checkErr != nil || !auth.same(current) {
		e = checkErr
		if e == nil {
			e = ErrDenied
		}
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
			if current, e := access.check(work, p.Model); e != nil || !auth.same(current) {
				if e != nil {
					return e
				}
				return ErrDenied
			}
		}
		_ = controller.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, e := w.Write(data); e != nil {
			return e
		}
		return controller.Flush()
	}, "chatcmpl-"+attempt.ID.String(), p.Model, attempt.StartedAt.Unix(), append(append([]string{secret}, access.canaries...), auth.canaries...)...)
	if e == nil {
		state = "completed"
	} else if revoked.Load() || work.Err() != nil || errors.Is(e, ErrDenied) {
		state = "cancelled"
	} else {
		state = "invalid_response"
	}
	_ = controller.SetWriteDeadline(time.Time{})
}
