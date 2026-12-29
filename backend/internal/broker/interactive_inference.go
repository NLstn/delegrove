package broker

import (
	"context"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	"github.com/nlstn/delegrove/backend/internal/interactive"
	"github.com/nlstn/delegrove/backend/internal/model"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
	"gorm.io/gorm"
)

// The dedicated runtime grant never uses an inference_tickets row or the
// legacy WorkloadProof. Current source authorization, exact runtime
// generation, immutable model generation and current provider policy are
// independently checked before each attempt and throughout delivery.
func (b *Broker) interactiveInference(ctx context.Context, keys *runtimegrant.RuntimeCapabilityKeyring, proof interactiveWorkloadProof, bearer, alias string, begin, fresh bool) (inferencePlan, model.InferenceAttempt, error) {
	var plan inferencePlan
	var attempt model.InferenceAttempt
	var authorized interactiveSourceDelivery
	var e error
	if fresh || begin {
		authorized, e = b.authorizeInteractiveSource(ctx, keys, proof, bearer)
	} else {
		authorized, e = b.interactiveSourceCheck(ctx, keys, proof, bearer)
	}
	if e != nil {
		return plan, attempt, ErrDenied
	}
	defer authorized.clear()
	e = b.trustedTx(ctx, func(tx *gorm.DB) error {
		current, e := b.interactiveSourceLocked(tx, keys, proof, bearer)
		defer current.clear()
		if e != nil || current.auth != authorized.auth {
			return ErrDenied
		}
		pin := current.auth.modelPin
		if !pin.Valid() || alias != "" && alias != pin.Alias {
			return ErrDenied
		}
		scope := current.auth.source.scope
		var c model.Connection
		if tx.Take(&c, "id = ? AND owner_id = ? AND team_id = ?", pin.ConnectionID, scope.Owner, scope.Team).Error != nil {
			return ErrDenied
		}
		c, g, a, e := b.loadActive(tx, scope, c.Name)
		if e != nil || c.ID != pin.ConnectionID || c.Revision != pin.ConnectionRevision || g.ID != pin.GenerationID || a.digest != pin.PolicyDigest || a.binding.Provider != "litellm" {
			return ErrDenied
		}
		ref := current.auth.pin.Binding.Scope
		if interactive.CheckInteractiveActivity(tx, interactive.Scope{SessionID: ref.SessionID, ExecutionID: ref.ExecutionID, OwnerID: ref.OwnerID, TeamID: ref.TeamID, Fence: ref.Fence}) != nil {
			return ErrDenied
		}
		frozen, e := model.CheckSessionEnvironment(tx, ref.SessionID, scope)
		if e != nil || frozen.Manifest.ModelAlias != pin.Alias {
			return ErrDenied
		}
		target, ok := a.binding.ModelAliases[pin.Alias]
		if !ok {
			return ErrDenied
		}
		now, e := capacity.Now(tx)
		if e != nil || !current.auth.pin.Live(now) {
			return ErrDenied
		}
		plan = inferencePlan{owner: scope.Owner, team: scope.Team, session: ref.SessionID, execution: ref.ExecutionID, connection: c.ID, generation: g.ID, revision: c.Revision, policyDigest: a.digest, alias: pin.Alias, target: target, expires: time.UnixMilli(current.auth.pin.ExpiresMillis).UTC(), now: now, approved: a}
		if !begin {
			return nil
		}
		// Native server discovery may happen before creation, but a paid
		// model request requires a positively bound native session for
		// this exact current interactive generation.
		var native model.InteractiveNativeSession
		if tx.Select("execution_id", "session_id", "owner_id", "team_id", "fence", "grant_generation", "state").Take(&native, "execution_id = ? AND session_id = ? AND owner_id = ? AND team_id = ? AND fence = ? AND grant_generation = ?", ref.ExecutionID, ref.SessionID, ref.OwnerID, ref.TeamID, ref.Fence, current.auth.pin.Generation).Error != nil || native.State != "bound" {
			return ErrDenied
		}

		for _, c := range authorized.canaries {
			plan.canaries = append(plan.canaries, string(c))
		}
		connection, generation := c.ID, g.ID
		attempt = model.InferenceAttempt{ID: uuid.New(), OwnerID: plan.owner, TeamID: plan.team, SessionID: plan.session, ExecutionID: plan.execution, ModelAlias: plan.alias, State: "authorized", StartedAt: now, ConnectionID: &connection, ConnectionRevision: plan.revision, GenerationID: &generation, PolicyDigest: plan.policyDigest, GatewayAudienceDigest: digestKey(a.binding.Audience), GatewayUser: a.identity.Subject, GatewayTeam: a.identity.Team, GatewayTarget: target}
		return tx.Create(&attempt).Error
	})
	if e != nil {
		return inferencePlan{}, model.InferenceAttempt{}, e
	}
	return plan, attempt, nil
}

// The separate private listener exposes only the narrow inference API
// under the interactive-purpose certificate and bearer. No MCP, generic
// proxy, source transfer, ordinary ticket or controller operation.
func (b *Broker) newInteractiveInferenceHandler(verifier *interactiveWorkloadVerifier, keys *runtimegrant.RuntimeCapabilityKeyring) (http.Handler, error) {
	if b == nil || verifier == nil || keys == nil {
		return nil, ErrInvalid
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		proof, e := verifier.authenticate(r)
		if e != nil {
			proxyError(w, 401, "unauthorized", 0)
			return
		}
		if r.URL.IsAbs() || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values("Cookie")) != 0 || len(r.Header.Values("Proxy-Authorization")) != 0 || len(r.Header.Values("Upgrade")) != 0 {
			proxyError(w, 400, "invalid_request", 0)
			return
		}
		auth := r.Header.Values("Authorization")
		if len(auth) != 1 || !strings.HasPrefix(auth[0], "Bearer ") {
			proxyError(w, 401, "unauthorized", 0)
			return
		}
		bearer := strings.TrimPrefix(auth[0], "Bearer ")
		if _, e = grantDigest(bearer); e != nil {
			proxyError(w, 401, "unauthorized", 0)
			return
		}
		ctx, cancel := context.WithDeadline(r.Context(), minTime(time.Now().Add(maximumInferenceTime+10*time.Second), proof.certificateExpiresAt))
		defer cancel()
		r = r.WithContext(ctx)

		access := inferenceAccess{
			certificateExpiry: proof.certificateExpiresAt, pollTimeout: 5 * time.Second, discoveryTimeout: 20 * time.Second,
			check: func(ctx context.Context, alias string) (inferencePlan, error) {
				p, _, e := b.interactiveInference(ctx, keys, proof, bearer, alias, false, true)
				return p, e
			},
			checkLocal: func(ctx context.Context, alias string) (inferencePlan, error) {
				p, _, e := b.interactiveInference(ctx, keys, proof, bearer, alias, false, false)
				return p, e
			},
			begin: func(ctx context.Context, alias string) (inferencePlan, model.InferenceAttempt, error) {
				return b.interactiveInference(ctx, keys, proof, bearer, alias, true, true)
			},
		}
		switch {
		case r.Method == "GET" && r.URL.Path == "/v1/models":
			b.servePlanModels(w, r, access)
		case r.Method == "POST" && r.URL.Path == "/v1/chat/completions":
			media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if e != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Encoding") != "" && r.Header.Get("Content-Encoding") != "identity" {
				proxyError(w, 400, "invalid_request", 0)
				return
			}
			raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, chatBodyLimit))
			if e != nil {
				proxyError(w, 400, "invalid_request", 0)
				return
			}
			defer clear(raw)
			p, e := decodeChat(raw)
			if e != nil {
				proxyError(w, 400, "invalid_request", 0)
				return
			}
			if _, ok := w.(http.Flusher); !ok {
				proxyError(w, 503, "unavailable", 0)
				return
			}
			b.servePlanChat(w, r, access, p)
		default:
			proxyError(w, 404, "unsupported_route", 0)
		}
	}), nil
}

func (b *Broker) newInteractiveRuntimeHandler(verifier *interactiveWorkloadVerifier, keys *runtimegrant.RuntimeCapabilityKeyring, commands http.Handler) (http.Handler, error) {
	inference, e := b.newInteractiveInferenceHandler(verifier, keys)
	if e != nil || commands == nil {
		return nil, fmt.Errorf("private interactive runtime handler: %w", ErrInvalid)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models", "/v1/chat/completions":
			inference.ServeHTTP(w, r)
		default:
			commands.ServeHTTP(w, r)
		}
	}), nil
}
