package broker

import (
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/capacity"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

// Discovery may be needed by the pinned OpenCode import before a durable
// activation. Select one phase from persistent evidence, never by trying
// a more permissive authorization on error. No provider secret or model
// gateway is used for discovery.
func (b *Broker) restoredDiscovery(ctx context.Context, keys *resumeStageKeys, proof interactiveWorkloadProof, bearer string) (string, error) {
	modeFor := func(tx *gorm.DB) (resumeRuntimeCheckMode, error) {
		var activated, cursor int64
		if tx.Model(&model.InteractiveResumeActivationProof{}).Where("execution_id = ?", proof.executionID).Count(&activated).Error != nil ||
			tx.Model(&model.InteractiveCursor{}).Where("execution_id = ?", proof.executionID).Count(&cursor).Error != nil || activated > 1 || cursor > 1 || activated > cursor {
			return 0, ErrDenied
		}
		if activated == 1 {
			return resumeActivated, nil
		}
		if cursor == 1 {
			return resumeInitialized, nil
		}
		return resumeBeforeImport, nil
	}
	var mode resumeRuntimeCheckMode
	err := b.trustedTx(ctx, func(tx *gorm.DB) error {
		var err error
		mode, err = modeFor(tx)
		return err
	})
	if err != nil {
		return "", ErrDenied
	}
	q, err := b.withResumeRuntimeMode(ctx, keys, proof, bearer, nil, mode)
	if err != nil {
		return "", ErrDenied
	}
	err = b.trustedTx(ctx, func(tx *gorm.DB) error {
		m, e := modeFor(tx)
		if e != nil || m != mode {
			return ErrDenied
		}
		current, e := b.resumeRuntimeModeLocked(tx, keys, proof, bearer, "", nil, nil, mode)
		if e != nil || current != q || !current.modelPin.Valid() {
			return ErrDenied
		}
		return nil
	})
	if err != nil {
		return "", ErrDenied
	}
	return q.modelPin.Alias, nil
}

// Activated successor spending is a separate private qualification. A
// verified current owner message is required even for local rechecks;
// an old cursor, initial message or mere restore activation never pays.
func (b *Broker) restoredInference(ctx context.Context, keys *resumeStageKeys, proof interactiveWorkloadProof, bearer, alias string, begin, fresh bool) (inferencePlan, model.InferenceAttempt, error) {
	var plan inferencePlan
	var attempt model.InferenceAttempt
	var authorized activatedResumeQualification
	var canaries [][]byte
	defer func() { clearResumeCanaries(canaries) }()
	var e error
	if begin || fresh {
		if begin {
			authorized, e = b.qualifyActivatedResumeRuntimeCanaries(ctx, keys, proof, bearer, &canaries)
		} else {
			authorized, e = b.qualifyActivatedResumeRuntime(ctx, keys, proof, bearer)
		}
		if e != nil {
			return plan, attempt, ErrDenied
		}
	}
	e = b.trustedTx(ctx, func(tx *gorm.DB) error {
		current, err := b.resumeRuntimeModeLocked(tx, keys, proof, bearer, "", nil, nil, resumeActivated)
		if err != nil || (begin || fresh) && current != authorized.resumeRuntimeQualification {
			return ErrDenied
		}
		command, err := keys.native.CheckActivatedResumeInferenceInTransaction(tx, current.pin, current.modelPin)
		if err != nil {
			return ErrDenied
		}
		pin := current.modelPin
		if !pin.Valid() || alias == "" || alias != pin.Alias {
			return ErrDenied
		}
		scope := current.destination.scope
		var c model.Connection
		if tx.Take(&c, "id = ? AND owner_id = ? AND team_id = ?", pin.ConnectionID, scope.Owner, scope.Team).Error != nil {
			return ErrDenied
		}
		c, g, a, err := b.loadActive(tx, scope, c.Name)
		if err != nil || c.ID != pin.ConnectionID || c.Revision != pin.ConnectionRevision || g.ID != pin.GenerationID || a.digest != pin.PolicyDigest || a.binding.Provider != "litellm" {
			return ErrDenied
		}
		ref := current.pin.Binding.Scope
		frozen, err := model.CheckSessionEnvironment(tx, ref.SessionID, scope)
		target, allowed := a.binding.ModelAliases[pin.Alias]
		if err != nil || frozen.Manifest.ModelAlias != pin.Alias || !allowed {
			return ErrDenied
		}
		now, err := capacity.Now(tx)
		if err != nil || !current.pin.Live(now) {
			return ErrDenied
		}
		plan = inferencePlan{owner: scope.Owner, team: scope.Team, session: ref.SessionID, execution: ref.ExecutionID, connection: c.ID, generation: g.ID, resumeCommand: command, revision: c.Revision, policyDigest: a.digest, alias: pin.Alias, target: target, expires: time.UnixMilli(current.pin.ExpiresMillis).UTC(), now: now, approved: a}
		if !begin {
			return nil
		}
		for _, c := range canaries {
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

func (b *Broker) newRestoredInteractiveInferenceHandler(verifier *interactiveWorkloadVerifier, keys *resumeStageKeys) (http.Handler, error) {
	if b == nil || b.github == nil || verifier == nil || verifier.issuer == nil || keys == nil || keys.runtime == nil || keys.native == nil || keys.workspace == nil {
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
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/models":
			if r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Header.Values("Content-Encoding")) != 0 {
				proxyError(w, 400, "invalid_request", 0)
				return
			}
			work, stop := context.WithTimeout(ctx, 20*time.Second)
			defer stop()
			alias, e := b.restoredDiscovery(work, keys, proof, bearer)
			if e != nil {
				authError(w, e)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": []map[string]any{{"id": alias, "object": "model", "created": 0, "owned_by": "delegrove"}}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/chat/completions":
			media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if e != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Encoding") != "" && r.Header.Get("Content-Encoding") != "identity" {
				proxyError(w, 400, "invalid_request", 0)
				return
			}
			raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, chatBodyLimit))
			defer clear(raw)
			if e != nil {
				proxyError(w, 400, "invalid_request", 0)
				return
			}
			p, e := decodeChat(raw)
			if e != nil {
				proxyError(w, 400, "invalid_request", 0)
				return
			}
			if _, ok := w.(http.Flusher); !ok {
				proxyError(w, 503, "unavailable", 0)
				return
			}
			access := inferenceAccess{certificateExpiry: proof.certificateExpiresAt, pollTimeout: 5 * time.Second,
				check: func(ctx context.Context, alias string) (inferencePlan, error) {
					p, _, e := b.restoredInference(ctx, keys, proof, bearer, alias, false, true)
					return p, e
				},
				checkLocal: func(ctx context.Context, alias string) (inferencePlan, error) {
					p, _, e := b.restoredInference(ctx, keys, proof, bearer, alias, false, false)
					return p, e
				},
				begin: func(ctx context.Context, alias string) (inferencePlan, model.InferenceAttempt, error) {
					return b.restoredInference(ctx, keys, proof, bearer, alias, true, true)
				},
			}
			b.servePlanChat(w, r, access, p)
		default:
			proxyError(w, 404, "unsupported_route", 0)
		}
	}), nil
}

// Only the distinct positively declared restored runtime handler exposes
// discovery and restored model activity. Ordinary routes never fall back.
func (b *Broker) newRestoredInteractiveRuntimeHandler(verifier *interactiveWorkloadVerifier, keys *resumeStageKeys) (http.Handler, error) {
	commands, e := b.newRestoredInteractiveWorkloadHandler(verifier, keys)
	if e != nil {
		return nil, e
	}
	inference, e := b.newRestoredInteractiveInferenceHandler(verifier, keys)
	if e != nil {
		return nil, e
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
