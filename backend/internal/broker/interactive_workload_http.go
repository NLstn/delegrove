package broker

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/nlstn/delegrove/backend/internal/interactive"
	wire "github.com/nlstn/delegrove/backend/internal/interactivewire"
	"github.com/nlstn/delegrove/backend/internal/runtimegrant"
)

const privateInteractiveRequestTime = 75 * time.Second

// newInteractiveWorkloadHandler is a fixed private protocol on the
// dedicated interactive workload listener only. It is not a public API,
// ordinary inference/MCP listener, general OpenCode proxy, or deployment.
// The journal is created from this control broker's exact DB, not a
// caller-selected database or asserted workload scope.
func (b *Broker) newInteractiveWorkloadHandler(verifier *interactiveWorkloadVerifier, keys *runtimegrant.RuntimeCapabilityKeyring, eventKeys *interactive.Keyring) (http.Handler, error) {
	if b == nil || b.github == nil || verifier == nil || verifier.issuer == nil || keys == nil || eventKeys == nil {
		return nil, ErrInvalid
	}
	journal, e := interactive.NewJournal(b.db, eventKeys)
	if e != nil {
		return nil, ErrInvalid
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		proof, e := verifier.authenticate(r)
		if e != nil {
			privateInteractiveFailure(w, 401, "unauthorized")
			return
		}
		if r.URL.IsAbs() || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values("Content-Encoding")) != 0 ||
			len(r.Header.Values("Cookie")) != 0 || len(r.Header.Values("Proxy-Authorization")) != 0 || len(r.TransferEncoding) != 0 {
			privateInteractiveFailure(w, 400, "invalid")
			return
		}
		if r.Method != http.MethodPost {
			privateInteractiveFailure(w, 404, "unsupported")
			return
		}
		var payload any
		switch r.URL.Path {
		case wire.NativeBeginPath, wire.NativeReadPath, wire.NativeAnchorPath, wire.FinishProbePath, wire.SuspendProbePath:
			payload = &wire.Empty{}
		case wire.NativeBindPath:
			payload = &wire.Binding{}
		case wire.NativeAdvancePath:
			payload = &wire.Advance{}
		case wire.FinishIdlePath:
			payload = &wire.FinishChallenge{}
		case wire.FinishAcceptPath:
			payload = &wire.FinishAcceptance{}
		case wire.SuspendStopPath:
			payload = &wire.SuspendStopRequest{}
		case wire.SuspendCapturePath:
			capture := &wire.SuspendCapture{}
			defer func() { clear(capture.Export) }()
			payload = capture
		case wire.CompletedPath:
			payload = &wire.Completed{}
		case wire.InitialMessagePath, wire.ClaimPath, wire.ClaimedMessagePath:
			payload = &wire.Empty{}
		case wire.CheckClaimPath:
			payload = &wire.ClaimCheck{}
		case wire.MessageReceiptPath:
			payload = &wire.MessageReceipt{}
		case wire.PermissionPath:
			payload = &wire.ReadRequest{}
		case wire.PermissionReceiptPath:
			payload = &wire.PermissionReceipt{}
		default:
			privateInteractiveFailure(w, 404, "unsupported")
			return
		}
		if values := r.Header.Values("Content-Type"); len(values) != 1 || values[0] != "application/json" {
			privateInteractiveFailure(w, 415, "invalid")
			return
		}
		if r.ContentLength < 2 {
			privateInteractiveFailure(w, 400, "invalid")
			return
		}
		bodyLimit := wire.MaxBody
		if r.URL.Path == wire.SuspendCapturePath {
			bodyLimit = wire.MaxCaptureBody
		}
		if r.ContentLength > int64(bodyLimit) {
			privateInteractiveFailure(w, 413, "invalid")
			return
		}
		auth := r.Header.Values("Authorization")
		if len(auth) != 1 || !strings.HasPrefix(auth[0], "Bearer ") {
			privateInteractiveFailure(w, 401, "unauthorized")
			return
		}
		bearer := strings.TrimPrefix(auth[0], "Bearer ")
		if _, e = grantDigest(bearer); e != nil {
			privateInteractiveFailure(w, 401, "unauthorized")
			return
		}
		// Canonical encoded requests: no duplicate fields, alternate
		// casing, arbitrary tool arguments or supplied tenant scope.
		var runtimeID string
		switch r.URL.Path {
		case wire.NativeBeginPath, wire.NativeReadPath, wire.NativeBindPath:
			e = wire.DecodeCanonical(http.MaxBytesReader(w, r.Body, wire.MaxBody), payload)
		default:
			bound := wire.Bound{Request: payload}
			if r.URL.Path == wire.SuspendCapturePath {
				e = wire.DecodeCaptureCanonical(http.MaxBytesReader(w, r.Body, int64(bodyLimit)), &bound)
			} else {
				e = wire.DecodeCanonical(http.MaxBytesReader(w, r.Body, wire.MaxBody), &bound)
			}
			if e == nil && !bound.Valid() {
				e = wire.ErrInvalid
			}
			runtimeID = bound.SessionID
		}
		if e != nil || !validInteractivePayload(payload) {
			privateInteractiveFailure(w, 400, "invalid")
			return
		}
		deadline := time.Now().Add(privateInteractiveRequestTime)
		if proof.certificateExpiresAt.Before(deadline) {
			deadline = proof.certificateExpiresAt
		}
		ctx, cancel := context.WithDeadline(r.Context(), deadline)
		defer cancel()
		authorized, e := b.authorizeInteractiveSource(ctx, keys, proof, bearer)
		if e != nil {
			privateInteractiveFailure(w, 403, "denied")
			return
		}
		defer authorized.clear()
		nativeGuard := func(a interactiveSourceAuthorization) interactive.NativeGuard {
			live := b.interactiveJournalGuard(a, keys, proof, bearer)
			return func(tx *gorm.DB) (interactive.NativeScope, error) {
				scope, e := live(tx)
				return interactive.NativeScope{Scope: scope, Generation: a.pin.Generation}, e
			}
		}
		ng := nativeGuard(authorized.auth)
		guard := journal.BoundNativeGuard(ng, runtimeID, r.URL.Path == wire.CompletedPath || r.URL.Path == wire.PermissionPath || r.URL.Path == wire.PermissionReceiptPath)
		var result any
		switch p := payload.(type) {
		case *wire.Completed:
			var appended interactive.AppendResult
			appended, e = journal.AppendCompleted(ctx, guard, "assistant-message:"+p.MessageID, p.Parts, authorized.canaries)
			if e == nil {
				result = wire.Appended{Sequence: appended.Sequence, Duplicate: appended.Duplicate}
			}
		case *wire.Binding:
			var v interactive.NativeSessionView
			v, e = journal.BindNativeSession(ctx, ng, p.ID, p.SessionID)
			if e == nil {
				result = wire.ProjectNative(v)
			}
		case *wire.FinishChallenge:
			var v interactive.FinishStatus
			v, e = journal.ObserveIdle(ctx, ng, runtimeID, p.Journal())
			if e == nil {
				result = wire.ProjectFinishStatus(v)
			}
		case *wire.SuspendCapture:
			var v interactive.SuspendCaptureReceipt
			v, e = journal.CaptureSuspendCheckpoint(ctx, ng, runtimeID, p.RequestID, p.CheckpointID, p.Export, authorized.canaries)
			if e == nil {
				result = wire.ProjectSuspendCapture(v)
			}
		case *wire.SuspendStopRequest:
			var v interactive.SuspendStopAuthorization
			v, e = journal.AuthorizeSuspendStop(ctx, ng, runtimeID, p.RequestID, p.Capture.Journal(), p.Challenge.Journal(), authorized.canaries)
			if e == nil {
				result = wire.ProjectSuspendStop(v)
			}
		case *wire.FinishAcceptance:
			var v interactive.FinishStatus
			v, e = journal.AcceptFinish(ctx, ng, runtimeID, p.Challenge.Journal(), p.ReadyID, p.RequestID)
			if e == nil {
				result = wire.ProjectFinishStatus(v)
			}
		case *wire.Advance:
			var v interactive.NativeSessionView
			v, e = journal.AdvanceBoundNativeAnchor(ctx, ng, runtimeID, p.Journal())
			if e == nil {
				result = wire.ProjectNative(v)
			}
		case *wire.Empty:
			if r.URL.Path == wire.NativeBeginPath {
				var id uuid.UUID
				id, e = journal.BeginNativeSession(ctx, ng)
				result = wire.Creation{ID: id}
			} else if r.URL.Path == wire.NativeReadPath {
				var v *interactive.NativeSessionView
				v, e = journal.NativeSession(ctx, ng)
				var state wire.NativeState
				if v != nil {
					projected := wire.ProjectNative(*v)
					state.Session = &projected
				}
				result = state
			} else if r.URL.Path == wire.SuspendProbePath {
				var v *interactive.SuspendProbe
				v, e = journal.ProbeSuspend(ctx, ng, runtimeID)
				if e == nil {
					result = wire.ProjectSuspendProbe(v)
				}
			} else if r.URL.Path == wire.FinishProbePath {
				var v *interactive.FinishProbe
				v, e = journal.ProbeFinish(ctx, ng, runtimeID)
				if e == nil {
					result = wire.ProjectFinishProbe(v)
				}
			} else if r.URL.Path == wire.NativeAnchorPath {
				var v interactive.NativeSessionView
				v, e = journal.EnsureNativeAnchor(ctx, ng, runtimeID)
				if e == nil {
					result = wire.ProjectNative(v)
				}
			} else if r.URL.Path == wire.InitialMessagePath {
				var status interactive.MessageStatus
				status, e = journal.AdmitInitialMessage(ctx, interactiveInitialGuard(guard, authorized.auth))
				if e == nil {
					result = wire.ProjectStatus(status)
				}
			} else if r.URL.Path == wire.ClaimPath {
				var command *interactive.CommandDelivery
				command, e = journal.ClaimCommand(ctx, guard, authorized.canaries)
				if e == nil {
					result, e = wire.ProjectDelivery(command)
				}
			} else {
				var claimed *interactive.ClaimedMessageRef
				claimed, e = journal.ClaimedMessage(ctx, guard)
				if e == nil {
					result = wire.ProjectClaimed(claimed)
				}
			}
		case *wire.ClaimCheck:
			e = journal.CheckClaim(ctx, guard, p.ID, p.Kind)
			result = wire.Empty{}
		case *wire.MessageReceipt:
			var status interactive.MessageStatus
			status, e = journal.ObserveMessageAdmission(ctx, guard, p.ID, p.RuntimeMessageID, p.Text)
			if e == nil {
				result = wire.ProjectStatus(status)
			}
		case *wire.ReadRequest:
			var q interactive.ReadPermission
			q, e = interactive.QualifyReadPermission(p.RuntimeID, p.Action, p.Resources, authorized.canaries)
			if e == nil {
				var registered interactive.PermissionView
				registered, e = journal.RegisterReadPermission(ctx, guard, q, authorized.canaries)
				if e == nil {
					result = wire.Registered{ID: registered.ID, State: registered.State, ExpiresMillis: registered.ExpiresMillis}
				}
			}
		case *wire.PermissionReceipt:
			var q interactive.ReadPermission
			q, e = interactive.QualifyReadPermission(p.Request.RuntimeID, p.Request.Action, p.Request.Resources, authorized.canaries)
			if e == nil {
				var status interactive.MessageStatus
				status, e = journal.ObservePermissionAdmission(ctx, guard, p.ID, p.PermissionID, q, p.Decision)
				if e == nil {
					result = wire.ProjectStatus(status)
				}
			}
		default:
			e = wire.ErrInvalid
		}
		if e != nil {
			privateInteractiveJournalFailure(w, e)
			return
		}
		// Recheck independent current upstream access immediately before
		// any response. If access changes after the durable claim but
		// before response delivery, return no plaintext. It remains
		// ambiguous (never reset or redeliver).
		current, e := b.authorizeInteractiveSource(ctx, keys, proof, bearer)
		defer current.clear()
		if e != nil || current.auth != authorized.auth || ctx.Err() != nil {
			privateInteractiveFailure(w, 403, "denied")
			return
		}
		// Network authorization can consume the short command deadline.
		// Never deliver an expired or no-longer-current plaintext claim,
		// nor return a stale positive pre-action check.
		var check *wire.ClaimCheck
		if claimed, ok := result.(wire.ClaimResponse); ok && claimed.Command != nil {
			if m := claimed.Command.Message; m != nil {
				check = &wire.ClaimCheck{ID: m.ID, Kind: "message"}
			} else if p := claimed.Command.Permission; p != nil {
				check = &wire.ClaimCheck{ID: p.ID, Kind: "permission"}
			}
		} else if p, ok := payload.(*wire.ClaimCheck); ok {
			check = p
		}
		if check != nil && journal.CheckClaim(ctx, journal.BoundNativeGuard(nativeGuard(current.auth), runtimeID, false), check.ID, check.Kind) != nil {
			privateInteractiveFailure(w, 403, "denied")
			return
		}
		// The provider recheck can consume the short stop window. Reopen
		// the exact immutable proof under the fresh live authorization,
		// including candidate integrity; never send a stale positive grant.
		if request, ok := payload.(*wire.SuspendStopRequest); ok {
			fresh, err := journal.AuthorizeSuspendStop(ctx, nativeGuard(current.auth), runtimeID, request.RequestID, request.Capture.Journal(), request.Challenge.Journal(), current.canaries)
			original, ok := result.(wire.SuspendStopAuthorization)
			if err != nil || !ok || wire.ProjectSuspendStop(fresh) != original || time.Now().UnixMilli() >= original.StopByMillis {
				privateInteractiveFailure(w, 403, "denied")
				return
			}
		}
		privateInteractiveJSON(w, 200, result)
	}), nil
}

func validInteractivePayload(p any) bool {
	switch v := p.(type) {
	case *wire.Binding:
		return v.Valid()
	case *wire.FinishChallenge:
		return v.Valid()
	case *wire.FinishAcceptance:
		return v.Valid()
	case *wire.SuspendCapture:
		return v.Valid()
	case *wire.SuspendStopRequest:
		return v.Valid()
	case *wire.Advance:
		return v.Revision >= 2 && len(v.Receipts) <= 32
	case *wire.Completed:
		return v.Valid()
	case *wire.Empty:
		return true
	case *wire.ClaimCheck:
		return v.Valid()
	case *wire.MessageReceipt:
		return v.ID != uuid.Nil && v.RuntimeMessageID != "" && len(v.Text) > 0 && len(v.Text) <= interactive.TextLimit
	case *wire.ReadRequest:
		return v.Action == "read" && len(v.Resources) > 0 && len(v.Resources) <= 16 && len(v.RuntimeID) > 0 && len(v.RuntimeID) <= 128
	case *wire.PermissionReceipt:
		return v.ID != uuid.Nil && v.PermissionID != uuid.Nil && (v.Decision == "once" || v.Decision == "reject") && validInteractivePayload(&v.Request)
	default:
		return false
	}
}

func privateInteractiveJournalFailure(w http.ResponseWriter, e error) {
	switch {
	case errors.Is(e, wire.ErrInvalid):
		privateInteractiveFailure(w, 400, "invalid")
	case errors.Is(e, interactive.ErrDenied):
		privateInteractiveFailure(w, 403, "denied")
	case errors.Is(e, interactive.ErrAmbiguous):
		privateInteractiveFailure(w, 409, "ambiguous")
	case errors.Is(e, interactive.ErrConflict):
		privateInteractiveFailure(w, 409, "conflict")
	case errors.Is(e, interactive.ErrCapacity):
		privateInteractiveFailure(w, 429, "capacity")
	default:
		privateInteractiveFailure(w, 503, "unavailable")
	}
}
func privateInteractiveFailure(w http.ResponseWriter, status int, code string) {
	privateInteractiveJSON(w, status, wire.Failure{Code: code})
}
func privateInteractiveJSON(w http.ResponseWriter, status int, v any) {
	raw, e := json.Marshal(v)
	if e != nil || len(raw) > wire.MaxBody {
		clear(raw)
		raw = []byte(`{"code":"unavailable"}`)
		status = 503
	}
	defer clear(raw)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

// newInteractiveWorkloadServer returns a separate bounded mTLS server;
// it does not bind or expose it. The operator must select an explicit
// private numeric address and dedicated server certificate. Client roots
// include only the independently designated interactive issuer.
func (b *Broker) newInteractiveWorkloadServer(addr string, identity tls.Certificate, verifier *interactiveWorkloadVerifier, keys *runtimegrant.RuntimeCapabilityKeyring, eventKeys *interactive.Keyring) (*http.Server, error) {
	h, e := b.newInteractiveWorkloadHandler(verifier, keys, eventKeys)
	if e != nil {
		return nil, e
	}
	h, e = b.newInteractiveRuntimeHandler(verifier, keys, h)
	if e != nil {
		return nil, e
	}
	return privateInteractiveRuntimeServer(addr, identity, verifier, h)
}
func (b *Broker) newResumeCapableInteractiveWorkloadServer(addr string, identity tls.Certificate, verifier *interactiveWorkloadVerifier, keys *resumeStageKeys) (*http.Server, error) {
	h, e := b.newResumeCapableInteractiveRuntimeHandler(verifier, keys)
	if e != nil {
		return nil, e
	}
	return privateInteractiveRuntimeServer(addr, identity, verifier, h)
}
func privateInteractiveRuntimeServer(addr string, identity tls.Certificate, verifier *interactiveWorkloadVerifier, h http.Handler) (*http.Server, error) {
	if verifier == nil || verifier.issuer == nil || h == nil {
		return nil, ErrInvalid
	}
	host, port, e := net.SplitHostPort(addr)
	n, pe := strconv.Atoi(port)
	ip := net.ParseIP(host)
	if e != nil || pe != nil || ip == nil || (!ip.IsPrivate() && !ip.IsLoopback()) || n < 0 || n > 65535 || len(identity.Certificate) == 0 || identity.PrivateKey == nil {
		return nil, ErrInvalid
	}
	roots := x509.NewCertPool()
	roots.AddCert(verifier.issuer)
	return &http.Server{Addr: addr, Handler: h, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{identity}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots},
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: maximumInferenceTime + 10*time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}, nil
}
