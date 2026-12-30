package broker

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/nlstn/delegrove/backend/internal/interactive"
	wire "github.com/nlstn/delegrove/backend/internal/interactivewire"
)

// newRestoredInteractiveWorkloadHandler is a distinct, unmounted
// private listener for a positively declared restored input/workload.
// It deliberately does not serve native begin/bind, initial prompts,
// another suspension, ordinary grants or model inference. The same
// fixed typed protocol paths are used only with the distinct activated
// source/lineage guard, never a fallback to ordinary authorization.
func (b *Broker) newRestoredInteractiveWorkloadHandler(verifier *interactiveWorkloadVerifier, keys *resumeStageKeys) (http.Handler, error) {
	if b == nil || b.github == nil || verifier == nil || verifier.issuer == nil || keys == nil || keys.runtime == nil || keys.native == nil || keys.workspace == nil {
		return nil, ErrInvalid
	}
	transfer, e := b.newNativeResumeTransferHandler(verifier, keys)
	if e != nil {
		return nil, e
	}
	ack, e := b.newNativeResumeImportHandler(verifier, keys)
	if e != nil {
		return nil, e
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Transfer and ACK have their own bounded, authenticated body
		// contracts, and cannot select any generic runtime operation.
		switch r.URL.Path {
		case wire.NativeResumeTransferPath:
			transfer.ServeHTTP(w, r)
			return
		case wire.NativeResumeAckPath:
			ack.ServeHTTP(w, r)
			return
		}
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
		case wire.NativeResumeActivatePath:
			payload = &wire.NativeResumeAckReceipt{}
		case wire.NativeResumeOriginIdlePath:
			payload = &wire.OriginIdle{}
		case wire.NativeReadPath, wire.NativeAnchorPath, wire.FinishProbePath, wire.ClaimPath, wire.ClaimedMessagePath:
			payload = &wire.Empty{}
		case wire.NativeAdvancePath:
			payload = &wire.Advance{}
		case wire.FinishIdlePath:
			payload = &wire.FinishChallenge{}
		case wire.FinishAcceptPath:
			payload = &wire.FinishAcceptance{}
		case wire.CompletedPath:
			payload = &wire.Completed{}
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
		if r.ContentLength > wire.MaxBody {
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
		var runtimeID string
		switch r.URL.Path {
		case wire.NativeResumeActivatePath, wire.NativeReadPath:
			e = wire.DecodeCanonical(http.MaxBytesReader(w, r.Body, wire.MaxBody), payload)
		default:
			bound := wire.Bound{Request: payload}
			e = wire.DecodeCanonical(http.MaxBytesReader(w, r.Body, wire.MaxBody), &bound)
			if e == nil && !bound.Valid() {
				e = wire.ErrInvalid
			}
			runtimeID = bound.SessionID
		}
		valid := false
		switch p := payload.(type) {
		case *wire.NativeResumeAckReceipt:
			valid = p.Valid()
		case *wire.OriginIdle:
			valid = p.Valid()
		default:
			valid = validInteractivePayload(payload)
		}
		if e != nil || !valid {
			privateInteractiveFailure(w, 400, "invalid")
			return
		}
		deadline := minTime(time.Now().Add(privateInteractiveRequestTime), proof.certificateExpiresAt)
		ctx, cancel := context.WithDeadline(r.Context(), deadline)
		defer cancel()
		if receipt, ok := payload.(*wire.NativeResumeAckReceipt); ok {
			out, e := b.activateRestoredNative(ctx, keys, proof, bearer, *receipt)
			if e != nil || ctx.Err() != nil {
				restoredRuntimeFailure(w, e)
				return
			}
			privateInteractiveJSON(w, 200, out)
			return
		}
		var result any
		var check *wire.ClaimCheck
		e = b.withActivatedResumeRuntimeNativeChecked(ctx, keys, proof, bearer, func(j activatedResumeRuntimeNative, ng interactive.NativeGuard, canaries [][]byte) error {
			guard := j.BoundNativeGuard(ng, runtimeID)
			// Until the fresh origin-idle witness is committed, only
			// bound native reads and the exact witness itself are exposed.
			// No early command or event may occupy the imported origin.
			if r.URL.Path != wire.NativeReadPath && r.URL.Path != wire.NativeAnchorPath && r.URL.Path != wire.NativeResumeOriginIdlePath {
				view, err := j.NativeSession(ctx, ng)
				if err != nil || view == nil || view.Revision < 3 || view.RuntimeID != runtimeID {
					return interactive.ErrDenied
				}
			}
			switch p := payload.(type) {
			case *wire.Completed:
				v, err := j.AppendCompleted(ctx, guard, "assistant-message:"+p.MessageID, p.Parts, canaries)
				if err != nil {
					return err
				}
				result = wire.Appended{Sequence: v.Sequence, Duplicate: v.Duplicate}
			case *wire.Advance:
				v, err := j.AdvanceBoundNativeAnchor(ctx, ng, runtimeID, p.Journal())
				if err != nil {
					return err
				}
				result = wire.ProjectNative(v)
			case *wire.OriginIdle:
				v, err := j.ConfirmActivatedOriginIdle(ctx, ng, runtimeID, p.Journal())
				if err != nil {
					return err
				}
				result = wire.ProjectNative(v)
			case *wire.FinishChallenge:
				v, err := j.ObserveIdle(ctx, ng, runtimeID, p.Journal())
				if err != nil {
					return err
				}
				result = wire.ProjectFinishStatus(v)
			case *wire.FinishAcceptance:
				v, err := j.AcceptFinish(ctx, ng, runtimeID, p.Challenge.Journal(), p.ReadyID, p.RequestID)
				if err != nil {
					return err
				}
				result = wire.ProjectFinishStatus(v)
			case *wire.Empty:
				switch r.URL.Path {
				case wire.NativeReadPath, wire.NativeAnchorPath:
					v, err := j.NativeSession(ctx, ng)
					if err != nil {
						return err
					}
					if v == nil || (runtimeID != "" && v.RuntimeID != runtimeID) || v.Anchor == "" {
						return interactive.ErrDenied
					}
					projected := wire.ProjectNative(*v)
					if r.URL.Path == wire.NativeReadPath {
						result = wire.NativeState{Session: &projected}
					} else {
						result = projected
					}
				case wire.FinishProbePath:
					v, err := j.ProbeFinish(ctx, ng, runtimeID)
					if err != nil {
						return err
					}
					result = wire.ProjectFinishProbe(v)
				case wire.ClaimPath:
					v, err := j.ClaimCommand(ctx, guard, canaries)
					if err != nil {
						return err
					}
					out, err := wire.ProjectDelivery(v)
					if err != nil {
						return err
					}
					result = out
					if out.Command != nil {
						if m := out.Command.Message; m != nil {
							check = &wire.ClaimCheck{ID: m.ID, Kind: "message"}
						} else if p := out.Command.Permission; p != nil {
							check = &wire.ClaimCheck{ID: p.ID, Kind: "permission"}
						}
					}
				case wire.ClaimedMessagePath:
					v, err := j.ClaimedMessage(ctx, guard)
					if err != nil {
						return err
					}
					result = wire.ProjectClaimed(v)
				default:
					return wire.ErrInvalid
				}
			case *wire.ClaimCheck:
				check = p
				if p.Kind == "message" {
					e = j.CheckMessageClaim(ctx, guard, p.ID)
				} else {
					e = j.CheckPermissionClaim(ctx, guard, p.ID)
				}
				if e != nil {
					return e
				}
				result = wire.Empty{}
			case *wire.MessageReceipt:
				v, err := j.ObserveMessageAdmission(ctx, guard, p.ID, p.RuntimeMessageID, p.Text)
				if err != nil {
					return err
				}
				result = wire.ProjectStatus(v)
			case *wire.ReadRequest:
				q, err := interactive.QualifyReadPermission(p.RuntimeID, p.Action, p.Resources, canaries)
				if err != nil {
					return err
				}
				v, err := j.RegisterReadPermission(ctx, guard, q, canaries)
				if err != nil {
					return err
				}
				result = wire.Registered{ID: v.ID, State: v.State, ExpiresMillis: v.ExpiresMillis}
			case *wire.PermissionReceipt:
				q, err := interactive.QualifyReadPermission(p.Request.RuntimeID, p.Request.Action, p.Request.Resources, canaries)
				if err != nil {
					return err
				}
				v, err := j.ObservePermissionAdmission(ctx, guard, p.ID, p.PermissionID, q, p.Decision)
				if err != nil {
					return err
				}
				result = wire.ProjectStatus(v)
			default:
				return wire.ErrInvalid
			}
			return nil
		}, func(j activatedResumeRuntimeNative, ng interactive.NativeGuard, _ [][]byte) error {
			// Network reauthorization may consume the short claim
			// deadline. Check again under fresh exact local authority
			// before releasing plaintext or a positive action check.
			if check == nil {
				return nil
			}
			guard := j.BoundNativeGuard(ng, runtimeID)
			if check.Kind == "message" {
				return j.CheckMessageClaim(ctx, guard, check.ID)
			}
			return j.CheckPermissionClaim(ctx, guard, check.ID)
		})
		if e != nil || result == nil || ctx.Err() != nil {
			restoredRuntimeFailure(w, e)
			return
		}
		privateInteractiveJSON(w, 200, result)
	}), nil
}

// Bridge activation is intentionally not idempotent on a lost response:
// initialize and activation each commit their private proof, and a
// second attempt cannot create, renew or replay any part. The existing
// acknowledged transfer and fresh exact initialized proof are mandatory.
func (b *Broker) activateRestoredNative(ctx context.Context, keys *resumeStageKeys, proof interactiveWorkloadProof, bearer string, receipt wire.NativeResumeAckReceipt) (wire.NativeResumeActivated, error) {
	var zero wire.NativeResumeActivated
	if !receipt.Valid() {
		return zero, ErrDenied
	}
	init, e := b.initializeResumeHistory(ctx, keys, proof, bearer, receipt)
	if e != nil {
		return zero, e
	}
	activation, e := b.recordInitializedResumeActivation(ctx, keys, proof, bearer)
	if e != nil || activation.ExecutionID != init.ExecutionID || activation.DeliveryID != receipt.DeliveryID || activation.ImportTag != receipt.ImportTag || activation.OriginSequence != init.OriginSequence || activation.OriginCommandSequence != init.OriginCommandSequence {
		return zero, ErrDenied
	}
	var out wire.NativeResumeActivated
	e = b.withActivatedResumeRuntimeNative(ctx, keys, proof, bearer, func(j activatedResumeRuntimeNative, ng interactive.NativeGuard, _ [][]byte) error {
		v, err := j.NativeSession(ctx, ng)
		if err != nil || v == nil || v.CreationID != receipt.DeliveryID || v.LastEventSequence != init.OriginSequence || v.Revision != 2 {
			return ErrDenied
		}
		out = wire.NativeResumeActivated{Native: wire.ProjectNative(*v), OriginCommandSequence: init.OriginCommandSequence}
		return nil
	})
	if e != nil || !out.Valid() {
		return zero, ErrDenied
	}
	return out, nil
}

func restoredRuntimeFailure(w http.ResponseWriter, e error) {
	if e == nil || errors.Is(e, ErrDenied) {
		privateInteractiveFailure(w, 403, "denied")
		return
	}
	privateInteractiveJournalFailure(w, e)
}
