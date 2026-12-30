package broker

import (
	"context"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	wire "github.com/nlstn/delegrove/backend/internal/interactivewire"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

const nativeResumeChunk = 64 << 10

// newNativeResumeTransferHandler is a dedicated private, not-installed
// pre-import listener. It accepts no owner/session/old-scope selector.
// The actual new workload TLS leaf and purpose bearer determine the exact
// retained candidate and immutable one-use reservation.
func (b *Broker) newNativeResumeTransferHandler(verifier *interactiveWorkloadVerifier, keys *resumeStageKeys) (http.Handler, error) {
	if b == nil || verifier == nil || verifier.issuer == nil || keys == nil || keys.native == nil || keys.runtime == nil || keys.workspace == nil {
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
		if r.Method != http.MethodPost || r.URL.Path != wire.NativeResumeTransferPath {
			privateInteractiveFailure(w, 404, "unsupported")
			return
		}
		if r.URL.IsAbs() || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values("Content-Encoding")) != 0 || len(r.Header.Values("Cookie")) != 0 || len(r.Header.Values("Proxy-Authorization")) != 0 || len(r.TransferEncoding) != 0 || r.ContentLength != 2 || len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" || len(r.Header.Values("Accept")) != 1 || r.Header.Get("Accept") != wire.NativeResumeMediaType {
			privateInteractiveFailure(w, 400, "invalid")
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
		var empty wire.Empty
		if wire.DecodeCanonical(http.MaxBytesReader(w, r.Body, 2), &empty) != nil {
			privateInteractiveFailure(w, 400, "invalid")
			return
		}
		ctx, cancel := context.WithDeadline(r.Context(), minTime(time.Now().Add(privateInteractiveRequestTime), proof.certificateExpiresAt))
		defer cancel()
		candidate, reservation, e := b.reserveResumeNativeDelivery(ctx, keys, proof, bearer)
		if e != nil {
			privateInteractiveFailure(w, 403, "denied")
			return
		}
		defer candidate.clear()
		deliveryCtx, stop := context.WithDeadline(ctx, time.UnixMilli(reservation.ExpiresMillis))
		defer stop()
		header := wire.NativeResumeHeader{Binding: candidate.qualification.binding, InputDigest: reservation.InputDigest, DeliveryID: reservation.DeliveryID, DeliveryTag: reservation.DeliveryTag, RuntimeID: candidate.runtimeID, Anchor: candidate.anchor, ExportSHA256: candidate.sha256, ExportBytes: int64(len(candidate.raw)), ExpiresMillis: reservation.ExpiresMillis}
		prefix, headerSHA, length, e := wire.EncodeNativeResumePrefix(header)
		if e != nil {
			privateInteractiveFailure(w, 403, "denied")
			return
		}
		defer clear(prefix)
		// Each bounded write independently rechecks the exact immutable
		// current reservation, successor grant and retained source/history.
		// Actual upstream access was freshly verified by reservation; it is
		// reauthorized again before positive sender commit and footer.
		localGuard := func(sent *model.InteractiveResumeDeliverySent) error {
			if deliveryCtx.Err() != nil {
				return ErrDenied
			}
			return b.trustedTx(deliveryCtx, func(tx *gorm.DB) error {
				current, e := b.resumeRuntimeLocked(tx, keys, proof, bearer, "")
				if e != nil || current != candidate.qualification {
					return ErrDenied
				}
				if keys.native.CheckNativeResumeDeliveryInTransaction(tx, reservation, current.pin, current.modelPin) != nil {
					return ErrDenied
				}
				if sent != nil {
					return keys.native.CheckNativeResumeDeliverySentInTransaction(tx, reservation, *sent, current.pin, current.modelPin)
				}
				return nil
			})
		}
		controller := http.NewResponseController(w)
		if localGuard(nil) != nil || controller.SetWriteDeadline(time.UnixMilli(reservation.ExpiresMillis)) != nil {
			privateInteractiveFailure(w, 403, "denied")
			return
		}
		w.Header().Set("Content-Type", wire.NativeResumeMediaType)
		w.Header().Set("Content-Length", strconv.FormatInt(length, 10))
		w.WriteHeader(http.StatusOK)
		// Once headers are committed, a failure is a truncated transfer,
		// never a JSON success/error body or a retry. The spent reservation
		// remains durable and the receiver requires the final footer.
		write := func(data []byte) error {
			if localGuard(nil) != nil {
				return ErrDenied
			}
			n, e := w.Write(data)
			if e != nil {
				return e
			}
			if n != len(data) {
				return io.ErrShortWrite
			}
			if deliveryCtx.Err() != nil {
				return ErrDenied
			}
			return nil
		}
		if write(prefix) != nil {
			panic(http.ErrAbortHandler)
		}
		for offset := 0; offset < len(candidate.raw); {
			end := min(len(candidate.raw), offset+nativeResumeChunk)
			if write(candidate.raw[offset:end]) != nil {
				panic(http.ErrAbortHandler)
			}
			offset = end
		}
		// Ensure the complete body has been handed to the HTTP transport
		// before persisting a positive sender witness. An ambiguous flush
		// must not create one. No final footer has been written.
		if controller.Flush() != nil || deliveryCtx.Err() != nil {
			panic(http.ErrAbortHandler)
		}
		var sent model.InteractiveResumeDeliverySent
		expected, e := b.withQualifiedResumeRuntime(deliveryCtx, keys, proof, bearer, func(wanted resumeRuntimeQualification, token string) error {
			if wanted != candidate.qualification {
				return ErrDenied
			}
			return b.trustedTx(deliveryCtx, func(tx *gorm.DB) error {
				current, e := b.resumeRuntimeLocked(tx, keys, proof, bearer, token)
				if e != nil || current != wanted {
					return ErrDenied
				}
				sent, e = keys.native.MarkNativeResumeDeliverySentInTransaction(tx, reservation, current.pin, current.modelPin, headerSHA)
				return e
			})
		})
		if e != nil || expected != candidate.qualification || sent.DeliveryID != reservation.DeliveryID || localGuard(&sent) != nil {
			panic(http.ErrAbortHandler)
		}
		footer, e := wire.EncodeNativeResumeFooter(header, wire.NativeResumeFooter{ConfirmByMillis: sent.ConfirmByMillis, SentTag: sent.SentTag})
		if e != nil {
			panic(http.ErrAbortHandler)
		}
		defer clear(footer)
		// This is the only place the keyed final footer leaves control; a
		// positive sender row alone is not receipt/import acknowledgement.
		n, e := w.Write(footer)
		if e != nil || n != len(footer) || controller.Flush() != nil {
			panic(http.ErrAbortHandler)
		}
	}), nil
}
