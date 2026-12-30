package broker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	"github.com/nlstn/delegrove/backend/internal/interactive"
	wire "github.com/nlstn/delegrove/backend/internal/interactivewire"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

// acceptNativeResumeImport checks the exact positive sender proof and
// current live successor, independently compares the observed new native
// export against the encrypted old checkpoint, and records only an
// immutable tagged import witness. It creates no native binding,
// segment cursor, prompt, permission or inference authority.
func (b *Broker) acceptNativeResumeImport(ctx context.Context, keys *resumeStageKeys, proof interactiveWorkloadProof, bearer string, ack wire.NativeResumeAck) (wire.NativeResumeAckReceipt, error) {
	var zero wire.NativeResumeAckReceipt
	if !ack.Valid() {
		return zero, ErrDenied
	}
	prefix, headerSHA, _, e := wire.EncodeNativeResumePrefix(ack.Header)
	clear(prefix)
	if e != nil {
		return zero, ErrDenied
	}
	reExportSHA := sha256.Sum256(ack.ReExport)
	var delivery model.InteractiveResumeDelivery
	var sent model.InteractiveResumeDeliverySent
	var imported model.InteractiveResumeImportProof
	expected, e := b.withQualifiedResumeRuntime(ctx, keys, proof, bearer, func(wanted resumeRuntimeQualification, token string) error {
		if ack.Header.Binding != wanted.binding || ack.Header.InputDigest != wanted.pin.Binding.InputDigest {
			return ErrDenied
		}
		return b.trustedTx(ctx, func(tx *gorm.DB) error {
			if tx.Take(&delivery, "execution_id = ?", wanted.pin.Binding.Scope.ExecutionID).Error != nil || tx.Take(&sent, "execution_id = ?", wanted.pin.Binding.Scope.ExecutionID).Error != nil {
				return ErrDenied
			}
			if delivery.DeliveryID != ack.Header.DeliveryID || delivery.DeliveryTag != ack.Header.DeliveryTag || delivery.WireBytes != ack.Header.ExportBytes || delivery.WireSHA256 != ack.Header.ExportSHA256 || delivery.ExpiresMillis != ack.Header.ExpiresMillis || sent.HeaderSHA256 != headerSHA || sent.SentTag != ack.Footer.SentTag || sent.ConfirmByMillis != ack.Footer.ConfirmByMillis || keys.native.CheckNativeResumeDeliverySentInTransaction(tx, delivery, sent, wanted.pin, wanted.modelPin) != nil {
				return ErrDenied
			}
			visited := false
			current, e := b.resumeRuntimeWithExportLocked(tx, keys, proof, bearer, token, func(native interactive.StoppedSuspendEvidence, runtimeID, anchor string, canonical []byte) error {
				digest := sha256.Sum256(canonical)
				if native != wanted.predecessor.native || runtimeID != ack.Header.RuntimeID || anchor != ack.Header.Anchor || int64(len(canonical)) != ack.Header.ExportBytes || hex.EncodeToString(digest[:]) != ack.Header.ExportSHA256 {
					return ErrDenied
				}
				visited = true
				return nil
			}, ack.ReExport)
			if e != nil || current != wanted || !visited {
				return ErrDenied
			}
			imported, e = keys.native.RecordNativeResumeImportInTransaction(tx, delivery, sent, current.predecessor.native, current.pin, current.modelPin, hex.EncodeToString(reExportSHA[:]), int64(len(ack.ReExport)))
			return e
		})
	})
	if e == nil {
		e = b.trustedTx(ctx, func(tx *gorm.DB) error {
			current, err := b.resumeRuntimeLocked(tx, keys, proof, bearer, "")
			if err != nil || current != expected {
				return ErrDenied
			}
			return keys.native.CheckNativeResumeImportProofInTransaction(tx, delivery, sent, imported, current.pin, current.modelPin)
		})
	}
	if e != nil || ctx.Err() != nil {
		return zero, ErrDenied
	}
	receipt := wire.NativeResumeAckReceipt{DeliveryID: imported.DeliveryID, ImportTag: imported.ImportTag, ImportedMillis: imported.ImportedMillis}
	if !receipt.ValidFor(ack) {
		return zero, ErrDenied
	}
	return receipt, nil
}

// newNativeResumeImportHandler is separate from the installed ordinary
// native/command/inference handlers. It is not mounted until the complete
// isolated resume lifecycle is qualified.
func (b *Broker) newNativeResumeImportHandler(verifier *interactiveWorkloadVerifier, keys *resumeStageKeys) (http.Handler, error) {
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
		if r.Method != http.MethodPost || r.URL.Path != wire.NativeResumeAckPath {
			privateInteractiveFailure(w, 404, "unsupported")
			return
		}
		if r.URL.IsAbs() || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values("Content-Encoding")) != 0 || len(r.Header.Values("Cookie")) != 0 || len(r.Header.Values("Proxy-Authorization")) != 0 || len(r.TransferEncoding) != 0 || r.ContentLength < 2 || r.ContentLength > wire.MaxNativeResumeAckBody || len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" || len(r.Header.Values("Accept")) != 1 || r.Header.Get("Accept") != "application/json" {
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
		var ack wire.NativeResumeAck
		defer func() { clear(ack.ReExport) }()
		if wire.DecodeNativeResumeAckCanonical(http.MaxBytesReader(w, r.Body, wire.MaxNativeResumeAckBody), &ack) != nil {
			privateInteractiveFailure(w, 400, "invalid")
			return
		}
		deadline := minTime(minTime(time.Now().Add(privateInteractiveRequestTime), proof.certificateExpiresAt), time.UnixMilli(ack.Footer.ConfirmByMillis))
		ctx, cancel := context.WithDeadline(r.Context(), deadline)
		defer cancel()
		receipt, e := b.acceptNativeResumeImport(ctx, keys, proof, bearer, ack)
		if e != nil {
			privateInteractiveFailure(w, 403, "denied")
			return
		}
		// Only private scoped proof metadata is sent, never raw history.
		privateInteractiveJSON(w, http.StatusOK, receipt)
	}), nil
}
