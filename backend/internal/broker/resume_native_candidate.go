package broker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"github.com/google/uuid"

	"github.com/nlstn/delegrove/backend/internal/interactive"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

// resumeNativeCandidate is control-owned plaintext only, not a delivery
// or signed receipt. It cannot be serialized or mounted as a public/
// ordinary workload response. Durable one-use delivery fencing is a
// separate required step. It must be cleared on every path.
type resumeNativeCandidate struct {
	qualification             resumeRuntimeQualification
	runtimeID, anchor, sha256 string
	raw                       []byte
}

func (resumeNativeCandidate) String() string   { return "[private native restore candidate]" }
func (resumeNativeCandidate) GoString() string { return "[private native restore candidate]" }
func (c *resumeNativeCandidate) clear() {
	if c == nil {
		return
	}
	clear(c.raw)
	*c = resumeNativeCandidate{}
}

// openResumeNativeCandidate repeats actual current source authorization,
// retained exact predecessor and live successor proof before and after
// opening only that native checkpoint. This method is not exposed over
// HTTP, writes no history, and confers no delivery or runtime authority.
func (b *Broker) openResumeNativeCandidate(ctx context.Context, keys *resumeStageKeys, proof interactiveWorkloadProof, bearer string) (resumeNativeCandidate, error) {
	var candidate resumeNativeCandidate
	accepted := false
	defer func() {
		if !accepted {
			candidate.clear()
		}
	}()
	expected, e := b.withQualifiedResumeRuntime(ctx, keys, proof, bearer, func(wanted resumeRuntimeQualification, token string) error {
		return b.trustedTx(ctx, func(tx *gorm.DB) error {
			var spent int64
			if tx.Model(&model.InteractiveResumeDelivery{}).Where("execution_id = ?", wanted.pin.Binding.Scope.ExecutionID).Count(&spent).Error != nil || spent != 0 {
				return ErrDenied
			}

			current, e := b.resumeRuntimeWithExportLocked(tx, keys, proof, bearer, token, func(native interactive.StoppedSuspendEvidence, runtimeID, anchor string, canonical []byte) error {
				if native != wanted.predecessor.native || candidate.raw != nil || len(canonical) == 0 || len(canonical) > interactive.NativeCheckpointLimit {
					return ErrDenied
				}
				digest := sha256.Sum256(canonical)
				candidate = resumeNativeCandidate{qualification: wanted, runtimeID: runtimeID, anchor: anchor, sha256: hex.EncodeToString(digest[:]), raw: append([]byte(nil), canonical...)}
				return nil
			}, nil)
			if e != nil || current != wanted || candidate.qualification != wanted || len(candidate.raw) == 0 {
				return ErrDenied
			}
			return nil
		})
	})
	if e != nil || candidate.qualification != expected || len(candidate.raw) == 0 || ctx.Err() != nil {
		return resumeNativeCandidate{}, ErrDenied
	}
	accepted = true
	return candidate, nil
}

// reserveResumeNativeDelivery commits a single immutable spent reservation
// while the private candidate is still locally held and fully requalified.
// An ambiguous or revoked result leaves the reservation spent. The
// candidate and its receipt remain control-private until the future
// independently guarded delivery path is wired.
func (b *Broker) reserveResumeNativeDelivery(ctx context.Context, keys *resumeStageKeys, proof interactiveWorkloadProof, bearer string) (resumeNativeCandidate, model.InteractiveResumeDelivery, error) {
	var zero model.InteractiveResumeDelivery
	candidate, e := b.openResumeNativeCandidate(ctx, keys, proof, bearer)
	if e != nil {
		return resumeNativeCandidate{}, zero, e
	}
	accepted := false
	defer func() {
		if !accepted {
			candidate.clear()
		}
	}()
	var reservation model.InteractiveResumeDelivery
	expected, e := b.withQualifiedResumeRuntime(ctx, keys, proof, bearer, func(wanted resumeRuntimeQualification, token string) error {
		if wanted != candidate.qualification {
			return ErrDenied
		}
		return b.trustedTx(ctx, func(tx *gorm.DB) error {
			current, e := b.resumeRuntimeLocked(tx, keys, proof, bearer, token)
			if e != nil || current != wanted {
				return ErrDenied
			}
			reservation, e = keys.native.ReserveNativeResumeDeliveryInTransaction(tx, current.predecessor.native, current.pin, current.modelPin, current.binding, candidate.sha256, int64(len(candidate.raw)))
			return e
		})
	})
	if e == nil {
		e = b.trustedTx(ctx, func(tx *gorm.DB) error {
			current, err := b.resumeRuntimeLocked(tx, keys, proof, bearer, "")
			if err != nil || current != expected {
				return ErrDenied
			}
			return keys.native.CheckNativeResumeDeliveryInTransaction(tx, reservation, current.pin, current.modelPin)
		})
	}
	if e != nil || expected != candidate.qualification || reservation.DeliveryID == uuid.Nil || ctx.Err() != nil {
		return resumeNativeCandidate{}, zero, ErrDenied
	}
	accepted = true
	return candidate, reservation, nil
}
