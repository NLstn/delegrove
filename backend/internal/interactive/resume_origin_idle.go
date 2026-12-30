package interactive

import (
	"context"
	"crypto/hmac"
	"strings"

	"github.com/google/uuid"
	"github.com/nlstn/delegrove/backend/internal/model"
	"gorm.io/gorm"
)

// NativeOriginIdleWitness describes a fresh independently observed
// settled imported native origin, not a new message or anchor advance.
// Only a trusted, authenticated bridge that checked the current native
// source may provide it. It is not a request option or idle claim from
// the browser, and is never a checkpoint transfer acknowledgement.
type NativeOriginIdleWitness struct {
	Revision, EventSequence, CommandSequence int64
	Anchor                                   string
}

func (NativeOriginIdleWitness) String() string   { return "[private restored origin idle witness]" }
func (NativeOriginIdleWitness) GoString() string { return "[private restored origin idle witness]" }

func (w NativeOriginIdleWitness) valid() bool {
	return w.Revision == 2 && w.EventSequence >= 0 && w.CommandSequence > 0 && nativeMessageID.MatchString(w.Anchor) && !strings.HasPrefix(w.Anchor, "msg_dg_")
}

// ConfirmActivatedOriginIdle records a distinct current positive idle
// observation of the exact restored origin. The revision is advanced
// without changing its anchor or either high-water mark; this is not
// a synthetic new assistant message. It enables the normal explicit
// Finish protocol even when the owner sends no new follow-up.
func (r *ActivatedResumeMessageJournal) ConfirmActivatedOriginIdle(ctx context.Context, guard NativeGuard, runtimeID string, witness NativeOriginIdleWitness) (NativeSessionView, error) {
	var out NativeSessionView
	if r == nil || r.journal == nil || r.journal.resumeActivity == nil || !nativeSessionID.MatchString(runtimeID) || !witness.valid() {
		return out, ErrDenied
	}
	j := r.journal
	e := j.transaction(ctx, func(tx *gorm.DB) error {
		s, now, c, e := j.nativeContext(tx, guard, false)
		if e != nil {
			return e
		}
		bound, payload, e := j.boundNative(tx, s, now, c, runtimeID)
		if e != nil || c.Ordinal != 2 || c.LastSequence != c.OriginSequence || c.LastCommandSequence != c.OriginCommandSequence || bound.LastEventSequence != c.OriginSequence || witness.EventSequence != c.OriginSequence || witness.CommandSequence != c.OriginCommandSequence || witness.Anchor != payload.Anchor {
			return ErrDenied
		}
		// No command, permission, inference or finish may already have
		// occupied this origin. A normal later idle uses the settled
		// current checkpoint path, never this origin-only operation.
		if resumeInitializationNoActivity(tx, s.Scope, false) != nil || j.activityAllowsNew(tx, s.Scope, c) != nil {
			return ErrDenied
		}
		var activation model.InteractiveResumeActivationProof
		if tx.Take(&activation, "execution_id = ?", s.Scope.ExecutionID).Error != nil || activation.DeliveryID != bound.CreationID || activation.OriginSequence != c.OriginSequence || activation.OriginCommandSequence != c.OriginCommandSequence || !validTag(activation.ActivationTag) {
			return ErrDenied
		}
		key, ok := j.keys.keys[bound.KeyID]
		if !ok {
			return ErrUnavailable
		}
		tag := keyedTag(key.nativeContent, struct {
			Format                        string
			Scope                         NativeScope
			Creation                      uuid.UUID
			Activation, RuntimeID, Anchor string
			Revision, Event, Command      int64
		}{"delegrove:activated-origin-idle:v1", s, bound.CreationID, activation.ActivationTag, runtimeID, witness.Anchor, witness.Revision, witness.EventSequence, witness.CommandSequence})
		if bound.Revision == 3 && hmac.Equal([]byte(tag), []byte(bound.AdvanceTag)) {
			out = nativeView(bound, payload)
			return nil
		}
		if bound.Revision != 2 || bound.AdvanceTag != "" || bound.PayloadTag != activation.InitialNativeTag {
			return ErrConflict
		}
		next := bound
		next.Revision = 3
		next.AdvanceTag = tag
		next, e = j.keys.sealNative(next, payload)
		if e != nil {
			return e
		}
		if e = nativeCAS(tx, bound, next); e != nil {
			return e
		}
		out = nativeView(next, payload)
		return nil
	})
	if e != nil {
		return NativeSessionView{}, e
	}
	return out, nil
}
